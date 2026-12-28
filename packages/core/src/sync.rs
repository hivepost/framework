//! 多设备同步第一刀（ADR 0044，承接 ADR 0010 / 0022 / 0040）。
//!
//! 第一版最小闭环：
//! - 主设备用柜根（ADR 0040 的 `pn_` 身份）签署设备授权书，把 VMK 以 X25519+HKDF+AES-256-GCM
//!   包封给新设备的 Curve25519 公钥；新设备只接受空柜，采用共享 VMK 并以本地口令重新封装信封；
//! - 同步设备各自持有 Ed25519 签名钥 + Curve25519 协商钥（VMK 密封落盘）；
//! - 事件信封用双方 Curve25519 ECDH（epoch 域分离）派生的会话密钥 AES-256-GCM 加密并由发送设备
//!   签名，经 `SyncTransport` 可替换端口投递；第一版只落确定性本地参考中继 `LocalSyncRelay`；
//! - 事实带 `_sync` 元数据（eventId / sourceDeviceId / authorSeq / vclock），不发新事实、不改哈希格式；
//!   旧事实导出时按本机设备历史事件合成事件身份；远端导入只分配本地 seq 并标记 imported，
//!   不直接重放进本地运营投影（域级合并后续另立 ADR）；
//! - 向量时钟偏序 + 冲突检测：内容类（改名/设置/领域指派）按 `(timeMs, eventId)` LWW 自动收敛，
//!   结构类（移动/关系/回收站/清除）进入待裁决冲突，`conflict.resolved` 折叠。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use vodozemac::{
    Curve25519PublicKey, Curve25519SecretKey, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature,
};

use crate::action::clean_text;
use crate::backup::BackupDomain;
use crate::error::KernelError;
use crate::event_log::Fact;
use crate::identity_signer::IdentityView;
use crate::vault::{self, Argon2idParams};
use std::sync::Arc;

pub const SYNC_STATE_FORMAT: &str = "hivepost-sync-state";
pub const SYNC_STATE_SCHEMA: u32 = 1;
pub const SYNC_ENROLLMENT_FORMAT: &str = "hivepost-sync-enrollment";
pub const SYNC_AUTH_FORMAT: &str = "hivepost-sync-device-authorization";
pub const SYNC_ADMISSION_FORMAT: &str = "hivepost-sync-admission";
pub const SYNC_ENVELOPE_FORMAT: &str = "hivepost-sync";
pub const SYNC_ENVELOPE_TOPIC: &str = "hivepost.sync";
pub const SYNC_PROTOCOL_VERSION: u32 = 1;
/// 协议握手版本（ADR 0090）：作为 `hello` 控制载荷 `protocolVersion` 的当前唯一可接受值。
/// 既有信封/授权书/注册材料/准入包/撤销通知的 `schemaVersion` 仍固定为 `SYNC_PROTOCOL_VERSION = 1`。
pub const SYNC_PROTOCOL_HANDSHAKE_VERSION: u32 = 2;
/// 本版本声明的同步能力集合（ADR 0090）；`hello` 中出现集合外能力一律 `sync.protocol` 拒绝。
pub const SYNC_PROTOCOL_CAPABILITIES: &[&str] = &[
    "event-batch",
    "control-ack",
    "control-revocation",
    "incremental-ack",
    "protocol-handshake",
];
pub const MAX_HELLO_CAPABILITIES: usize = 16;
pub const MAX_HELLO_CAPABILITY_CHARS: usize = 48;
pub const SYNC_DEVICE_ID_PREFIX: &str = "dv_";
pub const SYNC_VMK_WRAP_ALGO: &str = "x25519-hkdf-aes-256-gcm";
pub const SYNC_VMK_WRAP_INFO: &str = "hivepost/sync-vmk-wrap/v1";
pub const SYNC_SESSION_INFO: &str = "hivepost/sync-session/v1";
pub const SYNC_REVOCATION_FORMAT: &str = "hivepost-sync-revocation";
pub const SYNC_PRIMARY_PROMOTION_FORMAT: &str = "hivepost-sync-primary-promotion";
pub const SYNC_ENVELOPE_KIND_EVENT_BATCH: &str = "event-batch";
pub const SYNC_ENVELOPE_KIND_CONTROL: &str = "control";
pub const SYNC_CONTROL_TYPE_ACK: &str = "ack";
pub const SYNC_CONTROL_TYPE_REVOCATION: &str = "revocation";
pub const SYNC_CONTROL_TYPE_HELLO: &str = "hello";
pub const SYNC_CONTROL_TYPE_PROMOTION: &str = "promotion";
pub const MAX_REVOKE_REASON_CHARS: usize = 200;
pub const MAX_PROMOTION_REASON_CHARS: usize = 200;

fn sync_err(code: &'static str, message: impl Into<String>) -> KernelError {
    KernelError::coded(code, message)
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

fn derive_id(prefix: &str, public_key_bytes: &[u8]) -> String {
    let digest = Sha256::digest(public_key_bytes);
    format!("{prefix}{}", hex::encode(&digest[..16]))
}

pub fn valid_device_id(raw: &str) -> bool {
    raw.strip_prefix(SYNC_DEVICE_ID_PREFIX).is_some_and(|rest| {
        rest.len() == 32
            && rest
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    })
}

fn fingerprint_for(device_id: &str, ed25519: &str, curve25519: &str) -> String {
    let input = format!("hivepost-sync-fingerprint-v1|{device_id}|{ed25519}|{curve25519}");
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(&digest[..8])
}

fn decode_fixed_32_hex(
    raw: &str,
    code: &'static str,
    field: &str,
) -> Result<[u8; 32], KernelError> {
    let bytes = hex::decode(raw).map_err(|_| sync_err(code, format!("{field} 不是合法 hex")))?;
    bytes
        .try_into()
        .map_err(|_| sync_err(code, format!("{field} 长度需为 32 字节")))
}

// ───────────── SyncTransport 与确定性本地参考中继 ─────────────

/// 同步传输端口：只按设备邮箱存取不透明信封；真实中继/对等直连都只是该端口的适配器。
pub trait SyncTransport {
    fn put(&mut self, mailbox_device_id: &str, envelope: Vec<u8>) -> Result<(), KernelError>;
    fn take(&mut self, mailbox_device_id: &str) -> Result<Vec<Vec<u8>>, KernelError>;
}

/// 确定性本地参考中继：进程内按设备 id 存不透明信封，不声称是生产实现。
#[derive(Debug, Default, Clone)]
pub struct LocalSyncRelay {
    mailboxes: BTreeMap<String, Vec<Vec<u8>>>,
}

impl LocalSyncRelay {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> BTreeMap<String, Vec<Vec<u8>>> {
        self.mailboxes.clone()
    }

    pub fn stored_envelopes(&self) -> usize {
        self.mailboxes.values().map(Vec::len).sum()
    }

    pub fn stored_bytes(&self) -> usize {
        self.mailboxes
            .values()
            .flat_map(|envelopes| envelopes.iter())
            .map(Vec::len)
            .sum()
    }
}

impl SyncTransport for LocalSyncRelay {
    fn put(&mut self, mailbox_device_id: &str, envelope: Vec<u8>) -> Result<(), KernelError> {
        if !valid_device_id(mailbox_device_id) {
            return Err(sync_err("sync.transport", "邮箱设备 id 非法"));
        }
        self.mailboxes
            .entry(mailbox_device_id.to_string())
            .or_default()
            .push(envelope);
        Ok(())
    }

    fn take(&mut self, mailbox_device_id: &str) -> Result<Vec<Vec<u8>>, KernelError> {
        if !valid_device_id(mailbox_device_id) {
            return Err(sync_err("sync.transport", "邮箱设备 id 非法"));
        }
        Ok(self.mailboxes.remove(mailbox_device_id).unwrap_or_default())
    }
}

/// 本机内存发件箱传输（ADR 0091）：产品壳撤销等尚未配置真实中继的场景下，
/// 按目标邮箱暂存已签发信封；不声称已网络投递，进程退出即清空。
#[derive(Debug, Default, Clone)]
pub struct LocalOutboxTransport {
    mailboxes: BTreeMap<String, Vec<Vec<u8>>>,
}

impl LocalOutboxTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn queued_envelopes(&self) -> usize {
        self.mailboxes.values().map(Vec::len).sum()
    }

    pub fn queued_for(&self, mailbox_device_id: &str) -> usize {
        self.mailboxes
            .get(mailbox_device_id)
            .map(Vec::len)
            .unwrap_or(0)
    }

    pub fn take_queued(&mut self, mailbox_device_id: &str) -> Vec<Vec<u8>> {
        self.mailboxes.remove(mailbox_device_id).unwrap_or_default()
    }
}

impl SyncTransport for LocalOutboxTransport {
    fn put(&mut self, mailbox_device_id: &str, envelope: Vec<u8>) -> Result<(), KernelError> {
        if !valid_device_id(mailbox_device_id) {
            return Err(sync_err("sync.transport", "邮箱设备 id 非法"));
        }
        self.mailboxes
            .entry(mailbox_device_id.to_string())
            .or_default()
            .push(envelope);
        Ok(())
    }

    fn take(&mut self, mailbox_device_id: &str) -> Result<Vec<Vec<u8>>, KernelError> {
        if !valid_device_id(mailbox_device_id) {
            return Err(sync_err("sync.transport", "邮箱设备 id 非法"));
        }
        Ok(self.take_queued(mailbox_device_id))
    }
}

// ───────────── 注册材料：enrollment / authorization / admission / envelope ─────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncEnrollment {
    pub format: String,
    pub schema_version: u32,
    pub device_id: String,
    pub ed25519: String,
    pub curve25519: String,
    pub nonce: String,
    pub issued_at_ms: u64,
    pub fingerprint: String,
    pub signature: String,
}

fn enrollment_signing_input(enrollment: &SyncEnrollment) -> Result<String, KernelError> {
    Ok(serde_json::to_string(&json!([
        enrollment.format,
        enrollment.schema_version,
        enrollment.device_id,
        enrollment.ed25519,
        enrollment.curve25519,
        enrollment.nonce,
        enrollment.issued_at_ms,
        enrollment.fingerprint,
    ]))?)
}

pub fn verify_enrollment(enrollment: &SyncEnrollment) -> Result<(), KernelError> {
    if enrollment.format != SYNC_ENROLLMENT_FORMAT
        || enrollment.schema_version != SYNC_PROTOCOL_VERSION
        || enrollment.issued_at_ms == 0
    {
        return Err(sync_err("sync.enrollment", "注册材料格式或版本不受支持"));
    }
    let ed_pub = Ed25519PublicKey::from_base64(&enrollment.ed25519)
        .map_err(|_| sync_err("sync.enrollment", "注册设备签名公钥无效"))?;
    let _curve = Curve25519PublicKey::from_base64(&enrollment.curve25519)
        .map_err(|_| sync_err("sync.enrollment", "注册设备协商公钥无效"))?;
    if derive_id(SYNC_DEVICE_ID_PREFIX, ed_pub.as_bytes()) != enrollment.device_id {
        return Err(sync_err("sync.enrollment", "deviceId 与设备签名公钥不一致"));
    }
    if enrollment.nonce.len() != 32
        || !enrollment
            .nonce
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err(sync_err("sync.enrollment", "注册 nonce 非法"));
    }
    if fingerprint_for(
        &enrollment.device_id,
        &enrollment.ed25519,
        &enrollment.curve25519,
    ) != enrollment.fingerprint
    {
        return Err(sync_err("sync.enrollment", "注册指纹不一致"));
    }
    let signature = Ed25519Signature::from_base64(&enrollment.signature)
        .map_err(|_| sync_err("sync.enrollment", "注册签名格式无效"))?;
    let input = enrollment_signing_input(enrollment)?;
    ed_pub
        .verify(input.as_bytes(), &signature)
        .map_err(|_| sync_err("sync.enrollment", "注册自签校验失败"))?;
    Ok(())
}

fn build_enrollment(state: &SyncState, now_ms: u64) -> Result<SyncEnrollment, KernelError> {
    let secret = Ed25519SecretKey::from_base64(&state.device_ed25519_secret)
        .map_err(|_| sync_err("sync.state", "同步设备签名私钥无法解封"))?;
    let mut enrollment = SyncEnrollment {
        format: SYNC_ENROLLMENT_FORMAT.to_string(),
        schema_version: SYNC_PROTOCOL_VERSION,
        device_id: state.device_id.clone(),
        ed25519: state.device_ed25519.clone(),
        curve25519: state.device_curve25519.clone(),
        nonce: hex::encode(random_bytes::<16>()),
        issued_at_ms: now_ms.max(1),
        fingerprint: fingerprint_for(
            &state.device_id,
            &state.device_ed25519,
            &state.device_curve25519,
        ),
        signature: String::new(),
    };
    let input = enrollment_signing_input(&enrollment)?;
    enrollment.signature = secret.sign(input.as_bytes()).to_base64();
    Ok(enrollment)
}

/// 生成一次性自签名设备注册材料（ADR 0091：配对向导/测试数据用；不落盘、不写事实）。
pub fn create_ephemeral_enrollment(now_ms: u64) -> Result<SyncEnrollment, KernelError> {
    let (device_id, ed_secret, ed_pub, _curve_secret, curve_pub) = new_device_keys()?;
    let secret = Ed25519SecretKey::from_base64(&ed_secret)
        .map_err(|_| sync_err("sync.enrollment", "临时设备签名私钥不可用"))?;
    let mut enrollment = SyncEnrollment {
        format: SYNC_ENROLLMENT_FORMAT.to_string(),
        schema_version: SYNC_PROTOCOL_VERSION,
        device_id,
        ed25519: ed_pub,
        curve25519: curve_pub,
        nonce: hex::encode(random_bytes::<16>()),
        issued_at_ms: now_ms.max(1),
        fingerprint: String::new(),
        signature: String::new(),
    };
    enrollment.fingerprint = fingerprint_for(
        &enrollment.device_id,
        &enrollment.ed25519,
        &enrollment.curve25519,
    );
    let input = enrollment_signing_input(&enrollment)?;
    enrollment.signature = secret.sign(input.as_bytes()).to_base64();
    verify_enrollment(&enrollment)?;
    Ok(enrollment)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncDeviceAuthorization {
    pub format: String,
    pub schema_version: u32,
    pub person_id: String,
    pub root_ed25519: String,
    pub primary_device_id: String,
    pub primary_ed25519: String,
    pub primary_curve25519: String,
    pub device_id: String,
    pub device_ed25519: String,
    pub device_curve25519: String,
    pub epoch: u32,
    pub issued_at_ms: u64,
    pub signature: String,
}

pub fn authorization_signing_input(auth: &SyncDeviceAuthorization) -> Result<String, KernelError> {
    Ok(serde_json::to_string(&json!([
        auth.format,
        auth.schema_version,
        auth.person_id,
        auth.root_ed25519,
        auth.primary_device_id,
        auth.primary_ed25519,
        auth.primary_curve25519,
        auth.device_id,
        auth.device_ed25519,
        auth.device_curve25519,
        auth.epoch,
        auth.issued_at_ms,
    ]))?)
}

pub fn verify_authorization(auth: &SyncDeviceAuthorization) -> Result<(), KernelError> {
    if auth.format != SYNC_AUTH_FORMAT
        || auth.schema_version != SYNC_PROTOCOL_VERSION
        || auth.epoch == 0
        || auth.issued_at_ms == 0
    {
        return Err(sync_err("sync.admission", "设备授权书格式或版本不受支持"));
    }
    let root_pub = Ed25519PublicKey::from_base64(&auth.root_ed25519)
        .map_err(|_| sync_err("sync.admission", "设备授权书根公钥无效"))?;
    if derive_id("pn_", root_pub.as_bytes()) != auth.person_id {
        return Err(sync_err("sync.admission", "personId 与柜根公钥不一致"));
    }
    let primary_pub = Ed25519PublicKey::from_base64(&auth.primary_ed25519)
        .map_err(|_| sync_err("sync.admission", "主设备签名公钥无效"))?;
    let device_pub = Ed25519PublicKey::from_base64(&auth.device_ed25519)
        .map_err(|_| sync_err("sync.admission", "新设备签名公钥无效"))?;
    Curve25519PublicKey::from_base64(&auth.primary_curve25519)
        .map_err(|_| sync_err("sync.admission", "主设备协商公钥无效"))?;
    Curve25519PublicKey::from_base64(&auth.device_curve25519)
        .map_err(|_| sync_err("sync.admission", "新设备协商公钥无效"))?;
    if derive_id(SYNC_DEVICE_ID_PREFIX, primary_pub.as_bytes()) != auth.primary_device_id {
        return Err(sync_err(
            "sync.admission",
            "primaryDeviceId 与主设备公钥不一致",
        ));
    }
    if derive_id(SYNC_DEVICE_ID_PREFIX, device_pub.as_bytes()) != auth.device_id {
        return Err(sync_err("sync.admission", "deviceId 与新设备公钥不一致"));
    }
    if auth.primary_device_id == auth.device_id {
        return Err(sync_err("sync.admission", "主设备与新设备不能相同"));
    }
    let signature = Ed25519Signature::from_base64(&auth.signature)
        .map_err(|_| sync_err("sync.admission", "设备授权书签名格式无效"))?;
    let input = authorization_signing_input(auth)?;
    root_pub
        .verify(input.as_bytes(), &signature)
        .map_err(|_| sync_err("sync.admission", "设备授权书柜根验签失败"))?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SyncVmkWrap {
    algo: String,
    salt: String,
    info: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncAdmission {
    pub format: String,
    pub schema_version: u32,
    pub authorization: SyncDeviceAuthorization,
    vmk_wrap: SyncVmkWrap,
    pub sender_signature: String,
}

fn admission_signing_input(admission: &SyncAdmission) -> Result<String, KernelError> {
    let a = &admission.authorization;
    let w = &admission.vmk_wrap;
    Ok(serde_json::to_string(&json!([
        admission.format,
        admission.schema_version,
        a.format,
        a.schema_version,
        a.person_id,
        a.root_ed25519,
        a.primary_device_id,
        a.primary_ed25519,
        a.primary_curve25519,
        a.device_id,
        a.device_ed25519,
        a.device_curve25519,
        a.epoch,
        a.issued_at_ms,
        a.signature,
        w.algo,
        w.salt,
        w.info,
        w.nonce,
        w.ciphertext,
    ]))?)
}

fn ecdh_shared(
    secret: &Curve25519SecretKey,
    peer_public_b64: &str,
) -> Result<[u8; 32], KernelError> {
    let peer = Curve25519PublicKey::from_base64(peer_public_b64)
        .map_err(|_| sync_err("sync.device", "对端 Curve25519 公钥无效"))?;
    let shared = secret
        .diffie_hellman(&peer)
        .ok_or_else(|| sync_err("sync.device", "X25519 协商失败"))?;
    Ok(shared.to_bytes())
}

fn curve_secret_from_state(state: &SyncState) -> Result<Curve25519SecretKey, KernelError> {
    let bytes = decode_fixed_32_hex(
        &state.device_curve25519_secret,
        "sync.state",
        "deviceCurve25519Secret",
    )?;
    Ok(Curve25519SecretKey::from_slice(&bytes))
}

fn ed_secret_from_state(state: &SyncState) -> Result<Ed25519SecretKey, KernelError> {
    Ed25519SecretKey::from_base64(&state.device_ed25519_secret)
        .map_err(|_| sync_err("sync.state", "同步设备签名私钥无法解封"))
}

fn wrap_vmk(
    vmk: &[u8; 32],
    sender_curve_secret: &Curve25519SecretKey,
    recipient_curve_b64: &str,
) -> Result<SyncVmkWrap, KernelError> {
    let shared = ecdh_shared(sender_curve_secret, recipient_curve_b64)?;
    let salt = random_bytes::<32>();
    let hk = Hkdf::<Sha256>::new(Some(&salt), &shared);
    let mut kek = [0u8; 32];
    hk.expand(SYNC_VMK_WRAP_INFO.as_bytes(), &mut kek)
        .map_err(|_| sync_err("sync.admission", "VMK 包封密钥派生失败"))?;
    let cipher = Aes256Gcm::new_from_slice(&kek)
        .map_err(|_| sync_err("sync.admission", "VMK 包封加密初始化失败"))?;
    let nonce = random_bytes::<12>();
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), vmk.as_slice())
        .map_err(|_| sync_err("sync.admission", "VMK 包封加密失败"))?;
    Ok(SyncVmkWrap {
        algo: SYNC_VMK_WRAP_ALGO.to_string(),
        salt: hex::encode(salt),
        info: SYNC_VMK_WRAP_INFO.to_string(),
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ciphertext),
    })
}

fn unwrap_vmk(
    wrap: &SyncVmkWrap,
    recipient_curve_secret: &Curve25519SecretKey,
    sender_curve_b64: &str,
) -> Result<[u8; 32], KernelError> {
    if wrap.algo != SYNC_VMK_WRAP_ALGO || wrap.info != SYNC_VMK_WRAP_INFO {
        return Err(sync_err("sync.admission", "VMK 包封算法或域不受支持"));
    }
    let salt = decode_fixed_32_hex(&wrap.salt, "sync.admission", "vmkWrap.salt")?;
    let nonce =
        hex::decode(&wrap.nonce).map_err(|_| sync_err("sync.admission", "vmkWrap.nonce 非法"))?;
    if nonce.len() != 12 {
        return Err(sync_err("sync.admission", "vmkWrap.nonce 长度非法"));
    }
    let ciphertext = hex::decode(&wrap.ciphertext)
        .map_err(|_| sync_err("sync.admission", "vmkWrap.ciphertext 非法"))?;
    let shared = ecdh_shared(recipient_curve_secret, sender_curve_b64)?;
    let hk = Hkdf::<Sha256>::new(Some(&salt), &shared);
    let mut kek = [0u8; 32];
    hk.expand(SYNC_VMK_WRAP_INFO.as_bytes(), &mut kek)
        .map_err(|_| sync_err("sync.admission", "VMK 解封密钥派生失败"))?;
    let cipher = Aes256Gcm::new_from_slice(&kek)
        .map_err(|_| sync_err("sync.admission", "VMK 解封初始化失败"))?;
    let plain = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
        .map_err(|_| sync_err("sync.admission", "VMK 包封解封失败"))?;
    plain
        .as_slice()
        .try_into()
        .map_err(|_| sync_err("sync.admission", "VMK 解封结果长度异常"))
}

fn verify_admission_for(
    admission: &SyncAdmission,
    recipient_device_id: &str,
    recipient_ed25519: &str,
    recipient_curve25519: &str,
) -> Result<(), KernelError> {
    if admission.format != SYNC_ADMISSION_FORMAT
        || admission.schema_version != SYNC_PROTOCOL_VERSION
    {
        return Err(sync_err("sync.admission", "准入包格式或版本不受支持"));
    }
    verify_authorization(&admission.authorization)?;
    let auth = &admission.authorization;
    if auth.device_id != recipient_device_id
        || auth.device_ed25519 != recipient_ed25519
        || auth.device_curve25519 != recipient_curve25519
    {
        return Err(sync_err("sync.admission", "准入包不是发给当前设备"));
    }
    let sender_pub = Ed25519PublicKey::from_base64(&auth.primary_ed25519)
        .map_err(|_| sync_err("sync.admission", "主设备签名公钥无效"))?;
    let signature = Ed25519Signature::from_base64(&admission.sender_signature)
        .map_err(|_| sync_err("sync.admission", "准入包发送方签名格式无效"))?;
    let input = admission_signing_input(admission)?;
    sender_pub
        .verify(input.as_bytes(), &signature)
        .map_err(|_| sync_err("sync.admission", "准入包发送方验签失败"))?;
    Ok(())
}

fn revocation_signing_input(notice: &SyncRevocationNotice) -> Result<String, KernelError> {
    Ok(serde_json::to_string(&json!([
        notice.format,
        notice.schema_version,
        notice.person_id,
        notice.root_ed25519,
        notice.primary_device_id,
        notice.primary_ed25519,
        notice.epoch,
        notice.revoked_device_id,
        notice.revoked_ed25519,
        notice.revoked_at_ms,
        notice.reason.clone().unwrap_or_default(),
    ]))?)
}

pub fn verify_revocation_notice(notice: &SyncRevocationNotice) -> Result<(), KernelError> {
    if notice.format != SYNC_REVOCATION_FORMAT
        || notice.schema_version != SYNC_PROTOCOL_VERSION
        || notice.epoch < 2
        || notice.revoked_at_ms == 0
    {
        return Err(sync_err("sync.revocation", "撤销通知格式或版本不受支持"));
    }
    if !valid_device_id(&notice.primary_device_id)
        || !valid_device_id(&notice.revoked_device_id)
        || notice.primary_device_id == notice.revoked_device_id
    {
        return Err(sync_err("sync.revocation", "撤销通知设备身份非法"));
    }
    let root_pub = Ed25519PublicKey::from_base64(&notice.root_ed25519)
        .map_err(|_| sync_err("sync.revocation", "撤销通知柜根公钥无效"))?;
    if derive_id("pn_", root_pub.as_bytes()) != notice.person_id {
        return Err(sync_err(
            "sync.revocation",
            "撤销通知 personId 与柜根公钥不一致",
        ));
    }
    let primary_pub = Ed25519PublicKey::from_base64(&notice.primary_ed25519)
        .map_err(|_| sync_err("sync.revocation", "撤销通知主设备公钥无效"))?;
    if derive_id(SYNC_DEVICE_ID_PREFIX, primary_pub.as_bytes()) != notice.primary_device_id {
        return Err(sync_err(
            "sync.revocation",
            "撤销通知 primaryDeviceId 与公钥不一致",
        ));
    }
    let revoked_pub = Ed25519PublicKey::from_base64(&notice.revoked_ed25519)
        .map_err(|_| sync_err("sync.revocation", "撤销通知被撤销设备公钥无效"))?;
    if derive_id(SYNC_DEVICE_ID_PREFIX, revoked_pub.as_bytes()) != notice.revoked_device_id {
        return Err(sync_err(
            "sync.revocation",
            "撤销通知被撤销设备 id 与公钥不一致",
        ));
    }
    if let Some(reason) = &notice.reason {
        if reason.trim().is_empty() || reason.chars().count() > MAX_REVOKE_REASON_CHARS {
            return Err(sync_err("sync.revocation", "撤销原因长度非法"));
        }
    }
    let signature = Ed25519Signature::from_base64(&notice.signature)
        .map_err(|_| sync_err("sync.revocation", "撤销通知签名格式无效"))?;
    let input = revocation_signing_input(notice)?;
    primary_pub
        .verify(input.as_bytes(), &signature)
        .map_err(|_| sync_err("sync.revocation", "撤销通知签名校验失败"))?;
    Ok(())
}

pub fn normalize_revoke_reason(raw: Option<&str>) -> Result<Option<String>, KernelError> {
    let Some(raw) = raw else { return Ok(None) };
    let text = raw.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if text.chars().count() > MAX_REVOKE_REASON_CHARS {
        return Err(sync_err(
            "sync.revocation",
            format!("撤销原因不能超过 {MAX_REVOKE_REASON_CHARS} 字符"),
        ));
    }
    Ok(Some(text.to_string()))
}

// ───────────── 主设备提升（ADR 0092） ─────────────

pub(crate) fn normalize_promotion_reason(raw: Option<&str>) -> Result<Option<String>, KernelError> {
    let Some(raw) = raw else { return Ok(None) };
    let text = raw.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if text.chars().count() > MAX_PROMOTION_REASON_CHARS {
        return Err(sync_err(
            "sync.promotion",
            format!("主设备提升原因不能超过 {MAX_PROMOTION_REASON_CHARS} 字符"),
        ));
    }
    Ok(Some(text.to_string()))
}

pub fn primary_promotion_signing_input(
    notice: &SyncPrimaryPromotionNotice,
) -> Result<String, KernelError> {
    Ok(serde_json::to_string(&json!([
        notice.format,
        notice.schema_version,
        notice.person_id,
        notice.root_ed25519,
        notice.previous_primary_device_id,
        notice.previous_primary_ed25519,
        notice.previous_epoch,
        notice.new_primary_device_id,
        notice.new_primary_ed25519,
        notice.new_primary_curve25519,
        notice.epoch,
        notice.issued_at_ms,
        notice.reason.clone().unwrap_or_default(),
    ]))?)
}

pub fn verify_primary_promotion_notice(
    notice: &SyncPrimaryPromotionNotice,
) -> Result<(), KernelError> {
    if notice.format != SYNC_PRIMARY_PROMOTION_FORMAT
        || notice.schema_version != SYNC_PROTOCOL_VERSION
        || notice.issued_at_ms == 0
        || notice.previous_epoch == 0
    {
        return Err(sync_err(
            "sync.promotion",
            "主设备提升通知格式或版本不受支持",
        ));
    }
    if !valid_device_id(&notice.previous_primary_device_id)
        || !valid_device_id(&notice.new_primary_device_id)
        || notice.previous_primary_device_id == notice.new_primary_device_id
    {
        return Err(sync_err("sync.promotion", "主设备提升通知设备身份非法"));
    }
    if notice.epoch != notice.previous_epoch.saturating_add(1) {
        return Err(sync_err("sync.promotion", "主设备提升 epoch 必须恰好 +1"));
    }
    if let Some(reason) = &notice.reason {
        if reason.trim().is_empty() || reason.chars().count() > MAX_PROMOTION_REASON_CHARS {
            return Err(sync_err("sync.promotion", "主设备提升原因长度非法"));
        }
    }
    let root_pub = Ed25519PublicKey::from_base64(&notice.root_ed25519)
        .map_err(|_| sync_err("sync.promotion", "提升通知柜根公钥无效"))?;
    if derive_id("pn_", root_pub.as_bytes()) != notice.person_id {
        return Err(sync_err(
            "sync.promotion",
            "提升通知 personId 与柜根公钥不一致",
        ));
    }
    let prev_pub = Ed25519PublicKey::from_base64(&notice.previous_primary_ed25519)
        .map_err(|_| sync_err("sync.promotion", "提升通知旧主设备公钥无效"))?;
    if derive_id(SYNC_DEVICE_ID_PREFIX, prev_pub.as_bytes()) != notice.previous_primary_device_id {
        return Err(sync_err(
            "sync.promotion",
            "提升通知旧主设备 id 与公钥不一致",
        ));
    }
    let new_pub = Ed25519PublicKey::from_base64(&notice.new_primary_ed25519)
        .map_err(|_| sync_err("sync.promotion", "提升通知新主设备签名公钥无效"))?;
    Curve25519PublicKey::from_base64(&notice.new_primary_curve25519)
        .map_err(|_| sync_err("sync.promotion", "提升通知新主设备协商公钥无效"))?;
    if derive_id(SYNC_DEVICE_ID_PREFIX, new_pub.as_bytes()) != notice.new_primary_device_id {
        return Err(sync_err(
            "sync.promotion",
            "提升通知新主设备 id 与公钥不一致",
        ));
    }
    let signature = Ed25519Signature::from_base64(&notice.signature)
        .map_err(|_| sync_err("sync.promotion", "提升通知柜根签名格式无效"))?;
    let input = primary_promotion_signing_input(notice)?;
    root_pub
        .verify(input.as_bytes(), &signature)
        .map_err(|_| sync_err("sync.promotion", "提升通知柜根验签失败"))
}

pub(crate) struct PrimaryPromotionOutcome {
    pub(crate) previous_primary_device_id: Option<String>,
    pub(crate) previous_epoch: u32,
    pub(crate) epoch: u32,
    pub(crate) new_primary_device_id: String,
    pub(crate) new_primary_ed25519: String,
    pub(crate) notified_peers: usize,
    pub(crate) envelopes: Vec<(String, SyncEnvelope, Vec<u8>)>,
    pub(crate) reason: Option<String>,
}

/// 构建提升候选（不落盘、不改入参状态）：新设备密钥、柜根签名通知、旧 epoch 通知信封与
/// 待提交的新同步状态。`promote_primary_via_signer` 与面板持久发件箱路径共用（ADR 0097）。
pub(crate) fn build_primary_promotion_candidate<F>(
    state: &SyncState,
    now_ms: u64,
    reason: Option<String>,
    sign_root: F,
) -> Result<(SyncState, PrimaryPromotionOutcome), KernelError>
where
    F: FnOnce(&str) -> Result<(String, String, String), KernelError>,
{
    if state.role != SyncRole::Primary {
        return Err(sync_err(
            "sync.promotion-state",
            "只有从主设备备份恢复的状态可以提升主设备；replica 状态缺少完整名册",
        ));
    }
    let reason = normalize_promotion_reason(reason.as_deref())?;
    let person_id = state
        .person_id
        .clone()
        .ok_or_else(|| sync_err("sync.promotion-root", "同步状态缺少柜根 personId"))?;
    let root_ed25519 = state
        .root_ed25519
        .clone()
        .ok_or_else(|| sync_err("sync.promotion-root", "同步状态缺少柜根公钥"))?;
    let old_epoch = state.epoch;
    let new_epoch = old_epoch
        .checked_add(1)
        .ok_or_else(|| sync_err("sync.promotion-state", "同步 epoch 已达上限"))?;
    let previous_primary_device_id = state.device_id.clone();
    let previous_primary_ed25519 = state.device_ed25519.clone();
    let (new_device_id, new_ed_secret, new_ed_pub, new_curve_secret, new_curve_pub) =
        new_device_keys()?;
    let issued_at_ms = now_ms.max(1);
    let mut notice = SyncPrimaryPromotionNotice {
        format: SYNC_PRIMARY_PROMOTION_FORMAT.to_string(),
        schema_version: SYNC_PROTOCOL_VERSION,
        person_id: person_id.clone(),
        root_ed25519: root_ed25519.clone(),
        previous_primary_device_id: previous_primary_device_id.clone(),
        previous_primary_ed25519: previous_primary_ed25519.clone(),
        previous_epoch: old_epoch,
        new_primary_device_id: new_device_id.clone(),
        new_primary_ed25519: new_ed_pub.clone(),
        new_primary_curve25519: new_curve_pub.clone(),
        epoch: new_epoch,
        issued_at_ms,
        reason: reason.clone(),
        signature: String::new(),
    };
    let input = primary_promotion_signing_input(&notice)?;
    let (signed_person_id, signed_root, signature) = sign_root(&input)?;
    if signed_person_id != person_id || signed_root != root_ed25519 {
        return Err(sync_err(
            "sync.promotion-root",
            "柜根签名身份与同步状态不一致",
        ));
    }
    notice.signature = signature;
    verify_primary_promotion_notice(&notice)?;

    // 旧 epoch + 旧主设备密钥签发给剩余 peer；任何失败都在落盘前返回。
    let old_state = state.clone();
    let mut envelopes: Vec<(String, SyncEnvelope, Vec<u8>)> = Vec::new();
    for peer_id in old_state.peers.keys() {
        let (envelope, bytes) =
            sign_promotion_envelope(&old_state, peer_id, old_epoch, &notice, now_ms)?;
        envelopes.push((peer_id.clone(), envelope, bytes));
    }
    let notified_peers = envelopes.len();
    let legacy_author_device_id = old_state
        .promotion
        .as_ref()
        .map(|record| record.legacy_author_device_id.clone())
        .unwrap_or_else(|| old_state.device_id.clone());

    let mut next = old_state.clone();
    next.device_id = new_device_id.clone();
    next.device_ed25519_secret = new_ed_secret;
    next.device_ed25519 = new_ed_pub.clone();
    next.device_curve25519_secret = new_curve_secret;
    next.device_curve25519 = new_curve_pub;
    next.primary_device_id = Some(new_device_id.clone());
    next.epoch = new_epoch;
    next.authorization = None;
    for peer in next.peers.values_mut() {
        peer.epoch = new_epoch;
    }
    next.acks.clear();
    next.protocols.clear();
    next.revoked.push(RevokedDeviceRecord {
        device_id: previous_primary_device_id.clone(),
        ed25519: previous_primary_ed25519.clone(),
        epoch: new_epoch,
        revoked_at_ms: issued_at_ms,
        reason: reason.clone(),
    });
    next.promotion = Some(PrimaryPromotionRecord {
        previous_primary_device_id: Some(previous_primary_device_id.clone()),
        previous_primary_ed25519: Some(previous_primary_ed25519.clone()),
        previous_epoch: old_epoch,
        epoch: new_epoch,
        legacy_author_device_id,
        promoted_at_ms: issued_at_ms,
        reason: reason.clone(),
    });
    Ok((
        next,
        PrimaryPromotionOutcome {
            previous_primary_device_id: Some(previous_primary_device_id),
            previous_epoch: old_epoch,
            epoch: new_epoch,
            new_primary_device_id: new_device_id,
            new_primary_ed25519: new_ed_pub,
            notified_peers,
            envelopes,
            reason,
        },
    ))
}

/// 在恢复出的主设备同步状态上执行提升：新设备密钥、柜根签名通知、旧 epoch 投递信封、
/// 原子更新 epoch/名册/撤销记录/promotion 记录。任一校验失败发生在落盘前，不改状态。
pub(crate) fn promote_primary_via_signer<F>(
    data_dir: &Path,
    vmk: &[u8; 32],
    state: &mut SyncState,
    now_ms: u64,
    reason: Option<String>,
    sign_root: F,
) -> Result<PrimaryPromotionOutcome, KernelError>
where
    F: FnOnce(&str) -> Result<(String, String, String), KernelError>,
{
    let (next, outcome) = build_primary_promotion_candidate(state, now_ms, reason, sign_root)?;
    *state = next;
    save_state(data_dir, vmk, state)?;
    Ok(outcome)
}

/// 无同步状态时，dataOnly 显式升级按首次主设备创建（epoch 1，无旧主设备可撤销）。
pub(crate) fn promote_fresh_primary(
    data_dir: &Path,
    vmk: &[u8; 32],
    identity: &IdentityView,
    now_ms: u64,
    reason: Option<String>,
) -> Result<PrimaryPromotionOutcome, KernelError> {
    let reason = normalize_promotion_reason(reason.as_deref())?;
    let (new_device_id, new_ed_secret, new_ed_pub, new_curve_secret, new_curve_pub) =
        new_device_keys()?;
    let issued_at_ms = now_ms.max(1);
    let state = SyncState {
        schema: SYNC_STATE_SCHEMA,
        role: SyncRole::Primary,
        person_id: Some(identity.person_id.clone()),
        root_ed25519: Some(identity.person_public_key.clone()),
        device_id: new_device_id.clone(),
        device_ed25519_secret: new_ed_secret,
        device_ed25519: new_ed_pub.clone(),
        device_curve25519_secret: new_curve_secret,
        device_curve25519: new_curve_pub,
        primary_device_id: Some(new_device_id.clone()),
        epoch: 1,
        authorization: None,
        peers: BTreeMap::new(),
        acks: BTreeMap::new(),
        revoked: Vec::new(),
        revoked_self_at_ms: None,
        protocols: BTreeMap::new(),
        promotion: Some(PrimaryPromotionRecord {
            previous_primary_device_id: None,
            previous_primary_ed25519: None,
            previous_epoch: 0,
            epoch: 1,
            legacy_author_device_id: new_device_id.clone(),
            promoted_at_ms: issued_at_ms,
            reason: reason.clone(),
        }),
    };
    save_state(data_dir, vmk, &state)?;
    Ok(PrimaryPromotionOutcome {
        previous_primary_device_id: None,
        previous_epoch: 0,
        epoch: 1,
        new_primary_device_id: new_device_id,
        new_primary_ed25519: new_ed_pub,
        notified_peers: 0,
        envelopes: Vec::new(),
        reason,
    })
}

/// replica 收到旧 epoch 提升控制信封后校验并收敛到新主设备/新 epoch。
pub(crate) fn apply_primary_promotion_notice(
    data_dir: &Path,
    vmk: &[u8; 32],
    state: &mut SyncState,
    from_peer_device_id: &str,
    notice: &SyncPrimaryPromotionNotice,
    now_ms: u64,
) -> Result<(), KernelError> {
    if state.role == SyncRole::Revoked {
        return Err(sync_err("sync.revoked", "本设备已被撤销同步资格"));
    }
    if state.role != SyncRole::Replica {
        return Err(sync_err(
            "sync.promotion-state",
            "只有已配对 replica 接受主设备提升通知",
        ));
    }
    verify_primary_promotion_notice(notice)?;
    if state.promotion.is_some() {
        return Err(sync_err("sync.promotion-state", "主设备提升已经应用过"));
    }
    if from_peer_device_id != notice.previous_primary_device_id
        || state.primary_device_id.as_deref() != Some(notice.previous_primary_device_id.as_str())
    {
        return Err(sync_err(
            "sync.promotion-state",
            "提升通知不是来自当前主设备",
        ));
    }
    if state.person_id.as_deref() != Some(notice.person_id.as_str())
        || state.root_ed25519.as_deref() != Some(notice.root_ed25519.as_str())
    {
        return Err(sync_err(
            "sync.promotion-state",
            "提升通知与当前柜根身份不一致",
        ));
    }
    let Some(primary_peer) = state.peers.get(&notice.previous_primary_device_id) else {
        return Err(sync_err("sync.promotion-state", "当前名册缺少旧主设备公钥"));
    };
    if primary_peer.ed25519 != notice.previous_primary_ed25519 {
        return Err(sync_err(
            "sync.promotion-state",
            "提升通知旧主设备公钥与名册不一致",
        ));
    }
    if notice.previous_epoch != state.epoch
        || notice.epoch != state.epoch.saturating_add(1)
        || primary_peer.epoch != state.epoch
    {
        return Err(sync_err(
            "sync.promotion-state",
            "提升通知 epoch 与当前状态不连续",
        ));
    }
    if notice.new_primary_device_id == state.device_id
        || state.peers.contains_key(&notice.new_primary_device_id)
        || state
            .revoked
            .iter()
            .any(|record| record.device_id == notice.new_primary_device_id)
    {
        return Err(sync_err(
            "sync.promotion-state",
            "提升通知新主设备身份与当前名册/撤销记录冲突",
        ));
    }
    let old_epoch = state.epoch;
    let new_epoch = notice.epoch;
    let new_peer = SyncPeer {
        device_id: notice.new_primary_device_id.clone(),
        ed25519: notice.new_primary_ed25519.clone(),
        curve25519: notice.new_primary_curve25519.clone(),
        role: "primary".to_string(),
        epoch: new_epoch,
        authorized_at_ms: now_ms.max(1),
        fingerprint: fingerprint_for(
            &notice.new_primary_device_id,
            &notice.new_primary_ed25519,
            &notice.new_primary_curve25519,
        ),
    };
    state.primary_device_id = Some(notice.new_primary_device_id.clone());
    state.epoch = new_epoch;
    state.peers.remove(&notice.previous_primary_device_id);
    state
        .peers
        .insert(notice.new_primary_device_id.clone(), new_peer);
    state.acks.clear();
    state.protocols.clear();
    state.revoked.push(RevokedDeviceRecord {
        device_id: notice.previous_primary_device_id.clone(),
        ed25519: notice.previous_primary_ed25519.clone(),
        epoch: new_epoch,
        revoked_at_ms: now_ms.max(1),
        reason: notice.reason.clone(),
    });
    state.promotion = Some(PrimaryPromotionRecord {
        previous_primary_device_id: Some(notice.previous_primary_device_id.clone()),
        previous_primary_ed25519: Some(notice.previous_primary_ed25519.clone()),
        previous_epoch: old_epoch,
        epoch: new_epoch,
        legacy_author_device_id: notice.previous_primary_device_id.clone(),
        promoted_at_ms: now_ms.max(1),
        reason: notice.reason.clone(),
    });
    save_state(data_dir, vmk, state)?;
    Ok(())
}

pub(crate) fn build_revocation_notice(
    state: &SyncState,
    revoked_peer: &SyncPeer,
    new_epoch: u32,
    reason: Option<String>,
    now_ms: u64,
) -> Result<SyncRevocationNotice, KernelError> {
    if state.role != SyncRole::Primary {
        return Err(sync_err("sync.device", "只有主设备可以签发撤销通知"));
    }
    let person_id = state
        .person_id
        .clone()
        .ok_or_else(|| sync_err("sync.device", "主设备缺少柜根身份"))?;
    let root_ed25519 = state
        .root_ed25519
        .clone()
        .ok_or_else(|| sync_err("sync.device", "主设备缺少柜根公钥"))?;
    let mut notice = SyncRevocationNotice {
        format: SYNC_REVOCATION_FORMAT.to_string(),
        schema_version: SYNC_PROTOCOL_VERSION,
        person_id,
        root_ed25519,
        primary_device_id: state.device_id.clone(),
        primary_ed25519: state.device_ed25519.clone(),
        epoch: new_epoch,
        revoked_device_id: revoked_peer.device_id.clone(),
        revoked_ed25519: revoked_peer.ed25519.clone(),
        revoked_at_ms: now_ms.max(1),
        reason,
        signature: String::new(),
    };
    let ed_secret = ed_secret_from_state(state)?;
    let input = revocation_signing_input(&notice)?;
    notice.signature = ed_secret.sign(input.as_bytes()).to_base64();
    Ok(notice)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncEnvelope {
    pub format: String,
    pub schema_version: u32,
    // 同步信封协议字段（冻结 JSON 键；值见 SYNC_ENVELOPE_TOPIC），转义写法仅为保持 core 边界零领域词。
    #[serde(rename = "chan\u{6e}el")]
    pub stream: String,
    pub kind: String,
    pub envelope_id: String,
    pub from: String,
    pub to: String,
    pub epoch: u32,
    pub issued_at_ms: u64,
    pub nonce: String,
    pub ciphertext: String,
    pub sender_ed25519: String,
    pub signature: String,
}

fn envelope_signing_input(envelope: &SyncEnvelope) -> Result<String, KernelError> {
    Ok(serde_json::to_string(&json!([
        envelope.format,
        envelope.schema_version,
        envelope.stream,
        envelope.kind,
        envelope.envelope_id,
        envelope.from,
        envelope.to,
        envelope.epoch,
        envelope.issued_at_ms,
        envelope.nonce,
        envelope.ciphertext,
        envelope.sender_ed25519,
    ]))?)
}

// ───────────── HTTP 中继协议校验与请求签名（ADR 0090） ─────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayEnvelopeMeta {
    pub from: String,
    pub to: String,
    pub epoch: u32,
    pub envelope_id: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayAdmissionMeta {
    pub from: String,
    pub to: String,
    pub epoch: u32,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "payloadKind", rename_all = "kebab-case")]
pub enum RelayPayloadMeta {
    Envelope(RelayEnvelopeMeta),
    Admission(RelayAdmissionMeta),
}

/// 中继侧载荷校验（不持有密钥、不解密）：仅校验信封/准入包的路由元数据与签名绑定。
pub fn relay_verify_payload(
    bytes: &[u8],
    mailbox_device_id: &str,
    sender_device_id: &str,
    sender_ed25519: &str,
) -> Result<RelayPayloadMeta, KernelError> {
    if !valid_device_id(mailbox_device_id) || !valid_device_id(sender_device_id) {
        return Err(sync_err("sync.relay.envelope", "邮箱或发送设备 id 非法"));
    }
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| sync_err("sync.relay.envelope", "中继载荷不是合法 JSON"))?;
    let format = value
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if format == SYNC_ENVELOPE_FORMAT {
        let envelope: SyncEnvelope = serde_json::from_value(value)
            .map_err(|_| sync_err("sync.relay.envelope", "同步信封形状非法"))?;
        if envelope.schema_version != SYNC_PROTOCOL_VERSION
            || envelope.stream != SYNC_ENVELOPE_TOPIC
            || (envelope.kind != SYNC_ENVELOPE_KIND_EVENT_BATCH
                && envelope.kind != SYNC_ENVELOPE_KIND_CONTROL)
        {
            return Err(sync_err(
                "sync.relay.envelope",
                "同步信封格式或类型不受支持",
            ));
        }
        let envelope_id_ok = envelope
            .envelope_id
            .strip_prefix("senv_")
            .is_some_and(|rest| {
                rest.len() == 32
                    && rest
                        .chars()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            });
        if !envelope_id_ok
            || !valid_device_id(&envelope.from)
            || !valid_device_id(&envelope.to)
            || envelope.epoch == 0
            || envelope.issued_at_ms == 0
        {
            return Err(sync_err("sync.relay.envelope", "同步信封元数据非法"));
        }
        let nonce = hex::decode(&envelope.nonce)
            .map_err(|_| sync_err("sync.relay.envelope", "同步信封 nonce 非法"))?;
        let ciphertext = hex::decode(&envelope.ciphertext)
            .map_err(|_| sync_err("sync.relay.envelope", "同步信封密文非法"))?;
        if nonce.len() != 12 || ciphertext.len() < 16 {
            return Err(sync_err(
                "sync.relay.envelope",
                "同步信封 nonce 或密文长度非法",
            ));
        }
        if envelope.from != sender_device_id
            || envelope.to != mailbox_device_id
            || envelope.sender_ed25519 != sender_ed25519
        {
            return Err(sync_err(
                "sync.relay.envelope",
                "同步信封收发方或签名公钥与认证设备不匹配",
            ));
        }
        let sender_pub = Ed25519PublicKey::from_base64(&envelope.sender_ed25519)
            .map_err(|_| sync_err("sync.relay.envelope", "同步信封发送设备公钥无效"))?;
        let signature = Ed25519Signature::from_base64(&envelope.signature)
            .map_err(|_| sync_err("sync.relay.envelope", "同步信封签名格式无效"))?;
        let input = envelope_signing_input(&envelope)
            .map_err(|_| sync_err("sync.relay.envelope", "同步信封签名输入不可构造"))?;
        sender_pub
            .verify(input.as_bytes(), &signature)
            .map_err(|_| sync_err("sync.relay.envelope", "同步信封发送设备验签失败"))?;
        return Ok(RelayPayloadMeta::Envelope(RelayEnvelopeMeta {
            from: envelope.from,
            to: envelope.to,
            epoch: envelope.epoch,
            envelope_id: envelope.envelope_id,
            kind: envelope.kind,
        }));
    }
    if format == SYNC_ADMISSION_FORMAT {
        let admission: SyncAdmission = serde_json::from_value(value)
            .map_err(|_| sync_err("sync.relay.envelope", "配对准入包形状非法"))?;
        if admission.schema_version != SYNC_PROTOCOL_VERSION {
            return Err(sync_err("sync.relay.envelope", "配对准入包版本不受支持"));
        }
        verify_authorization(&admission.authorization)
            .map_err(|_| sync_err("sync.relay.envelope", "配对准入包柜根验签或身份校验失败"))?;
        let auth = &admission.authorization;
        if auth.primary_device_id != sender_device_id
            || auth.primary_ed25519 != sender_ed25519
            || auth.device_id != mailbox_device_id
        {
            return Err(sync_err(
                "sync.relay.envelope",
                "配对准入包与认证设备或目标邮箱不匹配",
            ));
        }
        let sender_pub = Ed25519PublicKey::from_base64(&auth.primary_ed25519)
            .map_err(|_| sync_err("sync.relay.envelope", "配对准入包主设备公钥无效"))?;
        let signature = Ed25519Signature::from_base64(&admission.sender_signature)
            .map_err(|_| sync_err("sync.relay.envelope", "配对准入包签名格式无效"))?;
        let input = admission_signing_input(&admission)
            .map_err(|_| sync_err("sync.relay.envelope", "配对准入包签名输入不可构造"))?;
        sender_pub
            .verify(input.as_bytes(), &signature)
            .map_err(|_| sync_err("sync.relay.envelope", "配对准入包发送方验签失败"))?;
        return Ok(RelayPayloadMeta::Admission(RelayAdmissionMeta {
            from: auth.primary_device_id.clone(),
            to: auth.device_id.clone(),
            epoch: auth.epoch,
            fingerprint: fingerprint_for(
                &auth.device_id,
                &auth.device_ed25519,
                &auth.device_curve25519,
            ),
        }));
    }
    Err(sync_err(
        "sync.relay.envelope",
        "中继只接受 hivepost-sync 信封或 hivepost-sync-admission 准入包",
    ))
}

/// 中继 HTTP 请求签名输入（ADR 0090）：`["hivepost/sync-relay/v1", METHOD, PATH, deviceId, tsMs, nonce, sha256Hex(body)]`。
pub fn relay_signing_input(
    method: &str,
    path: &str,
    device_id: &str,
    timestamp_ms: u64,
    nonce: &str,
    body_sha256_hex: &str,
) -> Result<String, KernelError> {
    Ok(serde_json::to_string(&json!([
        "hivepost/sync-relay/v1",
        method,
        path,
        device_id,
        timestamp_ms,
        nonce,
        body_sha256_hex,
    ]))?)
}

/// 由 Ed25519 公钥（base64）推导自证设备 id：`dv_ + hex(sha256(pubkey)[..16])`。
pub fn relay_device_id_for_pubkey(ed25519_b64: &str) -> Result<String, KernelError> {
    let pubkey = Ed25519PublicKey::from_base64(ed25519_b64)
        .map_err(|_| sync_err("sync.relay.auth", "设备公钥无效"))?;
    Ok(derive_id(SYNC_DEVICE_ID_PREFIX, pubkey.as_bytes()))
}

fn session_key(shared: &[u8; 32], epoch: u32) -> Result<[u8; 32], KernelError> {
    let mut salt = [0u8; 32];
    salt[28..32].copy_from_slice(&epoch.to_be_bytes());
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut key = [0u8; 32];
    hk.expand(SYNC_SESSION_INFO.as_bytes(), &mut key)
        .map_err(|_| sync_err("sync.envelope.shape", "同步会话密钥派生失败"))?;
    Ok(key)
}

// ───────────── 同步状态（VMK 密封） ─────────────

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SyncRole {
    Primary,
    ReplicaPending,
    Replica,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SyncPeer {
    pub(crate) device_id: String,
    pub(crate) ed25519: String,
    pub(crate) curve25519: String,
    pub(crate) role: String,
    pub(crate) epoch: u32,
    pub(crate) authorized_at_ms: u64,
    pub(crate) fingerprint: String,
}

impl SyncPeer {
    fn view(&self) -> SyncPeerView {
        SyncPeerView {
            device_id: self.device_id.clone(),
            ed25519: self.ed25519.clone(),
            curve25519: self.curve25519.clone(),
            role: self.role.clone(),
            epoch: self.epoch,
            authorized_at_ms: self.authorized_at_ms,
            fingerprint: self.fingerprint.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncPeerView {
    pub device_id: String,
    pub ed25519: String,
    pub curve25519: String,
    pub role: String,
    pub epoch: u32,
    pub authorized_at_ms: u64,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RevokedDeviceRecord {
    pub(crate) device_id: String,
    pub(crate) ed25519: String,
    pub(crate) epoch: u32,
    pub(crate) revoked_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokedDeviceView {
    pub device_id: String,
    pub ed25519: String,
    pub epoch: u32,
    pub revoked_at_ms: u64,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncRevocationNotice {
    pub format: String,
    pub schema_version: u32,
    pub person_id: String,
    pub root_ed25519: String,
    pub primary_device_id: String,
    pub primary_ed25519: String,
    pub epoch: u32,
    pub revoked_device_id: String,
    pub revoked_ed25519: String,
    pub revoked_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncPrimaryPromotionNotice {
    pub format: String,
    pub schema_version: u32,
    pub person_id: String,
    pub root_ed25519: String,
    pub previous_primary_device_id: String,
    pub previous_primary_ed25519: String,
    pub previous_epoch: u32,
    pub new_primary_device_id: String,
    pub new_primary_ed25519: String,
    pub new_primary_curve25519: String,
    pub epoch: u32,
    pub issued_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PrimaryPromotionRecord {
    #[serde(default)]
    pub(crate) previous_primary_device_id: Option<String>,
    #[serde(default)]
    pub(crate) previous_primary_ed25519: Option<String>,
    pub(crate) previous_epoch: u32,
    pub(crate) epoch: u32,
    pub(crate) legacy_author_device_id: String,
    pub(crate) promoted_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncPromotionView {
    pub previous_primary_device_id: Option<String>,
    pub previous_primary_ed25519: Option<String>,
    pub previous_epoch: u32,
    pub epoch: u32,
    pub promoted_at_ms: u64,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NegotiatedProtocol {
    pub(crate) protocol_version: u32,
    pub(crate) capabilities: Vec<String>,
    pub(crate) negotiated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NegotiatedPeerView {
    pub device_id: String,
    pub protocol_version: u32,
    pub capabilities: Vec<String>,
    pub negotiated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncDeviceView {
    pub role: SyncRole,
    pub person_id: Option<String>,
    pub root_ed25519: Option<String>,
    pub device_id: String,
    pub ed25519: String,
    pub curve25519: String,
    pub primary_device_id: Option<String>,
    pub epoch: u32,
    pub paired: bool,
    pub fingerprint: String,
    pub protocol_version: u32,
    pub wire_schema_version: u32,
    pub capabilities: Vec<String>,
    pub negotiated: Vec<NegotiatedPeerView>,
    pub peers: Vec<SyncPeerView>,
    pub revoked_devices: Vec<RevokedDeviceView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub promotion: Option<SyncPromotionView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncApproveResult {
    pub person_id: String,
    pub primary_device_id: String,
    pub device_id: String,
    pub epoch: u32,
    pub fingerprint: String,
    pub peer: SyncPeerView,
    pub admission_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncAcceptResult {
    pub person_id: String,
    pub device_id: String,
    pub primary_device_id: String,
    pub epoch: u32,
    pub fingerprint: String,
    /// 新设备以本地口令重新封装恢复份额后生成的新恢复码，只返回这一次。
    pub recovery_code: String,
    pub paired: bool,
}

impl SyncAcceptResult {
    /// 对外响应投影（HTTP/NAPI/产品壳，ADR 0094）：剔除 `recoveryCode`，沿用 ADR 0092 敏感值不回显口径。
    pub fn public_json(&self) -> Value {
        json!({
            "personId": self.person_id,
            "deviceId": self.device_id,
            "primaryDeviceId": self.primary_device_id,
            "epoch": self.epoch,
            "fingerprint": self.fingerprint,
            "paired": self.paired,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncRevokeResult {
    pub revoked_device_id: String,
    pub epoch: u32,
    pub revoked_at_ms: Option<u64>,
    pub notified_peers: usize,
    pub notified_revoked_device: bool,
    pub already_revoked: bool,
    pub reason: Option<String>,
    /// 本次新写入持久发件箱的通知条目数（含发给被撤销设备自己的通知）。
    pub queued_notifications: usize,
    /// 本次提交后立即投递成功的通知条目数。
    pub delivered_notifications: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncSendReceipt {
    pub envelope_id: String,
    pub to_device_id: String,
    pub event_count: usize,
    pub skipped_by_ack: usize,
    pub bytes: usize,
    pub epoch: u32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncReceiveResult {
    pub from_device_id: String,
    pub imported: usize,
    pub skipped: usize,
    pub envelopes: usize,
    pub controls_applied: usize,
    pub revocations_applied: usize,
    pub protocols_applied: usize,
    pub promotions_applied: usize,
    pub revoked_self: bool,
    pub epoch: u32,
    /// 接收端幂等容忍的重复控制通知数（已应用的同 epoch/旧 epoch 撤销通知），不计入
    /// `controlsApplied`/`revocationsApplied`。
    pub duplicates_skipped: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SyncState {
    pub(crate) schema: u32,
    pub(crate) role: SyncRole,
    pub(crate) person_id: Option<String>,
    pub(crate) root_ed25519: Option<String>,
    pub(crate) device_id: String,
    pub(crate) device_ed25519_secret: String,
    pub(crate) device_ed25519: String,
    pub(crate) device_curve25519_secret: String,
    pub(crate) device_curve25519: String,
    pub(crate) primary_device_id: Option<String>,
    pub(crate) epoch: u32,
    pub(crate) authorization: Option<SyncDeviceAuthorization>,
    pub(crate) peers: BTreeMap<String, SyncPeer>,
    #[serde(default)]
    pub(crate) acks: BTreeMap<String, BTreeMap<String, u64>>,
    #[serde(default)]
    pub(crate) revoked: Vec<RevokedDeviceRecord>,
    #[serde(default)]
    pub(crate) revoked_self_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) protocols: BTreeMap<String, NegotiatedProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) promotion: Option<PrimaryPromotionRecord>,
}

impl SyncState {
    /// 旧事实（无 `_sync`）的默认归属设备：提升后沿用旧主设备 id，避免重发/重复导入。
    pub(crate) fn authoring_device_id(&self) -> &str {
        self.promotion
            .as_ref()
            .map(|record| record.legacy_author_device_id.as_str())
            .unwrap_or(self.device_id.as_str())
    }

    pub(crate) fn is_paired(&self) -> bool {
        match self.role {
            SyncRole::Primary => {
                self.person_id.is_some()
                    && self.root_ed25519.is_some()
                    && self.primary_device_id.is_some()
            }
            SyncRole::Replica => {
                self.person_id.is_some()
                    && self.primary_device_id.is_some()
                    && self.authorization.is_some()
            }
            SyncRole::ReplicaPending | SyncRole::Revoked => false,
        }
    }

    fn view(&self) -> SyncDeviceView {
        SyncDeviceView {
            role: self.role,
            person_id: self.person_id.clone(),
            root_ed25519: self.root_ed25519.clone(),
            device_id: self.device_id.clone(),
            ed25519: self.device_ed25519.clone(),
            curve25519: self.device_curve25519.clone(),
            primary_device_id: self.primary_device_id.clone(),
            epoch: self.epoch,
            paired: self.is_paired(),
            fingerprint: fingerprint_for(
                &self.device_id,
                &self.device_ed25519,
                &self.device_curve25519,
            ),
            protocol_version: SYNC_PROTOCOL_HANDSHAKE_VERSION,
            wire_schema_version: SYNC_PROTOCOL_VERSION,
            capabilities: SYNC_PROTOCOL_CAPABILITIES
                .iter()
                .map(|item| item.to_string())
                .collect(),
            negotiated: self
                .protocols
                .iter()
                .map(|(device_id, record)| NegotiatedPeerView {
                    device_id: device_id.clone(),
                    protocol_version: record.protocol_version,
                    capabilities: record.capabilities.clone(),
                    negotiated_at_ms: record.negotiated_at_ms,
                })
                .collect(),
            peers: self.peers.values().map(SyncPeer::view).collect(),
            revoked_devices: self
                .revoked
                .iter()
                .map(|record| RevokedDeviceView {
                    device_id: record.device_id.clone(),
                    ed25519: record.ed25519.clone(),
                    epoch: record.epoch,
                    revoked_at_ms: record.revoked_at_ms,
                    reason: record.reason.clone(),
                })
                .collect(),
            promotion: self.promotion.as_ref().map(|record| SyncPromotionView {
                previous_primary_device_id: record.previous_primary_device_id.clone(),
                previous_primary_ed25519: record.previous_primary_ed25519.clone(),
                previous_epoch: record.previous_epoch,
                epoch: record.epoch,
                promoted_at_ms: record.promoted_at_ms,
                reason: record.reason.clone(),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealedSyncState {
    format: String,
    schema: u32,
    nonce: String,
    ciphertext: String,
}

fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join("sync").join("state.sealed.json")
}

fn sync_state_key(vmk: &[u8; 32]) -> Result<[u8; 32], KernelError> {
    let hk = Hkdf::<Sha256>::new(Some(b"hivepost-sync-state-v1"), vmk);
    let mut out = [0u8; 32];
    hk.expand(b"sync-state", &mut out)
        .map_err(|_| sync_err("sync.state", "同步状态密钥派生失败"))?;
    Ok(out)
}

pub(crate) fn save_state(
    data_dir: &Path,
    vmk: &[u8; 32],
    state: &SyncState,
) -> Result<(), KernelError> {
    let path = state_path(data_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let plaintext = serde_json::to_vec(state)?;
    let key = sync_state_key(vmk)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| sync_err("sync.state", "同步状态加密初始化失败"))?;
    let nonce = random_bytes::<12>();
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext.as_ref())
        .map_err(|_| sync_err("sync.state", "同步状态密封失败"))?;
    let sealed = SealedSyncState {
        format: SYNC_STATE_FORMAT.to_string(),
        schema: SYNC_STATE_SCHEMA,
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ciphertext),
    };
    vault::write_json_atomic(&path, &sealed)?;
    Ok(())
}

pub(crate) fn load_state(
    data_dir: &Path,
    vmk: &[u8; 32],
) -> Result<Option<SyncState>, KernelError> {
    let path = state_path(data_dir);
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path)?;
    let sealed: SealedSyncState =
        serde_json::from_str(&raw).map_err(|_| sync_err("sync.state", "同步状态文件损坏"))?;
    if sealed.format != SYNC_STATE_FORMAT || sealed.schema != SYNC_STATE_SCHEMA {
        return Err(sync_err("sync.state", "同步状态格式或版本不受支持"));
    }
    let nonce =
        hex::decode(&sealed.nonce).map_err(|_| sync_err("sync.state", "同步状态 nonce 非法"))?;
    if nonce.len() != 12 {
        return Err(sync_err("sync.state", "同步状态 nonce 长度非法"));
    }
    let ciphertext =
        hex::decode(&sealed.ciphertext).map_err(|_| sync_err("sync.state", "同步状态密文非法"))?;
    let key = sync_state_key(vmk)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| sync_err("sync.state", "同步状态解密初始化失败"))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
        .map_err(|_| sync_err("sync.state", "同步状态解封失败（密钥不匹配或密文被改动）"))?;
    let state: SyncState = serde_json::from_slice(&plaintext)
        .map_err(|_| sync_err("sync.state", "同步状态内容损坏"))?;
    if state.schema != SYNC_STATE_SCHEMA {
        return Err(sync_err("sync.state", "同步状态 schema 不受支持"));
    }
    Ok(Some(state))
}

pub(crate) fn load_state_required(
    data_dir: &Path,
    vmk: &[u8; 32],
) -> Result<SyncState, KernelError> {
    load_state(data_dir, vmk)?.ok_or_else(|| sync_err("sync.state", "同步尚未初始化"))
}

fn new_device_keys() -> Result<(String, String, String, String, String), KernelError> {
    let ed_secret = Ed25519SecretKey::new();
    let ed_pub = ed_secret.public_key();
    let device_id = derive_id(SYNC_DEVICE_ID_PREFIX, ed_pub.as_bytes());
    let ed_pub_b64 = ed_pub.to_base64();
    let curve_secret = Curve25519SecretKey::new();
    let curve_pub_b64 = Curve25519PublicKey::from(&curve_secret).to_base64();
    Ok((
        device_id,
        ed_secret.to_base64(),
        ed_pub_b64,
        hex::encode(curve_secret.to_bytes().as_ref()),
        curve_pub_b64,
    ))
}

pub(crate) fn init_primary(
    data_dir: &Path,
    vmk: &[u8; 32],
    identity: &IdentityView,
    now_ms: u64,
) -> Result<(SyncDeviceView, bool), KernelError> {
    if let Some(state) = load_state(data_dir, vmk)? {
        if state.role != SyncRole::Primary
            || state.person_id.as_deref() != Some(identity.person_id.as_str())
        {
            return Err(sync_err("sync.device", "本设备已有其他同步身份"));
        }
        return Ok((state.view(), false));
    }
    let (device_id, ed_secret, ed_pub, curve_secret, curve_pub) = new_device_keys()?;
    let state = SyncState {
        schema: SYNC_STATE_SCHEMA,
        role: SyncRole::Primary,
        person_id: Some(identity.person_id.clone()),
        root_ed25519: Some(identity.person_public_key.clone()),
        device_id: device_id.clone(),
        device_ed25519_secret: ed_secret,
        device_ed25519: ed_pub,
        device_curve25519_secret: curve_secret,
        device_curve25519: curve_pub,
        primary_device_id: Some(device_id),
        epoch: 1,
        authorization: None,
        peers: BTreeMap::new(),
        acks: BTreeMap::new(),
        revoked: Vec::new(),
        revoked_self_at_ms: None,
        protocols: BTreeMap::new(),
        promotion: None,
    };
    let _ = now_ms;
    save_state(data_dir, vmk, &state)?;
    Ok((state.view(), true))
}

pub(crate) fn begin_replica(
    data_dir: &Path,
    vmk: &[u8; 32],
    now_ms: u64,
) -> Result<(SyncDeviceView, SyncEnrollment, bool), KernelError> {
    if let Some(state) = load_state(data_dir, vmk)? {
        if state.role != SyncRole::ReplicaPending {
            return Err(sync_err("sync.device", "本设备已配对或已是主设备"));
        }
        let enrollment = build_enrollment(&state, now_ms)?;
        return Ok((state.view(), enrollment, false));
    }
    let (device_id, ed_secret, ed_pub, curve_secret, curve_pub) = new_device_keys()?;
    let state = SyncState {
        schema: SYNC_STATE_SCHEMA,
        role: SyncRole::ReplicaPending,
        person_id: None,
        root_ed25519: None,
        device_id,
        device_ed25519_secret: ed_secret,
        device_ed25519: ed_pub,
        device_curve25519_secret: curve_secret,
        device_curve25519: curve_pub,
        primary_device_id: None,
        epoch: 0,
        authorization: None,
        peers: BTreeMap::new(),
        acks: BTreeMap::new(),
        revoked: Vec::new(),
        revoked_self_at_ms: None,
        protocols: BTreeMap::new(),
        promotion: None,
    };
    save_state(data_dir, vmk, &state)?;
    let enrollment = build_enrollment(&state, now_ms)?;
    Ok((state.view(), enrollment, true))
}

pub(crate) fn unsigned_authorization(
    state: &SyncState,
    enrollment: &SyncEnrollment,
    now_ms: u64,
) -> Result<SyncDeviceAuthorization, KernelError> {
    if state.role != SyncRole::Primary {
        return Err(sync_err("sync.device", "只有主设备可以批准新设备"));
    }
    verify_enrollment(enrollment)?;
    if enrollment.device_id == state.device_id {
        return Err(sync_err("sync.enrollment", "不能批准当前设备自己"));
    }
    let person_id = state
        .person_id
        .clone()
        .ok_or_else(|| sync_err("sync.device", "主设备缺少柜根身份"))?;
    let root_ed25519 = state
        .root_ed25519
        .clone()
        .ok_or_else(|| sync_err("sync.device", "主设备缺少柜根公钥"))?;
    Ok(SyncDeviceAuthorization {
        format: SYNC_AUTH_FORMAT.to_string(),
        schema_version: SYNC_PROTOCOL_VERSION,
        person_id,
        root_ed25519,
        primary_device_id: state.device_id.clone(),
        primary_ed25519: state.device_ed25519.clone(),
        primary_curve25519: state.device_curve25519.clone(),
        device_id: enrollment.device_id.clone(),
        device_ed25519: enrollment.ed25519.clone(),
        device_curve25519: enrollment.curve25519.clone(),
        epoch: state.epoch,
        issued_at_ms: now_ms.max(1),
        signature: String::new(),
    })
}

pub(crate) fn finalize_approval(
    data_dir: &Path,
    vmk: &[u8; 32],
    state: &mut SyncState,
    auth: &SyncDeviceAuthorization,
    enrollment: &SyncEnrollment,
    now_ms: u64,
) -> Result<(SyncAdmission, SyncPeerView), KernelError> {
    verify_authorization(auth)?;
    verify_enrollment(enrollment)?;
    if state.role != SyncRole::Primary
        || auth.person_id != state.person_id.clone().unwrap_or_default()
        || auth.primary_device_id != state.device_id
        || auth.primary_ed25519 != state.device_ed25519
        || auth.primary_curve25519 != state.device_curve25519
        || auth.device_id != enrollment.device_id
        || auth.device_ed25519 != enrollment.ed25519
        || auth.device_curve25519 != enrollment.curve25519
        || auth.epoch != state.epoch
    {
        return Err(sync_err(
            "sync.admission",
            "设备授权书与当前设备/注册材料不一致",
        ));
    }
    if state.peers.contains_key(&enrollment.device_id) {
        return Err(KernelError::Conflict("该设备已经获得授权".into()));
    }
    if state
        .revoked
        .iter()
        .any(|record| record.device_id == enrollment.device_id)
    {
        return Err(sync_err(
            "sync.device",
            "已撤销设备不能重新批准，请使用新的设备注册",
        ));
    }
    let curve_secret = curve_secret_from_state(state)?;
    let vmk_wrap = wrap_vmk(vmk, &curve_secret, &enrollment.curve25519)?;
    let mut admission = SyncAdmission {
        format: SYNC_ADMISSION_FORMAT.to_string(),
        schema_version: SYNC_PROTOCOL_VERSION,
        authorization: auth.clone(),
        vmk_wrap,
        sender_signature: String::new(),
    };
    let ed_secret = ed_secret_from_state(state)?;
    let input = admission_signing_input(&admission)?;
    admission.sender_signature = ed_secret.sign(input.as_bytes()).to_base64();
    let peer = SyncPeer {
        device_id: enrollment.device_id.clone(),
        ed25519: enrollment.ed25519.clone(),
        curve25519: enrollment.curve25519.clone(),
        role: "replica".to_string(),
        epoch: state.epoch,
        authorized_at_ms: now_ms.max(1),
        fingerprint: enrollment.fingerprint.clone(),
    };
    let peer_view = peer.view();
    state.acks.remove(&enrollment.device_id);
    state.peers.insert(enrollment.device_id.clone(), peer);
    save_state(data_dir, vmk, state)?;
    Ok((admission, peer_view))
}

fn directory_has_files(dir: &Path) -> Result<bool, KernelError> {
    if !dir.exists() {
        return Ok(false);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            return Ok(true);
        }
        if ft.is_dir() {
            if directory_has_files(&entry.path())? {
                return Ok(true);
            }
        } else if ft.is_file() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn ensure_fresh_for_adoption(
    data_dir: &Path,
    domains: &[Arc<dyn BackupDomain>],
) -> Result<(), KernelError> {
    if directory_has_files(&data_dir.join("vault"))? {
        return Err(sync_err(
            "sync.device-not-fresh",
            "新设备加入只支持空柜：检测到已有用户数据（vault）",
        ));
    }
    if domains.iter().any(|domain| domain.has_data_dir(data_dir)) {
        return Err(sync_err(
            "sync.device-not-fresh",
            "新设备加入只支持空柜：检测到已有产品域数据",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn accept_admission(
    data_dir: &Path,
    state: &mut SyncState,
    admission: &SyncAdmission,
    password: &str,
    host_cloud_key: Option<&[u8; 32]>,
    now_ms: u64,
    domains: &[Arc<dyn BackupDomain>],
) -> Result<SyncAcceptResult, KernelError> {
    if state.role != SyncRole::ReplicaPending {
        return Err(sync_err("sync.device", "当前设备不是在等待准入的新设备"));
    }
    verify_admission_for(
        admission,
        &state.device_id,
        &state.device_ed25519,
        &state.device_curve25519,
    )?;
    let curve_secret = curve_secret_from_state(state)?;
    let vmk_new = unwrap_vmk(
        &admission.vmk_wrap,
        &curve_secret,
        &admission.authorization.primary_curve25519,
    )?;
    ensure_fresh_for_adoption(data_dir, domains)?;
    let creation = vault::create_vault_with_vmk(
        &vmk_new,
        password,
        Argon2idParams::default(),
        host_cloud_key,
    )?;
    vault::write_json_atomic(&data_dir.join("vault.json"), &creation.vault)?;
    vault::write_json_atomic(&data_dir.join("escrow.json"), &creation.escrow)?;

    let auth = admission.authorization.clone();
    state.role = SyncRole::Replica;
    state.person_id = Some(auth.person_id.clone());
    state.root_ed25519 = Some(auth.root_ed25519.clone());
    state.primary_device_id = Some(auth.primary_device_id.clone());
    state.epoch = auth.epoch;
    state.peers.clear();
    state.acks.clear();
    state.protocols.clear();
    state.promotion = None;
    state.revoked_self_at_ms = None;
    state.peers.insert(
        auth.primary_device_id.clone(),
        SyncPeer {
            device_id: auth.primary_device_id.clone(),
            ed25519: auth.primary_ed25519.clone(),
            curve25519: auth.primary_curve25519.clone(),
            role: "primary".to_string(),
            epoch: auth.epoch,
            authorized_at_ms: now_ms.max(1),
            fingerprint: fingerprint_for(
                &auth.primary_device_id,
                &auth.primary_ed25519,
                &auth.primary_curve25519,
            ),
        },
    );
    state.authorization = Some(auth);
    save_state(data_dir, &vmk_new, state)?;
    let fingerprint = fingerprint_for(
        &state.device_id,
        &state.device_ed25519,
        &state.device_curve25519,
    );
    Ok(SyncAcceptResult {
        person_id: state.person_id.clone().unwrap_or_default(),
        device_id: state.device_id.clone(),
        primary_device_id: state.primary_device_id.clone().unwrap_or_default(),
        epoch: state.epoch,
        fingerprint,
        recovery_code: creation.recovery_code,
        paired: state.is_paired(),
    })
}

pub(crate) fn peer_required<'a>(
    state: &'a SyncState,
    peer_device_id: &str,
) -> Result<&'a SyncPeer, KernelError> {
    state
        .peers
        .get(peer_device_id)
        .ok_or_else(|| sync_err("sync.device", format!("未授权的对等设备：{peer_device_id}")))
}

// ───────────── 同步事件与信封 ─────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncEvent {
    pub event_id: String,
    pub source_device_id: String,
    pub author_seq: u64,
    pub vclock: BTreeMap<String, u64>,
    pub kind: String,
    pub time_ms: u64,
    pub actor: String,
    pub payload: Value,
}

impl SyncEvent {
    pub fn validate(&self) -> Result<(), KernelError> {
        clean_text(&self.event_id, "eventId", 160)
            .map_err(|e| sync_err("sync.event", e.to_string()))?;
        if !valid_device_id(&self.source_device_id) {
            return Err(sync_err("sync.event", "sourceDeviceId 非法"));
        }
        if self.author_seq == 0 || self.time_ms == 0 {
            return Err(sync_err("sync.event", "authorSeq 与 timeMs 必须大于 0"));
        }
        if self.event_id != format!("ev-{}-{}", self.source_device_id, self.author_seq) {
            return Err(sync_err(
                "sync.event",
                "eventId 必须等于 ev-<sourceDeviceId>-<authorSeq>",
            ));
        }
        clean_text(&self.kind, "kind", 96).map_err(|e| sync_err("sync.event", e.to_string()))?;
        clean_text(&self.actor, "actor", 128).map_err(|e| sync_err("sync.event", e.to_string()))?;
        if self.vclock.len() > 64 {
            return Err(sync_err("sync.event", "vclock 条目过多"));
        }
        for (device_id, seq) in &self.vclock {
            if !valid_device_id(device_id) || *seq == 0 {
                return Err(sync_err("sync.event", "vclock 含非法设备或序号"));
            }
        }
        let object = self
            .payload
            .as_object()
            .ok_or_else(|| sync_err("sync.event", "事件 payload 必须是对象"))?;
        if object.contains_key("_sync") {
            return Err(sync_err(
                "sync.event",
                "事件 payload 不得携带 _sync 保留字段",
            ));
        }
        Ok(())
    }
}

/// 从本地事实日志合成同步事件：已有 `_sync` 元数据直接提取；旧事实按本机设备
/// 历史事件合成 `ev-<device>-<seq>`（vclock 为空，按 ADR 0010 排在所有事件之前）。
pub(crate) fn synthesize_events(
    facts: &[Fact],
    local_device_id: &str,
) -> Result<Vec<SyncEvent>, KernelError> {
    let mut out = Vec::with_capacity(facts.len());
    for fact in facts {
        let sync_meta = fact.payload.get("_sync").and_then(Value::as_object);
        let event = if let Some(meta) = sync_meta {
            let event_id = meta
                .get("eventId")
                .and_then(Value::as_str)
                .ok_or_else(|| sync_err("sync.event", "本地事实 _sync 缺 eventId"))?
                .to_string();
            let source_device_id = meta
                .get("sourceDeviceId")
                .and_then(Value::as_str)
                .ok_or_else(|| sync_err("sync.event", "本地事实 _sync 缺 sourceDeviceId"))?
                .to_string();
            let author_seq = meta
                .get("authorSeq")
                .and_then(Value::as_u64)
                .ok_or_else(|| sync_err("sync.event", "本地事实 _sync 缺 authorSeq"))?;
            let mut vclock = BTreeMap::new();
            if let Some(vc) = meta.get("vclock").and_then(Value::as_object) {
                for (device, seq) in vc {
                    if let Some(seq) = seq.as_u64() {
                        vclock.insert(device.clone(), seq);
                    }
                }
            }
            let mut payload = fact.payload.clone();
            if let Some(obj) = payload.as_object_mut() {
                obj.remove("_sync");
            }
            SyncEvent {
                event_id,
                source_device_id,
                author_seq,
                vclock,
                kind: fact.kind.clone(),
                time_ms: fact.time_ms,
                actor: fact.actor.clone(),
                payload,
            }
        } else {
            SyncEvent {
                event_id: format!("ev-{local_device_id}-{}", fact.seq),
                source_device_id: local_device_id.to_string(),
                author_seq: fact.seq,
                vclock: BTreeMap::new(),
                kind: fact.kind.clone(),
                time_ms: fact.time_ms,
                actor: fact.actor.clone(),
                payload: fact.payload.clone(),
            }
        };
        event.validate()?;
        out.push(event);
    }
    Ok(out)
}

pub(crate) fn seen_event_ids(facts: &[Fact], local_device_id: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    for fact in facts {
        if let Some(event_id) = fact
            .payload
            .get("_sync")
            .and_then(|meta| meta.get("eventId"))
            .and_then(Value::as_str)
        {
            seen.insert(event_id.to_string());
        } else {
            seen.insert(format!("ev-{local_device_id}-{}", fact.seq));
        }
    }
    seen
}

pub(crate) fn remote_payload(event: &SyncEvent) -> Result<Value, KernelError> {
    event.validate()?;
    let mut payload = event.payload.clone();
    let object = payload
        .as_object_mut()
        .ok_or_else(|| sync_err("sync.event", "事件 payload 必须是对象"))?;
    object.insert(
        "_sync".to_string(),
        json!({
            "eventId": event.event_id,
            "sourceDeviceId": event.source_device_id,
            "authorSeq": event.author_seq,
            "vclock": event.vclock,
            "imported": true,
        }),
    );
    Ok(payload)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EventBatchPayload {
    events: Vec<SyncEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ControlPayload {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ack: Option<BTreeMap<String, u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notice: Option<SyncRevocationNotice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protocol_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capabilities: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    promotion: Option<SyncPrimaryPromotionNotice>,
}

#[derive(Debug)]
pub(crate) enum OpenedSyncEnvelope {
    Batch(Vec<SyncEvent>),
    Ack(BTreeMap<String, u64>),
    Revocation(Box<SyncRevocationNotice>),
    Hello {
        protocol_version: u32,
        capabilities: Vec<String>,
    },
    Promotion(Box<SyncPrimaryPromotionNotice>),
}

/// `hello` 形状校验（发送端与接收端共用）：缺字段/空列表/重复/非法标识 → `sync.control`。
fn validate_hello_shape(
    protocol_version: Option<u32>,
    capabilities: Option<&[String]>,
) -> Result<(u32, Vec<String>), KernelError> {
    let version = protocol_version
        .ok_or_else(|| sync_err("sync.control", "hello 控制信封缺少 protocolVersion"))?;
    let caps =
        capabilities.ok_or_else(|| sync_err("sync.control", "hello 控制信封缺少 capabilities"))?;
    if caps.is_empty() || caps.len() > MAX_HELLO_CAPABILITIES {
        return Err(sync_err("sync.control", "hello 能力列表为空或条目过多"));
    }
    let mut seen = BTreeSet::new();
    for cap in caps {
        let shape_ok = !cap.is_empty()
            && cap.len() <= MAX_HELLO_CAPABILITY_CHARS
            && cap
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !shape_ok {
            return Err(sync_err("sync.control", "hello 能力标识非法"));
        }
        if !seen.insert(cap.as_str()) {
            return Err(sync_err("sync.control", "hello 能力标识重复"));
        }
    }
    Ok((version, caps.to_vec()))
}

/// 接收端策略校验：版本必须为当前握手版本（拒绝降级/未知），能力必须全部已知。
fn validate_hello(
    protocol_version: Option<u32>,
    capabilities: Option<&[String]>,
) -> Result<(u32, Vec<String>), KernelError> {
    let (version, caps) = validate_hello_shape(protocol_version, capabilities)?;
    if version != SYNC_PROTOCOL_HANDSHAKE_VERSION {
        return Err(sync_err(
            "sync.protocol",
            "同步协议握手版本不受支持（拒绝降级或未知版本）",
        ));
    }
    for cap in &caps {
        if !SYNC_PROTOCOL_CAPABILITIES.contains(&cap.as_str()) {
            return Err(sync_err(
                "sync.protocol",
                format!("未知的同步协议能力：{cap}"),
            ));
        }
    }
    Ok((version, caps))
}

/// 记录对端协议握手结果；返回是否发生变化（需持久化）。
pub(crate) fn apply_hello(
    state: &mut SyncState,
    peer_device_id: &str,
    protocol_version: u32,
    capabilities: Vec<String>,
    now_ms: u64,
) -> bool {
    let changed = match state.protocols.get(peer_device_id) {
        Some(existing) => {
            existing.protocol_version != protocol_version || existing.capabilities != capabilities
        }
        None => true,
    };
    if changed {
        state.protocols.insert(
            peer_device_id.to_string(),
            NegotiatedProtocol {
                protocol_version,
                capabilities,
                negotiated_at_ms: now_ms.max(1),
            },
        );
    }
    changed
}

fn seal_sync_envelope(
    state: &SyncState,
    peer_device_id: &str,
    kind: &str,
    envelope_epoch: u32,
    plaintext: &[u8],
    now_ms: u64,
) -> Result<(SyncEnvelope, Vec<u8>), KernelError> {
    if !state.is_paired() {
        return Err(sync_err("sync.state", "同步设备尚未配对"));
    }
    if kind != SYNC_ENVELOPE_KIND_EVENT_BATCH && kind != SYNC_ENVELOPE_KIND_CONTROL {
        return Err(sync_err("sync.envelope.shape", "同步信封类型不受支持"));
    }
    let peer = peer_required(state, peer_device_id)?;
    if peer.epoch != envelope_epoch || state.epoch != envelope_epoch {
        return Err(sync_err(
            "sync.envelope.epoch",
            "对等设备 epoch 与当前设备不一致",
        ));
    }
    let curve_secret = curve_secret_from_state(state)?;
    let shared = ecdh_shared(&curve_secret, &peer.curve25519)?;
    let key = session_key(&shared, envelope_epoch)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| sync_err("sync.envelope.shape", "同步会话加密初始化失败"))?;
    let nonce = random_bytes::<12>();
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .map_err(|_| sync_err("sync.envelope.shape", "同步批次加密失败"))?;
    let mut envelope = SyncEnvelope {
        format: SYNC_ENVELOPE_FORMAT.to_string(),
        schema_version: SYNC_PROTOCOL_VERSION,
        stream: SYNC_ENVELOPE_TOPIC.to_string(),
        kind: kind.to_string(),
        envelope_id: format!("senv_{}", hex::encode(random_bytes::<16>())),
        from: state.device_id.clone(),
        to: peer.device_id.clone(),
        epoch: envelope_epoch,
        issued_at_ms: now_ms.max(1),
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ciphertext),
        sender_ed25519: state.device_ed25519.clone(),
        signature: String::new(),
    };
    let ed_secret = ed_secret_from_state(state)?;
    let input = envelope_signing_input(&envelope)?;
    envelope.signature = ed_secret.sign(input.as_bytes()).to_base64();
    let bytes = serde_json::to_vec(&envelope)?;
    Ok((envelope, bytes))
}

pub(crate) fn sign_batch_envelope(
    state: &SyncState,
    peer_device_id: &str,
    events: &[SyncEvent],
    now_ms: u64,
) -> Result<(SyncEnvelope, Vec<u8>), KernelError> {
    for event in events {
        event.validate()?;
    }
    let plain = serde_json::to_vec(&EventBatchPayload {
        events: events.to_vec(),
    })?;
    seal_sync_envelope(
        state,
        peer_device_id,
        SYNC_ENVELOPE_KIND_EVENT_BATCH,
        state.epoch,
        &plain,
        now_ms,
    )
}

pub(crate) fn sign_ack_envelope(
    state: &SyncState,
    peer_device_id: &str,
    ack: &BTreeMap<String, u64>,
    now_ms: u64,
) -> Result<(SyncEnvelope, Vec<u8>), KernelError> {
    let payload = ControlPayload {
        kind: SYNC_CONTROL_TYPE_ACK.to_string(),
        ack: Some(ack.clone()),
        notice: None,
        protocol_version: None,
        capabilities: None,
        promotion: None,
    };
    let plain = serde_json::to_vec(&payload)?;
    seal_sync_envelope(
        state,
        peer_device_id,
        SYNC_ENVELOPE_KIND_CONTROL,
        state.epoch,
        &plain,
        now_ms,
    )
}

pub(crate) fn sign_hello_envelope(
    state: &SyncState,
    peer_device_id: &str,
    protocol_version: u32,
    capabilities: &[String],
    now_ms: u64,
) -> Result<(SyncEnvelope, Vec<u8>), KernelError> {
    let (protocol_version, capabilities) =
        validate_hello_shape(Some(protocol_version), Some(capabilities))?;
    let payload = ControlPayload {
        kind: SYNC_CONTROL_TYPE_HELLO.to_string(),
        ack: None,
        notice: None,
        protocol_version: Some(protocol_version),
        capabilities: Some(capabilities),
        promotion: None,
    };
    let plain = serde_json::to_vec(&payload)?;
    seal_sync_envelope(
        state,
        peer_device_id,
        SYNC_ENVELOPE_KIND_CONTROL,
        state.epoch,
        &plain,
        now_ms,
    )
}

pub(crate) fn sign_revocation_envelope(
    state: &SyncState,
    peer_device_id: &str,
    envelope_epoch: u32,
    notice: &SyncRevocationNotice,
    now_ms: u64,
) -> Result<(SyncEnvelope, Vec<u8>), KernelError> {
    let payload = ControlPayload {
        kind: SYNC_CONTROL_TYPE_REVOCATION.to_string(),
        ack: None,
        notice: Some(notice.clone()),
        protocol_version: None,
        capabilities: None,
        promotion: None,
    };
    let plain = serde_json::to_vec(&payload)?;
    seal_sync_envelope(
        state,
        peer_device_id,
        SYNC_ENVELOPE_KIND_CONTROL,
        envelope_epoch,
        &plain,
        now_ms,
    )
}

pub(crate) fn sign_promotion_envelope(
    state: &SyncState,
    peer_device_id: &str,
    envelope_epoch: u32,
    notice: &SyncPrimaryPromotionNotice,
    now_ms: u64,
) -> Result<(SyncEnvelope, Vec<u8>), KernelError> {
    let payload = ControlPayload {
        kind: SYNC_CONTROL_TYPE_PROMOTION.to_string(),
        ack: None,
        notice: None,
        protocol_version: None,
        capabilities: None,
        promotion: Some(notice.clone()),
    };
    let plain = serde_json::to_vec(&payload)?;
    seal_sync_envelope(
        state,
        peer_device_id,
        SYNC_ENVELOPE_KIND_CONTROL,
        envelope_epoch,
        &plain,
        now_ms,
    )
}

pub(crate) fn open_sync_envelope(
    state: &SyncState,
    from_peer_device_id: &str,
    envelope_bytes: &[u8],
) -> Result<OpenedSyncEnvelope, KernelError> {
    if !state.is_paired() {
        return Err(sync_err("sync.state", "同步设备尚未配对"));
    }
    let peer = peer_required(state, from_peer_device_id)?;
    let envelope: SyncEnvelope = serde_json::from_slice(envelope_bytes)
        .map_err(|_| sync_err("sync.envelope.shape", "同步信封不是合法 JSON"))?;
    if envelope.format != SYNC_ENVELOPE_FORMAT
        || envelope.schema_version != SYNC_PROTOCOL_VERSION
        || envelope.stream != SYNC_ENVELOPE_TOPIC
        || (envelope.kind != SYNC_ENVELOPE_KIND_EVENT_BATCH
            && envelope.kind != SYNC_ENVELOPE_KIND_CONTROL)
    {
        return Err(sync_err(
            "sync.envelope.shape",
            "同步信封格式或类型不受支持",
        ));
    }
    if envelope.from != peer.device_id || envelope.to != state.device_id {
        return Err(sync_err("sync.envelope.shape", "同步信封收发方不匹配"));
    }
    if envelope.epoch != state.epoch || envelope.epoch != peer.epoch {
        return Err(sync_err(
            "sync.envelope.epoch",
            "同步信封 epoch 过期或不匹配",
        ));
    }
    if envelope.sender_ed25519 != peer.ed25519 {
        return Err(sync_err(
            "sync.envelope.signature",
            "同步信封发送设备公钥不匹配",
        ));
    }
    let sender_pub = Ed25519PublicKey::from_base64(&envelope.sender_ed25519)
        .map_err(|_| sync_err("sync.envelope.signature", "发送设备公钥无效"))?;
    let signature = Ed25519Signature::from_base64(&envelope.signature)
        .map_err(|_| sync_err("sync.envelope.signature", "同步信封签名格式无效"))?;
    let input = envelope_signing_input(&envelope)?;
    sender_pub
        .verify(input.as_bytes(), &signature)
        .map_err(|_| sync_err("sync.envelope.signature", "同步信封验签失败"))?;
    let nonce = hex::decode(&envelope.nonce)
        .map_err(|_| sync_err("sync.envelope.shape", "同步信封 nonce 非法"))?;
    if nonce.len() != 12 {
        return Err(sync_err("sync.envelope.shape", "同步信封 nonce 长度非法"));
    }
    let ciphertext = hex::decode(&envelope.ciphertext)
        .map_err(|_| sync_err("sync.envelope.shape", "同步信封密文非法"))?;
    let curve_secret = curve_secret_from_state(state)?;
    let shared = ecdh_shared(&curve_secret, &peer.curve25519)?;
    let key = session_key(&shared, envelope.epoch)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| sync_err("sync.envelope.shape", "同步会话解密初始化失败"))?;
    let plain = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
        .map_err(|_| sync_err("sync.envelope.decrypt", "同步信封解密失败"))?;
    if envelope.kind == SYNC_ENVELOPE_KIND_EVENT_BATCH {
        let batch: EventBatchPayload = serde_json::from_slice(&plain)
            .map_err(|_| sync_err("sync.envelope.shape", "同步批次内容非法"))?;
        for event in &batch.events {
            event.validate()?;
        }
        return Ok(OpenedSyncEnvelope::Batch(batch.events));
    }
    let control: ControlPayload = serde_json::from_slice(&plain)
        .map_err(|_| sync_err("sync.control", "同步控制载荷形状非法"))?;
    match control.kind.as_str() {
        SYNC_CONTROL_TYPE_ACK => {
            let Some(ack) = control.ack else {
                return Err(sync_err("sync.control", "ack 控制信封缺少 ack 水位"));
            };
            if control.notice.is_some()
                || control.protocol_version.is_some()
                || control.capabilities.is_some()
                || control.promotion.is_some()
            {
                return Err(sync_err(
                    "sync.control",
                    "ack 控制信封不得携带撤销通知或协议声明",
                ));
            }
            Ok(OpenedSyncEnvelope::Ack(ack))
        }
        SYNC_CONTROL_TYPE_REVOCATION => {
            let Some(notice) = control.notice else {
                return Err(sync_err("sync.control", "revocation 控制信封缺少撤销通知"));
            };
            if control.ack.is_some()
                || control.protocol_version.is_some()
                || control.capabilities.is_some()
                || control.promotion.is_some()
            {
                return Err(sync_err(
                    "sync.control",
                    "revocation 控制信封不得携带 ack 水位、协议声明或提升通知",
                ));
            }
            verify_revocation_notice(&notice)?;
            Ok(OpenedSyncEnvelope::Revocation(Box::new(notice)))
        }
        SYNC_CONTROL_TYPE_HELLO => {
            if control.ack.is_some() || control.notice.is_some() || control.promotion.is_some() {
                return Err(sync_err(
                    "sync.control",
                    "hello 控制信封不得携带 ack 水位、撤销通知或提升通知",
                ));
            }
            let (protocol_version, capabilities) =
                validate_hello(control.protocol_version, control.capabilities.as_deref())?;
            Ok(OpenedSyncEnvelope::Hello {
                protocol_version,
                capabilities,
            })
        }
        SYNC_CONTROL_TYPE_PROMOTION => {
            let Some(notice) = control.promotion else {
                return Err(sync_err(
                    "sync.control",
                    "promotion 控制信封缺少主设备提升通知",
                ));
            };
            if control.ack.is_some()
                || control.notice.is_some()
                || control.protocol_version.is_some()
                || control.capabilities.is_some()
            {
                return Err(sync_err(
                    "sync.control",
                    "promotion 控制信封不得携带 ack 水位、撤销通知或协议声明",
                ));
            }
            verify_primary_promotion_notice(&notice)?;
            Ok(OpenedSyncEnvelope::Promotion(Box::new(notice)))
        }
        _ => Err(sync_err("sync.control", "未知的同步控制信封类型")),
    }
}

// ───────────── 增量回执水位与撤销通知应用（ADR 0089） ─────────────

pub(crate) fn received_watermark(facts: &[Fact], local_device_id: &str) -> BTreeMap<String, u64> {
    let mut out: BTreeMap<String, u64> = BTreeMap::new();
    for fact in facts {
        let (source, seq) = match fact.payload.get("_sync") {
            Some(meta) => {
                let Some(source) = meta.get("sourceDeviceId").and_then(Value::as_str) else {
                    continue;
                };
                let Some(seq) = meta.get("authorSeq").and_then(Value::as_u64) else {
                    continue;
                };
                (source, seq)
            }
            None => (local_device_id, fact.seq),
        };
        if !valid_device_id(source) || seq == 0 {
            continue;
        }
        let slot = out.entry(source.to_string()).or_insert(0);
        if seq > *slot {
            *slot = seq;
        }
    }
    out
}

pub(crate) fn apply_ack_watermark(
    state: &mut SyncState,
    from_peer_device_id: &str,
    ack: &BTreeMap<String, u64>,
    facts: &[Fact],
    local_device_id: &str,
) -> bool {
    let known = received_watermark(facts, local_device_id);
    let mut clamped: BTreeMap<String, u64> = BTreeMap::new();
    for (source, seq) in ack {
        if !valid_device_id(source) || *seq == 0 {
            continue;
        }
        let Some(max) = known.get(source).copied() else {
            continue;
        };
        let value = (*seq).min(max);
        if value > 0 {
            clamped.insert(source.clone(), value);
        }
    }
    let entry = state
        .acks
        .entry(from_peer_device_id.to_string())
        .or_default();
    let mut changed = false;
    for (source, seq) in clamped {
        let slot = entry.entry(source).or_insert(0);
        if seq > *slot {
            *slot = seq;
            changed = true;
        }
    }
    changed
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncRevocationOutcome {
    pub revoked_self: bool,
    /// 同 `device_id/epoch/ed25519` 撤销记录已存在：幂等返回，不修改状态、不保存。
    pub already_applied: bool,
}

pub(crate) fn apply_revocation_notice(
    data_dir: &Path,
    vmk: &[u8; 32],
    state: &mut SyncState,
    from_peer_device_id: &str,
    notice: &SyncRevocationNotice,
    now_ms: u64,
) -> Result<SyncRevocationOutcome, KernelError> {
    if state.role == SyncRole::Revoked {
        return Err(sync_err("sync.revoked", "本设备已被撤销同步资格"));
    }
    if state.role == SyncRole::Primary {
        return Err(sync_err(
            "sync.revocation",
            "主设备不接受其他设备签发的撤销通知",
        ));
    }
    verify_revocation_notice(notice)?;
    if from_peer_device_id != notice.primary_device_id {
        return Err(sync_err("sync.revocation", "撤销通知不是来自当前主设备"));
    }
    if state.person_id.as_deref() != Some(notice.person_id.as_str())
        || state.root_ed25519.as_deref() != Some(notice.root_ed25519.as_str())
        || state.primary_device_id.as_deref() != Some(notice.primary_device_id.as_str())
    {
        return Err(sync_err("sync.revocation", "撤销通知与当前同步身份不一致"));
    }
    let Some(primary) = state.peers.get(&notice.primary_device_id) else {
        return Err(sync_err("sync.revocation", "当前设备没有记录主设备公钥"));
    };
    if primary.ed25519 != notice.primary_ed25519 {
        return Err(sync_err(
            "sync.revocation",
            "撤销通知主设备公钥与名册不一致",
        ));
    }
    let revoked_self = notice.revoked_device_id == state.device_id;
    if revoked_self && notice.revoked_ed25519 != state.device_ed25519 {
        return Err(sync_err("sync.revocation", "撤销通知目标公钥与本机不一致"));
    }
    // 规则 A（ADR 0097）：全部校验通过且本地已记录同 device_id/epoch/ed25519 的撤销记录 → 幂等。
    if state.revoked.iter().any(|record| {
        record.device_id == notice.revoked_device_id
            && record.epoch == notice.epoch
            && record.ed25519 == notice.revoked_ed25519
    }) {
        return Ok(SyncRevocationOutcome {
            revoked_self,
            already_applied: true,
        });
    }
    if notice.epoch != state.epoch.saturating_add(1) {
        return Err(sync_err("sync.revocation", "撤销通知 epoch 不连续"));
    }
    if state
        .revoked
        .iter()
        .any(|record| record.device_id == notice.revoked_device_id)
    {
        return Err(sync_err("sync.revocation", "撤销通知重复"));
    }
    if revoked_self {
        state.role = SyncRole::Revoked;
        state.revoked_self_at_ms = Some(now_ms.max(1));
        state.epoch = notice.epoch;
        state.peers.clear();
        state.acks.clear();
        state.protocols.clear();
    } else {
        if let Some(peer) = state.peers.get(&notice.revoked_device_id) {
            if peer.ed25519 != notice.revoked_ed25519 {
                return Err(sync_err(
                    "sync.revocation",
                    "撤销通知被撤销设备公钥与名册不一致",
                ));
            }
        }
        state.peers.remove(&notice.revoked_device_id);
        state.acks.remove(&notice.revoked_device_id);
        state.epoch = notice.epoch;
        for peer in state.peers.values_mut() {
            peer.epoch = notice.epoch;
        }
    }
    state.revoked.push(RevokedDeviceRecord {
        device_id: notice.revoked_device_id.clone(),
        ed25519: notice.revoked_ed25519.clone(),
        epoch: notice.epoch,
        revoked_at_ms: notice.revoked_at_ms,
        reason: notice.reason.clone(),
    });
    save_state(data_dir, vmk, state)?;
    Ok(SyncRevocationOutcome {
        revoked_self,
        already_applied: false,
    })
}

/// 规则 B（ADR 0097）：旧 epoch 控制信封被 `open_sync_envelope` 以 `sync.envelope.epoch` 拒绝时，
/// 只有在验签/解密/归属/身份全部通过且本地已记录同一 epoch 撤销记录时才判定为已应用通知的幂等重放；
/// 任何一步不满足返回 `false`（调用方保持原 `sync.envelope.epoch` 错误）。
pub(crate) fn classify_replayed_revocation(
    state: &SyncState,
    from_peer_device_id: &str,
    envelope_bytes: &[u8],
) -> bool {
    let Ok(envelope) = serde_json::from_slice::<SyncEnvelope>(envelope_bytes) else {
        return false;
    };
    if envelope.format != SYNC_ENVELOPE_FORMAT
        || envelope.schema_version != SYNC_PROTOCOL_VERSION
        || envelope.stream != SYNC_ENVELOPE_TOPIC
        || envelope.kind != SYNC_ENVELOPE_KIND_CONTROL
    {
        return false;
    }
    let Some(peer) = state.peers.get(from_peer_device_id) else {
        return false;
    };
    if envelope.from != peer.device_id
        || envelope.to != state.device_id
        || envelope.sender_ed25519 != peer.ed25519
    {
        return false;
    }
    if envelope.epoch == 0 || envelope.epoch >= state.epoch {
        return false;
    }
    let Ok(sender_pub) = Ed25519PublicKey::from_base64(&envelope.sender_ed25519) else {
        return false;
    };
    let Ok(signature) = Ed25519Signature::from_base64(&envelope.signature) else {
        return false;
    };
    let Ok(input) = envelope_signing_input(&envelope) else {
        return false;
    };
    if sender_pub.verify(input.as_bytes(), &signature).is_err() {
        return false;
    }
    let Ok(nonce) = hex::decode(&envelope.nonce) else {
        return false;
    };
    if nonce.len() != 12 {
        return false;
    }
    let Ok(ciphertext) = hex::decode(&envelope.ciphertext) else {
        return false;
    };
    if ciphertext.len() < 16 {
        return false;
    }
    let Ok(curve_secret) = curve_secret_from_state(state) else {
        return false;
    };
    let Ok(shared) = ecdh_shared(&curve_secret, &peer.curve25519) else {
        return false;
    };
    let Ok(key) = session_key(&shared, envelope.epoch) else {
        return false;
    };
    let Ok(cipher) = Aes256Gcm::new_from_slice(&key) else {
        return false;
    };
    let Ok(plain) = cipher.decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref()) else {
        return false;
    };
    let Ok(control) = serde_json::from_slice::<ControlPayload>(&plain) else {
        return false;
    };
    if control.kind != SYNC_CONTROL_TYPE_REVOCATION {
        return false;
    }
    if control.ack.is_some()
        || control.protocol_version.is_some()
        || control.capabilities.is_some()
        || control.promotion.is_some()
    {
        return false;
    }
    let Some(notice) = control.notice else {
        return false;
    };
    if verify_revocation_notice(&notice).is_err() {
        return false;
    }
    if notice.primary_device_id != from_peer_device_id
        || notice.epoch != envelope.epoch.saturating_add(1)
    {
        return false;
    }
    if state.person_id.as_deref() != Some(notice.person_id.as_str())
        || state.root_ed25519.as_deref() != Some(notice.root_ed25519.as_str())
        || state.primary_device_id.as_deref() != Some(notice.primary_device_id.as_str())
    {
        return false;
    }
    let Some(primary) = state.peers.get(&notice.primary_device_id) else {
        return false;
    };
    if primary.ed25519 != notice.primary_ed25519 {
        return false;
    }
    state.revoked.iter().any(|record| {
        record.device_id == notice.revoked_device_id
            && record.epoch == notice.epoch
            && record.ed25519 == notice.revoked_ed25519
    })
}

// ───────────── 向量时钟与冲突检测（ADR 0010 D4） ─────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncConflict {
    pub conflict_key: String,
    pub class: String,
    pub kind: String,
    pub target_key: String,
    pub event_ids: Vec<String>,
    pub winner_event_id: Option<String>,
    pub kept_event_id: Option<String>,
    pub discarded_event_id: Option<String>,
    pub resolved: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncConflictProjection {
    pub pending: Vec<SyncConflict>,
    pub auto_resolved: Vec<SyncConflict>,
    pub resolved: Vec<SyncConflict>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VclockOrder {
    Before,
    After,
    Equal,
    Concurrent,
}

fn vclock_leq(a: &BTreeMap<String, u64>, b: &BTreeMap<String, u64>) -> bool {
    a.iter()
        .all(|(device, seq)| *seq <= b.get(device).copied().unwrap_or(0))
}

fn compare_vclock(a: &BTreeMap<String, u64>, b: &BTreeMap<String, u64>) -> VclockOrder {
    let a_le_b = vclock_leq(a, b);
    let b_le_a = vclock_leq(b, a);
    match (a_le_b, b_le_a) {
        (true, true) => VclockOrder::Equal,
        (true, false) => VclockOrder::Before,
        (false, true) => VclockOrder::After,
        (false, false) => VclockOrder::Concurrent,
    }
}

fn events_concurrent(a: &SyncEvent, b: &SyncEvent) -> bool {
    if a.event_id == b.event_id {
        return false;
    }
    if a.vclock.is_empty() || b.vclock.is_empty() {
        // 无 vclock 历史事件按 (timeMs, eventId) 确定顺序，不报并发冲突。
        return false;
    }
    compare_vclock(&a.vclock, &b.vclock) == VclockOrder::Concurrent
}

fn payload_text(event: &SyncEvent, key: &str) -> Option<String> {
    event
        .payload
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// 冲突目标键：返回 (`content`|`structural`, 规范化目标名)；不在冲突表的事件返回 None。
fn conflict_target(event: &SyncEvent) -> Option<(&'static str, String)> {
    match event.kind.as_str() {
        "node.renamed" => payload_text(event, "nodeId").map(|id| ("content", format!("node:{id}"))),
        "settings.changed" => {
            payload_text(event, "key").map(|key| ("content", format!("setting:{key}")))
        }
        "realm.assigned" => {
            payload_text(event, "nodeId").map(|id| ("content", format!("realm:{id}")))
        }
        "node.moved" | "node.trashed" | "node.restored" | "node.purged" => {
            payload_text(event, "nodeId").map(|id| ("structural", format!("node:{id}")))
        }
        "relation.linked" | "relation.unlinked" => {
            let src = payload_text(event, "srcNodeId")?;
            let dst = payload_text(event, "dstNodeId")?;
            let relation = payload_text(event, "relationType")?;
            Some(("structural", format!("edge:{src}->{dst}:{relation}")))
        }
        // 追加/集合类事件不冲突（ADR 0010 §9）。
        _ => None,
    }
}

pub(crate) fn detect_conflicts(events: &[SyncEvent]) -> SyncConflictProjection {
    let mut resolutions: BTreeMap<String, (String, String)> = BTreeMap::new();
    for event in events {
        if event.kind == "conflict.resolved" {
            let Some(key) = payload_text(event, "conflictKey") else {
                continue;
            };
            let Some(kept) = payload_text(event, "keptEventId") else {
                continue;
            };
            let discarded = payload_text(event, "discardedEventId").unwrap_or_default();
            resolutions.insert(key, (kept, discarded));
        }
    }
    let mut groups: BTreeMap<(&'static str, String), Vec<&SyncEvent>> = BTreeMap::new();
    for event in events {
        if let Some((class, target)) = conflict_target(event) {
            groups.entry((class, target)).or_default().push(event);
        }
    }
    let mut projection = SyncConflictProjection::default();
    for ((class, target), group_events) in groups {
        if group_events.len() < 2 {
            continue;
        }
        let mut has_concurrency = false;
        for i in 0..group_events.len() {
            for j in (i + 1)..group_events.len() {
                if events_concurrent(group_events[i], group_events[j]) {
                    has_concurrency = true;
                    break;
                }
            }
            if has_concurrency {
                break;
            }
        }
        if !has_concurrency {
            continue;
        }
        let mut event_ids: Vec<String> = group_events
            .iter()
            .map(|event| event.event_id.clone())
            .collect();
        event_ids.sort();
        event_ids.dedup();
        let conflict_key = format!("{class}:{target}");
        let kind = group_events[0].kind.clone();
        if class == "content" {
            let winner = group_events
                .iter()
                .max_by(|a, b| (a.time_ms, &a.event_id).cmp(&(b.time_ms, &b.event_id)))
                .expect("group non-empty");
            projection.auto_resolved.push(SyncConflict {
                conflict_key,
                class: class.to_string(),
                kind,
                target_key: target,
                event_ids,
                winner_event_id: Some(winner.event_id.clone()),
                kept_event_id: None,
                discarded_event_id: None,
                resolved: true,
            });
            continue;
        }
        if let Some((kept, discarded)) = resolutions.get(&conflict_key) {
            if event_ids.iter().any(|id| id == kept) {
                projection.resolved.push(SyncConflict {
                    conflict_key,
                    class: class.to_string(),
                    kind,
                    target_key: target,
                    event_ids,
                    winner_event_id: None,
                    kept_event_id: Some(kept.clone()),
                    discarded_event_id: Some(discarded.clone()),
                    resolved: true,
                });
                continue;
            }
        }
        projection.pending.push(SyncConflict {
            conflict_key,
            class: class.to_string(),
            kind,
            target_key: target,
            event_ids,
            winner_event_id: None,
            kept_event_id: None,
            discarded_event_id: None,
            resolved: false,
        });
    }
    projection
}

pub(crate) fn state_view(state: &SyncState) -> SyncDeviceView {
    state.view()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_log::Fact;

    fn sync_fact(seq: u64, source: &str, author_seq: u64) -> Fact {
        Fact {
            seq,
            id: format!("evt-{seq:06}"),
            kind: "test.note".to_string(),
            time_ms: 1,
            actor: "user".to_string(),
            payload: json!({
                "_sync": {
                    "eventId": format!("ev-{source}-{author_seq}"),
                    "sourceDeviceId": source,
                    "authorSeq": author_seq,
                }
            }),
            prev: String::new(),
            hash: String::new(),
        }
    }

    #[test]
    fn ack_watermark_is_clamped_and_monotonic() {
        let device = "dv_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let peer = "dv_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let unknown = "dv_cccccccccccccccccccccccccccccccc";
        let facts = vec![sync_fact(1, device, 1), sync_fact(2, device, 4)];
        let mut state = SyncState {
            schema: SYNC_STATE_SCHEMA,
            role: SyncRole::Primary,
            person_id: None,
            root_ed25519: None,
            device_id: device.to_string(),
            device_ed25519_secret: String::new(),
            device_ed25519: String::new(),
            device_curve25519_secret: String::new(),
            device_curve25519: String::new(),
            primary_device_id: Some(device.to_string()),
            epoch: 1,
            authorization: None,
            peers: BTreeMap::new(),
            acks: BTreeMap::new(),
            revoked: Vec::new(),
            revoked_self_at_ms: None,
            protocols: BTreeMap::new(),
            promotion: None,
        };
        let mut ack = BTreeMap::new();
        ack.insert(device.to_string(), 99u64);
        ack.insert(unknown.to_string(), 7u64);
        ack.insert("bogus".to_string(), 3u64);
        assert!(apply_ack_watermark(&mut state, peer, &ack, &facts, device));
        assert_eq!(state.acks[peer][device], 4);
        assert!(!state.acks[peer].contains_key(unknown));
        let mut stale = BTreeMap::new();
        stale.insert(device.to_string(), 2u64);
        assert!(!apply_ack_watermark(
            &mut state, peer, &stale, &facts, device
        ));
        assert_eq!(state.acks[peer][device], 4);
        let mut newer = BTreeMap::new();
        newer.insert(device.to_string(), 6u64);
        assert!(!apply_ack_watermark(
            &mut state, peer, &newer, &facts, device
        ));
    }

    #[test]
    fn revocation_notice_rejects_tampering_and_discontinuous_epoch() {
        let root = Ed25519SecretKey::new();
        let root_pub = root.public_key();
        let person_id = derive_id("pn_", root_pub.as_bytes());
        let root_b64 = root_pub.to_base64();
        let (primary_id, primary_secret, primary_pub, primary_curve_secret, primary_curve_pub) =
            new_device_keys().unwrap();
        let (replica_id, _replica_secret, replica_pub, _replica_curve_secret, replica_curve_pub) =
            new_device_keys().unwrap();
        let primary = SyncState {
            schema: SYNC_STATE_SCHEMA,
            role: SyncRole::Primary,
            person_id: Some(person_id.clone()),
            root_ed25519: Some(root_b64.clone()),
            device_id: primary_id.clone(),
            device_ed25519_secret: primary_secret,
            device_ed25519: primary_pub.clone(),
            device_curve25519_secret: primary_curve_secret,
            device_curve25519: primary_curve_pub.clone(),
            primary_device_id: Some(primary_id.clone()),
            epoch: 1,
            authorization: None,
            peers: BTreeMap::new(),
            acks: BTreeMap::new(),
            revoked: Vec::new(),
            revoked_self_at_ms: None,
            protocols: BTreeMap::new(),
            promotion: None,
        };
        let peer = SyncPeer {
            device_id: replica_id.clone(),
            ed25519: replica_pub.clone(),
            curve25519: replica_curve_pub.clone(),
            role: "replica".into(),
            epoch: 1,
            authorized_at_ms: 1,
            fingerprint: fingerprint_for(&replica_id, &replica_pub, &replica_curve_pub),
        };
        let notice = build_revocation_notice(&primary, &peer, 2, Some("lost".into()), 10).unwrap();
        verify_revocation_notice(&notice).unwrap();
        let mut bad_epoch = notice.clone();
        bad_epoch.epoch = 3;
        assert_eq!(
            verify_revocation_notice(&bad_epoch).unwrap_err().code(),
            Some("sync.revocation")
        );
        let mut bad_sig = notice.clone();
        bad_sig.signature = if bad_sig.signature.starts_with('A') {
            format!("B{}", &bad_sig.signature[1..])
        } else {
            format!("A{}", &bad_sig.signature[1..])
        };
        assert_eq!(
            verify_revocation_notice(&bad_sig).unwrap_err().code(),
            Some("sync.revocation")
        );

        let mut replica = SyncState {
            schema: SYNC_STATE_SCHEMA,
            role: SyncRole::Replica,
            person_id: Some(person_id),
            root_ed25519: Some(root_b64),
            device_id: replica_id.clone(),
            device_ed25519_secret: String::new(),
            device_ed25519: replica_pub.clone(),
            device_curve25519_secret: String::new(),
            device_curve25519: replica_curve_pub.clone(),
            primary_device_id: Some(primary_id.clone()),
            epoch: 1,
            authorization: None,
            peers: BTreeMap::from([(
                primary_id.clone(),
                SyncPeer {
                    device_id: primary_id.clone(),
                    ed25519: primary_pub.clone(),
                    curve25519: primary_curve_pub.clone(),
                    role: "primary".into(),
                    epoch: 1,
                    authorized_at_ms: 1,
                    fingerprint: fingerprint_for(&primary_id, &primary_pub, &primary_curve_pub),
                },
            )]),
            acks: BTreeMap::new(),
            revoked: Vec::new(),
            revoked_self_at_ms: None,
            protocols: BTreeMap::new(),
            promotion: None,
        };
        let tmp = tempfile::tempdir().unwrap();
        let vmk = [7u8; 32];
        // 合法签名但 epoch 跳跃（1 → 3）：接收端拒绝且不改状态。
        let skip_notice = build_revocation_notice(&primary, &peer, 3, None, 11).unwrap();
        let err = apply_revocation_notice(
            tmp.path(),
            &vmk,
            &mut replica,
            &primary_id,
            &skip_notice,
            12,
        )
        .unwrap_err();
        assert_eq!(err.code(), Some("sync.revocation"));
        assert_eq!(replica.epoch, 1);
        assert_eq!(replica.role, SyncRole::Replica);
        // 连续 epoch=2 的通知被接受，replica 自身被撤销。
        let outcome =
            apply_revocation_notice(tmp.path(), &vmk, &mut replica, &primary_id, &notice, 13)
                .unwrap();
        assert!(outcome.revoked_self);
        assert_eq!(replica.role, SyncRole::Revoked);
        assert_eq!(replica.epoch, 2);
        assert!(!replica.is_paired());
        assert_eq!(replica.revoked.len(), 1);
        assert_eq!(replica.revoked[0].device_id, replica_id);
        assert!(replica.revoked_self_at_ms.is_some());
    }

    #[test]
    fn event_identity_must_match_source_and_author_seq() {
        let source = "dv_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let bad = SyncEvent {
            event_id: "ev-other-1".to_string(),
            source_device_id: source.to_string(),
            author_seq: 1,
            vclock: BTreeMap::new(),
            kind: "sync.note".to_string(),
            time_ms: 1,
            actor: "user".to_string(),
            payload: json!({ "text": "x" }),
        };
        assert_eq!(bad.validate().unwrap_err().code(), Some("sync.event"));
        let good = SyncEvent {
            event_id: format!("ev-{source}-1"),
            ..bad
        };
        assert!(good.validate().is_ok());
    }

    #[test]
    fn hello_validation_rejects_downgrade_future_unknown_and_malformed() {
        let caps = vec!["event-batch".to_string()];
        assert_eq!(
            validate_hello(Some(1), Some(&caps)).unwrap_err().code(),
            Some("sync.protocol")
        );
        assert_eq!(
            validate_hello(Some(0), Some(&caps)).unwrap_err().code(),
            Some("sync.protocol")
        );
        assert_eq!(
            validate_hello(Some(3), Some(&caps)).unwrap_err().code(),
            Some("sync.protocol")
        );
        let unknown = vec!["event-batch".to_string(), "quantum-v9".to_string()];
        assert_eq!(
            validate_hello(Some(2), Some(&unknown)).unwrap_err().code(),
            Some("sync.protocol")
        );
        assert_eq!(
            validate_hello(None, Some(&caps)).unwrap_err().code(),
            Some("sync.control")
        );
        assert_eq!(
            validate_hello(Some(2), None).unwrap_err().code(),
            Some("sync.control")
        );
        assert_eq!(
            validate_hello(Some(2), Some(&[])).unwrap_err().code(),
            Some("sync.control")
        );
        let dup = vec!["event-batch".to_string(), "event-batch".to_string()];
        assert_eq!(
            validate_hello(Some(2), Some(&dup)).unwrap_err().code(),
            Some("sync.control")
        );
        let bad_shape = vec!["Event-Batch".to_string()];
        assert_eq!(
            validate_hello(Some(2), Some(&bad_shape))
                .unwrap_err()
                .code(),
            Some("sync.control")
        );
        let ok = vec!["event-batch".to_string(), "protocol-handshake".to_string()];
        assert!(validate_hello(Some(2), Some(&ok)).is_ok());
    }

    #[test]
    fn promotion_notice_rejects_tamper_and_replica_apply_is_single_shot() {
        let tmp = tempfile::tempdir().unwrap();
        let vmk = [0x5au8; 32];
        let root_secret = Ed25519SecretKey::new();
        let root_pub = root_secret.public_key();
        let identity = IdentityView {
            person_id: derive_id("pn_", root_pub.as_bytes()),
            person_public_key: root_pub.to_base64(),
            device_id: "dv_00000000000000000000000000000000".into(),
            device_ed25519: String::new(),
            device_curve25519: String::new(),
        };
        let (prev_id, _prev_secret, prev_pub, _prev_curve_secret, prev_curve_pub) =
            new_device_keys().unwrap();
        let (new_id, _new_secret, new_pub, _new_curve_secret, new_curve_pub) =
            new_device_keys().unwrap();
        let mut notice = SyncPrimaryPromotionNotice {
            format: SYNC_PRIMARY_PROMOTION_FORMAT.to_string(),
            schema_version: SYNC_PROTOCOL_VERSION,
            person_id: identity.person_id.clone(),
            root_ed25519: identity.person_public_key.clone(),
            previous_primary_device_id: prev_id.clone(),
            previous_primary_ed25519: prev_pub.clone(),
            previous_epoch: 1,
            new_primary_device_id: new_id.clone(),
            new_primary_ed25519: new_pub.clone(),
            new_primary_curve25519: new_curve_pub.clone(),
            epoch: 2,
            issued_at_ms: 11,
            reason: Some("主设备丢失".into()),
            signature: String::new(),
        };
        let input = primary_promotion_signing_input(&notice).unwrap();
        notice.signature = root_secret.sign(input.as_bytes()).to_base64();
        verify_primary_promotion_notice(&notice).unwrap();

        // 篡改签名 / epoch 跳变 / 设备 id 与公钥不符 / 原因超长均 sync.promotion。
        let mut bad = notice.clone();
        bad.signature = "AAAA".into();
        assert_eq!(
            verify_primary_promotion_notice(&bad).unwrap_err().code(),
            Some("sync.promotion")
        );
        let mut bad = notice.clone();
        bad.epoch = 3;
        assert_eq!(
            verify_primary_promotion_notice(&bad).unwrap_err().code(),
            Some("sync.promotion")
        );
        let mut bad = notice.clone();
        bad.new_primary_device_id = "dv_ffffffffffffffffffffffffffffffff".into();
        assert_eq!(
            verify_primary_promotion_notice(&bad).unwrap_err().code(),
            Some("sync.promotion")
        );
        let mut bad = notice.clone();
        bad.reason = Some("x".repeat(MAX_PROMOTION_REASON_CHARS + 1));
        assert_eq!(
            verify_primary_promotion_notice(&bad).unwrap_err().code(),
            Some("sync.promotion")
        );

        // 构造 replica 状态并从旧主设备收敛到新主设备/新 epoch。
        let mut replica = SyncState {
            schema: SYNC_STATE_SCHEMA,
            role: SyncRole::Replica,
            person_id: Some(identity.person_id.clone()),
            root_ed25519: Some(identity.person_public_key.clone()),
            device_id: "dv_33333333333333333333333333333333".into(),
            device_ed25519_secret: String::new(),
            device_ed25519: String::new(),
            device_curve25519_secret: String::new(),
            device_curve25519: String::new(),
            primary_device_id: Some(prev_id.clone()),
            epoch: 1,
            authorization: None,
            peers: BTreeMap::from([(
                prev_id.clone(),
                SyncPeer {
                    device_id: prev_id.clone(),
                    ed25519: prev_pub.clone(),
                    curve25519: prev_curve_pub.clone(),
                    role: "primary".into(),
                    epoch: 1,
                    authorized_at_ms: 1,
                    fingerprint: fingerprint_for(&prev_id, &prev_pub, &prev_curve_pub),
                },
            )]),
            acks: BTreeMap::new(),
            revoked: Vec::new(),
            revoked_self_at_ms: None,
            protocols: BTreeMap::new(),
            promotion: None,
        };
        apply_primary_promotion_notice(tmp.path(), &vmk, &mut replica, &prev_id, &notice, 20)
            .unwrap();
        assert_eq!(replica.epoch, 2);
        assert_eq!(replica.primary_device_id.as_deref(), Some(new_id.as_str()));
        assert!(!replica.peers.contains_key(&prev_id));
        let new_peer = replica.peers.get(&new_id).unwrap();
        assert_eq!(new_peer.role, "primary");
        assert_eq!(new_peer.epoch, 2);
        assert_eq!(new_peer.ed25519, new_pub);
        assert_eq!(new_peer.curve25519, new_curve_pub);
        assert_eq!(replica.revoked.len(), 1);
        assert_eq!(replica.revoked[0].device_id, prev_id);
        assert_eq!(replica.revoked[0].epoch, 2);
        assert!(replica.promotion.is_some());
        let view = state_view(&replica);
        assert_eq!(view.epoch, 2);
        assert!(view
            .promotion
            .as_ref()
            .map(|record| record.epoch == 2)
            .unwrap_or(false));

        // 重复应用同一提升通知：拒绝且不改状态。
        let err =
            apply_primary_promotion_notice(tmp.path(), &vmk, &mut replica, &prev_id, &notice, 21)
                .unwrap_err();
        assert_eq!(err.code(), Some("sync.promotion-state"));
        assert_eq!(replica.epoch, 2);
        assert_eq!(replica.revoked.len(), 1);
    }

    #[test]
    fn old_epoch_envelope_to_new_primary_is_rejected() {
        let (bob_id, bob_secret, bob_pub, bob_curve_secret, bob_curve_pub) =
            new_device_keys().unwrap();
        let (d_id, d_secret, d_pub, d_curve_secret, d_curve_pub) = new_device_keys().unwrap();
        let bob_state = SyncState {
            schema: SYNC_STATE_SCHEMA,
            role: SyncRole::Primary,
            person_id: Some("pn_00000000000000000000000000000000".into()),
            root_ed25519: Some("root".into()),
            device_id: bob_id.clone(),
            device_ed25519_secret: bob_secret,
            device_ed25519: bob_pub.clone(),
            device_curve25519_secret: bob_curve_secret,
            device_curve25519: bob_curve_pub.clone(),
            primary_device_id: Some(bob_id.clone()),
            epoch: 1,
            authorization: None,
            peers: BTreeMap::from([(
                d_id.clone(),
                SyncPeer {
                    device_id: d_id.clone(),
                    ed25519: d_pub.clone(),
                    curve25519: d_curve_pub.clone(),
                    role: "primary".into(),
                    epoch: 1,
                    authorized_at_ms: 1,
                    fingerprint: fingerprint_for(&d_id, &d_pub, &d_curve_pub),
                },
            )]),
            acks: BTreeMap::new(),
            revoked: Vec::new(),
            revoked_self_at_ms: None,
            protocols: BTreeMap::new(),
            promotion: None,
        };
        let d_state = SyncState {
            schema: SYNC_STATE_SCHEMA,
            role: SyncRole::Primary,
            person_id: Some("pn_00000000000000000000000000000000".into()),
            root_ed25519: Some("root".into()),
            device_id: d_id.clone(),
            device_ed25519_secret: d_secret,
            device_ed25519: d_pub.clone(),
            device_curve25519_secret: d_curve_secret,
            device_curve25519: d_curve_pub.clone(),
            primary_device_id: Some(d_id.clone()),
            epoch: 2,
            authorization: None,
            peers: BTreeMap::from([(
                bob_id.clone(),
                SyncPeer {
                    device_id: bob_id.clone(),
                    ed25519: bob_pub.clone(),
                    curve25519: bob_curve_pub.clone(),
                    role: "replica".into(),
                    epoch: 2,
                    authorized_at_ms: 1,
                    fingerprint: fingerprint_for(&bob_id, &bob_pub, &bob_curve_pub),
                },
            )]),
            acks: BTreeMap::new(),
            revoked: Vec::new(),
            revoked_self_at_ms: None,
            protocols: BTreeMap::new(),
            promotion: Some(PrimaryPromotionRecord {
                previous_primary_device_id: Some("dv_44444444444444444444444444444444".into()),
                previous_primary_ed25519: Some("old".into()),
                previous_epoch: 1,
                epoch: 2,
                legacy_author_device_id: "dv_44444444444444444444444444444444".into(),
                promoted_at_ms: 10,
                reason: None,
            }),
        };
        let (envelope, bytes) = sign_batch_envelope(&bob_state, &d_id, &[], 10).unwrap();
        assert_eq!(envelope.epoch, 1);
        let err = open_sync_envelope(&d_state, &bob_id, &bytes).unwrap_err();
        assert_eq!(err.code(), Some("sync.envelope.epoch"));
    }

    #[test]
    fn replayed_applied_revocation_is_idempotent_and_strict() {
        let root = Ed25519SecretKey::new();
        let root_pub = root.public_key();
        let person_id = derive_id("pn_", root_pub.as_bytes());
        let root_b64 = root_pub.to_base64();
        let (primary_id, primary_secret, primary_pub, primary_curve_secret, primary_curve_pub) =
            new_device_keys().unwrap();
        let (b_id, _b_secret, b_pub, _b_curve_secret, b_curve_pub) = new_device_keys().unwrap();
        let (c_id, c_secret, c_pub, c_curve_secret, c_curve_pub) = new_device_keys().unwrap();
        let c_peer = SyncPeer {
            device_id: c_id.clone(),
            ed25519: c_pub.clone(),
            curve25519: c_curve_pub.clone(),
            role: "replica".into(),
            epoch: 1,
            authorized_at_ms: 1,
            fingerprint: fingerprint_for(&c_id, &c_pub, &c_curve_pub),
        };
        let b_peer = SyncPeer {
            device_id: b_id.clone(),
            ed25519: b_pub.clone(),
            curve25519: b_curve_pub.clone(),
            role: "replica".into(),
            epoch: 1,
            authorized_at_ms: 1,
            fingerprint: fingerprint_for(&b_id, &b_pub, &b_curve_pub),
        };
        let primary_state = SyncState {
            schema: SYNC_STATE_SCHEMA,
            role: SyncRole::Primary,
            person_id: Some(person_id.clone()),
            root_ed25519: Some(root_b64.clone()),
            device_id: primary_id.clone(),
            device_ed25519_secret: primary_secret,
            device_ed25519: primary_pub.clone(),
            device_curve25519_secret: primary_curve_secret,
            device_curve25519: primary_curve_pub.clone(),
            primary_device_id: Some(primary_id.clone()),
            epoch: 1,
            authorization: None,
            peers: BTreeMap::from([(b_id.clone(), b_peer), (c_id.clone(), c_peer)]),
            acks: BTreeMap::new(),
            revoked: Vec::new(),
            revoked_self_at_ms: None,
            protocols: BTreeMap::new(),
            promotion: None,
        };
        let notice = build_revocation_notice(
            &primary_state,
            primary_state.peers.get(&b_id).unwrap(),
            2,
            None,
            10,
        )
        .unwrap();
        // 已应用撤销通知的接收端（epoch 2，已记录 B@epoch2）：同 epoch 控制信封命中规则 A → 幂等。
        let receiver = SyncState {
            schema: SYNC_STATE_SCHEMA,
            role: SyncRole::Replica,
            person_id: Some(person_id.clone()),
            root_ed25519: Some(root_b64.clone()),
            device_id: c_id.clone(),
            device_ed25519_secret: c_secret,
            device_ed25519: c_pub.clone(),
            device_curve25519_secret: c_curve_secret,
            device_curve25519: c_curve_pub.clone(),
            primary_device_id: Some(primary_id.clone()),
            epoch: 2,
            authorization: None,
            peers: BTreeMap::from([(
                primary_id.clone(),
                SyncPeer {
                    device_id: primary_id.clone(),
                    ed25519: primary_pub.clone(),
                    curve25519: primary_curve_pub.clone(),
                    role: "primary".into(),
                    epoch: 2,
                    authorized_at_ms: 1,
                    fingerprint: fingerprint_for(&primary_id, &primary_pub, &primary_curve_pub),
                },
            )]),
            acks: BTreeMap::new(),
            revoked: vec![RevokedDeviceRecord {
                device_id: b_id.clone(),
                ed25519: b_pub.clone(),
                epoch: 2,
                revoked_at_ms: 10,
                reason: None,
            }],
            revoked_self_at_ms: None,
            protocols: BTreeMap::new(),
            promotion: None,
        };
        let tmp = tempfile::tempdir().unwrap();
        let vmk = [7u8; 32];
        let mut idempotent = receiver.clone();
        let outcome =
            apply_revocation_notice(tmp.path(), &vmk, &mut idempotent, &primary_id, &notice, 13)
                .unwrap();
        assert!(outcome.already_applied);
        assert!(!outcome.revoked_self);
        assert_eq!(idempotent.epoch, 2);
        assert_eq!(idempotent.revoked.len(), 1);
        // 同设备不同 epoch 的已记录撤销仍走原错误（epoch 不连续），不误判幂等。
        let mut stale_record = receiver.clone();
        stale_record.revoked[0].epoch = 1;
        let err = apply_revocation_notice(
            tmp.path(),
            &vmk,
            &mut stale_record,
            &primary_id,
            &notice,
            13,
        )
        .unwrap_err();
        assert_eq!(err.code(), Some("sync.revocation"));
        assert_eq!(stale_record.epoch, 2);
        // 篡改通知即使记录存在也验签失败。
        let mut tampered = notice.clone();
        tampered.signature = if tampered.signature.starts_with('A') {
            format!("B{}", &tampered.signature[1..])
        } else {
            format!("A{}", &tampered.signature[1..])
        };
        let err = apply_revocation_notice(
            tmp.path(),
            &vmk,
            &mut receiver.clone(),
            &primary_id,
            &tampered,
            13,
        )
        .unwrap_err();
        assert_eq!(err.code(), Some("sync.revocation"));

        // 规则 B：旧 epoch（envelope.epoch=1）控制信封携带已应用的 epoch2 撤销通知 → 判重放。
        let (_, envelope_bytes) =
            sign_revocation_envelope(&primary_state, &c_id, 1, &notice, 12).unwrap();
        assert!(classify_replayed_revocation(
            &receiver,
            &primary_id,
            &envelope_bytes
        ));
        // 未记录该撤销的接收端（epoch 2 但无 B 记录）不判重放。
        let mut without_record = receiver.clone();
        without_record.revoked.clear();
        assert!(!classify_replayed_revocation(
            &without_record,
            &primary_id,
            &envelope_bytes
        ));
        // 篡改密文（解密失败）不判重放。
        let mut value: serde_json::Value = serde_json::from_slice(&envelope_bytes).unwrap();
        let mut ct = hex::decode(value["ciphertext"].as_str().unwrap()).unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        value["ciphertext"] = json!(hex::encode(ct));
        let tampered_bytes = serde_json::to_vec(&value).unwrap();
        assert!(!classify_replayed_revocation(
            &receiver,
            &primary_id,
            &tampered_bytes
        ));
        // 旧 epoch 但未应用的通知（接收端仍在 epoch 1）不判重放。
        let mut fresh = receiver.clone();
        fresh.epoch = 1;
        fresh.revoked.clear();
        assert!(!classify_replayed_revocation(
            &fresh,
            &primary_id,
            &envelope_bytes
        ));
        // 跳 epoch 的撤销通知：签名合法但不匹配任何已记录撤销 → 不判重放。
        let jump = build_revocation_notice(
            &primary_state,
            primary_state.peers.get(&b_id).unwrap(),
            3,
            None,
            10,
        )
        .unwrap();
        let (_, jump_bytes) =
            sign_revocation_envelope(&primary_state, &c_id, 1, &jump, 12).unwrap();
        assert!(!classify_replayed_revocation(
            &receiver,
            &primary_id,
            &jump_bytes
        ));
    }
}
