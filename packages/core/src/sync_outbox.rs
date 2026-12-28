//! 同步控制通知持久化发件箱（ADR 0097）。
//!
//! 撤销/提升两类控制通知先以 VMK 密封写入 `<data_dir>/sync/outbox.sealed.json`（先于同步状态轮换），
//! 再经已配置的 HTTP 中继投递；中继离线/失败时按每 peer FIFO 与退避重试，直到投递成功或
//! 中继以 `sync.relay.replay` 表明已受理。文件只含控制通知密文信封与路由元数据，不含明文
//! VMK/私钥/口令，不写事实日志，不进 HPEXP001 备份/恢复或可携带导出。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::error::KernelError;
use crate::sync::{
    valid_device_id, SyncEnvelope, SyncState, SyncTransport, SYNC_ENVELOPE_FORMAT,
    SYNC_ENVELOPE_KIND_CONTROL, SYNC_ENVELOPE_TOPIC, SYNC_PROTOCOL_VERSION,
};

pub const OUTBOX_FORMAT: &str = "hivepost-sync-outbox";
pub const OUTBOX_SCHEMA: u32 = 1;
pub const MAX_OUTBOX_ENTRIES: usize = 256;
pub const MAX_OUTBOX_ENTRY_BYTES: usize = 64 * 1024;
pub const OUTBOX_PATH: &str = "sync/outbox.sealed.json";
pub const OUTBOX_KIND_REVOCATION: &str = "revocation";
pub const OUTBOX_KIND_PROMOTION: &str = "promotion";

const OUTBOX_KEY_SALT: &[u8] = b"hivepost-sync-outbox-v1";
const OUTBOX_KEY_INFO: &[u8] = b"sync-outbox";
const BACKOFF_BASE_MS: u64 = 30_000;
const BACKOFF_MAX_MS: u64 = 1_800_000;

fn outbox_err(message: impl Into<String>) -> KernelError {
    KernelError::coded("sync.outbox", message)
}

fn outbox_storage_err(message: impl Into<String>) -> KernelError {
    KernelError::coded("sync.outbox.storage", message)
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

fn is_lower_hex(raw: &str) -> bool {
    !raw.is_empty()
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_prefixed_id(raw: &str, prefix: &str) -> bool {
    raw.strip_prefix(prefix)
        .is_some_and(|rest| rest.len() == 32 && is_lower_hex(rest))
}

fn valid_envelope_id(raw: &str) -> bool {
    raw.strip_prefix("senv_")
        .is_some_and(|rest| rest.len() == 32 && is_lower_hex(rest))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutboxEntry {
    pub id: String,
    pub kind: String,
    pub peer_device_id: String,
    pub envelope_id: String,
    pub epoch: u32,
    pub envelope_base64: String,
    pub created_at_ms: u64,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub last_attempt_at_ms: Option<u64>,
    #[serde(default)]
    pub last_error_code: Option<String>,
    #[serde(default)]
    pub next_attempt_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OutboxPlaintext {
    schema: u32,
    entries: Vec<OutboxEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedOutbox {
    format: String,
    schema: u32,
    nonce: String,
    ciphertext: String,
}

/// 发件箱视图条目（绝不包含 `envelopeBase64`/`envelopeId`/信封字节）。
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncOutboxEntryView {
    pub id: String,
    pub kind: String,
    pub peer_device_id: String,
    pub epoch: u32,
    pub created_at_ms: u64,
    pub attempts: u32,
    pub last_attempt_at_ms: Option<u64>,
    pub last_error_code: Option<String>,
    pub next_attempt_at_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncOutboxView {
    pub pending_count: usize,
    pub entries: Vec<SyncOutboxEntryView>,
}

impl SyncOutboxView {
    pub fn empty() -> Self {
        Self {
            pending_count: 0,
            entries: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncOutboxFailureView {
    pub entry_id: String,
    pub kind: String,
    pub peer_device_id: String,
    pub epoch: u32,
    pub error_code: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncOutboxRetryResult {
    pub attempted: usize,
    pub delivered: usize,
    pub pending: usize,
    pub dropped: usize,
    pub failures: Vec<SyncOutboxFailureView>,
}

impl SyncOutboxRetryResult {
    pub fn zero(pending: usize, dropped: usize) -> Self {
        Self {
            attempted: 0,
            delivered: 0,
            pending,
            dropped,
            failures: Vec::new(),
        }
    }
}

impl OutboxEntry {
    pub fn view(&self) -> SyncOutboxEntryView {
        SyncOutboxEntryView {
            id: self.id.clone(),
            kind: self.kind.clone(),
            peer_device_id: self.peer_device_id.clone(),
            epoch: self.epoch,
            created_at_ms: self.created_at_ms,
            attempts: self.attempts,
            last_attempt_at_ms: self.last_attempt_at_ms,
            last_error_code: self.last_error_code.clone(),
            next_attempt_at_ms: self.next_attempt_at_ms,
        }
    }
}

fn outbox_key(vmk: &[u8; 32]) -> Result<[u8; 32], KernelError> {
    let hk = Hkdf::<Sha256>::new(Some(OUTBOX_KEY_SALT), vmk);
    let mut out = [0u8; 32];
    hk.expand(OUTBOX_KEY_INFO, &mut out)
        .map_err(|_| outbox_err("同步发件箱密钥派生失败"))?;
    Ok(out)
}

pub(crate) fn outbox_path(data_dir: &Path) -> PathBuf {
    data_dir.join("sync").join("outbox.sealed.json")
}

fn validate_entry(entry: &OutboxEntry) -> Result<(), KernelError> {
    if !valid_prefixed_id(&entry.id, "ob_") {
        return Err(outbox_err("同步发件箱条目 id 非法"));
    }
    if entry.kind != OUTBOX_KIND_REVOCATION && entry.kind != OUTBOX_KIND_PROMOTION {
        return Err(outbox_err("同步发件箱条目类型不受支持"));
    }
    if !valid_device_id(&entry.peer_device_id) {
        return Err(outbox_err("同步发件箱条目目标设备 id 非法"));
    }
    if !valid_envelope_id(&entry.envelope_id) {
        return Err(outbox_err("同步发件箱条目信封 id 非法"));
    }
    if entry.epoch == 0 {
        return Err(outbox_err("同步发件箱条目 epoch 非法"));
    }
    if entry.created_at_ms == 0 {
        return Err(outbox_err("同步发件箱条目创建时间非法"));
    }
    if entry.last_attempt_at_ms == Some(0) {
        return Err(outbox_err("同步发件箱条目尝试时间非法"));
    }
    let raw = BASE64_STANDARD
        .decode(entry.envelope_base64.as_bytes())
        .map_err(|_| outbox_err("同步发件箱条目信封不是合法 base64"))?;
    if raw.is_empty() || raw.len() > MAX_OUTBOX_ENTRY_BYTES {
        return Err(outbox_err("同步发件箱条目信封超过单条上限"));
    }
    let envelope: SyncEnvelope = serde_json::from_slice(&raw)
        .map_err(|_| outbox_err("同步发件箱条目信封不是合法同步信封"))?;
    // 撤销/提升通知均以旧 epoch 控制信封承载，记录条目 epoch 为轮换后的新 epoch（旧 + 1）。
    let epoch_matches =
        envelope.epoch == entry.epoch || envelope.epoch.checked_add(1) == Some(entry.epoch);
    if envelope.format != SYNC_ENVELOPE_FORMAT
        || envelope.schema_version != SYNC_PROTOCOL_VERSION
        || envelope.stream != SYNC_ENVELOPE_TOPIC
        || envelope.kind != SYNC_ENVELOPE_KIND_CONTROL
        || envelope.to != entry.peer_device_id
        || envelope.envelope_id != entry.envelope_id
        || !valid_device_id(&envelope.from)
        || !epoch_matches
    {
        return Err(outbox_err("同步发件箱条目信封与路由元数据不一致"));
    }
    Ok(())
}

pub(crate) fn validate_entries(entries: &[OutboxEntry]) -> Result<(), KernelError> {
    if entries.len() > MAX_OUTBOX_ENTRIES {
        return Err(outbox_err("同步发件箱条目数超过上限"));
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for entry in entries {
        validate_entry(entry)?;
        if !seen.insert(entry.id.as_str()) {
            return Err(outbox_err("同步发件箱条目 id 重复"));
        }
    }
    Ok(())
}

/// 读取并发件箱：缺文件=空队列（不写空文件）；任何校验/解封失败 fail-closed `sync.outbox`，
/// 不隔离、不删除、不覆盖原文件；I/O 失败 `sync.outbox.storage`。
pub(crate) fn load_outbox(
    data_dir: &Path,
    vmk: &[u8; 32],
) -> Result<Vec<OutboxEntry>, KernelError> {
    let path = outbox_path(data_dir);
    let meta = match fs::metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(outbox_storage_err(format!("读取同步发件箱失败：{e}"))),
    };
    if !meta.is_file() {
        return Err(outbox_storage_err("同步发件箱路径不是普通文件"));
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| outbox_storage_err(format!("读取同步发件箱失败：{e}")))?;
    let sealed: SealedOutbox = serde_json::from_str(&raw).map_err(|_| {
        outbox_err(
            "同步发件箱文件损坏或含未知字段，请检查或移除本机 sync/outbox.sealed.json 后再试",
        )
    })?;
    if sealed.format != OUTBOX_FORMAT || sealed.schema != OUTBOX_SCHEMA {
        return Err(outbox_err(
            "同步发件箱格式或版本不受支持，请检查或移除本机 sync/outbox.sealed.json 后再试",
        ));
    }
    if sealed.nonce.len() != 24 || !is_lower_hex(&sealed.nonce) {
        return Err(outbox_err("同步发件箱 nonce 非法"));
    }
    if sealed.ciphertext.len() < 32 || !is_lower_hex(&sealed.ciphertext) {
        return Err(outbox_err("同步发件箱密文非法"));
    }
    let nonce = hex::decode(&sealed.nonce).map_err(|_| outbox_err("同步发件箱 nonce 非法"))?;
    if nonce.len() != 12 {
        return Err(outbox_err("同步发件箱 nonce 长度非法"));
    }
    let ciphertext =
        hex::decode(&sealed.ciphertext).map_err(|_| outbox_err("同步发件箱密文非法"))?;
    if ciphertext.len() < 16 {
        return Err(outbox_err("同步发件箱密文非法"));
    }
    let key = outbox_key(vmk)?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| outbox_err("同步发件箱解密初始化失败"))?;
    let plain = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
        .map_err(|_| {
            outbox_err(
                "同步发件箱解封失败（保险柜密钥不匹配或文件被改动），请检查或移除本机 sync/outbox.sealed.json 后再试",
            )
        })?;
    let content: OutboxPlaintext = serde_json::from_slice(&plain)
        .map_err(|_| outbox_err("同步发件箱明文内容损坏或含未知字段"))?;
    if content.schema != OUTBOX_SCHEMA {
        return Err(outbox_err("同步发件箱明文 schema 不受支持"));
    }
    validate_entries(&content.entries)?;
    Ok(content.entries)
}

/// 原子写发件箱（`vault::write_json_atomic`，Unix 0600）；空队列不写空文件（移除旧文件）。
pub(crate) fn save_outbox(
    data_dir: &Path,
    vmk: &[u8; 32],
    entries: &[OutboxEntry],
) -> Result<(), KernelError> {
    validate_entries(entries)?;
    let path = outbox_path(data_dir);
    if entries.is_empty() {
        return match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(outbox_storage_err(format!("清除同步发件箱失败：{e}"))),
        };
    }
    let plain = serde_json::to_vec(&OutboxPlaintext {
        schema: OUTBOX_SCHEMA,
        entries: entries.to_vec(),
    })
    .map_err(|e| outbox_storage_err(format!("序列化同步发件箱失败：{e}")))?;
    let key = outbox_key(vmk)?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| outbox_err("同步发件箱加密初始化失败"))?;
    let nonce = random_bytes::<12>();
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plain.as_slice())
        .map_err(|_| outbox_err("同步发件箱密封失败"))?;
    let sealed = SealedOutbox {
        format: OUTBOX_FORMAT.to_string(),
        schema: OUTBOX_SCHEMA,
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ciphertext),
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| outbox_storage_err(format!("创建同步发件箱目录失败：{e}")))?;
    }
    crate::vault::write_json_atomic(&path, &sealed)
        .map_err(|e| outbox_storage_err(format!("写入同步发件箱失败：{e}")))?;
    Ok(())
}

/// 构建入队条目：信封原始字节原样保存（重试原样重发，不重签、不重加密）。
pub(crate) fn make_entry(
    kind: &str,
    peer_device_id: &str,
    envelope: &SyncEnvelope,
    envelope_bytes: &[u8],
    epoch: u32,
    now_ms: u64,
) -> Result<OutboxEntry, KernelError> {
    if envelope_bytes.is_empty() || envelope_bytes.len() > MAX_OUTBOX_ENTRY_BYTES {
        return Err(outbox_err("控制通知信封超过同步发件箱单条上限"));
    }
    Ok(OutboxEntry {
        id: format!("ob_{}", hex::encode(random_bytes::<16>())),
        kind: kind.to_string(),
        peer_device_id: peer_device_id.to_string(),
        envelope_id: envelope.envelope_id.clone(),
        epoch,
        envelope_base64: BASE64_STANDARD.encode(envelope_bytes),
        created_at_ms: now_ms.max(1),
        attempts: 0,
        last_attempt_at_ms: None,
        last_error_code: None,
        next_attempt_at_ms: 0,
    })
}

/// 清理规则：孤儿（`entry.epoch > state.epoch`）与失效目标（不在名册且不是同 epoch 撤销对象）。
pub(crate) fn is_entry_active(state: &SyncState, entry: &OutboxEntry) -> bool {
    if entry.epoch > state.epoch {
        return false;
    }
    if state.peers.contains_key(&entry.peer_device_id) {
        return true;
    }
    entry.kind == OUTBOX_KIND_REVOCATION
        && state
            .revoked
            .iter()
            .any(|record| record.device_id == entry.peer_device_id && record.epoch == entry.epoch)
}

pub(crate) fn cleanup_entries(
    state: &SyncState,
    entries: Vec<OutboxEntry>,
) -> (Vec<OutboxEntry>, usize) {
    let before = entries.len();
    let kept: Vec<OutboxEntry> = entries
        .into_iter()
        .filter(|entry| is_entry_active(state, entry))
        .collect();
    let dropped = before - kept.len();
    (kept, dropped)
}

/// 失败退避：`now + min(30_000 * 2^(attempts-1), 1_800_000)`（attempts 为本次失败后的累计次数）。
pub(crate) fn backoff_next_attempt_at_ms(now_ms: u64, attempts: u32) -> u64 {
    let shift = attempts.saturating_sub(1).min(16);
    let delay = BACKOFF_BASE_MS
        .saturating_mul(1u64 << shift)
        .min(BACKOFF_MAX_MS);
    now_ms.saturating_add(delay)
}

/// 是否存在可尝试条目（每 peer 只看队头；`due_only` 时队头未到期则整条队列跳过）。
pub(crate) fn has_deliverable(entries: &[OutboxEntry], due_only: bool, now_ms: u64) -> bool {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for entry in entries {
        if !seen.insert(entry.peer_device_id.as_str()) {
            continue;
        }
        if !due_only || now_ms >= entry.next_attempt_at_ms {
            return true;
        }
    }
    false
}

pub(crate) struct OutboxDelivery {
    pub attempted: usize,
    pub delivered: usize,
    pub failures: Vec<SyncOutboxFailureView>,
}

/// 每 peer 严格 FIFO 投递：成功或 `sync.relay.replay` 出队并继续同一 peer 下一条；
/// 失败保留并记录 attempts/最后尝试时间/错误码/退避，且不越过该 peer 后续条目；不同 peer 互不阻塞。
pub(crate) fn deliver_entries(
    entries: &mut Vec<OutboxEntry>,
    transport: &mut dyn SyncTransport,
    due_only: bool,
    now_ms: u64,
) -> OutboxDelivery {
    let mut peer_order: Vec<String> = Vec::new();
    let mut queues: BTreeMap<String, VecDeque<usize>> = BTreeMap::new();
    for (index, entry) in entries.iter().enumerate() {
        if !queues.contains_key(&entry.peer_device_id) {
            peer_order.push(entry.peer_device_id.clone());
        }
        queues
            .entry(entry.peer_device_id.clone())
            .or_default()
            .push_back(index);
    }
    let mut delivered_ids: BTreeSet<String> = BTreeSet::new();
    let mut delivered = 0usize;
    let mut failures: Vec<SyncOutboxFailureView> = Vec::new();
    for peer_id in peer_order {
        let Some(queue) = queues.get(&peer_id) else {
            continue;
        };
        let mut cursor = queue.clone();
        while let Some(head) = cursor.front().copied() {
            if due_only && now_ms < entries[head].next_attempt_at_ms {
                break;
            }
            let outcome = match BASE64_STANDARD.decode(entries[head].envelope_base64.as_bytes()) {
                Ok(bytes) if !bytes.is_empty() => transport.put(&peer_id, bytes),
                _ => Err(KernelError::coded(
                    "sync.outbox",
                    "同步发件箱条目信封不是合法 base64",
                )),
            };
            match outcome {
                Ok(()) => {
                    delivered += 1;
                    delivered_ids.insert(entries[head].id.clone());
                    cursor.pop_front();
                }
                Err(err) if err.code() == Some("sync.relay.replay") => {
                    delivered += 1;
                    delivered_ids.insert(entries[head].id.clone());
                    cursor.pop_front();
                }
                Err(err) => {
                    let code = err.code().unwrap_or("sync.transport").to_string();
                    let attempts = entries[head].attempts.saturating_add(1);
                    entries[head].attempts = attempts;
                    entries[head].last_attempt_at_ms = Some(now_ms);
                    entries[head].last_error_code = Some(code.clone());
                    entries[head].next_attempt_at_ms = backoff_next_attempt_at_ms(now_ms, attempts);
                    failures.push(SyncOutboxFailureView {
                        entry_id: entries[head].id.clone(),
                        kind: entries[head].kind.clone(),
                        peer_device_id: entries[head].peer_device_id.clone(),
                        epoch: entries[head].epoch,
                        error_code: code,
                    });
                    break;
                }
            }
        }
    }
    if !delivered_ids.is_empty() {
        entries.retain(|entry| !delivered_ids.contains(&entry.id));
    }
    let attempted = delivered + failures.len();
    OutboxDelivery {
        attempted,
        delivered,
        failures,
    }
}
