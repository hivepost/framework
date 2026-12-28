//! 自托管 HTTP 同步中继（ADR 0090）：服务端信箱状态 + `HttpSyncRelay` 客户端适配器。
//!
//! 中继只按设备邮箱暂存/领取不透明信封（原始字节，密文不经解密），鉴权为
//! 中继令牌 + 设备 Ed25519 自证签名（`deviceId = dv_ + sha256(pubkey)[..16]`）+ 时间窗/nonce 防重放；
//! 邮箱为进程内存态，不落盘、不写事实日志、不持有 VMK。

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use vodozemac::{Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature};

use crate::error::KernelError;
use crate::sync::{
    relay_device_id_for_pubkey, relay_signing_input, relay_verify_payload, valid_device_id,
    RelayPayloadMeta,
};

pub const RELAY_TOKEN_MIN_CHARS: usize = 16;
pub const RELAY_TOKEN_MAX_CHARS: usize = 256;
/// 服务端中继持久化目录（位于宿主 `data_dir` 下，ADR 0093）。
pub const RELAY_STORAGE_DIR_NAME: &str = "sync-relay";
/// 服务端中继持久化状态文件（`storage_dir/state.json`）。
pub const RELAY_STATE_FILE_NAME: &str = "state.json";
pub const RELAY_STATE_FORMAT: &str = "hivepost-sync-relay-state";
pub const RELAY_STATE_SCHEMA: u32 = 1;
/// 桌面端中继配置（位于宿主 `data_dir/sync/relay.json`，ADR 0094）。
pub const RELAY_CONFIG_FORMAT: &str = "hivepost-sync-relay-config";
pub const RELAY_CONFIG_SCHEMA: u32 = 1;
const RELAY_CONFIG_TOKEN_INFO: &[u8] = b"relay-token";
const RELAY_CONFIG_AAD_PREFIX: &str = "hivepost-sync-relay-config-v1|";
pub const RELAY_ENVELOPE_HARD_LIMIT_BYTES: usize = 8 * 1024 * 1024;
pub const RELAY_DEFAULT_MAX_ENVELOPE_BYTES: usize = 1024 * 1024;
pub const RELAY_DEFAULT_MAX_MAILBOX_ENVELOPES: usize = 256;
pub const RELAY_DEFAULT_MAX_MAILBOX_BYTES: usize = 4 * 1024 * 1024;
pub const RELAY_DEFAULT_MAX_MAILBOXES: usize = 1024;
pub const RELAY_DEFAULT_MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;
pub const RELAY_DEFAULT_MAX_REQUESTS_PER_WINDOW: usize = 120;
pub const RELAY_DEFAULT_WINDOW_MS: u64 = 60_000;
pub const RELAY_DEFAULT_CLOCK_SKEW_MS: u64 = 300_000;
pub const RELAY_DEFAULT_REPLAY_WINDOW_MS: u64 = 600_000;

fn relay_err(code: &'static str, message: impl Into<String>) -> KernelError {
    KernelError::coded(code, message)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SyncRelayLimits {
    pub max_envelope_bytes: usize,
    pub max_mailbox_envelopes: usize,
    pub max_mailbox_bytes: usize,
    pub max_mailboxes: usize,
    pub max_total_bytes: usize,
    pub max_requests_per_window: usize,
    pub window_ms: u64,
    pub clock_skew_ms: u64,
    pub replay_window_ms: u64,
}

impl Default for SyncRelayLimits {
    fn default() -> Self {
        Self {
            max_envelope_bytes: RELAY_DEFAULT_MAX_ENVELOPE_BYTES,
            max_mailbox_envelopes: RELAY_DEFAULT_MAX_MAILBOX_ENVELOPES,
            max_mailbox_bytes: RELAY_DEFAULT_MAX_MAILBOX_BYTES,
            max_mailboxes: RELAY_DEFAULT_MAX_MAILBOXES,
            max_total_bytes: RELAY_DEFAULT_MAX_TOTAL_BYTES,
            max_requests_per_window: RELAY_DEFAULT_MAX_REQUESTS_PER_WINDOW,
            window_ms: RELAY_DEFAULT_WINDOW_MS,
            clock_skew_ms: RELAY_DEFAULT_CLOCK_SKEW_MS,
            replay_window_ms: RELAY_DEFAULT_REPLAY_WINDOW_MS,
        }
    }
}

impl SyncRelayLimits {
    pub fn sanitized(self) -> Result<Self, String> {
        if self.max_envelope_bytes == 0 || self.max_envelope_bytes > RELAY_ENVELOPE_HARD_LIMIT_BYTES
        {
            return Err(format!(
                "单封上限必须在 1..={RELAY_ENVELOPE_HARD_LIMIT_BYTES} 字节之间"
            ));
        }
        if self.max_mailbox_envelopes == 0 {
            return Err("邮箱封数上限必须大于 0".into());
        }
        if self.max_mailbox_bytes == 0 {
            return Err("邮箱字节上限必须大于 0".into());
        }
        if self.max_mailboxes == 0 || self.max_total_bytes == 0 {
            return Err("全局邮箱/字节上限必须大于 0".into());
        }
        if self.max_requests_per_window == 0 || self.window_ms == 0 {
            return Err("请求限速参数必须大于 0".into());
        }
        if self.clock_skew_ms == 0 || self.replay_window_ms == 0 {
            return Err("时钟窗与防重放窗必须大于 0".into());
        }
        Ok(self)
    }
}

#[derive(Debug, Clone)]
pub struct SyncRelayConfig {
    pub token: String,
    pub allow_remote: bool,
    pub limits: SyncRelayLimits,
}

impl SyncRelayConfig {
    pub fn new(token: &str, allow_remote: bool, limits: SyncRelayLimits) -> Result<Self, String> {
        let token = token.trim().to_string();
        validate_relay_token(&token)?;
        let limits = limits.sanitized()?;
        Ok(Self {
            token,
            allow_remote,
            limits,
        })
    }
}

pub fn validate_relay_token(token: &str) -> Result<(), String> {
    let len = token.chars().count();
    if !(RELAY_TOKEN_MIN_CHARS..=RELAY_TOKEN_MAX_CHARS).contains(&len) {
        return Err(format!(
            "中继令牌长度必须在 {RELAY_TOKEN_MIN_CHARS}..={RELAY_TOKEN_MAX_CHARS} 字符之间"
        ));
    }
    if token.chars().any(char::is_whitespace) {
        return Err("中继令牌不能包含空白字符".into());
    }
    Ok(())
}

/// 服务端一次中继请求的已解析元数据（由 HTTP 宿主从请求构造）。
pub struct RelayRequestMeta<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub mailbox: &'a str,
    pub loopback: bool,
    pub now_ms: u64,
    pub token: Option<&'a str>,
    pub device_id: Option<&'a str>,
    pub public_key: Option<&'a str>,
    pub timestamp: Option<&'a str>,
    pub nonce: Option<&'a str>,
    pub signature: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayPutResponse {
    pub queued: bool,
    pub mailbox: String,
    pub queued_envelopes: usize,
    pub queued_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayTakeResponse {
    pub mailbox: String,
    pub envelopes: Vec<String>,
}

#[derive(Debug, Clone)]
struct StoredEnvelope {
    queued_at_ms: u64,
    body: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PersistedRelayEnvelope {
    queued_at_ms: u64,
    body_base64: String,
}

/// 服务端中继持久化状态（ADR 0093）：只含不透明信封密文与路由/防重放元数据。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PersistedRelayState {
    format: String,
    schema_version: u32,
    mailboxes: BTreeMap<String, Vec<PersistedRelayEnvelope>>,
    nonces: BTreeMap<String, BTreeMap<String, u64>>,
    digests: BTreeMap<String, BTreeMap<String, u64>>,
    requests: BTreeMap<String, Vec<u64>>,
}

#[derive(Debug, Clone)]
struct RelayInner {
    mailboxes: BTreeMap<String, VecDeque<StoredEnvelope>>,
    mailbox_bytes: BTreeMap<String, usize>,
    total_bytes: usize,
    nonces: BTreeMap<String, BTreeMap<String, u64>>,
    digests: BTreeMap<String, BTreeMap<String, u64>>,
    requests: BTreeMap<String, VecDeque<u64>>,
}

impl RelayInner {
    fn empty() -> Self {
        Self {
            mailboxes: BTreeMap::new(),
            mailbox_bytes: BTreeMap::new(),
            total_bytes: 0,
            nonces: BTreeMap::new(),
            digests: BTreeMap::new(),
            requests: BTreeMap::new(),
        }
    }

    fn prune(&mut self, now_ms: u64, window_ms: u64) {
        self.nonces.retain(|_, map| {
            map.retain(|_, expires| *expires > now_ms);
            !map.is_empty()
        });
        self.digests.retain(|_, map| {
            map.retain(|_, expires| *expires > now_ms);
            !map.is_empty()
        });
        self.requests.retain(|_, queue| {
            while let Some(front) = queue.front().copied() {
                if now_ms.saturating_sub(front) >= window_ms {
                    queue.pop_front();
                } else {
                    break;
                }
            }
            !queue.is_empty()
        });
    }
}

/// 中继运行时：挂在共享 HTTP 宿主 `AppState` 上，默认不启用；可选持久化到本地目录。
pub struct SyncRelayRuntime {
    config: SyncRelayConfig,
    storage_dir: Option<PathBuf>,
    inner: Mutex<RelayInner>,
}

struct RelayAuth {
    device_id: String,
    public_key: String,
    nonce: String,
    body_digest: String,
}

impl SyncRelayRuntime {
    fn normalize_config(config: SyncRelayConfig) -> Result<SyncRelayConfig, KernelError> {
        validate_relay_token(&config.token).map_err(|e| relay_err("sync.relay-disabled", e))?;
        let limits = config
            .limits
            .clone()
            .sanitized()
            .map_err(|e| relay_err("sync.relay-disabled", e))?;
        Ok(SyncRelayConfig { limits, ..config })
    }

    /// 进程内存态中继（不落盘；既有测试/嵌入用，ADR 0090/0093）。
    pub fn new(config: SyncRelayConfig) -> Result<Self, KernelError> {
        let config = Self::normalize_config(config)?;
        Ok(Self {
            config,
            storage_dir: None,
            inner: Mutex::new(RelayInner::empty()),
        })
    }

    /// 持久化中继（ADR 0093）：从 `storage_dir/state.json` 载入邮箱/防重放/限速状态，
    /// 每次接受的 `put`/`take` 先原子落盘再更新内存。
    pub fn open_persistent(
        config: SyncRelayConfig,
        storage_dir: impl Into<PathBuf>,
    ) -> Result<Self, KernelError> {
        let config = Self::normalize_config(config)?;
        let dir = storage_dir.into();
        let inner = load_persisted_inner(&dir, &config.limits, now_ms())?;
        Ok(Self {
            config,
            storage_dir: Some(dir),
            inner: Mutex::new(inner),
        })
    }

    /// 持久化目录（仅 `open_persistent` 返回 `Some`）。
    pub fn storage_dir(&self) -> Option<&Path> {
        self.storage_dir.as_deref()
    }

    pub fn limits(&self) -> &SyncRelayLimits {
        &self.config.limits
    }

    pub fn allow_remote(&self) -> bool {
        self.config.allow_remote
    }

    /// 纯头/令牌/签名校验（不触碰邮箱状态）。
    fn authenticate(&self, meta: &RelayRequestMeta, body: &[u8]) -> Result<RelayAuth, KernelError> {
        if !meta.loopback && !self.config.allow_remote {
            return Err(relay_err(
                "sync.relay-loopback",
                "同步中继默认仅接受回环来源；远程部署需显式允许并置于 HTTPS 反向代理之后",
            ));
        }
        let token = meta
            .token
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| relay_err("sync.relay.auth", "缺少中继访问令牌"))?;
        if !crate::auth::constant_time_eq(token, &self.config.token) {
            return Err(relay_err("sync.relay.auth", "中继访问令牌无效"));
        }
        let device_id = meta
            .device_id
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| relay_err("sync.relay.auth", "缺少设备身份头"))?;
        let public_key = meta
            .public_key
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| relay_err("sync.relay.auth", "缺少设备公钥头"))?;
        let timestamp_raw = meta
            .timestamp
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| relay_err("sync.relay.auth", "缺少请求时间戳"))?;
        let nonce = meta
            .nonce
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| relay_err("sync.relay.auth", "缺少请求 nonce"))?;
        let signature_raw = meta
            .signature
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| relay_err("sync.relay.auth", "缺少设备签名"))?;
        if !valid_device_id(device_id) {
            return Err(relay_err("sync.relay.auth", "设备 id 非法"));
        }
        let nonce_ok = nonce.len() == 32
            && nonce
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase());
        if !nonce_ok {
            return Err(relay_err(
                "sync.relay.auth",
                "请求 nonce 必须为 32 位小写 hex",
            ));
        }
        let timestamp_ms: u64 = timestamp_raw
            .parse()
            .map_err(|_| relay_err("sync.relay.auth", "请求时间戳不是合法毫秒数"))?;
        if meta.now_ms.abs_diff(timestamp_ms) > self.config.limits.clock_skew_ms {
            return Err(relay_err(
                "sync.relay.auth",
                "请求时间戳超出允许的时间窗（防重放）",
            ));
        }
        let derived = relay_device_id_for_pubkey(public_key)?;
        if derived != device_id {
            return Err(relay_err(
                "sync.relay.auth",
                "设备 id 与公钥不一致（设备身份非自证）",
            ));
        }
        let body_digest = sha256_hex(body);
        let signing_input = relay_signing_input(
            meta.method,
            meta.path,
            device_id,
            timestamp_ms,
            nonce,
            &body_digest,
        )?;
        let pubkey = Ed25519PublicKey::from_base64(public_key)
            .map_err(|_| relay_err("sync.relay.auth", "设备公钥无效"))?;
        let signature = Ed25519Signature::from_base64(signature_raw)
            .map_err(|_| relay_err("sync.relay.auth", "设备签名格式无效"))?;
        pubkey
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|_| relay_err("sync.relay.auth", "设备请求签名校验失败"))?;
        Ok(RelayAuth {
            device_id: device_id.to_string(),
            public_key: public_key.to_string(),
            nonce: nonce.to_string(),
            body_digest,
        })
    }

    fn check_replay_and_quota(
        &self,
        inner: &mut RelayInner,
        auth: &RelayAuth,
        now_ms: u64,
    ) -> Result<(), KernelError> {
        let limits = &self.config.limits;
        let nonce_present = inner
            .nonces
            .get(&auth.device_id)
            .map(|map| map.contains_key(&auth.nonce))
            .unwrap_or(false);
        if nonce_present {
            return Err(relay_err("sync.relay.replay", "重复的请求 nonce（防重放）"));
        }
        let count = inner
            .requests
            .get(&auth.device_id)
            .map(VecDeque::len)
            .unwrap_or(0);
        if count >= limits.max_requests_per_window {
            return Err(relay_err(
                "sync.relay.rate-limited",
                "请求过于频繁，已触发每设备滑动窗口限速",
            ));
        }
        inner
            .nonces
            .entry(auth.device_id.clone())
            .or_default()
            .insert(
                auth.nonce.clone(),
                now_ms.saturating_add(limits.replay_window_ms),
            );
        inner
            .requests
            .entry(auth.device_id.clone())
            .or_default()
            .push_back(now_ms);
        Ok(())
    }

    /// 持久化候选状态成功后替换内存；落盘失败不改内存。
    fn commit_candidate(
        &self,
        guard: &mut RelayInner,
        candidate: &RelayInner,
    ) -> Result<(), KernelError> {
        if let Some(dir) = &self.storage_dir {
            persist_relay_inner(dir, &self.config.limits, candidate)?;
        }
        *guard = candidate.clone();
        Ok(())
    }

    pub fn put(
        &self,
        meta: &RelayRequestMeta,
        body: Vec<u8>,
    ) -> Result<RelayPutResponse, KernelError> {
        let auth = self.authenticate(meta, &body)?;
        if !valid_device_id(meta.mailbox) {
            return Err(relay_err("sync.relay.envelope", "目标邮箱设备 id 非法"));
        }
        if body.len() > self.config.limits.max_envelope_bytes {
            return Err(relay_err(
                "sync.relay.too-large",
                format!(
                    "信封或准入包超过单封上限 {} 字节",
                    self.config.limits.max_envelope_bytes
                ),
            ));
        }
        let payload = relay_verify_payload(&body, meta.mailbox, &auth.device_id, &auth.public_key)?;
        let to = match &payload {
            RelayPayloadMeta::Envelope(envelope) => envelope.to.clone(),
            RelayPayloadMeta::Admission(admission) => admission.to.clone(),
        };
        if to != meta.mailbox {
            return Err(relay_err("sync.relay.envelope", "载荷目标设备与邮箱不一致"));
        }
        let limits = self.config.limits.clone();
        let body_len = body.len();
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| relay_err("sync.relay-disabled", "同步中继状态锁不可用"))?;
        let mut next = guard.clone();
        next.prune(meta.now_ms, limits.window_ms);
        self.check_replay_and_quota(&mut next, &auth, meta.now_ms)?;
        let digest_present = next
            .digests
            .get(&auth.device_id)
            .map(|map| map.contains_key(&auth.body_digest))
            .unwrap_or(false);
        if digest_present {
            return Err(relay_err(
                "sync.relay.replay",
                "重复投递相同载荷（防重放窗口内）",
            ));
        }
        let existing_count = next
            .mailboxes
            .get(meta.mailbox)
            .map(VecDeque::len)
            .unwrap_or(0);
        let existing_bytes = next.mailbox_bytes.get(meta.mailbox).copied().unwrap_or(0);
        let mailbox_is_new = existing_count == 0;
        if existing_count + 1 > limits.max_mailbox_envelopes
            || existing_bytes + body_len > limits.max_mailbox_bytes
            || next.total_bytes + body_len > limits.max_total_bytes
            || (mailbox_is_new && next.mailboxes.len() >= limits.max_mailboxes)
        {
            return Err(relay_err(
                "sync.relay.mailbox-full",
                "目标邮箱或中继在途队列已满，请稍后重试",
            ));
        }
        let queued_bytes = existing_bytes + body_len;
        let queued_envelopes = existing_count + 1;
        next.mailboxes
            .entry(meta.mailbox.to_string())
            .or_default()
            .push_back(StoredEnvelope {
                queued_at_ms: meta.now_ms.max(1),
                body,
            });
        next.mailbox_bytes
            .insert(meta.mailbox.to_string(), queued_bytes);
        next.total_bytes += body_len;
        next.digests
            .entry(auth.device_id.clone())
            .or_default()
            .insert(
                auth.body_digest.clone(),
                meta.now_ms.saturating_add(limits.replay_window_ms),
            );
        self.commit_candidate(&mut guard, &next)?;
        Ok(RelayPutResponse {
            queued: true,
            mailbox: meta.mailbox.to_string(),
            queued_envelopes,
            queued_bytes,
        })
    }

    pub fn take(&self, meta: &RelayRequestMeta) -> Result<RelayTakeResponse, KernelError> {
        let auth = self.authenticate(meta, &[])?;
        if !valid_device_id(meta.mailbox) {
            return Err(relay_err("sync.relay.envelope", "邮箱设备 id 非法"));
        }
        if auth.device_id != meta.mailbox {
            return Err(relay_err(
                "sync.relay.forbidden",
                "只有目标设备本人可以领取该邮箱",
            ));
        }
        let limits = self.config.limits.clone();
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| relay_err("sync.relay-disabled", "同步中继状态锁不可用"))?;
        let mut next = guard.clone();
        next.prune(meta.now_ms, limits.window_ms);
        self.check_replay_and_quota(&mut next, &auth, meta.now_ms)?;
        let drained = next
            .mailboxes
            .remove(meta.mailbox)
            .map(|queue| queue.into_iter().collect::<Vec<_>>())
            .unwrap_or_default();
        let removed_bytes = next.mailbox_bytes.remove(meta.mailbox).unwrap_or(0);
        next.total_bytes = next.total_bytes.saturating_sub(removed_bytes);
        self.commit_candidate(&mut guard, &next)?;
        Ok(RelayTakeResponse {
            mailbox: meta.mailbox.to_string(),
            envelopes: drained
                .into_iter()
                .map(|item| BASE64_STANDARD.encode(&item.body))
                .collect(),
        })
    }
}

// ───────────── 服务端中继持久化（ADR 0093）─────────────

fn is_lower_hex_exact(raw: &str, len: usize) -> bool {
    raw.len() == len
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn relay_state_path(dir: &Path) -> PathBuf {
    dir.join(RELAY_STATE_FILE_NAME)
}

fn relay_state_max_bytes(limits: &SyncRelayLimits) -> u64 {
    (limits.max_total_bytes as u64)
        .saturating_mul(2)
        .saturating_add(16 * 1024 * 1024)
}

enum PersistedLoadError {
    Corrupt,
    OverLimit(String),
}

fn decode_persisted_state(
    state: PersistedRelayState,
    limits: &SyncRelayLimits,
    now_ms: u64,
) -> Result<RelayInner, PersistedLoadError> {
    if state.format != RELAY_STATE_FORMAT || state.schema_version != RELAY_STATE_SCHEMA {
        return Err(PersistedLoadError::Corrupt);
    }
    let mut inner = RelayInner::empty();
    for (device_id, envelopes) in state.mailboxes {
        if !valid_device_id(&device_id) {
            return Err(PersistedLoadError::Corrupt);
        }
        if envelopes.is_empty() {
            continue;
        }
        if inner.mailboxes.len() >= limits.max_mailboxes {
            return Err(PersistedLoadError::OverLimit(
                "中继持久化状态超过当前邮箱数量上限，请调高限额或清理状态目录".into(),
            ));
        }
        let mut queue = VecDeque::new();
        let mut bytes = 0usize;
        for item in envelopes {
            let body = BASE64_STANDARD
                .decode(item.body_base64.as_bytes())
                .map_err(|_| PersistedLoadError::Corrupt)?;
            if body.len() > limits.max_envelope_bytes {
                return Err(PersistedLoadError::OverLimit(
                    "中继持久化状态中的信封超过当前单封上限，请调高限额或清理状态目录".into(),
                ));
            }
            bytes += body.len();
            inner.total_bytes = inner.total_bytes.saturating_add(body.len());
            if inner.total_bytes > limits.max_total_bytes {
                return Err(PersistedLoadError::OverLimit(
                    "中继持久化状态超过当前全局在途字节上限，请调高限额或清理状态目录".into(),
                ));
            }
            queue.push_back(StoredEnvelope {
                queued_at_ms: item.queued_at_ms,
                body,
            });
        }
        if queue.len() > limits.max_mailbox_envelopes || bytes > limits.max_mailbox_bytes {
            return Err(PersistedLoadError::OverLimit(
                "中继持久化状态超过当前单邮箱配额，请调高限额或清理状态目录".into(),
            ));
        }
        inner.mailbox_bytes.insert(device_id.clone(), bytes);
        inner.mailboxes.insert(device_id, queue);
    }
    for (device_id, map) in state.nonces {
        if !valid_device_id(&device_id) {
            return Err(PersistedLoadError::Corrupt);
        }
        let mut kept = BTreeMap::new();
        for (nonce, expires) in map {
            if !is_lower_hex_exact(&nonce, 32) {
                return Err(PersistedLoadError::Corrupt);
            }
            if expires > now_ms {
                kept.insert(nonce, expires);
            }
        }
        if !kept.is_empty() {
            inner.nonces.insert(device_id, kept);
        }
    }
    for (device_id, map) in state.digests {
        if !valid_device_id(&device_id) {
            return Err(PersistedLoadError::Corrupt);
        }
        let mut kept = BTreeMap::new();
        for (digest, expires) in map {
            if !is_lower_hex_exact(&digest, 64) {
                return Err(PersistedLoadError::Corrupt);
            }
            if expires > now_ms {
                kept.insert(digest, expires);
            }
        }
        if !kept.is_empty() {
            inner.digests.insert(device_id, kept);
        }
    }
    for (device_id, list) in state.requests {
        if !valid_device_id(&device_id) {
            return Err(PersistedLoadError::Corrupt);
        }
        let mut queue = VecDeque::new();
        for ts in list {
            if now_ms.saturating_sub(ts) < limits.window_ms {
                queue.push_back(ts);
            }
        }
        while queue.len() > limits.max_requests_per_window {
            queue.pop_front();
        }
        if !queue.is_empty() {
            inner.requests.insert(device_id, queue);
        }
    }
    Ok(inner)
}

fn quarantine_state_file(dir: &Path, path: &Path, now_ms: u64) -> Result<(), KernelError> {
    let mut target = dir.join(format!("state.corrupt-{now_ms}.json"));
    let mut suffix = 1u32;
    while target.exists() && suffix < 1000 {
        target = dir.join(format!("state.corrupt-{now_ms}-{suffix}.json"));
        suffix += 1;
    }
    fs::rename(path, &target)
        .map_err(|e| relay_err("sync.relay.storage", format!("隔离损坏的中继状态失败：{e}")))?;
    Ok(())
}

fn load_persisted_inner(
    dir: &Path,
    limits: &SyncRelayLimits,
    now_ms: u64,
) -> Result<RelayInner, KernelError> {
    fs::create_dir_all(dir)
        .map_err(|e| relay_err("sync.relay.storage", format!("创建中继持久化目录失败：{e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    let path = relay_state_path(dir);
    let meta = match fs::metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(RelayInner::empty()),
        Err(e) => {
            return Err(relay_err(
                "sync.relay.storage",
                format!("读取中继持久化状态失败：{e}"),
            ))
        }
    };
    if !meta.is_file() {
        return Err(relay_err(
            "sync.relay.storage",
            "中继持久化状态路径不是普通文件",
        ));
    }
    let max_bytes = relay_state_max_bytes(limits);
    if meta.len() > max_bytes {
        quarantine_state_file(dir, &path, now_ms)?;
        return Ok(RelayInner::empty());
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| relay_err("sync.relay.storage", format!("读取中继持久化状态失败：{e}")))?;
    let parsed: PersistedRelayState = match serde_json::from_str(&raw) {
        Ok(value) => value,
        Err(_) => {
            quarantine_state_file(dir, &path, now_ms)?;
            return Ok(RelayInner::empty());
        }
    };
    if parsed.format != RELAY_STATE_FORMAT || parsed.schema_version < 1 {
        quarantine_state_file(dir, &path, now_ms)?;
        return Ok(RelayInner::empty());
    }
    if parsed.schema_version > RELAY_STATE_SCHEMA {
        return Err(relay_err(
            "sync.relay.storage",
            format!(
                "中继持久化状态 schema {} 高于当前支持版本 {}，拒绝启动以免破坏状态",
                parsed.schema_version, RELAY_STATE_SCHEMA
            ),
        ));
    }
    match decode_persisted_state(parsed, limits, now_ms) {
        Ok(inner) => Ok(inner),
        Err(PersistedLoadError::Corrupt) => {
            quarantine_state_file(dir, &path, now_ms)?;
            Ok(RelayInner::empty())
        }
        Err(PersistedLoadError::OverLimit(message)) => {
            Err(relay_err("sync.relay.storage", message))
        }
    }
}

fn persist_relay_inner(
    dir: &Path,
    limits: &SyncRelayLimits,
    inner: &RelayInner,
) -> Result<(), KernelError> {
    let mut mailboxes = BTreeMap::new();
    for (device_id, queue) in &inner.mailboxes {
        if queue.is_empty() {
            continue;
        }
        let items: Vec<PersistedRelayEnvelope> = queue
            .iter()
            .map(|item| PersistedRelayEnvelope {
                queued_at_ms: item.queued_at_ms,
                body_base64: BASE64_STANDARD.encode(&item.body),
            })
            .collect();
        mailboxes.insert(device_id.clone(), items);
    }
    let nonces = inner
        .nonces
        .iter()
        .filter(|(_, map)| !map.is_empty())
        .map(|(device_id, map)| (device_id.clone(), map.clone()))
        .collect();
    let digests = inner
        .digests
        .iter()
        .filter(|(_, map)| !map.is_empty())
        .map(|(device_id, map)| (device_id.clone(), map.clone()))
        .collect();
    let requests = inner
        .requests
        .iter()
        .filter(|(_, queue)| !queue.is_empty())
        .map(|(device_id, queue)| (device_id.clone(), queue.iter().copied().collect::<Vec<_>>()))
        .collect();
    let state = PersistedRelayState {
        format: RELAY_STATE_FORMAT.to_string(),
        schema_version: RELAY_STATE_SCHEMA,
        mailboxes,
        nonces,
        digests,
        requests,
    };
    let mut bytes = serde_json::to_vec_pretty(&state).map_err(|e| {
        relay_err(
            "sync.relay.storage",
            format!("序列化中继持久化状态失败：{e}"),
        )
    })?;
    bytes.push(b'\n');
    if bytes.len() as u64 > relay_state_max_bytes(limits) {
        return Err(relay_err(
            "sync.relay.storage",
            "中继持久化状态超过容量上限",
        ));
    }
    fs::create_dir_all(dir)
        .map_err(|e| relay_err("sync.relay.storage", format!("创建中继持久化目录失败：{e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    let path = relay_state_path(dir);
    let tmp = dir.join("state.json.tmp");
    {
        use std::io::Write;
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)
        }
        .map_err(|e| relay_err("sync.relay.storage", format!("写入中继持久化状态失败：{e}")))?;
        #[cfg(not(unix))]
        let mut file = fs::File::create(&tmp)
            .map_err(|e| relay_err("sync.relay.storage", format!("写入中继持久化状态失败：{e}")))?;
        file.write_all(&bytes)
            .map_err(|e| relay_err("sync.relay.storage", format!("写入中继持久化状态失败：{e}")))?;
        file.sync_all()
            .map_err(|e| relay_err("sync.relay.storage", format!("写入中继持久化状态失败：{e}")))?;
    }
    fs::rename(&tmp, &path)
        .map_err(|e| relay_err("sync.relay.storage", format!("替换中继持久化状态失败：{e}")))?;
    Ok(())
}

// ───────────── 桌面端中继配置（ADR 0094，VMK 密封 `<data_dir>/sync/relay.json`）─────────────

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncRelayConfigView {
    pub configured: bool,
    pub base_url: Option<String>,
    pub token_fingerprint: Option<String>,
    pub updated_at_ms: Option<u64>,
}

impl SyncRelayConfigView {
    fn unconfigured() -> Self {
        Self {
            configured: false,
            base_url: None,
            token_fingerprint: None,
            updated_at_ms: None,
        }
    }

    fn from_record(record: &SealedRelayConfig) -> Self {
        Self {
            configured: true,
            base_url: Some(record.base_url.clone()),
            token_fingerprint: Some(record.token_fingerprint.clone()),
            updated_at_ms: Some(record.updated_at_ms),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SealedRelayConfig {
    format: String,
    schema: u32,
    base_url: String,
    token_nonce: String,
    token_ciphertext: String,
    token_fingerprint: String,
    updated_at_ms: u64,
}

pub(crate) fn relay_config_path(data_dir: &Path) -> PathBuf {
    data_dir.join("sync").join("relay.json")
}

fn relay_config_key(vmk: &[u8; 32]) -> Result<[u8; 32], KernelError> {
    let hk = Hkdf::<Sha256>::new(Some(b"hivepost-sync-relay-v1"), vmk);
    let mut out = [0u8; 32];
    hk.expand(RELAY_CONFIG_TOKEN_INFO, &mut out)
        .map_err(|_| relay_err("sync.relay-config", "同步中继配置密钥派生失败"))?;
    Ok(out)
}

fn relay_token_fingerprint(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"hivepost-sync-relay-token-fp-v1|");
    hasher.update(token.as_bytes());
    hex::encode(&hasher.finalize()[..8])
}

fn relay_config_aad(base_url: &str) -> Vec<u8> {
    format!("{RELAY_CONFIG_AAD_PREFIX}{base_url}").into_bytes()
}

fn bad_relay_base_url() -> KernelError {
    relay_err(
        "sync.relay-config",
        "同步中继地址只支持 https:// 或本机回环 http://127.0.0.1 / localhost / [::1]（不含路径、查询、凭据）",
    )
}

pub(crate) fn save_relay_config(
    data_dir: &Path,
    vmk: &[u8; 32],
    base_url: &str,
    token: &str,
    now_ms: u64,
) -> Result<SyncRelayConfigView, KernelError> {
    let base_url = validate_relay_base_url(base_url).map_err(|_| bad_relay_base_url())?;
    let token = token.trim();
    validate_relay_token(token).map_err(|e| relay_err("sync.relay-config", e))?;
    let key = relay_config_key(vmk)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| relay_err("sync.relay-config", "同步中继配置加密初始化失败"))?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = relay_config_aad(&base_url);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: token.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| relay_err("sync.relay-config", "同步中继令牌密封失败"))?;
    let record = SealedRelayConfig {
        format: RELAY_CONFIG_FORMAT.to_string(),
        schema: RELAY_CONFIG_SCHEMA,
        base_url,
        token_nonce: hex::encode(nonce_bytes),
        token_ciphertext: hex::encode(ciphertext),
        token_fingerprint: relay_token_fingerprint(token),
        updated_at_ms: now_ms.max(1),
    };
    let path = relay_config_path(data_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| relay_err("sync.relay.storage", format!("创建同步配置目录失败：{e}")))?;
    }
    crate::vault::write_json_atomic(&path, &record)
        .map_err(|e| relay_err("sync.relay.storage", format!("写入同步中继配置失败：{e}")))?;
    Ok(SyncRelayConfigView::from_record(&record))
}

fn load_relay_config_record(data_dir: &Path) -> Result<Option<SealedRelayConfig>, KernelError> {
    let path = relay_config_path(data_dir);
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(relay_err(
                "sync.relay.storage",
                format!("读取同步中继配置失败：{e}"),
            ))
        }
    };
    let record: SealedRelayConfig = serde_json::from_str(&raw).map_err(|_| {
        relay_err(
            "sync.relay-config",
            "同步中继配置损坏、格式不符或含未知字段",
        )
    })?;
    if record.format != RELAY_CONFIG_FORMAT || record.schema != RELAY_CONFIG_SCHEMA {
        return Err(relay_err(
            "sync.relay-config",
            "同步中继配置格式或版本不受支持",
        ));
    }
    let normalized = validate_relay_base_url(&record.base_url).map_err(|_| bad_relay_base_url())?;
    if normalized != record.base_url {
        return Err(bad_relay_base_url());
    }
    let nonce = hex::decode(&record.token_nonce)
        .map_err(|_| relay_err("sync.relay-config", "同步中继配置 nonce 非法"))?;
    if nonce.len() != 12 {
        return Err(relay_err(
            "sync.relay-config",
            "同步中继配置 nonce 长度非法",
        ));
    }
    let ciphertext = hex::decode(&record.token_ciphertext)
        .map_err(|_| relay_err("sync.relay-config", "同步中继令牌密文非法"))?;
    if ciphertext.len() < 16 {
        return Err(relay_err("sync.relay-config", "同步中继令牌密文非法"));
    }
    if !is_lower_hex_exact(&record.token_fingerprint, 16) {
        return Err(relay_err("sync.relay-config", "同步中继令牌指纹非法"));
    }
    if record.updated_at_ms == 0 {
        return Err(relay_err("sync.relay-config", "同步中继配置时间戳非法"));
    }
    Ok(Some(record))
}

/// 校验配置记录并在内存解封令牌（不返回明文）；用于状态读取与客户端构造共用。
fn unseal_relay_token(
    record: &SealedRelayConfig,
    vmk: &[u8; 32],
) -> Result<(String, String), KernelError> {
    let key = relay_config_key(vmk)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| relay_err("sync.relay-config", "同步中继配置解密初始化失败"))?;
    let nonce = hex::decode(&record.token_nonce)
        .map_err(|_| relay_err("sync.relay-config", "同步中继配置 nonce 非法"))?;
    let ciphertext = hex::decode(&record.token_ciphertext)
        .map_err(|_| relay_err("sync.relay-config", "同步中继令牌密文非法"))?;
    let aad = relay_config_aad(&record.base_url);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            relay_err(
                "sync.relay-config",
                "同步中继令牌解封失败（保险柜密钥不匹配或配置被改动）",
            )
        })?;
    let token = String::from_utf8(plaintext)
        .map_err(|_| relay_err("sync.relay-config", "同步中继令牌密文内容非法"))?;
    validate_relay_token(&token).map_err(|e| relay_err("sync.relay-config", e))?;
    Ok((record.base_url.clone(), token))
}

pub(crate) fn relay_config_status(
    data_dir: &Path,
    vmk: &[u8; 32],
) -> Result<SyncRelayConfigView, KernelError> {
    match load_relay_config_record(data_dir)? {
        Some(record) => {
            // 解封一次以验证 AAD 绑定（baseUrl 未被篡改）与 VMK 匹配；明文令牌即用即弃。
            let _ = unseal_relay_token(&record, vmk)?;
            Ok(SyncRelayConfigView::from_record(&record))
        }
        None => Ok(SyncRelayConfigView::unconfigured()),
    }
}

pub(crate) fn clear_relay_config(data_dir: &Path) -> Result<SyncRelayConfigView, KernelError> {
    let path = relay_config_path(data_dir);
    match fs::remove_file(&path) {
        Ok(()) => Ok(SyncRelayConfigView::unconfigured()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(SyncRelayConfigView::unconfigured())
        }
        Err(e) => Err(relay_err(
            "sync.relay.storage",
            format!("清除同步中继配置失败：{e}"),
        )),
    }
}

/// 解封桌面端中继配置：返回 `(baseUrl, token)`（仅调用方在内存即用即弃，不缓存/不返回给前端）。
pub(crate) fn load_relay_client_secret(
    data_dir: &Path,
    vmk: &[u8; 32],
) -> Result<(String, String), KernelError> {
    let record = load_relay_config_record(data_dir)?.ok_or_else(|| {
        relay_err(
            "sync.relay-not-configured",
            "尚未配置同步中继：请先在「同步与设备」面板保存中继地址与访问令牌",
        )
    })?;
    unseal_relay_token(&record, vmk)
}

// ───────────── 客户端适配器 ─────────────

/// HTTP 同步中继客户端：实现 `SyncTransport`，按设备签名请求投递/领取信封。
pub struct HttpSyncRelay {
    base_url: String,
    token: String,
    device_id: String,
    device_secret: Ed25519SecretKey,
    agent: ureq::Agent,
}

impl fmt::Debug for HttpSyncRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpSyncRelay")
            .field("base_url", &self.base_url)
            .field("device_id", &self.device_id)
            .field("token", &"<redacted>")
            .finish()
    }
}

fn validate_relay_base_url(raw: &str) -> Result<String, KernelError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(relay_err("sync.transport", "同步中继地址为空或过长"));
    }
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| relay_err("sync.transport", "同步中继地址缺少协议"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(relay_err("sync.transport", "同步中继地址只支持 http(s)"));
    }
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.chars().any(char::is_whitespace)
    {
        return Err(relay_err(
            "sync.transport",
            "同步中继地址只能是 scheme://host[:port]（不含路径、查询、凭据）",
        ));
    }
    let host = if rest.starts_with('[') {
        rest.split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or_default()
    } else {
        rest.split(':').next().unwrap_or("").to_string()
    };
    if host.is_empty() {
        return Err(relay_err("sync.transport", "同步中继地址缺少主机名"));
    }
    if scheme == "http" {
        let loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]");
        if !loopback {
            return Err(relay_err(
                "sync.transport",
                "明文 HTTP 同步中继只允许回环地址；远程必须使用 HTTPS",
            ));
        }
    }
    Ok(format!("{scheme}://{rest}"))
}

impl HttpSyncRelay {
    pub fn new(
        base_url: &str,
        relay_token: &str,
        device_id: &str,
        device_ed25519_secret_b64: &str,
    ) -> Result<Self, KernelError> {
        let base_url = validate_relay_base_url(base_url)?;
        if relay_token.trim().is_empty() {
            return Err(relay_err("sync.transport", "同步中继令牌不能为空"));
        }
        if !valid_device_id(device_id) {
            return Err(relay_err("sync.transport", "同步设备 id 非法"));
        }
        let device_secret = Ed25519SecretKey::from_base64(device_ed25519_secret_b64)
            .map_err(|_| relay_err("sync.transport", "同步设备签名私钥不可用"))?;
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .new_agent();
        Ok(Self {
            base_url,
            token: relay_token.trim().to_string(),
            device_id: device_id.to_string(),
            device_secret,
            agent,
        })
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn mailbox_path(mailbox_device_id: &str) -> Result<String, KernelError> {
        if !valid_device_id(mailbox_device_id) {
            return Err(relay_err("sync.transport", "邮箱设备 id 非法"));
        }
        Ok(format!("/api/sync/relay/mailboxes/{mailbox_device_id}"))
    }

    fn signed_headers(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<Vec<(&'static str, String)>, KernelError> {
        let mut nonce_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = hex::encode(nonce_bytes);
        let timestamp_ms = now_ms();
        let body_digest = sha256_hex(body);
        let signing_input = relay_signing_input(
            method,
            path,
            &self.device_id,
            timestamp_ms,
            &nonce,
            &body_digest,
        )?;
        let signature = self
            .device_secret
            .sign(signing_input.as_bytes())
            .to_base64();
        let public_key = self.device_secret.public_key().to_base64();
        Ok(vec![
            ("X-Hivepost-Relay-Token", self.token.clone()),
            ("X-Hivepost-Device", self.device_id.clone()),
            ("X-Hivepost-Public-Key", public_key),
            ("X-Hivepost-Timestamp", timestamp_ms.to_string()),
            ("X-Hivepost-Nonce", nonce),
            ("X-Hivepost-Signature", signature),
        ])
    }

    fn map_http_failure(status: u16, body: &str) -> KernelError {
        if let Ok(value) = serde_json::from_str::<Value>(body) {
            if let Some(code) = value.get("code").and_then(Value::as_str) {
                let static_code = match code {
                    "sync.relay-disabled" => Some("sync.relay-disabled"),
                    "sync.relay-loopback" => Some("sync.relay-loopback"),
                    "sync.relay.auth" => Some("sync.relay.auth"),
                    "sync.relay.forbidden" => Some("sync.relay.forbidden"),
                    "sync.relay.envelope" => Some("sync.relay.envelope"),
                    "sync.relay.replay" => Some("sync.relay.replay"),
                    "sync.relay.too-large" => Some("sync.relay.too-large"),
                    "sync.relay.mailbox-full" => Some("sync.relay.mailbox-full"),
                    "sync.relay.rate-limited" => Some("sync.relay.rate-limited"),
                    "sync.transport" => Some("sync.transport"),
                    _ => None,
                };
                if let Some(static_code) = static_code {
                    let message = value
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("同步中继请求被拒绝");
                    return relay_err(static_code, message);
                }
            }
        }
        relay_err(
            "sync.transport",
            format!("同步中继返回 HTTP {status}（响应不可解析）"),
        )
    }

    fn send(
        &self,
        method: &str,
        mailbox_device_id: &str,
        body: Option<&[u8]>,
    ) -> Result<Value, KernelError> {
        let path = Self::mailbox_path(mailbox_device_id)?;
        let payload = body.unwrap_or(&[]);
        let headers = self.signed_headers(method, &path, payload)?;
        let url = format!("{}{}", self.base_url, path);
        let mut response = if method == "PUT" {
            let mut request = self
                .agent
                .put(&url)
                .header("Accept", "application/json")
                .header("Content-Type", "application/octet-stream");
            for (name, value) in &headers {
                request = request.header(*name, value.as_str());
            }
            request
                .send(payload)
                .map_err(|e| relay_err("sync.transport", format!("同步中继请求失败：{e}")))?
        } else {
            let mut request = self.agent.get(&url).header("Accept", "application/json");
            for (name, value) in &headers {
                request = request.header(*name, value.as_str());
            }
            request
                .call()
                .map_err(|e| relay_err("sync.transport", format!("同步中继请求失败：{e}")))?
        };
        let status = response.status().as_u16();
        let text = response
            .body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_to_string()
            .map_err(|_| relay_err("sync.transport", "读取同步中继响应失败"))?;
        if status != 200 {
            return Err(Self::map_http_failure(status, &text));
        }
        serde_json::from_str::<Value>(&text)
            .map_err(|_| relay_err("sync.transport", "同步中继响应不是合法 JSON"))
    }
}

impl crate::sync::SyncTransport for HttpSyncRelay {
    fn put(&mut self, mailbox_device_id: &str, envelope: Vec<u8>) -> Result<(), KernelError> {
        let value = self.send("PUT", mailbox_device_id, Some(&envelope))?;
        if value.get("queued").and_then(Value::as_bool) != Some(true) {
            return Err(relay_err("sync.transport", "同步中继未确认入队"));
        }
        Ok(())
    }

    fn take(&mut self, mailbox_device_id: &str) -> Result<Vec<Vec<u8>>, KernelError> {
        let value = self.send("GET", mailbox_device_id, None)?;
        let items = value
            .get("envelopes")
            .and_then(Value::as_array)
            .ok_or_else(|| relay_err("sync.transport", "同步中继响应缺少 envelopes"))?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let raw = item
                .as_str()
                .ok_or_else(|| relay_err("sync.transport", "同步中继 envelope 项不是字符串"))?;
            let bytes = BASE64_STANDARD
                .decode(raw)
                .map_err(|_| relay_err("sync.transport", "同步中继 envelope 不是合法 base64"))?;
            out.push(bytes);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{LocalOutboxTransport, SyncTransport};

    #[test]
    fn relay_config_requires_strong_token_and_valid_limits() {
        assert!(validate_relay_token("short").is_err());
        assert!(validate_relay_token("with space 1234567890").is_err());
        assert!(validate_relay_token("0123456789abcdef").is_ok());
        assert!(SyncRelayConfig::new("", false, SyncRelayLimits::default()).is_err());
        assert!(
            SyncRelayConfig::new("0123456789abcdef", false, SyncRelayLimits::default()).is_ok()
        );
        let limits = SyncRelayLimits {
            max_envelope_bytes: RELAY_ENVELOPE_HARD_LIMIT_BYTES + 1,
            ..Default::default()
        };
        assert!(SyncRelayConfig::new("0123456789abcdef", false, limits).is_err());
        let limits = SyncRelayLimits {
            max_requests_per_window: 0,
            ..Default::default()
        };
        assert!(SyncRelayConfig::new("0123456789abcdef", false, limits).is_err());
    }

    #[test]
    fn relay_base_url_allows_https_or_loopback_http_only() {
        assert!(validate_relay_base_url("https://relay.example.test").is_ok());
        assert!(validate_relay_base_url("https://relay.example.test:8443/").is_ok());
        assert!(validate_relay_base_url("http://127.0.0.1:4318").is_ok());
        assert!(validate_relay_base_url("http://localhost:4318").is_ok());
        assert!(validate_relay_base_url("http://[::1]:4318").is_ok());
        assert!(validate_relay_base_url("http://relay.example.test").is_err());
        assert!(validate_relay_base_url("ftp://relay.example.test").is_err());
        assert!(validate_relay_base_url("https://relay.example.test/path").is_err());
        assert!(validate_relay_base_url("https://user:pass@relay.example.test").is_err());
        assert!(validate_relay_base_url("https://relay.example.test?x=1").is_err());
        assert!(validate_relay_base_url("").is_err());
    }

    #[test]
    fn relay_loopback_policy_rejects_remote_when_not_allowed() {
        let config =
            SyncRelayConfig::new("0123456789abcdef", false, SyncRelayLimits::default()).unwrap();
        let runtime = SyncRelayRuntime::new(config).unwrap();
        let meta = RelayRequestMeta {
            method: "GET",
            path: "/api/sync/relay/mailboxes/dv_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            mailbox: "dv_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            loopback: false,
            now_ms: now_ms(),
            token: Some("0123456789abcdef"),
            device_id: None,
            public_key: None,
            timestamp: None,
            nonce: None,
            signature: None,
        };
        let err = runtime.take(&meta).unwrap_err();
        assert_eq!(err.code(), Some("sync.relay-loopback"));

        let remote_ok =
            SyncRelayConfig::new("0123456789abcdef", true, SyncRelayLimits::default()).unwrap();
        let runtime = SyncRelayRuntime::new(remote_ok).unwrap();
        let err = runtime.take(&meta).unwrap_err();
        assert_eq!(err.code(), Some("sync.relay.auth"));
    }

    #[test]
    fn local_outbox_transport_is_fifo_and_validates_mailbox() {
        let mut outbox = LocalOutboxTransport::new();
        let mailbox = "dv_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        outbox.put(mailbox, b"one".to_vec()).unwrap();
        outbox.put(mailbox, b"two".to_vec()).unwrap();
        assert_eq!(outbox.queued_envelopes(), 2);
        assert_eq!(outbox.queued_for(mailbox), 2);
        assert_eq!(
            outbox.take(mailbox).unwrap(),
            vec![b"one".to_vec(), b"two".to_vec()]
        );
        assert_eq!(outbox.queued_envelopes(), 0);
        assert_eq!(
            outbox.put("bad", b"x".to_vec()).unwrap_err().code(),
            Some("sync.transport")
        );
        assert_eq!(
            outbox.take("bad").unwrap_err().code(),
            Some("sync.transport")
        );
    }

    #[test]
    fn relay_limits_reject_oversized_body_before_parse() {
        let limits = SyncRelayLimits {
            max_envelope_bytes: 16,
            ..Default::default()
        };
        let config = SyncRelayConfig::new("0123456789abcdef", false, limits).unwrap();
        let runtime = SyncRelayRuntime::new(config).unwrap();
        let secret = Ed25519SecretKey::new();
        let public_key = secret.public_key().to_base64();
        let device_id = relay_device_id_for_pubkey(&public_key).unwrap();
        let mailbox = "dv_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let body = b"not-json-over-limit".to_vec();
        let path = format!("/api/sync/relay/mailboxes/{mailbox}");
        let timestamp = now_ms();
        let nonce = "0123456789abcdef0123456789abcdef";
        let digest = sha256_hex(&body);
        let input =
            relay_signing_input("PUT", &path, &device_id, timestamp, nonce, &digest).unwrap();
        let signature = secret.sign(input.as_bytes()).to_base64();
        let ts = timestamp.to_string();
        let meta = RelayRequestMeta {
            method: "PUT",
            path: &path,
            mailbox,
            loopback: true,
            now_ms: timestamp,
            token: Some("0123456789abcdef"),
            device_id: Some(&device_id),
            public_key: Some(&public_key),
            timestamp: Some(&ts),
            nonce: Some(nonce),
            signature: Some(&signature),
        };
        let err = runtime.put(&meta, body).unwrap_err();
        assert_eq!(err.code(), Some("sync.relay.too-large"));
    }

    #[test]
    fn relay_digest_dedupe_rejects_identical_payload() {
        // 同设备同载荷重复投递：第二次在同一防重放窗内被拒绝。
        let limits = SyncRelayLimits {
            max_envelope_bytes: 4096,
            ..Default::default()
        };
        let config = SyncRelayConfig::new("0123456789abcdef", false, limits).unwrap();
        let runtime = SyncRelayRuntime::new(config).unwrap();
        let secret = Ed25519SecretKey::new();
        let public_key = secret.public_key().to_base64();
        let device_id = relay_device_id_for_pubkey(&public_key).unwrap();
        let curve_secret = vodozemac::Curve25519SecretKey::new();
        let curve_public = vodozemac::Curve25519PublicKey::from(&curve_secret).to_base64();
        let enrollment = crate::sync::create_ephemeral_enrollment(now_ms()).unwrap();
        let peer = crate::sync::SyncPeer {
            device_id: enrollment.device_id.clone(),
            ed25519: enrollment.ed25519.clone(),
            curve25519: enrollment.curve25519.clone(),
            role: "replica".into(),
            epoch: 1,
            authorized_at_ms: 1,
            fingerprint: enrollment.fingerprint.clone(),
        };
        let state = crate::sync::SyncState {
            schema: 1,
            role: crate::sync::SyncRole::Primary,
            person_id: Some("pn_0123456789abcdef".into()),
            root_ed25519: Some(public_key.clone()),
            device_id: device_id.clone(),
            device_ed25519_secret: secret.to_base64(),
            device_ed25519: public_key.clone(),
            device_curve25519_secret: hex::encode(*curve_secret.to_bytes()),
            device_curve25519: curve_public,
            primary_device_id: Some(device_id.clone()),
            epoch: 1,
            authorization: None,
            peers: BTreeMap::from([(peer.device_id.clone(), peer)]),
            acks: BTreeMap::new(),
            revoked: Vec::new(),
            revoked_self_at_ms: None,
            protocols: BTreeMap::new(),
            promotion: None,
        };
        let (_, bytes) =
            crate::sync::sign_batch_envelope(&state, &enrollment.device_id, &[], now_ms()).unwrap();
        let path = format!("/api/sync/relay/mailboxes/{}", enrollment.device_id);
        let send = |nonce: &str, ts_ms: u64| -> Result<RelayPutResponse, KernelError> {
            let digest = sha256_hex(&bytes);
            let input =
                relay_signing_input("PUT", &path, &device_id, ts_ms, nonce, &digest).unwrap();
            let signature = secret.sign(input.as_bytes()).to_base64();
            let ts = ts_ms.to_string();
            let meta = RelayRequestMeta {
                method: "PUT",
                path: &path,
                mailbox: &enrollment.device_id,
                loopback: true,
                now_ms: ts_ms,
                token: Some("0123456789abcdef"),
                device_id: Some(&device_id),
                public_key: Some(&public_key),
                timestamp: Some(&ts),
                nonce: Some(nonce),
                signature: Some(&signature),
            };
            runtime.put(&meta, bytes.clone())
        };
        let first = send("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", now_ms()).unwrap();
        assert!(first.queued);
        let replay = send("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", now_ms()).unwrap_err();
        assert_eq!(replay.code(), Some("sync.relay.replay"));
        // 同 nonce 重放即使换载荷也被拒。
        let nonce_replay = send("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", now_ms()).unwrap_err();
        assert_eq!(nonce_replay.code(), Some("sync.relay.replay"));
    }

    #[test]
    fn open_persistent_creates_directory_ignores_tmp_and_rejects_future_schema() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(RELAY_STORAGE_DIR_NAME);
        let config =
            SyncRelayConfig::new("0123456789abcdef", false, SyncRelayLimits::default()).unwrap();
        let runtime = SyncRelayRuntime::open_persistent(config.clone(), &dir).unwrap();
        assert!(dir.is_dir(), "持久化目录应按需创建");
        assert!(
            !dir.join(RELAY_STATE_FILE_NAME).exists(),
            "首次打开不应写入空状态文件"
        );
        assert_eq!(runtime.storage_dir(), Some(dir.as_path()));
        drop(runtime);

        // 进程崩溃残留的 state.json.tmp 被忽略，不影响打开。
        fs::write(dir.join("state.json.tmp"), b"partial").unwrap();
        let again = SyncRelayRuntime::open_persistent(config.clone(), &dir).unwrap();
        assert_eq!(again.storage_dir(), Some(dir.as_path()));
        drop(again);

        // 未来 schema：拒绝打开且原文件不被隔离/覆盖。
        let future = serde_json::json!({
            "format": RELAY_STATE_FORMAT,
            "schemaVersion": 2,
            "mailboxes": {},
            "nonces": {},
            "digests": {},
            "requests": {}
        });
        fs::write(
            dir.join(RELAY_STATE_FILE_NAME),
            serde_json::to_vec(&future).unwrap(),
        )
        .unwrap();
        let before = fs::read(dir.join(RELAY_STATE_FILE_NAME)).unwrap();
        let err = SyncRelayRuntime::open_persistent(config, &dir)
            .err()
            .expect("未来 schema 必须拒绝打开");
        assert_eq!(err.code(), Some("sync.relay.storage"), "{err}");
        assert_eq!(
            fs::read(dir.join(RELAY_STATE_FILE_NAME)).unwrap(),
            before,
            "未来 schema 状态文件不得被改动"
        );
    }
}
