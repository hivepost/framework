//! Webhook 订阅与签名投递（API/集成基线）：
//! - 订阅事件源复用宿主白名单 `HOST_EVENT_KINDS` 与内核 `event_catalog().published_events`
//!   （宿主事件 + 已声明的插件自定义事件，不另建事件类型）；
//! - 事件总线 `events::publish_event` 追加 `data/ops/webhook-events.jsonl`（0600、限长），
//!   后台 worker 原子取走队列并扇出到匹配订阅；待投递载荷单独存放在
//!   `data/ops/webhook-payloads/`，投递记录只保留元信息/状态码/错误码/载荷摘要，终态即删除；
//! - 每订阅随机 `whsec_*` 密钥以 HSM 派生密钥 AES-256-GCM 密封落盘
//!   `data/ops/webhooks.json`（0600、原子写），创建/轮换仅回显一次，列表/审计不回显；
//! - 请求签名 `X-HivePost-Signature: sha256=<HMAC-SHA256("<timestamp>.<body>")>`；
//!   失败最多 3 次指数退避重试、每订阅 60 秒滑动窗口最多 20 次投递尝试、待投递上限 100；
//! - 控制台创建/更新/轮换/删除/测试写 `integration.webhook.*` 实例审计。

use super::api_tokens::now_ms;
use super::logging::RequestContext;
use super::web::PlatformWebState;
use super::workspace::json_error;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use hivepost_core::digest::content_sha256_hex;
use hivepost_core::manifest::HOST_EVENT_KINDS;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as Sha2Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

const STATE_REL: &str = "ops/webhooks.json";
const QUEUE_REL: &str = "ops/webhook-events.jsonl";
const QUEUE_PROCESSING_EXT: &str = "processing.jsonl";
const PAYLOADS_REL: &str = "ops/webhook-payloads";
const STATE_SCHEMA: u32 = 1;
const MAX_STATE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_QUEUE_BYTES: u64 = 256 * 1024;
const MAX_QUEUE_RECORDS: usize = 200;
pub const MAX_WEBHOOKS: usize = 16;
pub const MAX_EVENT_KINDS: usize = 16;
const MAX_NAME_CHARS: usize = 60;
const MAX_URL_CHARS: usize = 300;
const MAX_PAYLOAD_BYTES: usize = 8 * 1024;
const MAX_PENDING: usize = 100;
const MAX_DELIVERIES: usize = 100;
const SECRET_PREFIX: &str = "whsec_";
const SECRET_RANDOM_BYTES: usize = 32;
const MAX_ATTEMPTS: u32 = 3;
const RETRY_BASE_MS: u64 = 1000;
const RATE_LIMIT_WINDOW_MS: u64 = 60 * 1000;
const RATE_LIMIT_MAX_ATTEMPTS: usize = 20;
const RATE_LIMIT_BACKOFF_MS: u64 = 5000;
const WORKER_INTERVAL_MS: u64 = 500;
const MAX_BATCH_PER_TICK: usize = 8;
const HTTP_TIMEOUT_SECS: u64 = 5;
const MAX_RESPONSE_BYTES: usize = 8192;
const SEAL_SALT: &[u8] = b"hivepost/webhook-seal/v1";
const SEAL_INFO: &[u8] = b"hivepost-webhook-secret-aes256gcm";
const SEAL_AAD_PREFIX: &[u8] = b"hivepost/webhook-secret/v1:";
const SECRET_HASH_DOMAIN: &str = "hivepost/webhook-secret/v1:";

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookSubscription {
    pub webhook_id: String,
    pub name: String,
    pub url: String,
    pub event_kinds: Vec<String>,
    pub enabled: bool,
    pub secret_ciphertext: String,
    pub secret_nonce: String,
    pub secret_version: u32,
    pub secret_hint: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl WebhookSubscription {
    pub fn view(&self, deliveries: &[WebhookDelivery]) -> Value {
        let own: Vec<&WebhookDelivery> = deliveries
            .iter()
            .filter(|item| item.webhook_id == self.webhook_id)
            .collect();
        let latest = own.first();
        let failure_count = own.iter().filter(|item| item.status == "failed").count();
        let pending_count = own.iter().filter(|item| item.status == "pending").count();
        let last_attempt_at_ms = latest.map(|item| {
            item.attempts
                .last()
                .map(|attempt| attempt.at_ms)
                .unwrap_or(item.created_at_ms)
        });
        json!({
            "webhookId": self.webhook_id,
            "name": self.name,
            "url": self.url,
            "eventKinds": self.event_kinds,
            "enabled": self.enabled,
            "secretHint": self.secret_hint,
            "secretVersion": self.secret_version,
            "createdAtMs": self.created_at_ms,
            "updatedAtMs": self.updated_at_ms,
            "lastStatus": latest.map(|item| item.status.clone()),
            "lastHttpStatus": latest.and_then(|item| item.last_http_status),
            "lastErrorCode": latest.and_then(|item| item.last_error_code.clone()),
            "lastAttemptAtMs": last_attempt_at_ms,
            "failureCount": failure_count,
            "pendingCount": pending_count,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeliveryAttempt {
    at_ms: u64,
    attempt: u32,
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error_code: Option<String>,
    duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookDelivery {
    pub delivery_id: String,
    pub webhook_id: String,
    pub event_kind: String,
    pub event_at_ms: u64,
    pub created_at_ms: u64,
    /// `pending` | `delivered` | `failed` | `testing`（手动测试进行中，worker 不接管）
    pub status: String,
    pub attempt: u32,
    pub next_attempt_at_ms: u64,
    #[serde(default)]
    pub attempts: Vec<DeliveryAttempt>,
    pub payload_sha256: String,
    pub payload_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_code: Option<String>,
}

impl WebhookDelivery {
    fn view(&self) -> Value {
        json!({
            "deliveryId": self.delivery_id,
            "webhookId": self.webhook_id,
            "eventKind": self.event_kind,
            "eventAtMs": self.event_at_ms,
            "createdAtMs": self.created_at_ms,
            "status": self.status,
            "attempt": self.attempt,
            "nextAttemptAtMs": self.next_attempt_at_ms,
            "payloadSha256": self.payload_sha256,
            "payloadBytes": self.payload_bytes,
            "lastHttpStatus": self.last_http_status,
            "lastErrorCode": self.last_error_code,
            "attempts": self.attempts,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebhookState {
    #[serde(default = "default_schema")]
    schema: u32,
    #[serde(default)]
    subscriptions: Vec<WebhookSubscription>,
    #[serde(default)]
    deliveries: Vec<WebhookDelivery>,
}

fn default_schema() -> u32 {
    STATE_SCHEMA
}

impl Default for WebhookState {
    fn default() -> Self {
        Self {
            schema: STATE_SCHEMA,
            subscriptions: Vec::new(),
            deliveries: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub struct WebhookStore {
    data_dir: PathBuf,
    path: PathBuf,
    state: WebhookState,
    disk_signature: Option<(u128, u64)>,
}

impl WebhookStore {
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join(STATE_REL);
        let state = read_state(&path);
        let disk_signature = file_signature(&path);
        Self {
            data_dir: data_dir.to_path_buf(),
            path,
            state,
            disk_signature,
        }
    }

    fn reload_if_changed(&mut self) {
        let signature = file_signature(&self.path);
        if signature != self.disk_signature {
            self.state = read_state(&self.path);
            self.disk_signature = signature;
        }
    }

    fn save(&mut self) {
        let Some(parent) = self.path.parent() else {
            return;
        };
        if fs::create_dir_all(parent).is_err() {
            return;
        }
        self.state.schema = STATE_SCHEMA;
        let Ok(body) = serde_json::to_vec(&self.state) else {
            return;
        };
        let tmp = self.path.with_extension("json.tmp");
        if fs::write(&tmp, &body).is_err() {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        if fs::rename(&tmp, &self.path).is_ok() {
            self.disk_signature = file_signature(&self.path);
        }
    }

    fn prune_deliveries(&mut self) {
        let pending_ids: HashSet<String> = self
            .state
            .deliveries
            .iter()
            .filter(|item| item.status == "pending")
            .take(MAX_PENDING)
            .map(|item| item.delivery_id.clone())
            .collect();
        let terminal_budget = MAX_DELIVERIES.saturating_sub(pending_ids.len());
        let terminal_ids: HashSet<String> = self
            .state
            .deliveries
            .iter()
            .filter(|item| item.status != "pending")
            .take(terminal_budget)
            .map(|item| item.delivery_id.clone())
            .collect();
        let mut removed = Vec::new();
        let mut kept = Vec::with_capacity(self.state.deliveries.len());
        for item in self.state.deliveries.drain(..) {
            if pending_ids.contains(&item.delivery_id) || terminal_ids.contains(&item.delivery_id) {
                kept.push(item);
            } else {
                removed.push(item.delivery_id);
            }
        }
        self.state.deliveries = kept;
        for delivery_id in removed {
            drop_payload(&self.data_dir, &delivery_id);
        }
    }

    fn fanout(&mut self, events: &[QueuedEvent], now_ms: u64) -> usize {
        let mut created = 0usize;
        for event in events {
            for sub in self.state.subscriptions.clone() {
                if !sub.enabled || !sub.event_kinds.contains(&event.kind) {
                    continue;
                }
                let pending_count = self
                    .state
                    .deliveries
                    .iter()
                    .filter(|item| item.status == "pending")
                    .count();
                if pending_count >= MAX_PENDING {
                    break;
                }
                let mut id_bytes = [0u8; 12];
                OsRng.fill_bytes(&mut id_bytes);
                let delivery_id = format!("whd_{}", hex::encode(id_bytes));
                if !store_payload(&self.data_dir, &delivery_id, &event.payload) {
                    continue;
                }
                let payload_bytes = event.payload.to_string().into_bytes();
                self.state.deliveries.insert(
                    0,
                    WebhookDelivery {
                        delivery_id,
                        webhook_id: sub.webhook_id.clone(),
                        event_kind: event.kind.clone(),
                        event_at_ms: event.at_ms,
                        created_at_ms: now_ms,
                        status: "pending".to_string(),
                        attempt: 0,
                        next_attempt_at_ms: now_ms,
                        attempts: Vec::new(),
                        payload_sha256: content_sha256_hex(&payload_bytes),
                        payload_bytes: payload_bytes.len() as u64,
                        last_http_status: None,
                        last_error_code: None,
                    },
                );
                created += 1;
            }
        }
        if created > 0 {
            self.prune_deliveries();
            self.save();
        }
        created
    }
}

fn read_state(path: &Path) -> WebhookState {
    match fs::metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() <= MAX_STATE_BYTES => fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<WebhookState>(&bytes).ok())
            .filter(|state| state.schema == STATE_SCHEMA)
            .unwrap_or_default(),
        _ => WebhookState::default(),
    }
}

fn file_signature(path: &Path) -> Option<(u128, u64)> {
    let meta = fs::metadata(path).ok()?;
    let modified = meta
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some((modified.as_nanos(), meta.len()))
}

pub fn load_store(data_dir: &Path) -> Arc<Mutex<WebhookStore>> {
    Arc::new(Mutex::new(WebhookStore::load(data_dir)))
}

pub fn lock_webhooks(state: &PlatformWebState) -> Result<MutexGuard<'_, WebhookStore>, Response> {
    let mut guard = state.webhooks.lock().map_err(|_| {
        json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "webhook.unavailable",
            "Webhook 状态锁不可用",
        )
    })?;
    guard.reload_if_changed();
    Ok(guard)
}

/* -------------------- 待投递载荷 spool（不进入投递记录） -------------------- */

fn payloads_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(PAYLOADS_REL)
}

fn payload_path(data_dir: &Path, delivery_id: &str) -> PathBuf {
    payloads_dir(data_dir).join(format!("{delivery_id}.json"))
}

fn store_payload(data_dir: &Path, delivery_id: &str, payload: &Value) -> bool {
    let Ok(bytes) = serde_json::to_vec(payload) else {
        return false;
    };
    if bytes.len() > MAX_PAYLOAD_BYTES || !delivery_id.starts_with("whd_") {
        return false;
    }
    let dir = payloads_dir(data_dir);
    if fs::create_dir_all(&dir).is_err() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let path = payload_path(data_dir, delivery_id);
    if fs::write(&path, &bytes).is_err() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    true
}

fn load_payload(data_dir: &Path, delivery_id: &str) -> Option<Value> {
    let meta = fs::metadata(payload_path(data_dir, delivery_id)).ok()?;
    if !meta.is_file() || meta.len() > MAX_PAYLOAD_BYTES as u64 {
        return None;
    }
    let bytes = fs::read(payload_path(data_dir, delivery_id)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn drop_payload(data_dir: &Path, delivery_id: &str) {
    if delivery_id.starts_with("whd_") {
        let _ = fs::remove_file(payload_path(data_dir, delivery_id));
    }
}

/* -------------------- 事件源复用与队列 -------------------- */

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueuedEvent {
    pub at_ms: u64,
    pub kind: String,
    pub payload: Value,
}

pub fn supported_event_kinds(state: &PlatformWebState) -> BTreeSet<String> {
    let mut kinds: BTreeSet<String> = HOST_EVENT_KINDS
        .iter()
        .map(|(kind, _, _)| (*kind).to_string())
        .collect();
    if let Ok(guard) = state.kernel.lock() {
        if let Ok(catalog) = guard.event_catalog() {
            for event in catalog.published_events {
                if event.available {
                    kinds.insert(event.event);
                }
            }
        }
    }
    kinds
}

pub fn event_kinds_catalog(state: &PlatformWebState) -> Vec<Value> {
    let mut items: Vec<Value> = HOST_EVENT_KINDS
        .iter()
        .map(|(kind, title, purpose)| {
            json!({
                "kind": kind,
                "title": title,
                "purpose": purpose,
                "source": "host",
                "available": true,
            })
        })
        .collect();
    if let Ok(guard) = state.kernel.lock() {
        if let Ok(catalog) = guard.event_catalog() {
            for event in catalog.published_events {
                items.push(json!({
                    "kind": event.event,
                    "title": event.title,
                    "purpose": event.purpose,
                    "source": "plugin",
                    "pluginId": event.plugin_id,
                    "pluginName": event.plugin_name,
                    "available": event.available,
                    "unavailableReason": event.unavailable_reason,
                }));
            }
        }
    }
    items
}

fn queue_path(data_dir: &Path) -> PathBuf {
    data_dir.join(QUEUE_REL)
}

/// 事件总线发布钩子：仅追加脱敏事件摘要到 Webhook 队列，不阻塞发布方，也不失败调用方。
pub fn enqueue_event(data_dir: &Path, kind: &str, payload: &Value, at_ms: u64) {
    if !HOST_EVENT_KINDS.iter().any(|(known, _, _)| *known == kind) && !kind.starts_with("plugin.")
    {
        return;
    }
    let mut raw = match serde_json::to_vec(&QueuedEvent {
        at_ms,
        kind: kind.to_string(),
        payload: payload.clone(),
    }) {
        Ok(raw) if raw.len() <= MAX_PAYLOAD_BYTES => raw,
        _ => return,
    };
    raw.push(b'\n');
    let path = queue_path(data_dir);
    if let Some(parent) = path.parent() {
        if fs::create_dir_all(parent).is_err() {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    if fs::metadata(&path)
        .map(|meta| meta.len() > MAX_QUEUE_BYTES)
        .unwrap_or(false)
    {
        let _ = compact_queue(&path);
    }
    let mut options = fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    if let Ok(mut file) = options.open(&path) {
        let _ = file.write_all(&raw);
        let _ = file.flush();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
    }
}

fn compact_queue(path: &Path) -> std::io::Result<()> {
    let raw = fs::read_to_string(path)?;
    let mut lines: Vec<&str> = raw.lines().filter(|line| !line.trim().is_empty()).collect();
    if lines.len() > MAX_QUEUE_RECORDS {
        lines = lines.split_off(lines.len() - MAX_QUEUE_RECORDS);
    }
    let mut body = lines.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    let tmp = path.with_extension("jsonl.tmp");
    fs::write(&tmp, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)
}

fn drain_event_queue(data_dir: &Path) -> Vec<QueuedEvent> {
    let path = queue_path(data_dir);
    let processing = path.with_extension(QUEUE_PROCESSING_EXT);
    let mut raw = String::new();
    if processing.is_file() {
        if let Ok(content) = fs::read_to_string(&processing) {
            raw.push_str(&content);
        }
        let _ = fs::remove_file(&processing);
    }
    if fs::rename(&path, &processing).is_ok() {
        if let Ok(content) = fs::read_to_string(&processing) {
            raw.push_str(&content);
        }
        let _ = fs::remove_file(&processing);
    }
    raw.lines()
        .filter_map(|line| serde_json::from_str::<QueuedEvent>(line).ok())
        .collect()
}

/* -------------------- 密钥密封与签名 -------------------- */

fn derive_seal_key(hsm_key: &[u8; 32]) -> [u8; 32] {
    let hkdf = Hkdf::<Sha256>::new(Some(SEAL_SALT), hsm_key);
    let mut out = [0u8; 32];
    let _ = hkdf.expand(SEAL_INFO, &mut out);
    out
}

fn seal_aad(webhook_id: &str, version: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(SEAL_AAD_PREFIX.len() + webhook_id.len() + 16);
    out.extend_from_slice(SEAL_AAD_PREFIX);
    out.extend_from_slice(webhook_id.as_bytes());
    out.extend_from_slice(format!(":v{version}").as_bytes());
    out
}

fn generate_secret() -> String {
    let mut bytes = [0u8; SECRET_RANDOM_BYTES];
    OsRng.fill_bytes(&mut bytes);
    format!("{SECRET_PREFIX}{}", hex::encode(bytes))
}

fn secret_hint(secret: &str) -> String {
    let mut hasher = <Sha256 as Sha2Digest>::new();
    hasher.update(SECRET_HASH_DOMAIN.as_bytes());
    hasher.update(secret.as_bytes());
    let digest = hex::encode(hasher.finalize());
    digest[digest.len() - 6..].to_string()
}

fn seal_secret(
    key: &[u8; 32],
    webhook_id: &str,
    version: u32,
    secret: &str,
) -> Result<(String, String), String> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let cipher = <Aes256Gcm as KeyInit>::new_from_slice(key)
        .map_err(|_| "Webhook 加密初始化失败".to_string())?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: secret.as_bytes(),
                aad: &seal_aad(webhook_id, version),
            },
        )
        .map_err(|_| "Webhook 密钥密封失败".to_string())?;
    Ok((hex::encode(ciphertext), hex::encode(nonce)))
}

fn open_secret(
    key: &[u8; 32],
    webhook_id: &str,
    version: u32,
    ciphertext_hex: &str,
    nonce_hex: &str,
) -> Result<String, String> {
    let nonce = hex::decode(nonce_hex).map_err(|_| "Webhook nonce 非法".to_string())?;
    if nonce.len() != 12 {
        return Err("Webhook nonce 非法".into());
    }
    let ciphertext = hex::decode(ciphertext_hex).map_err(|_| "Webhook 密文非法".to_string())?;
    let cipher = <Aes256Gcm as KeyInit>::new_from_slice(key)
        .map_err(|_| "Webhook 解密初始化失败".to_string())?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext.as_slice(),
                aad: &seal_aad(webhook_id, version),
            },
        )
        .map_err(|_| "Webhook 密钥解封失败".to_string())?;
    String::from_utf8(plain).map_err(|_| "Webhook 密钥格式非法".into())
}

fn sign_payload(secret: &str, timestamp_ms: u64, body: &[u8]) -> String {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(secret.as_bytes()).expect("HMAC 接受任意长度密钥");
    mac.update(format!("{timestamp_ms}.").as_bytes());
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/* -------------------- URL 与配置校验 -------------------- */

pub fn validate_webhook_url(raw: &str) -> Result<(String, String, u16, String), &'static str> {
    let url = raw.trim();
    if url.is_empty()
        || url.len() > MAX_URL_CHARS
        || url.chars().any(|ch| ch.is_control() || ch.is_whitespace())
        || url.contains('#')
    {
        return Err("webhook.url");
    }
    let (scheme, rest) = url
        .strip_prefix("https://")
        .map(|rest| ("https", rest))
        .or_else(|| url.strip_prefix("http://").map(|rest| ("http", rest)))
        .ok_or("webhook.url")?;
    if rest.is_empty() || rest.contains('@') {
        return Err("webhook.url");
    }
    let (authority, path_and_query) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("webhook.url");
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let Some((host, tail)) = stripped.split_once(']') else {
            return Err("webhook.url");
        };
        if host.is_empty() {
            return Err("webhook.url");
        }
        let port = if tail.is_empty() {
            if scheme == "https" {
                443
            } else {
                80
            }
        } else {
            let port_text = tail.strip_prefix(':').ok_or("webhook.url")?;
            port_text.parse::<u16>().map_err(|_| "webhook.url")?
        };
        (format!("[{host}]"), port)
    } else if let Some((host, port_text)) = authority.split_once(':') {
        (
            host.to_string(),
            port_text.parse::<u16>().map_err(|_| "webhook.url")?,
        )
    } else {
        (
            authority.to_string(),
            if scheme == "https" { 443 } else { 80 },
        )
    };
    if port == 0 || host.chars().any(|ch| ch.is_control()) {
        return Err("webhook.url");
    }
    // 明文 HTTP 仅允许本机回环地址，防止内网明文外发。
    if scheme == "http" && !is_loopback_host(&host) {
        return Err("webhook.url-http");
    }
    Ok((
        scheme.to_string(),
        host,
        port,
        if path_and_query.is_empty() {
            "/".to_string()
        } else {
            path_and_query.to_string()
        },
    ))
}

fn is_loopback_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare == "localhost" || bare == "127.0.0.1" || bare == "::1"
}

fn validate_name(raw: &str) -> Result<String, &'static str> {
    let name: String = raw.trim().chars().filter(|ch| !ch.is_control()).collect();
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
        return Err("webhook.name");
    }
    Ok(name)
}

fn validate_kinds(raw: Vec<String>, known: &BTreeSet<String>) -> Result<Vec<String>, &'static str> {
    if raw.is_empty() || raw.len() > MAX_EVENT_KINDS {
        return Err("webhook.eventKinds");
    }
    let mut kinds = Vec::with_capacity(raw.len());
    for kind in raw {
        if !known.contains(&kind) || kinds.contains(&kind) {
            return Err("webhook.eventKinds");
        }
        kinds.push(kind);
    }
    Ok(kinds)
}

/* -------------------- HTTP 投递与 worker -------------------- */

struct HttpResult {
    status: Option<u16>,
    error_code: Option<String>,
    duration_ms: u64,
}

fn send_http_post(url: &str, body: Vec<u8>, signature: String, timestamp_ms: u64) -> HttpResult {
    let started = now_ms();
    let (scheme, host, port, path) = match validate_webhook_url(url) {
        Ok(parsed) => parsed,
        Err(code) => {
            return HttpResult {
                status: None,
                error_code: Some(code.to_string()),
                duration_ms: 0,
            }
        }
    };
    let outcome = std::thread::spawn(move || -> Result<u16, &'static str> {
        let address = format!("{host}:{port}")
            .to_socket_addrs()
            .map_err(|_| "webhook.dns")?
            .next()
            .ok_or("webhook.dns")?;
        if scheme == "http" && !address.ip().is_loopback() {
            return Err("webhook.url-http");
        }
        let timeout = Duration::from_secs(HTTP_TIMEOUT_SECS);
        let stream =
            TcpStream::connect_timeout(&address, timeout).map_err(|_| "webhook.connect")?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|_| "webhook.http")?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|_| "webhook.http")?;
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nUser-Agent: HivePost-Webhook/1\r\nCache-Control: no-store\r\nX-HivePost-Signature: {signature}\r\nX-HivePost-Timestamp: {timestamp_ms}\r\n\r\n",
            body.len()
        );
        let mut stream: Box<dyn ReadWrite> = if scheme == "https" {
            let connector = native_tls::TlsConnector::new().map_err(|_| "webhook.tls")?;
            let tls = connector.connect(&host, stream).map_err(|_| "webhook.tls")?;
            Box::new(tls)
        } else {
            Box::new(stream)
        };
        stream
            .write_all(request.as_bytes())
            .and_then(|_| stream.write_all(&body))
            .and_then(|_| stream.flush())
            .map_err(|_| "webhook.http")?;
        let mut response = Vec::new();
        let mut chunk = [0u8; 1024];
        while response.len() < MAX_RESPONSE_BYTES {
            let size = stream.read(&mut chunk).map_err(|_| "webhook.http")?;
            if size == 0 {
                break;
            }
            response.extend_from_slice(&chunk[..size]);
            if response.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8_lossy(&response);
        let status_line = head.lines().next().ok_or("webhook.http")?;
        status_line
            .split_whitespace()
            .nth(1)
            .ok_or("webhook.http")?
            .parse::<u16>()
            .map_err(|_| "webhook.http")
    })
    .join();
    match outcome {
        Ok(Ok(status)) if (200..300).contains(&status) => HttpResult {
            status: Some(status),
            error_code: None,
            duration_ms: now_ms().saturating_sub(started),
        },
        Ok(Ok(status)) => HttpResult {
            status: Some(status),
            error_code: Some("webhook.status".into()),
            duration_ms: now_ms().saturating_sub(started),
        },
        Ok(Err(code)) => HttpResult {
            status: None,
            error_code: Some(code.to_string()),
            duration_ms: now_ms().saturating_sub(started),
        },
        Err(_) => HttpResult {
            status: None,
            error_code: Some("webhook.http".into()),
            duration_ms: now_ms().saturating_sub(started),
        },
    }
}

trait ReadWrite: Read + Write + Send {}
impl<T: Read + Write + Send> ReadWrite for T {}

fn rate_limited(deliveries: &[WebhookDelivery], webhook_id: &str, now: u64) -> bool {
    let attempts: usize = deliveries
        .iter()
        .filter(|item| item.webhook_id == webhook_id)
        .flat_map(|item| item.attempts.iter())
        .filter(|attempt| {
            attempt.status != "rate-limited"
                && now.saturating_sub(attempt.at_ms) < RATE_LIMIT_WINDOW_MS
        })
        .count();
    attempts >= RATE_LIMIT_MAX_ATTEMPTS
}

fn delivery_body(delivery: &WebhookDelivery, payload: &Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "deliveryId": delivery.delivery_id,
        "kind": delivery.event_kind,
        "atMs": delivery.event_at_ms,
        "payload": payload,
    }))
    .unwrap_or_else(|_| b"{}".to_vec())
}

fn retry_delay_ms(attempt: u32) -> u64 {
    RETRY_BASE_MS.saturating_mul(1u64 << attempt.saturating_sub(1).min(3))
}

struct DeliveryJob {
    delivery_id: String,
    url: String,
    body: Vec<u8>,
    signature: String,
    timestamp_ms: u64,
}

async fn process_pending(state: &PlatformWebState) {
    let events = drain_event_queue(&state.data_dir);
    let seal_key = derive_seal_key(state.auth.hsm_key());
    let mut jobs: Vec<DeliveryJob> = Vec::new();
    {
        let mut guard = match state.webhooks.lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        guard.reload_if_changed();
        let now = now_ms();
        let mut changed = guard.fanout(&events, now) > 0;
        let snapshot = guard.state.deliveries.clone();
        let subs = guard.state.subscriptions.clone();
        let mut rate_limited_ids: HashSet<String> = HashSet::new();
        for delivery in guard.state.deliveries.iter_mut() {
            if delivery.status != "pending" || delivery.next_attempt_at_ms > now {
                continue;
            }
            if jobs.len() >= MAX_BATCH_PER_TICK {
                break;
            }
            let limited = rate_limited(&snapshot, &delivery.webhook_id, now)
                || rate_limited_ids.contains(&delivery.webhook_id);
            if limited {
                delivery.last_error_code = Some("webhook.rate-limited".to_string());
                delivery.next_attempt_at_ms = now.saturating_add(RATE_LIMIT_BACKOFF_MS);
                rate_limited_ids.insert(delivery.webhook_id.clone());
                changed = true;
                continue;
            }
            let Some(sub) = subs
                .iter()
                .find(|item| item.webhook_id == delivery.webhook_id)
            else {
                delivery.status = "failed".to_string();
                delivery.last_error_code = Some("webhook.not-found".to_string());
                delivery.next_attempt_at_ms = now;
                let delivery_id = delivery.delivery_id.clone();
                drop_payload(&state.data_dir, &delivery_id);
                changed = true;
                continue;
            };
            let secret = match open_secret(
                &seal_key,
                &sub.webhook_id,
                sub.secret_version,
                &sub.secret_ciphertext,
                &sub.secret_nonce,
            ) {
                Ok(secret) => secret,
                Err(_) => {
                    delivery.status = "failed".to_string();
                    delivery.last_error_code = Some("webhook.seal".to_string());
                    delivery.next_attempt_at_ms = now;
                    let delivery_id = delivery.delivery_id.clone();
                    drop_payload(&state.data_dir, &delivery_id);
                    changed = true;
                    continue;
                }
            };
            let Some(payload) = load_payload(&state.data_dir, &delivery.delivery_id) else {
                delivery.status = "failed".to_string();
                delivery.last_error_code = Some("webhook.payload-missing".to_string());
                delivery.next_attempt_at_ms = now;
                changed = true;
                continue;
            };
            let body = delivery_body(delivery, &payload);
            let signature = sign_payload(&secret, now, &body);
            jobs.push(DeliveryJob {
                delivery_id: delivery.delivery_id.clone(),
                url: sub.url.clone(),
                body,
                signature,
                timestamp_ms: now,
            });
        }
        if changed {
            guard.prune_deliveries();
            guard.save();
        }
    }
    if jobs.is_empty() {
        return;
    }
    let results = futures_util::future::join_all(jobs.into_iter().map(|job| async move {
        let DeliveryJob {
            delivery_id,
            url,
            body,
            signature,
            timestamp_ms,
        } = job;
        let result = match tokio::task::spawn_blocking(move || {
            send_http_post(&url, body, signature, timestamp_ms)
        })
        .await
        {
            Ok(result) => result,
            Err(_) => HttpResult {
                status: None,
                error_code: Some("webhook.http".into()),
                duration_ms: 0,
            },
        };
        (delivery_id, result)
    }))
    .await;
    let mut guard = match state.webhooks.lock() {
        Ok(guard) => guard,
        Err(_) => return,
    };
    guard.reload_if_changed();
    let now = now_ms();
    let mut changed = false;
    for (delivery_id, result) in results {
        let Some(delivery) = guard
            .state
            .deliveries
            .iter_mut()
            .find(|item| item.delivery_id == delivery_id)
        else {
            drop_payload(&state.data_dir, &delivery_id);
            continue;
        };
        if delivery.status != "pending" {
            continue;
        }
        let attempt_no = delivery.attempt.saturating_add(1);
        delivery.attempt = attempt_no;
        delivery.last_http_status = result.status;
        delivery.last_error_code = result.error_code.clone();
        let success = result.error_code.is_none();
        let will_retry = !success && attempt_no < MAX_ATTEMPTS;
        delivery.status = if success {
            "delivered".to_string()
        } else if will_retry {
            "pending".to_string()
        } else {
            "failed".to_string()
        };
        delivery.next_attempt_at_ms = if will_retry {
            now.saturating_add(retry_delay_ms(attempt_no))
        } else {
            now
        };
        let attempt_status = if success {
            "delivered"
        } else if will_retry {
            "retrying"
        } else {
            "failed"
        };
        delivery.attempts.push(DeliveryAttempt {
            at_ms: now,
            attempt: attempt_no,
            status: attempt_status.to_string(),
            http_status: result.status,
            error_code: result.error_code,
            duration_ms: result.duration_ms,
        });
        if !will_retry {
            drop_payload(&state.data_dir, &delivery_id);
        }
        changed = true;
    }
    if changed {
        guard.prune_deliveries();
        guard.save();
    }
}

/// 服务端进程内轻量投递 worker（500ms 轮询，无常驻独立守护进程）。
pub fn spawn_delivery_worker(state: PlatformWebState) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(WORKER_INTERVAL_MS));
        loop {
            ticker.tick().await;
            process_pending(&state).await;
        }
    });
}

pub fn recent_deliveries(store: &WebhookStore, limit: usize) -> Vec<Value> {
    let mut items = store.state.deliveries.clone();
    items.truncate(limit.clamp(1, MAX_DELIVERIES));
    items.iter().map(WebhookDelivery::view).collect()
}

pub fn configured_webhooks(store: &WebhookStore) -> Vec<Value> {
    store
        .state
        .subscriptions
        .iter()
        .map(|sub| sub.view(&store.state.deliveries))
        .collect()
}

/* -------------------- 控制台接口 -------------------- */

pub fn console_routes() -> Router<PlatformWebState> {
    Router::new()
        .route(
            "/api/console/integrations/webhooks",
            get(webhooks_view).post(webhook_create),
        )
        .route(
            "/api/console/integrations/webhooks/{webhook_id}",
            post(webhook_update).delete(webhook_delete),
        )
        .route(
            "/api/console/integrations/webhooks/{webhook_id}/rotate-secret",
            post(webhook_rotate_secret),
        )
        .route(
            "/api/console/integrations/webhooks/{webhook_id}/test",
            post(webhook_test),
        )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateWebhookBody {
    name: String,
    url: String,
    event_kinds: Vec<String>,
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UpdateWebhookBody {
    name: Option<String>,
    url: Option<String>,
    event_kinds: Option<Vec<String>>,
    enabled: Option<bool>,
}

async fn webhooks_view(
    State(state): State<PlatformWebState>,
    Extension(_session): Extension<super::auth::PlatformSession>,
) -> Response {
    let known = supported_event_kinds(&state);
    let guard = match lock_webhooks(&state) {
        Ok(guard) => guard,
        Err(response) => return response,
    };
    let deliveries = &guard.state.deliveries;
    Json(json!({
        "webhooks": guard.state.subscriptions.iter().map(|sub| sub.view(deliveries)).collect::<Vec<_>>(),
        "deliveries": recent_deliveries(&guard, 50),
        "eventKinds": event_kinds_catalog(&state),
        "limits": {
            "maxWebhooks": MAX_WEBHOOKS,
            "maxEventKinds": MAX_EVENT_KINDS,
            "maxAttempts": MAX_ATTEMPTS,
            "maxPending": MAX_PENDING,
            "rateLimitMaxAttempts": RATE_LIMIT_MAX_ATTEMPTS,
            "rateLimitWindowMs": RATE_LIMIT_WINDOW_MS,
        },
        "supportedCount": known.len(),
    }))
    .into_response()
}

fn webhook_error_message(code: &'static str) -> &'static str {
    match code {
        "webhook.name" => "Webhook 名称需为 1–60 个字符",
        "webhook.url" => "Webhook 地址非法（仅支持 https 或本机 http）",
        "webhook.url-http" => "明文 HTTP 仅允许本机回环地址",
        "webhook.eventKinds" => "事件类型为空、重复或不在宿主/插件事件白名单内",
        "webhook.limit" => "Webhook 数量已达上限",
        "webhook.not-found" => "Webhook 不存在",
        "webhook.seal" => "Webhook 密钥密封失败",
        "webhook.unavailable" => "Webhook 状态不可用",
        _ => "Webhook 配置非法",
    }
}

async fn audit_webhook(
    state: &PlatformWebState,
    session: &super::auth::PlatformSession,
    request_ctx: &RequestContext,
    action: &str,
    outcome: &str,
    webhook_id: Option<&str>,
    detail: Value,
) {
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            action,
            outcome,
            Some(&request_ctx.request_id),
            Some("webhook"),
            webhook_id,
            detail,
        )
        .await;
}

async fn validation_error(
    state: &PlatformWebState,
    session: &super::auth::PlatformSession,
    request_ctx: &RequestContext,
    action: &str,
    webhook_id: Option<&str>,
    code: &'static str,
    detail: Value,
) -> Response {
    audit_webhook(
        state,
        session,
        request_ctx,
        action,
        "failure",
        webhook_id,
        detail,
    )
    .await;
    let status = if code == "webhook.not-found" {
        StatusCode::NOT_FOUND
    } else if code == "webhook.seal" || code == "webhook.unavailable" {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::BAD_REQUEST
    };
    json_error(status, code, webhook_error_message(code))
}

async fn webhook_create(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<super::auth::PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: axum::body::Bytes,
) -> Response {
    let request: CreateWebhookBody = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "webhook.shape",
                "请求体不是合法 JSON 或含未知/缺失字段",
            )
        }
    };
    let known = supported_event_kinds(&state);
    let name = match validate_name(&request.name) {
        Ok(name) => name,
        Err(code) => {
            return validation_error(
                &state,
                &session,
                &request_ctx,
                "integration.webhook.create",
                None,
                code,
                json!({ "reason": code }),
            )
            .await
        }
    };
    let url = match validate_webhook_url(&request.url) {
        Ok(_) => request.url.trim().to_string(),
        Err(code) => {
            return validation_error(
                &state,
                &session,
                &request_ctx,
                "integration.webhook.create",
                None,
                code,
                json!({ "reason": code }),
            )
            .await
        }
    };
    let kinds = match validate_kinds(request.event_kinds, &known) {
        Ok(kinds) => kinds,
        Err(code) => {
            return validation_error(
                &state,
                &session,
                &request_ctx,
                "integration.webhook.create",
                None,
                code,
                json!({ "reason": code }),
            )
            .await
        }
    };
    let now = now_ms();
    let mut id_bytes = [0u8; 10];
    OsRng.fill_bytes(&mut id_bytes);
    let webhook_id = format!("wh_{}", hex::encode(id_bytes));
    let secret = generate_secret();
    let seal_key = derive_seal_key(state.auth.hsm_key());
    let (ciphertext, nonce) = match seal_secret(&seal_key, &webhook_id, 1, &secret) {
        Ok(sealed) => sealed,
        Err(_) => {
            return validation_error(
                &state,
                &session,
                &request_ctx,
                "integration.webhook.create",
                Some(&webhook_id),
                "webhook.seal",
                json!({ "reason": "webhook.seal", "webhookId": webhook_id }),
            )
            .await
        }
    };
    let sub = WebhookSubscription {
        webhook_id: webhook_id.clone(),
        name,
        url,
        event_kinds: kinds,
        enabled: request.enabled.unwrap_or(true),
        secret_ciphertext: ciphertext,
        secret_nonce: nonce,
        secret_version: 1,
        secret_hint: secret_hint(&secret),
        created_at_ms: now,
        updated_at_ms: now,
    };
    let created = {
        let mut guard = match lock_webhooks(&state) {
            Ok(guard) => guard,
            Err(response) => return response,
        };
        if guard.state.subscriptions.len() >= MAX_WEBHOOKS {
            Err("webhook.limit")
        } else {
            let view = sub.view(&guard.state.deliveries);
            guard.state.subscriptions.push(sub);
            guard.save();
            Ok(view)
        }
    };
    let created = match created {
        Ok(view) => view,
        Err(code) => {
            return validation_error(
                &state,
                &session,
                &request_ctx,
                "integration.webhook.create",
                Some(&webhook_id),
                code,
                json!({ "reason": code }),
            )
            .await
        }
    };
    audit_webhook(
        &state,
        &session,
        &request_ctx,
        "integration.webhook.create",
        "success",
        Some(&webhook_id),
        json!({
            "webhookId": webhook_id,
            "name": created["name"],
            "url": created["url"],
            "eventKinds": created["eventKinds"],
            "enabled": created["enabled"],
            "secretVersion": 1,
            "secretHint": created["secretHint"],
        }),
    )
    .await;
    Json(json!({
        "ok": true,
        "webhook": created,
        "secret": secret,
        "secretNotice": "签名密钥只显示这一次，请立即保存；服务端仅保存密文与提示后缀。",
    }))
    .into_response()
}

async fn webhook_update(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<super::auth::PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(webhook_id): AxumPath<String>,
    body: axum::body::Bytes,
) -> Response {
    let request: UpdateWebhookBody = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "webhook.shape",
                "请求体不是合法 JSON 或含未知字段",
            )
        }
    };
    if request.name.is_none()
        && request.url.is_none()
        && request.event_kinds.is_none()
        && request.enabled.is_none()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "webhook.shape",
            "至少需要更新一个字段",
        );
    }
    let known = supported_event_kinds(&state);
    let name = match request.name.as_deref().map(validate_name).transpose() {
        Ok(value) => value,
        Err(code) => {
            return validation_error(
                &state,
                &session,
                &request_ctx,
                "integration.webhook.update",
                Some(&webhook_id),
                code,
                json!({ "reason": code, "webhookId": webhook_id }),
            )
            .await
        }
    };
    let url = match request.url.as_deref().map(validate_webhook_url).transpose() {
        Ok(_) => request.url.as_deref().map(str::trim).map(str::to_string),
        Err(code) => {
            return validation_error(
                &state,
                &session,
                &request_ctx,
                "integration.webhook.update",
                Some(&webhook_id),
                code,
                json!({ "reason": code, "webhookId": webhook_id }),
            )
            .await
        }
    };
    let kinds = match request
        .event_kinds
        .map(|kinds| validate_kinds(kinds, &known))
        .transpose()
    {
        Ok(value) => value,
        Err(code) => {
            return validation_error(
                &state,
                &session,
                &request_ctx,
                "integration.webhook.update",
                Some(&webhook_id),
                code,
                json!({ "reason": code, "webhookId": webhook_id }),
            )
            .await
        }
    };
    let now = now_ms();
    let updated = {
        let mut guard = match lock_webhooks(&state) {
            Ok(guard) => guard,
            Err(response) => return response,
        };
        match guard
            .state
            .subscriptions
            .iter_mut()
            .find(|item| item.webhook_id == webhook_id)
        {
            None => Err("webhook.not-found"),
            Some(sub) => {
                if let Some(name) = name {
                    sub.name = name;
                }
                if let Some(url) = url {
                    sub.url = url;
                }
                if let Some(kinds) = kinds {
                    sub.event_kinds = kinds;
                }
                if let Some(enabled) = request.enabled {
                    sub.enabled = enabled;
                }
                sub.updated_at_ms = now;
                let updated = sub.clone();
                let view = updated.view(&guard.state.deliveries);
                guard.save();
                Ok(view)
            }
        }
    };
    let view = match updated {
        Ok(view) => view,
        Err(code) => {
            return validation_error(
                &state,
                &session,
                &request_ctx,
                "integration.webhook.update",
                Some(&webhook_id),
                code,
                json!({ "reason": code, "webhookId": webhook_id }),
            )
            .await
        }
    };
    audit_webhook(
        &state,
        &session,
        &request_ctx,
        "integration.webhook.update",
        "success",
        Some(&webhook_id),
        json!({
            "webhookId": webhook_id,
            "name": view["name"],
            "url": view["url"],
            "eventKinds": view["eventKinds"],
            "enabled": view["enabled"],
        }),
    )
    .await;
    Json(json!({ "ok": true, "webhook": view })).into_response()
}

async fn webhook_rotate_secret(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<super::auth::PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(webhook_id): AxumPath<String>,
) -> Response {
    let now = now_ms();
    let seal_key = derive_seal_key(state.auth.hsm_key());
    let secret = generate_secret();
    let rotated: Result<Value, &'static str> = (|| {
        let mut guard = match lock_webhooks(&state) {
            Ok(guard) => guard,
            Err(_) => return Err("webhook.unavailable"),
        };
        let Some(sub) = guard
            .state
            .subscriptions
            .iter_mut()
            .find(|item| item.webhook_id == webhook_id)
        else {
            return Err("webhook.not-found");
        };
        let version = sub.secret_version.saturating_add(1);
        let Ok((ciphertext, nonce)) = seal_secret(&seal_key, &webhook_id, version, &secret) else {
            return Err("webhook.seal");
        };
        sub.secret_ciphertext = ciphertext;
        sub.secret_nonce = nonce;
        sub.secret_version = version;
        sub.secret_hint = secret_hint(&secret);
        sub.updated_at_ms = now;
        let updated = sub.clone();
        let view = updated.view(&guard.state.deliveries);
        guard.save();
        Ok(view)
    })();
    let rotated = match rotated {
        Ok(view) => view,
        Err(code) => {
            return validation_error(
                &state,
                &session,
                &request_ctx,
                "integration.webhook.rotate-secret",
                Some(&webhook_id),
                code,
                json!({ "reason": code, "webhookId": webhook_id }),
            )
            .await;
        }
    };
    audit_webhook(
        &state,
        &session,
        &request_ctx,
        "integration.webhook.rotate-secret",
        "success",
        Some(&webhook_id),
        json!({
            "webhookId": webhook_id,
            "secretVersion": rotated["secretVersion"],
            "secretHint": rotated["secretHint"],
        }),
    )
    .await;
    Json(json!({
        "ok": true,
        "secret": secret,
        "secretNotice": "新签名密钥只显示这一次，旧密钥立即失效。",
        "webhook": rotated,
    }))
    .into_response()
}

async fn webhook_delete(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<super::auth::PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(webhook_id): AxumPath<String>,
) -> Response {
    let deleted = {
        let mut guard = match lock_webhooks(&state) {
            Ok(guard) => guard,
            Err(response) => return response,
        };
        if let Some(index) = guard
            .state
            .subscriptions
            .iter()
            .position(|item| item.webhook_id == webhook_id)
        {
            guard.state.subscriptions.remove(index);
            guard.save();
            true
        } else {
            false
        }
    };
    audit_webhook(
        &state,
        &session,
        &request_ctx,
        "integration.webhook.delete",
        if deleted { "success" } else { "failure" },
        Some(&webhook_id),
        json!({
            "webhookId": webhook_id,
            "reason": if deleted { Value::Null } else { json!("webhook.not-found") },
        }),
    )
    .await;
    if !deleted {
        return json_error(StatusCode::NOT_FOUND, "webhook.not-found", "Webhook 不存在");
    }
    Json(json!({ "ok": true, "webhookId": webhook_id })).into_response()
}

/// 手动测试投递：不写事件总线、不触发插件只读订阅，仅向该 Webhook 发送一条测试签名请求。
async fn webhook_test(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<super::auth::PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(webhook_id): AxumPath<String>,
) -> Response {
    let seal_key = derive_seal_key(state.auth.hsm_key());
    struct PreparedTest {
        delivery_id: String,
        url: String,
        body: Vec<u8>,
        signature: String,
        timestamp_ms: u64,
    }
    let prepared: Result<PreparedTest, &'static str> = (|| {
        let mut guard = match lock_webhooks(&state) {
            Ok(guard) => guard,
            Err(_) => return Err("webhook.unavailable"),
        };
        let Some(sub) = guard
            .state
            .subscriptions
            .iter()
            .find(|item| item.webhook_id == webhook_id)
            .cloned()
        else {
            return Err("webhook.not-found");
        };
        let Ok(secret) = open_secret(
            &seal_key,
            &sub.webhook_id,
            sub.secret_version,
            &sub.secret_ciphertext,
            &sub.secret_nonce,
        ) else {
            return Err("webhook.seal");
        };
        let now = now_ms();
        let mut id_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut id_bytes);
        let delivery_id = format!("whd_{}", hex::encode(id_bytes));
        let kind = sub
            .event_kinds
            .first()
            .cloned()
            .unwrap_or_else(|| "integration.test".to_string());
        let payload = json!({ "test": true, "webhookId": webhook_id });
        let payload_bytes = payload.to_string().into_bytes();
        let delivery = WebhookDelivery {
            delivery_id: delivery_id.clone(),
            webhook_id: webhook_id.clone(),
            event_kind: kind,
            event_at_ms: now,
            created_at_ms: now,
            status: "testing".to_string(),
            attempt: 1,
            next_attempt_at_ms: now,
            attempts: Vec::new(),
            payload_sha256: content_sha256_hex(&payload_bytes),
            payload_bytes: payload_bytes.len() as u64,
            last_http_status: None,
            last_error_code: None,
        };
        let body = delivery_body(&delivery, &payload);
        let signature = sign_payload(&secret, now, &body);
        guard.state.deliveries.insert(0, delivery);
        guard.prune_deliveries();
        guard.save();
        Ok(PreparedTest {
            delivery_id,
            url: sub.url,
            body,
            signature,
            timestamp_ms: now,
        })
    })();
    let PreparedTest {
        delivery_id,
        url,
        body,
        signature,
        timestamp_ms,
    } = match prepared {
        Ok(prepared) => prepared,
        Err(code) => {
            return validation_error(
                &state,
                &session,
                &request_ctx,
                "integration.webhook.test",
                Some(&webhook_id),
                code,
                json!({ "reason": code, "webhookId": webhook_id }),
            )
            .await;
        }
    };
    let result = match tokio::task::spawn_blocking(move || {
        send_http_post(&url, body, signature, timestamp_ms)
    })
    .await
    {
        Ok(result) => result,
        Err(_) => HttpResult {
            status: None,
            error_code: Some("webhook.http".into()),
            duration_ms: 0,
        },
    };
    {
        let mut guard = match lock_webhooks(&state) {
            Ok(guard) => guard,
            Err(response) => return response,
        };
        if let Some(delivery) = guard
            .state
            .deliveries
            .iter_mut()
            .find(|item| item.delivery_id == delivery_id)
        {
            let status = if result.error_code.is_none() {
                "delivered"
            } else {
                "failed"
            };
            delivery.status = status.to_string();
            delivery.last_http_status = result.status;
            delivery.last_error_code = result.error_code.clone();
            delivery.next_attempt_at_ms = now_ms();
            delivery.attempts.push(DeliveryAttempt {
                at_ms: now_ms(),
                attempt: 1,
                status: status.to_string(),
                http_status: result.status,
                error_code: result.error_code.clone(),
                duration_ms: result.duration_ms,
            });
            guard.save();
        }
    }
    audit_webhook(
        &state,
        &session,
        &request_ctx,
        "integration.webhook.test",
        if result.error_code.is_none() {
            "success"
        } else {
            "failure"
        },
        Some(&webhook_id),
        json!({
            "webhookId": webhook_id,
            "deliveryId": delivery_id,
            "httpStatus": result.status,
            "reason": result.error_code,
            "durationMs": result.duration_ms,
        }),
    )
    .await;
    Json(json!({
        "ok": result.error_code.is_none(),
        "deliveryId": delivery_id,
        "status": if result.error_code.is_none() { "delivered" } else { "failed" },
        "httpStatus": result.status,
        "errorCode": result.error_code,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_sub(secret: &str, kinds: Vec<String>) -> WebhookSubscription {
        let key = derive_seal_key(&[7u8; 32]);
        let (ciphertext, nonce) = seal_secret(&key, "wh_1", 1, secret).unwrap();
        WebhookSubscription {
            webhook_id: "wh_1".into(),
            name: "test".into(),
            url: "https://example.com/hook".into(),
            event_kinds: kinds,
            enabled: true,
            secret_ciphertext: ciphertext,
            secret_nonce: nonce,
            secret_version: 1,
            secret_hint: secret_hint(secret),
            created_at_ms: 1,
            updated_at_ms: 1,
        }
    }

    #[test]
    fn url_validation_rejects_non_https_and_plaintext_remote() {
        assert!(validate_webhook_url("https://hooks.example.com/events?a=1").is_ok());
        assert!(validate_webhook_url("http://127.0.0.1:8080/hook").is_ok());
        assert!(validate_webhook_url("http://localhost/hook").is_ok());
        assert_eq!(
            validate_webhook_url("http://example.com/hook").unwrap_err(),
            "webhook.url-http"
        );
        assert_eq!(
            validate_webhook_url("ftp://example.com").unwrap_err(),
            "webhook.url"
        );
        assert_eq!(
            validate_webhook_url("https://user@example.com").unwrap_err(),
            "webhook.url"
        );
        assert_eq!(
            validate_webhook_url("https://example.com/#frag").unwrap_err(),
            "webhook.url"
        );
        assert_eq!(
            validate_webhook_url("https://example.com:0/x").unwrap_err(),
            "webhook.url"
        );
    }

    #[test]
    fn secret_seal_roundtrip_and_signature_are_bound_to_webhook_and_version() {
        let mut hsm = [0u8; 32];
        OsRng.fill_bytes(&mut hsm);
        let key = derive_seal_key(&hsm);
        let secret = generate_secret();
        let (ciphertext, nonce) = seal_secret(&key, "wh_1", 1, &secret).unwrap();
        assert!(!ciphertext.contains(&secret));
        assert_eq!(
            open_secret(&key, "wh_1", 1, &ciphertext, &nonce).unwrap(),
            secret
        );
        assert!(open_secret(&key, "wh_2", 1, &ciphertext, &nonce).is_err());
        assert!(open_secret(&key, "wh_1", 2, &ciphertext, &nonce).is_err());
        let signature = sign_payload(&secret, 12345, b"{\"a\":1}");
        assert!(signature.starts_with("sha256="));
        assert_ne!(signature, sign_payload(&secret, 12346, b"{\"a\":1}"));
        assert_ne!(signature, sign_payload(&secret, 12345, b"{\"a\":2}"));
    }

    #[test]
    fn event_queue_append_drain_and_fanout_with_rate_limit() {
        let tmp = tempdir().unwrap();
        enqueue_event(
            tmp.path(),
            "task.succeeded",
            &json!({ "taskId": "t1" }),
            100,
        );
        enqueue_event(tmp.path(), "bad kind!", &json!({}), 101);
        let events = drain_event_queue(tmp.path());
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "task.succeeded");
        assert!(drain_event_queue(tmp.path()).is_empty());

        let mut store = WebhookStore::load(tmp.path());
        let secret = generate_secret();
        store
            .state
            .subscriptions
            .push(sample_sub(&secret, vec!["task.succeeded".into()]));
        assert_eq!(store.fanout(&events, 200), 1);
        assert_eq!(store.state.deliveries.len(), 1);
        assert_eq!(store.state.deliveries[0].status, "pending");
        let delivery_id = store.state.deliveries[0].delivery_id.clone();
        assert!(payload_path(tmp.path(), &delivery_id).is_file());
        assert_eq!(
            load_payload(tmp.path(), &delivery_id).unwrap(),
            json!({ "taskId": "t1" })
        );
        assert!(!fs::read_to_string(tmp.path().join(STATE_REL))
            .unwrap()
            .contains(&secret));
        // 投递记录与状态文件不保存载荷正文，只保存摘要与字节数。
        let state_raw = fs::read_to_string(tmp.path().join(STATE_REL)).unwrap();
        assert!(!state_raw.contains("taskId"));
        for attempt in 0..RATE_LIMIT_MAX_ATTEMPTS {
            store.state.deliveries[0].attempts.push(DeliveryAttempt {
                at_ms: 1000 + attempt as u64,
                attempt: 1,
                status: "delivered".into(),
                http_status: Some(200),
                error_code: None,
                duration_ms: 1,
            });
        }
        assert!(rate_limited(&store.state.deliveries, "wh_1", 60_000));
        assert!(!rate_limited(&store.state.deliveries, "wh_1", 70_000));
        // 裁剪终态记录时会清理对应载荷 spool。
        drop_payload(tmp.path(), &delivery_id);
        store.state.deliveries[0].status = "delivered".to_string();
        for index in 0..(MAX_DELIVERIES + 5) {
            store.state.deliveries.push(WebhookDelivery {
                delivery_id: format!("whd_old_{index}"),
                webhook_id: "wh_1".into(),
                event_kind: "task.succeeded".into(),
                event_at_ms: 1,
                created_at_ms: 1,
                status: "delivered".into(),
                attempt: 1,
                next_attempt_at_ms: 1,
                attempts: Vec::new(),
                payload_sha256: "0".repeat(64),
                payload_bytes: 2,
                last_http_status: Some(200),
                last_error_code: None,
            });
        }
        store.prune_deliveries();
        assert!(store.state.deliveries.len() <= MAX_DELIVERIES);
    }

    #[test]
    fn retry_backoff_is_exponential_and_capped() {
        assert_eq!(retry_delay_ms(1), 1000);
        assert_eq!(retry_delay_ms(2), 2000);
        assert_eq!(retry_delay_ms(3), 4000);
        assert_eq!(retry_delay_ms(9), 8000);
    }

    #[test]
    fn prune_keeps_all_pending_and_cleans_old_payloads() {
        let tmp = tempdir().unwrap();
        let mut store = WebhookStore::load(tmp.path());
        for index in 0..3 {
            let id = format!("whd_pending_{index}");
            assert!(store_payload(tmp.path(), &id, &json!({ "n": index })));
            store.state.deliveries.insert(
                0,
                WebhookDelivery {
                    delivery_id: id,
                    webhook_id: "wh_1".into(),
                    event_kind: "task.succeeded".into(),
                    event_at_ms: 1,
                    created_at_ms: 1,
                    status: "pending".into(),
                    attempt: 0,
                    next_attempt_at_ms: 1,
                    attempts: Vec::new(),
                    payload_sha256: "0".repeat(64),
                    payload_bytes: 2,
                    last_http_status: None,
                    last_error_code: None,
                },
            );
        }
        for index in 0..(MAX_DELIVERIES + 10) {
            store.state.deliveries.push(WebhookDelivery {
                delivery_id: format!("whd_done_{index}"),
                webhook_id: "wh_1".into(),
                event_kind: "task.succeeded".into(),
                event_at_ms: 1,
                created_at_ms: 1,
                status: "delivered".into(),
                attempt: 1,
                next_attempt_at_ms: 1,
                attempts: Vec::new(),
                payload_sha256: "0".repeat(64),
                payload_bytes: 2,
                last_http_status: Some(200),
                last_error_code: None,
            });
        }
        store.prune_deliveries();
        assert!(store.state.deliveries.len() <= MAX_DELIVERIES);
        assert_eq!(
            store
                .state
                .deliveries
                .iter()
                .filter(|item| item.status == "pending")
                .count(),
            3
        );
        for index in 0..3 {
            assert!(payload_path(tmp.path(), &format!("whd_pending_{index}")).is_file());
        }
    }
}
