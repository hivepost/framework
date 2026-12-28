//! 发布者注册表参考实现（ADR 0066 第一刀）：
//! 发布者身份 = Ed25519 密钥对 + 命名空间；支持注册、旧钥签新钥轮换、撤销、
//! 控制权变更（controlEpoch 递增 + 旧钥退役）与 append-only 事件，JSON 文件持久化。
//! 内核安装路径不读取本模块；商城 / 验签工具后续切片接入。

use crate::digest::{canonicalize, sha256_hex, verify_signature};
use crate::error::KernelError;
use crate::manifest::is_valid_plugin_id;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use vodozemac::{Ed25519PublicKey, Ed25519SecretKey};

pub const REGISTRY_FORMAT: &str = "hivepost-publisher-registry";
pub const REGISTRY_SCHEMA: u32 = 1;
pub const SIGN_DOMAIN_KEY_ROTATION: &str = "hivepost-publisher-key-rotation/v1";
/// 注册表签名信封格式与签名域（ADR 0075）：信封由被本地注册表 `registrySigner`
/// 指定的发布者活动公钥签名，覆盖注册表规范摘要与签发时间。
pub const ENVELOPE_FORMAT: &str = "hivepost-registry-envelope";
pub const ENVELOPE_SCHEMA: u32 = 1;
pub const SIGN_DOMAIN_REGISTRY_ENVELOPE: &str = "hivepost-registry-envelope/v1";

/// Ed25519 SubjectPublicKeyInfo DER 前缀（与设备身份同一编码）。
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn err(code: &'static str, message: impl Into<String>) -> KernelError {
    KernelError::coded(code, message)
}

/// 当前 UTC 日期 `YYYY-MM-DD`（用于评测到期比较，不引入时间库）。
pub fn utc_today() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_date((secs / 86_400) as i64)
}

/// 注册表规范 JSON 的 SHA-256（确定性序列化：键按 BTreeMap 排序、字段顺序固定）：
/// 在线注册表快照 / 同步与一致性校验共用（ADR 0074）。
pub fn registry_sha256(registry: &PublisherRegistry) -> Result<String, KernelError> {
    let bytes = serde_json::to_vec(registry)?;
    Ok(crate::digest::sha256_hex(&bytes))
}

/// 当前 UTC 时间 `YYYY-MM-DDTHH:MM:SSZ`（CLI 默认 `--at`，秒级近似即可）。
pub fn utc_now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let day = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        format_date(day),
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn format_date(days_since_epoch: i64) -> String {
    // Howard Hinnant 的 civil_from_days 算法（UTC）。
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{day:02}")
}

pub(crate) fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn selector_matches(
    entry_id: &str,
    entry_version: Option<&str>,
    entry_sha: Option<&str>,
    target_id: &str,
    target_version: &str,
    target_sha: Option<&str>,
) -> bool {
    if entry_id != target_id {
        return false;
    }
    if let Some(version) = entry_version {
        if version != target_version {
            return false;
        }
    }
    if let Some(sha) = entry_sha {
        match target_sha {
            Some(actual) if actual.eq_ignore_ascii_case(sha) => {}
            _ => return false,
        }
    }
    true
}

fn validate_advisory(advisory: &Advisory) -> Result<(), String> {
    if !is_valid_plugin_id(&advisory.id) {
        return Err(format!("安全公告 id 非法：{}", advisory.id));
    }
    if !matches!(advisory.severity.as_str(), "info" | "warn" | "critical") {
        return Err(format!("安全公告 severity 非法：{}", advisory.severity));
    }
    if advisory.title.trim().is_empty() || advisory.message.trim().is_empty() {
        return Err("安全公告缺少 title 或 message".into());
    }
    if advisory.at.trim().is_empty() {
        return Err("安全公告缺少 at".into());
    }
    if let Some(version) = &advisory.version {
        if version.trim().is_empty() {
            return Err("安全公告 version 不能为空字符串".into());
        }
    }
    if let Some(sha) = &advisory.artifact_sha256 {
        if !is_sha256_hex(&sha.to_ascii_lowercase()) {
            return Err(format!("安全公告 artifactSha256 非法：{sha}"));
        }
    }
    if let Some(url) = &advisory.url {
        if url.trim().is_empty() {
            return Err("安全公告 url 不能为空字符串".into());
        }
    }
    Ok(())
}

fn validate_evaluation(record: &EvaluationRecord) -> Result<(), String> {
    if !is_valid_plugin_id(&record.id) {
        return Err(format!("评测记录 id 非法：{}", record.id));
    }
    if record.version.trim().is_empty() || record.standard_version.trim().is_empty() {
        return Err("评测记录缺少 version 或 standardVersion".into());
    }
    if record.checker.trim().is_empty() || record.evaluator.trim().is_empty() {
        return Err("评测记录缺少 checker 或 evaluator".into());
    }
    if !matches!(
        record.result.as_str(),
        "pass" | "fail" | "manual" | "pending"
    ) {
        return Err(format!("评测记录 result 非法：{}", record.result));
    }
    if record.conclusion.trim().is_empty() {
        return Err("评测记录缺少 conclusion".into());
    }
    if record.evaluated_at.trim().is_empty() {
        return Err("评测记录缺少 evaluatedAt".into());
    }
    if let Some(sha) = &record.artifact_sha256 {
        if !is_sha256_hex(&sha.to_ascii_lowercase()) {
            return Err(format!("评测记录 artifactSha256 非法：{sha}"));
        }
    }
    if let Some(expires) = &record.expires_at {
        let ok = expires.len() == 10
            && expires.as_bytes()[4] == b'-'
            && expires.as_bytes()[7] == b'-'
            && expires
                .bytes()
                .enumerate()
                .all(|(idx, b)| idx == 4 || idx == 7 || b.is_ascii_digit());
        if !ok {
            return Err(format!("评测记录 expiresAt 必须是 YYYY-MM-DD：{expires}"));
        }
    }
    Ok(())
}

fn b64_decode(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text.as_bytes()).ok()
}

fn spki_from_raw(raw: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(44);
    out.extend_from_slice(&ED25519_SPKI_PREFIX);
    out.extend_from_slice(raw);
    out
}

/// 解码并校验 Ed25519 SPKI（base64url），返回 (DER bytes, 指纹)。
pub fn parse_public_key_spki(encoded: &str) -> Option<(Vec<u8>, String)> {
    let der = b64_decode(encoded)?;
    if der.len() != 44 || der[..12] != ED25519_SPKI_PREFIX {
        return None;
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&der[12..]);
    Ed25519PublicKey::from_slice(&raw).ok()?;
    let fingerprint = sha256_hex(&der);
    Some((der, fingerprint))
}

/// 公钥指纹 = SHA-256(SPKI DER) 的小写十六进制（64 字符）。
pub fn key_fingerprint(spki_b64: &str) -> Option<String> {
    parse_public_key_spki(spki_b64).map(|(_, fingerprint)| fingerprint)
}

/// 发布者签名密钥（参考实现用；私钥只在本地/测试持有，注册表不存私钥）。
pub struct PublisherSigner {
    spki: String,
    fingerprint: String,
    secret: Ed25519SecretKey,
}

impl PublisherSigner {
    pub fn generate() -> Self {
        Self::from_secret(Ed25519SecretKey::new())
    }

    pub fn from_secret_b64(secret_b64: &str) -> Result<Self, KernelError> {
        let raw = b64_decode(secret_b64)
            .ok_or_else(|| err("publisher.key-invalid", "私钥不是合法 base64url"))?;
        let raw: [u8; 32] = raw
            .try_into()
            .map_err(|_| err("publisher.key-invalid", "私钥长度必须为 32 字节"))?;
        Ok(Self::from_secret(Ed25519SecretKey::from_slice(&raw)))
    }

    fn from_secret(secret: Ed25519SecretKey) -> Self {
        let der = spki_from_raw(secret.public_key().as_bytes());
        let spki = URL_SAFE_NO_PAD.encode(&der);
        let fingerprint = sha256_hex(&der);
        Self {
            spki,
            fingerprint,
            secret,
        }
    }

    pub fn public_key_spki(&self) -> &str {
        &self.spki
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn secret_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.secret.to_bytes().as_ref())
    }

    /// 对 JSON 值做 JCS 规范化后签名，返回 base64url 签名。
    pub fn sign(&self, value: &Value) -> Result<String, KernelError> {
        let bytes = canonicalize(value)?;
        Ok(URL_SAFE_NO_PAD.encode(self.secret.sign(bytes.as_bytes()).to_bytes()))
    }
}

/// 旧钥签新钥的轮换证明内容（旧私钥对它签名）。
pub fn key_rotation_proof_value(
    publisher_id: &str,
    old_fingerprint: &str,
    new_fingerprint: &str,
    rotated_at: &str,
) -> Value {
    json!({
        "domain": SIGN_DOMAIN_KEY_ROTATION,
        "publisherId": publisher_id,
        "oldFingerprint": old_fingerprint,
        "newFingerprint": new_fingerprint,
        "rotatedAt": rotated_at,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublisherKey {
    pub public_key_spki: String,
    pub fingerprint: String,
    /// `active` | `retired` | `revoked`
    pub status: String,
    pub added_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublisherRecord {
    pub id: String,
    pub name: String,
    pub namespace: String,
    pub status: String,
    pub keys: Vec<PublisherKey>,
    /// 控制权代次：初始 1，每次控制权变更 / 密钥找回 +1（`GEN-06` 信任重置）。
    pub control_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_changed_at: Option<String>,
}

/// 平台下架条目（`SRC-05`）：仅对官方 / 商城条目生效；按 `id` + 可选版本 / 产物哈希匹配。
/// 空版本与空哈希表示该 id 的全部版本；sideload / 自创不消费本表，只消费安全公告。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DelistEntry {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    pub reason: String,
    pub at: String,
}

/// 平台安全公告（`SRC-05`）：对全部来源生效，按 `id` + 可选版本 / 产物哈希匹配；
/// `critical` 阻止安装 / 更新 / 入口运行，`warn` / `info` 仅提示。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Advisory {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    /// `info` | `warn` | `critical`
    pub severity: String,
    pub title: String,
    pub message: String,
    pub at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// 评测 / 认证记录（`P1-B`，ADR 0072）：按 `id + version (+ artifactSha256)` 绑定，
/// 记录谁按哪版标准、用哪个检查器验出了什么结论与复检到期日；不改写安装接受结论（`SRC-04`）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvaluationRecord {
    pub id: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    pub standard_version: String,
    pub checker: String,
    /// `pass` | `fail` | `manual` | `pending`
    pub result: String,
    pub conclusion: String,
    pub evaluator: String,
    pub evaluated_at: String,
    /// `YYYY-MM-DD`；到期后只标 `outdated`，不篡改历史记录。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistryEvent {
    pub seq: u64,
    pub kind: String,
    pub publisher_id: String,
    pub at: String,
    #[serde(default)]
    pub detail: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublisherRegistry {
    pub format: String,
    pub schema: u32,
    pub publishers: BTreeMap<String, PublisherRecord>,
    /// namespace → publisher id（命名空间占用表）
    pub namespaces: BTreeMap<String, String>,
    /// 注册表签名者（ADR 0075）：被指定发布者的活动公钥签注册表信封；缺省时拒收任何信封。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_signer: Option<String>,
    pub events: Vec<RegistryEvent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delistings: Vec<DelistEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<Advisory>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evaluations: Vec<EvaluationRecord>,
}

impl Default for PublisherRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl PublisherRegistry {
    pub fn new() -> Self {
        Self {
            format: REGISTRY_FORMAT.to_string(),
            schema: REGISTRY_SCHEMA,
            publishers: BTreeMap::new(),
            namespaces: BTreeMap::new(),
            registry_signer: None,
            events: Vec::new(),
            delistings: Vec::new(),
            advisories: Vec::new(),
            evaluations: Vec::new(),
        }
    }

    /// 读取注册表文件；不存在返回 `Ok(None)`。读取时校验全部不变量。
    pub fn load(path: &Path) -> Result<Option<Self>, KernelError> {
        if !path.is_file() {
            return Ok(None);
        }
        let raw = fs::read_to_string(path)?;
        let registry: Self = serde_json::from_str(&raw).map_err(|e| {
            err(
                "publisher.registry-invalid",
                format!("注册表文件不是合法 JSON：{e}"),
            )
        })?;
        registry.validate()?;
        Ok(Some(registry))
    }

    /// 原子写入（先写临时文件再改名）。
    pub fn save(&self, path: &Path) -> Result<(), KernelError> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("publisher-registry.json");
        let tmp = path.with_file_name(format!("{file_name}.tmp-{}-{nanos}", std::process::id()));
        {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(serde_json::to_string_pretty(self)?.as_bytes())?;
            file.write_all(b"\n")?;
            file.flush()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// 校验注册表不变量：格式/schema、命名空间一致、恰有一把 active 公钥、指纹匹配、事件序号连续。
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.format != REGISTRY_FORMAT || self.schema != REGISTRY_SCHEMA {
            return Err(err(
                "publisher.registry-invalid",
                "注册表格式或 schema 不符",
            ));
        }
        let mut seen_namespaces: BTreeMap<&str, &str> = BTreeMap::new();
        for (id, record) in &self.publishers {
            if record.id != *id || !is_valid_plugin_id(id) {
                return Err(err(
                    "publisher.registry-invalid",
                    format!("发布者 id 非法或键不一致：{id}"),
                ));
            }
            if record.name.trim().is_empty() {
                return Err(err(
                    "publisher.registry-invalid",
                    format!("发布者 {id} 缺少名称"),
                ));
            }
            if !is_valid_plugin_id(&record.namespace) {
                return Err(err(
                    "publisher.registry-invalid",
                    format!("发布者 {id} 的 namespace 非法"),
                ));
            }
            if record.status != "active" {
                return Err(err(
                    "publisher.registry-invalid",
                    format!("发布者 {id} 状态未知：{}", record.status),
                ));
            }
            if let Some(existing) = seen_namespaces.insert(record.namespace.as_str(), id.as_str()) {
                return Err(err(
                    "publisher.registry-invalid",
                    format!("命名空间重复：{}（{existing} 与 {id}）", record.namespace),
                ));
            }
            if record.control_epoch == 0 {
                return Err(err(
                    "publisher.registry-invalid",
                    format!("发布者 {id} 的 controlEpoch 必须 ≥ 1"),
                ));
            }
            let active = record
                .keys
                .iter()
                .filter(|key| key.status == "active")
                .count();
            if active != 1 {
                return Err(err(
                    "publisher.registry-invalid",
                    format!("发布者 {id} 必须恰有 1 把活动公钥（当前 {active}）"),
                ));
            }
            let mut fingerprints = BTreeSet::new();
            for key in &record.keys {
                if !matches!(key.status.as_str(), "active" | "retired" | "revoked") {
                    return Err(err(
                        "publisher.registry-invalid",
                        format!("公钥状态未知：{}", key.status),
                    ));
                }
                if key.added_at.trim().is_empty() {
                    return Err(err(
                        "publisher.registry-invalid",
                        format!("公钥 {} 缺少 addedAt", key.fingerprint),
                    ));
                }
                match key_fingerprint(&key.public_key_spki) {
                    Some(expected) if expected == key.fingerprint => {}
                    _ => {
                        return Err(err(
                            "publisher.registry-invalid",
                            format!("公钥或指纹不一致：{}", key.fingerprint),
                        ))
                    }
                }
                if !fingerprints.insert(key.fingerprint.as_str()) {
                    return Err(err(
                        "publisher.registry-invalid",
                        format!("发布者 {id} 公钥重复：{}", key.fingerprint),
                    ));
                }
            }
        }
        if self.namespaces.len() != self.publishers.len() {
            return Err(err(
                "publisher.registry-invalid",
                "命名空间表与发布者数量不一致",
            ));
        }
        for (namespace, publisher_id) in &self.namespaces {
            match self.publishers.get(publisher_id) {
                Some(record) if record.namespace == *namespace => {}
                _ => {
                    return Err(err(
                        "publisher.registry-invalid",
                        format!("命名空间 {namespace} 指向的发布者不一致：{publisher_id}"),
                    ))
                }
            }
        }
        if let Some(signer_id) = &self.registry_signer {
            match self.publishers.get(signer_id) {
                Some(record) if record.keys.iter().any(|key| key.status == "active") => {}
                _ => {
                    return Err(err(
                        "publisher.registry-invalid",
                        format!("registrySigner 指向的发布者不存在或没有活动公钥：{signer_id}"),
                    ))
                }
            }
        }
        for (idx, event) in self.events.iter().enumerate() {
            if event.seq != idx as u64 + 1 {
                return Err(err(
                    "publisher.registry-invalid",
                    format!("事件序号不连续：第 {} 项为 {}", idx + 1, event.seq),
                ));
            }
            let platform_event =
                event.publisher_id.is_empty() && event.kind.starts_with("platform.");
            if !platform_event && !self.publishers.contains_key(&event.publisher_id) {
                return Err(err(
                    "publisher.registry-invalid",
                    format!("事件 {} 指向未知发布者：{}", event.kind, event.publisher_id),
                ));
            }
        }
        for entry in &self.delistings {
            if !is_valid_plugin_id(&entry.id) {
                return Err(err(
                    "publisher.registry-invalid",
                    format!("下架条目 id 非法：{}", entry.id),
                ));
            }
            if entry.reason.trim().is_empty() || entry.at.trim().is_empty() {
                return Err(err(
                    "publisher.registry-invalid",
                    "下架条目缺少 reason 或 at",
                ));
            }
            if let Some(version) = &entry.version {
                if version.trim().is_empty() {
                    return Err(err(
                        "publisher.registry-invalid",
                        "下架条目 version 不能为空字符串",
                    ));
                }
            }
            if let Some(sha) = &entry.artifact_sha256 {
                if !is_sha256_hex(sha) {
                    return Err(err(
                        "publisher.registry-invalid",
                        format!("下架条目 artifactSha256 非法：{sha}"),
                    ));
                }
            }
        }
        for advisory in &self.advisories {
            validate_advisory(advisory)
                .map_err(|message| err("publisher.registry-invalid", message))?;
        }
        for evaluation in &self.evaluations {
            validate_evaluation(evaluation)
                .map_err(|message| err("publisher.registry-invalid", message))?;
        }
        Ok(())
    }

    fn ensure_key_unused(&self, fingerprint: &str) -> Result<(), KernelError> {
        for (id, record) in &self.publishers {
            if record.keys.iter().any(|key| key.fingerprint == fingerprint) {
                return Err(err(
                    "publisher.key-in-use",
                    format!("公钥已被发布者 {id} 登记"),
                ));
            }
        }
        Ok(())
    }

    fn push_event(&mut self, kind: &str, publisher_id: &str, at: &str, detail: Value) {
        let seq = self.events.len() as u64 + 1;
        self.events.push(RegistryEvent {
            seq,
            kind: kind.to_string(),
            publisher_id: publisher_id.to_string(),
            at: at.to_string(),
            detail,
        });
    }

    /// 注册发布者：`publisher.id` 与首把公钥指纹绑定，并占用命名空间。
    pub fn register_publisher(
        &mut self,
        id: &str,
        name: &str,
        namespace: &str,
        public_key_spki: &str,
        at: &str,
    ) -> Result<&PublisherRecord, KernelError> {
        if !is_valid_plugin_id(id) {
            return Err(err(
                "publisher.id-invalid",
                "publisher.id 只能是小写字母、数字、连字符，1–64 字符",
            ));
        }
        if !is_valid_plugin_id(namespace) {
            return Err(err(
                "publisher.namespace-invalid",
                "namespace 只能是小写字母、数字、连字符，1–64 字符",
            ));
        }
        if name.trim().is_empty() {
            return Err(err("publisher.name-invalid", "publisher.name 不能为空"));
        }
        if at.trim().is_empty() {
            return Err(err("publisher.time-invalid", "登记时间不能为空"));
        }
        if self.publishers.contains_key(id) {
            return Err(err("publisher.exists", format!("发布者已存在：{id}")));
        }
        if let Some(owner) = self.namespaces.get(namespace) {
            return Err(err(
                "publisher.namespace-taken",
                format!("命名空间已被 {owner} 占用：{namespace}"),
            ));
        }
        let (_, fingerprint) = parse_public_key_spki(public_key_spki).ok_or_else(|| {
            err(
                "publisher.key-invalid",
                "公钥不是合法的 Ed25519 SPKI（base64url）",
            )
        })?;
        self.ensure_key_unused(&fingerprint)?;

        let record = PublisherRecord {
            id: id.to_string(),
            name: name.trim().to_string(),
            namespace: namespace.to_string(),
            status: "active".to_string(),
            keys: vec![PublisherKey {
                public_key_spki: public_key_spki.to_string(),
                fingerprint: fingerprint.clone(),
                status: "active".to_string(),
                added_at: at.to_string(),
                retired_at: None,
                revoked_at: None,
                note: None,
            }],
            control_epoch: 1,
            control_changed_at: None,
        };
        self.publishers.insert(id.to_string(), record);
        self.namespaces
            .insert(namespace.to_string(), id.to_string());
        self.push_event(
            "publisher.registered",
            id,
            at,
            json!({ "name": name.trim(), "namespace": namespace, "fingerprint": fingerprint }),
        );
        Ok(self.publishers.get(id).expect("just inserted"))
    }

    /// 密钥轮换：新公钥需由旧私钥签出轮换证明；旧钥退役、新钥生效、`controlEpoch` 不变。
    pub fn rotate_key(
        &mut self,
        publisher_id: &str,
        old_fingerprint: &str,
        new_public_key_spki: &str,
        proof_signature: &str,
        rotated_at: &str,
    ) -> Result<&PublisherRecord, KernelError> {
        if rotated_at.trim().is_empty() {
            return Err(err("publisher.time-invalid", "轮换时间不能为空"));
        }
        let (_, new_fingerprint) = parse_public_key_spki(new_public_key_spki).ok_or_else(|| {
            err(
                "publisher.key-invalid",
                "新公钥不是合法的 Ed25519 SPKI（base64url）",
            )
        })?;
        let old_spki = {
            let record = self
                .publishers
                .get(publisher_id)
                .ok_or_else(|| err("publisher.unknown", format!("未知发布者：{publisher_id}")))?;
            let old_key = record
                .keys
                .iter()
                .find(|key| key.fingerprint == old_fingerprint)
                .ok_or_else(|| {
                    err(
                        "publisher.key-not-found",
                        format!("发布者 {publisher_id} 没有公钥 {old_fingerprint}"),
                    )
                })?;
            if old_key.status != "active" {
                return Err(err("publisher.key-not-active", "只有活动公钥可以发起轮换"));
            }
            old_key.public_key_spki.clone()
        };
        self.ensure_key_unused(&new_fingerprint)?;
        let proof_value =
            key_rotation_proof_value(publisher_id, old_fingerprint, &new_fingerprint, rotated_at);
        if !verify_signature(&old_spki, &proof_value, proof_signature) {
            return Err(err(
                "publisher.proof-invalid",
                "轮换证明不是旧公钥对轮换内容的有效签名",
            ));
        }

        {
            let record = self
                .publishers
                .get_mut(publisher_id)
                .expect("checked exists above");
            for key in &mut record.keys {
                if key.fingerprint == old_fingerprint {
                    key.status = "retired".to_string();
                    key.retired_at = Some(rotated_at.to_string());
                }
            }
            record.keys.push(PublisherKey {
                public_key_spki: new_public_key_spki.to_string(),
                fingerprint: new_fingerprint.clone(),
                status: "active".to_string(),
                added_at: rotated_at.to_string(),
                retired_at: None,
                revoked_at: None,
                note: None,
            });
        }
        self.push_event(
            "publisher.key.rotated",
            publisher_id,
            rotated_at,
            json!({ "oldFingerprint": old_fingerprint, "newFingerprint": new_fingerprint }),
        );
        Ok(self.publishers.get(publisher_id).expect("exists"))
    }

    /// 撤销公钥：不能撤销唯一活动公钥（替换请走控制权变更）。
    pub fn revoke_key(
        &mut self,
        publisher_id: &str,
        fingerprint: &str,
        reason: &str,
        revoked_at: &str,
    ) -> Result<&PublisherRecord, KernelError> {
        if revoked_at.trim().is_empty() {
            return Err(err("publisher.time-invalid", "撤销时间不能为空"));
        }
        {
            let record = self
                .publishers
                .get_mut(publisher_id)
                .ok_or_else(|| err("publisher.unknown", format!("未知发布者：{publisher_id}")))?;
            let active_count = record
                .keys
                .iter()
                .filter(|key| key.status == "active")
                .count();
            let key = record
                .keys
                .iter_mut()
                .find(|key| key.fingerprint == fingerprint)
                .ok_or_else(|| {
                    err(
                        "publisher.key-not-found",
                        format!("发布者 {publisher_id} 没有公钥 {fingerprint}"),
                    )
                })?;
            if key.status == "revoked" {
                return Err(err("publisher.key-revoked", "公钥已经撤销"));
            }
            if key.status == "active" && active_count <= 1 {
                return Err(err(
                    "publisher.last-key",
                    "不能撤销唯一活动公钥；请先用控制权变更登记新公钥",
                ));
            }
            key.status = "revoked".to_string();
            key.revoked_at = Some(revoked_at.to_string());
            if !reason.trim().is_empty() {
                key.note = Some(format!("revoked: {}", reason.trim()));
            }
        }
        self.push_event(
            "publisher.key.revoked",
            publisher_id,
            revoked_at,
            json!({ "fingerprint": fingerprint, "reason": reason.trim() }),
        );
        Ok(self.publishers.get(publisher_id).expect("exists"))
    }

    /// 控制权变更（含密钥丢失找回）：登记新活动公钥、旧活动公钥全部退役、
    /// `controlEpoch + 1`、记录 `controlChangedAt` 与事件——信任重置（`GEN-06`）。
    pub fn control_change(
        &mut self,
        publisher_id: &str,
        new_public_key_spki: &str,
        reason: &str,
        at: &str,
    ) -> Result<&PublisherRecord, KernelError> {
        if at.trim().is_empty() {
            return Err(err("publisher.time-invalid", "变更时间不能为空"));
        }
        if reason.trim().is_empty() {
            return Err(err("publisher.reason-required", "控制权变更必须写明原因"));
        }
        let (_, new_fingerprint) = parse_public_key_spki(new_public_key_spki).ok_or_else(|| {
            err(
                "publisher.key-invalid",
                "新公钥不是合法的 Ed25519 SPKI（base64url）",
            )
        })?;
        if !self.publishers.contains_key(publisher_id) {
            return Err(err(
                "publisher.unknown",
                format!("未知发布者：{publisher_id}"),
            ));
        }
        self.ensure_key_unused(&new_fingerprint)?;

        let (previous_epoch, new_epoch, retired_fingerprints) = {
            let record = self
                .publishers
                .get_mut(publisher_id)
                .expect("checked exists above");
            let previous_epoch = record.control_epoch;
            let mut retired = Vec::new();
            for key in &mut record.keys {
                if key.status == "active" {
                    key.status = "retired".to_string();
                    key.retired_at = Some(at.to_string());
                    key.note = Some(format!("control-change: {}", reason.trim()));
                    retired.push(key.fingerprint.clone());
                }
            }
            record.keys.push(PublisherKey {
                public_key_spki: new_public_key_spki.to_string(),
                fingerprint: new_fingerprint.clone(),
                status: "active".to_string(),
                added_at: at.to_string(),
                retired_at: None,
                revoked_at: None,
                note: Some(format!("control-change: {}", reason.trim())),
            });
            record.control_epoch = previous_epoch + 1;
            record.control_changed_at = Some(at.to_string());
            (previous_epoch, record.control_epoch, retired)
        };
        self.push_event(
            "publisher.control.changed",
            publisher_id,
            at,
            json!({
                "reason": reason.trim(),
                "previousEpoch": previous_epoch,
                "controlEpoch": new_epoch,
                "newFingerprint": new_fingerprint,
                "retiredFingerprints": retired_fingerprints,
            }),
        );
        Ok(self.publishers.get(publisher_id).expect("exists"))
    }

    /// 指定注册表签名者（ADR 0075）：必须是已登记且有活动公钥的发布者；
    /// 变更记 `platform.registry.signer.changed` 事件（影响信封信任锚，需人工显式操作）。
    pub fn designate_registry_signer(
        &mut self,
        publisher_id: &str,
        at: &str,
    ) -> Result<&str, KernelError> {
        if at.trim().is_empty() {
            return Err(err("publisher.time-invalid", "指定时间不能为空"));
        }
        match self.publishers.get(publisher_id) {
            Some(record) if record.keys.iter().any(|key| key.status == "active") => {}
            _ => {
                return Err(err(
                    "publisher.unknown",
                    format!("注册表签名者必须是已登记且有活动公钥的发布者：{publisher_id}"),
                ))
            }
        }
        let previous = self.registry_signer.clone();
        self.registry_signer = Some(publisher_id.to_string());
        self.push_event(
            "platform.registry.signer.changed",
            "",
            at.trim(),
            json!({ "previous": previous, "publisherId": publisher_id }),
        );
        Ok(self.registry_signer.as_deref().expect("just set"))
    }

    /// 记录平台下架（`SRC-05`）：只影响官方 / 商城条目的安装、更新与入口运行。
    pub fn delist_plugin(
        &mut self,
        id: &str,
        version: Option<&str>,
        artifact_sha256: Option<&str>,
        reason: &str,
        at: &str,
    ) -> Result<DelistEntry, KernelError> {
        if !is_valid_plugin_id(id) {
            return Err(err(
                "publisher.delist-invalid",
                format!("下架条目 id 非法：{id}"),
            ));
        }
        if reason.trim().is_empty() {
            return Err(err("publisher.delist-invalid", "下架必须写明原因"));
        }
        if at.trim().is_empty() {
            return Err(err("publisher.time-invalid", "下架时间不能为空"));
        }
        let version = version
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string);
        let sha = artifact_sha256
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| v.to_ascii_lowercase());
        if let Some(sha) = &sha {
            if !is_sha256_hex(sha) {
                return Err(err(
                    "publisher.delist-invalid",
                    "artifactSha256 必须是 64 位小写十六进制",
                ));
            }
        }
        let entry = DelistEntry {
            id: id.to_string(),
            version: version.clone(),
            artifact_sha256: sha.clone(),
            reason: reason.trim().to_string(),
            at: at.trim().to_string(),
        };
        self.delistings.push(entry.clone());
        self.push_event(
            "platform.plugin.delisted",
            "",
            at.trim(),
            json!({ "id": id, "version": version, "artifactSha256": sha, "reason": reason.trim() }),
        );
        Ok(entry)
    }

    /// 发布安全公告（`SRC-05`）：对官方 / 商城 / sideload / 自创全部来源生效。
    pub fn add_advisory(&mut self, advisory: Advisory) -> Result<Advisory, KernelError> {
        validate_advisory(&advisory)
            .map_err(|message| err("publisher.advisory-invalid", message))?;
        let mut normalized = advisory;
        normalized.artifact_sha256 = normalized
            .artifact_sha256
            .map(|sha| sha.trim().to_ascii_lowercase())
            .filter(|sha| !sha.is_empty());
        normalized.version = normalized
            .version
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        normalized.severity = normalized.severity.trim().to_ascii_lowercase();
        normalized.title = normalized.title.trim().to_string();
        normalized.message = normalized.message.trim().to_string();
        normalized.at = normalized.at.trim().to_string();
        self.advisories.push(normalized.clone());
        self.push_event(
            "platform.advisory.published",
            "",
            &normalized.at,
            json!({
                "id": normalized.id,
                "version": normalized.version,
                "artifactSha256": normalized.artifact_sha256,
                "severity": normalized.severity,
                "title": normalized.title,
            }),
        );
        Ok(normalized)
    }

    /// 记录评测 / 认证证据摘要（P1-B）：按产物与版本绑定，复检到期只标 `outdated`。
    pub fn add_evaluation(
        &mut self,
        mut record: EvaluationRecord,
    ) -> Result<EvaluationRecord, KernelError> {
        validate_evaluation(&record)
            .map_err(|message| err("publisher.evaluation-invalid", message))?;
        record.artifact_sha256 = record
            .artifact_sha256
            .map(|sha| sha.trim().to_ascii_lowercase())
            .filter(|sha| !sha.is_empty());
        record.result = record.result.trim().to_ascii_lowercase();
        self.evaluations.push(record.clone());
        self.push_event(
            "platform.evaluation.recorded",
            "",
            &record.evaluated_at,
            json!({
                "id": record.id,
                "version": record.version,
                "artifactSha256": record.artifact_sha256,
                "standardVersion": record.standard_version,
                "result": record.result,
                "conclusion": record.conclusion,
            }),
        );
        Ok(record)
    }

    pub fn active_delist(
        &self,
        id: &str,
        version: &str,
        artifact_sha256: Option<&str>,
    ) -> Option<&DelistEntry> {
        self.delistings.iter().rev().find(|entry| {
            selector_matches(
                &entry.id,
                entry.version.as_deref(),
                entry.artifact_sha256.as_deref(),
                id,
                version,
                artifact_sha256,
            )
        })
    }

    pub fn advisories_for(
        &self,
        id: &str,
        version: &str,
        artifact_sha256: Option<&str>,
    ) -> Vec<&Advisory> {
        self.advisories
            .iter()
            .filter(|item| {
                selector_matches(
                    &item.id,
                    item.version.as_deref(),
                    item.artifact_sha256.as_deref(),
                    id,
                    version,
                    artifact_sha256,
                )
            })
            .collect()
    }

    pub fn evaluation_for(
        &self,
        id: &str,
        version: &str,
        artifact_sha256: Option<&str>,
    ) -> Option<&EvaluationRecord> {
        self.evaluations.iter().rev().find(|record| {
            record.id == id
                && record.version == version
                && match &record.artifact_sha256 {
                    Some(sha) => artifact_sha256
                        .map(|actual| actual.eq_ignore_ascii_case(sha))
                        .unwrap_or(false),
                    None => true,
                }
        })
    }

    pub fn publisher(&self, id: &str) -> Option<&PublisherRecord> {
        self.publishers.get(id)
    }

    pub fn publisher_by_namespace(&self, namespace: &str) -> Option<&PublisherRecord> {
        self.namespaces
            .get(namespace)
            .and_then(|id| self.publishers.get(id))
    }

    pub fn active_key(&self, publisher_id: &str, fingerprint: &str) -> Option<&PublisherKey> {
        self.publishers
            .get(publisher_id)?
            .keys
            .iter()
            .find(|key| key.fingerprint == fingerprint && key.status == "active")
    }

    /// 用注册表中该发布者的活动公钥验签；退役 / 撤销 / 未知公钥一律 `false`。
    pub fn verify_publisher_signature(
        &self,
        publisher_id: &str,
        fingerprint: &str,
        signed: &Value,
        signature: &str,
    ) -> bool {
        match self.active_key(publisher_id, fingerprint) {
            Some(key) => verify_signature(&key.public_key_spki, signed, signature),
            None => false,
        }
    }
}
