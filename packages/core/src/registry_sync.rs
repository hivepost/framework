//! 注册表签名信封、信任锚迁移与定时/自动同步运行时视图（ADR 0075 / 0076）：
//! - `RegistryEnvelope`：登记并签名的注册表快照（域分隔 JCS 签名覆盖注册表规范摘要、
//!   签名发布者、公钥指纹与签发时间）；信封只能由本地信任根 `registrySigner` 指定的
//!   发布者活动公钥签出，验签时同时检查不回滚（事件数不得减少）；
//! - 信任锚迁移（ADR 0076）：密钥轮换时信封可附 `anchorMigration`（旧锚活动私钥签出的
//!   委托证明），新宿主沿追加式事件日志链式迁移；控制权变更 / 丢钥必须走显式换锚
//!   （`verify_explicit_anchor`，人工确认新发布者与公钥指纹）；
//! - `fetch_registry_envelope`：宿主/CLI 共用的信封拉取（仅 HTTP 200、禁重定向、8 MiB、超时）；
//! - 运行时状态视图：最近尝试/成功时间、最近错误、最近落盘结果（不改写信任根，原子替换）。

use crate::digest::verify_signature;
use crate::error::KernelError;
use crate::publisher::{
    is_sha256_hex, registry_sha256, PublisherRecord, PublisherRegistry, PublisherSigner,
    ENVELOPE_FORMAT, ENVELOPE_SCHEMA, SIGN_DOMAIN_REGISTRY_ENVELOPE,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// 注册表信封最大响应体（8 MiB）与默认/上下限超时。
pub const ENVELOPE_MAX_BYTES: u64 = 8 * 1024 * 1024;
pub const ENVELOPE_DEFAULT_TIMEOUT_MS: u64 = 15_000;
pub const ENVELOPE_MIN_TIMEOUT_MS: u64 = 500;
pub const ENVELOPE_MAX_TIMEOUT_MS: u64 = 120_000;
/// 信任锚链式迁移证明的签名域（ADR 0076，旧锚活动私钥签出）。
pub const SIGN_DOMAIN_ANCHOR_MIGRATION: &str = "hivepost-registry-anchor-migration/v1";

fn err(code: &'static str, message: impl Into<String>) -> KernelError {
    KernelError::coded(code, message)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 用于事实与状态展示的来源地址：去掉查询串、片段与 userinfo，限制长度（不泄露令牌）。
pub fn sanitize_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let base = trimmed.split(['?', '#']).next().unwrap_or("");
    let cleaned = match base.split_once("://") {
        Some((scheme, rest)) => {
            let (authority, path) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, ""),
            };
            let host = authority.rsplit('@').next().unwrap_or(authority);
            format!("{scheme}://{host}{path}")
        }
        None => base.to_string(),
    };
    cleaned.chars().take(512).collect()
}

/// 信封签名载荷（JCS）：绑定格式域、签名发布者、公钥指纹、注册表规范摘要与签发时间。
pub fn envelope_signing_value(
    publisher_id: &str,
    key_fingerprint: &str,
    payload_sha256: &str,
    issued_at: &str,
) -> Value {
    json!({
        "domain": SIGN_DOMAIN_REGISTRY_ENVELOPE,
        "publisherId": publisher_id,
        "keyFingerprint": key_fingerprint,
        "payloadSha256": payload_sha256,
        "issuedAt": issued_at,
    })
}

/// 信任锚迁移证明（ADR 0076）：旧锚活动私钥委托新公钥签后续信封，
/// 绑定发布者、旧/新公钥指纹、目标注册表规范摘要与时间。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnchorMigration {
    pub publisher_id: String,
    pub from_fingerprint: String,
    pub to_fingerprint: String,
    pub payload_sha256: String,
    pub issued_at: String,
    pub signature: String,
}

/// 迁移证明签名载荷（JCS）。
pub fn anchor_migration_value(
    publisher_id: &str,
    from_fingerprint: &str,
    to_fingerprint: &str,
    payload_sha256: &str,
    issued_at: &str,
) -> Value {
    json!({
        "domain": SIGN_DOMAIN_ANCHOR_MIGRATION,
        "publisherId": publisher_id,
        "fromFingerprint": from_fingerprint,
        "toFingerprint": to_fingerprint,
        "payloadSha256": payload_sha256,
        "issuedAt": issued_at,
    })
}

/// 已验签信封的摘要视图。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedEnvelope {
    pub sha256: String,
    pub publisher_id: String,
    pub key_fingerprint: String,
    pub issued_at: String,
    /// 是否经本地信任锚活动私钥签出的迁移证明链式迁移到新公钥。
    #[serde(default)]
    pub anchor_migrated: bool,
    /// 链式迁移时的旧锚公钥指纹。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_key_fingerprint: Option<String>,
}

/// 注册表签名信封（ADR 0075）：`registry` 为完整内容，`payloadSha256` 为规范摘要，
/// `signature` 为 `publisherId` 当前密钥对 `envelope_signing_value` 的 Ed25519 签名。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistryEnvelope {
    pub format: String,
    pub schema: u32,
    pub publisher_id: String,
    pub key_fingerprint: String,
    pub payload_sha256: String,
    pub issued_at: String,
    pub registry: PublisherRegistry,
    pub signature: String,
    /// 可选：旧锚活动私钥签出的信任锚迁移证明（仅密钥轮换链式迁移使用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_migration: Option<AnchorMigration>,
}

impl RegistryEnvelope {
    /// 用发布者私钥签出信封：密钥必须是该注册表 `registrySigner` 当前的活动公钥。
    pub fn sign(
        registry: &PublisherRegistry,
        signer: &PublisherSigner,
        issued_at: &str,
    ) -> Result<Self, KernelError> {
        registry.validate()?;
        let issued_at = issued_at.trim();
        if issued_at.is_empty() {
            return Err(err(
                "registry.envelope-invalid",
                "信封签发时间 issuedAt 不能为空",
            ));
        }
        let signer_id = registry.registry_signer.as_deref().ok_or_else(|| {
            err(
                "registry.signing-key-not-designated",
                "注册表未指定 registrySigner（先运行 hivepost-publish designate-signer）",
            )
        })?;
        let publisher = registry.publishers.get(signer_id).ok_or_else(|| {
            err(
                "registry.signing-key-not-designated",
                format!("registrySigner 指向未知发布者：{signer_id}"),
            )
        })?;
        let active = publisher
            .keys
            .iter()
            .any(|key| key.status == "active" && key.fingerprint == signer.fingerprint());
        if !active {
            return Err(err(
                "registry.signing-key-not-active",
                format!(
                    "签名密钥（fingerprint={}）不是发布者 {signer_id} 在注册表中的活动公钥",
                    signer.fingerprint()
                ),
            ));
        }
        let payload_sha256 = registry_sha256(registry)?;
        let value =
            envelope_signing_value(signer_id, signer.fingerprint(), &payload_sha256, issued_at);
        let signature = signer.sign(&value)?;
        Ok(Self {
            format: ENVELOPE_FORMAT.to_string(),
            schema: ENVELOPE_SCHEMA,
            publisher_id: signer_id.to_string(),
            key_fingerprint: signer.fingerprint().to_string(),
            payload_sha256,
            issued_at: issued_at.to_string(),
            registry: registry.clone(),
            signature,
            anchor_migration: None,
        })
    }

    /// 签出带信任锚迁移证明的信封（ADR 0076，密钥轮换场景）：新私钥签信封，
    /// 旧锚活动私钥签 `anchor_migration_value` 委托新公钥；两边指纹必须不同。
    pub fn sign_with_migration(
        registry: &PublisherRegistry,
        signer: &PublisherSigner,
        previous_signer: Option<&PublisherSigner>,
        issued_at: &str,
    ) -> Result<Self, KernelError> {
        let mut envelope = Self::sign(registry, signer, issued_at)?;
        if let Some(previous) = previous_signer {
            if previous.fingerprint() == signer.fingerprint() {
                return Err(err(
                    "registry.anchor-invalid",
                    "迁移证明的旧锚公钥与新签名公钥不能相同",
                ));
            }
            let value = anchor_migration_value(
                &envelope.publisher_id,
                previous.fingerprint(),
                signer.fingerprint(),
                &envelope.payload_sha256,
                &envelope.issued_at,
            );
            let signature = previous.sign(&value)?;
            envelope.anchor_migration = Some(AnchorMigration {
                publisher_id: envelope.publisher_id.clone(),
                from_fingerprint: previous.fingerprint().to_string(),
                to_fingerprint: signer.fingerprint().to_string(),
                payload_sha256: envelope.payload_sha256.clone(),
                issued_at: envelope.issued_at.clone(),
                signature,
            });
        }
        Ok(envelope)
    }

    /// 结构校验：格式 / schema / 字段形状、注册表自身合法性、规范摘要一致；返回重算摘要。
    pub fn validate_shape(&self) -> Result<String, KernelError> {
        if self.format != ENVELOPE_FORMAT || self.schema != ENVELOPE_SCHEMA {
            return Err(err("registry.envelope-invalid", "信封格式或 schema 不符"));
        }
        if self.issued_at.trim().is_empty() {
            return Err(err("registry.envelope-invalid", "信封缺少 issuedAt"));
        }
        if self.publisher_id.trim().is_empty() || self.key_fingerprint.trim().is_empty() {
            return Err(err(
                "registry.envelope-invalid",
                "信封缺少签名发布者或公钥指纹",
            ));
        }
        if !is_sha256_hex(&self.key_fingerprint) {
            return Err(err(
                "registry.envelope-invalid",
                "信封 keyFingerprint 必须是 64 位小写十六进制",
            ));
        }
        if !is_sha256_hex(&self.payload_sha256) {
            return Err(err(
                "registry.envelope-invalid",
                "信封 payloadSha256 必须是 64 位小写十六进制",
            ));
        }
        if self.signature.trim().is_empty() {
            return Err(err("registry.envelope-invalid", "信封缺少 signature"));
        }
        if let Some(migration) = &self.anchor_migration {
            if migration.publisher_id != self.publisher_id
                || migration.to_fingerprint != self.key_fingerprint
                || migration.payload_sha256 != self.payload_sha256
            {
                return Err(err(
                    "registry.anchor-invalid",
                    "迁移证明与信封的发布者 / 新公钥 / 摘要不一致",
                ));
            }
            if !is_sha256_hex(&migration.from_fingerprint)
                || !is_sha256_hex(&migration.to_fingerprint)
            {
                return Err(err(
                    "registry.anchor-invalid",
                    "迁移证明公钥指纹必须是 64 位小写十六进制",
                ));
            }
            if migration.issued_at.trim().is_empty() || migration.signature.trim().is_empty() {
                return Err(err(
                    "registry.anchor-invalid",
                    "迁移证明缺少 issuedAt 或 signature",
                ));
            }
        }
        self.registry.validate().map_err(|e| {
            err(
                "registry.envelope-invalid",
                format!("信封内注册表校验失败：{e}"),
            )
        })?;
        let computed = registry_sha256(&self.registry)?;
        if computed != self.payload_sha256 {
            return Err(err(
                "registry.envelope-payload-mismatch",
                format!(
                    "信封 payloadSha256 {} 与重算值 {computed} 不一致",
                    self.payload_sha256
                ),
            ));
        }
        Ok(computed)
    }

    /// 对本地受信任注册表验签（ADR 0075）：
    /// 1) 本地注册表必须指定 `registrySigner` 且与信封签名发布者一致；
    /// 2) 信封 `keyFingerprint` 必须是该发布者在**本地信任根**中的活动公钥（退役 / 撤销 / 未知分别报错）；
    /// 3) Ed25519 签名必须覆盖信封载荷；
    /// 4) 不回滚：信封内注册表事件数不得少于本地信任根（追加式事件日志只增不减）。
    pub fn verify(&self, trusted: &PublisherRegistry) -> Result<VerifiedEnvelope, KernelError> {
        let sha256 = self.validate_shape()?;
        let designated = trusted.registry_signer.as_deref().ok_or_else(|| {
            err(
                "registry.signature-untrusted",
                "本地注册表未指定 registrySigner，拒收注册表签名信封",
            )
        })?;
        if designated != self.publisher_id {
            return Err(err(
                "registry.signature-untrusted",
                format!(
                    "信封签名发布者 {} 不是本地信任根指定的 registrySigner（{designated}）",
                    self.publisher_id
                ),
            ));
        }
        let record = trusted.publishers.get(&self.publisher_id).ok_or_else(|| {
            err(
                "registry.signature-untrusted",
                format!("本地信任根中没有发布者：{}", self.publisher_id),
            )
        })?;
        let Some(key) = record
            .keys
            .iter()
            .find(|key| key.fingerprint == self.key_fingerprint)
        else {
            if let Some(migration) = &self.anchor_migration {
                return self.verify_anchor_migration(trusted, record, sha256, migration);
            }
            return Err(err(
                "registry.signature-unknown-key",
                format!("信封签名公钥 {} 未在本地信任根中登记", self.key_fingerprint),
            ));
        };
        match key.status.as_str() {
            "active" => {}
            "retired" => {
                return Err(err(
                    "registry.signature-key-retired",
                    "信封签名公钥在本地信任根中已退役（密钥轮换 / 控制权变更需走信任重置）",
                ))
            }
            "revoked" => {
                return Err(err(
                    "registry.signature-key-revoked",
                    "信封签名公钥在本地信任根中已撤销",
                ))
            }
            other => {
                return Err(err(
                    "registry.signature-unknown-key",
                    format!("信封签名公钥状态未知：{other}"),
                ))
            }
        }
        let value = envelope_signing_value(
            &self.publisher_id,
            &self.key_fingerprint,
            &self.payload_sha256,
            &self.issued_at,
        );
        if !verify_signature(&key.public_key_spki, &value, &self.signature) {
            return Err(err(
                "registry.signature-invalid",
                "注册表信封签名不是该活动公钥对信封内容的有效签名",
            ));
        }
        if self.registry.events.len() < trusted.events.len() {
            return Err(err(
                "registry.sync-rollback",
                format!(
                    "信封注册表事件数 {} 少于本地信任根 {}，拒绝版本回滚",
                    self.registry.events.len(),
                    trusted.events.len()
                ),
            ));
        }
        Ok(VerifiedEnvelope {
            sha256,
            publisher_id: self.publisher_id.clone(),
            key_fingerprint: self.key_fingerprint.clone(),
            issued_at: self.issued_at.clone(),
            anchor_migrated: false,
            previous_key_fingerprint: None,
        })
    }

    /// 信任锚链式迁移（ADR 0076，仅密钥轮换）：旧锚活动公钥签出委托证明，
    /// 新注册表必须是本地信任根事件日志的追加延续、控制权代次不变、旧钥 retired 新钥 active。
    /// 控制权代次变化属于信任重置，必须显式换锚（`registry.anchor-reset-required`）。
    fn verify_anchor_migration(
        &self,
        trusted: &PublisherRegistry,
        record: &PublisherRecord,
        sha256: String,
        migration: &AnchorMigration,
    ) -> Result<VerifiedEnvelope, KernelError> {
        let trusted_active = record
            .keys
            .iter()
            .find(|key| key.status == "active")
            .ok_or_else(|| err("registry.anchor-untrusted", "本地信任根没有活动锚公钥"))?;
        if trusted_active.fingerprint != migration.from_fingerprint {
            return Err(err(
                "registry.anchor-untrusted",
                format!(
                    "迁移证明旧公钥 {} 不是本地信任锚活动公钥 {}",
                    migration.from_fingerprint, trusted_active.fingerprint
                ),
            ));
        }
        let value = anchor_migration_value(
            &migration.publisher_id,
            &migration.from_fingerprint,
            &migration.to_fingerprint,
            &migration.payload_sha256,
            &migration.issued_at,
        );
        if !verify_signature(
            &trusted_active.public_key_spki,
            &value,
            &migration.signature,
        ) {
            return Err(err(
                "registry.anchor-signature-invalid",
                "迁移证明不是本地信任锚活动公钥签出的有效签名",
            ));
        }
        let new_record = self
            .registry
            .publishers
            .get(&self.publisher_id)
            .ok_or_else(|| err("registry.anchor-chain-broken", "新注册表缺少签名发布者记录"))?;
        if new_record.control_epoch != record.control_epoch {
            return Err(err(
                "registry.anchor-reset-required",
                format!(
                    "控制权代次变化（{}→{}）属于信任重置，不能链式自动迁移；请用受控换锚（adopt-anchor / POST /api/registry/anchor）显式确认新公钥指纹",
                    record.control_epoch, new_record.control_epoch
                ),
            ));
        }
        if new_record.namespace != record.namespace || new_record.name != record.name {
            return Err(err(
                "registry.anchor-chain-broken",
                "新注册表中发布者名称或命名空间与本地信任根不一致",
            ));
        }
        if self.registry.events.len() < trusted.events.len() {
            return Err(err(
                "registry.sync-rollback",
                format!(
                    "信封注册表事件数 {} 少于本地信任根 {}，拒绝版本回滚",
                    self.registry.events.len(),
                    trusted.events.len()
                ),
            ));
        }
        if self.registry.events[..trusted.events.len()] != trusted.events[..] {
            return Err(err(
                "registry.anchor-chain-broken",
                "新注册表事件日志不是本地信任根的追加延续（前序事件被改写）",
            ));
        }
        let old_in_new = new_record
            .keys
            .iter()
            .find(|key| key.fingerprint == migration.from_fingerprint)
            .ok_or_else(|| err("registry.anchor-chain-broken", "新注册表缺少旧锚公钥记录"))?;
        if old_in_new.status != "retired" {
            return Err(err(
                "registry.anchor-chain-broken",
                format!(
                    "新注册表中旧锚公钥状态应为 retired（当前 {}）",
                    old_in_new.status
                ),
            ));
        }
        let new_key = new_record
            .keys
            .iter()
            .find(|key| key.fingerprint == migration.to_fingerprint && key.status == "active")
            .ok_or_else(|| {
                err(
                    "registry.anchor-chain-broken",
                    "新注册表中新锚公钥不是活动公钥或未登记",
                )
            })?;
        let env_value = envelope_signing_value(
            &self.publisher_id,
            &self.key_fingerprint,
            &self.payload_sha256,
            &self.issued_at,
        );
        if !verify_signature(&new_key.public_key_spki, &env_value, &self.signature) {
            return Err(err(
                "registry.signature-invalid",
                "注册表信封签名不是新活动锚公钥对信封内容的有效签名",
            ));
        }
        Ok(VerifiedEnvelope {
            sha256,
            publisher_id: self.publisher_id.clone(),
            key_fingerprint: self.key_fingerprint.clone(),
            issued_at: self.issued_at.clone(),
            anchor_migrated: true,
            previous_key_fingerprint: Some(migration.from_fingerprint.clone()),
        })
    }

    /// 显式换锚（ADR 0076，控制权变更 / 丢钥等信任重置）：人工确认新发布者与公钥指纹后，
    /// 用新注册表自身的活动公钥验签（不依赖旧锚）；不检查事件延续，允许重建注册表。
    pub fn verify_explicit_anchor(
        &self,
        expected_publisher_id: &str,
        expected_key_fingerprint: &str,
    ) -> Result<VerifiedEnvelope, KernelError> {
        let sha256 = self.validate_shape()?;
        let publisher_id = expected_publisher_id.trim();
        let fingerprint = expected_key_fingerprint.trim().to_ascii_lowercase();
        if publisher_id.is_empty() {
            return Err(err(
                "registry.anchor-mismatch",
                "缺少显式确认的新锚发布者 id",
            ));
        }
        if !is_sha256_hex(&fingerprint) {
            return Err(err(
                "registry.anchor-invalid",
                "显式确认的新锚公钥指纹必须是 64 位小写十六进制",
            ));
        }
        if self.publisher_id != publisher_id {
            return Err(err(
                "registry.anchor-mismatch",
                format!(
                    "信封签名发布者 {} 与人工确认的新锚发布者 {publisher_id} 不一致",
                    self.publisher_id
                ),
            ));
        }
        if self.key_fingerprint != fingerprint {
            return Err(err(
                "registry.anchor-mismatch",
                format!(
                    "信封签名公钥 {} 与人工确认的新锚公钥指纹 {fingerprint} 不一致",
                    self.key_fingerprint
                ),
            ));
        }
        if self.registry.registry_signer.as_deref() != Some(self.publisher_id.as_str()) {
            return Err(err(
                "registry.anchor-invalid",
                "新注册表 registrySigner 与信封签名发布者不一致",
            ));
        }
        let record = self
            .registry
            .publishers
            .get(&self.publisher_id)
            .ok_or_else(|| err("registry.anchor-invalid", "新注册表缺少签名发布者记录"))?;
        let key = record
            .keys
            .iter()
            .find(|key| key.fingerprint == fingerprint && key.status == "active")
            .ok_or_else(|| {
                err(
                    "registry.anchor-invalid",
                    "人工确认的公钥不是新注册表中该发布者的活动公钥",
                )
            })?;
        let value = envelope_signing_value(
            &self.publisher_id,
            &self.key_fingerprint,
            &self.payload_sha256,
            &self.issued_at,
        );
        if !verify_signature(&key.public_key_spki, &value, &self.signature) {
            return Err(err(
                "registry.signature-invalid",
                "注册表信封签名不是该活动公钥对信封内容的有效签名",
            ));
        }
        Ok(VerifiedEnvelope {
            sha256,
            publisher_id: self.publisher_id.clone(),
            key_fingerprint: self.key_fingerprint.clone(),
            issued_at: self.issued_at.clone(),
            anchor_migrated: false,
            previous_key_fingerprint: None,
        })
    }

    /// 原子写入信封文件（临时文件 + 改名；写入前做结构校验）。
    pub fn save(&self, path: &Path) -> Result<(), KernelError> {
        self.validate_shape()?;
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
            .unwrap_or("registry-envelope.json");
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

    /// 读取信封文件；不存在返回 `Ok(None)`，结构不合法报 `registry.envelope-invalid`。
    pub fn load(path: &Path) -> Result<Option<Self>, KernelError> {
        if !path.is_file() {
            return Ok(None);
        }
        let raw = fs::read_to_string(path)?;
        let envelope: Self = serde_json::from_str(&raw).map_err(|e| {
            err(
                "registry.envelope-invalid",
                format!("信封不是合法 JSON：{e}"),
            )
        })?;
        envelope.validate_shape()?;
        Ok(Some(envelope))
    }

    pub fn to_json_value(&self) -> Result<Value, KernelError> {
        self.validate_shape()?;
        serde_json::to_value(self).map_err(KernelError::from)
    }
}

/// 拉取远端注册表信封原文（只接受 HTTP 200、不跟随重定向、响应体 ≤8 MiB、超时 clamp）。
pub fn fetch_registry_envelope(url: &str, timeout_ms: Option<u64>) -> Result<String, KernelError> {
    let url = url.trim();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(err(
            "registry.sync-failed",
            format!("同步地址必须是 http(s) URL：{}", sanitize_url(url)),
        ));
    }
    let timeout_ms = timeout_ms
        .unwrap_or(ENVELOPE_DEFAULT_TIMEOUT_MS)
        .clamp(ENVELOPE_MIN_TIMEOUT_MS, ENVELOPE_MAX_TIMEOUT_MS);
    let config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(std::time::Duration::from_millis(timeout_ms)))
        .build();
    let agent = config.new_agent();
    let mut response = agent
        .get(url)
        .header("Accept", "application/json")
        .call()
        .map_err(|e| err("registry.sync-failed", format!("拉取注册表信封失败：{e}")))?;
    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .with_config()
        .limit(ENVELOPE_MAX_BYTES)
        .read_to_string()
        .map_err(|e| {
            err(
                "registry.sync-failed",
                format!("读取注册表信封响应失败：{e}"),
            )
        })?;
    if status != 200 {
        let preview: String = body.chars().take(200).collect();
        return Err(err(
            "registry.sync-failed",
            format!("注册表信封端点返回 HTTP {status}：{preview}"),
        ));
    }
    Ok(body)
}

/// 最近一次成功同步的落盘结果（用于状态与界面展示）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RegistrySyncOutcome {
    pub changed: bool,
    pub sha256: String,
    pub previous_sha256: String,
    pub publisher_id: String,
    pub key_fingerprint: String,
    /// 是否经旧锚活动私钥签出的迁移证明链式迁移（密钥轮换）。
    #[serde(default)]
    pub anchor_migrated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_key_fingerprint: Option<String>,
    pub issued_at: String,
    pub publishers: usize,
    pub namespaces: usize,
    pub events: usize,
    pub delistings: usize,
    pub advisories: usize,
    pub evaluations: usize,
}

/// 内核内存中的同步运行时（最近尝试 / 成功 / 错误 / 结果）；不复用为事实日志。
#[derive(Debug, Clone, Default)]
pub struct RegistrySyncRuntime {
    pub last_attempt_at_ms: Option<u64>,
    pub last_success_at_ms: Option<u64>,
    pub last_error: Option<String>,
    pub last_error_code: Option<String>,
    pub last_outcome: Option<RegistrySyncOutcome>,
}

impl RegistrySyncRuntime {
    pub fn mark_attempt(&mut self) {
        self.last_attempt_at_ms = Some(now_ms());
    }

    pub fn mark_success(&mut self, outcome: RegistrySyncOutcome) {
        let now = now_ms();
        self.last_attempt_at_ms = Some(now);
        self.last_success_at_ms = Some(now);
        self.last_error = None;
        self.last_error_code = None;
        self.last_outcome = Some(outcome);
    }

    pub fn mark_error(&mut self, code: Option<&str>, message: &str) {
        self.last_attempt_at_ms = Some(now_ms());
        self.last_error = Some(message.to_string());
        self.last_error_code = code.map(str::to_string);
    }
}

/// 注册表同步状态视图（`GET /api/registry/sync` / napi `registrySyncStatus` / 控制台「发布者」页）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RegistrySyncStatusView {
    /// 本地是否配置了文件型信任根（`--publisher-registry` / `HIVEPOST_PUBLISHER_REGISTRY`）。
    pub configured: bool,
    /// 是否配置了自动同步（`autoSync=true` 表示宿主已配置 URL 并按间隔运行）。
    pub auto_sync: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_outcome: Option<RegistrySyncOutcome>,
    /// 最近一次写入事实 `registry.synced` 的注册表摘要（重启后仍可显示）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_sha256: Option<String>,
}
