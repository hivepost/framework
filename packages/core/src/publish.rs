//! 发布包签名 / 验签参考实现（ADR 0066 第二刀）：
//! - `artifactSha256`：包目录确定性摘要（按相对路径排序、逐文件 SHA-256 后再次哈希，排除 `publisher.sig.json`）
//! - `listingSha256`：`listing.json` 原始字节摘要
//! - 签名对象：JCS 规范化的 `{ schema, domain, kind, publisherId, namespace, id, version, artifactSha256, listingSha256 }`
//! - 签名文件：包根 `publisher.sig.json`（不参与摘要）
//!
//! 内核安装 / 套件应用路径（`Kernel::with_publisher_registry`）调用 `verify_package` 强制验签。

use crate::bundle::BundleManifest;
use crate::digest::sha256_hex;
use crate::error::KernelError;
use crate::manifest::Manifest;
use crate::publisher::{key_fingerprint, PublisherRegistry, PublisherSigner};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const PUBLISH_SIGN_DOMAIN: &str = "hivepost-publish/v1";
pub const ARTIFACT_DIGEST_DOMAIN: &str = "hivepost-artifact-digest/v1";
pub const SIGNATURE_FILE: &str = "publisher.sig.json";
pub const SIGNATURE_SCHEMA: u32 = 1;
pub const SIGNATURE_ALG: &str = "ed25519";

fn err(code: &'static str, message: impl Into<String>) -> KernelError {
    KernelError::coded(code, message)
}

/// 非活动公钥的细分错误码：撤销 / 退役 / 未知，分别对应 `signature.revoked` /
/// `signature.key-retired` / `signature.unknown-key`，供宿主与界面给出可理解的原因。
fn inactive_key_error(
    registry: &PublisherRegistry,
    publisher_id: &str,
    fingerprint: &str,
) -> KernelError {
    let status = registry
        .publisher(publisher_id)
        .and_then(|record| {
            record
                .keys
                .iter()
                .find(|key| key.fingerprint == fingerprint)
        })
        .map(|key| key.status.as_str());
    match status {
        Some("revoked") => err(
            "signature.revoked",
            format!("签名公钥 {fingerprint} 已被撤销"),
        ),
        Some("retired") => err(
            "signature.key-retired",
            format!("签名公钥 {fingerprint} 已退役（密钥轮换或控制权变更），需用新钥重签"),
        ),
        _ => err(
            "signature.unknown-key",
            format!("公钥 {fingerprint} 不在发布者 {publisher_id} 的注册记录中"),
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageKind {
    Plugin,
    Bundle,
}

impl PackageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PackageKind::Plugin => "plugin",
            PackageKind::Bundle => "bundle",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "plugin" => Some(PackageKind::Plugin),
            "bundle" => Some(PackageKind::Bundle),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackageSignature {
    pub schema: u32,
    pub alg: String,
    pub key_fingerprint: String,
    pub signed_at: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedPackage {
    pub kind: String,
    pub publisher_id: String,
    pub namespace: String,
    pub id: String,
    pub version: String,
    pub artifact_sha256: String,
    pub listing_sha256: String,
    pub key_fingerprint: String,
    pub signed_at: String,
    /// 验签时注册表记录的发布者控制权代次（`GEN-06` 用；不参与签名载荷，是注册表状态）。
    pub publisher_control_epoch: u64,
}

/// 本地发布者密钥文件（私钥只应留在发布者侧；仓库内种子密钥仅用于开发/测试）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublisherKeyFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub public_key_spki: String,
    pub secret_key_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl PublisherKeyFile {
    pub fn generate(
        publisher_id: Option<String>,
        namespace: Option<String>,
        note: Option<String>,
    ) -> Self {
        let signer = PublisherSigner::generate();
        Self {
            publisher_id,
            namespace,
            public_key_spki: signer.public_key_spki().to_string(),
            secret_key_b64: signer.secret_b64(),
            note,
        }
    }

    pub fn from_file(path: &Path) -> Result<Self, KernelError> {
        let raw = fs::read_to_string(path)?;
        let key: Self = serde_json::from_str(&raw).map_err(|e| {
            err(
                "publisher.key-file-invalid",
                format!("密钥文件不是合法 JSON：{e}"),
            )
        })?;
        key.signer()?;
        Ok(key)
    }

    pub fn save(&self, path: &Path) -> Result<(), KernelError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }
        }
        let mut out = serde_json::to_string_pretty(self)?;
        out.push('\n');
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut file = fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(path)?;
            file.write_all(out.as_bytes())?;
            file.sync_all()?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(not(unix))]
        {
            fs::write(path, out.as_bytes())?;
        }
        Ok(())
    }

    pub fn signer(&self) -> Result<PublisherSigner, KernelError> {
        let signer = PublisherSigner::from_secret_b64(&self.secret_key_b64)?;
        if signer.public_key_spki() != self.public_key_spki {
            return Err(err(
                "publisher.key-file-invalid",
                "密钥文件里的公钥与私钥不配对",
            ));
        }
        if key_fingerprint(&self.public_key_spki).as_deref() != Some(signer.fingerprint()) {
            return Err(err(
                "publisher.key-file-invalid",
                "密钥文件里的公钥编码非法",
            ));
        }
        Ok(signer)
    }
}

fn relay(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let mut parts = Vec::new();
    for component in rel.components() {
        parts.push(component.as_os_str().to_string_lossy().to_string());
    }
    Some(parts.join("/"))
}

fn collect_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), KernelError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(err(
                "publish.symlink",
                format!("包内不允许符号链接：{}", path.display()),
            ));
        }
        if meta.is_dir() {
            collect_files(root, &path, out)?;
        } else if meta.is_file() {
            let rel =
                relay(&path, root).ok_or_else(|| err("publish.digest", "无法计算相对路径"))?;
            out.push((rel, path));
        }
    }
    Ok(())
}

/// 包目录确定性摘要：按相对路径排序，逐文件 SHA-256 后按 `path\\0sha256\\n` 串接再做域分隔 SHA-256。
/// `publisher.sig.json` 不参与摘要（避免签名改变摘要）。
pub fn compute_artifact_sha256(dir: &Path) -> Result<String, KernelError> {
    if !dir.is_dir() {
        return Err(err(
            "publish.digest",
            format!("不是目录：{}", dir.display()),
        ));
    }
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    collect_files(dir, dir, &mut files)?;
    files.retain(|(rel, _)| rel != SIGNATURE_FILE);
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut entries = String::new();
    for (rel, path) in files {
        let bytes = fs::read(&path)?;
        entries.push_str(&rel);
        entries.push('\0');
        entries.push_str(&sha256_hex(&bytes));
        entries.push('\n');
    }
    Ok(sha256_hex(
        format!("{ARTIFACT_DIGEST_DOMAIN}\0{entries}").as_bytes(),
    ))
}

pub fn compute_listing_sha256(dir: &Path) -> Result<String, KernelError> {
    let bytes = fs::read(dir.join("listing.json"))
        .map_err(|_| err("publish.listing-invalid", "缺少 listing.json"))?;
    Ok(sha256_hex(&bytes))
}

struct ListingIdentity {
    publisher_id: String,
    namespace: String,
    id: String,
    raw_sha256: String,
}

fn read_listing_identity(dir: &Path) -> Result<ListingIdentity, KernelError> {
    let raw = fs::read(dir.join("listing.json"))
        .map_err(|_| err("publish.listing-invalid", "缺少 listing.json"))?;
    let raw_sha256 = sha256_hex(&raw);
    let value: Value = serde_json::from_slice(&raw).map_err(|e| {
        err(
            "publish.listing-invalid",
            format!("listing.json 不是合法 JSON：{e}"),
        )
    })?;
    let obj = value
        .as_object()
        .ok_or_else(|| err("publish.listing-invalid", "listing.json 顶层必须是对象"))?;
    if obj.get("schema").and_then(|v| v.as_u64()) != Some(1) {
        return Err(err("publish.listing-invalid", "listing.schema 只支持 1"));
    }
    let id = obj
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let namespace = obj
        .get("namespace")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let publisher_id = obj
        .get("publisher")
        .and_then(|v| v.get("id"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if id.is_empty() || namespace.is_empty() || publisher_id.is_empty() {
        return Err(err(
            "publish.listing-invalid",
            "listing.json 缺少 id / publisher.id / namespace",
        ));
    }
    Ok(ListingIdentity {
        publisher_id,
        namespace,
        id,
        raw_sha256,
    })
}

fn manifest_identity(dir: &Path, kind: PackageKind) -> Result<(String, String), KernelError> {
    match kind {
        PackageKind::Plugin => {
            let manifest = Manifest::from_file(&dir.join("plugin.json"))
                .map_err(|e| err("publish.manifest-invalid", format!("插件清单校验失败：{e}")))?;
            Ok((manifest.id, manifest.version))
        }
        PackageKind::Bundle => {
            let bundle = BundleManifest::from_file(&dir.join("bundle.json"))
                .map_err(|e| err("publish.manifest-invalid", format!("套件清单校验失败：{e}")))?;
            Ok((bundle.id, bundle.version))
        }
    }
}

/// 构成签名对象（不含 signedAt；JCS 由签名 / 验签内部处理）。
pub fn publish_payload(
    kind: PackageKind,
    publisher_id: &str,
    namespace: &str,
    id: &str,
    version: &str,
    artifact_sha256: &str,
    listing_sha256: &str,
) -> Value {
    json!({
        "schema": 1,
        "domain": PUBLISH_SIGN_DOMAIN,
        "kind": kind.as_str(),
        "publisherId": publisher_id,
        "namespace": namespace,
        "id": id,
        "version": version,
        "artifactSha256": artifact_sha256,
        "listingSha256": listing_sha256,
    })
}

/// 对包目录签名并写入 `publisher.sig.json`；要求签名密钥是注册表中该发布者的活动公钥。
pub fn sign_package(
    dir: &Path,
    kind: PackageKind,
    signer: &PublisherSigner,
    registry: &PublisherRegistry,
    signed_at: &str,
) -> Result<PackageSignature, KernelError> {
    if signed_at.trim().is_empty() {
        return Err(err("publish.time-invalid", "签名时间不能为空"));
    }
    let listing = read_listing_identity(dir)?;
    let (manifest_id, version) = manifest_identity(dir, kind)?;
    if listing.id != manifest_id {
        return Err(err(
            "publish.listing-mismatch",
            format!(
                "listing.id（{}）与清单 id（{}）不一致",
                listing.id, manifest_id
            ),
        ));
    }
    let record = registry.publisher(&listing.publisher_id).ok_or_else(|| {
        err(
            "signature.unknown-publisher",
            format!("注册表中没有发布者 {}", listing.publisher_id),
        )
    })?;
    if record.namespace != listing.namespace {
        return Err(err(
            "signature.listing-mismatch",
            format!(
                "listing.namespace（{}）与注册表命名空间（{}）不一致",
                listing.namespace, record.namespace
            ),
        ));
    }
    if registry
        .active_key(&listing.publisher_id, signer.fingerprint())
        .is_none()
    {
        return Err(inactive_key_error(
            registry,
            &listing.publisher_id,
            signer.fingerprint(),
        ));
    }
    let artifact_sha256 = compute_artifact_sha256(dir)?;
    let payload = publish_payload(
        kind,
        &listing.publisher_id,
        &listing.namespace,
        &listing.id,
        &version,
        &artifact_sha256,
        &listing.raw_sha256,
    );
    let signature = signer.sign(&payload)?;
    let sig = PackageSignature {
        schema: SIGNATURE_SCHEMA,
        alg: SIGNATURE_ALG.to_string(),
        key_fingerprint: signer.fingerprint().to_string(),
        signed_at: signed_at.to_string(),
        signature,
    };
    let mut out = serde_json::to_string_pretty(&sig)?;
    out.push('\n');
    let mut file = fs::File::create(dir.join(SIGNATURE_FILE))?;
    file.write_all(out.as_bytes())?;
    file.flush()?;
    Ok(sig)
}

/// 读取 `publisher.sig.json` 并用注册表活动公钥验签；返回可核验的包身份与摘要。
pub fn verify_package(
    dir: &Path,
    kind: PackageKind,
    registry: &PublisherRegistry,
) -> Result<VerifiedPackage, KernelError> {
    let sig_path = dir.join(SIGNATURE_FILE);
    let raw = fs::read_to_string(&sig_path).map_err(|_| {
        err(
            "signature.missing",
            format!("缺少签名文件 {}", SIGNATURE_FILE),
        )
    })?;
    let sig: PackageSignature = serde_json::from_str(&raw)
        .map_err(|e| err("signature.invalid", format!("签名文件不是合法 JSON：{e}")))?;
    if sig.schema != SIGNATURE_SCHEMA || sig.alg != SIGNATURE_ALG {
        return Err(err("signature.invalid", "签名文件 schema 或算法不受支持"));
    }
    if sig.signed_at.trim().is_empty() || sig.signature.is_empty() {
        return Err(err(
            "signature.invalid",
            "签名文件缺少 signedAt 或 signature",
        ));
    }

    let listing = read_listing_identity(dir)?;
    let (manifest_id, version) = manifest_identity(dir, kind)?;
    if listing.id != manifest_id {
        return Err(err(
            "publish.listing-mismatch",
            format!(
                "listing.id（{}）与清单 id（{}）不一致",
                listing.id, manifest_id
            ),
        ));
    }
    let record = registry.publisher(&listing.publisher_id).ok_or_else(|| {
        err(
            "signature.unknown-publisher",
            format!("注册表中没有发布者 {}", listing.publisher_id),
        )
    })?;
    if record.namespace != listing.namespace {
        return Err(err(
            "signature.listing-mismatch",
            format!(
                "listing.namespace（{}）与注册表命名空间（{}）不一致",
                listing.namespace, record.namespace
            ),
        ));
    }
    if registry
        .active_key(&listing.publisher_id, &sig.key_fingerprint)
        .is_none()
    {
        return Err(inactive_key_error(
            registry,
            &listing.publisher_id,
            &sig.key_fingerprint,
        ));
    }

    let artifact_sha256 = compute_artifact_sha256(dir)?;
    let payload = publish_payload(
        kind,
        &listing.publisher_id,
        &listing.namespace,
        &listing.id,
        &version,
        &artifact_sha256,
        &listing.raw_sha256,
    );
    if !registry.verify_publisher_signature(
        &listing.publisher_id,
        &sig.key_fingerprint,
        &payload,
        &sig.signature,
    ) {
        return Err(err(
            "signature.invalid",
            "签名校验失败（包内容、listing 或签名被改动，或公钥不匹配）",
        ));
    }
    Ok(VerifiedPackage {
        kind: kind.as_str().to_string(),
        publisher_id: listing.publisher_id,
        namespace: listing.namespace,
        id: listing.id,
        version,
        artifact_sha256,
        listing_sha256: listing.raw_sha256,
        key_fingerprint: sig.key_fingerprint,
        signed_at: sig.signed_at,
        publisher_control_epoch: record.control_epoch,
    })
}

/// 把子命令参数拆成 (位置参数, --flag 值表)。
pub fn parse_cli_args(args: &[String]) -> (Vec<String>, BTreeMap<String, String>) {
    let mut positional = Vec::new();
    let mut flags = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if let Some(name) = arg.strip_prefix("--") {
            // 布尔旗标后紧跟下一个 `--flag` 时视为无值，避免误吞后续旗标。
            if let Some(value) = args.get(i + 1).filter(|next| !next.starts_with("--")) {
                flags.insert(name.to_string(), value.clone());
                i += 2;
                continue;
            }
            flags.insert(name.to_string(), String::new());
        } else {
            positional.push(arg.clone());
        }
        i += 1;
    }
    (positional, flags)
}
