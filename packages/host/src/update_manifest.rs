//! 更新清单契约 v1（升级系统 §4.4）：
//!
//! - `update-manifest` 是签名发布元数据：渠道（`stable` / `security`）、版本、
//!   最低来源版本（`minFromVersion`）、支持的站点数据 schema 区间（`schemaRange`）、
//!   目标平台（`platforms`）、更新包（`package.sha256` / `sizeBytes` / 可选 `url`）、
//!   更新日志（`releaseNotes`）、发布时间（`publishedAt`）。
//! - 签名：`signature` 为 Ed25519 base64url 签名，签名对象是去掉 `signature` 后的
//!   清单 JSON 经 JCS 子集规范化的字节（复用 `hivepost_core::digest::verify_signature`）。
//!   只有受信任的官方更新公钥（SPKI base64url）签名才通过；验签失败一律 fail-closed。
//! - 本模块只做契约解析、形状/范围校验与验签，不访问网络、不落盘。

use hivepost_core::digest::verify_signature;
use hivepost_core::publisher::key_fingerprint;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;

pub const UPDATE_MANIFEST_SCHEMA: u32 = 1;
/// 支持的更新通道：`stable`（稳定版）与 `security`（安全更新）。
pub const UPDATE_CHANNELS: &[&str] = &["stable", "security"];
/// 支持的目标平台标识。
pub const UPDATE_PLATFORMS: &[&str] = &["linux-x64", "windows-x64", "macos-arm64"];
pub const MAX_RELEASE_NOTES_CHARS: usize = 4000;
pub const MAX_PACKAGE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MIN_PACKAGE_BYTES: u64 = 1;
const MAX_PLATFORMS: usize = 8;
const MAX_URL_CHARS: usize = 512;
const MAX_PUBLISHED_AT_CHARS: usize = 40;
const MAX_SIGNATURE_CHARS: usize = 256;

/// 更新清单错误（稳定错误码，供 API 与审计使用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateManifestError {
    pub code: &'static str,
    pub message: String,
}

impl UpdateManifestError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// 站点数据 schema 兼容区间：`min`/`max` 为支持的来源站点 schema（含端点）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateSchemaRange {
    pub min: u32,
    pub max: u32,
}

/// 更新包元数据（本切片只校验与展示，不下载）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdatePackage {
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// 已通过形状/范围校验的更新清单（不含 `signature` 字段本体）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateManifest {
    pub schema: u32,
    pub channel: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_from_version: Option<String>,
    pub schema_range: UpdateSchemaRange,
    pub package: UpdatePackage,
    pub release_notes: String,
    pub published_at: String,
    pub platforms: Vec<String>,
}

/// 验签通过的更新清单 + 命中的签名密钥指纹。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUpdateManifest {
    pub manifest: UpdateManifest,
    pub key_fingerprint: String,
}

/// 严格语义化版本三元组（必须三段十进制数字）。
pub fn parse_version_triple(raw: &str) -> Option<(u64, u64, u64)> {
    let parts: Vec<&str> = raw.trim().split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let mut out = [0u64; 3];
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 9 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out[index] = part.parse().ok()?;
    }
    Some((out[0], out[1], out[2]))
}

/// 版本比较：任一侧不是合法三元组时返回 `None`。
pub fn compare_versions(left: &str, right: &str) -> Option<Ordering> {
    Some(parse_version_triple(left)?.cmp(&parse_version_triple(right)?))
}

/// 当前编译目标对应的平台标识。
pub fn current_platform() -> &'static str {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "linux-x64"
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        "windows-x64"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "macos-arm64"
    } else {
        std::env::consts::OS
    }
}

fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_package_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_URL_CHARS
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let rest = if let Some(rest) = trimmed.strip_prefix("https://") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        rest
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.starts_with(':') {
        return false;
    }
    if trimmed.contains('#') {
        return false;
    }
    let host = authority.split(':').next().unwrap_or("");
    !host.is_empty()
        && host.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') || c == '[' || c == ']'
        })
}

fn valid_published_at(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.len() < 10 || trimmed.len() > MAX_PUBLISHED_AT_CHARS {
        return false;
    }
    trimmed
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '-' | ':' | 'T' | 'Z' | '+' | '.'))
}

/// 清单字段语义与范围校验。
pub fn validate_update_manifest(manifest: &UpdateManifest) -> Result<(), UpdateManifestError> {
    let shape = |message: &str| UpdateManifestError::new("update.manifest", message);
    if manifest.schema != UPDATE_MANIFEST_SCHEMA {
        return Err(shape("更新清单 schema 只支持 1"));
    }
    if !UPDATE_CHANNELS.contains(&manifest.channel.as_str()) {
        return Err(shape("更新清单 channel 只支持 stable / security"));
    }
    let Some(version) = parse_version_triple(&manifest.version) else {
        return Err(shape("更新清单 version 必须是 MAJOR.MINOR.PATCH"));
    };
    if let Some(min_from) = &manifest.min_from_version {
        let Some(min_from_triple) = parse_version_triple(min_from) else {
            return Err(shape("更新清单 minFromVersion 必须是 MAJOR.MINOR.PATCH"));
        };
        if min_from_triple > version {
            return Err(shape("更新清单 minFromVersion 不能高于 version"));
        }
    }
    if manifest.schema_range.min == 0
        || manifest.schema_range.max == 0
        || manifest.schema_range.min > manifest.schema_range.max
    {
        return Err(shape("更新清单 schemaRange 非法（需 1 <= min <= max）"));
    }
    if !is_lower_hex_sha256(&manifest.package.sha256) {
        return Err(shape("更新清单 package.sha256 必须是 64 位小写十六进制"));
    }
    if manifest.package.size_bytes < MIN_PACKAGE_BYTES
        || manifest.package.size_bytes > MAX_PACKAGE_BYTES
    {
        return Err(shape("更新清单 package.sizeBytes 超出允许范围"));
    }
    if let Some(url) = &manifest.package.url {
        if !valid_package_url(url) {
            return Err(shape(
                "更新清单 package.url 非法（仅支持 http/https 且不含空白/片段）",
            ));
        }
    }
    if manifest.release_notes.chars().count() > MAX_RELEASE_NOTES_CHARS {
        return Err(shape("更新清单 releaseNotes 超过长度上限"));
    }
    if !valid_published_at(&manifest.published_at) {
        return Err(shape("更新清单 publishedAt 格式非法"));
    }
    if manifest.platforms.is_empty() || manifest.platforms.len() > MAX_PLATFORMS {
        return Err(shape("更新清单 platforms 数量非法"));
    }
    for platform in &manifest.platforms {
        if !UPDATE_PLATFORMS.contains(&platform.as_str()) {
            return Err(shape("更新清单 platforms 含未知平台"));
        }
    }
    let mut seen: Vec<&str> = Vec::new();
    for platform in &manifest.platforms {
        if seen.contains(&platform.as_str()) {
            return Err(shape("更新清单 platforms 不得重复"));
        }
        seen.push(platform.as_str());
    }
    Ok(())
}

/// 解析并验证签名：`raw` 为完整清单 JSON（含 `signature` 字段），`trusted_spki` 为受信任的
/// 官方更新签名公钥（SPKI base64url）。缺签名/非法签名/不受信密钥统一返回 `update.signature`。
pub fn verify_update_manifest(
    raw: &Value,
    trusted_spki: &[String],
) -> Result<VerifiedUpdateManifest, UpdateManifestError> {
    if trusted_spki.iter().all(|key| key.trim().is_empty()) {
        return Err(UpdateManifestError::new(
            "update.trust-root",
            "未配置更新验签公钥，无法校验更新清单",
        ));
    }
    let Some(object) = raw.as_object() else {
        return Err(UpdateManifestError::new(
            "update.manifest",
            "更新清单必须是 JSON 对象",
        ));
    };
    let mut body = object.clone();
    let Some(signature) = body
        .remove("signature")
        .and_then(|value| value.as_str().map(str::to_string))
    else {
        return Err(UpdateManifestError::new(
            "update.signature",
            "更新清单缺少签名",
        ));
    };
    if signature.is_empty() || signature.len() > MAX_SIGNATURE_CHARS {
        return Err(UpdateManifestError::new(
            "update.signature",
            "更新清单签名格式非法",
        ));
    }
    let body_value = Value::Object(body);
    let manifest: UpdateManifest = serde_json::from_value(body_value.clone()).map_err(|e| {
        UpdateManifestError::new(
            "update.manifest",
            format!("更新清单字段非法或含未知字段：{e}"),
        )
    })?;
    validate_update_manifest(&manifest)?;
    let mut matched: Option<String> = None;
    for key in trusted_spki {
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        if verify_signature(key, &body_value, &signature) {
            matched = Some(
                key_fingerprint(key)
                    .unwrap_or_else(|| hivepost_core::digest::content_sha256_hex(key.as_bytes())),
            );
            break;
        }
    }
    let Some(key_fingerprint) = matched else {
        return Err(UpdateManifestError::new(
            "update.signature",
            "更新清单签名无效或不是受信任的更新签名密钥",
        ));
    };
    Ok(VerifiedUpdateManifest {
        manifest,
        key_fingerprint,
    })
}

/// 对清单对象签名（参考实现与测试/发布工具用）：返回带 `signature` 字段的完整清单 JSON。
pub fn sign_update_manifest(
    manifest: &UpdateManifest,
    signer: &hivepost_core::publisher::PublisherSigner,
) -> Result<Value, hivepost_core::KernelError> {
    let mut value = serde_json::to_value(manifest)?;
    let signature = signer.sign(&value)?;
    if let Some(object) = value.as_object_mut() {
        object.insert("signature".to_string(), Value::String(signature));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hivepost_core::publisher::PublisherSigner;
    use serde_json::json;

    fn sample_manifest(signer: &PublisherSigner) -> Value {
        let manifest = UpdateManifest {
            schema: 1,
            channel: "stable".to_string(),
            version: "0.4.0".to_string(),
            min_from_version: Some("0.3.0".to_string()),
            schema_range: UpdateSchemaRange { min: 1, max: 1 },
            package: UpdatePackage {
                sha256: "a".repeat(64),
                size_bytes: 1024,
                url: Some("https://example.com/hivepost-server-0.4.0-windows-x64.zip".to_string()),
            },
            release_notes: "安全与稳定性更新".to_string(),
            published_at: "2026-12-30T10:00:00Z".to_string(),
            platforms: vec!["linux-x64".to_string(), "windows-x64".to_string()],
        };
        sign_update_manifest(&manifest, signer).unwrap()
    }

    #[test]
    fn valid_manifest_verifies_against_trusted_key() {
        let signer = PublisherSigner::generate();
        let other = PublisherSigner::generate();
        let signed = sample_manifest(&signer);
        let verified = verify_update_manifest(
            &signed,
            &[
                other.public_key_spki().to_string(),
                signer.public_key_spki().to_string(),
            ],
        )
        .unwrap();
        assert_eq!(verified.manifest.version, "0.4.0");
        assert_eq!(verified.manifest.channel, "stable");
        assert_eq!(verified.manifest.min_from_version.as_deref(), Some("0.3.0"));
        assert_eq!(verified.key_fingerprint, signer.fingerprint());
    }

    #[test]
    fn tampered_field_or_wrong_key_is_rejected_with_signature_code() {
        let signer = PublisherSigner::generate();
        let other = PublisherSigner::generate();
        let mut signed = sample_manifest(&signer);
        signed["version"] = json!("0.4.1");
        let err =
            verify_update_manifest(&signed, &[signer.public_key_spki().to_string()]).unwrap_err();
        assert_eq!(err.code, "update.signature");

        let signed = sample_manifest(&signer);
        let err =
            verify_update_manifest(&signed, &[other.public_key_spki().to_string()]).unwrap_err();
        assert_eq!(err.code, "update.signature");
    }

    #[test]
    fn missing_signature_and_missing_trust_root_are_coded() {
        let signer = PublisherSigner::generate();
        let signed = sample_manifest(&signer);
        let err = verify_update_manifest(&signed, &[]).unwrap_err();
        assert_eq!(err.code, "update.trust-root");
        let mut unsigned = signed.clone();
        unsigned.as_object_mut().unwrap().remove("signature");
        let err =
            verify_update_manifest(&unsigned, &[signer.public_key_spki().to_string()]).unwrap_err();
        assert_eq!(err.code, "update.signature");
    }

    #[test]
    fn shape_and_range_violations_return_manifest_code() {
        let signer = PublisherSigner::generate();
        let keys = [signer.public_key_spki().to_string()];
        let base = sample_manifest(&signer);

        let mut unknown = base.clone();
        unknown["extraField"] = json!(true);
        assert_eq!(
            verify_update_manifest(&unknown, &keys).unwrap_err().code,
            "update.manifest"
        );

        for (field, value) in [
            ("schema", json!(2)),
            ("channel", json!("nightly")),
            ("version", json!("0.4")),
            ("minFromVersion", json!("0.5.0")),
            ("schemaRange", json!({ "min": 0, "max": 1 })),
            ("platforms", json!(["linux-x64", "linux-x64"])),
            ("platforms", json!(["solaris-sparc"])),
            ("publishedAt", json!("")),
            (
                "releaseNotes",
                json!("x".repeat(MAX_RELEASE_NOTES_CHARS + 1)),
            ),
        ] {
            let mut mutated = base.clone();
            mutated[field] = value;
            assert_eq!(
                verify_update_manifest(&mutated, &keys).unwrap_err().code,
                "update.manifest",
                "字段 {field} 应被形状校验拒绝"
            );
        }

        let mut bad_pkg = base.clone();
        bad_pkg["package"] = json!({ "sha256": "A".repeat(64), "sizeBytes": 1 });
        assert_eq!(
            verify_update_manifest(&bad_pkg, &keys).unwrap_err().code,
            "update.manifest"
        );
        let mut bad_url = base;
        bad_url["package"] =
            json!({ "sha256": "a".repeat(64), "sizeBytes": 1, "url": "file:///etc/passwd" });
        assert_eq!(
            verify_update_manifest(&bad_url, &keys).unwrap_err().code,
            "update.manifest"
        );
    }

    #[test]
    fn version_compare_and_platform_target() {
        assert_eq!(compare_versions("0.4.0", "0.3.2"), Some(Ordering::Greater));
        assert_eq!(compare_versions("0.3.2", "0.3.2"), Some(Ordering::Equal));
        assert_eq!(compare_versions("0.3.1", "0.3.2"), Some(Ordering::Less));
        assert_eq!(compare_versions("0.4", "0.3.2"), None);
        assert!(!current_platform().is_empty());
    }
}
