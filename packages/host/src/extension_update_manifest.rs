//! 扩展更新清单契约 v1（升级系统 4E · 扩展更新管道）：
//!
//! - `extension-update-manifest` 是签名发布元数据，列出插件 / 主题 / 应用的可更新条目：
//!   类型（`plugin` / `theme` / `app`）、id、目标版本、可选最低来源版本（`minFromVersion`）、
//!   可选宿主版本要求（`requiresHost`，复用插件 `hostVersion` 版本区间语法）、
//!   更新包（`package.sha256` / `sizeBytes` / 可选 `url`）、更新说明（`releaseNotes`）；
//! - 签名与服务器更新清单一致：`signature` 为 Ed25519 base64url 签名，签名对象是去掉
//!   `signature` 后的清单 JSON（复用 `hivepost_core::digest::verify_signature`），只信任
//!   官方更新公钥（`HIVEPOST_UPDATE_PUBLIC_KEY`）；验签失败一律 fail-closed；
//! - 本模块只做契约解析、形状/范围校验与验签，不访问网络、不落盘、不判定已安装扩展状态。

use hivepost_core::digest::verify_signature;
use hivepost_core::manifest::VersionReq;
use hivepost_core::publisher::key_fingerprint;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const EXTENSION_UPDATE_MANIFEST_SCHEMA: u32 = 1;
/// 支持的扩展类型。
pub const EXTENSION_KINDS: &[&str] = &["plugin", "theme", "app"];
pub const MAX_EXTENSION_ITEMS: usize = 64;
pub const MAX_EXTENSION_PACKAGE_BYTES: u64 = 64 * 1024 * 1024;
pub const MIN_EXTENSION_PACKAGE_BYTES: u64 = 1;
pub const MAX_EXTENSION_RELEASE_NOTES_CHARS: usize = 2000;
const MAX_URL_CHARS: usize = 512;
const MAX_PUBLISHED_AT_CHARS: usize = 40;
const MAX_SIGNATURE_CHARS: usize = 256;
const MAX_ID_CHARS: usize = 64;

/// 扩展更新清单错误（稳定错误码，供 API 与审计使用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionUpdateManifestError {
    pub code: &'static str,
    pub message: String,
}

impl ExtensionUpdateManifestError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExtensionUpdatePackage {
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExtensionUpdateEntry {
    pub kind: String,
    pub id: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_from_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_host: Option<String>,
    pub package: ExtensionUpdatePackage,
    #[serde(default)]
    pub release_notes: String,
}

/// 已通过形状/范围校验的扩展更新清单（不含 `signature` 字段本体）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExtensionUpdateManifest {
    pub schema: u32,
    pub channel: String,
    pub published_at: String,
    pub extensions: Vec<ExtensionUpdateEntry>,
}

/// 验签通过的扩展更新清单 + 命中的签名密钥指纹。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedExtensionUpdateManifest {
    pub manifest: ExtensionUpdateManifest,
    pub key_fingerprint: String,
}

fn parse_version_triple(raw: &str) -> Option<(u64, u64, u64)> {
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

fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_extension_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_ID_CHARS
        && !raw.starts_with('.')
        && !raw.ends_with('.')
        && raw.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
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
pub fn validate_extension_update_manifest(
    manifest: &ExtensionUpdateManifest,
) -> Result<(), ExtensionUpdateManifestError> {
    let shape = |message: &str| ExtensionUpdateManifestError::new("extension.manifest", message);
    if manifest.schema != EXTENSION_UPDATE_MANIFEST_SCHEMA {
        return Err(shape("扩展更新清单 schema 只支持 1"));
    }
    if !crate::update_manifest::UPDATE_CHANNELS.contains(&manifest.channel.as_str()) {
        return Err(shape("扩展更新清单 channel 只支持 stable / security"));
    }
    if !valid_published_at(&manifest.published_at) {
        return Err(shape("扩展更新清单 publishedAt 格式非法"));
    }
    if manifest.extensions.is_empty() || manifest.extensions.len() > MAX_EXTENSION_ITEMS {
        return Err(shape("扩展更新清单 extensions 数量非法"));
    }
    let mut seen: Vec<(String, String)> = Vec::new();
    for entry in &manifest.extensions {
        if !EXTENSION_KINDS.contains(&entry.kind.as_str()) {
            return Err(shape("扩展更新清单 kind 只支持 plugin / theme / app"));
        }
        if !valid_extension_id(&entry.id) {
            return Err(shape("扩展更新清单 id 非法（仅限小写字母/数字/-/_/.）"));
        }
        let Some(version) = parse_version_triple(&entry.version) else {
            return Err(shape("扩展更新清单 version 必须是 MAJOR.MINOR.PATCH"));
        };
        if let Some(min_from) = &entry.min_from_version {
            let Some(min_from_triple) = parse_version_triple(min_from) else {
                return Err(shape(
                    "扩展更新清单 minFromVersion 必须是 MAJOR.MINOR.PATCH",
                ));
            };
            if min_from_triple > version {
                return Err(shape("扩展更新清单 minFromVersion 不能高于 version"));
            }
        }
        if let Some(requires_host) = &entry.requires_host {
            if VersionReq::parse(requires_host).is_err() {
                return Err(shape("扩展更新清单 requiresHost 版本区间非法"));
            }
        }
        if !is_lower_hex_sha256(&entry.package.sha256) {
            return Err(shape(
                "扩展更新清单 package.sha256 必须是 64 位小写十六进制",
            ));
        }
        if entry.package.size_bytes < MIN_EXTENSION_PACKAGE_BYTES
            || entry.package.size_bytes > MAX_EXTENSION_PACKAGE_BYTES
        {
            return Err(shape("扩展更新清单 package.sizeBytes 超出允许范围"));
        }
        if let Some(url) = &entry.package.url {
            if !valid_package_url(url) {
                return Err(shape(
                    "扩展更新清单 package.url 非法（仅支持 http/https 且不含空白/片段）",
                ));
            }
        }
        if entry.release_notes.chars().count() > MAX_EXTENSION_RELEASE_NOTES_CHARS {
            return Err(shape("扩展更新清单 releaseNotes 超过长度上限"));
        }
        let key = (entry.kind.clone(), entry.id.clone());
        if seen.contains(&key) {
            return Err(shape("扩展更新清单不得包含重复的 kind + id"));
        }
        seen.push(key);
    }
    Ok(())
}

/// 解析并验证签名：`raw` 为完整清单 JSON（含 `signature` 字段），`trusted_spki` 为受信任的
/// 官方更新签名公钥（SPKI base64url）。缺签名/非法签名/不受信密钥统一返回 `extension.signature`。
pub fn verify_extension_update_manifest(
    raw: &Value,
    trusted_spki: &[String],
) -> Result<VerifiedExtensionUpdateManifest, ExtensionUpdateManifestError> {
    if trusted_spki.iter().all(|key| key.trim().is_empty()) {
        return Err(ExtensionUpdateManifestError::new(
            "extension.trust-root",
            "未配置更新验签公钥，无法校验扩展更新清单",
        ));
    }
    let Some(object) = raw.as_object() else {
        return Err(ExtensionUpdateManifestError::new(
            "extension.manifest",
            "扩展更新清单必须是 JSON 对象",
        ));
    };
    let mut body = object.clone();
    let Some(signature) = body
        .remove("signature")
        .and_then(|value| value.as_str().map(str::to_string))
    else {
        return Err(ExtensionUpdateManifestError::new(
            "extension.signature",
            "扩展更新清单缺少签名",
        ));
    };
    if signature.is_empty() || signature.len() > MAX_SIGNATURE_CHARS {
        return Err(ExtensionUpdateManifestError::new(
            "extension.signature",
            "扩展更新清单签名格式非法",
        ));
    }
    let body_value = Value::Object(body);
    let manifest: ExtensionUpdateManifest =
        serde_json::from_value(body_value.clone()).map_err(|e| {
            ExtensionUpdateManifestError::new(
                "extension.manifest",
                format!("扩展更新清单字段非法或含未知字段：{e}"),
            )
        })?;
    validate_extension_update_manifest(&manifest)?;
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
        return Err(ExtensionUpdateManifestError::new(
            "extension.signature",
            "扩展更新清单签名无效或不是受信任的更新签名密钥",
        ));
    };
    Ok(VerifiedExtensionUpdateManifest {
        manifest,
        key_fingerprint,
    })
}

/// 对扩展更新清单签名（参考实现与测试/发布工具用）：返回带 `signature` 字段的完整清单 JSON。
pub fn sign_extension_update_manifest(
    manifest: &ExtensionUpdateManifest,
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

    fn sample_manifest(version: &str) -> ExtensionUpdateManifest {
        ExtensionUpdateManifest {
            schema: 1,
            channel: "stable".to_string(),
            published_at: "2026-12-30T10:00:00Z".to_string(),
            extensions: vec![ExtensionUpdateEntry {
                kind: "plugin".to_string(),
                id: "notes".to_string(),
                version: version.to_string(),
                min_from_version: Some("0.1.0".to_string()),
                requires_host: Some(">=0.3.0".to_string()),
                package: ExtensionUpdatePackage {
                    sha256: "b".repeat(64),
                    size_bytes: 2048,
                    url: Some("https://example.com/notes-0.2.0.zip".to_string()),
                },
                release_notes: "扩展更新测试".to_string(),
            }],
        }
    }

    #[test]
    fn valid_extension_manifest_verifies_against_trusted_key() {
        let signer = PublisherSigner::generate();
        let signed = sign_extension_update_manifest(&sample_manifest("0.2.0"), &signer).unwrap();
        let verified =
            verify_extension_update_manifest(&signed, &[signer.public_key_spki().to_string()])
                .unwrap();
        assert_eq!(verified.manifest.extensions.len(), 1);
        assert_eq!(verified.manifest.extensions[0].id, "notes");
        assert_eq!(verified.key_fingerprint, signer.fingerprint());
    }

    #[test]
    fn tampered_signature_and_missing_trust_root_fail_closed() {
        let signer = PublisherSigner::generate();
        let attacker = PublisherSigner::generate();
        let mut signed =
            sign_extension_update_manifest(&sample_manifest("0.2.0"), &signer).unwrap();
        let err =
            verify_extension_update_manifest(&signed, &[attacker.public_key_spki().to_string()])
                .unwrap_err();
        assert_eq!(err.code, "extension.signature");
        signed["extensions"][0]["version"] = json!("0.9.0");
        let err =
            verify_extension_update_manifest(&signed, &[signer.public_key_spki().to_string()])
                .unwrap_err();
        assert_eq!(err.code, "extension.signature");
        let err = verify_extension_update_manifest(&signed, &[]).unwrap_err();
        assert_eq!(err.code, "extension.trust-root");
    }

    #[test]
    fn manifest_validation_rejects_bad_kind_id_versions_and_duplicates() {
        let signer = PublisherSigner::generate();
        let mut manifest = sample_manifest("0.2.0");
        manifest.extensions[0].kind = "widget".into();
        let signed = sign_extension_update_manifest(&manifest, &signer).unwrap();
        let err =
            verify_extension_update_manifest(&signed, &[signer.public_key_spki().to_string()])
                .unwrap_err();
        assert_eq!(err.code, "extension.manifest");

        let mut manifest = sample_manifest("0.2.0");
        manifest.extensions[0].id = "../notes".into();
        let signed = sign_extension_update_manifest(&manifest, &signer).unwrap();
        let err =
            verify_extension_update_manifest(&signed, &[signer.public_key_spki().to_string()])
                .unwrap_err();
        assert_eq!(err.code, "extension.manifest");

        let mut manifest = sample_manifest("0.2.0");
        manifest.extensions[0].requires_host = Some("^^bad".into());
        let signed = sign_extension_update_manifest(&manifest, &signer).unwrap();
        let err =
            verify_extension_update_manifest(&signed, &[signer.public_key_spki().to_string()])
                .unwrap_err();
        assert_eq!(err.code, "extension.manifest");

        let mut manifest = sample_manifest("0.2.0");
        manifest.extensions[0].min_from_version = Some("0.3.0".into());
        let signed = sign_extension_update_manifest(&manifest, &signer).unwrap();
        let err =
            verify_extension_update_manifest(&signed, &[signer.public_key_spki().to_string()])
                .unwrap_err();
        assert_eq!(err.code, "extension.manifest");

        let mut manifest = sample_manifest("0.2.0");
        let dup = manifest.extensions[0].clone();
        manifest.extensions.push(dup);
        let signed = sign_extension_update_manifest(&manifest, &signer).unwrap();
        let err =
            verify_extension_update_manifest(&signed, &[signer.public_key_spki().to_string()])
                .unwrap_err();
        assert_eq!(err.code, "extension.manifest");

        let mut manifest = sample_manifest("0.2.0");
        manifest.extensions[0].package.sha256 = "XYZ".into();
        let signed = sign_extension_update_manifest(&manifest, &signer).unwrap();
        let err =
            verify_extension_update_manifest(&signed, &[signer.public_key_spki().to_string()])
                .unwrap_err();
        assert_eq!(err.code, "extension.manifest");

        let mut manifest = sample_manifest("0.2.0");
        manifest.extensions[0].package.url = Some("ftp://example.com/x.zip".into());
        let signed = sign_extension_update_manifest(&manifest, &signer).unwrap();
        let err =
            verify_extension_update_manifest(&signed, &[signer.public_key_spki().to_string()])
                .unwrap_err();
        assert_eq!(err.code, "extension.manifest");
    }
}
