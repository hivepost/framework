//! S2-B `hivepost-app` 包目录校验、确定性摘要与独立签名域验签（ADR 0109 §3.2）。
//!
//! - 包结构/路径/大小上限/符号链接/未声明文件拒绝；
//! - 清单摘要 `SHA-256(hivepost-app.json 原始字节)` 与确定性 `artifactSha256`
//!   （沿用插件产物摘要算法，排除签名文件）；
//! - `hivepost-app.sig.json` 签名域 `hivepost-app-publish/v1`，复用发布者注册表
//!   活动公钥/控制代次/下架与安全公告语义；不改注册表 schema 1 与插件签名域。

use super::super::PlatformError;
use super::manifest::{
    app_err, invalid, parse_app_manifest_shape, parse_strict_json_bytes,
    validate_app_platform_support, AppManifest, APP_MANIFEST_FILE, APP_MANIFEST_MAX_BYTES,
    APP_SIGNATURE_ALG, APP_SIGNATURE_FILE, APP_SIGNATURE_MAX_BYTES, APP_SIGNATURE_SCHEMA,
    APP_SIGN_DOMAIN,
};
use hivepost_core::publish::ARTIFACT_DIGEST_DOMAIN;
use hivepost_core::publisher::{key_fingerprint, PublisherRegistry, PublisherSigner};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

pub const APP_PACKAGE_MAX_BYTES: usize = 16 * 1024 * 1024;
pub const APP_PACKAGE_MAX_FILES: usize = 256;
pub const APP_MIGRATION_MAX_BYTES: usize = 256 * 1024;
pub const APP_MIGRATIONS_TOTAL_MAX_BYTES: usize = 2 * 1024 * 1024;
pub const APP_UI_FILE_MAX_BYTES: usize = 1024 * 1024;
pub const APP_UI_TOTAL_MAX_BYTES: usize = 4 * 1024 * 1024;
const APP_UI_EXTENSIONS: &[&str] = &["html", "js", "css", "svg", "png", "webp"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppSignature {
    pub schema: u32,
    pub alg: String,
    pub key_fingerprint: String,
    pub signed_at: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppMigrationSource {
    pub version: u32,
    pub name: String,
    pub sha256: String,
    pub destructive: bool,
    pub sql: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedAppPackage {
    pub manifest: AppManifest,
    pub manifest_raw: Vec<u8>,
    pub manifest_sha256: String,
    pub signature_json: String,
    pub artifact_sha256: String,
    pub key_fingerprint: String,
    pub signed_at: String,
    pub publisher_control_epoch: u64,
    pub migrations: Vec<AppMigrationSource>,
    pub ui_files: Vec<String>,
}

struct InspectedPackage {
    manifest: AppManifest,
    manifest_raw: Vec<u8>,
    manifest_sha256: String,
    files: BTreeMap<String, Vec<u8>>,
    artifact_sha256: String,
    migrations: Vec<AppMigrationSource>,
    ui_files: Vec<String>,
}

fn signature_invalid(message: impl Into<String>) -> PlatformError {
    app_err("app.signature-invalid", message)
}

pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn safe_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('\\')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn collect_package_files(
    root: &Path,
    dir: &Path,
    files: &mut BTreeMap<String, Vec<u8>>,
    dirs: &mut BTreeSet<String>,
    total: &mut usize,
) -> Result<(), PlatformError> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|_| invalid("无法读取应用包目录"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid("无法读取应用包目录项"))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path: PathBuf = entry.path();
        let name = entry
            .file_name()
            .to_str()
            .ok_or_else(|| invalid("应用包文件名为非 UTF-8"))?
            .to_string();
        if !safe_component(&name) {
            return Err(invalid("应用包路径段非法"));
        }
        let meta = fs::symlink_metadata(&path).map_err(|_| invalid("无法读取应用包文件元数据"))?;
        if meta.file_type().is_symlink() {
            return Err(invalid("应用包不允许符号链接"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.is_file() && meta.nlink() > 1 {
                return Err(invalid("应用包不允许硬链接"));
            }
        }
        let rel = match path.strip_prefix(root) {
            Ok(rel) => rel
                .components()
                .map(|component| match component {
                    Component::Normal(value) => value
                        .to_str()
                        .map(str::to_string)
                        .ok_or_else(|| invalid("应用包路径为非 UTF-8")),
                    _ => Err(invalid("应用包路径非法")),
                })
                .collect::<Result<Vec<_>, _>>()?
                .join("/"),
            Err(_) => return Err(invalid("应用包路径非法")),
        };
        if rel.is_empty() || rel.contains('\\') {
            return Err(invalid("应用包路径非法"));
        }
        if meta.is_dir() {
            if !(rel == "migrations" || rel == "ui" || rel.starts_with("ui/")) {
                return Err(invalid("应用包包含未声明目录"));
            }
            dirs.insert(rel);
            collect_package_files(root, &path, files, dirs, total)?;
        } else if meta.is_file() {
            let file_len = usize::try_from(meta.len()).map_err(|_| invalid("应用包文件过大"))?;
            *total = total
                .checked_add(file_len)
                .ok_or_else(|| invalid("应用包总大小溢出"))?;
            if *total > APP_PACKAGE_MAX_BYTES {
                return Err(invalid("应用包总大小超过 16 MiB 上限"));
            }
            if files.len() >= APP_PACKAGE_MAX_FILES {
                return Err(invalid("应用包文件数超过 256 上限"));
            }
            let bytes = fs::read(&path).map_err(|_| invalid("无法读取应用包文件"))?;
            if bytes.len() != file_len {
                return Err(invalid("应用包文件读取大小不一致"));
            }
            files.insert(rel, bytes);
        } else {
            return Err(invalid("应用包只允许普通文件与目录"));
        }
    }
    Ok(())
}

pub(crate) fn compute_artifact_sha256(files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut entries = String::new();
    for (rel, bytes) in files {
        if rel == APP_SIGNATURE_FILE {
            continue;
        }
        entries.push_str(rel);
        entries.push('\0');
        entries.push_str(&sha256_hex_bytes(bytes));
        entries.push('\n');
    }
    sha256_hex_bytes(format!("{ARTIFACT_DIGEST_DOMAIN}\0{entries}").as_bytes())
}

fn ui_extension_allowed(rel: &str) -> bool {
    let Some(ext) = rel.rsplit('.').next() else {
        return false;
    };
    rel.contains('.') && APP_UI_EXTENSIONS.contains(&ext)
}

fn inspect_package(package_dir: &Path) -> Result<InspectedPackage, PlatformError> {
    let root_meta =
        fs::symlink_metadata(package_dir).map_err(|_| invalid("应用包目录不存在或不可访问"))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(invalid("应用包路径必须是普通目录"));
    }
    let mut files = BTreeMap::new();
    let mut dirs = BTreeSet::new();
    let mut total = 0usize;
    collect_package_files(package_dir, package_dir, &mut files, &mut dirs, &mut total)?;
    if files.len() > APP_PACKAGE_MAX_FILES {
        return Err(invalid("应用包文件数超过 256 上限"));
    }
    let Some(manifest_raw) = files.get(APP_MANIFEST_FILE).cloned() else {
        return Err(invalid("应用包缺少 hivepost-app.json"));
    };
    if manifest_raw.len() > APP_MANIFEST_MAX_BYTES {
        return Err(invalid("应用清单超过 64 KiB 上限"));
    }
    let manifest = parse_app_manifest_shape(&manifest_raw)?;
    let manifest_sha256 = sha256_hex_bytes(&manifest_raw);

    if let Some(sig) = files.get(APP_SIGNATURE_FILE) {
        if sig.len() > APP_SIGNATURE_MAX_BYTES {
            return Err(invalid("应用签名文件超过 4 KiB 上限"));
        }
    }

    let declared_migrations: BTreeMap<&str, &super::manifest::AppMigration> = manifest
        .migrations
        .iter()
        .map(|item| (item.file.as_str(), item))
        .collect();
    let mut migration_total = 0usize;
    let mut ui_total = 0usize;
    let mut ui_files = Vec::new();
    for (rel, bytes) in &files {
        if rel == APP_MANIFEST_FILE || rel == APP_SIGNATURE_FILE {
            continue;
        }
        if let Some(_rest) = rel.strip_prefix("migrations/") {
            if !declared_migrations.contains_key(rel.as_str()) {
                return Err(invalid("应用包含未声明的迁移文件"));
            }
            if bytes.len() > APP_MIGRATION_MAX_BYTES {
                return Err(invalid("单个迁移 SQL 超过 256 KiB 上限"));
            }
            migration_total = migration_total
                .checked_add(bytes.len())
                .ok_or_else(|| invalid("迁移 SQL 总大小溢出"))?;
            if migration_total > APP_MIGRATIONS_TOTAL_MAX_BYTES {
                return Err(invalid("迁移 SQL 总大小超过 2 MiB 上限"));
            }
        } else if let Some(filename) = rel.strip_prefix("ui/") {
            if manifest.entry.ui.is_none() {
                return Err(invalid("清单未声明 entry.ui 却包含 ui/ 文件"));
            }
            if filename.is_empty() || !ui_extension_allowed(rel) {
                return Err(invalid("ui/ 文件类型不受允许"));
            }
            if bytes.len() > APP_UI_FILE_MAX_BYTES {
                return Err(invalid("单个 ui/ 文件超过 1 MiB 上限"));
            }
            ui_total = ui_total
                .checked_add(bytes.len())
                .ok_or_else(|| invalid("ui/ 总大小溢出"))?;
            if ui_total > APP_UI_TOTAL_MAX_BYTES {
                return Err(invalid("ui/ 总大小超过 4 MiB 上限"));
            }
            ui_files.push(rel.clone());
        } else {
            return Err(invalid("应用包含未声明文件"));
        }
    }
    if manifest.entry.ui.is_some() {
        if !ui_files.iter().any(|rel| rel == "ui/index.html") {
            return Err(invalid("声明 entry.ui 时包内必须包含 ui/index.html"));
        }
    } else if dirs.contains("ui") {
        return Err(invalid("清单未声明 entry.ui 却存在 ui/ 目录"));
    }
    if !manifest.migrations.is_empty() && !dirs.contains("migrations") {
        return Err(invalid("应用包缺少 migrations/ 目录"));
    }
    let mut migrations = Vec::new();
    for meta in &manifest.migrations {
        let Some(bytes) = files.get(&meta.file) else {
            return Err(invalid("应用包缺少清单声明的迁移文件"));
        };
        let digest = sha256_hex_bytes(bytes);
        if digest != meta.sha256 {
            return Err(invalid("迁移文件 SHA-256 与清单声明不一致"));
        }
        let sql =
            String::from_utf8(bytes.clone()).map_err(|_| invalid("迁移文件不是合法 UTF-8"))?;
        if sql.trim().is_empty() {
            return Err(invalid("迁移文件不能为空"));
        }
        migrations.push(AppMigrationSource {
            version: meta.version,
            name: meta.name.clone(),
            sha256: meta.sha256.clone(),
            destructive: meta.destructive,
            sql,
        });
    }
    ui_files.sort();
    let artifact_sha256 = compute_artifact_sha256(&files);
    Ok(InspectedPackage {
        manifest,
        manifest_raw,
        manifest_sha256,
        files,
        artifact_sha256,
        migrations,
        ui_files,
    })
}

fn parse_signature_file(bytes: &[u8]) -> Result<AppSignature, PlatformError> {
    if bytes.len() > APP_SIGNATURE_MAX_BYTES {
        return Err(signature_invalid("应用签名文件超过上限"));
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| signature_invalid("应用签名文件不是合法 UTF-8"))?;
    if text.starts_with('\u{feff}') {
        return Err(signature_invalid("应用签名文件非法"));
    }
    let value = parse_strict_json_bytes(bytes)
        .map_err(|_| signature_invalid("应用签名文件不是合法 JSON 或包含未知字段"))?;
    let sig: AppSignature = serde_json::from_value(value)
        .map_err(|_| signature_invalid("应用签名文件字段非法或包含未知字段"))?;
    if sig.schema != APP_SIGNATURE_SCHEMA || sig.alg != APP_SIGNATURE_ALG {
        return Err(signature_invalid("应用签名文件 schema 或算法不受支持"));
    }
    if !is_lower_hex_64(&sig.key_fingerprint) {
        return Err(signature_invalid("应用签名公钥指纹非法"));
    }
    if sig.signed_at.trim().is_empty()
        || sig.signed_at.len() > 64
        || sig.signature.is_empty()
        || sig.signature.len() > 256
    {
        return Err(signature_invalid("应用签名文件字段非法"));
    }
    Ok(sig)
}

pub fn app_publish_payload(
    manifest: &AppManifest,
    artifact_sha256: &str,
    manifest_sha256: &str,
) -> Value {
    json!({
        "schema": 1,
        "domain": APP_SIGN_DOMAIN,
        "kind": "app",
        "publisherId": manifest.publisher.id,
        "namespace": manifest.publisher.namespace,
        "id": manifest.id,
        "version": manifest.version,
        "artifactSha256": artifact_sha256,
        "manifestSha256": manifest_sha256,
    })
}

pub fn load_publisher_registry(path: &Path) -> Result<PublisherRegistry, PlatformError> {
    match PublisherRegistry::load(path).map_err(|_| signature_invalid("发布者信任根不可用"))?
    {
        Some(registry) => Ok(registry),
        None => Err(signature_invalid("未配置发布者信任根")),
    }
}

pub fn verify_app_package(
    package_dir: &Path,
    registry: &PublisherRegistry,
) -> Result<VerifiedAppPackage, PlatformError> {
    let inspected = inspect_package(package_dir)?;
    let sig_bytes = inspected
        .files
        .get(APP_SIGNATURE_FILE)
        .ok_or_else(|| signature_invalid("应用包缺少 hivepost-app.sig.json"))?;
    let sig = parse_signature_file(sig_bytes)?;
    let record = registry
        .publisher(&inspected.manifest.publisher.id)
        .ok_or_else(|| signature_invalid("发布者不存在或信任根未配置"))?;
    if record.namespace != inspected.manifest.publisher.namespace {
        return Err(signature_invalid("发布者命名空间与注册表不一致"));
    }
    if registry
        .active_key(&inspected.manifest.publisher.id, &sig.key_fingerprint)
        .is_none()
    {
        return Err(signature_invalid("签名公钥不是该发布者的活动公钥"));
    }
    let payload = app_publish_payload(
        &inspected.manifest,
        &inspected.artifact_sha256,
        &inspected.manifest_sha256,
    );
    if !registry.verify_publisher_signature(
        &inspected.manifest.publisher.id,
        &sig.key_fingerprint,
        &payload,
        &sig.signature,
    ) {
        return Err(signature_invalid("应用签名校验失败"));
    }
    if key_fingerprint(
        &registry
            .publisher(&inspected.manifest.publisher.id)
            .and_then(|record| {
                record
                    .keys
                    .iter()
                    .find(|key| key.fingerprint == sig.key_fingerprint)
                    .map(|key| key.public_key_spki.clone())
            })
            .unwrap_or_default(),
    )
    .as_deref()
        != Some(sig.key_fingerprint.as_str())
    {
        return Err(signature_invalid("签名公钥与注册表不一致"));
    }
    validate_app_platform_support(&inspected.manifest)?;
    if registry
        .active_delist(
            &inspected.manifest.id,
            &inspected.manifest.version,
            Some(&inspected.artifact_sha256),
        )
        .is_some()
    {
        return Err(app_err("app.delisted", "该应用版本已被下架"));
    }
    let advisories = registry.advisories_for(
        &inspected.manifest.id,
        &inspected.manifest.version,
        Some(&inspected.artifact_sha256),
    );
    if advisories
        .iter()
        .any(|advisory| advisory.severity == "critical")
    {
        return Err(app_err(
            "app.advisory-blocked",
            "该应用版本命中 critical 安全公告",
        ));
    }
    Ok(VerifiedAppPackage {
        manifest: inspected.manifest,
        manifest_raw: inspected.manifest_raw,
        manifest_sha256: inspected.manifest_sha256,
        signature_json: String::from_utf8(sig_bytes.clone())
            .map_err(|_| signature_invalid("应用签名文件不是合法 UTF-8"))?,
        artifact_sha256: inspected.artifact_sha256,
        key_fingerprint: sig.key_fingerprint,
        signed_at: sig.signed_at,
        publisher_control_epoch: record.control_epoch,
        migrations: inspected.migrations,
        ui_files: inspected.ui_files,
    })
}

/// 对应用包目录签名并写入 `hivepost-app.sig.json`（测试夹具/发布工具复用；密钥须为注册表活动公钥）。
pub fn sign_app_package(
    package_dir: &Path,
    signer: &PublisherSigner,
    registry: &PublisherRegistry,
    signed_at: &str,
) -> Result<AppSignature, PlatformError> {
    if signed_at.trim().is_empty() || signed_at.len() > 64 {
        return Err(invalid("签名时间非法"));
    }
    let mut inspected = inspect_package(package_dir)?;
    if let Some(sig_bytes) = inspected.files.remove(APP_SIGNATURE_FILE) {
        let _ = sig_bytes;
    }
    let record = registry
        .publisher(&inspected.manifest.publisher.id)
        .ok_or_else(|| signature_invalid("发布者不存在或信任根未配置"))?;
    if record.namespace != inspected.manifest.publisher.namespace {
        return Err(signature_invalid("发布者命名空间与注册表不一致"));
    }
    if registry
        .active_key(&inspected.manifest.publisher.id, signer.fingerprint())
        .is_none()
    {
        return Err(signature_invalid("签名密钥不是该发布者的活动公钥"));
    }
    let payload = app_publish_payload(
        &inspected.manifest,
        &inspected.artifact_sha256,
        &inspected.manifest_sha256,
    );
    let signature = signer
        .sign(&payload)
        .map_err(|_| signature_invalid("签名计算失败"))?;
    let sig = AppSignature {
        schema: APP_SIGNATURE_SCHEMA,
        alg: APP_SIGNATURE_ALG.to_string(),
        key_fingerprint: signer.fingerprint().to_string(),
        signed_at: signed_at.to_string(),
        signature,
    };
    let mut text =
        serde_json::to_string_pretty(&sig).map_err(|_| signature_invalid("签名序列化失败"))?;
    text.push('\n');
    if text.len() > APP_SIGNATURE_MAX_BYTES {
        return Err(signature_invalid("签名文件超过 4 KiB 上限"));
    }
    let mut file = fs::File::create(package_dir.join(APP_SIGNATURE_FILE))
        .map_err(|_| invalid("无法写入签名文件"))?;
    file.write_all(text.as_bytes())
        .map_err(|_| invalid("无法写入签名文件"))?;
    file.flush().map_err(|_| invalid("无法写入签名文件"))?;
    Ok(sig)
}

/// 返回包内 ui 文件相对路径（供后续快照/页面托管使用）。
pub fn inspect_ui_files(package_dir: &Path) -> Result<Vec<String>, PlatformError> {
    inspect_package(package_dir).map(|inspected| inspected.ui_files)
}

/// 校验备份/恢复中的包快照文件集合与清单、签名文件与确定性产物摘要一致
/// （ADR 0109 §3.1/§8.1：拒绝缺失/多余/超限/摘要不符/路径非法）。
pub fn verify_snapshot_files(
    manifest: &AppManifest,
    artifact_sha256: &str,
    manifest_sha256: &str,
    signature_json: &str,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(), PlatformError> {
    if files.len() > APP_PACKAGE_MAX_FILES {
        return Err(signature_invalid("应用包快照文件数超过上限"));
    }
    let mut total = 0usize;
    for (rel, bytes) in files {
        if rel.is_empty() || rel.len() > 512 || rel.contains('\\') || rel.starts_with('/') {
            return Err(signature_invalid("应用包快照路径非法"));
        }
        for segment in rel.split('/') {
            if !safe_component(segment) {
                return Err(signature_invalid("应用包快照路径段非法"));
            }
        }
        total = total
            .checked_add(bytes.len())
            .ok_or_else(|| signature_invalid("应用包快照大小溢出"))?;
        if total > APP_PACKAGE_MAX_BYTES {
            return Err(signature_invalid("应用包快照总大小超过上限"));
        }
    }
    let Some(manifest_bytes) = files.get(APP_MANIFEST_FILE) else {
        return Err(signature_invalid("应用包快照缺少清单"));
    };
    if manifest_bytes.len() > APP_MANIFEST_MAX_BYTES
        || sha256_hex_bytes(manifest_bytes) != manifest_sha256
    {
        return Err(signature_invalid("应用包快照清单摘要不一致"));
    }
    let Some(sig_bytes) = files.get(APP_SIGNATURE_FILE) else {
        return Err(signature_invalid("应用包快照缺少签名文件"));
    };
    if sig_bytes.len() > APP_SIGNATURE_MAX_BYTES
        || std::str::from_utf8(sig_bytes).map_err(|_| signature_invalid("签名文件非 UTF-8"))?
            != signature_json
    {
        return Err(signature_invalid("应用包快照签名文件与安装记录不一致"));
    }
    let _ = parse_signature_file(sig_bytes)?;
    let mut migration_total = 0usize;
    let declared_files: BTreeSet<&str> = manifest
        .migrations
        .iter()
        .map(|item| item.file.as_str())
        .collect();
    for meta in &manifest.migrations {
        let Some(bytes) = files.get(&meta.file) else {
            return Err(signature_invalid("应用包快照缺少声明的迁移文件"));
        };
        if bytes.len() > APP_MIGRATION_MAX_BYTES {
            return Err(signature_invalid("应用包快照迁移文件超过上限"));
        }
        if sha256_hex_bytes(bytes) != meta.sha256 {
            return Err(signature_invalid("应用包快照迁移文件摘要不一致"));
        }
        let sql = std::str::from_utf8(bytes).map_err(|_| signature_invalid("迁移文件非 UTF-8"))?;
        if sql.trim().is_empty() {
            return Err(signature_invalid("迁移文件为空"));
        }
        migration_total = migration_total
            .checked_add(bytes.len())
            .ok_or_else(|| signature_invalid("迁移文件总大小溢出"))?;
        if migration_total > APP_MIGRATIONS_TOTAL_MAX_BYTES {
            return Err(signature_invalid("应用包快照迁移文件总大小超过上限"));
        }
    }
    let mut ui_total = 0usize;
    let mut saw_index = false;
    for (rel, bytes) in files {
        if rel == APP_MANIFEST_FILE || rel == APP_SIGNATURE_FILE {
            continue;
        }
        if rel.starts_with("migrations/") {
            if !declared_files.contains(rel.as_str()) {
                return Err(signature_invalid("应用包快照包含未声明的迁移文件"));
            }
            continue;
        }
        if rel.starts_with("ui/") {
            if manifest.entry.ui.is_none() {
                return Err(signature_invalid("清单未声明 ui/ 却包含 UI 文件"));
            }
            if rel == "ui/index.html" {
                saw_index = true;
            }
            if !ui_extension_allowed(rel) || bytes.len() > APP_UI_FILE_MAX_BYTES {
                return Err(signature_invalid("应用包快照 UI 文件类型或大小非法"));
            }
            ui_total = ui_total
                .checked_add(bytes.len())
                .ok_or_else(|| signature_invalid("UI 文件总大小溢出"))?;
            if ui_total > APP_UI_TOTAL_MAX_BYTES {
                return Err(signature_invalid("应用包快照 UI 文件总大小超过上限"));
            }
            continue;
        }
        return Err(signature_invalid("应用包快照包含未声明文件"));
    }
    if manifest.entry.ui.is_some() && !saw_index {
        return Err(signature_invalid("应用包快照缺少 ui/index.html"));
    }
    let computed = compute_artifact_sha256(files);
    if computed != artifact_sha256 {
        return Err(signature_invalid("应用包快照产物摘要与安装记录不一致"));
    }
    Ok(())
}

/// 用发布者注册表对应用包快照签名做密码学验签（ADR 0109 §3.2/§8.1）：
/// 发布者/命名空间存在、控制权代次与安装记录一致、签名公钥为活动公钥且签名载荷有效。
pub fn verify_app_snapshot_trust(
    manifest: &AppManifest,
    artifact_sha256: &str,
    manifest_sha256: &str,
    signature_json: &str,
    expected_control_epoch: u64,
    registry: &PublisherRegistry,
) -> Result<(), PlatformError> {
    let sig = parse_signature_file(signature_json.as_bytes())?;
    let record = registry
        .publisher(&manifest.publisher.id)
        .ok_or_else(|| signature_invalid("发布者不存在或信任根未配置"))?;
    if record.namespace != manifest.publisher.namespace {
        return Err(signature_invalid("发布者命名空间与注册表不一致"));
    }
    if record.control_epoch != expected_control_epoch {
        return Err(signature_invalid("发布者控制权代次与安装记录不一致"));
    }
    if registry
        .active_key(&manifest.publisher.id, &sig.key_fingerprint)
        .is_none()
    {
        return Err(signature_invalid("签名公钥不是该发布者的活动公钥"));
    }
    let payload = app_publish_payload(manifest, artifact_sha256, manifest_sha256);
    if !registry.verify_publisher_signature(
        &manifest.publisher.id,
        &sig.key_fingerprint,
        &payload,
        &sig.signature,
    ) {
        return Err(signature_invalid("应用签名校验失败"));
    }
    let derived = key_fingerprint(
        &record
            .keys
            .iter()
            .find(|key| key.fingerprint == sig.key_fingerprint)
            .map(|key| key.public_key_spki.clone())
            .unwrap_or_default(),
    );
    if derived.as_deref() != Some(sig.key_fingerprint.as_str()) {
        return Err(signature_invalid("签名公钥与注册表不一致"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_digest_excludes_signature_file_and_is_order_independent() {
        let mut files = BTreeMap::new();
        files.insert("hivepost-app.json".to_string(), b"{}".to_vec());
        files.insert("migrations/0001_a.sql".to_string(), b"SELECT 1;".to_vec());
        let first = compute_artifact_sha256(&files);
        files.insert(
            APP_SIGNATURE_FILE.to_string(),
            b"{\"signature\":\"x\"}".to_vec(),
        );
        assert_eq!(compute_artifact_sha256(&files), first);
    }

    #[test]
    fn signature_payload_shape_is_stable() {
        let manifest = parse_app_manifest_shape(
            br#"{
              "format":"hivepost-app","schema":1,"id":"app-demo-one","name":"Demo",
              "version":"1.0.0","publisher":{"id":"hivepost","namespace":"hivepost"},
              "platformVersion":">=0.3.0 <0.5.0","runtimeClass":"first-party",
              "dataDomains":{"appData":true,"vault":false,"publicMedia":false},
              "collections":[{"name":"items","domain":"app-data","containsPersonalData":false,"exportable":true,"retention":{"policy":"workspace-policy"}}],
              "capabilities":[],"roles":[{"id":"reader","name":"Reader","baseRole":"viewer","permissions":["items.read"]}],
              "routes":[{"method":"GET","path":"/items","permission":"items.read"}],"publicRoutes":[],
              "entry":{"runtimeModule":"app-demo-one","migrations":"migrations/"},
              "migrations":[{"version":1,"name":"init","file":"migrations/0001_init.sql","sha256":"0000000000000000000000000000000000000000000000000000000000000000","destructive":false}],
              "lifecycle":{"tenantProvision":false,"exportHook":true,"deleteHook":true,"uninstallRetention":"preserve-until-owner-delete"},
              "limits":{"maxRowsPerWorkspace":100,"maxRequestBytes":4096,"maxExportBytes":65536}
            }"#,
        )
        .unwrap();
        let payload = app_publish_payload(&manifest, &"a".repeat(64), &"b".repeat(64));
        assert_eq!(payload["domain"], APP_SIGN_DOMAIN);
        assert_eq!(payload["kind"], "app");
        assert_eq!(payload["manifestSha256"], "b".repeat(64));
    }
}
