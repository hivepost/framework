use crate::error::KernelError;
use crate::manifest::is_valid_plugin_id;
use crate::manifest::{parse_semver, Manifest, VersionReq};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

pub const BUNDLE_LOCK_FILE: &str = "bundle.lock.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct PatchRow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<Value>,
}

pub type PatchRows = BTreeMap<String, PatchRow>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BundleProfileRef {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BundleManifest {
    pub schema: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(rename = "hostVersion")]
    pub host_version: String,
    pub profile: BundleProfileRef,
    pub plugins: Vec<String>,
    /// 可选插件子集（BND-03）：`plugins` 默认全部为必需；这里列出的可被用户独立停用。
    #[serde(default, rename = "optionalPlugins")]
    pub optional_plugins: Vec<String>,
    #[serde(default)]
    pub patch: PatchRows,
}

pub fn validate_patch_rows(
    rows: &PatchRows,
    allowed_plugins: Option<&[String]>,
) -> Result<(), String> {
    for (plugin_id, row) in rows {
        if !is_valid_plugin_id(plugin_id) {
            return Err(format!("补丁里的插件 id 非法：{plugin_id}"));
        }
        if let Some(allowed) = allowed_plugins {
            if !allowed.iter().any(|id| id == plugin_id) {
                return Err(format!("补丁指向不在组合里的插件：{plugin_id}"));
            }
        }
        if row.disabled.is_none() && row.config.is_none() {
            return Err(format!("补丁行 {plugin_id} 至少要有 disabled 或 config"));
        }
        if let Some(config) = &row.config {
            if !config.is_object() {
                return Err(format!("补丁行 {plugin_id} 的 config 必须是 JSON 对象"));
            }
        }
    }
    Ok(())
}

impl BundleManifest {
    pub fn from_json_str(raw: &str) -> Result<Self, KernelError> {
        let bundle: Self = serde_json::from_str(raw)?;
        bundle.validate().map_err(KernelError::Validation)?;
        Ok(bundle)
    }

    pub fn from_file(path: &Path) -> Result<Self, KernelError> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_json_str(&raw)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema != 1 {
            return Err(format!("bundle schema 只支持 1，收到 {}", self.schema));
        }
        if !is_valid_plugin_id(&self.id) {
            return Err("bundle id 只能是小写字母、数字、连字符，1–64 字符".into());
        }
        if self.name.trim().is_empty() {
            return Err("bundle name 不能为空".into());
        }
        if parse_semver(&self.version).is_none() {
            return Err("bundle version 需为 x.y 或 x.y.z".into());
        }
        VersionReq::parse(&self.host_version)?;
        if !is_valid_plugin_id(&self.profile.id) {
            return Err("bundle profile.id 非法".into());
        }
        if self.profile.name.trim().is_empty() {
            return Err("bundle profile.name 不能为空".into());
        }
        if self.plugins.is_empty() {
            return Err("bundle 至少要声明一个插件".into());
        }
        let mut seen = HashSet::new();
        for plugin_id in &self.plugins {
            if !is_valid_plugin_id(plugin_id) {
                return Err(format!("bundle 里的插件 id 非法：{plugin_id}"));
            }
            if !seen.insert(plugin_id.as_str()) {
                return Err(format!("bundle 里的插件重复：{plugin_id}"));
            }
        }
        let mut optional_seen = HashSet::new();
        for plugin_id in &self.optional_plugins {
            if !is_valid_plugin_id(plugin_id) {
                return Err(format!("optionalPlugins 里的插件 id 非法：{plugin_id}"));
            }
            if !seen.contains(plugin_id.as_str()) {
                return Err(format!("optionalPlugins 里的插件不在组合里：{plugin_id}"));
            }
            if !optional_seen.insert(plugin_id.as_str()) {
                return Err(format!("optionalPlugins 里的插件重复：{plugin_id}"));
            }
        }
        validate_patch_rows(&self.patch, Some(&self.plugins))?;
        Ok(())
    }

    pub fn host_version_ok(&self, host_version: &str) -> bool {
        VersionReq::parse(&self.host_version)
            .map(|req| req.allows(host_version))
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LockedPlugin {
    pub id: String,
    pub name: String,
    pub version: String,
    pub path: String,
    pub sha256: String,
    pub files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BundleLock {
    pub schema: u32,
    #[serde(rename = "bundleId")]
    pub bundle_id: String,
    pub version: String,
    #[serde(rename = "bundleSha256")]
    pub bundle_sha256: String,
    #[serde(
        rename = "layoutSha256",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub layout_sha256: Option<String>,
    pub plugins: Vec<LockedPlugin>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BundleExportReport {
    #[serde(rename = "bundleId")]
    pub bundle_id: String,
    pub version: String,
    #[serde(rename = "profileId")]
    pub profile_id: String,
    pub dest: String,
    #[serde(rename = "bundleSha256")]
    pub bundle_sha256: String,
    pub plugins: Vec<LockedPlugin>,
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn collect_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, std::path::PathBuf)>,
) -> Result<(), KernelError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            return Err(KernelError::Validation("自包含产品包不允许符号链接".into()));
        }
        let path = entry.path();
        if file_type.is_dir() {
            collect_files(root, &path, out)?;
        } else if file_type.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

/// 目录内容哈希：按相对路径排序，逐个文件算 SHA-256 后汇总；与文件系统时间/顺序无关。
pub fn dir_stats(dir: &Path) -> Result<(String, usize), KernelError> {
    let mut files = Vec::new();
    collect_files(dir, dir, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256::new();
    for (rel, path) in &files {
        hasher.update(rel.as_bytes());
        hasher.update([0u8]);
        let bytes = fs::read(path)?;
        let file_hash = hex::encode(Sha256::digest(&bytes));
        hasher.update(file_hash.as_bytes());
        hasher.update(b"\n");
    }
    Ok((hex::encode(hasher.finalize()), files.len()))
}

/// 校验自包含 Bundle：
/// - 有 `plugins/` 但无 `bundle.lock.json` → 拒绝；
/// - 无 `bundle.lock.json` 且无 `plugins/` → 视为开发期引用型 bundle（返回 None）；
/// - 有 lock → 校验 bundle.json 哈希、每个内嵌插件目录哈希与文件数、插件清单与 lock 一致。
pub fn verify_bundle_lock(
    bundle_dir: &Path,
    bundle: &BundleManifest,
) -> Result<Option<BundleLock>, KernelError> {
    let lock_path = bundle_dir.join(BUNDLE_LOCK_FILE);
    let plugins_dir = bundle_dir.join("plugins");
    if !lock_path.is_file() {
        if plugins_dir.exists() {
            return Err(KernelError::Validation(
                "自包含产品包缺少 bundle.lock.json".into(),
            ));
        }
        return Ok(None);
    }
    let raw = fs::read_to_string(&lock_path)?;
    let lock: BundleLock = serde_json::from_str(&raw)
        .map_err(|e| KernelError::Validation(format!("bundle.lock.json 不是合法 JSON：{e}")))?;
    if lock.schema != 1 {
        return Err(KernelError::Validation(format!(
            "bundle.lock.json schema 只支持 1，收到 {}",
            lock.schema
        )));
    }
    if lock.bundle_id != bundle.id || lock.version != bundle.version {
        return Err(KernelError::Validation(
            "bundle.lock.json 的 bundleId/version 与 bundle.json 不一致".into(),
        ));
    }
    let bundle_bytes = fs::read(bundle_dir.join("bundle.json"))?;
    let actual_bundle_sha = sha256_bytes(&bundle_bytes);
    if actual_bundle_sha != lock.bundle_sha256 {
        return Err(KernelError::Validation(
            "bundle.json 与 lock 中的 bundleSha256 不一致（bundle.json 被改动）".into(),
        ));
    }
    let layout_path = bundle_dir.join("layout.json");
    match (&lock.layout_sha256, layout_path.is_file()) {
        (Some(expected), true) => {
            let actual = sha256_bytes(&fs::read(&layout_path)?);
            if &actual != expected {
                return Err(KernelError::Validation(
                    "layout.json 与 lock 中的 layoutSha256 不一致（布局被改动）".into(),
                ));
            }
        }
        (Some(_), false) => {
            return Err(KernelError::Validation(
                "bundle.lock.json 声明了 layoutSha256 但缺少 layout.json".into(),
            ));
        }
        (None, true) => {
            return Err(KernelError::Validation(
                "自包含产品包带 layout.json 但 lock 缺少 layoutSha256".into(),
            ));
        }
        (None, false) => {}
    }
    if lock.plugins.len() != bundle.plugins.len() {
        return Err(KernelError::Validation(
            "lock 中的插件数量与 bundle.json 不一致".into(),
        ));
    }
    for source_id in &bundle.plugins {
        let expected_path = format!("plugins/{source_id}");
        let locked = lock
            .plugins
            .iter()
            .find(|p| p.path == expected_path)
            .ok_or_else(|| KernelError::Validation(format!("lock 缺少插件：{source_id}")))?;
        let plugin_dir = bundle_dir.join(&locked.path);
        if !plugin_dir.is_dir() {
            return Err(KernelError::Validation(format!(
                "自包含产品包缺少插件目录：{}",
                locked.path
            )));
        }
        let (actual_sha, actual_files) = dir_stats(&plugin_dir)?;
        if actual_sha != locked.sha256 || actual_files != locked.files {
            return Err(KernelError::Validation(format!(
                "自包含产品包插件 {} 哈希与 lock 不一致（被改动）",
                locked.id
            )));
        }
        let manifest = Manifest::from_file(&plugin_dir.join("plugin.json"))?;
        if manifest.id != locked.id
            || manifest.version != locked.version
            || manifest.name != locked.name
        {
            return Err(KernelError::Validation(format!(
                "自包含产品包插件 {} 的清单与 lock 不一致",
                locked.id
            )));
        }
    }
    Ok(Some(lock))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEMO: &str = r#"{
      "schema": 1, "id": "hivepost-demo", "name": "示例套件（完整）", "version": "0.1.0",
      "hostVersion": ">=0.1",
      "profile": { "id": "hivepost-bundle", "name": "示例套件 · 完整" },
      "plugins": ["sample", "sample-engine", "notes"],
      "optionalPlugins": ["notes"],
      "patch": {
        "notes": { "config": { "tag": "套件默认", "source": "bundle:hivepost-demo" } },
        "sample-engine": { "config": { "tag": "bundle-verify" } }
      }
    }"#;

    const LITE: &str = r#"{
      "schema": 1, "id": "hivepost-lite", "name": "示例套件（精简）", "version": "0.1.0",
      "hostVersion": ">=0.1",
      "profile": { "id": "hivepost-lite", "name": "示例套件 · 精简" },
      "plugins": ["sample", "sample-engine", "notes"],
      "optionalPlugins": ["notes"],
      "patch": {
        "notes": { "disabled": true, "config": { "tag": "精简版不带便签", "source": "bundle:hivepost-lite" } }
      }
    }"#;

    fn demo() -> BundleManifest {
        BundleManifest::from_json_str(DEMO).unwrap()
    }

    fn lite() -> BundleManifest {
        BundleManifest::from_json_str(LITE).unwrap()
    }

    #[test]
    fn sample_bundles_are_valid() {
        for bundle in [demo(), lite()] {
            assert!(bundle.host_version_ok("0.1.0"));
            assert!(bundle.validate().is_ok());
            for optional in &bundle.optional_plugins {
                assert!(
                    bundle.plugins.contains(optional),
                    "{} optional 不在 plugins 内：{optional}",
                    bundle.id
                );
            }
            assert_eq!(bundle.optional_plugins, vec!["notes".to_string()]);
        }
    }

    #[test]
    fn optional_plugins_must_be_a_unique_subset_of_plugins() {
        let mut bundle = demo();
        bundle.optional_plugins.push("ghost".into());
        assert!(bundle.validate().unwrap_err().contains("不在组合里"));

        let mut bundle = demo();
        bundle.optional_plugins = vec!["notes".into(), "notes".into()];
        assert!(bundle.validate().unwrap_err().contains("重复"));
    }

    #[test]
    fn legacy_bundle_without_optional_plugins_defaults_to_all_required() {
        let raw = r#"{
          "schema": 1, "id": "legacy-bundle", "name": "Legacy", "version": "0.1.0",
          "hostVersion": ">=0.1",
          "profile": { "id": "legacy-profile", "name": "Legacy Profile" },
          "plugins": ["notes"], "patch": {}
        }"#;
        let bundle = BundleManifest::from_json_str(raw).unwrap();
        assert!(bundle.optional_plugins.is_empty());
    }

    #[test]
    fn patch_rows_must_target_bundle_plugins_and_be_objects() {
        let mut bundle = lite();
        bundle.patch.insert(
            "ghost".into(),
            PatchRow {
                disabled: Some(true),
                config: None,
            },
        );
        assert!(bundle.validate().unwrap_err().contains("不在组合里"));

        let mut bundle = demo();
        bundle.patch.insert(
            "notes".into(),
            PatchRow {
                disabled: None,
                config: Some(Value::String("not-an-object".into())),
            },
        );
        assert!(bundle.validate().unwrap_err().contains("JSON 对象"));
    }
}
