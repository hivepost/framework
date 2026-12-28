//! 应用清单与应用目录（HivePost 宿主通用层）：只认识「清单形状」，不认识任何具体应用。
//!
//! 应用目录（`<app-dir>`）可含 `app.json`、`themes/`、`plugins/`、`bundles/`：
//! - 内置应用根：`packages/host/apps/*`（每个子目录一个应用）；
//! - `HIVEPOST_APPS_DIR`：追加应用根（系统路径列表，每个根下的子目录是一个应用）；
//! - `HIVEPOST_APP_DIR`：单个应用目录，并让清单声明的主题成为新数据目录首屏默认。
//!
//! 清单只引用主题/场景/插件与不透明打开载荷（`open { plugin, payload }`）；
//! 签名、安装与权限同意由插件/场景既有机制负责，本模块不签名、不安装、不自动授权。

use std::fs;
use std::path::{Path, PathBuf};

use hivepost_core::error::KernelError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const APP_MANIFEST_FILE: &str = "app.json";
pub const APP_DIR_ENV: &str = "HIVEPOST_APP_DIR";
pub const APPS_DIR_ENV: &str = "HIVEPOST_APPS_DIR";

/// 打开载荷：目标插件 + 不透明载荷。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppOpen {
    pub plugin: String,
    pub payload: Value,
}

/// 应用清单（`<app-dir>/app.json`）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppManifest {
    pub schema: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    /// 应用卡片短标记（可选，最多 4 个字符）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub icon: String,
    /// 默认主题 id（新数据目录或用户尚未选择主题时作为首屏；应用启用时切到它）。
    pub theme: String,
    /// 可选场景（bundle）id：应用一键启用时走该场景的知情同意单。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scene: Option<String>,
    /// 应用组合的插件 id 列表（声明与校验用，不代替权限同意）。
    #[serde(default)]
    pub plugins: Vec<String>,
    /// 可选打开载荷：壳据此预填目标插件运行输入。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open: Option<AppOpen>,
}

/// 目录里的一个应用：目录路径（不对外暴露）+ 校验后的清单。
#[derive(Debug, Clone, PartialEq)]
pub struct CatalogApp {
    pub dir: PathBuf,
    pub manifest: AppManifest,
}

fn is_valid_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn is_valid_version(raw: &str) -> bool {
    let parts: Vec<&str> = raw.split('.').collect();
    (parts.len() == 2 || parts.len() == 3)
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

impl AppManifest {
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema != 1 {
            return Err(KernelError::coded(
                "app.shape",
                format!("应用清单 schema 只支持 1，收到 {}", self.schema),
            ));
        }
        if !is_valid_id(&self.id) {
            return Err(KernelError::coded(
                "app.shape",
                "应用清单 id 只能是小写字母、数字、连字符（1–64 字符）",
            ));
        }
        if self.name.trim().is_empty() {
            return Err(KernelError::coded("app.shape", "应用清单 name 不能为空"));
        }
        if !is_valid_version(&self.version) {
            return Err(KernelError::coded(
                "app.shape",
                "应用清单 version 需为 x.y 或 x.y.z",
            ));
        }
        if self.icon.chars().count() > 4 {
            return Err(KernelError::coded(
                "app.shape",
                "应用清单 icon 最多 4 个字符",
            ));
        }
        if !is_valid_id(&self.theme) {
            return Err(KernelError::coded(
                "app.shape",
                "应用清单 theme 必须是合法主题 id",
            ));
        }
        if let Some(scene) = &self.scene {
            if !is_valid_id(scene) {
                return Err(KernelError::coded(
                    "app.shape",
                    "应用清单 scene 必须是合法场景 id",
                ));
            }
        }
        for plugin_id in &self.plugins {
            if !is_valid_id(plugin_id) {
                return Err(KernelError::coded(
                    "app.shape",
                    format!("应用清单 plugins 含非法插件 id：{plugin_id}"),
                ));
            }
        }
        if let Some(open) = &self.open {
            if !is_valid_id(&open.plugin) {
                return Err(KernelError::coded(
                    "app.shape",
                    "应用清单 open.plugin 必须是合法插件 id",
                ));
            }
            if !self.plugins.iter().any(|id| id == &open.plugin) {
                return Err(KernelError::coded(
                    "app.shape",
                    format!(
                        "应用清单 open.plugin（{}）必须在 plugins 里声明",
                        open.plugin
                    ),
                ));
            }
            if !open.payload.is_object() {
                return Err(KernelError::coded(
                    "app.shape",
                    "应用清单 open.payload 必须是不透明 JSON 对象",
                ));
            }
        }
        Ok(())
    }

    /// 清单对外视图（不含任何宿主路径）。
    pub fn view(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// 内置应用根目录（`packages/host/apps`，每个子目录一个应用；不存在时为空目录）。
pub fn builtin_apps_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("apps")
}

/// `HIVEPOST_APP_DIR`（非空时）指向的单个应用目录。
pub fn app_dir_from_env() -> Option<PathBuf> {
    std::env::var(APP_DIR_ENV)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// 追加应用根（`HIVEPOST_APPS_DIR`，系统路径列表）。
pub fn app_roots_from_env() -> Vec<PathBuf> {
    std::env::var(APPS_DIR_ENV)
        .map(|raw| std::env::split_paths(&raw).collect())
        .unwrap_or_default()
}

/// 读取并校验 `<app-dir>/app.json`。
pub fn load_app_manifest(app_dir: &Path) -> Result<AppManifest, KernelError> {
    let path = app_dir.join(APP_MANIFEST_FILE);
    let raw = fs::read_to_string(&path).map_err(|e| {
        KernelError::coded(
            "app.io",
            format!("读取应用清单失败（{}）：{e}", path.display()),
        )
    })?;
    let manifest: AppManifest = serde_json::from_str(&raw)
        .map_err(|e| KernelError::coded("app.shape", format!("应用清单不是合法 JSON：{e}")))?;
    manifest.validate()?;
    Ok(manifest)
}

fn push_app_if_manifest(dirs: &mut Vec<PathBuf>, dir: PathBuf) {
    if dir.join(APP_MANIFEST_FILE).is_file() {
        dirs.push(dir);
    }
}

fn collect_child_apps(root: &Path, dirs: &mut Vec<PathBuf>) {
    if !root.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.is_dir())
        .collect();
    children.sort();
    for child in children {
        push_app_if_manifest(dirs, child);
    }
}

/// 应用目录集合：内置应用根 → `HIVEPOST_APPS_DIR` → `HIVEPOST_APP_DIR`（同一目录去重，id 冲突报错）。
pub fn apps_catalog() -> Result<Vec<CatalogApp>, KernelError> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    collect_child_apps(&builtin_apps_root(), &mut dirs);
    for root in app_roots_from_env() {
        collect_child_apps(&root, &mut dirs);
    }
    if let Some(app_dir) = app_dir_from_env() {
        push_app_if_manifest(&mut dirs, app_dir);
    }
    catalog_from_dirs(dirs)
}

fn catalog_from_dirs(dirs: Vec<PathBuf>) -> Result<Vec<CatalogApp>, KernelError> {
    let mut apps: Vec<CatalogApp> = Vec::new();
    let mut seen_dirs: Vec<PathBuf> = Vec::new();
    for dir in dirs {
        let canonical = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if seen_dirs.contains(&canonical) {
            continue;
        }
        seen_dirs.push(canonical);
        let manifest = load_app_manifest(&dir)?;
        if let Some(existing) = apps.iter().find(|app| app.manifest.id == manifest.id) {
            return Err(KernelError::coded(
                "app.shape",
                format!(
                    "应用 id 重复：{}（{} 与 {}）",
                    manifest.id,
                    existing.dir.display(),
                    dir.display()
                ),
            ));
        }
        apps.push(CatalogApp { dir, manifest });
    }
    Ok(apps)
}

/// 应用中心视图：`{ apps: [manifest...] }`（不含宿主路径）。
pub fn apps_view() -> Result<Value, KernelError> {
    let apps = apps_catalog()?;
    let list: Vec<Value> = apps.iter().map(|app| app.manifest.view()).collect();
    Ok(json!({ "apps": list }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    fn write_app(dir: &Path, manifest: &Value) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join(APP_MANIFEST_FILE), manifest.to_string()).unwrap();
    }

    fn sample_app(id: &str) -> Value {
        json!({
            "schema": 1,
            "id": id,
            "name": "示例应用",
            "version": "0.1.0",
            "description": "按清单装配",
            "icon": "例",
            "theme": "demo-theme",
            "scene": "demo-scene",
            "plugins": ["demo-plugin"],
            "open": { "plugin": "demo-plugin", "payload": { "op": "open", "n": 1 } }
        })
    }

    #[test]
    fn loads_valid_manifest_with_opaque_open_payload() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("demo-app");
        write_app(&dir, &sample_app("demo-app"));
        let manifest = load_app_manifest(&dir).unwrap();
        assert_eq!(manifest.id, "demo-app");
        assert_eq!(manifest.theme, "demo-theme");
        assert_eq!(manifest.scene.as_deref(), Some("demo-scene"));
        assert_eq!(manifest.plugins, vec!["demo-plugin"]);
        let open = manifest.open.unwrap();
        assert_eq!(open.plugin, "demo-plugin");
        assert_eq!(open.payload["op"], "open");
    }

    #[test]
    fn rejects_bad_schema_and_undeclared_open_plugin() {
        let tmp = tempdir().unwrap();
        let bad_schema = tmp.path().join("bad-schema");
        let mut raw = sample_app("demo-app");
        raw["schema"] = json!(2);
        write_app(&bad_schema, &raw);
        assert_eq!(
            load_app_manifest(&bad_schema).unwrap_err().code(),
            Some("app.shape")
        );

        let undeclared = tmp.path().join("undeclared");
        let mut raw = sample_app("demo-app");
        raw["plugins"] = json!(["other-plugin"]);
        write_app(&undeclared, &raw);
        assert_eq!(
            load_app_manifest(&undeclared).unwrap_err().code(),
            Some("app.shape")
        );

        let non_object = tmp.path().join("non-object");
        let mut raw = sample_app("demo-app");
        raw["open"]["payload"] = json!("text");
        write_app(&non_object, &raw);
        assert_eq!(
            load_app_manifest(&non_object).unwrap_err().code(),
            Some("app.shape")
        );
    }

    #[test]
    fn catalog_collects_child_apps_and_rejects_duplicate_ids() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("apps");
        write_app(&root.join("alpha"), &sample_app("alpha"));
        write_app(&root.join("beta"), &sample_app("beta"));
        fs::create_dir_all(root.join("not-an-app")).unwrap();
        let mut dirs = Vec::new();
        collect_child_apps(&root, &mut dirs);
        assert_eq!(dirs.len(), 2);
        let apps = catalog_from_dirs(dirs).unwrap();
        let ids: Vec<&str> = apps.iter().map(|a| a.manifest.id.as_str()).collect();
        assert_eq!(ids, vec!["alpha", "beta"]);
        assert!(apps_view().is_ok());

        let dup_root = tmp.path().join("dup");
        write_app(&dup_root.join("one"), &sample_app("same-id"));
        write_app(&dup_root.join("two"), &sample_app("same-id"));
        let mut dup_dirs = Vec::new();
        collect_child_apps(&dup_root, &mut dup_dirs);
        assert_eq!(
            catalog_from_dirs(dup_dirs).unwrap_err().code(),
            Some("app.shape")
        );
    }
}
