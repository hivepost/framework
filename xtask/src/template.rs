//! 站点模板与内置插件校验（发行包内容自检；打包前必跑，测试也直接调用）。

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use hivepost_host::app_manifest::{load_app_manifest, APP_MANIFEST_FILE};
use hivepost_host::site::SiteConfig;
use hivepost_host::theme::assemble_themes;

/// 模板自检结果（供打包日志与测试断言）。
#[derive(Debug, Clone)]
pub struct TemplateReport {
    pub config_example: SiteConfig,
    pub themes: Vec<String>,
    pub apps: Vec<String>,
    pub plugins: Vec<String>,
}

fn subdirs_sorted(root: &Path) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = fs::read_dir(root)
        .map_err(|e| format!("读取目录失败（{}）：{e}", root.display()))?
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().is_dir())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    names.sort();
    Ok(names)
}

/// 校验站点模板（`config/hivepost.example.json`、`README.txt`、示例主题/应用）与内置插件目录：
/// - 模板不得包含已安装配置 `config/hivepost.json` 或 `data/`、`backups/`、`logs/` 下的用户文件；
/// - 示例配置必须通过 `SiteConfig::validate`；
/// - 模板主题必须通过宿主的主题装配校验，示例应用必须通过清单校验且引用的主题/插件都存在；
/// - 每个内置插件目录必须有合法 `plugin.json`（id 与目录名一致）与 `publisher.sig.json`。
pub fn verify_template(template_dir: &Path, plugins_dir: &Path) -> Result<TemplateReport, String> {
    if !template_dir.is_dir() {
        return Err(format!("站点模板目录不存在：{}", template_dir.display()));
    }
    if template_dir.join("config").join("hivepost.json").exists() {
        return Err("站点模板不得包含 config/hivepost.json（已安装配置只属于用户站点）".into());
    }
    for user_dir in ["data", "backups", "logs"] {
        let dir = template_dir.join(user_dir);
        if dir.is_dir() {
            let has_content = fs::read_dir(&dir)
                .map_err(|e| format!("读取模板目录失败（{}）：{e}", dir.display()))?
                .filter_map(|entry| entry.ok())
                .next()
                .is_some();
            if has_content {
                return Err(format!(
                    "站点模板的 {} 目录必须为空或不存在（用户数据不进发行包）",
                    user_dir
                ));
            }
        }
    }
    let readme = template_dir.join("README.txt");
    let readme_text = fs::read_to_string(&readme)
        .map_err(|e| format!("读取模板说明失败（{}）：{e}", readme.display()))?;
    if readme_text.trim().is_empty() {
        return Err("站点模板 README.txt 不能为空".into());
    }

    // 示例配置：字段形状 + SiteConfig 校验（数据库连接串带 sslmode=disable）。
    let config_path = template_dir.join("config").join("hivepost.example.json");
    let raw = fs::read_to_string(&config_path)
        .map_err(|e| format!("读取示例配置失败（{}）：{e}", config_path.display()))?;
    let config_example: SiteConfig =
        serde_json::from_str(&raw).map_err(|e| format!("示例配置不是合法 SiteConfig JSON：{e}"))?;
    config_example
        .validate()
        .map_err(|e| format!("示例配置未通过校验：{e}"))?;

    // 内置插件目录。
    let mut plugins = Vec::new();
    let mut plugin_ids = BTreeSet::new();
    for name in subdirs_sorted(plugins_dir).map_err(|e| format!("读取内置插件目录失败：{e}"))?
    {
        let dir = plugins_dir.join(&name);
        let manifest_path = dir.join("plugin.json");
        let manifest_raw = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("内置插件 {name} 缺少 plugin.json：{e}"))?;
        let manifest: serde_json::Value = serde_json::from_str(&manifest_raw)
            .map_err(|e| format!("内置插件 {name} 的 plugin.json 不是合法 JSON：{e}"))?;
        let id = manifest
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if id != name {
            return Err(format!(
                "内置插件目录 {name} 与 plugin.json 的 id（{id}）不一致"
            ));
        }
        for required in ["publisher.sig.json", "listing.json"] {
            if !dir.join(required).is_file() {
                return Err(format!("内置插件 {name} 缺少 {required}"));
            }
        }
        let listing_raw = fs::read_to_string(dir.join("listing.json"))
            .map_err(|e| format!("读取内置插件 {name} 的 listing.json 失败：{e}"))?;
        serde_json::from_str::<serde_json::Value>(&listing_raw)
            .map_err(|e| format!("内置插件 {name} 的 listing.json 不是合法 JSON：{e}"))?;
        plugin_ids.insert(id.to_string());
        plugins.push(id.to_string());
    }
    if plugins.is_empty() {
        return Err(format!("内置插件目录为空：{}", plugins_dir.display()));
    }

    // 示例主题 + 示例应用。
    let themes_root = template_dir.join("themes");
    let mut themes = Vec::new();
    let mut assembled_theme_ids = BTreeSet::new();
    if themes_root.is_dir() {
        let assembled = assemble_themes(std::slice::from_ref(&themes_root))
            .map_err(|e| format!("模板主题装配校验失败：{e}"))?;
        for theme in &assembled {
            assembled_theme_ids.insert(theme.id.clone());
        }
        for name in subdirs_sorted(&themes_root)? {
            let dir = themes_root.join(&name);
            if !dir.join("theme.json").is_file() {
                return Err(format!("模板主题目录 {name} 缺少 theme.json"));
            }
            if !assembled_theme_ids.contains(&name) {
                return Err(format!("模板主题 {name} 未通过装配校验"));
            }
            themes.push(name);
        }
    }

    let apps_root = template_dir.join("apps");
    let mut apps = Vec::new();
    if apps_root.is_dir() {
        for name in subdirs_sorted(&apps_root)? {
            let dir = apps_root.join(&name);
            if !dir.join(APP_MANIFEST_FILE).is_file() {
                return Err(format!("模板应用目录 {name} 缺少 {APP_MANIFEST_FILE}"));
            }
            let manifest = load_app_manifest(&dir)
                .map_err(|e| format!("模板应用 {name} 清单校验失败：{e}"))?;
            if !assembled_theme_ids.contains(&manifest.theme) {
                return Err(format!(
                    "模板应用 {name} 引用的主题 {} 不在内置或模板主题里",
                    manifest.theme
                ));
            }
            for plugin_id in &manifest.plugins {
                if !plugin_ids.contains(plugin_id) {
                    return Err(format!(
                        "模板应用 {name} 引用的插件 {plugin_id} 不在内置插件里"
                    ));
                }
            }
            if let Some(open) = &manifest.open {
                if !plugin_ids.contains(&open.plugin) {
                    return Err(format!(
                        "模板应用 {name} 的 open.plugin（{}）不在内置插件里",
                        open.plugin
                    ));
                }
            }
            apps.push(manifest.id);
        }
    }

    Ok(TemplateReport {
        config_example,
        themes,
        apps,
        plugins,
    })
}
