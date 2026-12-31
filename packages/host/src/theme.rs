//! 主题服务（HivePost 壳/宿主层）：主题 = 布局 + 样式 token + 可调设置 schema + 用户覆盖。
//!
//! - 内置通用主题 `hivepost-default`（`workbench/themes/<id>/theme.json`）；
//! - 外部主题根：应用目录自带 `themes/` 与 `HIVEPOST_THEMES_DIR`（每子目录一个 `<id>/theme.json`）；
//! - 用户选择与设置覆盖持久化到 `<data-dir>/themes/state.json`；
//! - 优先级：用户已保存且仍存在的主题 → `HIVEPOST_APP_DIR` 清单声明的主题 → 主题默认。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use hivepost_core::error::KernelError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::app_manifest::AppManifest;

const THEME_STATE_SCHEMA: u32 = 1;
/// 额外主题根目录（每个子目录是一个 `<id>/theme.json` 主题包）。
pub const THEMES_DIR_ENV: &str = "HIVEPOST_THEMES_DIR";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThemeSettingOption {
    pub value: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThemeSetting {
    pub key: String,
    pub label: String,
    pub kind: String,
    #[serde(rename = "default")]
    pub default_value: Value,
    #[serde(default)]
    pub options: Vec<ThemeSettingOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThemeManifest {
    pub schema: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    pub form: String,
    #[serde(default)]
    pub default: bool,
    pub layout: Value,
    /// 可选：公开只读页外壳模板（`publicLayout`）：纯数据树（stack / heading / text / page），
    /// 缺省时宿主使用内置默认外壳；由 [`crate::public_page::PublicLayout`] 严格校验。
    #[serde(
        default,
        rename = "publicLayout",
        skip_serializing_if = "Option::is_none"
    )]
    pub public_layout: Option<Value>,
    #[serde(default)]
    pub settings: Vec<ThemeSetting>,
    #[serde(default)]
    pub tokens: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ThemeStateFile {
    #[serde(default = "default_state_schema")]
    schema: u32,
    #[serde(default)]
    active_theme_id: Option<String>,
    #[serde(default)]
    settings: BTreeMap<String, BTreeMap<String, Value>>,
}

impl Default for ThemeStateFile {
    fn default() -> Self {
        Self {
            schema: THEME_STATE_SCHEMA,
            active_theme_id: None,
            settings: BTreeMap::new(),
        }
    }
}

fn default_state_schema() -> u32 {
    THEME_STATE_SCHEMA
}

const BUILTIN_THEME_JSON: &[(&str, &str)] = &[(
    "hivepost-default",
    include_str!("../workbench/themes/hivepost-default/theme.json"),
)];

/// 产品官方内置主题覆盖位（产品宿主启动时注册；未注册时使用通用默认主题）。
static BUILTIN_THEME_OVERRIDE: std::sync::OnceLock<(&'static str, &'static str)> =
    std::sync::OnceLock::new();

/// 用产品官方内置主题替换通用内置默认主题（同一进程只可注册一次）。
pub fn register_default_builtin_theme(
    id: &'static str,
    raw: &'static str,
) -> Result<(), KernelError> {
    let theme = parse_theme(raw, id)?;
    if theme.id != id {
        return Err(KernelError::coded(
            "theme.shape",
            format!("注册的内置主题 id 与主题内容不一致：{id}"),
        ));
    }
    BUILTIN_THEME_OVERRIDE
        .set((id, raw))
        .map_err(|_| KernelError::coded("theme.shape", "内置默认主题已注册，不能重复替换"))
}

fn is_valid_theme_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn parse_theme(raw: &str, label: &str) -> Result<ThemeManifest, KernelError> {
    let theme: ThemeManifest = serde_json::from_str(raw).map_err(|e| {
        KernelError::coded(
            "theme.shape",
            format!("主题 {label} 不是合法 theme.json：{e}"),
        )
    })?;
    if theme.schema != 1 || theme.form != "desktop" || !is_valid_theme_id(&theme.id) {
        return Err(KernelError::coded(
            "theme.shape",
            format!("主题 {label} 的 schema/id/form 不符合约定"),
        ));
    }
    if let Some(layout) = &theme.public_layout {
        crate::public_page::PublicLayout::parse(layout).map_err(|message| {
            KernelError::coded(
                "theme.shape",
                format!("主题 {label} 的 publicLayout 不符合约定：{message}"),
            )
        })?;
    }
    Ok(theme)
}

/// 校验单个主题包目录（扩展更新管道用）：读取并校验 `<dir>/theme.json`（schema/id/form/layout），
/// 不检查目录名与 id 是否一致，不做装配与落盘。
pub fn validate_theme_package_dir(dir: &Path) -> Result<ThemeManifest, KernelError> {
    let file = dir.join("theme.json");
    let raw = fs::read_to_string(&file).map_err(|e| {
        KernelError::coded(
            "theme.io",
            format!("读取主题失败（{}）：{e}", file.display()),
        )
    })?;
    parse_theme(&raw, "扩展更新包")
}

/// 内置主题清单（产品注册了官方内置主题时以它替换通用默认主题）。
pub fn builtin_themes() -> Result<Vec<ThemeManifest>, KernelError> {
    let mut out = Vec::new();
    let entries: &[(&str, &str)] = match BUILTIN_THEME_OVERRIDE.get() {
        Some(entry) => std::slice::from_ref(entry),
        None => BUILTIN_THEME_JSON,
    };
    for (id, raw) in entries {
        let theme = parse_theme(raw, id)?;
        if theme.id != *id {
            return Err(KernelError::coded(
                "theme.shape",
                format!("内置主题 {id} 的 id 与登记不一致"),
            ));
        }
        out.push(theme);
    }
    Ok(out)
}

/// 外部主题根目录：应用目录自带 `themes/` 与 `HIVEPOST_THEMES_DIR`。
pub fn external_theme_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(apps) = crate::app_manifest::apps_catalog() {
        for app in apps {
            let themes = app.dir.join("themes");
            if themes.is_dir() && !roots.contains(&themes) {
                roots.push(themes);
            }
        }
    }
    if let Ok(raw) = std::env::var(THEMES_DIR_ENV) {
        for path in std::env::split_paths(&raw) {
            if path.is_dir() && !roots.contains(&path) {
                roots.push(path);
            }
        }
    }
    roots
}

/// 装配主题：内置主题 + 各根目录下的 `<id>/theme.json`（目录名与 id 一致，id 不得重复）。
pub fn assemble_themes(roots: &[PathBuf]) -> Result<Vec<ThemeManifest>, KernelError> {
    let mut themes = builtin_themes()?;
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        let entries = fs::read_dir(root).map_err(|e| {
            KernelError::coded(
                "theme.io",
                format!("读取主题目录失败（{}）：{e}", root.display()),
            )
        })?;
        let mut dirs: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|path| path.is_dir())
            .collect();
        dirs.sort();
        for dir in dirs {
            let file = dir.join("theme.json");
            if !file.is_file() {
                continue;
            }
            let dir_id = dir
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default()
                .to_string();
            let raw = fs::read_to_string(&file).map_err(|e| {
                KernelError::coded(
                    "theme.io",
                    format!("读取主题失败（{}）：{e}", file.display()),
                )
            })?;
            let theme = parse_theme(&raw, &dir_id)?;
            if theme.id != dir_id {
                return Err(KernelError::coded(
                    "theme.shape",
                    format!(
                        "主题目录 {dir_id} 与 theme.json 的 id（{}）不一致",
                        theme.id
                    ),
                ));
            }
            if themes.iter().any(|existing| existing.id == theme.id) {
                return Err(KernelError::coded(
                    "theme.shape",
                    format!("主题 id 重复：{}", theme.id),
                ));
            }
            themes.push(theme);
        }
    }
    Ok(themes)
}

fn env_themes() -> Result<Vec<ThemeManifest>, KernelError> {
    assemble_themes(&external_theme_roots())
}

fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join("themes").join("state.json")
}

fn load_state(data_dir: &Path) -> ThemeStateFile {
    let Ok(raw) = fs::read_to_string(state_path(data_dir)) else {
        return ThemeStateFile::default();
    };
    match serde_json::from_str::<ThemeStateFile>(&raw) {
        Ok(state) if state.schema == THEME_STATE_SCHEMA => state,
        // 主题偏好属于 UI 设置：损坏或未来 schema 时回退默认，不阻塞站点打开。
        _ => ThemeStateFile::default(),
    }
}

fn save_state(data_dir: &Path, state: &ThemeStateFile) -> Result<(), KernelError> {
    let dir = data_dir.join("themes");
    fs::create_dir_all(&dir)
        .map_err(|e| KernelError::coded("theme.io", format!("创建主题状态目录失败：{e}")))?;
    let raw = serde_json::to_string_pretty(state)
        .map_err(|e| KernelError::coded("theme.io", format!("序列化主题状态失败：{e}")))?;
    let path = state_path(data_dir);
    let tmp = dir.join("state.json.tmp");
    fs::write(&tmp, raw)
        .map_err(|e| KernelError::coded("theme.io", format!("写入主题状态失败：{e}")))?;
    if path.exists() {
        let _ = fs::remove_file(&path);
    }
    fs::rename(&tmp, &path)
        .map_err(|e| KernelError::coded("theme.io", format!("替换主题状态失败：{e}")))
}

fn default_theme_id(themes: &[ThemeManifest]) -> Option<String> {
    themes
        .iter()
        .find(|t| t.default)
        .or_else(|| themes.first())
        .map(|t| t.id.clone())
}

fn validate_setting(setting: &ThemeSetting, value: &Value) -> Result<Value, KernelError> {
    match setting.kind.as_str() {
        "select" => {
            let raw = value.as_str().ok_or_else(|| {
                KernelError::coded(
                    "theme.settings",
                    format!("设置 {} 必须是字符串", setting.key),
                )
            })?;
            if !setting.options.iter().any(|opt| opt.value == raw) {
                return Err(KernelError::coded(
                    "theme.settings",
                    format!("设置 {} 的值不在允许选项内", setting.key),
                ));
            }
            Ok(Value::String(raw.to_string()))
        }
        "text" => {
            let raw = value.as_str().ok_or_else(|| {
                KernelError::coded(
                    "theme.settings",
                    format!("设置 {} 必须是字符串", setting.key),
                )
            })?;
            if raw.chars().count() > 200 {
                return Err(KernelError::coded(
                    "theme.settings",
                    format!("设置 {} 超过 200 字上限", setting.key),
                ));
            }
            Ok(Value::String(raw.to_string()))
        }
        "boolean" => {
            let raw = value.as_bool().ok_or_else(|| {
                KernelError::coded(
                    "theme.settings",
                    format!("设置 {} 必须是布尔值", setting.key),
                )
            })?;
            Ok(Value::Bool(raw))
        }
        other => Err(KernelError::coded(
            "theme.shape",
            format!("主题设置 {} 的类型 {other} 不受支持", setting.key),
        )),
    }
}

fn effective_values(
    theme: &ThemeManifest,
    overrides: Option<&BTreeMap<String, Value>>,
) -> Map<String, Value> {
    let mut values = Map::new();
    for setting in &theme.settings {
        let value = overrides
            .and_then(|map| map.get(&setting.key))
            .and_then(|candidate| validate_setting(setting, candidate).ok())
            .unwrap_or_else(|| setting.default_value.clone());
        values.insert(setting.key.clone(), value);
    }
    values
}

/// 当前主题视图：`{ activeThemeId, themes: [...], app? }`。
pub fn theme_view(data_dir: &Path) -> Result<Value, KernelError> {
    let app_dir = crate::app_manifest::app_dir_from_env();
    let app = match &app_dir {
        Some(dir) => Some(crate::app_manifest::load_app_manifest(dir)?),
        None => None,
    };
    let roots = external_theme_roots();
    let mut view = theme_view_assembled(data_dir, app.as_ref(), &roots)?;
    if app.is_none() {
        let active = view
            .get("activeThemeId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if let Ok(apps) = crate::app_manifest::apps_catalog() {
            if let Some(found) = apps.iter().find(|item| item.manifest.theme == active) {
                view["app"] = found.manifest.view();
            }
        }
    }
    Ok(view)
}

/// 显式装配版（测试/嵌入用）。
pub fn theme_view_assembled(
    data_dir: &Path,
    app: Option<&AppManifest>,
    theme_roots: &[PathBuf],
) -> Result<Value, KernelError> {
    let themes = assemble_themes(theme_roots)?;
    let state = load_state(data_dir);
    let active_id = state
        .active_theme_id
        .clone()
        .filter(|id| themes.iter().any(|t| &t.id == id))
        .or_else(|| {
            app.map(|manifest| manifest.theme.clone())
                .filter(|id| themes.iter().any(|t| &t.id == id))
        })
        .or_else(|| default_theme_id(&themes));
    let list: Vec<Value> = themes
        .iter()
        .map(|theme| {
            let values = effective_values(theme, state.settings.get(&theme.id));
            let mut item = json!({
                "schema": theme.schema,
                "id": theme.id,
                "name": theme.name,
                "version": theme.version,
                "description": theme.description,
                "form": theme.form,
                "default": theme.default,
                "layout": theme.layout,
                "settings": theme.settings,
                "tokens": theme.tokens,
                "values": values,
            });
            if let Some(layout) = &theme.public_layout {
                item["publicLayout"] = layout.clone();
            }
            item
        })
        .collect();
    let mut view = json!({ "activeThemeId": active_id, "themes": list });
    if let Some(manifest) = app {
        view["app"] = manifest.view();
    }
    Ok(view)
}

/// 主题预览数据：按主题 id 从当前装配的主题中取候选主题（含用户已保存的设置覆盖），
/// 不要求该主题处于启用状态，也不修改任何状态。
#[derive(Debug, Clone)]
pub struct ThemePreviewData {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub public_layout: Option<Value>,
    pub values: Map<String, Value>,
    pub tokens: BTreeMap<String, String>,
}

/// 读取指定主题的预览/截图数据；主题不存在返回 `theme.not-found`。
pub fn theme_preview_data(
    data_dir: &Path,
    theme_id: &str,
) -> Result<ThemePreviewData, KernelError> {
    theme_preview_data_assembled(data_dir, theme_id, &external_theme_roots())
}

/// 显式装配版预览数据（测试/嵌入用）。
pub fn theme_preview_data_assembled(
    data_dir: &Path,
    theme_id: &str,
    theme_roots: &[PathBuf],
) -> Result<ThemePreviewData, KernelError> {
    let themes = assemble_themes(theme_roots)?;
    let theme = themes
        .into_iter()
        .find(|theme| theme.id == theme_id)
        .ok_or_else(|| KernelError::coded("theme.not-found", format!("找不到主题：{theme_id}")))?;
    let state = load_state(data_dir);
    let values = effective_values(&theme, state.settings.get(&theme.id));
    Ok(ThemePreviewData {
        id: theme.id,
        name: theme.name,
        version: theme.version,
        description: theme.description,
        public_layout: theme.public_layout,
        values,
        tokens: theme.tokens,
    })
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn truncate_svg_text(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let mut out: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn preview_value_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => {
            let trimmed = text.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        Value::Bool(flag) => Some(if *flag {
            "开启".to_string()
        } else {
            "关闭".to_string()
        }),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn preview_svg_color(tokens: &BTreeMap<String, String>, keys: &[&str], fallback: &str) -> String {
    for key in keys {
        let Some(value) = tokens.get(*key) else {
            continue;
        };
        let trimmed = value.trim();
        if !trimmed.is_empty()
            && trimmed.len() <= 32
            && trimmed.chars().all(|ch| {
                ch.is_ascii_alphanumeric()
                    || matches!(ch, '#' | '(' | ')' | ',' | '.' | '%' | ' ' | '-')
            })
        {
            return trimmed.to_string();
        }
    }
    fallback.to_string()
}

/// 服务端生成主题预览/截图 SVG（不依赖浏览器、无脚本；使用主题名称、描述、设置值与安全颜色 token）。
pub fn render_theme_screenshot_svg(data: &ThemePreviewData) -> String {
    let bg = preview_svg_color(&data.tokens, &["bg", "--bg", "background"], "#f6f6f3");
    let surface = preview_svg_color(
        &data.tokens,
        &["surface", "--surface", "card", "bg-elev"],
        "#ffffff",
    );
    let ink = preview_svg_color(
        &data.tokens,
        &["ink", "--ink", "text", "foreground"],
        "#1b1b1f",
    );
    let muted = preview_svg_color(&data.tokens, &["muted", "--muted", "ink-2"], "#6b6b73");
    let line = preview_svg_color(&data.tokens, &["line", "--line", "border"], "#e7e6e0");
    let accent = preview_svg_color(&data.tokens, &["accent", "--accent", "primary"], "#2f6f5e");
    let name = xml_escape(&truncate_svg_text(&data.name, 26));
    let version = xml_escape(&truncate_svg_text(&data.version, 16));
    let title_source = data
        .values
        .get("title")
        .and_then(preview_value_text)
        .unwrap_or_else(|| data.name.clone());
    let subtitle_source = data
        .values
        .get("subtitle")
        .and_then(preview_value_text)
        .or_else(|| (!data.description.trim().is_empty()).then(|| data.description.clone()))
        .unwrap_or_else(|| "主题布局与配色预览".to_string());
    let title = xml_escape(&truncate_svg_text(&title_source, 26));
    let subtitle = xml_escape(&truncate_svg_text(&subtitle_source, 46));
    let footer = xml_escape(&truncate_svg_text(
        &format!("{} · v{} · 主题预览", data.id, data.version),
        52,
    ));
    let aria = xml_escape(&format!("{} 主题预览图", data.name));
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 360" width="640" height="360" role="img" aria-label="{aria}">
  <rect width="640" height="360" fill="{bg}"/>
  <rect x="0" y="0" width="640" height="44" fill="{surface}"/>
  <rect x="0" y="44" width="640" height="1" fill="{line}"/>
  <circle cx="28" cy="22" r="8" fill="{accent}"/>
  <text x="44" y="27" font-family="Inter, system-ui, sans-serif" font-size="13" font-weight="600" fill="{ink}">{name}</text>
  <text x="612" y="27" text-anchor="end" font-family="Inter, system-ui, sans-serif" font-size="11" fill="{muted}">v{version}</text>
  <rect x="24" y="60" width="592" height="276" rx="14" fill="{surface}" stroke="{line}"/>
  <text x="50" y="106" font-family="Inter, system-ui, sans-serif" font-size="24" font-weight="700" fill="{ink}">{title}</text>
  <text x="50" y="132" font-family="Inter, system-ui, sans-serif" font-size="12.5" fill="{muted}">{subtitle}</text>
  <line x1="50" y1="152" x2="590" y2="152" stroke="{line}"/>
  <rect x="50" y="168" width="166" height="82" rx="9" fill="{bg}" stroke="{line}"/>
  <rect x="64" y="184" width="44" height="6" rx="3" fill="{accent}"/>
  <rect x="64" y="202" width="120" height="8" rx="4" fill="{line}"/>
  <rect x="64" y="218" width="94" height="8" rx="4" fill="{line}"/>
  <rect x="236" y="168" width="166" height="82" rx="9" fill="{bg}" stroke="{line}"/>
  <rect x="250" y="184" width="44" height="6" rx="3" fill="{accent}"/>
  <rect x="250" y="202" width="120" height="8" rx="4" fill="{line}"/>
  <rect x="250" y="218" width="78" height="8" rx="4" fill="{line}"/>
  <rect x="422" y="168" width="166" height="82" rx="9" fill="{bg}" stroke="{line}"/>
  <rect x="436" y="184" width="44" height="6" rx="3" fill="{accent}"/>
  <rect x="436" y="202" width="120" height="8" rx="4" fill="{line}"/>
  <rect x="436" y="218" width="88" height="8" rx="4" fill="{line}"/>
  <text x="50" y="316" font-family="Inter, system-ui, sans-serif" font-size="11" fill="{muted}">{footer}</text>
</svg>
"##
    )
}

/// 读取指定主题并生成预览/截图 SVG（主题不存在返回 `theme.not-found`）。
pub fn theme_screenshot_svg(data_dir: &Path, theme_id: &str) -> Result<String, KernelError> {
    let data = theme_preview_data(data_dir, theme_id)?;
    Ok(render_theme_screenshot_svg(&data))
}

/// 显式装配版预览/截图 SVG（测试/嵌入用）。
pub fn theme_screenshot_svg_assembled(
    data_dir: &Path,
    theme_id: &str,
    theme_roots: &[PathBuf],
) -> Result<String, KernelError> {
    let data = theme_preview_data_assembled(data_dir, theme_id, theme_roots)?;
    Ok(render_theme_screenshot_svg(&data))
}

/// 切换当前主题（校验主题存在；含内置与外部装配的主题）。
pub fn set_active_theme(data_dir: &Path, theme_id: &str) -> Result<Value, KernelError> {
    let themes = env_themes()?;
    if !themes.iter().any(|t| t.id == theme_id) {
        return Err(KernelError::coded(
            "theme.not-found",
            format!("找不到主题：{theme_id}"),
        ));
    }
    let mut state = load_state(data_dir);
    state.active_theme_id = Some(theme_id.to_string());
    save_state(data_dir, &state)?;
    theme_view(data_dir)
}

/// 保存某个主题的用户设置覆盖（按 schema 校验，只保留主题声明的键）。
pub fn set_theme_settings(
    data_dir: &Path,
    theme_id: &str,
    values: &Map<String, Value>,
) -> Result<Value, KernelError> {
    let themes = env_themes()?;
    let theme = themes
        .iter()
        .find(|t| t.id == theme_id)
        .ok_or_else(|| KernelError::coded("theme.not-found", format!("找不到主题：{theme_id}")))?;
    let mut next = load_state(data_dir);
    for key in values.keys() {
        if !theme.settings.iter().any(|s| &s.key == key) {
            return Err(KernelError::coded(
                "theme.settings",
                format!("主题 {theme_id} 没有设置项 {key}"),
            ));
        }
    }
    let entry = next.settings.entry(theme_id.to_string()).or_default();
    for setting in &theme.settings {
        if let Some(value) = values.get(&setting.key) {
            entry.insert(setting.key.clone(), validate_setting(setting, value)?);
        }
    }
    next.active_theme_id = Some(theme_id.to_string());
    save_state(data_dir, &next)?;
    theme_view(data_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write_theme(root: &Path, dir_id: &str, manifest: &Value) {
        let dir = root.join(dir_id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("theme.json"), manifest.to_string()).unwrap();
    }

    #[test]
    fn default_theme_is_builtin_generic_workbench() {
        let tmp = tempdir().unwrap();
        let view = theme_view_assembled(tmp.path(), None, &[]).unwrap();
        assert_eq!(view["activeThemeId"], "hivepost-default");
        let theme = &view["themes"][0];
        assert_eq!(theme["id"], "hivepost-default");
        assert_eq!(theme["values"]["title"], "HivePost 工作台");
        assert_eq!(theme["values"]["density"], "comfortable");
        assert!(view.get("app").is_none());
    }

    #[test]
    fn external_theme_dir_is_assembled_and_app_theme_becomes_default() {
        let tmp = tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let themes_root = tmp.path().join("themes");
        write_theme(
            &themes_root,
            "ext-theme",
            &json!({
                "schema": 1,
                "id": "ext-theme",
                "name": "外部装配主题",
                "version": "0.1.0",
                "form": "desktop",
                "default": false,
                "layout": { "root": { "type": "heading", "props": { "text": "外装" } } },
                "settings": [],
                "tokens": {}
            }),
        );
        let app = AppManifest {
            schema: 1,
            id: "demo-app".into(),
            name: "示例应用".into(),
            version: "0.1.0".into(),
            description: String::new(),
            icon: String::new(),
            theme: "ext-theme".into(),
            scene: None,
            plugins: vec![],
            open: None,
        };
        let roots = std::slice::from_ref(&themes_root);
        let view = theme_view_assembled(&data_dir, Some(&app), roots).unwrap();
        assert_eq!(view["activeThemeId"], "ext-theme");
        assert_eq!(view["themes"].as_array().unwrap().len(), 2);
        assert_eq!(view["themes"][0]["id"], "hivepost-default");
        assert_eq!(view["themes"][1]["id"], "ext-theme");
        assert_eq!(view["app"]["id"], "demo-app");

        let plain = theme_view_assembled(&data_dir, None, roots).unwrap();
        assert_eq!(plain["activeThemeId"], "hivepost-default");

        let state = ThemeStateFile {
            active_theme_id: Some("hivepost-default".into()),
            ..ThemeStateFile::default()
        };
        save_state(&data_dir, &state).unwrap();
        let pinned = theme_view_assembled(&data_dir, Some(&app), roots).unwrap();
        assert_eq!(pinned["activeThemeId"], "hivepost-default");
    }

    #[test]
    fn settings_overrides_persist_and_invalid_values_are_rejected() {
        let tmp = tempdir().unwrap();
        let mut values = Map::new();
        values.insert("title".into(), json!("我的工作台"));
        values.insert("density".into(), json!("compact"));
        let view = set_theme_settings(tmp.path(), "hivepost-default", &values).unwrap();
        assert_eq!(view["themes"][0]["values"]["title"], "我的工作台");
        assert!(state_path(tmp.path()).is_file());
        let reloaded = theme_view_assembled(tmp.path(), None, &[]).unwrap();
        assert_eq!(reloaded["themes"][0]["values"]["density"], "compact");

        let mut bad = Map::new();
        bad.insert("density".into(), json!("ultra"));
        assert_eq!(
            set_theme_settings(tmp.path(), "hivepost-default", &bad)
                .unwrap_err()
                .code(),
            Some("theme.settings")
        );
        let mut unknown = Map::new();
        unknown.insert("nope".into(), json!("x"));
        assert_eq!(
            set_theme_settings(tmp.path(), "hivepost-default", &unknown)
                .unwrap_err()
                .code(),
            Some("theme.settings")
        );
    }

    #[test]
    fn duplicate_or_mismatched_external_theme_is_rejected() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("themes");
        write_theme(
            &root,
            "hivepost-default",
            &json!({
                "schema": 1,
                "id": "hivepost-default",
                "name": "同名主题",
                "version": "0.1.0",
                "form": "desktop",
                "layout": { "root": { "type": "heading", "props": { "text": "x" } } }
            }),
        );
        assert_eq!(
            assemble_themes(&[root]).unwrap_err().code(),
            Some("theme.shape")
        );

        let other = tmp.path().join("mismatch");
        write_theme(
            &other,
            "foo",
            &json!({
                "schema": 1,
                "id": "bar",
                "name": "目录与 id 不一致",
                "version": "0.1.0",
                "form": "desktop",
                "layout": { "root": { "type": "heading", "props": { "text": "x" } } }
            }),
        );
        assert_eq!(
            assemble_themes(&[other]).unwrap_err().code(),
            Some("theme.shape")
        );
    }

    #[test]
    fn preview_data_uses_candidate_theme_and_screenshot_svg_escapes_and_colors() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("themes");
        write_theme(
            &root,
            "shot-theme",
            &json!({
                "schema": 1,
                "id": "shot-theme",
                "name": "危险 <主题> & 图",
                "version": "1.2.3",
                "description": "用于预览与截图测试",
                "form": "desktop",
                "default": false,
                "layout": { "root": { "type": "heading", "props": { "text": "工作台" } } },
                "publicLayout": {
                    "schema": 1,
                    "root": { "type": "stack", "children": [{ "type": "page" }] }
                },
                "settings": [
                    { "key": "title", "label": "标题", "kind": "text", "default": "默认标题" },
                    { "key": "subtitle", "label": "说明", "kind": "text", "default": "默认说明" }
                ],
                "tokens": { "bg": "#101010", "accent": "#ff5500", "ink": "bad;url(x)" }
            }),
        );
        let roots = std::slice::from_ref(&root);
        let data = theme_preview_data_assembled(tmp.path(), "shot-theme", roots).unwrap();
        assert_eq!(data.id, "shot-theme");
        assert_eq!(data.values["title"], "默认标题");
        assert!(data.public_layout.is_some());
        let svg = render_theme_screenshot_svg(&data);
        assert!(svg.starts_with("<svg"));
        assert!(svg.contains("fill=\"#101010\""), "{svg}");
        assert!(svg.contains("fill=\"#ff5500\""), "{svg}");
        assert!(!svg.contains("bad;url(x)"), "{svg}");
        assert!(svg.contains("危险 &lt;主题&gt; &amp; 图"), "{svg}");
        assert!(
            svg.contains("默认标题") && svg.contains("默认说明"),
            "{svg}"
        );
        assert!(svg.contains(&format!("v{}", data.version)), "{svg}");

        // 设置覆盖会进入预览数据；缺失主题返回 theme.not-found。
        let state = ThemeStateFile {
            settings: BTreeMap::from([(
                "shot-theme".to_string(),
                BTreeMap::from([("title".to_string(), json!("覆盖 <b>标题</b>"))]),
            )]),
            ..ThemeStateFile::default()
        };
        save_state(tmp.path(), &state).unwrap();
        let data = theme_preview_data_assembled(tmp.path(), "shot-theme", roots).unwrap();
        let svg = render_theme_screenshot_svg(&data);
        assert!(svg.contains("覆盖 &lt;b&gt;标题&lt;/b&gt;"), "{svg}");
        assert!(!svg.contains("<b>"), "{svg}");
        assert_eq!(
            theme_screenshot_svg_assembled(tmp.path(), "ghost-theme", roots)
                .unwrap_err()
                .code(),
            Some("theme.not-found")
        );
    }

    #[test]
    fn public_layout_is_validated_and_exposed_in_theme_view() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("themes");
        write_theme(
            &root,
            "public-theme",
            &json!({
                "schema": 1,
                "id": "public-theme",
                "name": "公开页主题",
                "version": "0.1.0",
                "form": "desktop",
                "layout": { "root": { "type": "heading", "props": { "text": "工作台" } } },
                "publicLayout": {
                    "schema": 1,
                    "root": {
                        "type": "stack",
                        "props": { "gap": "lg" },
                        "children": [
                            { "type": "heading", "props": { "text": "{{site.name}}", "level": 2 } },
                            { "type": "page" }
                        ]
                    }
                },
                "settings": []
            }),
        );
        let view = theme_view_assembled(tmp.path(), None, std::slice::from_ref(&root)).unwrap();
        let theme = view["themes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == "public-theme")
            .unwrap();
        assert_eq!(theme["publicLayout"]["schema"], 1);
        assert_eq!(theme["publicLayout"]["root"]["children"][1]["type"], "page");

        // 非法 publicLayout 在装配时 fail-closed（theme.shape）。
        let bad_root = tmp.path().join("bad-themes");
        write_theme(
            &bad_root,
            "bad-theme",
            &json!({
                "schema": 1,
                "id": "bad-theme",
                "name": "坏公开页主题",
                "version": "0.1.0",
                "form": "desktop",
                "layout": { "root": { "type": "heading", "props": { "text": "x" } } },
                "publicLayout": {
                    "schema": 1,
                    "root": { "type": "raw-html", "html": "<script>x</script>" }
                }
            }),
        );
        let err = assemble_themes(&[bad_root]).unwrap_err();
        assert_eq!(err.code(), Some("theme.shape"));
        assert!(err.to_string().contains("publicLayout"), "{err}");
    }
}
