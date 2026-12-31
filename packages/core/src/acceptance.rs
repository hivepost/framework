//! L0 静态验收检查（验收标准 v1）：
//! 复用内核的清单 / 布局 / 套件校验，并按内置规则编号输出报告。
//! 只做能机判的静态项；L1 契约测试与人工项明确标为待办。

use crate::bundle::BundleManifest;
use crate::layout::{Layout, DESKTOP_COMPONENTS};
use crate::manifest::{is_valid_plugin_id, Manifest};
use crate::publish::{verify_package, PackageKind};
use crate::publisher::PublisherRegistry;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const STANDARD_VERSION: &str = "v19";

const KNOWN_MANIFEST_KEYS: &[&str] = &[
    "schema",
    "id",
    "name",
    "version",
    "runs",
    "hostVersion",
    "needs",
    "data",
    "permissions",
    "requires",
    "keeps",
    "panel",
    "engine",
    "main",
    "remoteEndpoint",
    "provides",
    "console",
    "consoleApis",
    "backgroundJobs",
    "actions",
    "publicPages",
    "events",
    "publishEvents",
];

const CODE_EXTENSIONS: &[&str] = &[
    "js", "mjs", "cjs", "ts", "tsx", "jsx", "wasm", "html", "htm", "zip", "exe", "dll", "so",
    "dylib", "sh", "ps1", "bat", "cmd",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Fail,
    Warn,
    Manual,
    Pending,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::Warn => "WARN",
            Status::Manual => "MANUAL",
            Status::Pending => "PENDING",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ContractResult {
    pub rule: String,
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule: String,
    pub status: Status,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AssetReport {
    pub kind: String,
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk: Option<String>,
    pub findings: Vec<Finding>,
}

impl AssetReport {
    fn new(kind: &str, id: &str) -> Self {
        Self {
            kind: kind.to_string(),
            id: id.to_string(),
            name: id.to_string(),
            risk: None,
            findings: Vec::new(),
        }
    }

    fn push(&mut self, rule: &str, status: Status, message: impl Into<String>) {
        self.findings.push(Finding {
            rule: rule.to_string(),
            status,
            message: message.into(),
        });
    }

    pub fn count(&self, status: Status) -> usize {
        self.findings.iter().filter(|f| f.status == status).count()
    }

    pub fn has_failure(&self) -> bool {
        self.count(Status::Fail) > 0
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub standard_version: String,
    pub host_version: String,
    pub plugins_dir: String,
    pub bundles_dir: String,
    pub assets: Vec<AssetReport>,
    /// 仅在 `--l1` 时填充：内核级 L1 契约测试结果。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub l1: Option<Vec<ContractResult>>,
}

impl Report {
    pub fn count_status(&self, status: Status) -> usize {
        self.assets.iter().map(|a| a.count(status)).sum()
    }

    pub fn has_block_failures(&self) -> bool {
        self.assets.iter().any(|a| a.has_failure())
    }

    pub fn plugin(&self, id: &str) -> Option<&AssetReport> {
        self.assets
            .iter()
            .find(|a| a.kind == "plugin" && a.id == id)
    }
}

fn sorted_subdirs(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.filter_map(|e| e.ok()) {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            out.push(path);
        } else if meta.is_dir() {
            walk_files(&path, out);
        } else if meta.is_file() {
            out.push(path);
        }
    }
}

fn has_symlink(dir: &Path) -> Option<PathBuf> {
    let mut files = Vec::new();
    walk_files(dir, &mut files);
    files.into_iter().find(|p| {
        fs::symlink_metadata(p)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    })
}

fn html_external_notes(html: &str) -> Vec<String> {
    let mut notes = Vec::new();
    for (idx, line) in html.lines().enumerate() {
        let lower = line.to_lowercase();
        if (lower.contains("<script") && lower.contains("http"))
            || (lower.contains("<link") && lower.contains("http"))
            || lower.contains("<iframe")
        {
            notes.push(format!("第 {} 行疑似外链 / iframe", idx + 1));
        }
    }
    notes
}

fn js_risky_patterns(js: &str) -> Vec<&'static str> {
    let mut hits = Vec::new();
    for needle in ["require(", "process.", "eval(", "new Function", "import("] {
        if js.contains(needle) {
            hits.push(needle);
        }
    }
    hits
}

/// 分发元数据（`listing.json`，PLG-11 / BND-06）：内核不读，仅供商城与验收使用。
#[derive(Debug, Clone)]
struct Listing {
    publisher_id: String,
    publisher_name: String,
    namespace: String,
}

fn read_listing(dir: &Path, expected_id: &str) -> Result<Listing, String> {
    let path = dir.join("listing.json");
    let raw = fs::read_to_string(&path)
        .map_err(|_| "缺少 listing.json（分发元数据：publisher / namespace）".to_string())?;
    let value: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("listing.json 不是合法 JSON：{e}"))?;
    let Some(obj) = value.as_object() else {
        return Err("listing.json 顶层必须是对象".into());
    };
    let known = ["schema", "id", "publisher", "namespace"];
    let unknown: Vec<&str> = obj
        .keys()
        .filter(|k| !known.contains(&k.as_str()))
        .map(|s| s.as_str())
        .collect();
    if !unknown.is_empty() {
        return Err(format!("listing.json 含未知字段：{}", unknown.join("、")));
    }
    if obj.get("schema").and_then(|v| v.as_u64()) != Some(1) {
        return Err("listing.schema 只支持 1".into());
    }
    let id = obj.get("id").and_then(|v| v.as_str()).unwrap_or("");
    if id != expected_id {
        return Err(format!(
            "listing.id（{id}）与目录 / 清单 id（{expected_id}）不一致"
        ));
    }
    let Some(publisher) = obj.get("publisher").and_then(|v| v.as_object()) else {
        return Err("listing.publisher 必须是对象（含 id 与 name）".into());
    };
    let publisher_id = publisher.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let publisher_name = publisher.get("name").and_then(|v| v.as_str()).unwrap_or("");
    if !is_valid_plugin_id(publisher_id) {
        return Err("publisher.id 非法（小写字母、数字、连字符，1–64 字符）".into());
    }
    if publisher_name.trim().is_empty() {
        return Err("publisher.name 不能为空".into());
    }
    let namespace = obj.get("namespace").and_then(|v| v.as_str()).unwrap_or("");
    if !is_valid_plugin_id(namespace) {
        return Err("namespace 非法（小写字母、数字、连字符，1–64 字符）".into());
    }
    Ok(Listing {
        publisher_id: publisher_id.to_string(),
        publisher_name: publisher_name.to_string(),
        namespace: namespace.to_string(),
    })
}

fn plg_11_check(
    asset: &mut AssetReport,
    manifest: &Manifest,
    listing: Option<&Result<Listing, String>>,
) {
    let listing = match listing {
        Some(Ok(listing)) => listing,
        Some(Err(err)) => {
            asset.push(
                "PLG-11",
                Status::Fail,
                format!("分发元数据缺失或不合法：{err}"),
            );
            return;
        }
        None => {
            asset.push("PLG-11", Status::Fail, "缺少分发元数据 listing.json");
            return;
        }
    };
    let operator = manifest
        .data
        .operator
        .as_deref()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or(listing.publisher_name.as_str());
    let permission_summary = if manifest.permissions.is_empty() {
        "无权限（0 条理由）".to_string()
    } else {
        format!(
            "{} 项权限 / {} 条理由",
            manifest.permissions.len(),
            manifest.permissions.len()
        )
    };
    let action_summary = if manifest.actions.is_empty() {
        String::new()
    } else {
        let bound = manifest
            .actions
            .iter()
            .filter(|action| action.binding.is_some())
            .count();
        format!(
            " · 能力动作 {} 项（绑定 {} 项）",
            manifest.actions.len(),
            bound
        )
    };
    asset.push(
        "PLG-11",
        Status::Pass,
        format!(
            "分发页六样齐全：权限 {permission_summary} · 数据去哪 {}（运营者 {operator}）· 跑在哪 {} · 框架版本 {} · 谁在运营 {operator}（发布者 {} / 命名空间 {}）{action_summary}",
            manifest.data.where_, manifest.runs, manifest.host_version, listing.publisher_name, listing.namespace
        ),
    );
}

fn plg_15_check(
    asset: &mut AssetReport,
    dir: &Path,
    seed_registry: Option<&Result<PublisherRegistry, String>>,
) {
    match seed_registry {
        None => asset.push(
            "PLG-15",
            Status::Pending,
            "未配置发布者注册表（信任根），无法验签；安装路径按未验证放行",
        ),
        Some(Err(err)) => asset.push(
            "PLG-15",
            Status::Fail,
            format!("发布者注册表加载失败：{err}"),
        ),
        Some(Ok(registry)) => match verify_package(dir, PackageKind::Plugin, registry) {
            Ok(verified) => asset.push(
                "PLG-15",
                Status::Pass,
                format!(
                    "签名有效：publisher={} · key={}… · artifact={}… · signedAt={}",
                    verified.publisher_id,
                    &verified.key_fingerprint[..12],
                    &verified.artifact_sha256[..12],
                    verified.signed_at
                ),
            ),
            Err(e) => asset.push("PLG-15", Status::Fail, format!("签名缺失或校验失败：{e}")),
        },
    }
}

fn bnd_06_check(
    asset: &mut AssetReport,
    dir: &Path,
    bundle: &BundleManifest,
    listings: &BTreeMap<String, Result<Listing, String>>,
) {
    let own = match read_listing(dir, &bundle.id) {
        Ok(listing) => listing,
        Err(err) => {
            asset.push(
                "BND-06",
                Status::Fail,
                format!("套件分发元数据缺失或不合法：{err}"),
            );
            return;
        }
    };
    let mut missing: Vec<&str> = Vec::new();
    let mut foreign: Vec<String> = Vec::new();
    for plugin_id in &bundle.plugins {
        match listings.get(plugin_id) {
            Some(Ok(listing)) => {
                if listing.publisher_id != own.publisher_id {
                    foreign.push(format!(
                        "{plugin_id}（{}/{}）",
                        listing.publisher_id, listing.publisher_name
                    ));
                }
            }
            _ => missing.push(plugin_id.as_str()),
        }
    }
    if !missing.is_empty() {
        asset.push(
            "BND-06",
            Status::Fail,
            format!(
                "包内插件缺少分发元数据（listing.json）：{}",
                missing.join("、")
            ),
        );
    } else if !foreign.is_empty() {
        asset.push(
            "BND-06",
            Status::Warn,
            format!(
                "套件发布者 {}（{}）与第三方插件 {} 不同：套件不得替其改清单 / 权限，需人工复核授权",
                own.publisher_name,
                own.namespace,
                foreign.join("、")
            ),
        );
    } else {
        asset.push(
            "BND-06",
            Status::Pass,
            format!(
                "套件发布者 {}（{} / 命名空间 {}）与包内 {} 个插件发布者一致，清单与权限归各插件作者",
                own.publisher_name,
                own.publisher_id,
                own.namespace,
                bundle.plugins.len()
            ),
        );
    }
}

fn entry_checks(asset: &mut AssetReport, dir: &Path, manifest: &Manifest) {
    let mut problems: Vec<String> = Vec::new();
    let mut present: Vec<String> = Vec::new();

    if let Some(link) = has_symlink(dir) {
        problems.push(format!("包内不允许符号链接：{}", link.display()));
    }

    let canonical_dir = fs::canonicalize(dir).ok();
    let entries: [(&str, Option<&String>); 3] = [
        ("panel", manifest.panel.as_ref()),
        ("engine", manifest.engine.as_ref()),
        ("main", manifest.main.as_ref()),
    ];
    for (label, rel) in entries {
        let Some(rel) = rel else { continue };
        let path = dir.join(rel);
        let Ok(canonical) = fs::canonicalize(&path) else {
            problems.push(format!("{label} 入口文件不存在：{rel}"));
            continue;
        };
        if let Some(base) = &canonical_dir {
            if !canonical.starts_with(base) {
                problems.push(format!("{label} 入口越出插件包：{rel}"));
                continue;
            }
        }
        if !canonical.is_file() {
            problems.push(format!("{label} 入口不是文件：{rel}"));
            continue;
        }
        if label == "engine" {
            let magic = fs::read(&canonical)
                .map(|b| b.len() >= 4 && &b[..4] == b"\0asm")
                .unwrap_or(false);
            if !magic {
                problems.push(format!(
                    "engine 入口不是 WebAssembly 模块（缺 \\0asm 魔数）：{rel}"
                ));
                continue;
            }
        }
        present.push(format!("{label}={rel}"));
    }

    if problems.is_empty() {
        let detail = if present.is_empty() {
            "无代码入口（仅清单声明）".to_string()
        } else {
            present.join(" · ")
        };
        asset.push(
            "PLG-08",
            Status::Pass,
            format!("入口齐备且位于包内：{detail}"),
        );
    } else {
        asset.push("PLG-08", Status::Fail, problems.join("；"));
    }
}

fn panel_checks(asset: &mut AssetReport, dir: &Path, manifest: &Manifest) {
    let Some(panel) = &manifest.panel else {
        asset.push("PLG-07", Status::Pass, "无面板入口（不适用面板隔离检查）");
        return;
    };
    let Ok(html) = fs::read_to_string(dir.join(panel)) else {
        asset.push("PLG-07", Status::Warn, "面板入口无法读取，交由 PLG-08 处理");
        return;
    };
    let mut notes = html_external_notes(&html);
    notes.extend(
        js_risky_patterns(&html)
            .into_iter()
            .map(|p| format!("含模式 {p}")),
    );
    if notes.is_empty() {
        asset.push(
            "PLG-07",
            Status::Pass,
            "面板未见外链 / iframe / 危险内联模式（启发式）",
        );
    } else {
        asset.push(
            "PLG-07",
            Status::Warn,
            format!("需人工确认：{}", notes.join("；")),
        );
    }
}

fn classify_risk(manifest: &Manifest) -> Vec<&'static str> {
    let mut reasons: Vec<&'static str> = Vec::new();
    if manifest.runs == "remote-entry" {
        reasons.push("远程入口");
    }
    for perm in &manifest.permissions {
        match perm.id.as_str() {
            "network" => reasons.push("联网"),
            "export-external" => reasons.push("导出到外部位置"),
            "device-hardware" => reasons.push("本机硬件"),
            _ => {}
        }
    }
    if !manifest.background_jobs.is_empty() || manifest.needs.contains_key("background-jobs") {
        reasons.push("后台任务");
    }
    if manifest.provides.iter().any(|r| r == "layout-editor") {
        reasons.push("替换布局器");
    }
    if manifest.provides.iter().any(|r| r == "console-section")
        && manifest.console_apis.iter().any(|a| a == "users.manage")
    {
        reasons.push("控制台写槽位");
    }
    reasons.sort_unstable();
    reasons.dedup();
    reasons
}

fn check_plugin(
    dir: &Path,
    id_override: Option<&str>,
    host_version: &str,
    known_ids: &BTreeSet<String>,
    listings: &BTreeMap<String, Result<Listing, String>>,
    seed_registry: Option<&Result<PublisherRegistry, String>>,
) -> (AssetReport, Option<Manifest>) {
    let id = id_override.map(str::to_string).unwrap_or_else(|| {
        dir.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string()
    });
    let mut asset = AssetReport::new("plugin", &id);
    let manifest_path = dir.join("plugin.json");
    let Ok(raw) = fs::read_to_string(&manifest_path) else {
        asset.push("PLG-01", Status::Fail, "缺少 plugin.json");
        return (asset, None);
    };

    // 未知字段检查：内核结构体默认忽略未知字段，验收标准要求「无未知字段」，在这里补上。
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) {
        if let Some(obj) = value.as_object() {
            let unknown: Vec<&String> = obj
                .keys()
                .filter(|k| !KNOWN_MANIFEST_KEYS.contains(&k.as_str()))
                .collect();
            if !unknown.is_empty() {
                let list = unknown
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join("、");
                asset.push("PLG-01", Status::Fail, format!("清单含未知字段：{list}"));
                return (asset, None);
            }
        }
    }

    let manifest = match Manifest::from_json_str(&raw) {
        Ok(m) => m,
        Err(err) => {
            asset.push("PLG-01", Status::Fail, format!("清单校验失败：{err}"));
            return (asset, None);
        }
    };
    asset.name = manifest.name.clone();

    asset.push(
        "PLG-01",
        Status::Pass,
        format!(
            "清单合法（schema {} · id {} · version {} · runs {}）",
            manifest.schema, manifest.id, manifest.version, manifest.runs
        ),
    );

    // PLG-02：宿主版本 + 依赖可解析
    let host_ok = manifest.host_version_ok(host_version);
    let missing_deps: Vec<&str> = manifest
        .requires
        .iter()
        .filter(|d| !known_ids.contains(d.as_str()))
        .map(|s| s.as_str())
        .collect();
    if host_ok && missing_deps.is_empty() {
        asset.push(
            "PLG-02",
            Status::Pass,
            format!(
                "hostVersion {} 覆盖宿主 {}；requires {} 项均可解析",
                manifest.host_version,
                host_version,
                manifest.requires.len()
            ),
        );
    } else {
        let mut problems = Vec::new();
        if !host_ok {
            problems.push(format!(
                "hostVersion {} 不覆盖宿主 {}",
                manifest.host_version, host_version
            ));
        }
        if !missing_deps.is_empty() {
            problems.push(format!(
                "requires 引用未知插件：{}",
                missing_deps.join("、")
            ));
        }
        asset.push("PLG-02", Status::Fail, problems.join("；"));
    }

    // PLG-03：needs↔permissions 映射（内核校验已强制），未用权限需人工/运行时复核
    asset.push(
        "PLG-03",
        Status::Pass,
        "needs↔permissions 映射齐全（内核校验）",
    );
    if !manifest.permissions.is_empty() {
        asset.push(
            "PLG-03",
            Status::Manual,
            format!(
                "未用到的权限不申请：需人工 / 运行时复核（已声明 {} 条）",
                manifest.permissions.len()
            ),
        );
    }

    // PLG-04：权限理由文案
    if manifest.permissions.is_empty() {
        asset.push("PLG-04", Status::Pass, "无权限声明");
    } else {
        let whys = manifest
            .permissions
            .iter()
            .map(|p| format!("{}=「{}」", p.id, p.why))
            .collect::<Vec<_>>()
            .join("；");
        asset.push(
            "PLG-04",
            Status::Manual,
            format!("理由文案需按「谁、收集什么、为了哪个功能」复核：{whys}"),
        );
    }

    // PLG-05：不得功能换权限 / 诱导授权
    if manifest.permissions.is_empty() {
        asset.push("PLG-05", Status::Pass, "无权限声明");
    } else {
        asset.push(
            "PLG-05",
            Status::Manual,
            "不得以功能换权限 / 诱导授权：人工复核",
        );
    }

    // PLG-06：数据归属与运营者
    asset.push(
        "PLG-06",
        Status::Pass,
        format!(
            "data.where={} · operator={}",
            manifest.data.where_,
            manifest.data.operator.as_deref().unwrap_or("null")
        ),
    );

    panel_checks(&mut asset, dir, &manifest);
    entry_checks(&mut asset, dir, &manifest);

    asset.push(
        "PLG-09",
        Status::Pending,
        "生命周期契约测试（L1：装→授权→启用→卸载→重装不复活授权、keeps 保留）未实现",
    );
    asset.push(
        "PLG-10",
        Status::Pending,
        "双宿主主流程契约测试（L1）未实现",
    );
    plg_11_check(&mut asset, &manifest, listings.get(&id));
    asset.push(
        "PLG-12",
        Status::Pending,
        "授权被拒后降级且不再弹窗（L1）未实现",
    );
    asset.push(
        "PLG-13",
        Status::Pending,
        "内核级更新契约已在 L1 覆盖（验签/暂存确认/权限扩张重新同意/控制权变更重置）；单个插件待有可升级版本时逐插件认证",
    );

    let reasons = classify_risk(&manifest);
    if reasons.is_empty() {
        asset.risk = Some("低".to_string());
        asset.push(
            "PLG-14",
            Status::Pass,
            "风险分层：低 → 过自动门禁即自助认证（无人审）",
        );
    } else {
        asset.risk = Some("高".to_string());
        asset.push(
            "PLG-14",
            Status::Pass,
            format!(
                "风险分层：高（{}）→ 人工复核 + 两宿主证据 + 上架后重点巡检",
                reasons.join("、")
            ),
        );
    }

    plg_15_check(&mut asset, dir, seed_registry);

    (asset, Some(manifest))
}

fn bundle_dir_has_embedded_code(dir: &Path) -> Vec<String> {
    let mut hits = Vec::new();
    let mut files = Vec::new();
    walk_files(dir, &mut files);
    for file in files {
        let rel = file.strip_prefix(dir).unwrap_or(&file);
        if rel == Path::new("bundle.json") {
            continue;
        }
        let name = file.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name == "plugin.json" {
            hits.push(format!("内嵌插件清单：{}", rel.display()));
            continue;
        }
        let ext = file
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();
        if CODE_EXTENSIONS.contains(&ext.as_str()) {
            hits.push(format!("可疑代码文件：{}", rel.display()));
        }
    }
    hits
}

fn check_bundle(
    dir: &Path,
    plugin_reports: &BTreeMap<String, AssetReport>,
    plugin_manifests: &BTreeMap<String, Manifest>,
    listings: &BTreeMap<String, Result<Listing, String>>,
) -> AssetReport {
    let id = dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();
    let mut asset = AssetReport::new("bundle", &id);
    let bundle_path = dir.join("bundle.json");
    let Ok(raw) = fs::read_to_string(&bundle_path) else {
        asset.push("BND-01", Status::Fail, "缺少 bundle.json");
        return asset;
    };
    let bundle = match BundleManifest::from_file(&bundle_path) {
        Ok(b) => b,
        Err(err) => {
            asset.push(
                "BND-01",
                Status::Fail,
                format!("bundle 清单校验失败：{err}"),
            );
            return asset;
        }
    };
    asset.name = bundle.name.clone();

    let embedded = bundle_dir_has_embedded_code(dir);
    if embedded.is_empty() {
        asset.push(
            "BND-01",
            Status::Pass,
            format!(
                "bundle 清单合法（引用 {} 个插件）且目录无内嵌插件代码",
                bundle.plugins.len()
            ),
        );
    } else {
        asset.push(
            "BND-01",
            Status::Fail,
            format!("套件目录不得内嵌插件代码：{}", embedded.join("；")),
        );
    }

    // BND-02：逐插件溯源 + 最高风险继承
    let mut missing: Vec<&str> = Vec::new();
    let mut failing_plugins: Vec<String> = Vec::new();
    let mut pending_plugins: Vec<String> = Vec::new();
    let mut any_high_risk = false;
    for plugin_id in &bundle.plugins {
        match plugin_reports.get(plugin_id) {
            None => missing.push(plugin_id.as_str()),
            Some(report) => {
                if report.risk.as_deref() == Some("高") {
                    any_high_risk = true;
                }
                if report.has_failure() {
                    let rules: Vec<&str> = report
                        .findings
                        .iter()
                        .filter(|f| f.status == Status::Fail)
                        .map(|f| f.rule.as_str())
                        .collect();
                    failing_plugins.push(format!("{plugin_id}({})", rules.join(",")));
                } else if report.count(Status::Manual) > 0 || report.count(Status::Pending) > 0 {
                    pending_plugins.push(plugin_id.clone());
                }
            }
        }
    }
    let risk_label = if any_high_risk { "高" } else { "低" };
    if !missing.is_empty() || !failing_plugins.is_empty() {
        let mut parts = Vec::new();
        if !missing.is_empty() {
            parts.push(format!("引用的插件不在插件目录：{}", missing.join("、")));
        }
        if !failing_plugins.is_empty() {
            parts.push(format!("包内插件未通过 L0：{}", failing_plugins.join("、")));
        }
        asset.push(
            "BND-02",
            Status::Fail,
            format!("{}（整体风险={risk_label}）", parts.join("；")),
        );
    } else if !pending_plugins.is_empty() {
        asset.push(
            "BND-02",
            Status::Warn,
            format!(
                "包内插件 {} 尚有 待人工 / 待 L1 项（整体风险=最高继承 {risk_label}）",
                pending_plugins.join("、")
            ),
        );
    } else {
        asset.push(
            "BND-02",
            Status::Pass,
            format!("包内插件全部存在且过 L0（整体风险=最高继承 {risk_label}）"),
        );
    }

    // BND-03：required / optional 区分（bundle 清单必须显式声明 optionalPlugins）
    let declares_optional = serde_json::from_str::<serde_json::Value>(&raw)
        .ok()
        .and_then(|v| v.as_object().map(|o| o.contains_key("optionalPlugins")))
        .unwrap_or(false);
    if declares_optional {
        let optional = bundle.optional_plugins.len();
        let required = bundle.plugins.len().saturating_sub(optional);
        asset.push(
            "BND-03",
            Status::Pass,
            format!("必需 {required} / 可选 {optional}（optionalPlugins 已声明且为 plugins 子集）"),
        );
    } else {
        asset.push(
            "BND-03",
            Status::Fail,
            "bundle 清单缺少 optionalPlugins 字段，无法区分必需与可选插件（BND-03 要求显式声明，空数组也要写）",
        );
    }

    asset.push(
        "BND-04",
        Status::Pending,
        "一次总同意页 + 逐插件授权需商城 / 宿主 UI（宿主已有 apply→grant→enable 流程）",
    );

    // BND-05 / THM-01：布局数据 + 计数
    let total_permissions: usize = bundle
        .plugins
        .iter()
        .filter_map(|id| plugin_manifests.get(id))
        .map(|m| m.permissions.len())
        .sum();
    let layout_path = dir.join("layout.json");
    if layout_path.is_file() {
        match fs::read_to_string(&layout_path)
            .map_err(|e| format!("读取 layout.json 失败：{e}"))
            .and_then(|text| Layout::from_json_str(&text).map_err(|e| format!("布局校验失败：{e}")))
        {
            Ok(layout) => {
                let mut components: BTreeSet<String> =
                    DESKTOP_COMPONENTS.iter().map(|s| s.to_string()).collect();
                // 宿主扩展组件（`namespace-suffix` 形态，如产品面板）由宿主 profile 在运行时提供，
                // 静态验收按其形状放行；核心组件仍严格比对 DESKTOP_COMPONENTS。
                for kind in layout.referenced_kinds() {
                    if crate::layout::is_extension_component(&kind) {
                        components.insert(kind);
                    }
                }
                let host_check = layout.validate_against_host(&components);
                let referenced = layout.referenced_plugins();
                let stray: Vec<&str> = referenced
                    .iter()
                    .filter(|p| !bundle.plugins.contains(*p))
                    .map(|s| s.as_str())
                    .collect();
                let mut problems = Vec::new();
                if let Err(err) = host_check {
                    problems.push(format!("布局组件不在宿主目录：{err}"));
                }
                if !stray.is_empty() {
                    problems.push(format!("布局引用了不在套件内的插件：{}", stray.join("、")));
                }
                if problems.is_empty() {
                    asset.push(
                        "BND-05",
                        Status::Pass,
                        format!(
                            "含 {} 个插件、共 {} 项权限；layout.json 校验通过（引用的插件均在套件内）",
                            bundle.plugins.len(),
                            total_permissions
                        ),
                    );
                    asset.push(
                        "THM-01",
                        Status::Pass,
                        "布局为纯数据：schema / 组件目录 / 属性白名单校验通过",
                    );
                } else {
                    let msg = problems.join("；");
                    asset.push(
                        "BND-05",
                        Status::Fail,
                        format!(
                            "含 {} 个插件、共 {} 项权限；{msg}",
                            bundle.plugins.len(),
                            total_permissions
                        ),
                    );
                    asset.push("THM-01", Status::Fail, msg);
                }
            }
            Err(err) => {
                asset.push("BND-05", Status::Fail, err.clone());
                asset.push("THM-01", Status::Fail, format!("布局不是合法纯数据：{err}"));
            }
        }
    } else {
        asset.push(
            "BND-05",
            Status::Pass,
            format!(
                "含 {} 个插件、共 {} 项权限；无 layout.json（仅插件组合）",
                bundle.plugins.len(),
                total_permissions
            ),
        );
    }

    bnd_06_check(&mut asset, dir, &bundle, listings);

    asset
}

/// 单个插件包的 L0 静态检查（审核台提交预检用，ADR 0074）：以清单 `id` 为准，不要求目录名等于 id。
/// 只解析单包：`requires` 引用的依赖不视为已知（含依赖的插件需先处理依赖关系）；
/// `registry` 为 None 时 PLG-15 保持 Pending（未配置信任根，不判失败）。
pub fn check_plugin_package(
    dir: &Path,
    host_version: &str,
    registry: Option<&PublisherRegistry>,
) -> AssetReport {
    let manifest_id = Manifest::from_file(&dir.join("plugin.json"))
        .map(|manifest| manifest.id)
        .ok();
    let id = manifest_id
        .or_else(|| {
            dir.file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "unknown".to_string());
    let mut known_ids = BTreeSet::new();
    known_ids.insert(id.clone());
    let mut listings = BTreeMap::new();
    listings.insert(id.clone(), read_listing(dir, &id));
    let registry_result = registry.cloned().map(Ok);
    let (report, _manifest) = check_plugin(
        dir,
        Some(&id),
        host_version,
        &known_ids,
        &listings,
        registry_result.as_ref(),
    );
    report
}

/// 检查给定插件目录与套件目录，返回 L0 报告（按 id 排序；插件在前、套件在后）。
pub fn check_repo(plugins_dir: &Path, bundles_dir: &Path, host_version: &str) -> Report {
    let plugin_dirs = sorted_subdirs(plugins_dir);
    let known_ids: BTreeSet<String> = plugin_dirs
        .iter()
        .filter_map(|d| {
            d.file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.to_string())
        })
        .collect();
    let plugin_listings: BTreeMap<String, Result<Listing, String>> = plugin_dirs
        .iter()
        .map(|d| {
            let id = d
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string();
            let result = read_listing(d, &id);
            (id, result)
        })
        .collect();
    // 种子发布者注册表与插件目录同级（fixtures/publisher-registry.json）；缺失时签名项保持待办。
    let seed_registry: Option<Result<PublisherRegistry, String>> = plugins_dir
        .parent()
        .map(|parent| parent.join("fixtures").join("publisher-registry.json"))
        .filter(|path| path.is_file())
        .map(|path| {
            PublisherRegistry::load(&path)
                .map_err(|e| e.to_string())
                .and_then(|loaded| loaded.ok_or_else(|| "注册表为空".to_string()))
        });

    let mut assets: Vec<AssetReport> = Vec::new();
    let mut plugin_reports: BTreeMap<String, AssetReport> = BTreeMap::new();
    let mut plugin_manifests: BTreeMap<String, Manifest> = BTreeMap::new();

    for dir in &plugin_dirs {
        let (report, manifest) = check_plugin(
            dir,
            None,
            host_version,
            &known_ids,
            &plugin_listings,
            seed_registry.as_ref(),
        );
        if let Some(m) = manifest {
            plugin_manifests.insert(report.id.clone(), m);
        }
        plugin_reports.insert(report.id.clone(), report.clone());
        assets.push(report);
    }

    for dir in sorted_subdirs(bundles_dir) {
        let report = check_bundle(&dir, &plugin_reports, &plugin_manifests, &plugin_listings);
        assets.push(report);
    }

    Report {
        standard_version: STANDARD_VERSION.to_string(),
        host_version: host_version.to_string(),
        plugins_dir: plugins_dir.display().to_string(),
        bundles_dir: bundles_dir.display().to_string(),
        assets,
        l1: None,
    }
}
