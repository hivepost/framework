//! 站点状态与覆盖升级自动迁移（发行包 zip 的升级语义）。
//!
//! 发行包解压到站点目录（覆盖）只替换程序与内置资产，`config/hivepost.json`、`data/`、
//! 用户新增的主题/插件/应用原样保留。下次启动时本模块负责「站点侧自动迁移」：
//!
//! 1. 读取 `<site>/data/site-state.json`（不存在 = 首次启动或旧站点升级基线）；
//! 2. 拒绝降级：状态里的程序版本高于当前程序（`site.version-ahead`）、或数据 schema
//!    高于当前程序支持的 schema（`site.state-ahead`）时 fail-closed，不碰数据和配置；
//! 3. 按版本号顺序执行尚未应用的站点迁移（`SITE_MIGRATIONS`）；
//! 4. 原子写回状态（程序版本 + 站点 schema + 本次应用的迁移名），供下次升级判定。
//!
//! 数据库 schema 迁移由平台底座在连接数据库时自动完成（`PlatformDb::open`），
//! 内核状态对齐由 `Kernel::align_state` 自动完成；本模块补的是站点目录这一层的版本与迁移。

use std::fs;
use std::path::PathBuf;

use hivepost_core::error::KernelError;
use serde::{Deserialize, Serialize};

use crate::site::SiteLayout;

/// 站点状态文件（相对站点根；位于 `data/` 下，覆盖升级不会删除）。
pub const SITE_STATE_REL_PATH: &str = "data/site-state.json";
/// 站点状态文件名（位于 `<site>/data/`）。
pub const SITE_STATE_FILE: &str = "site-state.json";
/// 当前程序支持的站点数据 schema 版本（最后一个站点迁移的版本号）。
pub const SITE_STATE_SCHEMA: u32 = 1;

/// 站点状态（`data/site-state.json`）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SiteState {
    pub schema: u32,
    /// 最近一次启动（或升级）时的程序版本。
    pub version: String,
    /// 当前版本之前运行的程序版本（仅版本发生变化时记录）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<String>,
    /// 最近一次升级实际应用的站点迁移名（按应用顺序）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_migrations: Vec<String>,
}

/// 启动期站点升级检查的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteUpgradeReport {
    /// 状态文件此前不存在（全新站点，或从无状态文件的旧站点升级）。
    pub fresh: bool,
    pub from_version: Option<String>,
    pub to_version: String,
    pub from_schema: u32,
    pub to_schema: u32,
    pub applied_migrations: Vec<String>,
}

impl SiteUpgradeReport {
    /// 程序版本与上次运行不同。
    pub fn version_changed(&self) -> bool {
        self.from_version.as_deref() != Some(self.to_version.as_str())
    }

    /// 既有站点从旧版本升级到当前版本（不含全新初始化）。
    pub fn upgraded(&self) -> bool {
        !self.fresh && self.version_changed()
    }
}

/// 站点迁移一步：版本号连续递增，`apply` 必须幂等（中途失败重跑安全）。
struct SiteMigration {
    version: u32,
    name: &'static str,
    apply: fn(&SiteLayout) -> Result<(), KernelError>,
}

/// 站点迁移列表（按版本号升序、从 1 起连续）。
const SITE_MIGRATIONS: &[SiteMigration] = &[SiteMigration {
    version: 1,
    name: "site_state_baseline",
    apply: migrate_baseline,
}];

/// 基线迁移：落盘站点标准目录布局（`config`/`data`/`themes`/`plugins`/`apps`/`backups`/`logs`）
/// 与站点状态标记。1D-1 之前/无状态文件的站点靠它补齐新增目录。
fn migrate_baseline(layout: &SiteLayout) -> Result<(), KernelError> {
    layout.ensure_dirs()
}

/// 站点状态文件路径。
pub fn site_state_path(layout: &SiteLayout) -> PathBuf {
    layout.data_dir().join(SITE_STATE_FILE)
}

/// 读取站点状态：文件不存在返回 `Ok(None)`；存在但损坏/缺字段则报错（fail-closed）。
pub fn load_site_state(layout: &SiteLayout) -> Result<Option<SiteState>, KernelError> {
    let path = site_state_path(layout);
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(KernelError::coded(
                "site.state",
                format!("读取站点状态失败（{}）：{err}", path.display()),
            ))
        }
    };
    let state: SiteState = serde_json::from_str(&raw).map_err(|e| {
        KernelError::coded(
            "site.state",
            format!("站点状态文件不是合法 JSON（{}）：{e}", path.display()),
        )
    })?;
    if state.schema == 0 || state.version.trim().is_empty() {
        return Err(KernelError::coded(
            "site.state",
            "站点状态文件缺少 schema 或 version",
        ));
    }
    Ok(Some(state))
}

/// 原子写入站点状态（临时文件 + rename；Unix 下 0644）。
fn save_site_state(layout: &SiteLayout, state: &SiteState) -> Result<(), KernelError> {
    layout.ensure_dirs()?;
    let data_dir = layout.data_dir();
    let path = site_state_path(layout);
    let tmp = data_dir.join(format!("{SITE_STATE_FILE}.tmp"));
    let raw = serde_json::to_string_pretty(state)
        .map_err(|e| KernelError::coded("site.io", format!("序列化站点状态失败：{e}")))?;
    fs::write(&tmp, raw)
        .map_err(|e| KernelError::coded("site.io", format!("写入站点状态失败：{e}")))?;
    if path.exists() {
        let _ = fs::remove_file(&path);
    }
    fs::rename(&tmp, &path)
        .map_err(|e| KernelError::coded("site.io", format!("替换站点状态失败：{e}")))?;
    Ok(())
}

/// 启动期站点升级：校验降级/超前、执行待应用站点迁移并原子写回状态。
/// 已是当前版本且无待执行迁移时不做任何写入。
pub fn apply_site_upgrade(
    layout: &SiteLayout,
    program_version: &str,
) -> Result<SiteUpgradeReport, KernelError> {
    debug_assert_eq!(
        SITE_MIGRATIONS.last().map(|migration| migration.version),
        Some(SITE_STATE_SCHEMA),
        "SITE_STATE_SCHEMA 必须等于最后一个站点迁移的版本号"
    );
    apply_site_upgrade_with(layout, program_version, SITE_MIGRATIONS)
}

fn apply_site_upgrade_with(
    layout: &SiteLayout,
    program_version: &str,
    migrations: &[SiteMigration],
) -> Result<SiteUpgradeReport, KernelError> {
    let program_version = program_version.trim();
    if program_version.is_empty() {
        return Err(KernelError::coded(
            "site.state",
            "当前程序版本不能为空，无法进行站点升级检查",
        ));
    }
    validate_migrations(migrations)?;
    let target_schema = migrations
        .last()
        .map(|migration| migration.version)
        .unwrap_or(0);
    let state = load_site_state(layout)?;
    let fresh = state.is_none();
    let from_version = state.as_ref().map(|s| s.version.clone());
    let from_schema = state.as_ref().map(|s| s.schema).unwrap_or(0);
    if from_schema > target_schema {
        return Err(KernelError::coded(
            "site.state-ahead",
            format!(
                "站点数据 schema v{from_schema} 高于当前程序支持的 v{target_schema}；请使用更新的程序，拒绝降级启动"
            ),
        ));
    }
    if let Some(previous) = &from_version {
        if version_is_newer(previous, program_version) {
            return Err(KernelError::coded(
                "site.version-ahead",
                format!(
                    "站点上次由更高版本 {previous} 运行（当前程序 {program_version}）；拒绝降级启动，请换回 {previous} 或更高版本的程序"
                ),
            ));
        }
    }
    let mut schema = from_schema;
    let mut applied = Vec::new();
    for migration in migrations {
        if migration.version <= schema {
            continue;
        }
        (migration.apply)(layout)?;
        schema = migration.version;
        applied.push(migration.name.to_string());
    }
    if schema < target_schema {
        return Err(KernelError::coded(
            "site.state",
            format!("站点迁移列表不完整：最高迁移 v{schema}，当前程序要求 v{target_schema}"),
        ));
    }
    let version_changed = fresh || from_version.as_deref() != Some(program_version);
    if !version_changed && applied.is_empty() {
        return Ok(SiteUpgradeReport {
            fresh,
            from_version,
            to_version: program_version.to_string(),
            from_schema,
            to_schema: schema,
            applied_migrations: applied,
        });
    }
    layout.ensure_dirs()?;
    let next = SiteState {
        schema: target_schema,
        version: program_version.to_string(),
        previous_version: if !fresh && version_changed {
            from_version.clone()
        } else {
            None
        },
        applied_migrations: applied.clone(),
    };
    save_site_state(layout, &next)?;
    Ok(SiteUpgradeReport {
        fresh,
        from_version,
        to_version: program_version.to_string(),
        from_schema,
        to_schema: target_schema,
        applied_migrations: applied,
    })
}

fn validate_migrations(migrations: &[SiteMigration]) -> Result<(), KernelError> {
    for (index, migration) in migrations.iter().enumerate() {
        let expected = index as u32 + 1;
        if migration.version != expected || migration.name.trim().is_empty() {
            return Err(KernelError::coded(
                "site.state",
                format!(
                    "站点迁移列表必须从版本 1 起连续递增；期望 {expected}，实际 {}",
                    migration.version
                ),
            ));
        }
    }
    Ok(())
}

/// 解析 `x.y` / `x.y.z`（忽略 `-`/`+` 后缀），无法解析时返回 `None`。
fn parse_version(raw: &str) -> Option<(u64, u64, u64)> {
    let core = raw.trim().split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// `candidate` 是否严格高于 `current`（任一方不可解析时视为不高于，仅靠不等判定升级）。
fn version_is_newer(candidate: &str, current: &str) -> bool {
    match (parse_version(candidate), parse_version(current)) {
        (Some(candidate), Some(current)) => candidate > current,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::site::SITE_CONFIG_REL_PATH;
    use std::sync::atomic::{AtomicU32, Ordering};
    use tempfile::tempdir;

    const VERSION: &str = "0.3.0";

    fn legacy_site(layout: &SiteLayout) {
        // 模拟 1D-1 时代已安装站点：有配置与数据文件，但没有站点状态文件。
        fs::create_dir_all(layout.root().join("config")).unwrap();
        fs::create_dir_all(layout.data_dir()).unwrap();
        fs::write(
            layout.root().join(SITE_CONFIG_REL_PATH),
            r#"{"schema":1,"listen":"127.0.0.1:4318","databaseUrl":"postgres://a:b@127.0.0.1:5432/db?sslmode=disable"}"#,
        )
        .unwrap();
        fs::write(layout.data_dir().join("keep.txt"), "user-data").unwrap();
    }

    #[test]
    fn baseline_initializes_legacy_site_without_touching_user_files() {
        let tmp = tempdir().unwrap();
        let layout = SiteLayout::new(tmp.path());
        legacy_site(&layout);

        let report = apply_site_upgrade(&layout, VERSION).unwrap();
        assert!(report.fresh);
        assert_eq!(report.from_version, None);
        assert_eq!(report.to_version, VERSION);
        assert_eq!(report.from_schema, 0);
        assert_eq!(report.to_schema, SITE_STATE_SCHEMA);
        assert_eq!(report.applied_migrations, vec!["site_state_baseline"]);
        assert!(!report.upgraded());

        let state = load_site_state(&layout).unwrap().unwrap();
        assert_eq!(state.schema, SITE_STATE_SCHEMA);
        assert_eq!(state.version, VERSION);
        assert_eq!(state.previous_version, None);
        assert_eq!(state.applied_migrations, vec!["site_state_baseline"]);
        assert_eq!(
            fs::read_to_string(layout.data_dir().join("keep.txt")).unwrap(),
            "user-data"
        );
        for dir in [
            layout.themes_dir(),
            layout.plugins_dir(),
            layout.apps_dir(),
            layout.backups_dir(),
            layout.logs_dir(),
        ] {
            assert!(dir.is_dir(), "基线迁移应补齐站点目录：{}", dir.display());
        }
    }

    #[test]
    fn same_version_restart_is_a_noop_and_does_not_rewrite_state() {
        let tmp = tempdir().unwrap();
        let layout = SiteLayout::new(tmp.path());
        let first = apply_site_upgrade(&layout, VERSION).unwrap();
        assert!(first.fresh);
        let path = site_state_path(&layout);
        let raw_before = fs::read_to_string(&path).unwrap();
        assert_eq!(
            load_site_state(&layout)
                .unwrap()
                .unwrap()
                .applied_migrations,
            vec!["site_state_baseline"]
        );

        let second = apply_site_upgrade(&layout, VERSION).unwrap();
        assert!(!second.fresh);
        assert_eq!(second.from_version.as_deref(), Some(VERSION));
        assert!(second.applied_migrations.is_empty());
        assert!(!second.version_changed());
        assert_eq!(fs::read_to_string(&path).unwrap(), raw_before);
    }

    #[test]
    fn older_state_version_upgrades_and_records_previous_version() {
        let tmp = tempdir().unwrap();
        let layout = SiteLayout::new(tmp.path());
        apply_site_upgrade(&layout, VERSION).unwrap();
        let mut state = load_site_state(&layout).unwrap().unwrap();
        state.version = "0.2.0".into();
        state.previous_version = None;
        state.applied_migrations.clear();
        save_site_state(&layout, &state).unwrap();

        let report = apply_site_upgrade(&layout, VERSION).unwrap();
        assert!(report.upgraded());
        assert_eq!(report.from_version.as_deref(), Some("0.2.0"));
        assert_eq!(report.to_version, VERSION);
        assert!(report.applied_migrations.is_empty());

        let state = load_site_state(&layout).unwrap().unwrap();
        assert_eq!(state.version, VERSION);
        assert_eq!(state.previous_version.as_deref(), Some("0.2.0"));
        assert!(state.applied_migrations.is_empty());
    }

    #[test]
    fn pending_site_migrations_run_in_order_before_state_is_written() {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        fn mark_one(layout: &SiteLayout) -> Result<(), KernelError> {
            COUNTER.fetch_add(1, Ordering::SeqCst);
            fs::create_dir_all(layout.data_dir()).unwrap();
            fs::write(layout.data_dir().join("m1"), "1").unwrap();
            Ok(())
        }
        fn mark_two(layout: &SiteLayout) -> Result<(), KernelError> {
            COUNTER.fetch_add(10, Ordering::SeqCst);
            fs::create_dir_all(layout.data_dir()).unwrap();
            fs::write(layout.data_dir().join("m2"), "2").unwrap();
            Ok(())
        }
        let migrations = [
            SiteMigration {
                version: 1,
                name: "one",
                apply: mark_one,
            },
            SiteMigration {
                version: 2,
                name: "two",
                apply: mark_two,
            },
        ];
        let tmp = tempdir().unwrap();
        let layout = SiteLayout::new(tmp.path());
        // 只应用第一个迁移（模拟旧程序停在了 v1）。
        apply_site_upgrade_with(&layout, "0.3.0", &migrations[..1]).unwrap();
        assert_eq!(COUNTER.load(Ordering::SeqCst), 1);

        // 新程序（最大迁移 v2）启动：只执行待应用的 v2，并按顺序记录。
        let report = apply_site_upgrade_with(&layout, "0.4.0", &migrations).unwrap();
        assert!(report.upgraded());
        assert_eq!(report.from_schema, 1);
        assert_eq!(report.to_schema, 2);
        assert_eq!(report.applied_migrations, vec!["two"]);
        assert_eq!(COUNTER.load(Ordering::SeqCst), 11);
        let state = load_site_state(&layout).unwrap().unwrap();
        assert_eq!(state.schema, 2);
        assert_eq!(state.version, "0.4.0");
        assert_eq!(state.previous_version.as_deref(), Some("0.3.0"));
    }

    #[test]
    fn failing_migration_fails_closed_without_writing_state() {
        fn boom(_layout: &SiteLayout) -> Result<(), KernelError> {
            Err(KernelError::coded("site.io", "模拟迁移失败"))
        }
        let migrations = [SiteMigration {
            version: 1,
            name: "boom",
            apply: boom,
        }];
        let tmp = tempdir().unwrap();
        let layout = SiteLayout::new(tmp.path());
        let err = apply_site_upgrade_with(&layout, VERSION, &migrations).unwrap_err();
        assert_eq!(err.code(), Some("site.io"));
        assert!(!site_state_path(&layout).exists());
    }

    #[test]
    fn downgrade_corrupt_and_ahead_states_fail_closed() {
        let tmp = tempdir().unwrap();
        let layout = SiteLayout::new(tmp.path());
        layout.ensure_dirs().unwrap();
        let path = site_state_path(&layout);

        // 数据 schema 超前：拒绝降级启动。
        fs::write(&path, r#"{"schema":99,"version":"0.3.0"}"#).unwrap();
        let err = apply_site_upgrade(&layout, VERSION).unwrap_err();
        assert_eq!(err.code(), Some("site.state-ahead"));

        // 程序版本超前（9.9.9 > 0.3.0）：拒绝降级启动。
        fs::write(&path, r#"{"schema":1,"version":"9.9.9"}"#).unwrap();
        let err = apply_site_upgrade(&layout, VERSION).unwrap_err();
        assert_eq!(err.code(), Some("site.version-ahead"));

        // 损坏的状态文件：不得当成首次启动静默覆盖。
        fs::write(&path, "{not json").unwrap();
        let err = apply_site_upgrade(&layout, VERSION).unwrap_err();
        assert_eq!(err.code(), Some("site.state"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "{not json");

        // 缺少 version 字段同样是损坏状态。
        fs::write(&path, r#"{"schema":1,"version":"  "}"#).unwrap();
        let err = apply_site_upgrade(&layout, VERSION).unwrap_err();
        assert_eq!(err.code(), Some("site.state"));

        // 迁移列表不连续：配置错误直接拒绝。
        let bad = [
            SiteMigration {
                version: 1,
                name: "a",
                apply: migrate_baseline,
            },
            SiteMigration {
                version: 3,
                name: "c",
                apply: migrate_baseline,
            },
        ];
        let tmp2 = tempdir().unwrap();
        let err =
            apply_site_upgrade_with(&SiteLayout::new(tmp2.path()), VERSION, &bad).unwrap_err();
        assert_eq!(err.code(), Some("site.state"));
    }

    #[test]
    fn version_comparison_handles_suffix_and_unparseable_versions() {
        assert!(version_is_newer("0.4.0", "0.3.0"));
        assert!(!version_is_newer("0.3.0", "0.3.0"));
        assert!(!version_is_newer("0.2.9", "0.3.0"));
        assert!(version_is_newer("1.0.0-beta.1", "0.9.9"));
        assert!(!version_is_newer("dev", "0.3.0"));
        assert!(!version_is_newer("0.3.0", "dev"));
        assert_eq!(parse_version("0.3"), Some((0, 3, 0)));
    }
}
