//! `hivepost-server-ops`：服务器整实例备份、离线校验、干净主机恢复与单工作区恢复命令。
//!
//! 用法：
//!   hivepost-server-ops backup --data-dir <dir> --out <backup-dir> --password-file <path> --database-url <url>
//!       [--plugins-dir <dir>] [--publisher-registry <path>] [--platform-hsm-key <hex32>]
//!   hivepost-server-ops backup-scheduled --site-dir <dir> --password-file <path> [--retention <n>]
//!       [--database-url <url>] [--plugins-dir <dir>] [--publisher-registry <path>] [--platform-hsm-key <hex32>]
//!       （环境变量模式改用 --data-dir <dir> --database-url <url>）
//!   hivepost-server-ops task-run --site-dir <dir> [--password-file <path>] [--task <id>] [--due-only]
//!       [--database-url <url>] [--plugins-dir <dir>] [--publisher-registry <path>] [--platform-hsm-key <hex32>]
//!       （通用任务调度：不指定 --task 时执行全部到期任务）
//!   hivepost-server-ops verify <backup-dir> --password-file <path>
//!   hivepost-server-ops restore <backup-dir> --data-dir <dir> --password-file <path> --database-url <url>
//!       [--plugins-dir <dir>] [--publisher-registry-out <path>] [--platform-hsm-key <hex32>]
//!   hivepost-server-ops restore-site <backup-dir> --site-dir <dir> --password-file <path>
//!       [--database-url <url>] [--plugins-dir <dir>] [--publisher-registry <path>]
//!       [--publisher-registry-out <path>] [--platform-hsm-key <hex32>] [--skip-pre-restore-backup]
//!   hivepost-server-ops restore-workspace <backup-dir> --workspace-id <id> --data-dir <dir>
//!       --password-file <path> --database-url <url>
//!
//! 口令只从文件读取（避免进入命令行与 shell 历史）；输出为脱敏 JSON 摘要。

use crate::platform::admin_plugins::{
    open_ops_kernel, ops_clear_workspace_plugins, ops_plugins_value, record_service_plugin_audit,
};
use crate::platform::apps::lifecycle::{
    cli_app_disable, cli_app_enable, cli_app_install, cli_app_list, cli_app_purge_schema,
    cli_app_uninstall, cli_app_upgrade,
};
use crate::platform::backup::{
    create_backup, restore_backup, restore_site_backup, restore_workspace_backup, verify_backup,
    CreateBackupOptions, RestoreBackupOptions, RestoreWorkspaceOptions, SiteRestoreOptions,
};
use crate::platform::backup_schedule::{
    run_scheduled_backup, ScheduledBackupOptions, DEFAULT_RETENTION, MAX_RETENTION, MIN_RETENTION,
};
use crate::platform::tasks::TaskRunContext;
use hivepost_core::kernel::Kernel;
use hivepost_core::manifest::PermissionTier;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "用法：
  hivepost-server-ops backup --data-dir <dir> --out <backup-dir> --password-file <path> --database-url <url> [--plugins-dir <dir>] [--publisher-registry <path>] [--platform-hsm-key <hex32>]
  hivepost-server-ops backup-scheduled --site-dir <dir> --password-file <path> [--retention <n>] [--database-url <url>] [--plugins-dir <dir>] [--publisher-registry <path>] [--platform-hsm-key <hex32>]
  hivepost-server-ops backup-scheduled --data-dir <dir> --database-url <url> --password-file <path> [--retention <n>] [--plugins-dir <dir>] [--publisher-registry <path>] [--platform-hsm-key <hex32>]
  hivepost-server-ops task-run --site-dir <dir> [--password-file <path>] [--task <id>] [--due-only] [--database-url <url>] [--plugins-dir <dir>] [--publisher-registry <path>] [--platform-hsm-key <hex32>]
  hivepost-server-ops task-run --data-dir <dir> --database-url <url> [--password-file <path>] [--task <id>] [--due-only] [--plugins-dir <dir>] [--publisher-registry <path>] [--platform-hsm-key <hex32>]
  hivepost-server-ops verify <backup-dir> --password-file <path>
  hivepost-server-ops restore <backup-dir> --data-dir <dir> --password-file <path> --database-url <url> [--plugins-dir <dir>] [--publisher-registry-out <path>] [--platform-hsm-key <hex32>]
  hivepost-server-ops restore-site <backup-dir> --site-dir <dir> --password-file <path> [--database-url <url>] [--plugins-dir <dir>] [--publisher-registry <path>] [--publisher-registry-out <path>] [--platform-hsm-key <hex32>] [--skip-pre-restore-backup]
  hivepost-server-ops restore-workspace <backup-dir> --workspace-id <id> --data-dir <dir> --password-file <path> --database-url <url>
  hivepost-server-ops app-install --package-dir <dir> --publisher-registry <path> --data-dir <dir> --database-url <url> [--confirm-destructive]
  hivepost-server-ops app-upgrade --package-dir <dir> --publisher-registry <path> --data-dir <dir> --database-url <url> [--confirm-destructive] [--pre-upgrade-backup <backup-dir>]
  hivepost-server-ops app-list --database-url <url>
  hivepost-server-ops app-disable --app <app_id> --database-url <url> [--reason <text>]
  hivepost-server-ops app-enable --app <app_id> --database-url <url>
  hivepost-server-ops app-uninstall --app <app_id> --confirm <app_id> --database-url <url>
  hivepost-server-ops app-purge-schema --app <app_id> --confirm <app_id> --database-url <url>
  hivepost-server-ops plugin-list --data-dir <dir> [--plugins-dir <dir>] [--publisher-registry <path>] [--platform-hsm-key <hex32>]
  hivepost-server-ops plugin-install --source-id <id> --data-dir <dir> --database-url <url> [--plugins-dir <dir>] [--publisher-registry <path>] [--platform-hsm-key <hex32>]
  hivepost-server-ops plugin-enable --plugin <id> --data-dir <dir> --database-url <url> [--plugins-dir <dir>] [--publisher-registry <path>] [--platform-hsm-key <hex32>]
  hivepost-server-ops plugin-disable --plugin <id> --data-dir <dir> --database-url <url> [--plugins-dir <dir>] [--publisher-registry <path>] [--platform-hsm-key <hex32>]
  hivepost-server-ops plugin-uninstall --plugin <id> --data-dir <dir> --database-url <url> [--plugins-dir <dir>] [--publisher-registry <path>] [--platform-hsm-key <hex32>]
  hivepost-server-ops plugin-grant --plugin <id> --permission <name> [--tier permanent|once] --data-dir <dir> --database-url <url> [--plugins-dir <dir>] [--publisher-registry <path>] [--platform-hsm-key <hex32>]
  hivepost-server-ops plugin-revoke --plugin <id> --permission <name> --data-dir <dir> --database-url <url> [--plugins-dir <dir>] [--publisher-registry <path>] [--platform-hsm-key <hex32>]
  hivepost-server-ops plugin-deny --plugin <id> --permission <name> --data-dir <dir> --database-url <url> [--plugins-dir <dir>] [--publisher-registry <path>] [--platform-hsm-key <hex32>]
  hivepost-server-ops admin-reset-totp --username <name> --database-url <url>";

struct ParsedArgs {
    positional: Vec<String>,
    flags: Vec<(String, String)>,
}

impl ParsedArgs {
    fn parse(raw: &[String], allowed: &[&str]) -> Result<Self, String> {
        Self::parse_with_switches(raw, allowed, &[])
    }

    fn parse_with_switches(
        raw: &[String],
        allowed: &[&str],
        switches: &[&str],
    ) -> Result<Self, String> {
        let mut positional = Vec::new();
        let mut flags: Vec<(String, String)> = Vec::new();
        let mut i = 0;
        while i < raw.len() {
            let item = raw[i].as_str();
            if item == "--help" || item == "-h" {
                return Err("__help__".to_string());
            }
            if item.starts_with("--") {
                if !allowed.contains(&item) && !switches.contains(&item) {
                    return Err(format!("未知参数：{item}"));
                }
                if flags.iter().any(|(key, _)| key == item) {
                    return Err(format!("参数重复：{item}"));
                }
                if switches.contains(&item) {
                    flags.push((item.to_string(), "true".to_string()));
                    i += 1;
                    continue;
                }
                i += 1;
                let value = raw.get(i).ok_or_else(|| format!("{item} 缺少值"))?.clone();
                flags.push((item.to_string(), value));
            } else {
                positional.push(item.to_string());
            }
            i += 1;
        }
        Ok(Self { positional, flags })
    }

    fn flag(&self, name: &str) -> Option<&str> {
        self.flags
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn has_switch(&self, name: &str) -> bool {
        self.flags.iter().any(|(key, _)| key == name)
    }

    fn required(&self, name: &str) -> Result<&str, String> {
        self.flag(name)
            .ok_or_else(|| format!("缺少必填参数：{name}"))
    }
}

fn default_plugins_dir() -> PathBuf {
    if let Ok(exe) = env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            for candidate in [
                exe_dir.parent().map(|parent| parent.join("plugins")),
                Some(exe_dir.join("plugins")),
            ]
            .into_iter()
            .flatten()
            {
                if candidate.is_dir() {
                    return candidate;
                }
            }
        }
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("packages")
        .join("kernel")
        .join("plugins")
}

fn read_password(path: &str) -> Result<String, String> {
    let raw = fs::read_to_string(path).map_err(|_| "无法读取口令文件".to_string())?;
    let password = raw.trim_end_matches(['\r', '\n']).to_string();
    if password.is_empty() {
        return Err("口令文件为空".to_string());
    }
    Ok(password)
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|_| "序列化输出失败".to_string())?;
    println!("{text}");
    Ok(())
}

async fn run_backup(args: &ParsedArgs) -> Result<(), String> {
    if !args.positional.is_empty() {
        return Err("backup 不接受位置参数".to_string());
    }
    let data_dir = PathBuf::from(args.required("--data-dir")?);
    let out_dir = PathBuf::from(args.required("--out")?);
    let password = read_password(args.required("--password-file")?)?;
    let database_url = args.required("--database-url")?;
    let plugins_dir = args
        .flag("--plugins-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_plugins_dir);
    let publisher_registry = args.flag("--publisher-registry").map(PathBuf::from);
    let report = create_backup(CreateBackupOptions {
        data_dir: &data_dir,
        plugins_dir: &plugins_dir,
        publisher_registry: publisher_registry.as_deref(),
        database_url,
        password: &password,
        out_dir: &out_dir,
        host_platform_key: args.flag("--platform-hsm-key"),
    })
    .await
    .map_err(|error| format!("{}：{}", error.code, error.message))?;
    print_json(&report)
}

/// 定时备份一次性执行器（由 systemd timer / cron / Windows 任务计划调用）：
/// 取独占锁 → 创建 `backups/scheduled-<ms>/` → 只读校验 → 写 `data/ops/backup-status.json`
/// → 只清理超出保留份数的 `scheduled-*` 备份；失败也写失败状态并返回非零退出码。
async fn run_backup_scheduled(args: &ParsedArgs) -> Result<(), String> {
    if !args.positional.is_empty() {
        return Err("backup-scheduled 不接受位置参数".to_string());
    }
    let password = read_password(args.required("--password-file")?)?;
    let retention = match args.flag("--retention") {
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|_| "--retention 需为整数".to_string())?,
        None => DEFAULT_RETENTION,
    };
    if !(MIN_RETENTION..=MAX_RETENTION).contains(&retention) {
        return Err(format!(
            "--retention 需在 {MIN_RETENTION}–{MAX_RETENTION} 之间"
        ));
    }
    let (data_dir, database_url, plugins_dir) = if let Some(site) = args.flag("--site-dir") {
        let site_dir = PathBuf::from(site);
        let data_dir = site_dir.join("data");
        if !data_dir.is_dir() {
            return Err(format!(
                "站点数据目录不存在（站点未安装或路径不对）：{}",
                data_dir.display()
            ));
        }
        let database_url = match args
            .flag("--database-url")
            .map(str::trim)
            .filter(|url| !url.is_empty())
        {
            Some(url) => url.to_string(),
            None => {
                let layout = hivepost_host::site::SiteLayout::new(site_dir.clone());
                let config = hivepost_host::site::SiteConfig::load(&layout)
                    .map_err(|error| format!("读取站点配置失败：{error}"))?
                    .ok_or_else(|| {
                        "站点尚未安装（缺少 config/hivepost.json）：请用 --database-url 指定数据库连接串"
                            .to_string()
                    })?;
                config.database_url.trim().to_string()
            }
        };
        if database_url.is_empty() {
            return Err("数据库连接串为空".to_string());
        }
        let plugins_dir = args
            .flag("--plugins-dir")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if site_dir.join("plugins").is_dir() {
                    site_dir.join("plugins")
                } else {
                    default_plugins_dir()
                }
            });
        (data_dir, database_url, plugins_dir)
    } else if let Some(data) = args.flag("--data-dir") {
        let data_dir = PathBuf::from(data);
        let database_url = args.required("--database-url")?.to_string();
        if database_url.trim().is_empty() {
            return Err("数据库连接串为空".to_string());
        }
        let plugins_dir = args
            .flag("--plugins-dir")
            .map(PathBuf::from)
            .unwrap_or_else(default_plugins_dir);
        (data_dir, database_url, plugins_dir)
    } else {
        return Err("需要 --site-dir 或 --data-dir".to_string());
    };
    let publisher_registry = args.flag("--publisher-registry").map(PathBuf::from);
    let report = run_scheduled_backup(ScheduledBackupOptions {
        data_dir: &data_dir,
        plugins_dir: &plugins_dir,
        database_url: &database_url,
        password: &password,
        retention,
        publisher_registry: publisher_registry.as_deref(),
        host_platform_key: args.flag("--platform-hsm-key"),
    })
    .await
    .map_err(|error| format!("{}：{}", error.code, error.message))?;
    print_json(&report)
}

/// 通用任务调度一次性执行器（外部定时器调用）：`--task` 指定单个任务（默认立即执行，
/// `--due-only` 仅到期时执行）；不指定时执行全部到期任务。输出脱敏 JSON 摘要；任一
/// 实际执行的任务失败时返回非零退出码（跳过不算失败）。
async fn run_task_run(args: &ParsedArgs) -> Result<(), String> {
    if !args.positional.is_empty() {
        return Err("task-run 不接受位置参数".to_string());
    }
    let password = match args.flag("--password-file") {
        Some(path) => Some(read_password(path)?),
        None => None,
    };
    let (data_dir, database_url, plugins_dir) = if let Some(site) = args.flag("--site-dir") {
        let site_dir = PathBuf::from(site);
        let data_dir = site_dir.join("data");
        if !data_dir.is_dir() {
            return Err(format!(
                "站点数据目录不存在（站点未安装或路径不对）：{}",
                data_dir.display()
            ));
        }
        let database_url = match args
            .flag("--database-url")
            .map(str::trim)
            .filter(|url| !url.is_empty())
        {
            Some(url) => url.to_string(),
            None => {
                let layout = hivepost_host::site::SiteLayout::new(site_dir.clone());
                let config = hivepost_host::site::SiteConfig::load(&layout)
                    .map_err(|error| format!("读取站点配置失败：{error}"))?
                    .ok_or_else(|| {
                        "站点尚未安装（缺少 config/hivepost.json）：请用 --database-url 指定数据库连接串"
                            .to_string()
                    })?;
                config.database_url.trim().to_string()
            }
        };
        if database_url.is_empty() {
            return Err("数据库连接串为空".to_string());
        }
        let plugins_dir = args
            .flag("--plugins-dir")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if site_dir.join("plugins").is_dir() {
                    site_dir.join("plugins")
                } else {
                    default_plugins_dir()
                }
            });
        (data_dir, database_url, plugins_dir)
    } else if let Some(data) = args.flag("--data-dir") {
        let data_dir = PathBuf::from(data);
        let database_url = args.required("--database-url")?.to_string();
        if database_url.trim().is_empty() {
            return Err("数据库连接串为空".to_string());
        }
        let plugins_dir = args
            .flag("--plugins-dir")
            .map(PathBuf::from)
            .unwrap_or_else(default_plugins_dir);
        (data_dir, database_url, plugins_dir)
    } else {
        return Err("需要 --site-dir 或 --data-dir".to_string());
    };
    let publisher_registry = args.flag("--publisher-registry").map(PathBuf::from);
    let task = args
        .flag("--task")
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let due_only = args.has_switch("--due-only") || task.is_none();
    let ctx = TaskRunContext {
        data_dir: &data_dir,
        plugins_dir: &plugins_dir,
        database_url: &database_url,
        password: password.as_deref(),
        publisher_registry: publisher_registry.as_deref(),
        host_platform_key: args.flag("--platform-hsm-key"),
    };
    let report = crate::platform::tasks::run_tasks(&ctx, task, due_only)
        .await
        .map_err(|error| format!("{}：{}", error.code, error.message))?;
    print_json(&report)?;
    if report.ok {
        Ok(())
    } else {
        let failed: Vec<String> = report
            .tasks
            .iter()
            .filter(|item| !item.ok && item.skipped_reason.is_none())
            .map(|item| match item.error_code.as_deref() {
                Some(code) => format!("{}({code})", item.task_id),
                None => item.task_id.clone(),
            })
            .collect();
        Err(format!("任务执行失败：{}", failed.join(", ")))
    }
}

fn run_verify(args: &ParsedArgs) -> Result<(), String> {
    if args.positional.len() != 1 {
        return Err("verify 需要且只接受一个备份目录参数".to_string());
    }
    let backup_dir = PathBuf::from(&args.positional[0]);
    let password = read_password(args.required("--password-file")?)?;
    let report = verify_backup(&backup_dir, &password)
        .map_err(|error| format!("{}：{}", error.code, error.message))?;
    print_json(&report)
}

async fn run_restore(args: &ParsedArgs) -> Result<(), String> {
    if args.positional.len() != 1 {
        return Err("restore 需要且只接受一个备份目录参数".to_string());
    }
    let backup_dir = PathBuf::from(&args.positional[0]);
    let data_dir = PathBuf::from(args.required("--data-dir")?);
    let password = read_password(args.required("--password-file")?)?;
    let database_url = args.required("--database-url")?;
    let plugins_dir = args
        .flag("--plugins-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_plugins_dir);
    let publisher_out = args.flag("--publisher-registry-out").map(PathBuf::from);
    let report = restore_backup(RestoreBackupOptions {
        backup_dir: &backup_dir,
        data_dir: &data_dir,
        plugins_dir: &plugins_dir,
        database_url,
        password: &password,
        publisher_registry_out: publisher_out.as_deref(),
        host_platform_key: args.flag("--platform-hsm-key"),
    })
    .await
    .map_err(|error| format!("{}：{}", error.code, error.message))?;
    print_json(&report)
}

/// 站点目录原地恢复（停服后执行）：覆盖当前站点的 `data/` 与数据库内容，保留站点配置、
/// 主题/插件/应用与备份；恢复前自动创建安全备份，失败自动回滚。
async fn run_restore_site(args: &ParsedArgs) -> Result<(), String> {
    if args.positional.len() != 1 {
        return Err("restore-site 需要且只接受一个备份目录参数".to_string());
    }
    let backup_dir = PathBuf::from(&args.positional[0]);
    let site_dir = PathBuf::from(args.required("--site-dir")?);
    let password = read_password(args.required("--password-file")?)?;
    let publisher_registry = args.flag("--publisher-registry").map(PathBuf::from);
    let publisher_registry_out = args.flag("--publisher-registry-out").map(PathBuf::from);
    let report = restore_site_backup(SiteRestoreOptions {
        backup_dir: &backup_dir,
        site_dir: &site_dir,
        database_url: args.flag("--database-url"),
        password: &password,
        publisher_registry: publisher_registry.as_deref(),
        publisher_registry_out: publisher_registry_out.as_deref(),
        host_platform_key: args.flag("--platform-hsm-key"),
        skip_pre_restore_backup: args.has_switch("--skip-pre-restore-backup"),
    })
    .await
    .map_err(|error| format!("{}：{}", error.code, error.message))?;
    print_json(&report)
}

async fn run_restore_workspace(args: &ParsedArgs) -> Result<(), String> {
    if args.positional.len() != 1 {
        return Err("restore-workspace 需要且只接受一个备份目录参数".to_string());
    }
    let backup_dir = PathBuf::from(&args.positional[0]);
    let workspace_id = args.required("--workspace-id")?;
    let data_dir = PathBuf::from(args.required("--data-dir")?);
    let password = read_password(args.required("--password-file")?)?;
    let database_url = args.required("--database-url")?;
    let report = restore_workspace_backup(RestoreWorkspaceOptions {
        backup_dir: &backup_dir,
        workspace_id,
        data_dir: &data_dir,
        database_url,
        password: &password,
    })
    .await
    .map_err(|error| format!("{}：{}", error.code, error.message))?;
    print_json(&report)
}

fn ensure_no_positional(args: &ParsedArgs, command: &str) -> Result<(), String> {
    if !args.positional.is_empty() {
        return Err(format!("{command} 不接受位置参数"));
    }
    Ok(())
}

async fn run_app_install(args: &ParsedArgs) -> Result<(), String> {
    ensure_no_positional(args, "app-install")?;
    let package_dir = PathBuf::from(args.required("--package-dir")?);
    let registry = PathBuf::from(args.required("--publisher-registry")?);
    let data_dir = PathBuf::from(args.required("--data-dir")?);
    let database_url = args.required("--database-url")?;
    let report = cli_app_install(
        database_url,
        &data_dir,
        &package_dir,
        &registry,
        args.has_switch("--confirm-destructive"),
    )
    .await
    .map_err(|error| format!("{}：{}", error.code, error.message))?;
    print_json(&report.to_json())
}

async fn run_app_upgrade(args: &ParsedArgs) -> Result<(), String> {
    ensure_no_positional(args, "app-upgrade")?;
    let package_dir = PathBuf::from(args.required("--package-dir")?);
    let registry = PathBuf::from(args.required("--publisher-registry")?);
    let data_dir = PathBuf::from(args.required("--data-dir")?);
    let database_url = args.required("--database-url")?;
    let pre_backup = args.flag("--pre-upgrade-backup").map(PathBuf::from);
    let report = cli_app_upgrade(
        database_url,
        &data_dir,
        &package_dir,
        &registry,
        args.has_switch("--confirm-destructive"),
        pre_backup.as_deref(),
    )
    .await
    .map_err(|error| format!("{}：{}", error.code, error.message))?;
    print_json(&report.to_json())
}

async fn run_app_list(args: &ParsedArgs) -> Result<(), String> {
    ensure_no_positional(args, "app-list")?;
    let database_url = args.required("--database-url")?;
    let report = cli_app_list(database_url)
        .await
        .map_err(|error| format!("{}：{}", error.code, error.message))?;
    print_json(&report)
}

async fn run_app_disable(args: &ParsedArgs) -> Result<(), String> {
    ensure_no_positional(args, "app-disable")?;
    let app_id = args.required("--app")?;
    let database_url = args.required("--database-url")?;
    let report = cli_app_disable(database_url, app_id, args.flag("--reason"))
        .await
        .map_err(|error| format!("{}：{}", error.code, error.message))?;
    print_json(&report)
}

async fn run_app_enable(args: &ParsedArgs) -> Result<(), String> {
    ensure_no_positional(args, "app-enable")?;
    let app_id = args.required("--app")?;
    let database_url = args.required("--database-url")?;
    let report = cli_app_enable(database_url, app_id)
        .await
        .map_err(|error| format!("{}：{}", error.code, error.message))?;
    print_json(&report)
}

async fn run_app_uninstall(args: &ParsedArgs) -> Result<(), String> {
    ensure_no_positional(args, "app-uninstall")?;
    let app_id = args.required("--app")?;
    let confirm = args.required("--confirm")?;
    let database_url = args.required("--database-url")?;
    let report = cli_app_uninstall(database_url, app_id, confirm)
        .await
        .map_err(|error| format!("{}：{}", error.code, error.message))?;
    print_json(&report)
}

async fn run_app_purge_schema(args: &ParsedArgs) -> Result<(), String> {
    ensure_no_positional(args, "app-purge-schema")?;
    let app_id = args.required("--app")?;
    let confirm = args.required("--confirm")?;
    let database_url = args.required("--database-url")?;
    let report = cli_app_purge_schema(database_url, app_id, confirm)
        .await
        .map_err(|error| format!("{}：{}", error.code, error.message))?;
    print_json(&report)
}

// ───────────────────────── 平台级插件管理（S3-B / ADR 0110 §3.8 D6） ─────────────────────────

fn kernel_err(error: hivepost_core::KernelError) -> String {
    let code = error.code().unwrap_or("plugin.error");
    format!("{code}：{error}")
}

fn open_plugin_kernel(args: &ParsedArgs) -> Result<Kernel, String> {
    let data_dir = PathBuf::from(args.required("--data-dir")?);
    let plugins_dir = args
        .flag("--plugins-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_plugins_dir);
    let registry = args.flag("--publisher-registry").map(PathBuf::from);
    let hsm = args.flag("--platform-hsm-key").map(str::to_string);
    open_ops_kernel(&data_dir, &plugins_dir, registry.as_deref(), hsm.as_deref())
}

async fn run_plugin_list(args: &ParsedArgs) -> Result<(), String> {
    ensure_no_positional(args, "plugin-list")?;
    let mut kernel = open_plugin_kernel(args)?;
    print_json(&ops_plugins_value(&mut kernel)?)
}

async fn run_plugin_install(args: &ParsedArgs) -> Result<(), String> {
    ensure_no_positional(args, "plugin-install")?;
    let source_id = args.required("--source-id")?.to_string();
    let database_url = args.required("--database-url")?;
    let mut kernel = open_plugin_kernel(args)?;
    kernel.install(&source_id).map_err(kernel_err)?;
    record_service_plugin_audit(
        database_url,
        "plugin.install",
        "success",
        &source_id,
        serde_json::json!({ "sourceId": source_id }),
    )
    .await?;
    let mut view = ops_plugins_value(&mut kernel)?;
    view["pluginId"] = serde_json::json!(source_id);
    print_json(&view)
}

async fn run_plugin_enable(args: &ParsedArgs) -> Result<(), String> {
    ensure_no_positional(args, "plugin-enable")?;
    let plugin_id = args.required("--plugin")?.to_string();
    let database_url = args.required("--database-url")?;
    let mut kernel = open_plugin_kernel(args)?;
    kernel.enable(&plugin_id).map_err(kernel_err)?;
    record_service_plugin_audit(
        database_url,
        "plugin.enable",
        "success",
        &plugin_id,
        serde_json::json!({}),
    )
    .await?;
    print_json(&ops_plugins_value(&mut kernel)?)
}

async fn run_plugin_disable(args: &ParsedArgs) -> Result<(), String> {
    ensure_no_positional(args, "plugin-disable")?;
    let plugin_id = args.required("--plugin")?.to_string();
    let database_url = args.required("--database-url")?;
    let mut kernel = open_plugin_kernel(args)?;
    kernel.disable(&plugin_id, "user").map_err(kernel_err)?;
    record_service_plugin_audit(
        database_url,
        "plugin.disable",
        "success",
        &plugin_id,
        serde_json::json!({}),
    )
    .await?;
    print_json(&ops_plugins_value(&mut kernel)?)
}

async fn run_plugin_uninstall(args: &ParsedArgs) -> Result<(), String> {
    ensure_no_positional(args, "plugin-uninstall")?;
    let plugin_id = args.required("--plugin")?.to_string();
    let database_url = args.required("--database-url")?;
    let mut kernel = open_plugin_kernel(args)?;
    let workspaces_cleared = ops_clear_workspace_plugins(database_url, &plugin_id).await?;
    kernel.uninstall(&plugin_id).map_err(kernel_err)?;
    record_service_plugin_audit(
        database_url,
        "plugin.uninstall",
        "success",
        &plugin_id,
        serde_json::json!({ "workspacesCleared": workspaces_cleared }),
    )
    .await?;
    let mut view = ops_plugins_value(&mut kernel)?;
    view["workspacesCleared"] = serde_json::json!(workspaces_cleared);
    print_json(&view)
}

async fn run_plugin_grant(args: &ParsedArgs) -> Result<(), String> {
    ensure_no_positional(args, "plugin-grant")?;
    let plugin_id = args.required("--plugin")?.to_string();
    let permission = args.required("--permission")?.to_string();
    let database_url = args.required("--database-url")?;
    let tier = match args.flag("--tier") {
        None => None,
        Some(text) => Some(
            PermissionTier::parse(text)
                .ok_or_else(|| "tier 只能是 permanent 或 once".to_string())?,
        ),
    };
    let mut kernel = open_plugin_kernel(args)?;
    kernel
        .grant_with_tier(&plugin_id, &permission, tier)
        .map_err(kernel_err)?;
    let mut detail = serde_json::json!({ "permission": permission });
    if let Some(raw) = args.flag("--tier") {
        detail["tier"] = serde_json::json!(raw);
    }
    record_service_plugin_audit(
        database_url,
        "plugin.permission.grant",
        "success",
        &plugin_id,
        detail,
    )
    .await?;
    print_json(&ops_plugins_value(&mut kernel)?)
}

async fn run_plugin_revoke(args: &ParsedArgs) -> Result<(), String> {
    ensure_no_positional(args, "plugin-revoke")?;
    let plugin_id = args.required("--plugin")?.to_string();
    let permission = args.required("--permission")?.to_string();
    let database_url = args.required("--database-url")?;
    let mut kernel = open_plugin_kernel(args)?;
    kernel.revoke(&plugin_id, &permission).map_err(kernel_err)?;
    record_service_plugin_audit(
        database_url,
        "plugin.permission.revoke",
        "success",
        &plugin_id,
        serde_json::json!({ "permission": permission }),
    )
    .await?;
    print_json(&ops_plugins_value(&mut kernel)?)
}

async fn run_plugin_deny(args: &ParsedArgs) -> Result<(), String> {
    ensure_no_positional(args, "plugin-deny")?;
    let plugin_id = args.required("--plugin")?.to_string();
    let permission = args.required("--permission")?.to_string();
    let database_url = args.required("--database-url")?;
    let mut kernel = open_plugin_kernel(args)?;
    kernel.deny(&plugin_id, &permission).map_err(kernel_err)?;
    record_service_plugin_audit(
        database_url,
        "plugin.permission.deny",
        "success",
        &plugin_id,
        serde_json::json!({ "permission": permission }),
    )
    .await?;
    print_json(&ops_plugins_value(&mut kernel)?)
}

// ───────────────────────── 管理员 TOTP 重置（S3-D / ADR 0110 §5.5） ─────────────────────────

/// 本地运维路径（非 HTTP 后门）：删除 `account_totp` 行、撤销该账号全部会话、
/// 写 `account.totp.reset` 审计（actor=service）；不打印/不改口令。用户下次登录重新绑定。
async fn run_admin_reset_totp(args: &ParsedArgs) -> Result<(), String> {
    ensure_no_positional(args, "admin-reset-totp")?;
    let username = args.required("--username")?.trim().to_string();
    if username.is_empty() {
        return Err("username 不能为空".to_string());
    }
    let database_url = args.required("--database-url")?;
    let config = crate::platform::config::DatabaseConfig::parse(database_url)
        .map_err(|error| format!("{}：{}", error.code, error.message))?;
    let mut client = crate::platform::db::connect_verified(&config)
        .await
        .map_err(|error| format!("{}：{}", error.code, error.message))?;
    let tx = client
        .transaction()
        .await
        .map_err(|_| "连接数据库失败".to_string())?;
    tx.query_one(
        "SELECT set_config('hivepost.scope_kind', 'instance', true), set_config('hivepost.workspace_id', '', true), set_config('hivepost.account_id', '', true)",
        &[],
    )
    .await
    .map_err(|_| "设置实例作用域失败".to_string())?;
    let row = tx
        .query_opt(
            "SELECT id FROM hivepost_platform.accounts WHERE lower(username) = lower($1) LIMIT 1",
            &[&username],
        )
        .await
        .map_err(|_| "查询账号失败".to_string())?;
    let Some(row) = row else {
        return Err("auth.account-not-found：账号不存在".to_string());
    };
    let account_id: String = row.get(0);
    let totp_removed = tx
        .execute(
            "DELETE FROM hivepost_platform.account_totp WHERE account_id = $1",
            &[&account_id],
        )
        .await
        .map_err(|_| "删除 TOTP 记录失败".to_string())?;
    let sessions_revoked = tx
        .execute(
            "UPDATE hivepost_platform.sessions SET revoked_at = now()
             WHERE account_id = $1 AND revoked_at IS NULL",
            &[&account_id],
        )
        .await
        .map_err(|_| "撤销会话失败".to_string())?;
    let detail = serde_json::json!({
        "totpWasEnabled": totp_removed > 0,
        "sessionsRevoked": sessions_revoked,
        "via": "ops-cli",
    });
    tx.execute(
        "INSERT INTO hivepost_platform.audit_events
         (scope, workspace_id, actor_type, actor_id, action, outcome, request_id, target_type, target_id, detail)
         VALUES ('instance', NULL, 'service', NULL, 'account.totp.reset', 'success', NULL, 'account', $1, $2)",
        &[&account_id, &detail],
    )
    .await
    .map_err(|_| "写入审计失败".to_string())?;
    tx.commit().await.map_err(|_| "提交事务失败".to_string())?;
    print_json(&serde_json::json!({
        "username": username,
        "accountId": account_id,
        "totpWasEnabled": totp_removed > 0,
        "sessionsRevoked": sessions_revoked,
        "note": "TOTP 已重置；口令未更改；该账号下次登录用口令即可，可在设置中重新绑定 TOTP。",
    }))
}

#[tokio::main]
pub async fn run() -> ExitCode {
    crate::ext::product().on_init();
    let raw: Vec<String> = env::args().skip(1).collect();
    let Some(command) = raw.first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    if command == "--help" || command == "-h" {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let rest = &raw[1..];
    let outcome = match command.as_str() {
        "backup" => match ParsedArgs::parse(
            rest,
            &[
                "--data-dir",
                "--out",
                "--password-file",
                "--database-url",
                "--plugins-dir",
                "--publisher-registry",
                "--platform-hsm-key",
            ],
        ) {
            Ok(args) => run_backup(&args).await,
            Err(message) => Err(message),
        },
        "backup-scheduled" => match ParsedArgs::parse(
            rest,
            &[
                "--site-dir",
                "--data-dir",
                "--password-file",
                "--retention",
                "--database-url",
                "--plugins-dir",
                "--publisher-registry",
                "--platform-hsm-key",
            ],
        ) {
            Ok(args) => run_backup_scheduled(&args).await,
            Err(message) => Err(message),
        },
        "task-run" => match ParsedArgs::parse_with_switches(
            rest,
            &[
                "--site-dir",
                "--data-dir",
                "--database-url",
                "--password-file",
                "--task",
                "--plugins-dir",
                "--publisher-registry",
                "--platform-hsm-key",
            ],
            &["--due-only"],
        ) {
            Ok(args) => run_task_run(&args).await,
            Err(message) => Err(message),
        },
        "verify" => match ParsedArgs::parse(rest, &["--password-file"]) {
            Ok(args) => run_verify(&args),
            Err(message) => Err(message),
        },
        "restore" => match ParsedArgs::parse(
            rest,
            &[
                "--data-dir",
                "--password-file",
                "--database-url",
                "--plugins-dir",
                "--publisher-registry-out",
                "--platform-hsm-key",
            ],
        ) {
            Ok(args) => run_restore(&args).await,
            Err(message) => Err(message),
        },
        "restore-site" => match ParsedArgs::parse_with_switches(
            rest,
            &[
                "--site-dir",
                "--password-file",
                "--database-url",
                "--plugins-dir",
                "--publisher-registry",
                "--publisher-registry-out",
                "--platform-hsm-key",
            ],
            &["--skip-pre-restore-backup"],
        ) {
            Ok(args) => run_restore_site(&args).await,
            Err(message) => Err(message),
        },
        "restore-workspace" => match ParsedArgs::parse(
            rest,
            &[
                "--workspace-id",
                "--data-dir",
                "--password-file",
                "--database-url",
            ],
        ) {
            Ok(args) => run_restore_workspace(&args).await,
            Err(message) => Err(message),
        },
        "app-install" => match ParsedArgs::parse_with_switches(
            rest,
            &[
                "--package-dir",
                "--publisher-registry",
                "--data-dir",
                "--database-url",
            ],
            &["--confirm-destructive"],
        ) {
            Ok(args) => run_app_install(&args).await,
            Err(message) => Err(message),
        },
        "app-upgrade" => match ParsedArgs::parse_with_switches(
            rest,
            &[
                "--package-dir",
                "--publisher-registry",
                "--data-dir",
                "--database-url",
                "--pre-upgrade-backup",
            ],
            &["--confirm-destructive"],
        ) {
            Ok(args) => run_app_upgrade(&args).await,
            Err(message) => Err(message),
        },
        "app-list" => match ParsedArgs::parse(rest, &["--database-url"]) {
            Ok(args) => run_app_list(&args).await,
            Err(message) => Err(message),
        },
        "app-disable" => match ParsedArgs::parse(rest, &["--app", "--reason", "--database-url"]) {
            Ok(args) => run_app_disable(&args).await,
            Err(message) => Err(message),
        },
        "app-enable" => match ParsedArgs::parse(rest, &["--app", "--database-url"]) {
            Ok(args) => run_app_enable(&args).await,
            Err(message) => Err(message),
        },
        "app-uninstall" => match ParsedArgs::parse(rest, &["--app", "--confirm", "--database-url"])
        {
            Ok(args) => run_app_uninstall(&args).await,
            Err(message) => Err(message),
        },
        "app-purge-schema" => match ParsedArgs::parse_with_switches(
            rest,
            &["--app", "--confirm", "--database-url"],
            &[],
        ) {
            Ok(args) => run_app_purge_schema(&args).await,
            Err(message) => Err(message),
        },
        "plugin-list" => match ParsedArgs::parse(
            rest,
            &[
                "--data-dir",
                "--plugins-dir",
                "--publisher-registry",
                "--platform-hsm-key",
            ],
        ) {
            Ok(args) => run_plugin_list(&args).await,
            Err(message) => Err(message),
        },
        "plugin-install" => match ParsedArgs::parse(
            rest,
            &[
                "--source-id",
                "--data-dir",
                "--database-url",
                "--plugins-dir",
                "--publisher-registry",
                "--platform-hsm-key",
            ],
        ) {
            Ok(args) => run_plugin_install(&args).await,
            Err(message) => Err(message),
        },
        "plugin-enable" => match ParsedArgs::parse(
            rest,
            &[
                "--plugin",
                "--data-dir",
                "--database-url",
                "--plugins-dir",
                "--publisher-registry",
                "--platform-hsm-key",
            ],
        ) {
            Ok(args) => run_plugin_enable(&args).await,
            Err(message) => Err(message),
        },
        "plugin-disable" => match ParsedArgs::parse(
            rest,
            &[
                "--plugin",
                "--data-dir",
                "--database-url",
                "--plugins-dir",
                "--publisher-registry",
                "--platform-hsm-key",
            ],
        ) {
            Ok(args) => run_plugin_disable(&args).await,
            Err(message) => Err(message),
        },
        "plugin-uninstall" => match ParsedArgs::parse(
            rest,
            &[
                "--plugin",
                "--data-dir",
                "--database-url",
                "--plugins-dir",
                "--publisher-registry",
                "--platform-hsm-key",
            ],
        ) {
            Ok(args) => run_plugin_uninstall(&args).await,
            Err(message) => Err(message),
        },
        "plugin-grant" => match ParsedArgs::parse(
            rest,
            &[
                "--plugin",
                "--permission",
                "--tier",
                "--data-dir",
                "--database-url",
                "--plugins-dir",
                "--publisher-registry",
                "--platform-hsm-key",
            ],
        ) {
            Ok(args) => run_plugin_grant(&args).await,
            Err(message) => Err(message),
        },
        "plugin-revoke" => match ParsedArgs::parse(
            rest,
            &[
                "--plugin",
                "--permission",
                "--data-dir",
                "--database-url",
                "--plugins-dir",
                "--publisher-registry",
                "--platform-hsm-key",
            ],
        ) {
            Ok(args) => run_plugin_revoke(&args).await,
            Err(message) => Err(message),
        },
        "plugin-deny" => match ParsedArgs::parse(
            rest,
            &[
                "--plugin",
                "--permission",
                "--data-dir",
                "--database-url",
                "--plugins-dir",
                "--publisher-registry",
                "--platform-hsm-key",
            ],
        ) {
            Ok(args) => run_plugin_deny(&args).await,
            Err(message) => Err(message),
        },
        "admin-reset-totp" => match ParsedArgs::parse(rest, &["--username", "--database-url"]) {
            Ok(args) => run_admin_reset_totp(&args).await,
            Err(message) => Err(message),
        },
        other => Err(format!("未知子命令：{other}")),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) if message == "__help__" => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("错误：{message}");
            ExitCode::from(1)
        }
    }
}
