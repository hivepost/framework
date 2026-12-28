//! WordPress 式站点目录与配置（HivePost 交付形态基础）。
//!
//! 一个站点 = 一个根目录（解压即得，数据/主题/插件/应用/备份都在目录里一眼可见）：
//! ```text
//! <site-root>/
//!   config/hivepost.json   安装向导生成的配置（PG 连接串、监听地址、站点名）
//!   data/                  站点数据目录
//!   themes/                站点主题目录（与内置/应用主题一起装配）
//!   plugins/               站点插件目录
//!   apps/                  站点应用目录（每个子目录一个 `app.json`）
//!   backups/               备份导出目录
//!   logs/                  日志目录
//! ```
//! 未写入 `config/hivepost.json` 即视为「未安装」，由安装向导生成；
//! 升级只替换程序与内置资产（zip 发行包覆盖解压到站点根：程序、`VERSION`、`README.txt`、
//! `config/hivepost.example.json`、随包示例主题/应用与内置插件），`config/hivepost.json`、`data/`、
//! 用户新增的主题/插件/应用原样保留；站点状态与自动迁移见 [`crate::site_upgrade`]。

use std::fs;
use std::path::{Path, PathBuf};

use hivepost_core::error::KernelError;
use serde::{Deserialize, Serialize};

/// 站点根目录环境变量（服务器宿主解析布局用）。
pub const SITE_ROOT_ENV: &str = "HIVEPOST_SITE_ROOT";
pub const SITE_CONFIG_SCHEMA: u32 = 1;
pub const SITE_CONFIG_REL_PATH: &str = "config/hivepost.json";
pub const DEFAULT_LISTEN: &str = "127.0.0.1:4318";

fn default_schema() -> u32 {
    SITE_CONFIG_SCHEMA
}

fn default_listen() -> String {
    DEFAULT_LISTEN.to_string()
}

/// 站点目录布局（所有路径相对站点根，宿主机上直观可见）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteLayout {
    root: PathBuf,
}

impl SiteLayout {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// `HIVEPOST_SITE_ROOT`（非空时）。
    pub fn from_env() -> Option<Self> {
        std::env::var(SITE_ROOT_ENV)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(Self::new)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join(SITE_CONFIG_REL_PATH)
    }

    pub fn data_dir(&self) -> PathBuf {
        self.root.join("data")
    }

    pub fn themes_dir(&self) -> PathBuf {
        self.root.join("themes")
    }

    pub fn plugins_dir(&self) -> PathBuf {
        self.root.join("plugins")
    }

    pub fn apps_dir(&self) -> PathBuf {
        self.root.join("apps")
    }

    pub fn backups_dir(&self) -> PathBuf {
        self.root.join("backups")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    /// 创建站点标准目录（幂等；不写配置）。
    pub fn ensure_dirs(&self) -> Result<(), KernelError> {
        for dir in [
            self.root.join("config"),
            self.data_dir(),
            self.themes_dir(),
            self.plugins_dir(),
            self.apps_dir(),
            self.backups_dir(),
            self.logs_dir(),
        ] {
            fs::create_dir_all(&dir).map_err(|e| {
                KernelError::coded(
                    "site.io",
                    format!("创建站点目录失败（{}）：{e}", dir.display()),
                )
            })?;
        }
        Ok(())
    }
}

/// 站点配置（`config/hivepost.json`，安装向导写入；升级不改它）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SiteConfig {
    #[serde(default = "default_schema")]
    pub schema: u32,
    /// 监听地址 `host:port`（默认 `127.0.0.1:4318`）。
    #[serde(default = "default_listen")]
    pub listen: String,
    /// PostgreSQL 连接串（必须显式带 `sslmode=disable`，与平台底座 fail-closed 规则一致）。
    pub database_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_name: Option<String>,
}

impl SiteConfig {
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema != SITE_CONFIG_SCHEMA {
            return Err(KernelError::coded(
                "site.config",
                format!(
                    "站点配置 schema 只支持 {SITE_CONFIG_SCHEMA}，收到 {}",
                    self.schema
                ),
            ));
        }
        let listen = self.listen.trim();
        let Some((host, port)) = listen.rsplit_once(':') else {
            return Err(KernelError::coded(
                "site.config",
                "站点配置 listen 必须是 host:port",
            ));
        };
        if host.trim().is_empty()
            || host.contains(char::is_whitespace)
            || port.parse::<u16>().map(|p| p == 0).unwrap_or(true)
        {
            return Err(KernelError::coded(
                "site.config",
                "站点配置 listen 的 host/port 不合法",
            ));
        }
        let db = self.database_url.trim();
        if db.is_empty() || db.chars().any(char::is_whitespace) {
            return Err(KernelError::coded(
                "site.config",
                "站点配置 databaseUrl 不能为空且不能含空白",
            ));
        }
        if !(db.starts_with("postgres://") || db.starts_with("postgresql://")) {
            return Err(KernelError::coded(
                "site.config",
                "站点配置 databaseUrl 必须是 postgres:// 或 postgresql:// 连接串",
            ));
        }
        if !db.contains("sslmode=disable") {
            return Err(KernelError::coded(
                "site.config",
                "站点配置 databaseUrl 必须显式带 sslmode=disable",
            ));
        }
        Ok(())
    }

    /// 读取站点配置：文件不存在返回 `Ok(None)`（视为未安装）；存在但非法则报错。
    pub fn load(layout: &SiteLayout) -> Result<Option<Self>, KernelError> {
        let path = layout.config_path();
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(KernelError::coded(
                    "site.io",
                    format!("读取站点配置失败（{}）：{err}", path.display()),
                ))
            }
        };
        let config: Self = serde_json::from_str(&raw).map_err(|e| {
            KernelError::coded("site.config", format!("站点配置不是合法 JSON：{e}"))
        })?;
        config.validate()?;
        Ok(Some(config))
    }

    /// 原子写入站点配置（先创建站点标准目录；Unix 下权限 0600）。
    pub fn save(&self, layout: &SiteLayout) -> Result<(), KernelError> {
        self.validate()?;
        layout.ensure_dirs()?;
        let config_path = layout.config_path();
        let raw = serde_json::to_string_pretty(self)
            .map_err(|e| KernelError::coded("site.io", format!("序列化站点配置失败：{e}")))?;
        let tmp = config_path.with_extension("json.tmp");
        fs::write(&tmp, raw)
            .map_err(|e| KernelError::coded("site.io", format!("写入站点配置失败：{e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        if config_path.exists() {
            let _ = fs::remove_file(&config_path);
        }
        fs::rename(&tmp, &config_path)
            .map_err(|e| KernelError::coded("site.io", format!("替换站点配置失败：{e}")))?;
        Ok(())
    }
}

/// 站点是否已安装（存在合法 `config/hivepost.json`）。
pub fn is_installed(layout: &SiteLayout) -> Result<bool, KernelError> {
    Ok(SiteConfig::load(layout)?.is_some())
}

/// 目录是否像发行包解压出来的站点根（含 `config/` 与 `plugins/` 目录）。
/// 服务器二进制未显式给 `--site-dir` / `HIVEPOST_SITE_ROOT` 时据此把 exe 所在目录当站点根。
pub fn looks_like_site_root(dir: &Path) -> bool {
    dir.join("config").is_dir() && dir.join("plugins").is_dir()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn valid_config() -> SiteConfig {
        SiteConfig {
            schema: SITE_CONFIG_SCHEMA,
            listen: "127.0.0.1:4318".into(),
            database_url: "postgres://hivepost:pw@127.0.0.1:5432/hivepost?sslmode=disable".into(),
            site_name: Some("我的站点".into()),
        }
    }

    #[test]
    fn layout_creates_standard_site_dirs_and_detects_uninstalled() {
        let tmp = tempdir().unwrap();
        let layout = SiteLayout::new(tmp.path());
        layout.ensure_dirs().unwrap();
        for dir in [
            layout.data_dir(),
            layout.themes_dir(),
            layout.plugins_dir(),
            layout.apps_dir(),
            layout.backups_dir(),
            layout.logs_dir(),
        ] {
            assert!(dir.is_dir(), "缺少站点目录：{}", dir.display());
        }
        assert!(!is_installed(&layout).unwrap());
        assert!(SiteConfig::load(&layout).unwrap().is_none());
    }

    #[test]
    fn config_roundtrip_persists_camel_case_and_marks_installed() {
        let tmp = tempdir().unwrap();
        let layout = SiteLayout::new(tmp.path());
        let config = valid_config();
        config.save(&layout).unwrap();
        assert!(is_installed(&layout).unwrap());
        let raw = fs::read_to_string(layout.config_path()).unwrap();
        assert!(raw.contains("\"databaseUrl\""));
        assert!(raw.contains("\"listen\""));
        let loaded = SiteConfig::load(&layout).unwrap().unwrap();
        assert_eq!(loaded, config);
        assert!(!layout.config_path().with_extension("json.tmp").exists());
    }

    #[test]
    fn invalid_config_is_rejected_fail_closed() {
        let tmp = tempdir().unwrap();
        let layout = SiteLayout::new(tmp.path());

        let mut bad_schema = valid_config();
        bad_schema.schema = 2;
        assert_eq!(
            bad_schema.validate().unwrap_err().code(),
            Some("site.config")
        );

        let mut bad_listen = valid_config();
        bad_listen.listen = "no-port".into();
        assert_eq!(
            bad_listen.validate().unwrap_err().code(),
            Some("site.config")
        );

        let mut bad_db = valid_config();
        bad_db.database_url = "mysql://root@127.0.0.1/db".into();
        assert_eq!(bad_db.validate().unwrap_err().code(), Some("site.config"));

        let mut missing_sslmode = valid_config();
        missing_sslmode.database_url = "postgres://hivepost:pw@127.0.0.1:5432/hivepost".into();
        assert_eq!(
            missing_sslmode.validate().unwrap_err().code(),
            Some("site.config")
        );

        // 损坏的配置文件不得被当成未安装，而是明确报错。
        layout.ensure_dirs().unwrap();
        fs::write(layout.config_path(), "{not json").unwrap();
        assert_eq!(
            SiteConfig::load(&layout).unwrap_err().code(),
            Some("site.config")
        );
    }

    #[test]
    fn looks_like_site_root_requires_config_and_plugins_dirs() {
        let tmp = tempdir().unwrap();
        assert!(!looks_like_site_root(tmp.path()));
        fs::create_dir_all(tmp.path().join("config")).unwrap();
        assert!(!looks_like_site_root(tmp.path()));
        fs::create_dir_all(tmp.path().join("plugins")).unwrap();
        assert!(looks_like_site_root(tmp.path()));
    }
}
