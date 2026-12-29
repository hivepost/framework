use super::logging::LogLevel;
use super::PlatformError;
use std::env;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;
use tokio_postgres::config::{Host, SslMode};
use tokio_postgres::Config as PgConfig;

/// S0-1 统一连接超时：启动阶段连接/就绪重连均受限，避免挂死。
const DB_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// 平台数据库配置（连接串包含口令时不在 Debug/日志/错误中回显）。
#[derive(Clone)]
pub struct DatabaseConfig {
    pg: PgConfig,
    display: String,
    password: Option<String>,
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseConfig")
            .field("display", &self.display)
            .finish_non_exhaustive()
    }
}

impl DatabaseConfig {
    /// 严格解析 `HIVEPOST_DATABASE_URL`：仅接受显式 `sslmode=disable` 的
    /// `postgres://` / `postgresql://` 连接串；不合法直接 fail-closed。
    pub fn parse(raw: &str) -> Result<Self, PlatformError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(PlatformError::config("HIVEPOST_DATABASE_URL 不能为空"));
        }
        if trimmed.len() > 4096 {
            return Err(PlatformError::config("HIVEPOST_DATABASE_URL 过长"));
        }
        let lower = trimmed.to_ascii_lowercase();
        if !(lower.starts_with("postgres://") || lower.starts_with("postgresql://")) {
            return Err(PlatformError::config(
                "HIVEPOST_DATABASE_URL 必须以 postgres:// 或 postgresql:// 开头",
            ));
        }
        let mut pg = PgConfig::from_str(trimmed)
            .map_err(|_| PlatformError::config("HIVEPOST_DATABASE_URL 格式非法"))?;
        if pg
            .get_user()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_none()
        {
            return Err(PlatformError::config(
                "HIVEPOST_DATABASE_URL 缺少数据库账号",
            ));
        }
        if pg
            .get_dbname()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_none()
        {
            return Err(PlatformError::config("HIVEPOST_DATABASE_URL 缺少数据库名"));
        }
        if pg.get_hosts().is_empty() {
            return Err(PlatformError::config(
                "HIVEPOST_DATABASE_URL 缺少数据库主机",
            ));
        }
        if pg.get_ssl_mode() != SslMode::Disable {
            return Err(PlatformError::config(
                "HIVEPOST_DATABASE_URL 必须显式设置 sslmode=disable；S0-1 仅支持本机/私网明文 PostgreSQL，TLS 连接留待后续切片",
            ));
        }
        let password = pg
            .get_password()
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
        pg.application_name("hivepost-server");
        pg.connect_timeout(DB_CONNECT_TIMEOUT);
        let display = describe_pg(&pg);
        Ok(Self {
            pg,
            display,
            password,
        })
    }

    pub fn pg_config(&self) -> &PgConfig {
        &self.pg
    }

    /// 无口令的连接目标摘要（`host:port/dbname`），可用于启动日志。
    pub fn display(&self) -> &str {
        &self.display
    }

    /// 从错误文本中移除数据库口令，防止驱动错误带入日志。
    pub fn sanitize(&self, text: &str) -> String {
        match self.password.as_deref() {
            Some(password) if !password.is_empty() => text.replace(password, "***"),
            _ => text.to_string(),
        }
    }
}

fn describe_host(host: &Host) -> String {
    #[cfg(unix)]
    {
        match host {
            Host::Tcp(host) => host.clone(),
            Host::Unix(_) => "unix-socket".to_string(),
        }
    }
    #[cfg(not(unix))]
    {
        match host {
            Host::Tcp(host) => host.clone(),
        }
    }
}

fn describe_pg(pg: &PgConfig) -> String {
    let host = pg
        .get_hosts()
        .first()
        .map(describe_host)
        .unwrap_or_else(|| "unknown".to_string());
    let port = pg.get_ports().first().copied().unwrap_or(5432);
    let dbname = pg.get_dbname().unwrap_or("unknown");
    format!("{host}:{port}/{dbname}")
}

/// 启动期平台配置：日志级别与可选数据库。`HIVEPOST_DATABASE_URL` 未设置时
/// 保持现有单用户单柜模式（不要求 PG）；一旦设置则所有数据库错误 fail-closed。
#[derive(Clone)]
pub struct PlatformConfig {
    pub log_level: LogLevel,
    pub database: Option<DatabaseConfig>,
}

impl PlatformConfig {
    pub fn from_env() -> Result<Self, PlatformError> {
        let log_level = match env::var("HIVEPOST_LOG_LEVEL") {
            Ok(raw) if !raw.trim().is_empty() => LogLevel::parse(raw.trim()).ok_or_else(|| {
                PlatformError::config("HIVEPOST_LOG_LEVEL 必须是 error/warn/info/debug 之一")
            })?,
            _ => LogLevel::Info,
        };
        let database = match env::var("HIVEPOST_DATABASE_URL") {
            Ok(raw) if !raw.trim().is_empty() => Some(DatabaseConfig::parse(&raw)?),
            _ => None,
        };
        Ok(Self {
            log_level,
            database,
        })
    }
}
