use super::config::DatabaseConfig;
use super::migrations::{apply_migrations, MigrationReport, PLATFORM_SCHEMA_VERSION};
use super::PlatformError;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio_postgres::{Client, NoTls, Transaction};

const READY_QUERY_TIMEOUT: Duration = Duration::from_secs(1);
const READY_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// 事务局部 RLS 作用域（ADR 0105 §4.1）。只能在显式事务内以
/// `set_config(..., true)` 设置，提交/回滚自动清除，禁止会话级设置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbScope {
    Workspace(String),
    Account(String),
    Instance,
    Maintenance,
}

impl DbScope {
    pub fn kind(&self) -> &'static str {
        match self {
            DbScope::Workspace(_) => "workspace",
            DbScope::Account(_) => "account",
            DbScope::Instance => "instance",
            DbScope::Maintenance => "maintenance",
        }
    }

    pub fn workspace_id(&self) -> Option<&str> {
        match self {
            DbScope::Workspace(workspace_id) => Some(workspace_id.as_str()),
            _ => None,
        }
    }

    pub fn account_id(&self) -> Option<&str> {
        match self {
            DbScope::Account(account_id) => Some(account_id.as_str()),
            _ => None,
        }
    }

    /// 在已有事务内写入事务局部 RLS 上下文（`set_config(..., true)`）。
    pub async fn apply(&self, tx: &Transaction<'_>) -> Result<(), tokio_postgres::Error> {
        tx.query_one(
            "SELECT set_config('hivepost.scope_kind', $1, true), \
                    set_config('hivepost.workspace_id', $2, true), \
                    set_config('hivepost.account_id', $3, true)",
            &[
                &self.kind(),
                &self.workspace_id().unwrap_or(""),
                &self.account_id().unwrap_or(""),
            ],
        )
        .await?;
        Ok(())
    }
}

/// 开启显式事务并立即设置事务局部 RLS 作用域；所有访问 RLS 表的路径必须经此入口。
pub async fn begin_scoped_tx<'a>(
    client: &'a mut Client,
    scope: &DbScope,
) -> Result<Transaction<'a>, tokio_postgres::Error> {
    let tx = client.transaction().await?;
    scope.apply(&tx).await?;
    Ok(tx)
}

/// 平台数据库句柄：启动时校验非超级用户并执行迁移；就绪检查在连接断开时
/// 自动丢弃旧连接并尝试重连（依赖恢复后 `/readyz` 自动恢复正常）。
pub struct PlatformDb {
    config: DatabaseConfig,
    client: Mutex<Option<Client>>,
}

impl PlatformDb {
    pub async fn open(config: DatabaseConfig) -> Result<(Self, MigrationReport), PlatformError> {
        let mut client = connect_client(&config).await?;
        verify_app_role(&client, &config).await?;
        let report = apply_migrations(&mut client, super::migrations::PLATFORM_MIGRATIONS).await?;
        Ok((
            Self {
                config,
                client: Mutex::new(Some(client)),
            },
            report,
        ))
    }

    pub fn display(&self) -> &str {
        self.config.display()
    }

    /// 在独占连接上执行一次数据库操作；连接类错误时丢弃旧连接并重试一次。
    /// 应用级错误通过内部 `Result<T, _>` 返回，不触发重连。
    pub async fn run<T, F>(&self, operation: F) -> Result<T, PlatformError>
    where
        F: for<'a> Fn(
            &'a mut Client,
        ) -> Pin<
            Box<dyn Future<Output = Result<T, tokio_postgres::Error>> + Send + 'a>,
        >,
    {
        let mut guard = self.client.lock().await;
        if guard.is_none() {
            *guard = Some(connect_client(&self.config).await?);
        }
        let first = {
            let client = guard.as_mut().expect("client initialized");
            operation(client).await
        };
        match first {
            Ok(value) => Ok(value),
            Err(_) => {
                *guard = None;
                *guard = Some(connect_client(&self.config).await?);
                let client = guard.as_mut().expect("client initialized");
                operation(client).await.map_err(|error| {
                    PlatformError::new(
                        "platform.db-query",
                        format!(
                            "数据库操作失败：{}",
                            self.config.sanitize(&error.to_string())
                        ),
                    )
                })
            }
        }
    }

    /// 获取会话级 advisory lock（平台模式启动期内核状态对齐串行化；异常退出连接断开自动释放）。
    pub async fn acquire_session_advisory_lock(&self, key: i64) -> Result<(), PlatformError> {
        self.run(move |client| {
            Box::pin(async move {
                client
                    .query_one("SELECT pg_advisory_lock($1)", &[&key])
                    .await?;
                Ok(())
            })
        })
        .await
    }

    /// 释放会话级 advisory lock（best-effort；失败时连接关闭亦会释放）。
    pub async fn release_session_advisory_lock(&self, key: i64) {
        let _ = self
            .run(move |client| {
                Box::pin(async move {
                    client
                        .query_one("SELECT pg_advisory_unlock($1)", &[&key])
                        .await?;
                    Ok(())
                })
            })
            .await;
    }

    /// 最小就绪检查：数据库可达且平台 schema 版本与当前程序一致。
    /// 任何失败只返回布尔值，不向探针/日志暴露内部错误与连接信息。
    pub async fn check_ready(&self) -> bool {
        let expected = i64::from(PLATFORM_SCHEMA_VERSION);
        let mut guard = self.client.lock().await;
        if let Some(client) = guard.as_ref() {
            if matches!(
                tokio::time::timeout(READY_QUERY_TIMEOUT, schema_version(client)).await,
                Ok(Ok(version)) if version == expected
            ) {
                return true;
            }
        }
        *guard = None;
        let connected =
            tokio::time::timeout(READY_CONNECT_TIMEOUT, connect_client(&self.config)).await;
        if let Ok(Ok(client)) = connected {
            if matches!(
                tokio::time::timeout(READY_QUERY_TIMEOUT, schema_version(&client)).await,
                Ok(Ok(version)) if version == expected
            ) {
                *guard = Some(client);
                return true;
            }
        }
        false
    }
}

async fn schema_version(client: &Client) -> Result<i64, tokio_postgres::Error> {
    let row = client
        .query_one(
            "SELECT COALESCE(MAX(version), 0)::bigint FROM hivepost_platform.schema_migrations",
            &[],
        )
        .await?;
    Ok(row.get::<_, i64>(0))
}

pub(crate) async fn connect_client(config: &DatabaseConfig) -> Result<Client, PlatformError> {
    let (client, connection) = config.pg_config().connect(NoTls).await.map_err(|error| {
        PlatformError::new(
            "platform.db-connect",
            format!("连接数据库失败：{}", config.sanitize(&error.to_string())),
        )
    })?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(client)
}

pub(crate) async fn verify_app_role(
    client: &Client,
    config: &DatabaseConfig,
) -> Result<(), PlatformError> {
    let row = client
        .query_one(
            "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user",
            &[],
        )
        .await
        .map_err(|error| {
            PlatformError::new(
                "platform.db-connect",
                format!(
                    "校验数据库账号失败：{}",
                    config.sanitize(&error.to_string())
                ),
            )
        })?;
    let is_superuser: bool = row
        .try_get(0)
        .map_err(|_| PlatformError::new("platform.db-connect", "无法读取数据库账号权限属性"))?;
    if is_superuser {
        return Err(PlatformError::new(
            "platform.db-superuser",
            "应用数据库账号不得为超级用户；请使用最小权限的非超级用户角色",
        ));
    }
    let bypass_rls: bool = row
        .try_get(1)
        .map_err(|_| PlatformError::new("platform.db-connect", "无法读取数据库账号权限属性"))?;
    if bypass_rls {
        return Err(PlatformError::new(
            "platform.db-bypassrls",
            "应用数据库账号不得具有 BYPASSRLS 权限；请使用最小权限的非超级用户角色",
        ));
    }
    Ok(())
}

/// 供运维命令使用：连接并强制应用账号为非超级用户，不自动迁移。
pub async fn connect_verified(config: &DatabaseConfig) -> Result<Client, PlatformError> {
    let client = connect_client(config).await?;
    verify_app_role(&client, config).await?;
    Ok(client)
}
