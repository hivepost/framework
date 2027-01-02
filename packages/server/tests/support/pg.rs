#![allow(dead_code)]

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use tokio_postgres::{Client, NoTls};

static DB_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 供集成测试使用的真实 PostgreSQL 环境：
/// - 优先使用 `HIVEPOST_TEST_ADMIN_DATABASE_URL`（超级用户维护库），在共享实例上
///   为每个测试创建独立的非超级用户角色 + 数据库；
/// - 否则使用 `HIVEPOST_TEST_PG_BIN` 或 PATH 中的 `initdb`/`pg_ctl` 启动一次性本地集群，
///   再创建独立角色 + 数据库；
/// - 两者都不可用时返回 `Ok(None)` 由测试显式跳过。
pub struct TestDatabase {
    admin_url: String,
    app_url: String,
    db_name: String,
    role_name: String,
    shared: bool,
    _cluster: Option<PgCluster>,
}

impl TestDatabase {
    pub async fn create() -> Result<Option<Self>, String> {
        if let Ok(admin_url) = std::env::var("HIVEPOST_TEST_ADMIN_DATABASE_URL") {
            let admin_url = admin_url.trim().to_string();
            if !admin_url.is_empty() {
                return create_on_admin(&admin_url, None).await.map(Some);
            }
        }
        let Some(bin_dir) = find_pg_bin()? else {
            return Ok(None);
        };
        let cluster = PgCluster::start(&bin_dir)?;
        let admin_url = cluster.url();
        create_on_admin(&admin_url, Some(cluster)).await.map(Some)
    }

    pub fn app_url(&self) -> &str {
        &self.app_url
    }

    pub fn admin_url(&self) -> &str {
        &self.admin_url
    }

    pub fn db_name(&self) -> &str {
        &self.db_name
    }
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        if !self.shared {
            return;
        }
        let admin_url = self.admin_url.clone();
        let db_name = self.db_name.clone();
        let role_name = self.role_name.clone();
        let _ = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async move {
                let Ok((client, connection)) = tokio_postgres::connect(&admin_url, NoTls).await
                else {
                    return;
                };
                tokio::spawn(async move {
                    let _ = connection.await;
                });
                let _ = client
                    .batch_execute(&format!("DROP DATABASE IF EXISTS {db_name} WITH (FORCE)"))
                    .await;
                let _ = client
                    .batch_execute(&format!("DROP ROLE IF EXISTS {role_name}"))
                    .await;
            });
        })
        .join();
    }
}

pub struct PgCluster {
    _temp: TempDir,
    bin_dir: PathBuf,
    data_dir: PathBuf,
    port: u16,
}

impl PgCluster {
    fn start(bin_dir: &Path) -> Result<Self, String> {
        let temp = tempfile::tempdir().map_err(|error| format!("创建临时目录失败：{error}"))?;
        let data_dir = temp.path().join("data");
        let init_output = Command::new(bin_dir.join(exe("initdb")))
            .arg("-D")
            .arg(&data_dir)
            .arg("--auth=trust")
            .arg("-U")
            .arg("postgres")
            .arg("-E")
            .arg("UTF8")
            .arg("--no-locale")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|error| format!("启动 initdb 失败：{error}"))?;
        if !init_output.status.success() {
            return Err(format!(
                "initdb 失败：{}",
                String::from_utf8_lossy(&init_output.stderr)
            ));
        }
        // 同一测试二进制内的用例并行运行，`free_port` 释放探针后到 PostgreSQL 真正绑定之间
        // 可能被其它用例抢到同一端口；遇到端口占用时换一个端口重试（最多 5 次）。
        let mut last_error = String::new();
        for attempt in 0..5 {
            let port = free_port()?;
            let log_file = temp.path().join(format!("pg-{attempt}.log"));
            let status = Command::new(bin_dir.join(exe("pg_ctl")))
                .arg("-D")
                .arg(&data_dir)
                .arg("-l")
                .arg(&log_file)
                .arg("-o")
                .arg(format!(
                    "-p {port} -h 127.0.0.1 -c listen_addresses=127.0.0.1"
                ))
                .arg("-w")
                .arg("-t")
                .arg("30")
                .arg("start")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|error| format!("启动临时 PostgreSQL 失败：{error}"))?;
            if status.success() {
                return Ok(Self {
                    _temp: temp,
                    bin_dir: bin_dir.to_path_buf(),
                    data_dir,
                    port,
                });
            }
            let log = std::fs::read_to_string(&log_file).unwrap_or_default();
            last_error = format!("启动临时 PostgreSQL 失败：{log}");
            let port_conflict = log.contains("could not bind")
                || log.contains("could not create any TCP/IP sockets")
                || log.contains("Address already in use")
                || log.contains("通常每个套接字地址");
            if !port_conflict {
                break;
            }
        }
        Err(last_error)
    }

    fn url(&self) -> String {
        format!(
            "postgres://postgres@127.0.0.1:{}/postgres?sslmode=disable",
            self.port
        )
    }
}

impl Drop for PgCluster {
    fn drop(&mut self) {
        let _ = Command::new(self.bin_dir.join(exe("pg_ctl")))
            .arg("-D")
            .arg(&self.data_dir)
            .arg("-m")
            .arg("immediate")
            .arg("-w")
            .arg("-t")
            .arg("15")
            .arg("stop")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

async fn create_on_admin(
    admin_url: &str,
    cluster: Option<PgCluster>,
) -> Result<TestDatabase, String> {
    let (admin, connection) = tokio_postgres::connect(admin_url, NoTls)
        .await
        .map_err(|error| format!("连接测试 PostgreSQL 失败：{error}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let counter = DB_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let suffix = format!(
        "{}_{}_{}",
        std::process::id(),
        counter,
        nanos % 1_000_000_000
    );
    let role_name = format!("tl_test_role_{suffix}");
    let db_name = format!("tl_test_db_{suffix}");
    let password = format!("tl_test_pw_{suffix}");
    admin
        .batch_execute(&format!(
            "CREATE ROLE {role_name} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '{password}'"
        ))
        .await
        .map_err(|error| format!("创建测试角色失败：{error}"))?;
    if let Err(error) = admin
        .batch_execute(&format!("CREATE DATABASE {db_name} OWNER {role_name}"))
        .await
    {
        let _ = admin
            .batch_execute(&format!("DROP ROLE IF EXISTS {role_name}"))
            .await;
        return Err(format!("创建测试数据库失败：{error}"));
    }
    let parsed: tokio_postgres::Config = admin_url
        .parse()
        .map_err(|_| "测试管理员连接串非法".to_string())?;
    let host = parsed
        .get_hosts()
        .iter()
        .find_map(test_tcp_host)
        .ok_or_else(|| "测试管理员连接串缺少 TCP 主机".to_string())?;
    let port = parsed.get_ports().first().copied().unwrap_or(5432);
    let app_url =
        format!("postgres://{role_name}:{password}@{host}:{port}/{db_name}?sslmode=disable");
    drop(admin);
    Ok(TestDatabase {
        admin_url: admin_url.to_string(),
        app_url,
        db_name,
        role_name,
        shared: cluster.is_none(),
        _cluster: cluster,
    })
}

fn test_tcp_host(host: &tokio_postgres::config::Host) -> Option<String> {
    match host {
        tokio_postgres::config::Host::Tcp(host) => Some(host.clone()),
        #[cfg(unix)]
        tokio_postgres::config::Host::Unix(_) => None,
    }
}

pub async fn connect_admin(admin_url: &str) -> Result<Client, String> {
    let (client, connection) = tokio_postgres::connect(admin_url, NoTls)
        .await
        .map_err(|error| format!("连接测试管理员数据库失败：{error}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(client)
}

fn find_pg_bin() -> Result<Option<PathBuf>, String> {
    if let Ok(raw) = std::env::var("HIVEPOST_TEST_PG_BIN") {
        let dir = PathBuf::from(raw.trim());
        if !dir.as_os_str().is_empty() {
            if dir.join(exe("initdb")).is_file() && dir.join(exe("pg_ctl")).is_file() {
                return Ok(Some(dir));
            }
            return Err(format!(
                "HIVEPOST_TEST_PG_BIN 指向的目录缺少 initdb/pg_ctl：{}",
                dir.display()
            ));
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.join(exe("initdb")).is_file() && dir.join(exe("pg_ctl")).is_file() {
                return Ok(Some(dir));
            }
        }
    }
    Ok(None)
}

fn free_port() -> Result<u16, String> {
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|error| format!("分配临时端口失败：{error}"))?;
    let port = listener
        .local_addr()
        .map_err(|error| format!("读取临时端口失败：{error}"))?
        .port();
    drop(listener);
    Ok(port)
}

fn exe(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}
