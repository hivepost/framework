//! 恢复读取/提交限速器（ADR 0104 §4.4 / ADR 0106 §4.3，S1 余项切片 B）。
//!
//! 路由层只依赖 `RecoveryRateLimiter` 异步可替换接口：平台模式默认装配
//! PostgreSQL 共享滑动窗口实现（多实例/重启共享计数）；进程内实现仅保留给单测/测试注入。
//! 默认策略：窗口 10 分钟；桶 A `(accountId, workspaceId)` 上限 20 次；
//! 桶 B `(sourceIp)` 上限 60 次。每次尝试（成功或失败/被拒）都计入两个桶；
//! 共享状态以 PostgreSQL 事务时间 `now()` 为唯一时钟，桶键以 SHA-256 域分离哈希存储。

use super::db::PlatformDb;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

pub const RECOVERY_RATE_WINDOW_MS: u64 = 10 * 60 * 1000;
pub const RECOVERY_RATE_ACCOUNT_WORKSPACE_LIMIT: usize = 20;
pub const RECOVERY_RATE_SOURCE_IP_LIMIT: usize = 60;
const MAX_TRACKED_BUCKETS: usize = 4096;
const BUCKET_KEY_DOMAIN: &str = "hivepost-recovery-rate-bucket/v1\n";
const ADVISORY_LOCK_DOMAIN: &str = "hivepost-recovery-rate/v1:";

/// 共享限速存储不可用/内部错误；不携带 SQL/连接串细节，路由层 fail-closed 503。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryRateError;

impl fmt::Display for RecoveryRateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "恢复限速存储暂不可用")
    }
}

impl std::error::Error for RecoveryRateError {}

/// 一次恢复读取/提交尝试的限速维度（不含请求体/密钥/恢复码）。
pub struct RecoveryRateAttempt<'a> {
    pub account_id: &'a str,
    pub workspace_id: &'a str,
    pub source_ip: &'a str,
}

/// 可替换限速器接口（ADR 0106 §4.3）：异步返回放行结果或存储错误；实现须线程安全。
pub trait RecoveryRateLimiter: Send + Sync {
    fn allow_attempt<'a>(
        &'a self,
        attempt: &'a RecoveryRateAttempt<'_>,
    ) -> Pin<Box<dyn Future<Output = Result<bool, RecoveryRateError>> + Send + 'a>>;
}

fn account_workspace_raw_key(account_id: &str, workspace_id: &str) -> String {
    format!("acct:{account_id}:{workspace_id}")
}

fn source_ip_raw_key(source_ip: &str) -> String {
    format!("ip:{source_ip}")
}

/// 桶键：`SHA-256("hivepost-recovery-rate-bucket/v1\n" + 原始桶键)` 的 64 位小写 hex。
pub fn recovery_rate_bucket_key(raw_key: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(BUCKET_KEY_DOMAIN.as_bytes());
    hasher.update(raw_key.as_bytes());
    hex::encode(hasher.finalize())
}

/// 默认进程内滑动窗口实现（单实例；保留用于单测/测试注入）。
pub struct InProcessRecoveryRateLimiter {
    window_ms: u64,
    account_workspace_limit: usize,
    source_ip_limit: usize,
    windows: Mutex<HashMap<String, VecDeque<u64>>>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl InProcessRecoveryRateLimiter {
    pub fn new(window_ms: u64, account_workspace_limit: usize, source_ip_limit: usize) -> Self {
        Self::new_with_clock(
            window_ms,
            account_workspace_limit,
            source_ip_limit,
            hivepost_core::workspace_vault::now_ms,
        )
    }

    pub fn new_with_clock<F>(
        window_ms: u64,
        account_workspace_limit: usize,
        source_ip_limit: usize,
        clock: F,
    ) -> Self
    where
        F: Fn() -> u64 + Send + Sync + 'static,
    {
        Self {
            window_ms,
            account_workspace_limit,
            source_ip_limit,
            windows: Mutex::new(HashMap::new()),
            clock: Arc::new(clock),
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(
            RECOVERY_RATE_WINDOW_MS,
            RECOVERY_RATE_ACCOUNT_WORKSPACE_LIMIT,
            RECOVERY_RATE_SOURCE_IP_LIMIT,
        )
    }

    fn allow_attempt_sync(&self, attempt: &RecoveryRateAttempt<'_>) -> bool {
        let now_ms = (self.clock)();
        let mut windows = match self.windows.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let cutoff = now_ms.saturating_sub(self.window_ms);
        let account_key = format!("acct:{}:{}", attempt.account_id, attempt.workspace_id);
        let ip_key = format!("ip:{}", attempt.source_ip);
        let account_count = match windows.get_mut(&account_key) {
            Some(window) => {
                prune_expired(window, cutoff);
                window.len()
            }
            None => 0,
        };
        let ip_count = match windows.get_mut(&ip_key) {
            Some(window) => {
                prune_expired(window, cutoff);
                window.len()
            }
            None => 0,
        };
        let allowed =
            account_count < self.account_workspace_limit && ip_count < self.source_ip_limit;
        windows.entry(account_key).or_default().push_back(now_ms);
        windows.entry(ip_key).or_default().push_back(now_ms);
        if windows.len() > MAX_TRACKED_BUCKETS {
            windows.retain(|_, window| {
                prune_expired(window, cutoff);
                !window.is_empty()
            });
        }
        allowed
    }
}

impl Default for InProcessRecoveryRateLimiter {
    fn default() -> Self {
        Self::with_defaults()
    }
}

fn prune_expired(window: &mut VecDeque<u64>, cutoff: u64) {
    window.retain(|timestamp| *timestamp > cutoff);
}

impl RecoveryRateLimiter for InProcessRecoveryRateLimiter {
    fn allow_attempt<'a>(
        &'a self,
        attempt: &'a RecoveryRateAttempt<'_>,
    ) -> Pin<Box<dyn Future<Output = Result<bool, RecoveryRateError>> + Send + 'a>> {
        let allowed = self.allow_attempt_sync(attempt);
        Box::pin(async move { Ok(allowed) })
    }
}

/// PostgreSQL 共享滑动窗口实现（ADR 0106 §4.3）：多实例共享计数、重启不清零。
pub struct PgRecoveryRateLimiter {
    db: Arc<PlatformDb>,
    window_ms: u64,
    account_workspace_limit: usize,
    source_ip_limit: usize,
}

impl PgRecoveryRateLimiter {
    pub fn new(
        db: Arc<PlatformDb>,
        window_ms: u64,
        account_workspace_limit: usize,
        source_ip_limit: usize,
    ) -> Self {
        Self {
            db,
            window_ms,
            account_workspace_limit,
            source_ip_limit,
        }
    }

    pub fn with_defaults(db: Arc<PlatformDb>) -> Self {
        Self::new(
            db,
            RECOVERY_RATE_WINDOW_MS,
            RECOVERY_RATE_ACCOUNT_WORKSPACE_LIMIT,
            RECOVERY_RATE_SOURCE_IP_LIMIT,
        )
    }

    async fn evaluate(
        &self,
        account_key: String,
        ip_key: String,
    ) -> Result<bool, RecoveryRateError> {
        let mut lock_keys = vec![account_key.clone(), ip_key.clone()];
        lock_keys.sort();
        let window_ms = self.window_ms.min(i64::MAX as u64) as i64;
        let account_limit = self.account_workspace_limit as i64;
        let ip_limit = self.source_ip_limit as i64;
        let outcome = self
            .db
            .run(move |client| {
                let lock_keys = lock_keys.clone();
                let account_key = account_key.clone();
                let ip_key = ip_key.clone();
                Box::pin(async move {
                    let tx = client.transaction().await?;
                    // 固定字典序获取事务级 advisory lock，避免并发交叉死锁。
                    for key in &lock_keys {
                        tx.query_one(
                            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0::bigint))",
                            &[&format!("{ADVISORY_LOCK_DOMAIN}{key}")],
                        )
                        .await?;
                    }
                    let now_ms: i64 = tx
                        .query_one("SELECT (EXTRACT(EPOCH FROM now()) * 1000)::bigint", &[])
                        .await?
                        .get(0);
                    let cutoff = now_ms.saturating_sub(window_ms);
                    for key in [&account_key, &ip_key] {
                        tx.execute(
                            "DELETE FROM hivepost_platform.recovery_rate_attempts
                             WHERE bucket_key = $1 AND attempt_at_ms <= $2",
                            &[key, &cutoff],
                        )
                        .await?;
                    }
                    // 有界全局清理，回收不活跃桶的过期事件。
                    tx.execute(
                        "DELETE FROM hivepost_platform.recovery_rate_attempts
                         WHERE id IN (
                             SELECT id FROM hivepost_platform.recovery_rate_attempts
                              WHERE attempt_at_ms <= $1
                              LIMIT 512
                         )",
                        &[&cutoff],
                    )
                    .await?;
                    let account_count: i64 = tx
                        .query_one(
                            "SELECT count(*)::bigint FROM hivepost_platform.recovery_rate_attempts
                             WHERE bucket_key = $1",
                            &[&account_key],
                        )
                        .await?
                        .get(0);
                    let ip_count: i64 = tx
                        .query_one(
                            "SELECT count(*)::bigint FROM hivepost_platform.recovery_rate_attempts
                             WHERE bucket_key = $1",
                            &[&ip_key],
                        )
                        .await?
                        .get(0);
                    let allowed = account_count < account_limit && ip_count < ip_limit;
                    // 与进程内实现一致：被拒尝试也写入两桶事件。
                    for key in [&account_key, &ip_key] {
                        tx.execute(
                            "INSERT INTO hivepost_platform.recovery_rate_attempts
                             (bucket_key, attempt_at_ms)
                             VALUES ($1, $2)",
                            &[key, &now_ms],
                        )
                        .await?;
                    }
                    tx.commit().await?;
                    Ok(allowed)
                })
            })
            .await;
        outcome.map_err(|_| RecoveryRateError)
    }
}

impl RecoveryRateLimiter for PgRecoveryRateLimiter {
    fn allow_attempt<'a>(
        &'a self,
        attempt: &'a RecoveryRateAttempt<'_>,
    ) -> Pin<Box<dyn Future<Output = Result<bool, RecoveryRateError>> + Send + 'a>> {
        let account_key = recovery_rate_bucket_key(&account_workspace_raw_key(
            attempt.account_id,
            attempt.workspace_id,
        ));
        let ip_key = recovery_rate_bucket_key(&source_ip_raw_key(attempt.source_ip));
        Box::pin(async move { self.evaluate(account_key, ip_key).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn attempt<'a>(
        account_id: &'a str,
        workspace_id: &'a str,
        source_ip: &'a str,
    ) -> RecoveryRateAttempt<'a> {
        RecoveryRateAttempt {
            account_id,
            workspace_id,
            source_ip,
        }
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn timed_limiter(
        window_ms: u64,
        account_limit: usize,
        ip_limit: usize,
    ) -> (InProcessRecoveryRateLimiter, Arc<AtomicU64>) {
        let clock = Arc::new(AtomicU64::new(0));
        let clock_for_limiter = Arc::clone(&clock);
        let limiter = InProcessRecoveryRateLimiter::new_with_clock(
            window_ms,
            account_limit,
            ip_limit,
            move || clock_for_limiter.load(Ordering::SeqCst),
        );
        (limiter, clock)
    }

    #[test]
    fn defaults_allow_twenty_account_workspace_and_sixty_ip_attempts() {
        let (limiter, clock) = timed_limiter(
            RECOVERY_RATE_WINDOW_MS,
            RECOVERY_RATE_ACCOUNT_WORKSPACE_LIMIT,
            RECOVERY_RATE_SOURCE_IP_LIMIT,
        );
        let request = attempt("acc_a", "ws_a", "10.0.0.1");
        for index in 0..RECOVERY_RATE_ACCOUNT_WORKSPACE_LIMIT as u64 {
            clock.store(1_000 + index, Ordering::SeqCst);
            assert!(block_on(limiter.allow_attempt(&request)).unwrap());
        }
        clock.store(2_000, Ordering::SeqCst);
        assert!(!block_on(limiter.allow_attempt(&request)).unwrap());
        // 其他 (account, workspace) 仍可用；同账号工作区换 IP 仍受桶 A 限制。
        assert!(block_on(limiter.allow_attempt(&attempt("acc_b", "ws_a", "10.0.0.1"))).unwrap());
        assert!(!block_on(limiter.allow_attempt(&attempt("acc_a", "ws_a", "10.0.0.2"))).unwrap());

        // 桶 B：60 次/10 分钟（多账号多工作区集中同一 IP）。
        let (ip_limiter, ip_clock) = timed_limiter(RECOVERY_RATE_WINDOW_MS, 100, 5);
        for index in 0..5u64 {
            ip_clock.store(100 + index, Ordering::SeqCst);
            let account = format!("acc_{index}");
            assert!(
                block_on(ip_limiter.allow_attempt(&attempt(&account, "ws_a", "10.0.0.9"))).unwrap()
            );
        }
        ip_clock.store(200, Ordering::SeqCst);
        assert!(
            !block_on(ip_limiter.allow_attempt(&attempt("acc_new", "ws_a", "10.0.0.9"))).unwrap()
        );
        ip_clock.store(201, Ordering::SeqCst);
        assert!(
            block_on(ip_limiter.allow_attempt(&attempt("acc_new", "ws_a", "10.0.0.10"))).unwrap()
        );
    }

    #[test]
    fn sliding_window_expires_and_denied_attempts_are_counted() {
        let (limiter, clock) = timed_limiter(1_000, 2, 10);
        let request = attempt("acc_w", "ws_w", "127.0.0.1");
        clock.store(10_000, Ordering::SeqCst);
        assert!(block_on(limiter.allow_attempt(&request)).unwrap());
        clock.store(10_100, Ordering::SeqCst);
        assert!(block_on(limiter.allow_attempt(&request)).unwrap());
        clock.store(10_200, Ordering::SeqCst);
        assert!(!block_on(limiter.allow_attempt(&request)).unwrap());
        // 窗口内多次被拒不会在窗口滑过后永久封锁：10_000 的尝试在 11_001 过期，
        // 但仍保留 10_100/10_200 两次（被拒尝试也计数）→ 仍限速。
        clock.store(11_001, Ordering::SeqCst);
        assert!(!block_on(limiter.allow_attempt(&request)).unwrap());
        // 全部过期后恢复放行。
        clock.store(12_001, Ordering::SeqCst);
        assert!(block_on(limiter.allow_attempt(&request)).unwrap());
    }

    #[test]
    fn bucket_keys_are_domain_separated_sha256_hex() {
        let key = recovery_rate_bucket_key(&account_workspace_raw_key("acc_a", "ws_a"));
        assert_eq!(key.len(), 64);
        assert!(key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert!(!key.contains("acc_a"));
        assert_ne!(
            key,
            recovery_rate_bucket_key(&account_workspace_raw_key("acc_a", "ws_b"))
        );
        assert_ne!(
            key,
            recovery_rate_bucket_key(&source_ip_raw_key("10.0.0.1"))
        );
    }
}
