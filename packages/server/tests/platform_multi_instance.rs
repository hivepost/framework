//! ADR 0106 多实例/共享限速真实 PG 测试（S1 余项切片 B/C）。

mod support;

use hivepost_server::platform::config::DatabaseConfig;
use hivepost_server::platform::db::PlatformDb;
use hivepost_server::platform::recovery_rate::{
    recovery_rate_bucket_key, PgRecoveryRateLimiter, RecoveryRateAttempt, RecoveryRateLimiter,
};
use std::sync::Arc;
use support::pg::TestDatabase;
use tokio_postgres::{Client, NoTls};

async fn test_database(test_name: &str) -> Option<TestDatabase> {
    match TestDatabase::create().await {
        Ok(Some(db)) => Some(db),
        Ok(None) => {
            eprintln!(
                "跳过 {test_name}：未配置 PostgreSQL 测试环境（HIVEPOST_TEST_ADMIN_DATABASE_URL / HIVEPOST_TEST_PG_BIN）"
            );
            None
        }
        Err(error) => panic!("准备 PostgreSQL 测试环境失败：{error}"),
    }
}

async fn connect_unscoped(url: &str) -> Client {
    let (client, connection) = tokio_postgres::connect(url, NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pg_recovery_rate_limiter_shared_window_denied_counting_and_hashed_keys() {
    let Some(db) = test_database("shared_rate_limiter").await else {
        return;
    };
    let config = DatabaseConfig::parse(db.app_url()).unwrap();
    let (platform, _) = PlatformDb::open(config).await.unwrap();
    let platform = Arc::new(platform);
    let limiter = PgRecoveryRateLimiter::new(Arc::clone(&platform), 1_000, 2, 10);

    let attempt = RecoveryRateAttempt {
        account_id: "acc_rate_a",
        workspace_id: "ws_rate_a",
        source_ip: "10.0.0.1",
    };
    assert!(limiter.allow_attempt(&attempt).await.unwrap());
    assert!(limiter.allow_attempt(&attempt).await.unwrap());
    // 桶 A 超限（被拒尝试也记录）。
    assert!(!limiter.allow_attempt(&attempt).await.unwrap());
    // 另一账号同 IP 仍放行（桶 B 未满）。
    let other_account = RecoveryRateAttempt {
        account_id: "acc_rate_b",
        workspace_id: "ws_rate_a",
        source_ip: "10.0.0.1",
    };
    assert!(limiter.allow_attempt(&other_account).await.unwrap());
    // 同账号同工作区换 IP 仍受桶 A 限制。
    let other_ip = RecoveryRateAttempt {
        account_id: "acc_rate_a",
        workspace_id: "ws_rate_a",
        source_ip: "10.0.0.2",
    };
    assert!(!limiter.allow_attempt(&other_ip).await.unwrap());

    let raw = connect_unscoped(db.app_url()).await;
    let total: i64 = raw
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.recovery_rate_attempts",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    // 5 次尝试 × 2 桶事件行（被拒尝试同样写入两桶）。
    assert_eq!(total, 10);
    let keys: Vec<String> = raw
        .query(
            "SELECT DISTINCT bucket_key FROM hivepost_platform.recovery_rate_attempts",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    assert!(!keys.is_empty());
    for key in &keys {
        assert_eq!(key.len(), 64);
        assert!(key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        for plaintext in ["acc_rate_a", "ws_rate_a", "10.0.0.1", "10.0.0.2"] {
            assert!(!key.contains(plaintext));
            assert_ne!(key, &recovery_rate_bucket_key(plaintext));
        }
    }

    // 滑动窗口过期：回填全部事件时间到窗口之外后恢复放行。
    raw.execute(
        "UPDATE hivepost_platform.recovery_rate_attempts
         SET attempt_at_ms = attempt_at_ms - 5000",
        &[],
    )
    .await
    .unwrap();
    assert!(limiter.allow_attempt(&attempt).await.unwrap());
    let remaining_expired: i64 = raw
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.recovery_rate_attempts
             WHERE attempt_at_ms <= 0",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(remaining_expired, 0, "过期事件应被机会式清理");
}
