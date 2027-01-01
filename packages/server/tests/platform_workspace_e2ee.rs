//! S1 切片 2A：平台迁移 v3 与工作区 E2EE 仓储层真实 PG 集成测试（ADR 0101 §3–§7/§11）。
//! 不覆盖 HTTP 路由（2B）、CLI/桌面 UI、备份格式升级/单工作区恢复（切片 4，见
//! `platform_workspace_backup_e2e.rs`）。

mod support;

use hivepost_core::workspace_vault::{
    container_digest, seal_workspace_key_envelope_with_material,
    seal_workspace_object_with_material, seal_workspace_recovery_package, AccountRoot,
    DeviceCredential, DeviceCredentialParams, DeviceKeys, DirectoryDevice, DirectoryMember,
    EnvelopeSealInput, EnvelopeSealMaterial, RecoverySealMaterial, RecoverySharePlan, RotationInfo,
    WorkspaceDirectory, WorkspaceKeyEnvelope, WorkspaceKeyringEntry, WorkspaceRecoveryPackage,
    FACTOR_KEEPER, FACTOR_RECOVERY, SCHEMA_V1, WORKSPACE_DIRECTORY_FORMAT,
};
use hivepost_server::platform::config::DatabaseConfig;
use hivepost_server::platform::db::PlatformDb;
use hivepost_server::platform::migrations::{
    apply_migrations, Migration, PLATFORM_MIGRATIONS, PLATFORM_SCHEMA_VERSION,
};
use hivepost_server::platform::workspace_e2ee::*;
use std::path::PathBuf;
use std::sync::Arc;
use support::pg::TestDatabase;
use tempfile::tempdir;
use tokio_postgres::{Client, NoTls};

const WS: &str = "ws_e2ee_test";
const WK1: [u8; 32] = [0x51; 32];
const WK2: [u8; 32] = [0x62; 32];
const RECOVERY_CODE: &str = "A1B2-C3D4-E5F6-G7H8-J9K0-M2N3";
const KEEPER_CODE: &str = "P4Q5-R6S7-T8V9-W0X1-Y2Z3-A4B5";

#[derive(Clone)]
struct TestDevice {
    device_id: String,
    sig_secret: String,
    kex_secret: String,
    sig_public: String,
    kex_public: String,
    credential: DeviceCredential,
}

#[derive(Clone)]
struct TestAccount {
    account_id: String,
    root_secret: String,
    root_public: String,
    devices: Vec<TestDevice>,
}

fn account_id(name: &str) -> String {
    format!("acc_syn_{name}")
}

fn device_id(num: u64) -> String {
    format!("dv_{:032x}", num)
}

fn seed_hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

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

async fn connect(url: &str) -> Client {
    let (client, connection) = tokio_postgres::connect(url, NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client
        .execute(
            "SELECT set_config('hivepost.scope_kind', 'maintenance', false)",
            &[],
        )
        .await
        .unwrap();
    client
}

async fn open_repo(
    db: &TestDatabase,
    data_dir: PathBuf,
) -> (Arc<PlatformDb>, WorkspaceE2eeRepository) {
    let config = DatabaseConfig::parse(db.app_url()).unwrap();
    let (platform, _) = PlatformDb::open(config).await.unwrap();
    let platform = Arc::new(platform);
    (
        Arc::clone(&platform),
        WorkspaceE2eeRepository::new(platform, data_dir),
    )
}

async fn create_test_account(
    repo: &WorkspaceE2eeRepository,
    client: &Client,
    name: &str,
    root_seed: u8,
    device_specs: &[(u64, u8, u8)],
) -> TestAccount {
    let account_id = account_id(name);
    client
        .execute(
            "INSERT INTO hivepost_platform.accounts (id, username, display_name, status)
             VALUES ($1, $2, $2, 'active')",
            &[&account_id, &format!("user_{name}")],
        )
        .await
        .unwrap();
    let root_secret = seed_hex(root_seed);
    let root = AccountRoot::from_secret_hex(&root_secret).unwrap();
    let root_public = root.public_key_hex();
    repo.register_account_root(RegisterAccountRootRequest {
        account_id: account_id.clone(),
        root_public_key: root_public.clone(),
        request_id: format!("req-root-{name}"),
    })
    .await
    .unwrap();
    let mut account = TestAccount {
        account_id: account_id.clone(),
        root_secret,
        root_public,
        devices: Vec::new(),
    };
    for (index, (num, sig_seed, kex_seed)) in device_specs.iter().enumerate() {
        add_test_device(repo, &mut account, &root, *num, *sig_seed, *kex_seed, index).await;
    }
    account
}

async fn add_test_device(
    repo: &WorkspaceE2eeRepository,
    account: &mut TestAccount,
    root: &AccountRoot,
    num: u64,
    sig_seed: u8,
    kex_seed: u8,
    index: usize,
) -> TestDevice {
    let dev_id = device_id(num);
    let sig_secret = seed_hex(sig_seed);
    let kex_secret = seed_hex(kex_seed);
    let keys = DeviceKeys::from_secret_hex(&sig_secret, &kex_secret).unwrap();
    let credential = root
        .issue_credential(&DeviceCredentialParams {
            account_id: account.account_id.clone(),
            device_id: dev_id.clone(),
            sig_public_key: keys.sig_public_key_hex(),
            kex_public_key: keys.kex_public_key_hex(),
            label: format!("合成设备 {num}"),
            issued_at_ms: 1_760_000_000_000,
            expires_at_ms: None,
        })
        .unwrap();
    repo.register_device(RegisterDeviceRequest {
        actor_account_id: account.account_id.clone(),
        credential: credential.clone(),
        request_id: format!("req-dev-{num}"),
    })
    .await
    .unwrap();
    let device = TestDevice {
        device_id: dev_id,
        sig_secret,
        kex_secret,
        sig_public: keys.sig_public_key_hex(),
        kex_public: keys.kex_public_key_hex(),
        credential,
    };
    account.devices.push(device.clone());
    let _ = index;
    device
}

fn directory_member(
    account: &TestAccount,
    device_indices: &[usize],
    role: &str,
) -> DirectoryMember {
    DirectoryMember {
        member_id: account.account_id.clone(),
        account_id: account.account_id.clone(),
        role: role.to_string(),
        status: "active".to_string(),
        devices: device_indices
            .iter()
            .map(|index| {
                let device = &account.devices[*index];
                DirectoryDevice {
                    device_id: device.device_id.clone(),
                    sig_public_key: device.sig_public.clone(),
                    kex_public_key: device.kex_public.clone(),
                    credential_sha256: device.credential.credential_sha256().unwrap(),
                }
            })
            .collect(),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_directory(
    ws: &str,
    version: u64,
    previous: Option<String>,
    key_epoch: u64,
    rotation_state: &str,
    rotation: Option<RotationInfo>,
    members: Vec<DirectoryMember>,
    signer_device_id: &str,
    signer_sig_secret: &str,
) -> WorkspaceDirectory {
    let mut directory = WorkspaceDirectory {
        format: WORKSPACE_DIRECTORY_FORMAT.to_string(),
        schema: SCHEMA_V1,
        workspace_id: ws.to_string(),
        version,
        previous_sha256: previous,
        key_epoch,
        rotation_state: rotation_state.to_string(),
        rotation,
        members,
        issued_at_ms: 1_760_000_000_000 + version,
        signer_device_id: signer_device_id.to_string(),
        signature: String::new(),
    };
    directory.sign(signer_sig_secret).unwrap();
    directory
}

#[allow(clippy::too_many_arguments)]
fn make_envelope(
    ws: &str,
    member_id: &str,
    device_id: &str,
    recipient_kex: &str,
    key_epoch: u64,
    wk: &[u8; 32],
    sender_device_id: &str,
    sender_sig_secret: &str,
    seed: u8,
) -> WorkspaceKeyEnvelope {
    let material = EnvelopeSealMaterial {
        envelope_id: format!("we_{}", format!("{seed:02x}").repeat(16)),
        ephemeral_secret_hex: format!("{:02x}", seed.wrapping_add(31)).repeat(32),
        nonce_hex: format!("{:02x}", seed.wrapping_add(47)).repeat(12),
    };
    seal_workspace_key_envelope_with_material(
        &EnvelopeSealInput {
            workspace_id: ws.to_string(),
            member_id: member_id.to_string(),
            device_id: device_id.to_string(),
            key_epoch,
            recipient_kex_public_key_hex: recipient_kex.to_string(),
            sender_device_id: sender_device_id.to_string(),
            created_at_ms: 1_760_000_000_000 + u64::from(seed),
        },
        wk,
        sender_sig_secret,
        &material,
    )
    .unwrap()
}

fn make_recovery_package(
    ws: &str,
    version: u64,
    epochs: &[(u64, [u8; 32])],
    updated_by_device_id: &str,
    signer_sig_secret: &str,
    seed: u8,
) -> WorkspaceRecoveryPackage {
    let entries: Vec<WorkspaceKeyringEntry> = epochs
        .iter()
        .map(|(epoch, wk)| WorkspaceKeyringEntry {
            key_epoch: *epoch,
            wk: hex::encode(wk),
        })
        .collect();
    let recovery_key = [0x44; 32];
    let plans = vec![
        RecoverySharePlan {
            factor: FACTOR_RECOVERY.to_string(),
            code: Some(RECOVERY_CODE.to_string()),
            hsm_public_key_hex: None,
        },
        RecoverySharePlan {
            factor: FACTOR_KEEPER.to_string(),
            code: Some(KEEPER_CODE.to_string()),
            hsm_public_key_hex: None,
        },
    ];
    let material = RecoverySealMaterial {
        kdf_salt_hex: format!("{:02x}", seed.wrapping_add(1)).repeat(16),
        nonce_hex: format!("{:02x}", seed.wrapping_add(2)).repeat(12),
        share_salts_hex: vec![
            format!("{:02x}", seed.wrapping_add(3)).repeat(16),
            format!("{:02x}", seed.wrapping_add(4)).repeat(16),
        ],
        share_nonces_hex: vec![
            format!("{:02x}", seed.wrapping_add(5)).repeat(12),
            format!("{:02x}", seed.wrapping_add(6)).repeat(12),
        ],
        hsm_ephemeral_secret_hex: None,
    };
    seal_workspace_recovery_package(
        ws,
        version,
        2,
        1_760_000_000_000 + version,
        updated_by_device_id,
        &entries,
        &recovery_key,
        &plans,
        signer_sig_secret,
        Some(&material),
    )
    .unwrap()
}

fn make_object(
    ws: &str,
    object_key: &str,
    object_type: &str,
    key_epoch: u64,
    wk: &[u8; 32],
    plaintext: &[u8],
    nonce_seed: u8,
) -> Vec<u8> {
    // `seal_workspace_object_with_material` requires active key epoch; use key_epoch for both
    // when creating a valid current-epoch container.
    seal_workspace_object_with_material(
        wk,
        ws,
        object_key,
        object_type,
        key_epoch,
        key_epoch,
        plaintext,
        &format!("{nonce_seed:02x}").repeat(12),
    )
    .unwrap()
}

fn container_with_mutated_header(
    container: &[u8],
    mutate: impl FnOnce(&mut serde_json::Value),
) -> Vec<u8> {
    let parsed = hivepost_core::workspace_vault::parse_workspace_object(container).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(parsed.header_bytes).unwrap();
    mutate(&mut value);
    let header = hivepost_core::workspace_vault::canonicalize_value(&value).unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(b"HPWOBJ01");
    out.extend_from_slice(&(header.len() as u32).to_be_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(parsed.ciphertext);
    out
}

fn assert_code<T: std::fmt::Debug>(result: Result<T, WorkspaceError>, code: &str) {
    match result {
        Ok(value) => panic!("expected error {code}, got Ok({value:?})"),
        Err(error) => assert_eq!(error.code, code, "unexpected error: {error}"),
    }
}

async fn insert_legacy_fixture(client: &Client) {
    client
        .batch_execute(
            "INSERT INTO hivepost_platform.accounts (id, username, display_name, status)
             VALUES ('acc_legacy', 'legacy_owner', 'legacy_owner', 'active');
             INSERT INTO hivepost_platform.workspaces (id, slug, name, status)
             VALUES ('ws_default', 'default', '默认工作区', 'active');
             INSERT INTO hivepost_platform.workspace_memberships
             (workspace_id, account_id, role_id, granted_by)
             VALUES ('ws_default', 'acc_legacy', 'workspace_owner', 'acc_legacy');
             INSERT INTO hivepost_platform.instance_role_grants (account_id, role_id, granted_by)
             VALUES ('acc_legacy', 'instance_admin', 'acc_legacy');",
        )
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migration_v3_upgrade_rollback_legacy_seed_and_schema_ahead() {
    let Some(db) = test_database("migration_v3").await else {
        return;
    };
    let mut client = connect(db.app_url()).await;

    // 空库先到 v2（模拟 S0 既有实例）。
    let report_v2 = apply_migrations(&mut client, &PLATFORM_MIGRATIONS[..2])
        .await
        .unwrap();
    assert_eq!(report_v2.to_version, 2);
    assert_eq!(report_v2.applied, vec![1, 2]);
    insert_legacy_fixture(&client).await;

    // 失败迁移 3 必须整事务回滚且不写版本记录。
    let bad_v3 = Migration {
        version: 3,
        name: "platform_workspace_e2ee",
        sql: "CREATE TABLE hivepost_platform.migration3_probe (id TEXT PRIMARY KEY);\nSELECT 1/0;",
    };
    let failing = [PLATFORM_MIGRATIONS[0], PLATFORM_MIGRATIONS[1], bad_v3];
    let error = apply_migrations(&mut client, &failing)
        .await
        .expect_err("坏迁移必须失败");
    assert_eq!(error.code, "platform.migration");
    let max_version: i64 = client
        .query_one(
            "SELECT MAX(version)::bigint FROM hivepost_platform.schema_migrations",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(max_version, 2);
    let probe = client
        .query_one(
            "SELECT to_regclass('hivepost_platform.migration3_probe')::text",
            &[],
        )
        .await
        .unwrap()
        .get::<_, Option<String>>(0);
    assert_eq!(probe, None, "失败迁移不得留下半建表状态");
    let column_count: i64 = client
        .query_one(
            "SELECT count(*) FROM information_schema.columns
             WHERE table_schema = 'hivepost_platform' AND table_name = 'workspaces'
               AND column_name = 'vault_mode'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(column_count, 0, "失败迁移不得留下半加列状态");

    // 重跑正式 v1–v3：从 v2 前进到 v3，旧 ws_default 标 legacy_seed。
    let report = apply_migrations(&mut client, &PLATFORM_MIGRATIONS[..3])
        .await
        .unwrap();
    assert_eq!(report.from_version, 2);
    assert_eq!(report.to_version, 3);
    assert_eq!(PLATFORM_SCHEMA_VERSION, 17);
    assert_eq!(report.applied, vec![3]);
    let row = client
        .query_one(
            "SELECT vault_mode, key_epoch, rotation_state, directory_version, directory_sha256,
                    status, content_restricted
             FROM hivepost_platform.workspaces WHERE id = 'ws_default'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "legacy_seed");
    assert_eq!(row.get::<_, i64>(1), 0);
    assert_eq!(row.get::<_, String>(2), "steady");
    assert_eq!(row.get::<_, i64>(3), 0);
    assert_eq!(row.get::<_, Option<String>>(4), None);
    assert_eq!(row.get::<_, String>(5), "active");
    assert!(!row.get::<_, bool>(6));

    for table in [
        "account_roots",
        "account_devices",
        "workspace_invitations",
        "workspace_directories",
        "workspace_key_epochs",
        "workspace_key_envelopes",
        "workspace_recovery_packages",
        "workspace_objects",
        "workspace_object_refs",
        "workspace_quotas",
        "workspace_plugins",
    ] {
        let qualified = format!("hivepost_platform.{table}");
        let exists = client
            .query_one("SELECT to_regclass($1)::text", &[&qualified])
            .await
            .unwrap()
            .get::<_, Option<String>>(0);
        assert_eq!(exists, Some(qualified), "缺少表 {table}");
    }
    for (table, column) in [
        ("workspace_memberships", "status"),
        ("workspace_memberships", "removed_at"),
        ("workspace_memberships", "removed_by"),
        ("workspaces", "deleted_at"),
        ("workspaces", "purge_after"),
        ("workspaces", "content_restricted"),
    ] {
        let count: i64 = client
            .query_one(
                "SELECT count(*) FROM information_schema.columns
                 WHERE table_schema = 'hivepost_platform' AND table_name = $1
                   AND column_name = $2",
                &[&table, &column],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(count, 1, "缺少列 {table}.{column}");
    }
    // v3→v4 升级：单事务追加 workspace_recovery_claims，既有数据保持。
    let report_v4 = apply_migrations(&mut client, &PLATFORM_MIGRATIONS[..4])
        .await
        .unwrap();
    assert_eq!(report_v4.from_version, 3);
    assert_eq!(report_v4.to_version, 4);
    assert_eq!(report_v4.applied, vec![4]);
    let claims_table = client
        .query_one(
            "SELECT to_regclass('hivepost_platform.workspace_recovery_claims')::text",
            &[],
        )
        .await
        .unwrap()
        .get::<_, Option<String>>(0);
    assert_eq!(
        claims_table,
        Some("hivepost_platform.workspace_recovery_claims".to_string())
    );
    let legacy_after_v4 = client
        .query_one(
            "SELECT vault_mode, status FROM hivepost_platform.workspaces WHERE id = 'ws_default'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(legacy_after_v4.get::<_, String>(0), "legacy_seed");
    assert_eq!(legacy_after_v4.get::<_, String>(1), "active");

    // v4→v5 失败迁移必须整事务回滚：不写版本记录、不残留探测表与 RLS 策略。
    let bad_v5 = Migration {
        version: 5,
        name: "platform_rls_workspace_scope",
        sql: "CREATE TABLE hivepost_platform.migration5_probe (id TEXT PRIMARY KEY);\nSELECT 1/0;",
    };
    let failing_v5 = [
        PLATFORM_MIGRATIONS[0],
        PLATFORM_MIGRATIONS[1],
        PLATFORM_MIGRATIONS[2],
        PLATFORM_MIGRATIONS[3],
        bad_v5,
    ];
    let error_v5 = apply_migrations(&mut client, &failing_v5)
        .await
        .expect_err("坏迁移 5 必须失败");
    assert_eq!(error_v5.code, "platform.migration");
    let max_version_v4: i64 = client
        .query_one(
            "SELECT MAX(version)::bigint FROM hivepost_platform.schema_migrations",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(max_version_v4, 4);
    let probe_v5 = client
        .query_one(
            "SELECT to_regclass('hivepost_platform.migration5_probe')::text",
            &[],
        )
        .await
        .unwrap()
        .get::<_, Option<String>>(0);
    assert_eq!(probe_v5, None, "失败迁移 5 不得留下半建表状态");
    let rls_before_v5: bool = client
        .query_one(
            "SELECT relrowsecurity FROM pg_class
             WHERE oid = 'hivepost_platform.workspaces'::regclass",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!rls_before_v5, "失败迁移 5 不得提前启用 RLS");

    // v4→v5 升级：单事务追加 RLS 函数/策略与 ENABLE+FORCE ROW LEVEL SECURITY。
    let report_v5 = apply_migrations(&mut client, &PLATFORM_MIGRATIONS[..5])
        .await
        .unwrap();
    assert_eq!(report_v5.from_version, 4);
    assert_eq!(report_v5.to_version, 5);
    assert_eq!(report_v5.applied, vec![5]);
    for table in [
        "workspaces",
        "workspace_memberships",
        "workspace_invitations",
        "workspace_directories",
        "workspace_key_epochs",
        "workspace_key_envelopes",
        "workspace_recovery_packages",
        "workspace_recovery_claims",
        "workspace_objects",
        "workspace_object_refs",
        "workspace_quotas",
        "workspace_plugins",
        "audit_events",
    ] {
        let row = client
            .query_one(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class
                 WHERE oid = format('hivepost_platform.%I', $1::text)::regclass",
                &[&table],
            )
            .await
            .unwrap();
        assert!(row.get::<_, bool>(0), "{table} 必须启用 RLS");
        assert!(row.get::<_, bool>(1), "{table} 必须 FORCE RLS");
    }
    let legacy_after_v5 = client
        .query_one(
            "SELECT vault_mode, status FROM hivepost_platform.workspaces WHERE id = 'ws_default'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(legacy_after_v5.get::<_, String>(0), "legacy_seed");
    assert_eq!(legacy_after_v5.get::<_, String>(1), "active");

    // v5→v6 升级：单事务追加设备请求 nonce 与恢复限速两张实例级临时运维表（不启用工作区 RLS）。
    // 随后 v6→v7 升级追加服务端应用包四张表与 workspace_apps RLS（ADR 0109 S2-A）。
    let report_v6 = apply_migrations(&mut client, PLATFORM_MIGRATIONS)
        .await
        .unwrap();
    assert_eq!(report_v6.from_version, 5);
    assert_eq!(report_v6.to_version, PLATFORM_SCHEMA_VERSION);
    assert_eq!(PLATFORM_SCHEMA_VERSION, 17);
    assert_eq!(
        report_v6.applied,
        vec![6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]
    );
    for table in ["workspace_request_nonces", "recovery_rate_attempts"] {
        let exists = client
            .query_one(
                "SELECT to_regclass(format('hivepost_platform.%I', $1::text))::text",
                &[&table],
            )
            .await
            .unwrap()
            .get::<_, Option<String>>(0);
        assert_eq!(
            exists,
            Some(format!("hivepost_platform.{table}")),
            "缺少表 {table}"
        );
        let rls: bool = client
            .query_one(
                "SELECT relrowsecurity FROM pg_class
                 WHERE oid = format('hivepost_platform.%I', $1::text)::regclass",
                &[&table],
            )
            .await
            .unwrap()
            .get(0);
        assert!(!rls, "{table} 为实例级运维表不得启用工作区 RLS");
    }
    for table in [
        "server_apps",
        "server_app_migrations",
        "server_app_operations",
        "workspace_apps",
    ] {
        let exists = client
            .query_one(
                "SELECT to_regclass(format('hivepost_platform.%I', $1::text))::text",
                &[&table],
            )
            .await
            .unwrap()
            .get::<_, Option<String>>(0);
        assert_eq!(
            exists,
            Some(format!("hivepost_platform.{table}")),
            "缺少迁移 7 表 {table}"
        );
        let rls_row = client
            .query_one(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class
                 WHERE oid = format('hivepost_platform.%I', $1::text)::regclass",
                &[&table],
            )
            .await
            .unwrap();
        let rls = (rls_row.get::<_, bool>(0), rls_row.get::<_, bool>(1));
        if table == "workspace_apps" {
            assert!(rls.0 && rls.1, "workspace_apps 必须 ENABLE + FORCE RLS");
        } else {
            assert!(!rls.0, "{table} 为实例级表不得启用工作区 RLS");
        }
    }
    let legacy_after_v6 = client
        .query_one(
            "SELECT vault_mode, status FROM hivepost_platform.workspaces WHERE id = 'ws_default'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(legacy_after_v6.get::<_, String>(0), "legacy_seed");
    assert_eq!(legacy_after_v6.get::<_, String>(1), "active");
    // 迁移 8：instance_settings/account_totp/login_throttle/login_challenges（不启用工作区 RLS）；
    // 既有实例插入 team/FALSE 行，既有账号 password_policy_version 默认 0，ws_default 不动。
    for table in [
        "instance_settings",
        "account_totp",
        "login_throttle",
        "login_challenges",
    ] {
        let exists = client
            .query_one(
                "SELECT to_regclass(format('hivepost_platform.%I', $1::text))::text",
                &[&table],
            )
            .await
            .unwrap()
            .get::<_, Option<String>>(0);
        assert_eq!(exists, Some(format!("hivepost_platform.{table}")));
        let rls: bool = client
            .query_one(
                "SELECT relrowsecurity FROM pg_class
                 WHERE oid = format('hivepost_platform.%I', $1::text)::regclass",
                &[&table],
            )
            .await
            .unwrap()
            .get(0);
        assert!(!rls, "{table} 不得启用工作区 RLS");
    }
    let settings_row: (String, Option<String>, bool) = {
        let row = client
            .query_one(
                "SELECT install_profile, default_workspace_id, agent_workbench_selected
                 FROM hivepost_platform.instance_settings WHERE id = 1",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1), row.get(2))
    };
    assert_eq!(settings_row, ("team".to_string(), None, false));
    let policy_versions: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.accounts WHERE password_policy_version = 0",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(policy_versions >= 1);
    let migrations: Vec<(i32, String)> = client
        .query(
            "SELECT version, name FROM hivepost_platform.schema_migrations ORDER BY version",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(
        migrations,
        vec![
            (1, "platform_core".to_string()),
            (2, "platform_auth_columns".to_string()),
            (3, "platform_workspace_e2ee".to_string()),
            (4, "platform_workspace_recovery_claims".to_string()),
            (5, "platform_rls_workspace_scope".to_string()),
            (6, "platform_shared_nonce_and_rate_limits".to_string()),
            (7, "platform_server_apps".to_string()),
            (8, "platform_s3_experience_and_security".to_string()),
            (9, "platform_workspace_ordinary".to_string()),
            (10, "platform_account_email".to_string()),
            (11, "platform_account_action_tokens".to_string()),
            (12, "platform_content_model".to_string()),
            (13, "platform_media_library".to_string()),
            (14, "platform_public_profiles".to_string()),
            (15, "platform_agent_conversations".to_string()),
            (16, "platform_auth_handoff_codes".to_string()),
            (17, "platform_tenant_domain_requests".to_string()),
        ]
    );

    // 幂等重跑。
    let again = apply_migrations(&mut client, PLATFORM_MIGRATIONS)
        .await
        .unwrap();
    assert_eq!(again.from_version, 17);
    assert_eq!(again.to_version, 17);
    assert!(again.applied.is_empty());

    // 旧程序（仅知 v1–v7）遇更新的 schema 以 platform.schema-ahead 拒绝；更旧程序同理。
    let ahead_v7_program = apply_migrations(&mut client, &PLATFORM_MIGRATIONS[..7])
        .await
        .expect_err("old v7 program must reject schema 8");
    assert_eq!(ahead_v7_program.code, "platform.schema-ahead");
    let ahead_v6_program = apply_migrations(&mut client, &PLATFORM_MIGRATIONS[..6])
        .await
        .expect_err("old v6 program must reject schema 8");
    assert_eq!(ahead_v6_program.code, "platform.schema-ahead");
    let ahead_v5_program = apply_migrations(&mut client, &PLATFORM_MIGRATIONS[..5])
        .await
        .expect_err("old v5 program must reject schema 7");
    assert_eq!(ahead_v5_program.code, "platform.schema-ahead");
    let ahead_v4_program = apply_migrations(&mut client, &PLATFORM_MIGRATIONS[..4])
        .await
        .expect_err("old v4 program must reject schema 6");
    assert_eq!(ahead_v4_program.code, "platform.schema-ahead");
    let ahead_v3_program = apply_migrations(&mut client, &PLATFORM_MIGRATIONS[..3])
        .await
        .expect_err("old v3 program must reject schema 6");
    assert_eq!(ahead_v3_program.code, "platform.schema-ahead");
    let ahead = apply_migrations(&mut client, &PLATFORM_MIGRATIONS[..2])
        .await
        .expect_err("schema ahead must fail");
    assert_eq!(ahead.code, "platform.schema-ahead");

    // legacy_seed 不宣称 E2EE：仓储拒绝将其当作 workspace_e2ee 操作。
    let config = DatabaseConfig::parse(db.app_url()).unwrap();
    let (platform, _) = PlatformDb::open(config).await.unwrap();
    assert!(platform.check_ready().await);
    let data = tempdir().unwrap();
    let repo = WorkspaceE2eeRepository::new(Arc::new(platform), data.path().to_path_buf());
    let legacy_view = repo
        .get_workspace("acc_legacy", "ws_default")
        .await
        .unwrap();
    assert_eq!(legacy_view.vault_mode, "legacy_seed");
    assert_eq!(legacy_view.key_epoch, 0);
    let legacy_invite = repo
        .create_invitation(CreateInvitationRequest {
            actor_account_id: "acc_legacy".to_string(),
            actor_device_id: device_id(9),
            workspace_id: "ws_default".to_string(),
            invitee_account_id: "acc_missing".to_string(),
            role: "workspace_editor".to_string(),
            history_scope: "from_now".to_string(),
            grant_history: false,
            expires_in_secs: None,
            request_id: "req-legacy".to_string(),
        })
        .await;
    assert_code(legacy_invite, "workspace.directory");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_device_request_nonce_replay_expiry_cleanup_and_role_scope() {
    let Some(db) = test_database("shared_nonce").await else {
        return;
    };
    let data = tempdir().unwrap();
    let (_, repo) = open_repo(&db, data.path().to_path_buf()).await;
    let client = connect(db.app_url()).await;
    let account = create_test_account(&repo, &client, "nonce_user", 0x71, &[(1, 0x72, 0x73)]).await;
    let device_id = account.devices[0].device_id.clone();
    let nonce = "0123456789abcdef0123456789abcdef".to_string();

    repo.record_device_request_nonce(&device_id, &nonce)
        .await
        .unwrap();
    let replay = repo
        .record_device_request_nonce(&device_id, &nonce)
        .await
        .unwrap_err();
    assert_eq!(replay.code, "workspace.request-replay");

    // 其他 nonce 独立放行。
    let nonce_other = "ffffffffffffffffffffffffffffffff".to_string();
    repo.record_device_request_nonce(&device_id, &nonce_other)
        .await
        .unwrap();

    // 窗口内重复竞争仍只有一个胜出（另一返回 replay）。
    let nonce_race = "22222222222222222222222222222222".to_string();
    let (first, second) = tokio::join!(
        repo.record_device_request_nonce(&device_id, &nonce_race),
        repo.record_device_request_nonce(&device_id, &nonce_race)
    );
    let mut outcomes = [first.is_ok(), second.is_ok()];
    outcomes.sort();
    assert_eq!(outcomes, [false, true]);

    // 过期接管：回填 expires_at 后同一 nonce 可再次被接受。
    client
        .execute(
            "UPDATE hivepost_platform.workspace_request_nonces
             SET expires_at = now() - interval '1 second'
             WHERE device_id = $1 AND nonce = $2",
            &[&device_id, &nonce],
        )
        .await
        .unwrap();
    repo.record_device_request_nonce(&device_id, &nonce)
        .await
        .unwrap();

    // 机会式清理：把全部旧行置为过期后记录新 nonce，过期行被清理。
    client
        .execute(
            "UPDATE hivepost_platform.workspace_request_nonces
             SET expires_at = now() - interval '1 second'
             WHERE device_id = $1",
            &[&device_id],
        )
        .await
        .unwrap();
    let nonce_new = "33333333333333333333333333333333".to_string();
    repo.record_device_request_nonce(&device_id, &nonce_new)
        .await
        .unwrap();
    let expired_left: i64 = client
        .query_one(
            "SELECT count(*)::bigint FROM hivepost_platform.workspace_request_nonces
             WHERE device_id = $1 AND expires_at <= now()",
            &[&device_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(expired_left, 0);
}

async fn setup_basic_workspace(
    repo: &WorkspaceE2eeRepository,
    client: &Client,
    ws_id: &str,
    extra_members: bool,
) -> (
    TestAccount,
    TestAccount,
    TestAccount,
    WorkspaceDirectory,
    WorkspaceInitView,
) {
    let owner = create_test_account(repo, client, "owner", 0x11, &[(1, 0x21, 0x31)]).await;
    let editor = create_test_account(repo, client, "editor", 0x12, &[(2, 0x22, 0x32)]).await;
    let viewer = create_test_account(repo, client, "viewer", 0x13, &[(3, 0x23, 0x33)]).await;
    repo.create_workspace_e2ee(CreateWorkspaceRequest {
        actor_account_id: owner.account_id.clone(),
        actor_device_id: owner.devices[0].device_id.clone(),
        workspace_id: Some(ws_id.to_string()),
        slug: format!("slug-{ws_id}"),
        name: format!("合成工作区 {ws_id}"),
        request_id: "req-create-ws".to_string(),
    })
    .await
    .unwrap();
    let mut members = vec![directory_member(&owner, &[0], "workspace_owner")];
    if extra_members {
        client
            .execute(
                "INSERT INTO hivepost_platform.workspace_memberships
                 (workspace_id, account_id, role_id, granted_by)
                 VALUES ($1, $2, 'workspace_editor', $3), ($1, $4, 'workspace_viewer', $3)",
                &[
                    &ws_id,
                    &editor.account_id,
                    &owner.account_id,
                    &viewer.account_id,
                ],
            )
            .await
            .unwrap();
        members.push(directory_member(&editor, &[0], "workspace_editor"));
        members.push(directory_member(&viewer, &[0], "workspace_viewer"));
    }
    let directory = build_directory(
        ws_id,
        1,
        None,
        1,
        "steady",
        None,
        members,
        &owner.devices[0].device_id,
        &owner.devices[0].sig_secret,
    );
    let envelope = make_envelope(
        ws_id,
        &owner.account_id,
        &owner.devices[0].device_id,
        &owner.devices[0].kex_public,
        1,
        &WK1,
        &owner.devices[0].device_id,
        &owner.devices[0].sig_secret,
        0x10,
    );
    let recovery = make_recovery_package(
        ws_id,
        1,
        &[(1, WK1)],
        &owner.devices[0].device_id,
        &owner.devices[0].sig_secret,
        0x20,
    );
    let init = repo
        .initialize_workspace_e2ee(InitializeWorkspaceRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: ws_id.to_string(),
            directory: directory.clone(),
            envelope,
            recovery_package: recovery,
            request_id: "req-init".to_string(),
        })
        .await
        .unwrap();
    (owner, editor, viewer, directory, init)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_device_initialize_directory_recovery_objects_delete_and_purge() {
    let Some(db) = test_database("repo_main").await else {
        return;
    };
    let client = connect(db.app_url()).await;
    let tmp = tempdir().unwrap();
    let (_platform, repo) = open_repo(&db, tmp.path().join("data")).await;
    let owner = create_test_account(&repo, &client, "owner", 0x11, &[(1, 0x21, 0x31)]).await;
    let editor = create_test_account(&repo, &client, "editor", 0x12, &[(2, 0x22, 0x32)]).await;
    let viewer = create_test_account(&repo, &client, "viewer", 0x13, &[(3, 0x23, 0x33)]).await;

    // 账号根与设备登记：幂等、错签名、重复 deviceId 拒绝。
    let root = AccountRoot::from_secret_hex(&owner.root_secret).unwrap();
    let root_view = repo
        .register_account_root(RegisterAccountRootRequest {
            account_id: owner.account_id.clone(),
            root_public_key: owner.root_public.clone(),
            request_id: "req-root-again".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(root_view.root_public_key, owner.root_public);
    let wrong_root = AccountRoot::from_secret_hex(&seed_hex(0x99)).unwrap();
    let bad_credential = wrong_root
        .issue_credential(&DeviceCredentialParams {
            account_id: owner.account_id.clone(),
            device_id: device_id(99),
            sig_public_key: owner.devices[0].sig_public.clone(),
            kex_public_key: owner.devices[0].kex_public.clone(),
            label: "bad".to_string(),
            issued_at_ms: 1_760_000_000_000,
            expires_at_ms: None,
        })
        .unwrap();
    assert_code(
        repo.register_device(RegisterDeviceRequest {
            actor_account_id: owner.account_id.clone(),
            credential: bad_credential,
            request_id: "req-bad-dev".to_string(),
        })
        .await,
        "workspace.device-credential",
    );
    assert_code(
        repo.register_device(RegisterDeviceRequest {
            actor_account_id: owner.account_id.clone(),
            credential: owner.devices[0].credential.clone(),
            request_id: "req-dup-dev".to_string(),
        })
        .await,
        "workspace.device-revoked",
    );
    // 新设备同签名公钥重复登记拒绝
    let duplicate_key_cred = root
        .issue_credential(&DeviceCredentialParams {
            account_id: owner.account_id.clone(),
            device_id: device_id(98),
            sig_public_key: owner.devices[0].sig_public.clone(),
            kex_public_key: owner.devices[0].kex_public.clone(),
            label: "dup-key".to_string(),
            issued_at_ms: 1_760_000_000_000,
            expires_at_ms: None,
        })
        .unwrap();
    assert_code(
        repo.register_device(RegisterDeviceRequest {
            actor_account_id: owner.account_id.clone(),
            credential: duplicate_key_cred,
            request_id: "req-dup-key".to_string(),
        })
        .await,
        "workspace.device-credential",
    );

    // 创建并初始化工作区（含 editor/viewer 成员关系与目录一致）。
    let workspace = repo
        .create_workspace_e2ee(CreateWorkspaceRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: Some(WS.to_string()),
            slug: "e2ee-main".to_string(),
            name: "合成 E2EE 工作区".to_string(),
            request_id: "req-create".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(workspace.vault_mode, "workspace_e2ee");
    assert_eq!(workspace.key_epoch, 0);
    assert_eq!(workspace.directory_version, 0);
    let quota: (i64, i64, i32, i32) = client
        .query_one(
            "SELECT max_bytes, max_objects, max_members, max_plugins
             FROM hivepost_platform.workspace_quotas WHERE workspace_id = $1",
            &[&WS],
        )
        .await
        .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3)))
        .unwrap();
    assert_eq!(
        quota,
        (
            DEFAULT_QUOTA_MAX_BYTES,
            DEFAULT_QUOTA_MAX_OBJECTS,
            DEFAULT_QUOTA_MAX_MEMBERS,
            DEFAULT_QUOTA_MAX_PLUGINS
        )
    );
    client
        .execute(
            "INSERT INTO hivepost_platform.workspace_memberships
             (workspace_id, account_id, role_id, granted_by)
             VALUES ($1, $2, 'workspace_editor', $3), ($1, $4, 'workspace_viewer', $3)",
            &[
                &WS,
                &editor.account_id,
                &owner.account_id,
                &viewer.account_id,
            ],
        )
        .await
        .unwrap();
    let members = vec![
        directory_member(&owner, &[0], "workspace_owner"),
        directory_member(&editor, &[0], "workspace_editor"),
        directory_member(&viewer, &[0], "workspace_viewer"),
    ];
    let v1 = build_directory(
        WS,
        1,
        None,
        1,
        "steady",
        None,
        members.clone(),
        &owner.devices[0].device_id,
        &owner.devices[0].sig_secret,
    );
    let env1 = make_envelope(
        WS,
        &owner.account_id,
        &owner.devices[0].device_id,
        &owner.devices[0].kex_public,
        1,
        &WK1,
        &owner.devices[0].device_id,
        &owner.devices[0].sig_secret,
        0x10,
    );
    let rec1 = make_recovery_package(
        WS,
        1,
        &[(1, WK1)],
        &owner.devices[0].device_id,
        &owner.devices[0].sig_secret,
        0x20,
    );
    // 错初始化（缺目录成员对应关系/重复初始化）拒绝。
    let init = repo
        .initialize_workspace_e2ee(InitializeWorkspaceRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            directory: v1.clone(),
            envelope: env1.clone(),
            recovery_package: rec1.clone(),
            request_id: "req-init".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(init.key_epoch, 1);
    assert_eq!(init.directory_version, 1);
    assert_code(
        repo.initialize_workspace_e2ee(InitializeWorkspaceRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            directory: v1.clone(),
            envelope: env1,
            recovery_package: rec1,
            request_id: "req-init-2".to_string(),
        })
        .await,
        "workspace.directory",
    );

    // 目录 CAS/签名/回滚/越权签名拒绝；v2 = 仅更新 issuedAt 的合法 steady 目录。
    let v2 = build_directory(
        WS,
        2,
        Some(v1.directory_sha256().unwrap()),
        1,
        "steady",
        None,
        members.clone(),
        &owner.devices[0].device_id,
        &owner.devices[0].sig_secret,
    );
    repo.submit_directory(SubmitDirectoryRequest {
        actor_account_id: owner.account_id.clone(),
        actor_device_id: owner.devices[0].device_id.clone(),
        workspace_id: WS.to_string(),
        directory: v2.clone(),
        request_id: "req-dir-v2".to_string(),
    })
    .await
    .unwrap();
    // 重放/回滚/跳号/分叉
    for candidate in [
        v1.clone(),
        build_directory(
            WS,
            2,
            Some(v1.directory_sha256().unwrap()),
            1,
            "steady",
            None,
            members.clone(),
            &owner.devices[0].device_id,
            &owner.devices[0].sig_secret,
        ),
        build_directory(
            WS,
            4,
            Some(v2.directory_sha256().unwrap()),
            1,
            "steady",
            None,
            members.clone(),
            &owner.devices[0].device_id,
            &owner.devices[0].sig_secret,
        ),
        build_directory(
            WS,
            3,
            Some(v1.directory_sha256().unwrap()),
            1,
            "steady",
            None,
            members.clone(),
            &owner.devices[0].device_id,
            &owner.devices[0].sig_secret,
        ),
    ] {
        assert_code(
            repo.submit_directory(SubmitDirectoryRequest {
                actor_account_id: owner.account_id.clone(),
                actor_device_id: owner.devices[0].device_id.clone(),
                workspace_id: WS.to_string(),
                directory: candidate,
                request_id: "req-dir-bad".to_string(),
            })
            .await,
            "workspace.directory",
        );
    }
    // 篡改签名
    let mut tampered = build_directory(
        WS,
        3,
        Some(v2.directory_sha256().unwrap()),
        1,
        "steady",
        None,
        members.clone(),
        &owner.devices[0].device_id,
        &owner.devices[0].sig_secret,
    );
    tampered.issued_at_ms += 1;
    assert_code(
        repo.submit_directory(SubmitDirectoryRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            directory: tampered,
            request_id: "req-dir-tamper".to_string(),
        })
        .await,
        "workspace.directory",
    );
    // 越权签名：editor 尝试自签目录/提权
    let editor_elevated = build_directory(
        WS,
        3,
        Some(v2.directory_sha256().unwrap()),
        1,
        "steady",
        None,
        vec![
            directory_member(&owner, &[0], "workspace_owner"),
            directory_member(&editor, &[0], "workspace_admin"),
            directory_member(&viewer, &[0], "workspace_viewer"),
        ],
        &editor.devices[0].device_id,
        &editor.devices[0].sig_secret,
    );
    assert_code(
        repo.submit_directory(SubmitDirectoryRequest {
            actor_account_id: editor.account_id.clone(),
            actor_device_id: editor.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            directory: editor_elevated,
            request_id: "req-dir-editor".to_string(),
        })
        .await,
        "workspace.forbidden",
    );

    // 集群目录 head 保持 v2。
    let head: (i64, String) = client
        .query_one(
            "SELECT directory_version, directory_sha256 FROM hivepost_platform.workspaces WHERE id = $1",
            &[&WS],
        )
        .await
        .map(|row| (row.get(0), row.get(1)))
        .unwrap();
    assert_eq!(head.0, 2);
    assert_eq!(head.1, v2.directory_sha256().unwrap());

    // 恢复包：版本单调（v2 成功；重复 v2 拒绝；错签拒绝）。
    let recovery_v2 = make_recovery_package(
        WS,
        2,
        &[(1, WK1)],
        &owner.devices[0].device_id,
        &owner.devices[0].sig_secret,
        0x30,
    );
    let rec_view = repo
        .submit_recovery_package(SubmitRecoveryPackageRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            package: recovery_v2.clone(),
            request_id: "req-rec-v2".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(rec_view.recovery_version, 2);
    assert_code(
        repo.submit_recovery_package(SubmitRecoveryPackageRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            package: recovery_v2.clone(),
            request_id: "req-rec-v2-again".to_string(),
        })
        .await,
        "workspace.recovery",
    );
    let mut bad_recovery = recovery_v2;
    bad_recovery.created_at_ms += 1;
    assert_code(
        repo.submit_recovery_package(SubmitRecoveryPackageRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            package: bad_recovery,
            request_id: "req-rec-bad".to_string(),
        })
        .await,
        "workspace.recovery",
    );

    // 对象容器：服务端计算 containerDigest；幂等/同键异哈希冲突/权限/路径越界/配额。
    let plaintext = b"synthetic workspace secret body";
    let container = make_object(
        WS,
        "version/v1-commit",
        "version_body",
        1,
        &WK1,
        plaintext,
        0x40,
    );
    let put = repo
        .put_object(PutObjectRequest {
            actor_account_id: editor.account_id.clone(),
            actor_device_id: editor.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            container: container.clone(),
            metadata: Some(serde_json::json!({"title": "合成对象", "kind": "note"})),
            request_id: "req-put-1".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(put.cipher_sha256, container_digest(&container).unwrap());
    assert_eq!(put.byte_size, container.len() as i64);
    assert_eq!(
        put.storage_relpath,
        format!(
            "workspaces/{WS}/objects/{}/{}.blob",
            &put.cipher_sha256[..2],
            put.cipher_sha256
        )
    );
    assert!(!put.idempotent);
    let stored = repo
        .get_object_bytes(
            &viewer.account_id,
            &viewer.devices[0].device_id,
            WS,
            "version/v1-commit",
        )
        .await
        .unwrap();
    assert_eq!(stored, container);
    let digest: String = client
        .query_one(
            "SELECT cipher_sha256 FROM hivepost_platform.workspace_objects
             WHERE workspace_id = $1 AND object_key = 'version/v1-commit'",
            &[&WS],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(digest, put.cipher_sha256);
    let put_again = repo
        .put_object(PutObjectRequest {
            actor_account_id: editor.account_id.clone(),
            actor_device_id: editor.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            container: container.clone(),
            metadata: None,
            request_id: "req-put-2".to_string(),
        })
        .await
        .unwrap();
    assert!(put_again.idempotent);
    let different = make_object(
        WS,
        "version/v1-commit",
        "version_body",
        1,
        &WK1,
        b"different body",
        0x41,
    );
    assert_code(
        repo.put_object(PutObjectRequest {
            actor_account_id: editor.account_id.clone(),
            actor_device_id: editor.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            container: different,
            metadata: None,
            request_id: "req-put-conflict".to_string(),
        })
        .await,
        "workspace.object-conflict",
    );
    assert_code(
        repo.put_object(PutObjectRequest {
            actor_account_id: viewer.account_id.clone(),
            actor_device_id: viewer.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            container: make_object(
                WS,
                "record/viewer-forbidden",
                "record_meta",
                1,
                &WK1,
                b"x",
                0x42,
            ),
            metadata: None,
            request_id: "req-put-viewer".to_string(),
        })
        .await,
        "workspace.forbidden",
    );
    // 路径穿越/非法 header（objectKey 含 ..）拒绝
    let traversal = container_with_mutated_header(&container, |value| {
        value["objectKey"] = serde_json::json!("version/../escape");
    });
    assert_code(
        repo.put_object(PutObjectRequest {
            actor_account_id: editor.account_id.clone(),
            actor_device_id: editor.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            container: traversal,
            metadata: None,
            request_id: "req-put-traversal".to_string(),
        })
        .await,
        "workspace.object",
    );
    // 配额：对象数上限 1 拒绝新 key；容量上限拒绝新对象。
    client
        .execute(
            "UPDATE hivepost_platform.workspace_quotas SET max_objects = 1 WHERE workspace_id = $1",
            &[&WS],
        )
        .await
        .unwrap();
    let second = make_object(WS, "record/second", "record_meta", 1, &WK1, b"second", 0x43);
    assert_code(
        repo.put_object(PutObjectRequest {
            actor_account_id: editor.account_id.clone(),
            actor_device_id: editor.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            container: second.clone(),
            metadata: None,
            request_id: "req-put-quota-count".to_string(),
        })
        .await,
        "workspace.quota",
    );
    client
        .execute(
            "UPDATE hivepost_platform.workspace_quotas SET max_objects = 100, max_bytes = 10 WHERE workspace_id = $1",
            &[&WS],
        )
        .await
        .unwrap();
    assert_code(
        repo.put_object(PutObjectRequest {
            actor_account_id: editor.account_id.clone(),
            actor_device_id: editor.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            container: second,
            metadata: None,
            request_id: "req-put-quota-bytes".to_string(),
        })
        .await,
        "workspace.quota",
    );
    client
        .execute(
            "UPDATE hivepost_platform.workspace_quotas SET max_bytes = $2 WHERE workspace_id = $1",
            &[&WS, &DEFAULT_QUOTA_MAX_BYTES],
        )
        .await
        .unwrap();

    // 删除：仅 Owner + 名称二次确认；立即失效；保留期内仅恢复元数据访问不恢复内容读取。
    client
        .execute(
            "INSERT INTO hivepost_platform.workspace_plugins (workspace_id, plugin_id, enabled)
             VALUES ($1, 's0-panel', TRUE)",
            &[&WS],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO hivepost_platform.sessions (id, account_id, workspace_id, token_hash, expires_at)
             VALUES ('ses_delete_probe', $1, $2, $3, now() + interval '1 hour')",
            &[&owner.account_id, &WS, &"a".repeat(64)],
        )
        .await
        .unwrap();
    assert_code(
        repo.delete_workspace(DeleteWorkspaceRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            confirm_name: "wrong name".to_string(),
            retention_days: Some(7),
            request_id: "req-del-bad".to_string(),
        })
        .await,
        "workspace.forbidden",
    );
    let deleted = repo
        .delete_workspace(DeleteWorkspaceRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            confirm_name: "合成 E2EE 工作区".to_string(),
            retention_days: Some(7),
            request_id: "req-del".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(deleted.status, "deleted");
    assert_eq!(deleted.retention_days, 7);
    assert_eq!(
        deleted.purge_after_ms - deleted.deleted_at_ms,
        7 * 24 * 60 * 60 * 1000
    );
    let tombstone = client
        .query_one(
            "SELECT status, name, slug, content_restricted FROM hivepost_platform.workspaces WHERE id = $1",
            &[&WS],
        )
        .await
        .unwrap();
    assert_eq!(tombstone.get::<_, String>(0), "deleted");
    assert_eq!(tombstone.get::<_, String>(1), "已删除工作区");
    assert!(tombstone.get::<_, bool>(3));
    let session_ws: Option<String> = client
        .query_one(
            "SELECT workspace_id FROM hivepost_platform.sessions WHERE id = 'ses_delete_probe'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(session_ws, None);
    let plugin_enabled: bool = client
        .query_one(
            "SELECT enabled FROM hivepost_platform.workspace_plugins WHERE workspace_id = $1 AND plugin_id = 's0-panel'",
            &[&WS],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!plugin_enabled);
    assert_code(
        repo.get_object_bytes(
            &viewer.account_id,
            &viewer.devices[0].device_id,
            WS,
            "version/v1-commit",
        )
        .await,
        "workspace.deleted",
    );
    assert_code(
        repo.put_object(PutObjectRequest {
            actor_account_id: editor.account_id.clone(),
            actor_device_id: editor.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            container: make_object(WS, "record/after-del", "record_meta", 1, &WK1, b"z", 0x44),
            metadata: None,
            request_id: "req-put-del".to_string(),
        })
        .await,
        "workspace.deleted",
    );
    // 保留期内实例管理员仅恢复元数据访问（内容读取仍拒绝）。
    let admin = create_test_account(&repo, &client, "admin", 0x14, &[(4, 0x24, 0x34)]).await;
    client
        .execute(
            "INSERT INTO hivepost_platform.instance_role_grants (account_id, role_id, granted_by)
             VALUES ($1, 'instance_admin', $1)",
            &[&admin.account_id],
        )
        .await
        .unwrap();
    assert_code(
        repo.restore_deleted_workspace_access(&owner.account_id, WS, "req-restore-nonadmin")
            .await,
        "workspace.forbidden",
    );
    let restored = repo
        .restore_deleted_workspace_access(&admin.account_id, WS, "req-restore")
        .await
        .unwrap();
    assert_eq!(restored.status, "active");
    assert!(restored.content_restricted);
    let meta = repo.get_workspace(&owner.account_id, WS).await.unwrap();
    assert_eq!(meta.status, "active");
    assert!(meta.content_restricted);
    assert_code(
        repo.get_object_bytes(
            &viewer.account_id,
            &viewer.devices[0].device_id,
            WS,
            "version/v1-commit",
        )
        .await,
        "workspace.deleted",
    );
    // 未到期 purge 不动数据。
    let early = repo
        .purge_expired_deleted_workspaces(deleted.purge_after_ms - 1)
        .await
        .unwrap();
    assert!(early.is_empty());
    assert!(tmp.path().join("data").join(&put.storage_relpath).is_file());
    // 到期清理：墓碑 + 审计保留，子行与密文目录清空。
    let purged = repo
        .purge_expired_deleted_workspaces(deleted.purge_after_ms + 1)
        .await
        .unwrap();
    assert_eq!(purged.len(), 1);
    assert_eq!(purged[0].workspace_id, WS);
    assert_eq!(purged[0].purged_objects, 1);
    assert!(purged[0].object_files_removed);
    assert!(!tmp.path().join("data").join("workspaces").join(WS).exists());
    let tombstone_after = client
        .query_one(
            "SELECT status, name, key_epoch, directory_version, directory_sha256,
                    purge_after IS NULL, content_restricted
             FROM hivepost_platform.workspaces WHERE id = $1",
            &[&WS],
        )
        .await
        .unwrap();
    assert_eq!(tombstone_after.get::<_, String>(0), "deleted");
    assert_eq!(tombstone_after.get::<_, String>(1), "已删除工作区");
    assert_eq!(tombstone_after.get::<_, i64>(2), 0);
    assert_eq!(tombstone_after.get::<_, i64>(3), 0);
    assert_eq!(tombstone_after.get::<_, Option<String>>(4), None);
    assert!(tombstone_after.get::<_, bool>(5));
    for table in [
        "workspace_objects",
        "workspace_key_envelopes",
        "workspace_recovery_packages",
        "workspace_directories",
        "workspace_key_epochs",
        "workspace_invitations",
        "workspace_memberships",
        "workspace_plugins",
        "workspace_quotas",
    ] {
        let count: i64 = client
            .query_one(
                &format!("SELECT count(*) FROM hivepost_platform.{table} WHERE workspace_id = $1"),
                &[&WS],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(count, 0, "到期清理后 {table} 应为空");
    }
    // 审计/数据脱敏扫描（不含明文正文、WK、恢复码、设备私钥）。
    let audit_text: String = client
        .query_one(
            "SELECT COALESCE(string_agg(detail::text, '\n'), '') FROM hivepost_platform.audit_events",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let secret_body = String::from_utf8_lossy(plaintext).to_string();
    for forbidden in [
        hex::encode(WK1),
        secret_body.clone(),
        RECOVERY_CODE.to_string(),
        owner.devices[0].sig_secret.clone(),
        owner.devices[0].kex_secret.clone(),
        owner.root_secret.clone(),
    ] {
        assert!(
            !audit_text.contains(&forbidden),
            "审计泄漏敏感值：{forbidden}"
        );
    }
    let audit_actions: Vec<String> = client
        .query(
            "SELECT DISTINCT action FROM hivepost_platform.audit_events WHERE workspace_id = $1 ORDER BY action",
            &[&WS],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    for action in [
        "workspace.created",
        "workspace.initialized",
        "workspace.object.put",
        "workspace.deleted",
        "workspace.delete.access-restored",
        "workspace.purged",
        "workspace.recovery-package.updated",
    ] {
        assert!(
            audit_actions.contains(&action.to_string()),
            "缺少审计 action {action}"
        );
    }
    let audit_count: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.audit_events WHERE workspace_id = $1",
            &[&WS],
        )
        .await
        .unwrap()
        .get(0);
    assert!(audit_count >= 6, "审计行必须保留");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invitations_from_now_full_rotation_resume_and_last_owner() {
    let Some(db) = test_database("invites_rotation").await else {
        return;
    };
    let client = connect(db.app_url()).await;
    let tmp = tempdir().unwrap();
    let (_platform, repo) = open_repo(&db, tmp.path().join("data")).await;
    let (owner, editor, _viewer, v1, _init) = setup_basic_workspace(&repo, &client, WS, true).await;
    let v1_members = v1.members.clone();

    // 新账号 B（from_now）与 F（full）。
    let invitee = create_test_account(&repo, &client, "invitee", 0x15, &[(5, 0x25, 0x35)]).await;
    let full_user = create_test_account(&repo, &client, "full", 0x16, &[(6, 0x26, 0x36)]).await;
    let unknown_error = repo
        .create_invitation(CreateInvitationRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            invitee_account_id: "acc_does_not_exist".to_string(),
            role: "workspace_editor".to_string(),
            history_scope: "from_now".to_string(),
            grant_history: false,
            expires_in_secs: None,
            request_id: "req-invite-unknown".to_string(),
        })
        .await
        .unwrap_err();
    client
        .execute(
            "INSERT INTO hivepost_platform.accounts (id, username, display_name, status)
             VALUES ('acc_disabled_probe', 'disabled_probe', 'disabled_probe', 'disabled')",
            &[],
        )
        .await
        .unwrap();
    let disabled_error = repo
        .create_invitation(CreateInvitationRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            invitee_account_id: "acc_disabled_probe".to_string(),
            role: "workspace_editor".to_string(),
            history_scope: "from_now".to_string(),
            grant_history: false,
            expires_in_secs: None,
            request_id: "req-invite-disabled".to_string(),
        })
        .await
        .unwrap_err();
    assert_eq!(unknown_error.code, "workspace.forbidden");
    assert_eq!(disabled_error.code, "workspace.forbidden");
    assert_eq!(
        unknown_error.message, disabled_error.message,
        "未知/禁用账号错误不得泄露存在性"
    );

    // 越权（非成员）邀请拒绝。
    let outsider = create_test_account(&repo, &client, "outsider", 0x17, &[(7, 0x27, 0x37)]).await;
    assert_code(
        repo.create_invitation(CreateInvitationRequest {
            actor_account_id: outsider.account_id.clone(),
            actor_device_id: outsider.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            invitee_account_id: invitee.account_id.clone(),
            role: "workspace_editor".to_string(),
            history_scope: "from_now".to_string(),
            grant_history: false,
            expires_in_secs: None,
            request_id: "req-invite-outsider".to_string(),
        })
        .await,
        "workspace.forbidden",
    );

    let from_now_inv = repo
        .create_invitation(CreateInvitationRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            invitee_account_id: invitee.account_id.clone(),
            role: "workspace_editor".to_string(),
            history_scope: "from_now".to_string(),
            grant_history: false,
            expires_in_secs: Some(3600),
            request_id: "req-invite-from-now".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(from_now_inv.status, "pending");
    assert_eq!(from_now_inv.history_scope, "from_now");
    assert_eq!(from_now_inv.invited_key_epoch, 1);
    // 重复 pending 邀请拒绝。
    assert_code(
        repo.create_invitation(CreateInvitationRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            invitee_account_id: invitee.account_id.clone(),
            role: "workspace_editor".to_string(),
            history_scope: "from_now".to_string(),
            grant_history: false,
            expires_in_secs: None,
            request_id: "req-invite-dup".to_string(),
        })
        .await,
        "workspace.invite-pending",
    );
    // 条件未满足时接受保持 pending。
    assert_code(
        repo.accept_invitation(AcceptInvitationRequest {
            actor_account_id: invitee.account_id.clone(),
            actor_device_id: invitee.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            invitation_id: from_now_inv.id.clone(),
            request_id: "req-accept-too-early".to_string(),
        })
        .await,
        "workspace.invite-pending",
    );
    let still_pending: String = client
        .query_one(
            "SELECT status FROM hivepost_platform.workspace_invitations WHERE id = $1",
            &[&from_now_inv.id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(still_pending, "pending");

    // 步骤 1：目录 pending 加入新成员（targetEpoch=2）。
    let pending_members = vec![
        directory_member(&owner, &[0], "workspace_owner"),
        directory_member(&editor, &[0], "workspace_editor"),
        directory_member(&invitee, &[0], "workspace_editor"),
    ];
    let v2_pending = build_directory(
        WS,
        2,
        Some(v1.directory_sha256().unwrap()),
        1,
        "pending",
        Some(RotationInfo {
            target_epoch: 2,
            initiated_by_device_id: owner.devices[0].device_id.clone(),
            reason: "invite_from_now".to_string(),
        }),
        pending_members.clone(),
        &owner.devices[0].device_id,
        &owner.devices[0].sig_secret,
    );
    let pending_report = repo
        .submit_directory(SubmitDirectoryRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            directory: v2_pending.clone(),
            request_id: "req-dir-pending".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(pending_report.key_epoch, 1);
    assert_eq!(pending_report.rotation_state, "pending");
    assert!(pending_report.added_members.contains(&invitee.account_id));
    let state_after_pending: (String, i64) = client
        .query_one(
            "SELECT rotation_state, key_epoch FROM hivepost_platform.workspaces WHERE id = $1",
            &[&WS],
        )
        .await
        .map(|row| (row.get(0), row.get(1)))
        .unwrap();
    assert_eq!(state_after_pending, ("pending".to_string(), 1));
    // 同一工作区至多一个 pending epoch（唯一索引兜底防并发双 pending）。
    let extra_pending = client
        .execute(
            "INSERT INTO hivepost_platform.workspace_key_epochs
             (workspace_id, epoch, state, directory_version)
             VALUES ($1, 3, 'pending', 2)",
            &[&WS],
        )
        .await;
    assert!(
        extra_pending.is_err(),
        "唯一 pending 索引必须拒绝第二个 pending epoch"
    );
    let pending_epoch_count: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.workspace_key_epochs
             WHERE workspace_id = $1 AND state = 'pending'",
            &[&WS],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(pending_epoch_count, 1);
    let invitee_membership: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.workspace_memberships
             WHERE workspace_id = $1 AND account_id = $2",
            &[&WS, &invitee.account_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(invitee_membership, 0, "邀请未 accept 前不得有成员关系");
    // pending 新写入拒绝 409。
    assert_code(
        repo.put_object(PutObjectRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            container: make_object(WS, "record/pending", "record_meta", 1, &WK1, b"x", 0x50),
            metadata: None,
            request_id: "req-put-pending".to_string(),
        })
        .await,
        "workspace.rotation-pending",
    );
    // 缺信封：完成目录（v3 steady epoch2）拒绝 rotation-incomplete 且回滚。
    let completed_members = pending_members.clone();
    let v3_complete = build_directory(
        WS,
        3,
        Some(v2_pending.directory_sha256().unwrap()),
        2,
        "steady",
        None,
        completed_members.clone(),
        &owner.devices[0].device_id,
        &owner.devices[0].sig_secret,
    );
    assert_code(
        repo.submit_directory(SubmitDirectoryRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            directory: v3_complete.clone(),
            request_id: "req-dir-incomplete".to_string(),
        })
        .await,
        "workspace.rotation-incomplete",
    );
    let head_still_pending: (i64, String) = client
        .query_one(
            "SELECT directory_version, rotation_state FROM hivepost_platform.workspaces WHERE id = $1",
            &[&WS],
        )
        .await
        .map(|row| (row.get(0), row.get(1)))
        .unwrap();
    assert_eq!(head_still_pending, (2, "pending".to_string()));

    // 上传 epoch2 信封给全部 active 设备（owner/editor/invitee）。
    let mut seed = 0x60u8;
    for (account, device_index) in [(&owner, 0usize), (&editor, 0usize), (&invitee, 0usize)] {
        let device = &account.devices[device_index];
        let envelope = make_envelope(
            WS,
            &account.account_id,
            &device.device_id,
            &device.kex_public,
            2,
            &WK2,
            &owner.devices[0].device_id,
            &owner.devices[0].sig_secret,
            seed,
        );
        seed = seed.wrapping_add(1);
        repo.submit_envelope(SubmitEnvelopeRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            envelope,
            request_id: "req-env-epoch2".to_string(),
        })
        .await
        .unwrap();
    }
    // 信封重复提交拒绝。
    let dup_env = make_envelope(
        WS,
        &owner.account_id,
        &owner.devices[0].device_id,
        &owner.devices[0].kex_public,
        2,
        &WK2,
        &owner.devices[0].device_id,
        &owner.devices[0].sig_secret,
        0x6f,
    );
    assert_code(
        repo.submit_envelope(SubmitEnvelopeRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            envelope: dup_env,
            request_id: "req-env-dup".to_string(),
        })
        .await,
        "workspace.key-envelope",
    );
    let completed = repo
        .submit_directory(SubmitDirectoryRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            directory: v3_complete.clone(),
            request_id: "req-dir-complete".to_string(),
        })
        .await
        .unwrap();
    assert!(completed.rotation_completed);
    assert_eq!(completed.retired_epoch, Some(1));
    assert_eq!(completed.activated_epoch, Some(2));
    assert_eq!(completed.key_epoch, 2);
    let epochs: Vec<(i64, String)> = client
        .query(
            "SELECT epoch, state FROM hivepost_platform.workspace_key_epochs
             WHERE workspace_id = $1 ORDER BY epoch",
            &[&WS],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(
        epochs,
        vec![(1, "retired".to_string()), (2, "active".to_string())]
    );
    // from_now accept：先轮换完成后才接受；旧 epoch 无信封。
    let accepted = repo
        .accept_invitation(AcceptInvitationRequest {
            actor_account_id: invitee.account_id.clone(),
            actor_device_id: invitee.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            invitation_id: from_now_inv.id.clone(),
            request_id: "req-accept".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(accepted.status, "accepted");
    assert_eq!(accepted.directory_version, Some(3));
    let invitee_role: String = client
        .query_one(
            "SELECT role_id FROM hivepost_platform.workspace_memberships
             WHERE workspace_id = $1 AND account_id = $2",
            &[&WS, &invitee.account_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(invitee_role, "workspace_editor");
    let invitee_old_envelopes: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.workspace_key_envelopes
             WHERE workspace_id = $1 AND recipient_device_id = $2 AND key_epoch = 1",
            &[&WS, &invitee.devices[0].device_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        invitee_old_envelopes, 0,
        "from_now 新成员不得有旧 epoch 信封"
    );
    let accept_again = repo
        .accept_invitation(AcceptInvitationRequest {
            actor_account_id: invitee.account_id.clone(),
            actor_device_id: invitee.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            invitation_id: from_now_inv.id.clone(),
            request_id: "req-accept-again".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(accept_again.status, "accepted");

    // full 邀请：无显式授权拒绝；显式授权写审计；必须对全部保留 epoch 有信封才能接受。
    let full_denied = repo
        .create_invitation(CreateInvitationRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            invitee_account_id: full_user.account_id.clone(),
            role: "workspace_viewer".to_string(),
            history_scope: "full".to_string(),
            grant_history: false,
            expires_in_secs: None,
            request_id: "req-invite-full-denied".to_string(),
        })
        .await;
    assert_code(full_denied, "workspace.history-denied");
    let full_inv = repo
        .create_invitation(CreateInvitationRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            invitee_account_id: full_user.account_id.clone(),
            role: "workspace_viewer".to_string(),
            history_scope: "full".to_string(),
            grant_history: true,
            expires_in_secs: None,
            request_id: "req-invite-full".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(
        full_inv.approved_by_device_id.as_deref(),
        Some(owner.devices[0].device_id.as_str())
    );
    let history_audit: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.audit_events
             WHERE workspace_id = $1 AND action = 'workspace.history.granted'
               AND target_id = $2",
            &[&WS, &full_inv.id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(history_audit, 1);
    let full_pending_members = {
        let mut current = completed_members.clone();
        current.push(directory_member(&full_user, &[0], "workspace_viewer"));
        current
    };
    let v4 = build_directory(
        WS,
        4,
        Some(v3_complete.directory_sha256().unwrap()),
        2,
        "steady",
        None,
        full_pending_members.clone(),
        &owner.devices[0].device_id,
        &owner.devices[0].sig_secret,
    );
    repo.submit_directory(SubmitDirectoryRequest {
        actor_account_id: owner.account_id.clone(),
        actor_device_id: owner.devices[0].device_id.clone(),
        workspace_id: WS.to_string(),
        directory: v4.clone(),
        request_id: "req-dir-full".to_string(),
    })
    .await
    .unwrap();
    // 仅 epoch2 信封时不能 full 接受。
    let full_env2 = make_envelope(
        WS,
        &full_user.account_id,
        &full_user.devices[0].device_id,
        &full_user.devices[0].kex_public,
        2,
        &WK2,
        &owner.devices[0].device_id,
        &owner.devices[0].sig_secret,
        0x70,
    );
    repo.submit_envelope(SubmitEnvelopeRequest {
        actor_account_id: owner.account_id.clone(),
        actor_device_id: owner.devices[0].device_id.clone(),
        workspace_id: WS.to_string(),
        envelope: full_env2,
        request_id: "req-env-full-2".to_string(),
    })
    .await
    .unwrap();
    assert_code(
        repo.accept_invitation(AcceptInvitationRequest {
            actor_account_id: full_user.account_id.clone(),
            actor_device_id: full_user.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            invitation_id: full_inv.id.clone(),
            request_id: "req-accept-full-partial".to_string(),
        })
        .await,
        "workspace.invite-pending",
    );
    // 补 epoch1（retired）信封：full 历史授权允许 retired epoch。
    let full_env1 = make_envelope(
        WS,
        &full_user.account_id,
        &full_user.devices[0].device_id,
        &full_user.devices[0].kex_public,
        1,
        &WK1,
        &owner.devices[0].device_id,
        &owner.devices[0].sig_secret,
        0x71,
    );
    repo.submit_envelope(SubmitEnvelopeRequest {
        actor_account_id: owner.account_id.clone(),
        actor_device_id: owner.devices[0].device_id.clone(),
        workspace_id: WS.to_string(),
        envelope: full_env1,
        request_id: "req-env-full-1".to_string(),
    })
    .await
    .unwrap();
    let full_accepted = repo
        .accept_invitation(AcceptInvitationRequest {
            actor_account_id: full_user.account_id.clone(),
            actor_device_id: full_user.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            invitation_id: full_inv.id.clone(),
            request_id: "req-accept-full".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(full_accepted.status, "accepted");
    assert_eq!(full_accepted.history_scope, "full");

    // 最后 Owner 保护：移除唯一 owner 返回 workspace.last-owner。
    let pending_remove_last_owner = build_directory(
        WS,
        5,
        Some(v4.directory_sha256().unwrap()),
        2,
        "pending",
        Some(RotationInfo {
            target_epoch: 3,
            initiated_by_device_id: editor.devices[0].device_id.clone(),
            reason: "member_removed".to_string(),
        }),
        vec![
            directory_member(&editor, &[0], "workspace_owner"),
            directory_member(&invitee, &[0], "workspace_editor"),
        ],
        &editor.devices[0].device_id,
        &editor.devices[0].sig_secret,
    );
    assert_code(
        repo.remove_member(RemoveMemberRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            member_account_id: owner.account_id.clone(),
            directory: pending_remove_last_owner,
            request_id: "req-remove-last-owner".to_string(),
        })
        .await,
        "workspace.last-owner",
    );

    // 移除 invitee（editor）：pending 目录立即删成员关系；被移除成员立即失效。
    let remove_invitee_pending = build_directory(
        WS,
        5,
        Some(v4.directory_sha256().unwrap()),
        2,
        "pending",
        Some(RotationInfo {
            target_epoch: 3,
            initiated_by_device_id: owner.devices[0].device_id.clone(),
            reason: "member_removed".to_string(),
        }),
        vec![
            directory_member(&owner, &[0], "workspace_owner"),
            directory_member(&editor, &[0], "workspace_editor"),
            directory_member(&full_user, &[0], "workspace_viewer"),
        ],
        &owner.devices[0].device_id,
        &owner.devices[0].sig_secret,
    );
    let removed = repo
        .remove_member(RemoveMemberRequest {
            actor_account_id: owner.account_id.clone(),
            actor_device_id: owner.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            member_account_id: invitee.account_id.clone(),
            directory: remove_invitee_pending.clone(),
            request_id: "req-remove-invitee".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(removed.removed_members, vec![invitee.account_id.clone()]);
    let removed_membership: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.workspace_memberships
             WHERE workspace_id = $1 AND account_id = $2",
            &[&WS, &invitee.account_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(removed_membership, 0, "成员移除立即删除关系行");
    // 被移除成员立即失效。
    assert_code(
        repo.put_object(PutObjectRequest {
            actor_account_id: invitee.account_id.clone(),
            actor_device_id: invitee.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            container: make_object(WS, "record/removed", "record_meta", 2, &WK2, b"x", 0x51),
            metadata: None,
            request_id: "req-put-removed".to_string(),
        })
        .await,
        "workspace.forbidden",
    );
    // 移除 owner 以外成员后，最后一个 Owner 仍在。
    assert_eq!(v1_members.len(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_revocation_is_global_irreversible_and_blocks_writes_until_rotation() {
    let Some(db) = test_database("device_revoke").await else {
        return;
    };
    let client = connect(db.app_url()).await;
    let tmp = tempdir().unwrap();
    let (_platform, repo) = open_repo(&db, tmp.path().join("data")).await;
    let owner = create_test_account(&repo, &client, "owner", 0x31, &[(11, 0x41, 0x51)]).await;
    let mut owner2 = owner.clone();
    let root = AccountRoot::from_secret_hex(&owner.root_secret).unwrap();
    let device2 = add_test_device(&repo, &mut owner2, &root, 12, 0x42, 0x52, 1).await;
    repo.create_workspace_e2ee(CreateWorkspaceRequest {
        actor_account_id: owner.account_id.clone(),
        actor_device_id: owner.devices[0].device_id.clone(),
        workspace_id: Some(WS.to_string()),
        slug: "e2ee-revoke".to_string(),
        name: "合成撤销工作区".to_string(),
        request_id: "req-create".to_string(),
    })
    .await
    .unwrap();
    let members = vec![directory_member(&owner2, &[0, 1], "workspace_owner")];
    let v1 = build_directory(
        WS,
        1,
        None,
        1,
        "steady",
        None,
        members.clone(),
        &owner2.devices[0].device_id,
        &owner2.devices[0].sig_secret,
    );
    let env1 = make_envelope(
        WS,
        &owner2.account_id,
        &owner2.devices[0].device_id,
        &owner2.devices[0].kex_public,
        1,
        &WK1,
        &owner2.devices[0].device_id,
        &owner2.devices[0].sig_secret,
        0x80,
    );
    let rec1 = make_recovery_package(
        WS,
        1,
        &[(1, WK1)],
        &owner2.devices[0].device_id,
        &owner2.devices[0].sig_secret,
        0x81,
    );
    repo.initialize_workspace_e2ee(InitializeWorkspaceRequest {
        actor_account_id: owner2.account_id.clone(),
        actor_device_id: owner2.devices[0].device_id.clone(),
        workspace_id: WS.to_string(),
        directory: v1.clone(),
        envelope: env1,
        recovery_package: rec1,
        request_id: "req-init".to_string(),
    })
    .await
    .unwrap();

    // 撤销 device2：全局不可逆，报告受影响工作区。
    let revoked = repo
        .revoke_device(RevokeDeviceRequest {
            actor_account_id: owner2.account_id.clone(),
            device_id: device2.device_id.clone(),
            request_id: "req-revoke".to_string(),
        })
        .await
        .unwrap();
    assert!(!revoked.already_revoked);
    assert_eq!(revoked.status, "revoked");
    assert!(revoked.affected_workspaces.contains(&WS.to_string()));
    let again = repo
        .revoke_device(RevokeDeviceRequest {
            actor_account_id: owner2.account_id.clone(),
            device_id: device2.device_id.clone(),
            request_id: "req-revoke-again".to_string(),
        })
        .await
        .unwrap();
    assert!(again.already_revoked);
    // 复用同一 deviceId 的凭证永远拒绝。
    let reuse_cred = root
        .issue_credential(&DeviceCredentialParams {
            account_id: owner2.account_id.clone(),
            device_id: device2.device_id.clone(),
            sig_public_key: "aa".repeat(32),
            kex_public_key: "bb".repeat(32),
            label: "reuse".to_string(),
            issued_at_ms: 1_760_000_000_000,
            expires_at_ms: None,
        })
        .unwrap();
    assert_code(
        repo.register_device(RegisterDeviceRequest {
            actor_account_id: owner2.account_id.clone(),
            credential: reuse_cred,
            request_id: "req-reuse".to_string(),
        })
        .await,
        "workspace.device-revoked",
    );
    // 被撤销设备不能签目录/写对象。
    assert_code(
        repo.put_object(PutObjectRequest {
            actor_account_id: owner2.account_id.clone(),
            actor_device_id: device2.device_id.clone(),
            workspace_id: WS.to_string(),
            container: make_object(WS, "record/revoked", "record_meta", 1, &WK1, b"x", 0x82),
            metadata: None,
            request_id: "req-put-revoked".to_string(),
        })
        .await,
        "workspace.device-revoked",
    );
    // 其他设备写入被阻止，直到目录移除撤销设备并完成轮换。
    let container_new = make_object(WS, "record/blocked", "record_meta", 1, &WK1, b"x", 0x83);
    assert_code(
        repo.put_object(PutObjectRequest {
            actor_account_id: owner2.account_id.clone(),
            actor_device_id: owner2.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            container: container_new,
            metadata: None,
            request_id: "req-put-blocked".to_string(),
        })
        .await,
        "workspace.rotation-pending",
    );
    // 目录待轮换，移除 device2；提交目标 epoch 信封；完成轮换后恢复写入。
    let v2_pending = build_directory(
        WS,
        2,
        Some(v1.directory_sha256().unwrap()),
        1,
        "pending",
        Some(RotationInfo {
            target_epoch: 2,
            initiated_by_device_id: owner2.devices[0].device_id.clone(),
            reason: "device_revoked".to_string(),
        }),
        vec![directory_member(&owner2, &[0], "workspace_owner")],
        &owner2.devices[0].device_id,
        &owner2.devices[0].sig_secret,
    );
    repo.submit_directory(SubmitDirectoryRequest {
        actor_account_id: owner2.account_id.clone(),
        actor_device_id: owner2.devices[0].device_id.clone(),
        workspace_id: WS.to_string(),
        directory: v2_pending.clone(),
        request_id: "req-dir-pending".to_string(),
    })
    .await
    .unwrap();
    let env2 = make_envelope(
        WS,
        &owner2.account_id,
        &owner2.devices[0].device_id,
        &owner2.devices[0].kex_public,
        2,
        &WK2,
        &owner2.devices[0].device_id,
        &owner2.devices[0].sig_secret,
        0x84,
    );
    repo.submit_envelope(SubmitEnvelopeRequest {
        actor_account_id: owner2.account_id.clone(),
        actor_device_id: owner2.devices[0].device_id.clone(),
        workspace_id: WS.to_string(),
        envelope: env2,
        request_id: "req-env2".to_string(),
    })
    .await
    .unwrap();
    let v3 = build_directory(
        WS,
        3,
        Some(v2_pending.directory_sha256().unwrap()),
        2,
        "steady",
        None,
        vec![directory_member(&owner2, &[0], "workspace_owner")],
        &owner2.devices[0].device_id,
        &owner2.devices[0].sig_secret,
    );
    repo.submit_directory(SubmitDirectoryRequest {
        actor_account_id: owner2.account_id.clone(),
        actor_device_id: owner2.devices[0].device_id.clone(),
        workspace_id: WS.to_string(),
        directory: v3,
        request_id: "req-dir-complete".to_string(),
    })
    .await
    .unwrap();
    let container_ok = make_object(
        WS,
        "record/after-rotate",
        "record_meta",
        2,
        &WK2,
        b"ok",
        0x85,
    );
    let put = repo
        .put_object(PutObjectRequest {
            actor_account_id: owner2.account_id.clone(),
            actor_device_id: owner2.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            container: container_ok,
            metadata: None,
            request_id: "req-put-ok".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(put.key_epoch, 2);
    // 旧 epoch 写入拒绝 workspace.key-epoch。
    let old_epoch_container =
        make_object(WS, "record/old-epoch", "record_meta", 1, &WK1, b"old", 0x86);
    assert_code(
        repo.put_object(PutObjectRequest {
            actor_account_id: owner2.account_id.clone(),
            actor_device_id: owner2.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            container: old_epoch_container,
            metadata: None,
            request_id: "req-put-old".to_string(),
        })
        .await,
        "workspace.key-epoch",
    );
    // 恢复包在轮换完成后更新为新 epoch 加密钥环，旧包版本保留可读。
    let rec2 = make_recovery_package(
        WS,
        2,
        &[(1, WK1), (2, WK2)],
        &owner2.devices[0].device_id,
        &owner2.devices[0].sig_secret,
        0x87,
    );
    let rec_view = repo
        .submit_recovery_package(SubmitRecoveryPackageRequest {
            actor_account_id: owner2.account_id.clone(),
            actor_device_id: owner2.devices[0].device_id.clone(),
            workspace_id: WS.to_string(),
            package: rec2,
            request_id: "req-rec2".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(rec_view.recovery_version, 2);
    let recovery_rows: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.workspace_recovery_packages WHERE workspace_id = $1",
            &[&WS],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(recovery_rows, 2);
}
