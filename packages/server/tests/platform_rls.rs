//! ADR 0105 §7 RLS 真实 PG 负向/隔离测试（S1 余项切片 A）。
//! 直接以非超级用户 NOBYPASSRLS 应用角色连接，验证无 scope fail-closed、
//! 工作区/账号/实例/maintenance 策略、事务局部 scope 不残留、legacy_seed 与
//! workspace_e2ee 同受约束，以及启动角色校验 `platform.db-bypassrls`。

mod support;

use hivepost_server::platform::config::DatabaseConfig;
use hivepost_server::platform::db::PlatformDb;
use support::pg::TestDatabase;
use tokio_postgres::{Client, NoTls, Transaction};

const WS_LEGACY: &str = "ws_rls_legacy";
const WS_E2EE: &str = "ws_rls_e2ee";
const WS_EXTRA: &str = "ws_rls_extra";
const ACC_A: &str = "acc_rls_a";
const ACC_B: &str = "acc_rls_b";
const DEV_A: &str = "dv_rls_a";
const DEV_B: &str = "dv_rls_b";

const RLS_TABLES: [&str; 14] = [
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
    "workspace_apps",
    "audit_events",
];

const WORKSPACE_ID_TABLES: [&str; 12] = [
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
    "workspace_apps",
];

const CONTENT_TABLES: [&str; 7] = [
    "workspace_directories",
    "workspace_key_epochs",
    "workspace_key_envelopes",
    "workspace_recovery_packages",
    "workspace_recovery_claims",
    "workspace_objects",
    "workspace_object_refs",
];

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

async fn connect_maintenance_session(url: &str) -> Client {
    let client = connect_unscoped(url).await;
    client
        .execute(
            "SELECT set_config('hivepost.scope_kind', 'maintenance', false)",
            &[],
        )
        .await
        .unwrap();
    client
}

async fn set_scope(tx: &Transaction<'_>, kind: &str, workspace_id: &str, account_id: &str) {
    tx.query_one(
        "SELECT set_config('hivepost.scope_kind', $1, true), \
                set_config('hivepost.workspace_id', $2, true), \
                set_config('hivepost.account_id', $3, true)",
        &[&kind, &workspace_id, &account_id],
    )
    .await
    .unwrap();
}

async fn seed_rls_fixture(client: &Client) {
    client
        .batch_execute(&format!(
            r#"
INSERT INTO hivepost_platform.accounts (id, username, display_name, status)
VALUES ('{ACC_A}', 'rls_a', 'RLS A', 'active'), ('{ACC_B}', 'rls_b', 'RLS B', 'active');
INSERT INTO hivepost_platform.account_devices
    (device_id, account_id, sig_public_key, kex_public_key, credential_json, credential_sha256, label)
VALUES
    ('{DEV_A}', '{ACC_A}', repeat('a', 64), repeat('b', 64), '{{}}', repeat('c', 64), '设备 A'),
    ('{DEV_B}', '{ACC_B}', repeat('d', 64), repeat('e', 64), '{{}}', repeat('f', 64), '设备 B');
-- 工作区 A 为 legacy_seed（默认），B 为 workspace_e2ee，extra 仅用于写探测。
INSERT INTO hivepost_platform.workspaces (id, slug, name)
VALUES ('{WS_LEGACY}', 'rls-legacy', 'RLS legacy');
INSERT INTO hivepost_platform.workspaces
    (id, slug, name, vault_mode, key_epoch, rotation_state, directory_version, directory_sha256)
VALUES ('{WS_E2EE}', 'rls-e2ee', 'RLS e2ee', 'workspace_e2ee', 1, 'steady', 1, repeat('9', 64));
INSERT INTO hivepost_platform.workspaces (id, slug, name)
VALUES ('{WS_EXTRA}', 'rls-extra', 'RLS extra');

INSERT INTO hivepost_platform.workspace_memberships (workspace_id, account_id, role_id, granted_by)
VALUES ('{WS_LEGACY}', '{ACC_A}', 'workspace_owner', '{ACC_A}'),
       ('{WS_E2EE}', '{ACC_B}', 'workspace_owner', '{ACC_B}');

INSERT INTO hivepost_platform.workspace_invitations
    (id, workspace_id, invitee_account_id, role_id, invited_by, invited_key_epoch, expires_at)
VALUES
    ('inv_rls_legacy', '{WS_LEGACY}', '{ACC_B}', 'workspace_viewer', '{ACC_A}', 1, now() + interval '1 day'),
    ('inv_rls_e2ee', '{WS_E2EE}', '{ACC_B}', 'workspace_viewer', '{ACC_B}', 1, now() + interval '1 day'),
    ('inv_rls_for_a', '{WS_E2EE}', '{ACC_A}', 'workspace_viewer', '{ACC_B}', 1, now() + interval '1 day');

INSERT INTO hivepost_platform.workspace_directories
    (workspace_id, version, previous_sha256, directory_sha256, document_json,
     signer_device_id, signature, key_epoch, rotation_state)
VALUES
    ('{WS_LEGACY}', 1, NULL, repeat('1', 64), '{{}}', '{DEV_A}', 'sig-a', 1, 'steady'),
    ('{WS_E2EE}', 1, NULL, repeat('2', 64), '{{}}', '{DEV_B}', 'sig-b', 1, 'steady');

INSERT INTO hivepost_platform.workspace_key_epochs
    (workspace_id, epoch, state, directory_version, activated_at)
VALUES ('{WS_LEGACY}', 1, 'active', 1, now()), ('{WS_E2EE}', 1, 'active', 1, now());

INSERT INTO hivepost_platform.workspace_key_envelopes
    (envelope_id, workspace_id, key_epoch, recipient_account_id, recipient_device_id,
     recipient_kex_public_key, sender_device_id, envelope_sha256, envelope_json)
VALUES
    ('env_rls_legacy', '{WS_LEGACY}', 1, '{ACC_A}', '{DEV_A}', repeat('b', 64), '{DEV_A}', repeat('3', 64), '{{}}'),
    ('env_rls_e2ee', '{WS_E2EE}', 1, '{ACC_B}', '{DEV_B}', repeat('e', 64), '{DEV_B}', repeat('4', 64), '{{}}');

INSERT INTO hivepost_platform.workspace_recovery_packages
    (workspace_id, recovery_version, package_sha256, package_json, updated_by_device_id)
VALUES
    ('{WS_LEGACY}', 1, repeat('5', 64), '{{}}', '{DEV_A}'),
    ('{WS_E2EE}', 1, repeat('6', 64), '{{}}', '{DEV_B}');

INSERT INTO hivepost_platform.workspace_recovery_claims
    (workspace_id, claim_id, account_id, device_id, previous_directory_sha256,
     directory_version, directory_sha256, key_epoch, rotation_target_epoch,
     recovery_version, request_sha256, result_json)
VALUES
    ('{WS_LEGACY}', 'rc_rls_legacy', '{ACC_A}', '{DEV_A}', repeat('7', 64), 1,
     repeat('1', 64), 1, 2, 1, repeat('8', 64), '{{}}'),
    ('{WS_E2EE}', 'rc_rls_e2ee', '{ACC_B}', '{DEV_B}', repeat('7', 64), 1,
     repeat('2', 64), 1, 2, 1, repeat('8', 64), '{{}}');

INSERT INTO hivepost_platform.workspace_objects
    (workspace_id, object_key, object_type, key_epoch, cipher_sha256, byte_size, storage_relpath)
VALUES
    ('{WS_LEGACY}', 'obj/a', 'other', 1, repeat('a', 64), 1, 'workspaces/{WS_LEGACY}/objects/aa/a.blob'),
    ('{WS_LEGACY}', 'obj/b', 'other', 1, repeat('b', 64), 1, 'workspaces/{WS_LEGACY}/objects/bb/b.blob'),
    ('{WS_E2EE}', 'obj/a', 'other', 1, repeat('c', 64), 1, 'workspaces/{WS_E2EE}/objects/cc/a.blob'),
    ('{WS_E2EE}', 'obj/b', 'other', 1, repeat('d', 64), 1, 'workspaces/{WS_E2EE}/objects/dd/b.blob');

INSERT INTO hivepost_platform.workspace_object_refs (workspace_id, from_key, to_key, relation)
VALUES ('{WS_LEGACY}', 'obj/a', 'obj/b', 'parent'), ('{WS_E2EE}', 'obj/a', 'obj/b', 'parent');

INSERT INTO hivepost_platform.workspace_quotas (workspace_id, max_bytes, max_objects, max_members, max_plugins)
VALUES ('{WS_LEGACY}', 1073741824, 100, 8, 8), ('{WS_E2EE}', 1073741824, 100, 8, 8);

INSERT INTO hivepost_platform.workspace_plugins (workspace_id, plugin_id, enabled, granted_permissions)
VALUES ('{WS_LEGACY}', 'probe_plugin', FALSE, '[]'::jsonb),
       ('{WS_E2EE}', 'probe_plugin', FALSE, '[]'::jsonb);

INSERT INTO hivepost_platform.server_apps
    (app_id, name, version, publisher_id, namespace, key_fingerprint,
     artifact_sha256, manifest_sha256, manifest_json, signature_json,
     runtime_class, status, schema_version)
VALUES ('app-rls-probe', 'RLS probe app', '1.0.0', 'hivepost', 'official',
        repeat('a', 64), repeat('b', 64), repeat('c', 64), '{{}}', '{{}}',
        'first-party', 'installed', 1);
INSERT INTO hivepost_platform.workspace_apps (workspace_id, app_id, status)
VALUES ('{WS_LEGACY}', 'app-rls-probe', 'disabled'),
       ('{WS_E2EE}', 'app-rls-probe', 'disabled');

INSERT INTO hivepost_platform.audit_events (scope, workspace_id, actor_type, actor_id, action, outcome)
VALUES
    ('workspace', '{WS_LEGACY}', 'account', '{ACC_A}', 'rls.legacy', 'success'),
    ('workspace', '{WS_E2EE}', 'account', '{ACC_B}', 'rls.e2ee', 'success'),
    ('instance', NULL, 'system', NULL, 'rls.instance', 'success');
"#
        ))
        .await
        .unwrap();
}

fn insert_probe_sql(table: &str) -> &'static str {
    match table {
        "workspaces" => {
            "INSERT INTO hivepost_platform.workspaces (id, slug, name)
             VALUES ('ws_rls_probe', 'rls-probe', 'RLS probe')"
        }
        "workspace_memberships" => {
            "INSERT INTO hivepost_platform.workspace_memberships
             (workspace_id, account_id, role_id, granted_by)
             VALUES ('ws_rls_extra', 'acc_rls_a', 'workspace_viewer', NULL)"
        }
        "workspace_invitations" => {
            "INSERT INTO hivepost_platform.workspace_invitations
             (id, workspace_id, invitee_account_id, role_id, invited_by, invited_key_epoch, expires_at)
             VALUES ('inv_rls_probe', 'ws_rls_legacy', 'acc_rls_a', 'workspace_viewer',
                     'acc_rls_a', 1, now() + interval '1 day')"
        }
        "workspace_directories" => {
            "INSERT INTO hivepost_platform.workspace_directories
             (workspace_id, version, previous_sha256, directory_sha256, document_json,
              signer_device_id, signature, key_epoch, rotation_state)
             VALUES ('ws_rls_legacy', 2, NULL, repeat('e', 64), '{}', 'dv_rls_a', 'sig-probe', 1, 'steady')"
        }
        "workspace_key_epochs" => {
            "INSERT INTO hivepost_platform.workspace_key_epochs
             (workspace_id, epoch, state, directory_version)
             VALUES ('ws_rls_legacy', 2, 'pending', 2)"
        }
        "workspace_key_envelopes" => {
            "INSERT INTO hivepost_platform.workspace_key_envelopes
             (envelope_id, workspace_id, key_epoch, recipient_account_id, recipient_device_id,
              recipient_kex_public_key, sender_device_id, envelope_sha256, envelope_json)
             VALUES ('env_rls_probe', 'ws_rls_legacy', 2, 'acc_rls_a', 'dv_rls_a',
                     repeat('b', 64), 'dv_rls_a', repeat('f', 64), '{}')"
        }
        "workspace_recovery_packages" => {
            "INSERT INTO hivepost_platform.workspace_recovery_packages
             (workspace_id, recovery_version, package_sha256, package_json, updated_by_device_id)
             VALUES ('ws_rls_legacy', 2, repeat('7', 64), '{}', 'dv_rls_a')"
        }
        "workspace_recovery_claims" => {
            "INSERT INTO hivepost_platform.workspace_recovery_claims
             (workspace_id, claim_id, account_id, device_id, previous_directory_sha256,
              directory_version, directory_sha256, key_epoch, rotation_target_epoch,
              recovery_version, request_sha256, result_json)
             VALUES ('ws_rls_legacy', 'rc_rls_probe', 'acc_rls_a', 'dv_rls_a', repeat('8', 64),
                     2, repeat('9', 64), 1, 2, 2, repeat('a', 64), '{}')"
        }
        "workspace_objects" => {
            "INSERT INTO hivepost_platform.workspace_objects
             (workspace_id, object_key, object_type, key_epoch, cipher_sha256, byte_size, storage_relpath)
             VALUES ('ws_rls_legacy', 'obj/probe', 'other', 1, repeat('e', 64), 1,
                     'workspaces/ws_rls_legacy/objects/ee/e.blob')"
        }
        "workspace_object_refs" => {
            "INSERT INTO hivepost_platform.workspace_object_refs (workspace_id, from_key, to_key, relation)
             VALUES ('ws_rls_legacy', 'obj/a', 'obj/b', 'dependency')"
        }
        "workspace_quotas" => {
            "INSERT INTO hivepost_platform.workspace_quotas
             (workspace_id, max_bytes, max_objects, max_members, max_plugins)
             VALUES ('ws_rls_extra', 1073741824, 100, 8, 8)"
        }
        "workspace_plugins" => {
            "INSERT INTO hivepost_platform.workspace_plugins
             (workspace_id, plugin_id, enabled, granted_permissions)
             VALUES ('ws_rls_legacy', 'probe_plugin_2', FALSE, '[]'::jsonb)"
        }
        "workspace_apps" => {
            "INSERT INTO hivepost_platform.workspace_apps (workspace_id, app_id, status)
             VALUES ('ws_rls_extra', 'app-rls-probe', 'disabled')"
        }
        "audit_events" => {
            "INSERT INTO hivepost_platform.audit_events (scope, workspace_id, actor_type, actor_id, action, outcome)
             VALUES ('workspace', 'ws_rls_legacy', 'account', 'acc_rls_a', 'rls.probe', 'success')"
        }
        other => panic!("unknown probe table {other}"),
    }
}

fn is_rls_violation(error: &tokio_postgres::Error) -> bool {
    error
        .as_db_error()
        .is_some_and(|db| db.code().code() == "42501")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rls_no_scope_select_zero_and_insert_rejected_for_all_14_tables() {
    let Some(db) = test_database("rls_no_scope").await else {
        return;
    };
    let admin = connect_maintenance_session(db.app_url()).await;
    let config = DatabaseConfig::parse(db.app_url()).unwrap();
    let (platform, _) = PlatformDb::open(config).await.unwrap();
    let _ = platform;
    seed_rls_fixture(&admin).await;
    // 等待 PlatformDb::open 迁移完成后再检查。
    for table in RLS_TABLES {
        let count: i64 = admin
            .query_one(
                &format!("SELECT count(*) FROM hivepost_platform.{table}"),
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert!(count > 0, "维护 scope 下 {table} 应有种子数据");
    }

    let unscoped = connect_unscoped(db.app_url()).await;
    for table in RLS_TABLES {
        let count: i64 = unscoped
            .query_one(
                &format!("SELECT count(*) FROM hivepost_platform.{table}"),
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(count, 0, "无 scope 时 {table} 必须 SELECT 0 行");
        let error = unscoped
            .batch_execute(insert_probe_sql(table))
            .await
            .expect_err(&format!("无 scope 时 {table} 写入必须被拒"));
        assert!(
            is_rls_violation(&error),
            "{table} 写入应以 RLS 42501 拒绝，实际：{error}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rls_workspace_scope_isolates_legacy_and_e2ee_and_account_instance_boundaries() {
    let Some(db) = test_database("rls_scope_isolation").await else {
        return;
    };
    let admin = connect_maintenance_session(db.app_url()).await;
    let config = DatabaseConfig::parse(db.app_url()).unwrap();
    let (platform, _) = PlatformDb::open(config).await.unwrap();
    let _ = platform;
    seed_rls_fixture(&admin).await;
    let mut client = connect_unscoped(db.app_url()).await;

    // workspace scope 对 11 张 workspace_id 表：只能看到/修改本工作区；
    // legacy_seed（A）与 workspace_e2ee（B）同等受约束，反向亦然。
    for (scope_ws, hidden_ws) in [(WS_LEGACY, WS_E2EE), (WS_E2EE, WS_LEGACY)] {
        let tx = client.transaction().await.unwrap();
        set_scope(&tx, "workspace", scope_ws, "").await;
        let visible: i64 = tx
            .query_one(
                "SELECT count(*) FROM hivepost_platform.workspaces WHERE id = $1",
                &[&scope_ws],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(visible, 1, "{scope_ws} scope 应可见本工作区");
        let hidden: i64 = tx
            .query_one(
                "SELECT count(*) FROM hivepost_platform.workspaces WHERE id = $1",
                &[&hidden_ws],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(hidden, 0, "{scope_ws} scope 不得看到 {hidden_ws}");
        assert!(
            tx.execute(
                "UPDATE hivepost_platform.workspaces SET name = name WHERE id = $1",
                &[&hidden_ws],
            )
            .await
            .unwrap()
                == 0
        );
        tx.rollback().await.unwrap();
    }
    for table in WORKSPACE_ID_TABLES {
        for (scope_ws, other_ws) in [(WS_LEGACY, WS_E2EE), (WS_E2EE, WS_LEGACY)] {
            // 本工作区可见且非空。
            let tx = client.transaction().await.unwrap();
            set_scope(&tx, "workspace", scope_ws, "").await;
            let own: i64 = tx
                .query_one(
                    &format!(
                        "SELECT count(*) FROM hivepost_platform.{table} WHERE workspace_id = $1"
                    ),
                    &[&scope_ws],
                )
                .await
                .unwrap()
                .get(0);
            assert!(own > 0, "{scope_ws} scope 应可见 {table} 本工作区行");
            let other: i64 = tx
                .query_one(
                    &format!(
                        "SELECT count(*) FROM hivepost_platform.{table} WHERE workspace_id = $1"
                    ),
                    &[&other_ws],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(
                other, 0,
                "{scope_ws} scope 不得看到 {table} 的 {other_ws} 行"
            );
            // 删除隐藏工作区行影响 0 行。
            let deleted = tx
                .execute(
                    &format!("DELETE FROM hivepost_platform.{table} WHERE workspace_id = $1"),
                    &[&other_ws],
                )
                .await
                .unwrap();
            assert_eq!(deleted, 0, "{scope_ws} scope 不得删除 {table} 隐藏行");
            tx.rollback().await.unwrap();

            // 改挂到额外无子行工作区：WITH CHECK 拒绝（RLS 42501）。
            let tx = client.transaction().await.unwrap();
            set_scope(&tx, "workspace", scope_ws, "").await;
            let error = tx
                .execute(
                    &format!(
                        "UPDATE hivepost_platform.{table} SET workspace_id = $1 WHERE workspace_id = $2"
                    ),
                    &[&WS_EXTRA, &scope_ws],
                )
                .await
                .expect_err(&format!("{scope_ws} scope 改挂 {table} 行到其他工作区必须被拒"));
            assert!(
                is_rls_violation(&error),
                "{scope_ws} scope 改挂 {table} 应为 RLS 42501，实际：{error}"
            );
            tx.rollback().await.unwrap();
        }
    }

    // workspace(A) 下向 B 写入内容表被拒。
    {
        let tx = client.transaction().await.unwrap();
        set_scope(&tx, "workspace", WS_LEGACY, "").await;
        let error = tx
            .execute(
                "INSERT INTO hivepost_platform.workspace_plugins
                 (workspace_id, plugin_id, enabled, granted_permissions)
                 VALUES ($1, 'cross_scope', FALSE, '[]'::jsonb)",
                &[&WS_E2EE],
            )
            .await
            .expect_err("workspace(A) 向 B 写入必须被拒");
        assert!(is_rls_violation(&error), "{error}");
        tx.rollback().await.unwrap();
    }

    // account scope：无策略递归报错；仅本人 active 成员工作区/本人行/本人被邀请行；内容表 0 行、只读。
    {
        let tx = client.transaction().await.unwrap();
        set_scope(&tx, "account", "", ACC_A).await;
        let workspaces: Vec<String> = tx
            .query(
                "SELECT w.id FROM hivepost_platform.workspaces w
                 JOIN hivepost_platform.workspace_memberships wm
                   ON wm.workspace_id = w.id AND wm.account_id = $1
                 ORDER BY w.id",
                &[&ACC_A],
            )
            .await
            .expect("account scope 查询 workspaces/memberships 不得触发策略递归")
            .into_iter()
            .map(|row| row.get(0))
            .collect();
        assert_eq!(workspaces, vec![WS_LEGACY.to_string()]);
        let all_memberships: i64 = tx
            .query_one(
                "SELECT count(*) FROM hivepost_platform.workspace_memberships",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(all_memberships, 1, "account scope 只能看到本人成员行");
        let invitations: Vec<String> = tx
            .query(
                "SELECT id FROM hivepost_platform.workspace_invitations ORDER BY id",
                &[],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.get(0))
            .collect();
        assert_eq!(invitations, vec!["inv_rls_for_a".to_string()]);
        for table in CONTENT_TABLES
            .iter()
            .chain(["workspace_quotas", "workspace_plugins", "workspace_apps"].iter())
        {
            let count: i64 = tx
                .query_one(
                    &format!("SELECT count(*) FROM hivepost_platform.{table}"),
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(
                count, 0,
                "account scope 不得读取内容/配额/插件/应用表 {table}"
            );
        }
        let error = tx
            .batch_execute(
                "INSERT INTO hivepost_platform.workspace_plugins
                 (workspace_id, plugin_id, enabled, granted_permissions)
                 VALUES ('ws_rls_legacy', 'acct_write', FALSE, '[]'::jsonb)",
            )
            .await
            .expect_err("account scope 不得写工作区表");
        assert!(is_rls_violation(&error), "{error}");
        tx.rollback().await.unwrap();

        // account scope 删除/改写非本人元数据影响 0 行。
        let tx = client.transaction().await.unwrap();
        set_scope(&tx, "account", "", ACC_A).await;
        let deleted = tx
            .execute(
                "DELETE FROM hivepost_platform.workspace_memberships WHERE account_id = $1",
                &[&ACC_B],
            )
            .await
            .unwrap();
        assert_eq!(deleted, 0);
        let updated = tx
            .execute(
                "UPDATE hivepost_platform.workspace_invitations SET status = 'revoked' WHERE id = $1",
                &[&"inv_rls_e2ee"],
            )
            .await
            .unwrap();
        assert_eq!(updated, 0);
        tx.rollback().await.unwrap();
    }

    // instance scope：可读元数据表（workspaces/memberships）但不读内容/邀请/配额/插件；可写实例审计、不可写工作区审计。
    {
        let tx = client.transaction().await.unwrap();
        set_scope(&tx, "instance", "", "").await;
        let workspaces: i64 = tx
            .query_one("SELECT count(*) FROM hivepost_platform.workspaces", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(workspaces, 3);
        let memberships: i64 = tx
            .query_one(
                "SELECT count(*) FROM hivepost_platform.workspace_memberships",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(memberships, 2);
        let invitations: i64 = tx
            .query_one(
                "SELECT count(*) FROM hivepost_platform.workspace_invitations",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(invitations, 0, "instance scope 不读邀请表");
        for table in CONTENT_TABLES
            .iter()
            .chain(["workspace_quotas", "workspace_plugins", "workspace_apps"].iter())
        {
            let count: i64 = tx
                .query_one(
                    &format!("SELECT count(*) FROM hivepost_platform.{table}"),
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(
                count, 0,
                "instance scope 不得读取内容/配额/插件/应用表 {table}"
            );
        }
        let audits: Vec<(String, Option<String>)> = tx
            .query(
                "SELECT scope, workspace_id FROM hivepost_platform.audit_events",
                &[],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect();
        assert_eq!(audits, vec![("instance".to_string(), None)]);
        let workspace_audit_insert = tx
            .batch_execute(insert_probe_sql("audit_events"))
            .await
            .expect_err("instance scope 不得写工作区审计");
        assert!(
            is_rls_violation(&workspace_audit_insert),
            "{workspace_audit_insert}"
        );
        tx.rollback().await.unwrap();

        // instance scope 可写实例审计（独立事务验证提交/回滚）。
        let tx = client.transaction().await.unwrap();
        set_scope(&tx, "instance", "", "").await;
        tx.execute(
            "INSERT INTO hivepost_platform.audit_events (scope, workspace_id, actor_type, action, outcome)
             VALUES ('instance', NULL, 'system', 'rls.instance.probe', 'success')",
            &[],
        )
        .await
        .expect("instance scope 可写实例审计");
        tx.rollback().await.unwrap();
    }

    // audit_events 分 scope：workspace(legacy) 仅见本工作区行，可写本工作区与实例审计，不可写他工作区审计。
    {
        let tx = client.transaction().await.unwrap();
        set_scope(&tx, "workspace", WS_LEGACY, "").await;
        let audits: Vec<(String, Option<String>)> = tx
            .query(
                "SELECT scope, workspace_id FROM hivepost_platform.audit_events",
                &[],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect();
        assert_eq!(
            audits,
            vec![("workspace".to_string(), Some(WS_LEGACY.to_string()))]
        );
        tx.execute(
            "INSERT INTO hivepost_platform.audit_events (scope, workspace_id, actor_type, action, outcome)
             VALUES ('instance', NULL, 'account', 'rls.instance.by_workspace', 'success')",
            &[],
        )
        .await
        .expect("workspace scope 可写实例审计");
        tx.rollback().await.unwrap();

        let tx = client.transaction().await.unwrap();
        set_scope(&tx, "workspace", WS_E2EE, "").await;
        let error = tx
            .execute(
                "INSERT INTO hivepost_platform.audit_events (scope, workspace_id, actor_type, action, outcome)
                 VALUES ('workspace', $1, 'account', 'rls.cross_audit', 'success')",
                &[&WS_LEGACY],
            )
            .await
            .expect_err("workspace(E2EE) 不得写 legacy 工作区审计");
        assert!(is_rls_violation(&error), "{error}");
        tx.rollback().await.unwrap();
    }

    // maintenance scope：跨工作区读写全部 13 表。
    {
        let tx = client.transaction().await.unwrap();
        set_scope(&tx, "maintenance", "", "").await;
        for table in RLS_TABLES {
            let count: i64 = tx
                .query_one(
                    &format!("SELECT count(*) FROM hivepost_platform.{table}"),
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert!(count > 0, "maintenance scope 应可见 {table}");
        }
        tx.execute(insert_probe_sql("workspace_plugins"), &[])
            .await
            .expect("maintenance scope 可跨工作区写入");
        tx.rollback().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rls_transaction_local_scope_does_not_leak_on_same_connection() {
    let Some(db) = test_database("rls_scope_reset").await else {
        return;
    };
    let admin = connect_maintenance_session(db.app_url()).await;
    let config = DatabaseConfig::parse(db.app_url()).unwrap();
    let (platform, _) = PlatformDb::open(config).await.unwrap();
    let _ = platform;
    seed_rls_fixture(&admin).await;
    let mut client = connect_unscoped(db.app_url()).await;

    let tx = client.transaction().await.unwrap();
    set_scope(&tx, "workspace", WS_LEGACY, "").await;
    let visible: i64 = tx
        .query_one("SELECT count(*) FROM hivepost_platform.workspaces", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(visible, 1);
    tx.commit().await.unwrap();
    let after_commit: i64 = client
        .query_one("SELECT count(*) FROM hivepost_platform.workspaces", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(after_commit, 0, "事务提交后同连接 scope 不得残留");

    let tx = client.transaction().await.unwrap();
    set_scope(&tx, "workspace", WS_E2EE, "").await;
    let visible: i64 = tx
        .query_one("SELECT count(*) FROM hivepost_platform.workspaces", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(visible, 1);
    tx.rollback().await.unwrap();
    let after_rollback: i64 = client
        .query_one("SELECT count(*) FROM hivepost_platform.workspaces", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(after_rollback, 0, "事务回滚后同连接 scope 不得残留");

    let tx = client.transaction().await.unwrap();
    set_scope(&tx, "account", "", ACC_B).await;
    let visible: i64 = tx
        .query_one("SELECT count(*) FROM hivepost_platform.workspaces", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(visible, 1);
    tx.commit().await.unwrap();
    let after_account_commit: i64 = client
        .query_one("SELECT count(*) FROM hivepost_platform.workspaces", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(after_account_commit, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rls_startup_role_check_rejects_bypassrls_and_superuser() {
    let Some(db) = test_database("rls_role_check").await else {
        return;
    };
    let admin = connect_unscoped(db.admin_url()).await;
    let suffix = format!(
        "{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let role = format!("tl_rls_bypass_{suffix}");
    let password = format!("pw_{suffix}");
    admin
        .batch_execute(&format!(
            "CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS PASSWORD '{password}'"
        ))
        .await
        .unwrap();
    let app_url = db.app_url();
    let (scheme, rest) = app_url.split_once("://").unwrap();
    let (_old_userinfo, after_at) = rest.split_once('@').unwrap();
    let bypass_url = format!("{scheme}://{role}:{password}@{after_at}");
    let config = DatabaseConfig::parse(&bypass_url).unwrap();
    let error = match PlatformDb::open(config).await {
        Ok(_) => panic!("BYPASSRLS 角色必须被启动校验拒绝"),
        Err(error) => error,
    };
    assert_eq!(error.code, "platform.db-bypassrls");
    let _ = admin
        .batch_execute(&format!("DROP ROLE IF EXISTS {role}"))
        .await;

    let admin_config = DatabaseConfig::parse(db.admin_url()).unwrap();
    let error = match PlatformDb::open(admin_config).await {
        Ok(_) => panic!("超级用户角色必须被启动校验拒绝"),
        Err(error) => error,
    };
    assert_eq!(error.code, "platform.db-superuser");
}
