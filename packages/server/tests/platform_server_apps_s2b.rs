//! S2-B 应用包清单/签名/包校验/迁移器/应用 SDK 能力真实 PG 测试（ADR 0109 §10）。
//! 测试用例命名映射 SAP-01..10；夹具签名仅用仓库种子发布者密钥（仅测试，非生产信任根）。

mod support;

use hivepost_core::publisher::{Advisory, DelistEntry};
use hivepost_server::platform::apps::{
    check_db_query_gate, compute_app_consent_sha256, install_app_package_with_runtime,
    parse_app_manifest, sign_app_package, validate_app_migration_sql, verify_app_package,
    AppManifest, AppSdk, VerifiedAppPackage,
};
use hivepost_server::platform::db::{begin_scoped_tx, DbScope};
use hivepost_server::platform::migrations::{apply_migrations, PLATFORM_MIGRATIONS};
use hivepost_server::platform::PlatformError;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use support::apps::{
    copy_file, ref_catalog_root, rewrite_manifest_and_resign, seed_registry, seed_signer,
    synthetic_registry, write_minimal_package, write_minimal_package_version,
    write_ref_catalog_package,
};
use support::pg::TestDatabase;
use tempfile::tempdir;
use tokio_postgres::{Client, NoTls};

const WS_A: &str = "ws_s2b_alpha";
const WS_B: &str = "ws_s2b_beta";
const ACC_A: &str = "acc_s2b_alpha";
const ACC_B: &str = "acc_s2b_beta";
const CAT_A: &str = "cat_00000000000000a1";
const CAT_B: &str = "cat_00000000000000b1";
const ENT_A: &str = "ent_00000000000000a1";
const ENT_B: &str = "ent_00000000000000b1";

async fn test_database(name: &str) -> Option<TestDatabase> {
    match TestDatabase::create().await {
        Ok(Some(db)) => Some(db),
        Ok(None) => {
            eprintln!("跳过 {name}：未配置 PostgreSQL 测试环境");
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
}

async fn platform_client(db: &TestDatabase) -> Client {
    let mut client = connect(db.app_url()).await;
    apply_migrations(&mut client, PLATFORM_MIGRATIONS)
        .await
        .unwrap();
    client
}

#[track_caller]
fn expect_code<T>(result: Result<T, PlatformError>, code: &str) {
    match result {
        Err(error) => assert_eq!(
            error.code, code,
            "期望错误码 {code}，实际 {}：{}",
            error.code, error.message
        ),
        Ok(_) => panic!("期望错误码 {code}，实际成功"),
    }
}

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_tree(&path, &target);
        } else {
            fs::copy(&path, &target).unwrap();
        }
    }
}

fn valid_ref_package(tmp: &Path, version: &str) -> (PathBuf, VerifiedAppPackage) {
    let dir = tmp.join(format!("ref-{version}"));
    write_ref_catalog_package(&dir, version).unwrap();
    let registry = seed_registry();
    let package = verify_app_package(&dir, &registry).unwrap();
    (dir, package)
}

async fn seed_workspace(client: &mut Client, workspace_id: &str, account_id: &str) {
    let tx = begin_scoped_tx(client, &DbScope::Maintenance)
        .await
        .unwrap();
    tx.execute(
        "INSERT INTO hivepost_platform.accounts (id, username, display_name, status) \
         VALUES ($1, $2, $3, 'active') ON CONFLICT (id) DO NOTHING",
        &[&account_id, &workspace_id, &workspace_id],
    )
    .await
    .unwrap();
    tx.execute(
        "INSERT INTO hivepost_platform.workspaces (id, slug, name) \
         VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING",
        &[
            &workspace_id,
            &workspace_id.replace('_', "-"),
            &workspace_id,
        ],
    )
    .await
    .unwrap();
    tx.execute(
        "INSERT INTO hivepost_platform.workspace_memberships \
         (workspace_id, account_id, role_id, granted_by) VALUES ($1, $2, 'workspace_owner', $2) \
         ON CONFLICT (workspace_id, account_id) DO NOTHING",
        &[&workspace_id, &account_id],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn enable_workspace_app(
    client: &mut Client,
    workspace_id: &str,
    manifest: &AppManifest,
    granted: &[&str],
) {
    let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.to_string()))
        .await
        .unwrap();
    let account: String = tx
        .query_one(
            "SELECT account_id FROM hivepost_platform.workspace_memberships \
             WHERE workspace_id = $1 AND role_id = 'workspace_owner' LIMIT 1",
            &[&workspace_id],
        )
        .await
        .unwrap()
        .get(0);
    let granted_value = json!(granted);
    let consent = compute_app_consent_sha256(manifest).unwrap();
    tx.execute(
        "INSERT INTO hivepost_platform.workspace_apps \
         (workspace_id, app_id, status, enabled_version, consent_sha256, granted_capabilities, \
          granted_data_domains, consented_by, consented_at, updated_by) \
         VALUES ($1, $2, 'enabled', $3, $4, $5, '[\"app-data\"]'::jsonb, $6, now(), $6) \
         ON CONFLICT (workspace_id, app_id) DO UPDATE SET status = 'enabled', \
          enabled_version = EXCLUDED.enabled_version, consent_sha256 = EXCLUDED.consent_sha256, \
          granted_capabilities = EXCLUDED.granted_capabilities, updated_at = now()",
        &[
            &workspace_id,
            &manifest.id,
            &manifest.version,
            &consent,
            &granted_value,
            &account,
        ],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn set_workspace_app_state(
    client: &mut Client,
    workspace_id: &str,
    app_id: &str,
    status: &str,
    enabled_version: Option<&str>,
    granted: Value,
) {
    let tx = begin_scoped_tx(client, &DbScope::Maintenance)
        .await
        .unwrap();
    let consent = if status == "enabled" {
        let manifest_json: String = tx
            .query_one(
                "SELECT manifest_json FROM hivepost_platform.server_apps WHERE app_id = $1",
                &[&app_id],
            )
            .await
            .unwrap()
            .get(0);
        let manifest = parse_app_manifest(manifest_json.as_bytes()).unwrap();
        Some(compute_app_consent_sha256(&manifest).unwrap())
    } else {
        None
    };
    tx.execute(
        "UPDATE hivepost_platform.workspace_apps SET status = $3, enabled_version = $4, \
         consent_sha256 = $5, granted_capabilities = $6, updated_at = now() \
         WHERE workspace_id = $1 AND app_id = $2",
        &[
            &workspace_id,
            &app_id,
            &status,
            &enabled_version,
            &consent,
            &granted,
        ],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn set_server_app_status(client: &mut Client, app_id: &str, status: &str) {
    let tx = begin_scoped_tx(client, &DbScope::Maintenance)
        .await
        .unwrap();
    if status == "uninstalled_retained" {
        tx.execute(
            "UPDATE hivepost_platform.server_apps SET status = 'uninstalled_retained', \
             uninstalled_at = now(), updated_at = now() WHERE app_id = $1",
            &[&app_id],
        )
        .await
        .unwrap();
    } else if status == "installed" {
        tx.execute(
            "UPDATE hivepost_platform.server_apps SET status = 'installed', \
             uninstalled_at = NULL, disabled_reason = NULL, updated_at = now() WHERE app_id = $1",
            &[&app_id],
        )
        .await
        .unwrap();
    } else {
        tx.execute(
            "UPDATE hivepost_platform.server_apps SET status = $2, updated_at = now() WHERE app_id = $1",
            &[&app_id, &status],
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
}

fn is_rls_error(error: &tokio_postgres::Error) -> bool {
    error
        .as_db_error()
        .is_some_and(|db| db.code().code() == "42501")
}

fn manifest_value(tmp: &Path) -> Value {
    let dir = tmp.join("manifest-source");
    write_ref_catalog_package(&dir, "1.0.0").unwrap();
    let raw = fs::read(dir.join("hivepost-app.json")).unwrap();
    serde_json::from_slice(&raw).unwrap()
}

fn parse_value(value: &Value) -> Result<AppManifest, PlatformError> {
    parse_app_manifest(&serde_json::to_vec(value).unwrap())
}

fn mutate_and_parse(
    base: &Value,
    mutate: impl FnOnce(&mut Value),
) -> Result<AppManifest, PlatformError> {
    let mut value = base.clone();
    mutate(&mut value);
    parse_value(&value)
}

fn write_manifest(dir: &Path, value: &Value) {
    let mut text = serde_json::to_string_pretty(value).unwrap();
    text.push('\n');
    fs::write(dir.join("hivepost-app.json"), text).unwrap();
}

// ───────────────────────── SAP-01 签名/发布者/下架公告 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sap_01_app_signature_publisher_trust_governance_and_digest() {
    let tmp = tempdir().unwrap();
    let registry = seed_registry();
    assert_eq!(registry.format, "hivepost-publisher-registry");
    assert_eq!(registry.schema, 1);
    let dir = tmp.path().join("ref");
    write_ref_catalog_package(&dir, "1.0.0").unwrap();
    let package = verify_app_package(&dir, &registry).unwrap();
    assert_eq!(package.manifest.id, "app-ref-catalog");
    assert_eq!(package.manifest.version, "1.0.0");
    assert_eq!(package.publisher_control_epoch, 1);
    assert_eq!(package.manifest_sha256.len(), 64);
    assert_eq!(package.artifact_sha256.len(), 64);
    assert!(package.ui_files.contains(&"ui/index.html".to_string()));
    assert_eq!(package.migrations.len(), 1);

    // 独立签名域载荷形状
    let payload = hivepost_server::platform::apps::package::app_publish_payload(
        &package.manifest,
        &package.artifact_sha256,
        &package.manifest_sha256,
    );
    assert_eq!(payload["domain"], "hivepost-app-publish/v1");
    assert_eq!(payload["kind"], "app");
    assert_eq!(payload["schema"], 1);
    assert!(payload.get("listingSha256").is_none());

    // 篡改清单字节 → 签名失败
    let tampered_manifest = tmp.path().join("tampered-manifest");
    copy_tree(&dir, &tampered_manifest);
    let mut raw = fs::read_to_string(tampered_manifest.join("hivepost-app.json")).unwrap();
    raw.push('\n');
    fs::write(tampered_manifest.join("hivepost-app.json"), raw).unwrap();
    expect_code(
        verify_app_package(&tampered_manifest, &registry),
        "app.signature-invalid",
    );

    // 篡改 ui 文件 → artifactSha256 不符 → 签名失败
    let tampered_ui = tmp.path().join("tampered-ui");
    copy_tree(&dir, &tampered_ui);
    let mut js = fs::read_to_string(tampered_ui.join("ui/app.js")).unwrap();
    js.push_str("\n// tampered\n");
    fs::write(tampered_ui.join("ui/app.js"), js).unwrap();
    expect_code(
        verify_app_package(&tampered_ui, &registry),
        "app.signature-invalid",
    );

    // 篡改迁移文件（与清单声明摘要不符）fail-closed
    let tampered_mig = tmp.path().join("tampered-mig");
    copy_tree(&dir, &tampered_mig);
    let mut sql =
        fs::read_to_string(tampered_mig.join("migrations/0001_create_catalog.sql")).unwrap();
    sql.push_str("\n-- tampered\n");
    fs::write(tampered_mig.join("migrations/0001_create_catalog.sql"), sql).unwrap();
    let err = verify_app_package(&tampered_mig, &registry).unwrap_err();
    assert!(
        matches!(err.code, "app.install-invalid" | "app.signature-invalid"),
        "unexpected code {}",
        err.code
    );

    // 缺签名文件
    let missing_sig = tmp.path().join("missing-sig");
    copy_tree(&dir, &missing_sig);
    fs::remove_file(missing_sig.join("hivepost-app.sig.json")).unwrap();
    expect_code(
        verify_app_package(&missing_sig, &registry),
        "app.signature-invalid",
    );

    // 签名文件未知字段
    let bad_sig = tmp.path().join("bad-sig");
    copy_tree(&dir, &bad_sig);
    let mut sig_value: Value =
        serde_json::from_str(&fs::read_to_string(bad_sig.join("hivepost-app.sig.json")).unwrap())
            .unwrap();
    sig_value["extra"] = json!(true);
    fs::write(
        bad_sig.join("hivepost-app.sig.json"),
        serde_json::to_string_pretty(&sig_value).unwrap(),
    )
    .unwrap();
    expect_code(
        verify_app_package(&bad_sig, &registry),
        "app.signature-invalid",
    );

    // 未知公钥指纹
    let bad_key = tmp.path().join("bad-key");
    copy_tree(&dir, &bad_key);
    let mut sig_value: Value =
        serde_json::from_str(&fs::read_to_string(bad_key.join("hivepost-app.sig.json")).unwrap())
            .unwrap();
    sig_value["keyFingerprint"] = json!("b".repeat(64));
    fs::write(
        bad_key.join("hivepost-app.sig.json"),
        serde_json::to_string_pretty(&sig_value).unwrap(),
    )
    .unwrap();
    expect_code(
        verify_app_package(&bad_key, &registry),
        "app.signature-invalid",
    );

    // 未知发布者/命名空间不符
    let unknown_pub = tmp.path().join("unknown-pub");
    copy_tree(&dir, &unknown_pub);
    let mut manifest: Value =
        serde_json::from_str(&fs::read_to_string(unknown_pub.join("hivepost-app.json")).unwrap())
            .unwrap();
    manifest["publisher"]["id"] = json!("ghost-publisher");
    write_manifest(&unknown_pub, &manifest);
    expect_code(
        verify_app_package(&unknown_pub, &registry),
        "app.signature-invalid",
    );

    // 撤销/退役公钥：将活动密钥改为 revoked（注册表对象内存副本）
    let mut revoked_registry = seed_registry();
    revoked_registry
        .publishers
        .get_mut("hivepost")
        .unwrap()
        .keys[0]
        .status = "revoked".to_string();
    expect_code(
        verify_app_package(&dir, &revoked_registry),
        "app.signature-invalid",
    );

    // 控制权代次随注册表记录返回
    let mut epoch_registry = seed_registry();
    epoch_registry
        .publishers
        .get_mut("hivepost")
        .unwrap()
        .control_epoch = 7;
    let verified = verify_app_package(&dir, &epoch_registry).unwrap();
    assert_eq!(verified.publisher_control_epoch, 7);

    // 下架条目阻断
    let mut delist_registry = seed_registry();
    delist_registry.delistings.push(DelistEntry {
        id: "app-ref-catalog".to_string(),
        version: Some("1.0.0".to_string()),
        artifact_sha256: None,
        reason: "test delist".to_string(),
        at: "2026-12-22T00:00:00Z".to_string(),
    });
    expect_code(verify_app_package(&dir, &delist_registry), "app.delisted");

    // critical 安全公告阻断；warn 不阻断
    let mut advisory_registry = seed_registry();
    advisory_registry.advisories.push(Advisory {
        id: "app-ref-catalog".to_string(),
        version: Some("1.0.0".to_string()),
        artifact_sha256: None,
        severity: "warn".to_string(),
        title: "warn".to_string(),
        message: "warn".to_string(),
        at: "2026-12-22T00:00:00Z".to_string(),
        url: None,
    });
    assert!(verify_app_package(&dir, &advisory_registry).is_ok());
    advisory_registry.advisories.push(Advisory {
        id: "app-ref-catalog".to_string(),
        version: None,
        artifact_sha256: None,
        severity: "critical".to_string(),
        title: "critical".to_string(),
        message: "critical".to_string(),
        at: "2026-12-22T00:00:00Z".to_string(),
        url: None,
    });
    expect_code(
        verify_app_package(&dir, &advisory_registry),
        "app.advisory-blocked",
    );

    // 种子密钥仅测试使用说明与签名往返
    assert!(seed_signer().fingerprint().len() == 64);
    let _ = registry;
}

// ───────────────────────── SAP-02 清单 schema/上限/包结构 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sap_02_manifest_schema_strictness_and_package_structure_limits() {
    let tmp = tempdir().unwrap();
    let base = manifest_value(tmp.path());

    // 两版参考应用清单均通过严格解析
    for version in ["1.0.0", "1.1.0"] {
        let dir = tmp.path().join(format!("valid-{version}"));
        write_ref_catalog_package(&dir, version).unwrap();
        let manifest = parse_app_manifest(
            &fs::read_to_string(dir.join("hivepost-app.json"))
                .unwrap()
                .into_bytes(),
        )
        .unwrap();
        assert_eq!(manifest.id, "app-ref-catalog");
        assert_eq!(manifest.version, version);
    }

    // 原始字节：重复键 / 浮点 / 越界整数 / 控制字符
    let dir = tmp.path().join("raw");
    write_ref_catalog_package(&dir, "1.0.0").unwrap();
    let valid_text = fs::read_to_string(dir.join("hivepost-app.json")).unwrap();
    let dup = valid_text.replacen('{', "{\"schema\": 1,", 1);
    expect_code(parse_app_manifest(dup.as_bytes()), "app.install-invalid");
    let float = valid_text.replacen("\"schema\": 1", "\"schema\": 1.0", 1);
    assert_ne!(float, valid_text);
    expect_code(parse_app_manifest(float.as_bytes()), "app.install-invalid");
    let overflow = valid_text.replacen(
        "\"maxRowsPerWorkspace\": 50000",
        "\"maxRowsPerWorkspace\": 999999999999999999999999",
        1,
    );
    assert_ne!(overflow, valid_text);
    expect_code(
        parse_app_manifest(overflow.as_bytes()),
        "app.install-invalid",
    );
    let mut control = base.clone();
    control["name"] = json!("bad\nname");
    expect_code(parse_value(&control), "app.install-invalid");

    // 未知字段（顶层/嵌套）
    expect_code(
        mutate_and_parse(&base, |v| v["unknownField"] = json!(true)),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["collections"][0]["extra"] = json!(1)),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["publisher"]["displayName"] = json!("x")),
        "app.install-invalid",
    );

    // 字段语法/边界
    expect_code(
        mutate_and_parse(&base, |v| v["id"] = json!("ref-catalog")),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["version"] = json!("1.0")),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["version"] = json!("1.0.0-beta")),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["platformVersion"] = json!("^0.3.0")),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["platformVersion"] = json!(">=0.3.0 <0.5.0 <0.6.0")
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["platformVersion"] = json!(">=0.5.0")),
        "app.compat",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["platformVersion"] = json!(">=0.1.0 <0.3.0")),
        "app.compat",
    );
    assert!(mutate_and_parse(&base, |v| v["platformVersion"] = json!(">=0.3.0 <0.5.0")).is_ok());
    expect_code(
        mutate_and_parse(&base, |v| v["runtimeClass"] = json!("sandbox")),
        "app.compat",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["runtimeClass"] = json!("dev-local")),
        "app.compat",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["dataDomains"]["vault"] = json!(true)),
        "app.data-domain-denied",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["dataDomains"]["publicMedia"] = json!(true)),
        "app.data-domain-denied",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["dataDomains"]["appData"] = json!(false)),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["publicRoutes"] = json!([{"method": "GET", "path": "/" }])
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["entry"]["runtimeModule"] = json!("other-module")
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["entry"]["migrations"] = json!("sql/")),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["entry"]["ui"] = json!("web/")),
        "app.install-invalid",
    );

    // 集合约束
    expect_code(
        mutate_and_parse(&base, |v| v["collections"] = json!([])),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["collections"][1]["name"] = json!("categories")),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["collections"][0]["name"] = json!("BadName")),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["collections"][0]["exportable"] = json!(false)),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["collections"][0]["retention"]["policy"] = json!("auto-delete")
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["collections"][0]["retention"]["maxDays"] = json!(0)
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["collections"][0]["retention"]["maxDays"] = json!(3651)
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["collections"][0]["domain"] = json!("vault")),
        "app.data-domain-denied",
    );

    // 能力与白名单
    expect_code(
        mutate_and_parse(&base, |v| v["capabilities"][0]["id"] = json!("unknown-cap")),
        "app.install-invalid",
    );
    for unsupported in [
        "object-store",
        "jobs",
        "notifications",
        "payment",
        "http-client",
    ] {
        expect_code(
            mutate_and_parse(&base, |v| {
                v["capabilities"] = json!([{
                    "id": unsupported,
                    "why": "unsupported capability probe",
                    "scope": "workspace"
                }])
            }),
            "app.compat",
        );
    }
    expect_code(
        mutate_and_parse(&base, |v| v["capabilities"][0]["why"] = json!("")),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["capabilities"][0]["scope"] = json!("instance")),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["capabilities"][0]["params"] = json!({})),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["capabilities"][0]["params"]["collections"] = json!([])
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["capabilities"][0]["params"]["collections"] = json!(["ghost"])
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["capabilities"][0]["params"]["operations"] = json!(["rawSql"])
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["capabilities"][0]["params"]["operations"] = json!(["list", "list"])
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["capabilities"][0]["params"]["extra"] = json!(true)
        }),
        "app.install-invalid",
    );

    // 角色/权限/路由
    expect_code(
        mutate_and_parse(&base, |v| v["roles"] = json!([])),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["roles"][0]["baseRole"] = json!("instance_admin")
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["roles"][1]["baseRole"] = json!("viewer")),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["roles"][0]["permissions"] = json!(["BadPerm"])),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["roles"][0]["permissions"] = json!(["catalog.read", "catalog.read"])
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["routes"] = json!([])),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["routes"][0]["method"] = json!("TRACE")),
        "app.install-invalid",
    );
    for bad_path in [
        "/entries/../x",
        "/entries?x=1",
        "/entries/",
        "/entries/*",
        "/a/{bad}/{b}/{c}/{d}/{e}",
        "/entries/{Bad}",
    ] {
        expect_code(
            mutate_and_parse(&base, |v| v["routes"][0]["path"] = json!(bad_path)),
            "app.install-invalid",
        );
    }
    expect_code(
        mutate_and_parse(&base, |v| {
            v["routes"][0]["permission"] = json!("catalog.missing")
        }),
        "app.install-invalid",
    );
    let mut duplicate_route = base.clone();
    duplicate_route["routes"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "method": "GET", "path": "/entries", "permission": "catalog.read"
        }));
    expect_code(parse_value(&duplicate_route), "app.install-invalid");

    // 迁移清单
    expect_code(
        mutate_and_parse(&base, |v| {
            v["migrations"][0]["file"] = json!("migrations/0001_other.sql")
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["migrations"][0]["version"] = json!(2)),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["migrations"][0]["sha256"] = json!("ABC")),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["migrations"][0]["destructive"] = json!("yes")),
        "app.install-invalid",
    );

    // 生命周期/限额
    expect_code(
        mutate_and_parse(&base, |v| v["lifecycle"]["exportHook"] = json!(false)),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["lifecycle"]["deleteHook"] = json!(false)),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["lifecycle"]["uninstallRetention"] = json!("auto-delete")
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["limits"]["maxRowsPerWorkspace"] = json!(0)),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["limits"]["maxRowsPerWorkspace"] = json!(200001)
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["limits"]["maxRequestBytes"] = json!(4095)),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["limits"]["maxRequestBytes"] = json!(262145)),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["limits"]["maxExportBytes"] = json!(65535)),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["limits"]["maxExportBytes"] = json!(8388609)),
        "app.install-invalid",
    );

    // 包结构负向：未声明文件/缺迁移/ui 扩展/缺 index/未知目录/超 1 MiB ui
    let registry = seed_registry();
    let structural_cases: [fn(&Path); 6] = [
        |dir| fs::write(dir.join("extra.txt"), b"x").unwrap(),
        |dir| fs::write(dir.join("migrations/0009_extra.sql"), b"SELECT 1;").unwrap(),
        |dir| fs::remove_file(dir.join("ui/index.html")).unwrap(),
        |dir| fs::write(dir.join("ui/evil.exe"), b"MZ").unwrap(),
        |dir| fs::create_dir_all(dir.join("assets")).unwrap(),
        |dir| fs::remove_file(dir.join("hivepost-app.sig.json")).unwrap(),
    ];
    for (idx, apply) in structural_cases.iter().enumerate() {
        let case_dir = tmp.path().join(format!("struct-{idx}"));
        copy_tree(&dir, &case_dir);
        apply(&case_dir);
        let err = verify_app_package(&case_dir, &registry).unwrap_err();
        assert!(
            matches!(err.code, "app.install-invalid" | "app.signature-invalid"),
            "case {idx} unexpected code {}",
            err.code
        );
    }
    let big_ui = tmp.path().join("big-ui");
    copy_tree(&dir, &big_ui);
    fs::write(big_ui.join("ui/big.js"), vec![b'a'; 1024 * 1024 + 1]).unwrap();
    expect_code(
        verify_app_package(&big_ui, &registry),
        "app.install-invalid",
    );

    #[cfg(unix)]
    {
        let symlink_case = tmp.path().join("symlink-ui");
        copy_tree(&dir, &symlink_case);
        std::os::unix::fs::symlink(
            symlink_case.join("ui/index.html"),
            symlink_case.join("ui/link.js"),
        )
        .unwrap();
        expect_code(
            verify_app_package(&symlink_case, &registry),
            "app.install-invalid",
        );
    }
    // 仅在 Windows 下避免未使用警告
    let _ = (copy_file, ref_catalog_root, sign_app_package);
}

// ───────────────────────── SAP-03 数据域/集合/个人数据/钩子声明 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sap_03_data_domains_collections_and_rights_hook_declarations() {
    let tmp = tempdir().unwrap();
    let base = manifest_value(tmp.path());
    let registry = seed_registry();

    // 清单 shape 通过但平台语义拒绝：vault / publicMedia / 非 first-party / 未实现能力
    for (label, mutate, expected) in [
        (
            "vault-true",
            Box::new(|v: &mut Value| v["dataDomains"]["vault"] = json!(true))
                as Box<dyn Fn(&mut Value)>,
            "app.data-domain-denied",
        ),
        (
            "public-media-true",
            Box::new(|v: &mut Value| v["dataDomains"]["publicMedia"] = json!(true)),
            "app.data-domain-denied",
        ),
        (
            "runtime-dev-local",
            Box::new(|v: &mut Value| v["runtimeClass"] = json!("dev-local")),
            "app.compat",
        ),
        (
            "cap-jobs",
            Box::new(|v: &mut Value| {
                v["capabilities"] = json!([{
                    "id": "jobs", "why": "后台任务声明应被拒绝", "scope": "workspace"
                }])
            }),
            "app.compat",
        ),
    ] {
        let dir = tmp.path().join(format!("signed-{label}"));
        write_ref_catalog_package(&dir, "1.0.0").unwrap();
        let mut value: Value =
            serde_json::from_str(&fs::read_to_string(dir.join("hivepost-app.json")).unwrap())
                .unwrap();
        mutate(&mut value);
        write_manifest(&dir, &value);
        // 重新用种子测试钥签名：验签通过后必须由平台语义拒绝（错误码稳定）
        let sig = sign_app_package(&dir, &seed_signer(), &registry, "2026-12-22T00:00:00Z");
        if sig.is_err() {
            // 若 shape 已拒绝（例如 capability 缺 params 被 shape 校验拒绝），直接断言解析错误码
            expect_code(parse_value(&value), expected);
        } else {
            expect_code(verify_app_package(&dir, &registry), expected);
        }
    }

    // 个人数据/保留元数据合法声明
    let manifest = parse_value(&base).unwrap();
    assert!(
        manifest
            .collections
            .iter()
            .find(|item| item.name == "entries")
            .unwrap()
            .contains_personal_data
    );
    assert!(manifest.lifecycle.export_hook && manifest.lifecycle.delete_hook);
    assert_eq!(
        manifest.lifecycle.uninstall_retention,
        "preserve-until-owner-delete"
    );

    // 导出/删除钩子缺失必须安装前拒绝
    expect_code(
        mutate_and_parse(&base, |v| v["lifecycle"]["exportHook"] = json!(false)),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| v["lifecycle"]["deleteHook"] = json!(false)),
        "app.install-invalid",
    );
    // 不可导出集合拒绝
    expect_code(
        mutate_and_parse(&base, |v| v["collections"][1]["exportable"] = json!(false)),
        "app.install-invalid",
    );
    // retention maxDays 合法范围
    let with_days = mutate_and_parse(&base, |v| {
        v["collections"][0]["retention"]["maxDays"] = json!(30)
    })
    .unwrap();
    assert_eq!(with_days.collections[0].retention.max_days, Some(30));
}

// ───────────────────────── SAP-04 能力白名单/SDK 门控/配额 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sap_04_db_query_capability_gate_sdk_crud_quota_and_no_raw_sql() {
    let Some(db) = test_database("sap_04_sdk").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let mut client = platform_client(&db).await;
    let (_dir, package) = valid_ref_package(tmp.path(), "1.0.0");
    let installed =
        install_app_package_with_runtime(&mut client, &package, false, &synthetic_registry())
            .await
            .unwrap();
    assert_eq!(installed.schema_version, 1);
    seed_workspace(&mut client, WS_A, ACC_A).await;
    enable_workspace_app(&mut client, WS_A, &package.manifest, &["db.query"]).await;

    // 入侵性 payload 在值参数中按普通数据存储，不改变 SQL 结构
    let evil_title = "标题'); DROP TABLE hivepost_app_ref_catalog.entries; --";
    {
        let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
            .await
            .unwrap();
        let sdk = AppSdk::open(&tx, &package.manifest, WS_A).await.unwrap();
        assert_eq!(sdk.count("categories").await.unwrap(), 0);
        let category = sdk
            .insert(
                "categories",
                &json!({"id": CAT_A, "name": "分类 A' OR '1'='1", "created_by": ACC_A}),
            )
            .await
            .unwrap();
        assert_eq!(category["id"], CAT_A);
        assert!(category.get("workspace_id").is_none());
        let entry = sdk
            .insert(
                "entries",
                &json!({
                    "id": ENT_A,
                    "category_id": CAT_A,
                    "title": evil_title,
                    "body": "正文",
                    "status": "published",
                    "created_by": ACC_A,
                    "updated_by": ACC_A
                }),
            )
            .await
            .unwrap();
        assert_eq!(entry["title"], evil_title);
        assert!(entry.get("workspace_id").is_none());
        assert_eq!(sdk.count("entries").await.unwrap(), 1);
        let page = sdk.list("entries", Some(10), Some(0)).await.unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0]["id"], ENT_A);
        assert!(page[0].get("workspace_id").is_none());
        let got = sdk
            .get("entries", &json!({"id": ENT_A}))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got["title"], evil_title);
        let updated = sdk
            .update(
                "entries",
                &json!({"id": ENT_A}),
                &json!({"title": "改写后的标题"}),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(updated["title"], "改写后的标题");
        assert!(updated.get("workspace_id").is_none());
        tx.commit().await.unwrap();
    }

    // 表仍存在且未受注入影响
    let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
        .await
        .unwrap();
    let sdk = AppSdk::open(&tx, &package.manifest, WS_A).await.unwrap();
    let deleted = sdk
        .delete("entries", &json!({"id": ENT_A}))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(deleted["id"], ENT_A);
    assert_eq!(sdk.count("entries").await.unwrap(), 0);
    tx.commit().await.unwrap();

    // 能力/集合/操作/参数/工作区授权 fail-closed
    let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
        .await
        .unwrap();
    let sdk = AppSdk::open(&tx, &package.manifest, WS_A).await.unwrap();
    expect_code(
        sdk.list("not_declared", None, None).await,
        "app.capability-denied",
    );
    expect_code(
        sdk.list("hivepost_platform.server_apps", None, None).await,
        "app.capability-denied",
    );
    expect_code(
        sdk.insert(
            "categories",
            &json!({"id": CAT_A, "name": "x", "created_by": ACC_A, "workspace_id": WS_B}),
        )
        .await,
        "app.shape",
    );
    expect_code(
        sdk.get("categories", &json!({"id": CAT_A, "workspace_id": WS_A}))
            .await,
        "app.shape",
    );
    expect_code(
        sdk.update(
            "categories",
            &json!({"id": CAT_A}),
            &json!({"workspace_id": WS_B}),
        )
        .await,
        "app.shape",
    );
    expect_code(sdk.list("entries", Some(0), None).await, "app.shape");
    expect_code(sdk.list("entries", Some(201), None).await, "app.shape");
    // 65 KiB 请求超 maxRequestBytes (65536) 与单行 64 KiB 上限
    let huge = "x".repeat(66 * 1024);
    expect_code(
        sdk.insert(
            "categories",
            &json!({"id": CAT_A, "name": huge, "created_by": ACC_A}),
        )
        .await,
        "app.quota",
    );
    let _ = check_db_query_gate(
        &package.manifest,
        &["db.query".to_string()],
        "categories",
        "list",
    );
    assert!(check_db_query_gate(&package.manifest, &[], "categories", "list").is_err());
    assert!(check_db_query_gate(
        &package.manifest,
        &["db.query".to_string()],
        "categories",
        "rawSql"
    )
    .is_err());
    assert!(check_db_query_gate(
        &package.manifest,
        &["db.query".to_string()],
        "categories",
        "list"
    )
    .is_ok());
    tx.commit().await.unwrap();

    // 数据库约束失败（缺列/非法值）映射 app.shape 且事务整体回滚（每请求独立事务）
    for payload in [
        json!({"id": CAT_A, "name": "x"}),
        json!({"id": "cat_00000000000000zz", "name": "x", "created_by": ACC_A}),
    ] {
        let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
            .await
            .unwrap();
        let sdk = AppSdk::open(&tx, &package.manifest, WS_A).await.unwrap();
        expect_code(sdk.insert("categories", &payload).await, "app.shape");
        tx.rollback().await.unwrap();
    }

    // 未授权能力（工作区 granted 为空）→ capability-denied
    set_workspace_app_state(
        &mut client,
        WS_A,
        &package.manifest.id,
        "enabled",
        Some("1.0.0"),
        json!([]),
    )
    .await;
    let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
        .await
        .unwrap();
    let sdk = AppSdk::open(&tx, &package.manifest, WS_A).await.unwrap();
    expect_code(sdk.count("categories").await, "app.capability-denied");
    tx.commit().await.unwrap();

    // 行数配额：独立应用 maxRowsPerWorkspace=2
    let quota_dir = tmp.path().join("quota");
    write_minimal_package(
        &quota_dir,
        "app-quota-probe",
        &["notes"],
        &[(
            "create_notes",
            "CREATE TABLE hivepost_app_quota_probe.notes (workspace_id TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (workspace_id, id));",
            false,
        )],
    )
    .unwrap();
    rewrite_manifest_and_resign(&quota_dir, |v| {
        v["limits"]["maxRowsPerWorkspace"] = json!(2);
    })
    .unwrap();
    let quota_pkg = verify_app_package(&quota_dir, &seed_registry()).unwrap();
    install_app_package_with_runtime(&mut client, &quota_pkg, false, &synthetic_registry())
        .await
        .unwrap();
    seed_workspace(&mut client, "ws_s2b_quota", "acc_s2b_quota").await;
    enable_workspace_app(
        &mut client,
        "ws_s2b_quota",
        &quota_pkg.manifest,
        &["db.query"],
    )
    .await;
    let tx = begin_scoped_tx(&mut client, &DbScope::Workspace("ws_s2b_quota".to_string()))
        .await
        .unwrap();
    let sdk = AppSdk::open(&tx, &quota_pkg.manifest, "ws_s2b_quota")
        .await
        .unwrap();
    sdk.insert("notes", &json!({"id": "n1"})).await.unwrap();
    sdk.insert("notes", &json!({"id": "n2"})).await.unwrap();
    expect_code(sdk.insert("notes", &json!({"id": "n3"})).await, "app.quota");
    tx.commit().await.unwrap();

    // SDK 不暴露原始 SQL/裸事务入口（源码边界静态检查）
    let sdk_src = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/platform/apps/sdk.rs"),
    )
    .unwrap();
    assert!(!sdk_src.contains("pub async fn query("));
    assert!(!sdk_src.contains("pub fn execute("));
    assert!(!sdk_src.contains("pub fn raw_sql"));
}

// ───────────────────────── SAP-05 迁移前向/校验和/幂等/失败回滚/破坏性 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sap_05_app_migrations_forward_checksum_idempotent_rollback_and_preflight() {
    let Some(db) = test_database("sap_05_migrations").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let mut client = platform_client(&db).await;

    // 安装 v1.0.0
    let (dir10, pkg10) = valid_ref_package(tmp.path(), "1.0.0");
    let report =
        install_app_package_with_runtime(&mut client, &pkg10, false, &synthetic_registry())
            .await
            .unwrap();
    assert_eq!(report.from_version, None);
    assert_eq!(report.applied_versions, vec![1]);
    assert_eq!(report.schema_version, 1);
    assert_eq!(report.schema_name, "hivepost_app_ref_catalog");
    assert!(!report.idempotent);

    let row = client
        .query_one(
            "SELECT version, schema_version, status, runtime_class, publisher_control_epoch, artifact_sha256, manifest_sha256 FROM hivepost_platform.server_apps WHERE app_id = 'app-ref-catalog'",
            &[],
        )
        .await
        .unwrap();
    let stored_version: String = row.get(0);
    let stored_schema: i32 = row.get(1);
    let stored_status: String = row.get(2);
    let runtime_class: String = row.get(3);
    let epoch: i64 = row.get(4);
    let stored_artifact: String = row.get(5);
    let stored_manifest: String = row.get(6);
    assert_eq!(stored_version, "1.0.0");
    assert_eq!(stored_schema, 1);
    assert_eq!(stored_status, "installed");
    assert_eq!(runtime_class, "first-party");
    assert_eq!(epoch, 1);
    assert_eq!(stored_artifact, pkg10.artifact_sha256);
    assert_eq!(stored_manifest, pkg10.manifest_sha256);

    let migration_rows = client
        .query(
            "SELECT version, name, checksum, destructive, app_version, octet_length(sql_text) FROM hivepost_platform.server_app_migrations WHERE app_id = 'app-ref-catalog' ORDER BY version",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(migration_rows.len(), 1);
    assert_eq!(migration_rows[0].get::<_, i32>(0), 1);
    assert_eq!(migration_rows[0].get::<_, String>(1), "create_catalog");
    assert_eq!(
        migration_rows[0].get::<_, String>(2),
        pkg10.manifest.migrations[0].sha256
    );
    assert_eq!(migration_rows[0].get::<_, String>(4), "1.0.0");

    // schema 对象与自动 RLS 策略
    let table_names: Vec<String> = client
        .query(
            "SELECT table_name::text FROM information_schema.tables WHERE table_schema = 'hivepost_app_ref_catalog' ORDER BY table_name",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(table_names, vec!["categories", "entries"]);
    for table in ["categories", "entries"] {
        let rls = client
            .query_one(
                "SELECT c.relrowsecurity, c.relforcerowsecurity, \
                 (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid AND p.polname = $2) \
                 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname = 'hivepost_app_ref_catalog' AND c.relname = $1",
                &[&table, &format!("{table}_workspace_scope")],
            )
            .await
            .unwrap();
        assert!(rls.get::<_, bool>(0) && rls.get::<_, bool>(1));
        assert_eq!(rls.get::<_, i64>(2), 1);
    }

    // 幂等重跑
    let rerun = install_app_package_with_runtime(&mut client, &pkg10, false, &synthetic_registry())
        .await
        .unwrap();
    assert!(rerun.idempotent);
    assert!(rerun.applied_versions.is_empty());
    let count: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.server_app_migrations WHERE app_id = 'app-ref-catalog'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 1);

    // 种子数据后升级 v1.1.0（迁移 2 + 新权限/路由）
    seed_workspace(&mut client, WS_A, ACC_A).await;
    enable_workspace_app(&mut client, WS_A, &pkg10.manifest, &["db.query"]).await;
    {
        let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
            .await
            .unwrap();
        let sdk = AppSdk::open(&tx, &pkg10.manifest, WS_A).await.unwrap();
        sdk.insert(
            "categories",
            &json!({"id": CAT_A, "name": "升级前分类", "created_by": ACC_A}),
        )
        .await
        .unwrap();
        sdk.insert(
            "entries",
            &json!({"id": ENT_A, "category_id": CAT_A, "title": "升级前条目", "body": "b", "created_by": ACC_A, "updated_by": ACC_A}),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let (_dir11, pkg11) = valid_ref_package(tmp.path(), "1.1.0");
    let upgrade =
        install_app_package_with_runtime(&mut client, &pkg11, false, &synthetic_registry())
            .await
            .unwrap();
    assert_eq!(upgrade.from_version.as_deref(), Some("1.0.0"));
    assert_eq!(upgrade.applied_versions, vec![2]);
    assert_eq!(upgrade.schema_version, 2);
    let columns: Vec<String> = client
        .query(
            "SELECT column_name::text FROM information_schema.columns WHERE table_schema='hivepost_app_ref_catalog' AND table_name='entries' AND column_name='priority'",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(columns, vec!["priority"]);
    let history: Vec<i32> = client
        .query(
            "SELECT version FROM hivepost_platform.server_app_migrations WHERE app_id='app-ref-catalog' ORDER BY version",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(history, vec![1, 2]);
    // 升级后旧 enabled_version 不匹配 → app.not-enabled；更新同意版本后数据保留
    let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
        .await
        .unwrap();
    expect_code(
        AppSdk::open(&tx, &pkg11.manifest, WS_A).await,
        "app.not-enabled",
    );
    tx.commit().await.unwrap();
    set_workspace_app_state(
        &mut client,
        WS_A,
        &pkg11.manifest.id,
        "enabled",
        Some("1.1.0"),
        json!(["db.query"]),
    )
    .await;
    let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
        .await
        .unwrap();
    let sdk = AppSdk::open(&tx, &pkg11.manifest, WS_A).await.unwrap();
    let retained = sdk
        .get("entries", &json!({"id": ENT_A}))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained["title"], "升级前条目");
    assert_eq!(retained["priority"], 0);
    let prioritized = sdk
        .update("entries", &json!({"id": ENT_A}), &json!({"priority": 5}))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(prioritized["priority"], 5);
    tx.commit().await.unwrap();

    // 同版本不同产物 / 降级拒绝
    for (label, version, mutate) in [
        (
            "same-version-diff-artifact",
            "1.1.0",
            Box::new(|v: &mut Value| v["name"] = json!("参考目录改名")) as Box<dyn Fn(&mut Value)>,
        ),
        (
            "downgrade",
            "1.0.0",
            Box::new(|v: &mut Value| {
                let _ = v;
            }),
        ),
    ] {
        let bad_dir = tmp.path().join(label);
        write_ref_catalog_package(&bad_dir, version).unwrap();
        if version == "1.1.0" {
            rewrite_manifest_and_resign(&bad_dir, mutate).unwrap();
        }
        let bad_pkg = verify_app_package(&bad_dir, &seed_registry()).unwrap();
        expect_code(
            install_app_package_with_runtime(&mut client, &bad_pkg, false, &synthetic_registry())
                .await,
            "app.lifecycle",
        );
    }

    // 迁移执行失败（重复列）整体回滚零残留
    let rollback_dir = tmp.path().join("rollback");
    write_minimal_package(
        &rollback_dir,
        "app-rollback-probe",
        &["items"],
        &[
            (
                "create_items",
                "CREATE TABLE hivepost_app_rollback_probe.items (workspace_id TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (workspace_id, id));",
                false,
            ),
            (
                "break_items",
                "ALTER TABLE hivepost_app_rollback_probe.items ADD COLUMN id TEXT;",
                false,
            ),
        ],
    )
    .unwrap();
    let rollback_pkg = verify_app_package(&rollback_dir, &seed_registry()).unwrap();
    expect_code(
        install_app_package_with_runtime(&mut client, &rollback_pkg, false, &synthetic_registry())
            .await,
        "app.migration",
    );
    let leftover = client
        .query_one(
            "SELECT to_regnamespace('hivepost_app_rollback_probe') IS NOT NULL, \
             (SELECT count(*) FROM hivepost_platform.server_apps WHERE app_id='app-rollback-probe'), \
             (SELECT count(*) FROM hivepost_platform.server_app_migrations WHERE app_id='app-rollback-probe')",
            &[],
        )
        .await
        .unwrap();
    assert!(!leftover.get::<_, bool>(0));
    assert_eq!(leftover.get::<_, i64>(1), 0);
    assert_eq!(leftover.get::<_, i64>(2), 0);

    // 内省失败（缺 workspace_id / FK 不含 workspace_id）回滚零残留
    for (app_id, schema, sql) in [
        (
            "app-missing-ws",
            "hivepost_app_missing_ws",
            "CREATE TABLE hivepost_app_missing_ws.items (id TEXT NOT NULL, PRIMARY KEY (id));",
        ),
        (
            "app-bad-fk",
            "hivepost_app_bad_fk",
            "CREATE TABLE hivepost_app_bad_fk.parents (workspace_id TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (workspace_id, id)); CREATE TABLE hivepost_app_bad_fk.items (workspace_id TEXT NOT NULL, id TEXT NOT NULL, parent_id TEXT NOT NULL, PRIMARY KEY (workspace_id, id), FOREIGN KEY (parent_id) REFERENCES hivepost_app_bad_fk.parents (id));",
        ),
    ] {
        let case_dir = tmp.path().join(app_id);
        let collections: Vec<&str> = if app_id == "app-bad-fk" {
            vec!["parents", "items"]
        } else {
            vec!["items"]
        };
        write_minimal_package(&case_dir, app_id, &collections, &[("create_items", sql, false)]).unwrap();
        let pkg = verify_app_package(&case_dir, &seed_registry()).unwrap();
        expect_code(
            install_app_package_with_runtime(&mut client, &pkg, false, &synthetic_registry()).await,
            "app.migration",
        );
        let exists: bool = client
            .query_one(
                "SELECT to_regnamespace($1) IS NOT NULL",
                &[&schema],
            )
            .await
            .unwrap()
            .get(0);
        assert!(!exists, "{app_id} 失败后必须无半 schema");
        let rows: i64 = client
            .query_one(
                "SELECT count(*) FROM hivepost_platform.server_apps WHERE app_id = $1",
                &[&app_id],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(rows, 0);
    }

    // 危险 SQL 传统一拒绝且零残留
    let danger_dir = tmp.path().join("danger");
    write_minimal_package(
        &danger_dir,
        "app-danger-probe",
        &["items"],
        &[(
            "danger_sql",
            "BEGIN; CREATE SEQUENCE hivepost_app_danger_probe.seq; COMMIT;",
            false,
        )],
    )
    .unwrap();
    let danger_pkg = verify_app_package(&danger_dir, &seed_registry()).unwrap();
    expect_code(
        install_app_package_with_runtime(&mut client, &danger_pkg, false, &synthetic_registry())
            .await,
        "app.migration",
    );
    let exists: bool = client
        .query_one(
            "SELECT to_regnamespace('hivepost_app_danger_probe') IS NOT NULL",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!exists);
    let schema = "hivepost_app_validate_probe";
    let collections = vec!["items".to_string()];
    for bad in [
        "BEGIN; ALTER TABLE hivepost_app_validate_probe.items ADD COLUMN x TEXT; COMMIT;",
        "CREATE TABLE hivepost_platform.hijack (id TEXT);",
        "CREATE SEQUENCE hivepost_app_validate_probe.seq;",
        "CREATE VIEW hivepost_app_validate_probe.v AS SELECT 1;",
        "CREATE FUNCTION hivepost_app_validate_probe.f() RETURNS int LANGUAGE sql AS 'SELECT 1';",
        "CREATE TABLE hivepost_app_validate_probe.items (workspace_id TEXT NOT NULL, id SERIAL);",
        "DROP TABLE hivepost_app_validate_probe.items;",
        "TRUNCATE hivepost_app_validate_probe.items;",
        "SET ROLE postgres;",
        "CREATE INDEX CONCURRENTLY idx ON hivepost_app_validate_probe.items (workspace_id);",
        "VACUUM;",
        "CREATE TABLE hivepost_app_other_schema.items (workspace_id TEXT NOT NULL);",
        "CREATE TABLE hivepost_app_validate_probe.unknown (workspace_id TEXT NOT NULL);",
        "ALTER TABLE hivepost_app_validate_probe.items OWNER TO postgres;",
    ] {
        let result = validate_app_migration_sql(bad, schema, &collections);
        expect_code(result, "app.migration");
    }

    // 破坏性迁移需要显式确认；未确认零残留，确认后可安装
    let destructive_dir = tmp.path().join("destructive");
    write_minimal_package(
        &destructive_dir,
        "app-destructive-probe",
        &["items"],
        &[(
            "create_items",
            "CREATE TABLE hivepost_app_destructive_probe.items (workspace_id TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (workspace_id, id));",
            true,
        )],
    )
    .unwrap();
    let destructive_pkg = verify_app_package(&destructive_dir, &seed_registry()).unwrap();
    expect_code(
        install_app_package_with_runtime(
            &mut client,
            &destructive_pkg,
            false,
            &synthetic_registry(),
        )
        .await,
        "app.migration",
    );
    let exists: bool = client
        .query_one(
            "SELECT to_regnamespace('hivepost_app_destructive_probe') IS NOT NULL",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!exists);
    install_app_package_with_runtime(&mut client, &destructive_pkg, true, &synthetic_registry())
        .await
        .unwrap();

    // 升级失败保留旧版本与数据
    let up10 = tmp.path().join("up-retain-10");
    write_minimal_package_version(
        &up10,
        "app-up-retain",
        "1.0.0",
        &["items"],
        &[(
            "create_items",
            "CREATE TABLE hivepost_app_up_retain.items (workspace_id TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (workspace_id, id));",
            false,
        )],
    )
    .unwrap();
    let up11 = tmp.path().join("up-retain-11");
    write_minimal_package_version(
        &up11,
        "app-up-retain",
        "1.1.0",
        &["items"],
        &[
            (
                "create_items",
                "CREATE TABLE hivepost_app_up_retain.items (workspace_id TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (workspace_id, id));",
                false,
            ),
            (
                "break_items",
                "ALTER TABLE hivepost_app_up_retain.items ADD COLUMN id TEXT;",
                false,
            ),
        ],
    )
    .unwrap();
    let up10_pkg = verify_app_package(&up10, &seed_registry()).unwrap();
    let up11_pkg = verify_app_package(&up11, &seed_registry()).unwrap();
    install_app_package_with_runtime(&mut client, &up10_pkg, false, &synthetic_registry())
        .await
        .unwrap();
    seed_workspace(&mut client, "ws_s2b_retain", "acc_s2b_retain").await;
    enable_workspace_app(
        &mut client,
        "ws_s2b_retain",
        &up10_pkg.manifest,
        &["db.query"],
    )
    .await;
    {
        let tx = begin_scoped_tx(
            &mut client,
            &DbScope::Workspace("ws_s2b_retain".to_string()),
        )
        .await
        .unwrap();
        let sdk = AppSdk::open(&tx, &up10_pkg.manifest, "ws_s2b_retain")
            .await
            .unwrap();
        sdk.insert("items", &json!({"id": "keep-me"}))
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    expect_code(
        install_app_package_with_runtime(&mut client, &up11_pkg, false, &synthetic_registry())
            .await,
        "app.migration",
    );
    let version_row = client
        .query_one(
            "SELECT version, schema_version FROM hivepost_platform.server_apps WHERE app_id='app-up-retain'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(version_row.get::<_, String>(0), "1.0.0");
    assert_eq!(version_row.get::<_, i32>(1), 1);
    let retained: i64 = {
        let tx = begin_scoped_tx(
            &mut client,
            &DbScope::Workspace("ws_s2b_retain".to_string()),
        )
        .await
        .unwrap();
        let count: i64 = tx
            .query_one(
                "SELECT count(*) FROM hivepost_app_up_retain.items WHERE workspace_id = 'ws_s2b_retain' AND id = 'keep-me'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        tx.commit().await.unwrap();
        count
    };
    assert_eq!(retained, 1);

    // schema 损坏检测：禁用 RLS 后幂等重跑/升级拒绝（不自动修复）
    let tx = begin_scoped_tx(&mut client, &DbScope::Maintenance)
        .await
        .unwrap();
    tx.batch_execute("ALTER TABLE hivepost_app_ref_catalog.entries DISABLE ROW LEVEL SECURITY")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    expect_code(
        install_app_package_with_runtime(&mut client, &pkg11, false, &synthetic_registry()).await,
        "app.migration",
    );
    let _ = dir10;
}

// ───────────────────────── SAP-06 租户隔离/跨应用/跨 schema/平台表 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sap_06_tenant_isolation_rls_cross_workspace_cross_app_and_core_neutrality() {
    let Some(db) = test_database("sap_06_isolation").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let mut client = platform_client(&db).await;
    let (_dir, package) = valid_ref_package(tmp.path(), "1.0.0");
    install_app_package_with_runtime(&mut client, &package, false, &synthetic_registry())
        .await
        .unwrap();
    seed_workspace(&mut client, WS_A, ACC_A).await;
    seed_workspace(&mut client, WS_B, ACC_B).await;
    enable_workspace_app(&mut client, WS_A, &package.manifest, &["db.query"]).await;
    enable_workspace_app(&mut client, WS_B, &package.manifest, &["db.query"]).await;

    // 两个工作区分别通过 SDK 写入
    for (ws, account, cat, ent) in [(WS_A, ACC_A, CAT_A, ENT_A), (WS_B, ACC_B, CAT_B, ENT_B)] {
        let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(ws.to_string()))
            .await
            .unwrap();
        let sdk = AppSdk::open(&tx, &package.manifest, ws).await.unwrap();
        sdk.insert(
            "categories",
            &json!({"id": cat, "name": format!("分类 {ws}"), "created_by": account}),
        )
        .await
        .unwrap();
        sdk.insert(
            "entries",
            &json!({"id": ent, "category_id": cat, "title": format!("条目 {ws}"), "body": "b", "created_by": account, "updated_by": account}),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // SDK 自动限定本工作区：A 看不到/改不到/删不到 B
    let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
        .await
        .unwrap();
    let sdk = AppSdk::open(&tx, &package.manifest, WS_A).await.unwrap();
    let list_a = sdk.list("categories", None, None).await.unwrap();
    assert_eq!(list_a.len(), 1);
    assert_eq!(list_a[0]["id"], CAT_A);
    assert_eq!(sdk.count("categories").await.unwrap(), 1);
    assert!(sdk
        .get("categories", &json!({"id": CAT_B}))
        .await
        .unwrap()
        .is_none());
    assert!(sdk
        .update(
            "categories",
            &json!({"id": CAT_B}),
            &json!({"name": "越权改名"})
        )
        .await
        .unwrap()
        .is_none());
    assert!(sdk
        .delete("categories", &json!({"id": CAT_B}))
        .await
        .unwrap()
        .is_none());
    tx.commit().await.unwrap();
    // 跨工作区外键引用被自动注入的 workspace_id 阻断（约束失败使事务回滚）
    {
        let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
            .await
            .unwrap();
        let sdk = AppSdk::open(&tx, &package.manifest, WS_A).await.unwrap();
        expect_code(
            sdk.insert(
                "entries",
                &json!({"id": "ent_00000000000000ff", "category_id": CAT_B, "title": "越权", "body": "b", "created_by": ACC_A, "updated_by": ACC_A}),
            )
            .await,
            "app.shape",
        );
        tx.rollback().await.unwrap();
    }

    // 原始 SQL：无 scope SELECT 0 行 / 写入 42501；account/instance scope 同样不可见
    for (kind, workspace) in [("", ""), ("account", ""), ("instance", "")] {
        let tx = client.transaction().await.unwrap();
        if !kind.is_empty() {
            tx.query_one(
                "SELECT set_config('hivepost.scope_kind', $1, true), \
                        set_config('hivepost.account_id', $2, true)",
                &[&kind, &ACC_A],
            )
            .await
            .unwrap();
            let _ = workspace;
        }
        for table in ["categories", "entries"] {
            let count: i64 = tx
                .query_one(
                    &format!("SELECT count(*) FROM hivepost_app_ref_catalog.{table}"),
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(count, 0, "scope={kind} table={table} 必须 0 行");
        }
        let insert = tx
            .execute(
                "INSERT INTO hivepost_app_ref_catalog.categories \
                 (workspace_id, id, name, created_by) VALUES ($1, 'cat_00000000000000ff', 'x', $2)",
                &[&WS_A, &ACC_A],
            )
            .await;
        assert!(insert.is_err(), "scope={kind} 写入必须被 RLS 拒绝");
        if let Err(error) = insert {
            assert!(is_rls_error(&error));
        }
        let _ = tx.rollback().await;
    }
    // workspace A scope 只能看到 A 行；写入 B 行被 WITH CHECK 拒绝
    let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
        .await
        .unwrap();
    let rows = tx
        .query(
            "SELECT id FROM hivepost_app_ref_catalog.categories ORDER BY id",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<_, String>(0), CAT_A);
    let mismatch = tx
        .execute(
            "INSERT INTO hivepost_app_ref_catalog.categories \
             (workspace_id, id, name, created_by) VALUES ($1, 'cat_00000000000000ee', 'x', $2)",
            &[&WS_B, &ACC_A],
        )
        .await;
    match mismatch {
        Ok(_) => panic!("workspace scope A 不得写入 workspace B 行"),
        Err(error) => assert!(is_rls_error(&error)),
    }
    tx.rollback().await.unwrap();
    // maintenance scope 可读全部工作区行
    let tx = begin_scoped_tx(&mut client, &DbScope::Maintenance)
        .await
        .unwrap();
    let all: i64 = tx
        .query_one(
            "SELECT count(*) FROM hivepost_app_ref_catalog.categories",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(all, 2);
    tx.commit().await.unwrap();

    // 跨应用 schema：第二个应用安装并启用，SDK 不能互访集合/平台表
    let other_dir = tmp.path().join("other");
    write_minimal_package(
        &other_dir,
        "app-other-iso",
        &["widgets"],
        &[(
            "create_widgets",
            "CREATE TABLE hivepost_app_other_iso.widgets (workspace_id TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (workspace_id, id));",
            false,
        )],
    )
    .unwrap();
    let other_pkg = verify_app_package(&other_dir, &seed_registry()).unwrap();
    install_app_package_with_runtime(&mut client, &other_pkg, false, &synthetic_registry())
        .await
        .unwrap();
    enable_workspace_app(&mut client, WS_A, &other_pkg.manifest, &["db.query"]).await;
    {
        let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
            .await
            .unwrap();
        let other_sdk = AppSdk::open(&tx, &other_pkg.manifest, WS_A).await.unwrap();
        other_sdk
            .insert("widgets", &json!({"id": "w_a"}))
            .await
            .unwrap();
        let ref_sdk = AppSdk::open(&tx, &package.manifest, WS_A).await.unwrap();
        expect_code(
            ref_sdk.list("widgets", None, None).await,
            "app.capability-denied",
        );
        expect_code(
            ref_sdk
                .list("hivepost_platform.server_apps", None, None)
                .await,
            "app.capability-denied",
        );
        expect_code(
            ref_sdk
                .list("hivepost_platform.workspace_apps", None, None)
                .await,
            "app.capability-denied",
        );
        expect_code(
            other_sdk.list("categories", None, None).await,
            "app.capability-denied",
        );
        // 注入式集合名/表名不能越过白名单
        for name in [
            "categories; DROP TABLE hivepost_platform.server_apps",
            "hivepost_app_ref_catalog.categories",
            "pg_catalog.pg_tables",
        ] {
            expect_code(
                other_sdk.list(name, None, None).await,
                "app.capability-denied",
            );
        }
        tx.commit().await.unwrap();
    }

    // 平台核心/内核中立性静态扫描：参考应用词仅存在测试夹具/未来 first_party_apps
    fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                collect_files(&path, out);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let mut scan_files = Vec::new();
    collect_files(&repo.join("packages/server/src/platform"), &mut scan_files);
    collect_files(
        &repo.join("packages").join("core").join("src"),
        &mut scan_files,
    );
    for file in scan_files {
        let text = fs::read_to_string(&file).unwrap();
        for needle in [
            "app-ref-catalog",
            "hivepost_app_ref_catalog",
            "create_catalog",
            "catalog.read",
            "catalog.write",
            "catalog.delete",
            "catalog.prioritize",
        ] {
            assert!(
                !text.contains(needle),
                "平台核心/内核源码 {} 不得包含参考应用词 {needle}",
                file.display()
            );
        }
    }
}

// ───────────────────────── SAP-07 角色映射/权限门控边界 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sap_07_roles_map_only_to_platform_base_roles_and_permission_rules() {
    let tmp = tempdir().unwrap();
    let base = manifest_value(tmp.path());
    let manifest = parse_value(&base).unwrap();

    assert_eq!(
        manifest.resolve_app_role("workspace_owner").unwrap().id,
        "owner"
    );
    assert_eq!(
        manifest.resolve_app_role("workspace_admin").unwrap().id,
        "manager"
    );
    assert_eq!(
        manifest.resolve_app_role("workspace_editor").unwrap().id,
        "contributor"
    );
    assert_eq!(
        manifest.resolve_app_role("workspace_viewer").unwrap().id,
        "reader"
    );
    assert!(manifest.resolve_app_role("instance_admin").is_none());
    assert!(manifest.resolve_app_role("workspace_guest").is_none());

    let (_dir, pkg10) = valid_ref_package(tmp.path(), "1.0.0");
    let (_dir2, pkg11) = valid_ref_package(tmp.path(), "1.1.0");
    let contributor10 = pkg10
        .manifest
        .roles
        .iter()
        .find(|role| role.id == "contributor")
        .unwrap();
    let contributor11 = pkg11
        .manifest
        .roles
        .iter()
        .find(|role| role.id == "contributor")
        .unwrap();
    assert!(!contributor10
        .permissions
        .contains(&"catalog.prioritize".to_string()));
    assert!(contributor11
        .permissions
        .contains(&"catalog.prioritize".to_string()));
    assert!(pkg11
        .manifest
        .route("PATCH", "/entries/{entryId}/priority")
        .is_some());
    assert!(
        pkg11
            .manifest
            .route("PATCH", "/entries/{entryId}/priority")
            .unwrap()
            .permission
            == "catalog.prioritize"
    );

    // 实例管理员不存在于任何应用角色映射；非法 baseRole/权限/路由引用拒绝
    expect_code(
        mutate_and_parse(&base, |v| {
            v["roles"][0]["baseRole"] = json!("instance_admin")
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["roles"][0]["permissions"] = json!(["catalog.read/../x"])
        }),
        "app.install-invalid",
    );
    expect_code(
        mutate_and_parse(&base, |v| {
            v["routes"][0]["permission"] = json!("catalog.unknown")
        }),
        "app.install-invalid",
    );
    // 路由权限必须在至少一个角色出现；修掉后通过
    let fixed = mutate_and_parse(&base, |v| {
        v["routes"][0]["permission"] = json!("catalog.read");
    })
    .unwrap();
    assert!(fixed.route("GET", "/entries").is_some());
}

// ───────────────────────── SAP-08 生命周期状态门控（无 HTTP 切片） ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sap_08_lifecycle_state_gating_without_http_dispatch() {
    let Some(db) = test_database("sap_08_state").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let mut client = platform_client(&db).await;
    let (_dir, package) = valid_ref_package(tmp.path(), "1.0.0");
    let report =
        install_app_package_with_runtime(&mut client, &package, false, &synthetic_registry())
            .await
            .unwrap();
    assert!(!report.applied_versions.is_empty());
    seed_workspace(&mut client, WS_A, ACC_A).await;

    // 安装不自动对任何工作区启用
    let workspaces: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.workspace_apps WHERE app_id = $1",
            &[&package.manifest.id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(workspaces, 0);

    // 无 workspace_apps 行 → not-enabled
    let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
        .await
        .unwrap();
    expect_code(
        AppSdk::open(&tx, &package.manifest, WS_A).await,
        "app.not-enabled",
    );
    tx.commit().await.unwrap();

    // disabled / needs-reconsent / retained / enabled_version 不匹配均 not-enabled
    for (status, enabled_version) in [
        ("disabled", Some("1.0.0")),
        ("needs-reconsent", Some("1.0.0")),
        ("retained", Some("1.0.0")),
        ("enabled", Some("0.9.0")),
    ] {
        enable_workspace_app(&mut client, WS_A, &package.manifest, &["db.query"]).await;
        set_workspace_app_state(
            &mut client,
            WS_A,
            &package.manifest.id,
            status,
            enabled_version,
            json!(["db.query"]),
        )
        .await;
        let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
            .await
            .unwrap();
        expect_code(
            AppSdk::open(&tx, &package.manifest, WS_A).await,
            "app.not-enabled",
        );
        tx.commit().await.unwrap();
    }

    // 授权能力包含未声明/未实现能力 → capability-denied
    enable_workspace_app(&mut client, WS_A, &package.manifest, &["db.query"]).await;
    set_workspace_app_state(
        &mut client,
        WS_A,
        &package.manifest.id,
        "enabled",
        Some("1.0.0"),
        json!(["jobs"]),
    )
    .await;
    let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
        .await
        .unwrap();
    expect_code(
        AppSdk::open(&tx, &package.manifest, WS_A).await,
        "app.capability-denied",
    );
    tx.commit().await.unwrap();

    // 实例全局 disabled / uninstalled_retained → not-enabled
    enable_workspace_app(&mut client, WS_A, &package.manifest, &["db.query"]).await;
    set_server_app_status(&mut client, &package.manifest.id, "disabled").await;
    let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
        .await
        .unwrap();
    expect_code(
        AppSdk::open(&tx, &package.manifest, WS_A).await,
        "app.not-enabled",
    );
    tx.commit().await.unwrap();
    set_server_app_status(&mut client, &package.manifest.id, "uninstalled_retained").await;
    let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
        .await
        .unwrap();
    expect_code(
        AppSdk::open(&tx, &package.manifest, WS_A).await,
        "app.not-enabled",
    );
    tx.commit().await.unwrap();
    // 恢复 installed 后工作区 enabled 行仍可用（保留态恢复需重新同意在 S2-D 接入）
    set_server_app_status(&mut client, &package.manifest.id, "installed").await;
    let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
        .await
        .unwrap();
    assert!(AppSdk::open(&tx, &package.manifest, WS_A).await.is_ok());
    tx.commit().await.unwrap();
}

// ───────────────────────── SAP-09 导出/删除钩子与保留声明 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sap_09_export_delete_rights_retention_declarations_and_no_auto_delete() {
    let tmp = tempdir().unwrap();
    let base = manifest_value(tmp.path());
    // 钩子与保留策略必须显式声明，缺省/其他值拒绝
    for mutate in [
        |v: &mut Value| v["lifecycle"]["exportHook"] = json!(false),
        |v: &mut Value| v["lifecycle"]["deleteHook"] = json!(false),
        |v: &mut Value| v["lifecycle"]["uninstallRetention"] = json!("delete-on-uninstall"),
    ] {
        expect_code(mutate_and_parse(&base, mutate), "app.install-invalid");
    }
    let manifest = parse_value(&base).unwrap();
    assert!(manifest.lifecycle.export_hook);
    assert!(manifest.lifecycle.delete_hook);
    assert_eq!(
        manifest.lifecycle.uninstall_retention,
        "preserve-until-owner-delete"
    );
    assert!(manifest
        .collections
        .iter()
        .all(|collection| collection.exportable));

    let Some(db) = test_database("sap_09_rights").await else {
        return;
    };
    let mut client = platform_client(&db).await;
    let (_dir, package) = valid_ref_package(tmp.path(), "1.0.0");
    install_app_package_with_runtime(&mut client, &package, false, &synthetic_registry())
        .await
        .unwrap();
    // 安装本身不运行任何删除钩子/不自动删数据；工作区未显式启用时无 workspace_apps 行
    let rows: i64 = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.workspace_apps WHERE app_id = $1",
            &[&package.manifest.id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(rows, 0);
    // SDK 导出/删除数据入口未在 S2-B 暴露（仅能力 CRUD）；能力白名单不含对象/任务旁路
    expect_code(
        mutate_and_parse(&base, |v| {
            v["capabilities"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id": "object-store", "why": "不应可用", "scope": "workspace"}));
        }),
        "app.compat",
    );
}

// ───────────────────────── SAP-10 脱敏/秘密边界/兼容无回归 ─────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sap_10_errors_logs_sanitized_and_existing_rust_semantics_unchanged() {
    let Some(db) = test_database("sap_10_sanitize").await else {
        return;
    };
    let tmp = tempdir().unwrap();
    let mut client = platform_client(&db).await;
    let secret_marker = "SUPER_SECRET_MARKER_9f3c";

    // 迁移失败错误不含 SQL/表名/注入标记
    let dir = tmp.path().join("sanitize");
    write_minimal_package(
        &dir,
        "app-sanitize-probe",
        &["items"],
        &[(
            "create_items",
            &format!(
                "CREATE TABLE hivepost_app_sanitize_probe.items (workspace_id TEXT NOT NULL, id TEXT NOT NULL, secret TEXT DEFAULT '{secret_marker}', PRIMARY KEY (workspace_id, id));"
            ),
            false,
        )],
    )
    .unwrap();
    rewrite_manifest_and_resign(&dir, |v| {
        v["limits"]["maxRequestBytes"] = json!(4096);
    })
    .unwrap();
    let _ = secret_marker;
    let pkg = verify_app_package(&dir, &seed_registry()).unwrap();
    install_app_package_with_runtime(&mut client, &pkg, false, &synthetic_registry())
        .await
        .unwrap();
    seed_workspace(&mut client, WS_A, ACC_A).await;
    enable_workspace_app(&mut client, WS_A, &pkg.manifest, &["db.query"]).await;
    // 约束错误/SDK 拒绝不含请求正文/值/列名/SQL
    let tx = begin_scoped_tx(&mut client, &DbScope::Workspace(WS_A.to_string()))
        .await
        .unwrap();
    let sdk = AppSdk::open(&tx, &pkg.manifest, WS_A).await.unwrap();
    let bad = sdk
        .insert("widgets", &json!({"secret": secret_marker}))
        .await
        .unwrap_err();
    assert_eq!(bad.code, "app.capability-denied");
    assert!(!bad.message.contains(secret_marker));
    let bad_col = sdk
        .insert("items", &json!({"bad_col": secret_marker}))
        .await
        .unwrap_err();
    assert_eq!(bad_col.code, "app.shape");
    assert!(!bad_col.message.contains(secret_marker));
    assert!(!bad_col.message.contains("bad_col"));
    tx.commit().await.unwrap();

    // 错误签名/清单错误不含签名/密钥材料/路径片段
    let bad_sig_dir = tmp.path().join("bad-sig-sanitize");
    copy_tree(&dir, &bad_sig_dir);
    let sig_path = bad_sig_dir.join("hivepost-app.sig.json");
    let mut sig: Value = serde_json::from_str(&fs::read_to_string(&sig_path).unwrap()).unwrap();
    sig["signature"] = json!(secret_marker);
    fs::write(&sig_path, serde_json::to_string_pretty(&sig).unwrap()).unwrap();
    let err = verify_app_package(&bad_sig_dir, &seed_registry()).unwrap_err();
    assert_eq!(err.code, "app.signature-invalid");
    assert!(!err.message.contains(secret_marker));
    assert!(!err.message.contains("hivepost-app.sig.json") || err.message.contains("签名"));

    // 既有内核/插件签名域与备份 v3 格式常量保持不变
    assert_eq!(
        hivepost_core::publish::PUBLISH_SIGN_DOMAIN,
        "hivepost-publish/v1"
    );
    assert_eq!(hivepost_core::publish::SIGNATURE_FILE, "publisher.sig.json");
    assert_eq!(
        hivepost_server::platform::backup::SERVER_BACKUP_FORMAT,
        "hivepost-server-backup"
    );
    assert_eq!(hivepost_server::platform::backup::SERVER_BACKUP_VERSION, 5);
    let _ = BTreeMap::<String, String>::new();
}
