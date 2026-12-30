//! S2-D 服务端应用生命周期状态机、钩子执行、审计/操作观测与 CLI/HTTP 引擎
//! （ADR 0109 §5.3、§6、§7、§9）。
//!
//! - 安装/升级/重装/卸载保留/全局启停/`app-purge-schema` 均在单事务 + 行锁内执行；
//! - 工作区启用/重同意/禁用/导出/删除走平台会话 + 工作区角色（Owner/Admin），
//!   同作用域事务内运行 `tenantProvision`/`export`/`delete` 钩子；
//! - 失败零残留（事务回滚 + 未提交快照清理），失败写脱敏审计/操作观测；
//! - 失败审计/操作在独立事务提交且 `detail` 仅白名单字段。

use super::super::config::DatabaseConfig;
use super::super::db::{begin_scoped_tx, connect_verified, DbScope};
use super::super::PlatformError;
use super::consent::compute_app_consent_sha256;
use super::manifest::{
    app_err, app_schema_name, compare_app_versions, parse_app_manifest, parse_app_manifest_shape,
    AppManifest, DB_QUERY_CAPABILITY,
};
use super::migrator::{install_app_package_in_tx, validate_app_schema_for_manifest};
use super::package::{load_publisher_registry, verify_app_package};
use super::runtime::{AppHookContext, AppModule, AppRuntimeRegistry, PLATFORM_APP_HOOK_TIMEOUT};
use super::sdk::AppSdk;
use super::snapshot::{snapshot_root, write_app_snapshot, write_snapshot_files};
use futures_util::FutureExt;
use hivepost_core::publisher::PublisherRegistry;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Map, Value};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio_postgres::{Client, Transaction};

fn internal_error() -> PlatformError {
    app_err("internal.error", "内部错误，请稍后重试")
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn sanitize_app_id(raw: &str) -> Option<String> {
    if raw.len() < 6 || raw.len() > 40 {
        return None;
    }
    app_schema_name(raw).ok()?;
    Some(raw.to_string())
}

// ───────────────────────── 审计/操作观测（白名单 detail） ─────────────────────────

#[derive(Debug, Clone, Default)]
pub(crate) struct AuditDetail {
    pub app_id: Option<String>,
    pub app_version: Option<String>,
    pub artifact_sha256: Option<String>,
    pub code: Option<&'static str>,
    pub workspace_id: Option<String>,
    pub route_id: Option<String>,
    pub counts: Option<i64>,
    pub bytes: Option<u64>,
    pub sha256: Option<String>,
}

impl AuditDetail {
    pub(crate) fn to_value(&self) -> Value {
        let mut map = Map::new();
        if let Some(app_id) = self
            .app_id
            .as_deref()
            .and_then(sanitize_app_id)
            .filter(|value| !value.is_empty())
        {
            map.insert("appId".to_string(), json!(app_id));
        }
        if let Some(version) = self.app_version.as_deref() {
            if !version.is_empty() && version.len() <= 24 {
                map.insert("appVersion".to_string(), json!(version));
            }
        }
        if let Some(artifact) = self.artifact_sha256.as_deref() {
            if artifact.len() == 64 && artifact.bytes().all(|b| b.is_ascii_hexdigit()) {
                map.insert("artifactSha256".to_string(), json!(artifact));
            }
        }
        if let Some(code) = self.code {
            map.insert("code".to_string(), json!(code));
        }
        if let Some(workspace_id) = self.workspace_id.as_deref() {
            if !workspace_id.is_empty() && workspace_id.len() <= 128 {
                map.insert("workspaceId".to_string(), json!(workspace_id));
            }
        }
        if let Some(route_id) = self.route_id.as_deref() {
            if !route_id.is_empty() && route_id.len() <= 200 {
                map.insert("routeId".to_string(), json!(route_id));
            }
        }
        if let Some(counts) = self.counts {
            map.insert("counts".to_string(), json!(counts));
        }
        if let Some(bytes) = self.bytes {
            map.insert("bytes".to_string(), json!(bytes));
        }
        if let Some(sha256) = self.sha256.as_deref() {
            if sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                map.insert("sha256".to_string(), json!(sha256));
            }
        }
        Value::Object(map)
    }
}

async fn write_instance_audit_tx(
    tx: &Transaction<'_>,
    action: &str,
    outcome: &str,
    actor_type: &str,
    actor_id: Option<&str>,
    request_id: Option<&str>,
    target_id: Option<&str>,
    detail: &AuditDetail,
) -> Result<(), tokio_postgres::Error> {
    let detail_value = detail.to_value();
    tx.execute(
        "INSERT INTO hivepost_platform.audit_events \
         (scope, workspace_id, actor_type, actor_id, action, outcome, request_id, \
          target_type, target_id, detail) \
         VALUES ('instance', NULL, $1, $2, $3, $4, $5, 'app', $6, $7)",
        &[
            &actor_type,
            &actor_id,
            &action,
            &outcome,
            &request_id,
            &target_id,
            &detail_value,
        ],
    )
    .await?;
    Ok(())
}

async fn write_workspace_audit_tx(
    tx: &Transaction<'_>,
    workspace_id: &str,
    action: &str,
    outcome: &str,
    actor_type: &str,
    actor_id: Option<&str>,
    request_id: Option<&str>,
    target_id: Option<&str>,
    detail: &AuditDetail,
) -> Result<(), tokio_postgres::Error> {
    let mut detail = detail.clone();
    if detail.workspace_id.is_none() {
        detail.workspace_id = Some(workspace_id.to_string());
    }
    let detail_value = detail.to_value();
    tx.execute(
        "INSERT INTO hivepost_platform.audit_events \
         (scope, workspace_id, actor_type, actor_id, action, outcome, request_id, \
          target_type, target_id, detail) \
         VALUES ('workspace', $1, $2, $3, $4, $5, $6, 'app', $7, $8)",
        &[
            &workspace_id,
            &actor_type,
            &actor_id,
            &action,
            &outcome,
            &request_id,
            &target_id,
            &detail_value,
        ],
    )
    .await?;
    Ok(())
}

pub(crate) async fn write_instance_audit_standalone(
    client: &mut Client,
    action: &str,
    outcome: &str,
    actor_type: &str,
    actor_id: Option<&str>,
    request_id: Option<&str>,
    target_id: Option<&str>,
    detail: &AuditDetail,
) -> Result<(), PlatformError> {
    let tx = begin_scoped_tx(client, &DbScope::Maintenance)
        .await
        .map_err(|_| internal_error())?;
    if let Err(error) = write_instance_audit_tx(
        &tx, action, outcome, actor_type, actor_id, request_id, target_id, detail,
    )
    .await
    {
        let _ = tx.rollback().await;
        return Err(app_err(
            "internal.error",
            format!(
                "审计写入失败：{}",
                error.code().map(|c| c.code()).unwrap_or("db")
            ),
        ));
    }
    tx.commit().await.map_err(|_| internal_error())?;
    Ok(())
}

pub(crate) async fn write_workspace_audit_standalone(
    client: &mut Client,
    workspace_id: &str,
    action: &str,
    outcome: &str,
    actor_type: &str,
    actor_id: Option<&str>,
    request_id: Option<&str>,
    target_id: Option<&str>,
    detail: &AuditDetail,
) -> Result<(), PlatformError> {
    let tx = begin_scoped_tx(client, &DbScope::Maintenance)
        .await
        .map_err(|_| internal_error())?;
    if let Err(_error) = write_workspace_audit_tx(
        &tx,
        workspace_id,
        action,
        outcome,
        actor_type,
        actor_id,
        request_id,
        target_id,
        detail,
    )
    .await
    {
        let _ = tx.rollback().await;
        return Err(internal_error());
    }
    tx.commit().await.map_err(|_| internal_error())?;
    Ok(())
}

fn operation_kind_valid(kind: &str) -> bool {
    matches!(
        kind,
        "install" | "upgrade" | "disable" | "enable" | "uninstall" | "reinstall" | "purge-schema"
    )
}

async fn insert_operation_tx(
    tx: &Transaction<'_>,
    app_id: &str,
    kind: &str,
    from_version: Option<&str>,
    to_version: Option<&str>,
    status: &str,
    error_code: Option<&str>,
    actor_type: &str,
    actor_id: Option<&str>,
    request_id: Option<&str>,
) -> Result<(), PlatformError> {
    if !operation_kind_valid(kind) {
        return Err(internal_error());
    }
    let id = format!("op_{}", random_hex(12));
    tx.execute(
        "INSERT INTO hivepost_platform.server_app_operations \
         (id, app_id, kind, from_version, to_version, status, error_code, actor_type, \
          actor_id, request_id, started_at, finished_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now(), now())",
        &[
            &id,
            &app_id,
            &kind,
            &from_version,
            &to_version,
            &status,
            &error_code,
            &actor_type,
            &actor_id,
            &request_id,
        ],
    )
    .await
    .map_err(|_| app_err("app.lifecycle", "写入应用操作记录失败"))?;
    Ok(())
}

/// 失败操作观测（独立事务；仅当 server_apps 记录仍存在以满足外键）。
async fn record_failed_operation(
    client: &mut Client,
    app_id: &str,
    kind: &str,
    from_version: Option<&str>,
    to_version: Option<&str>,
    error_code: &str,
    actor_type: &str,
    actor_id: Option<&str>,
    request_id: Option<&str>,
) {
    if sanitize_app_id(app_id).is_none() || !operation_kind_valid(kind) {
        return;
    }
    let Ok(tx) = begin_scoped_tx(client, &DbScope::Maintenance).await else {
        return;
    };
    let exists = tx
        .query_opt(
            "SELECT app_id FROM hivepost_platform.server_apps WHERE app_id = $1",
            &[&app_id],
        )
        .await;
    let recorded = match exists {
        Ok(Some(_)) => insert_operation_tx(
            &tx,
            app_id,
            kind,
            from_version,
            to_version,
            "failed",
            Some(error_code),
            actor_type,
            actor_id,
            request_id,
        )
        .await
        .is_ok(),
        _ => false,
    };
    if recorded {
        let _ = tx.commit().await;
    } else {
        let _ = tx.rollback().await;
    }
}

// ───────────────────────── 注册表下架/公告策略 ─────────────────────────

pub fn check_registry_policy(
    registry: &PublisherRegistry,
    manifest: &AppManifest,
    artifact_sha256: &str,
) -> Result<(), PlatformError> {
    if registry
        .active_delist(&manifest.id, &manifest.version, Some(artifact_sha256))
        .is_some()
    {
        return Err(app_err("app.delisted", "该应用版本已被下架"));
    }
    let advisories =
        registry.advisories_for(&manifest.id, &manifest.version, Some(artifact_sha256));
    if advisories
        .iter()
        .any(|advisory| advisory.severity == "critical")
    {
        return Err(app_err(
            "app.advisory-blocked",
            "该应用版本命中 critical 安全公告",
        ));
    }
    Ok(())
}

/// 请求入口/工作区启用按宿主配置的发布者注册表（文件型信任根）检查下架/公告。
/// 未配置注册表时不据此拒绝（安装/升级 CLI 必须显式提供注册表）。
pub fn check_app_registry_path(
    registry_path: Option<&Path>,
    manifest: &AppManifest,
    artifact_sha256: &str,
) -> Result<(), PlatformError> {
    match registry_path {
        Some(path) => {
            let registry = load_publisher_registry(path)?;
            check_registry_policy(&registry, manifest, artifact_sha256)
        }
        None => Ok(()),
    }
}

fn registry_status_value(
    registry_path: Option<&Path>,
    manifest: &AppManifest,
    artifact_sha256: &str,
) -> Value {
    match registry_path {
        None => json!({
            "configured": false,
            "delisted": false,
            "criticalAdvisory": false,
        }),
        Some(path) => match load_publisher_registry(path) {
            Ok(registry) => {
                let delisted = registry
                    .active_delist(&manifest.id, &manifest.version, Some(artifact_sha256))
                    .is_some();
                let critical = registry
                    .advisories_for(&manifest.id, &manifest.version, Some(artifact_sha256))
                    .iter()
                    .any(|advisory| advisory.severity == "critical");
                json!({
                    "configured": true,
                    "delisted": delisted,
                    "criticalAdvisory": critical,
                })
            }
            Err(_) => json!({
                "configured": false,
                "delisted": false,
                "criticalAdvisory": false,
            }),
        },
    }
}

// ───────────────────────── 钩子执行 ─────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HookKind {
    Provision,
    Export,
    Delete,
}

async fn execute_hook(
    kind: HookKind,
    module: &Arc<dyn AppModule>,
    ctx: AppHookContext<'_, '_, '_>,
) -> Result<Value, PlatformError> {
    let bounded = match kind {
        HookKind::Provision => AssertUnwindSafe(module.provision(ctx)).catch_unwind(),
        HookKind::Export => AssertUnwindSafe(module.export(ctx)).catch_unwind(),
        HookKind::Delete => AssertUnwindSafe(module.delete(ctx)).catch_unwind(),
    };
    match tokio::time::timeout(PLATFORM_APP_HOOK_TIMEOUT, bounded).await {
        Ok(Ok(Ok(value))) => Ok(value),
        Ok(Ok(Err(_))) => Err(app_err("app.hook", "应用钩子执行失败")),
        Ok(Err(_)) => Err(app_err("app.hook", "应用钩子异常中止")),
        Err(_) => Err(app_err("app.hook", "应用钩子执行超时")),
    }
}

// ───────────────────────── 安装/升级/重装 ─────────────────────────

#[derive(Debug, Clone)]
pub struct AppLifecycleReport {
    pub app_id: String,
    pub from_version: Option<String>,
    pub to_version: String,
    pub operation: String,
    pub idempotent: bool,
    pub artifact_sha256: String,
    pub schema_version: i32,
    pub applied_versions: Vec<i32>,
    pub reconsent_workspaces: Vec<String>,
}

impl AppLifecycleReport {
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("appId".to_string(), json!(self.app_id));
        if let Some(from) = self.from_version.as_deref() {
            map.insert("fromVersion".to_string(), json!(from));
        }
        map.insert("toVersion".to_string(), json!(self.to_version));
        map.insert("operation".to_string(), json!(self.operation));
        map.insert("idempotent".to_string(), json!(self.idempotent));
        map.insert("artifactSha256".to_string(), json!(self.artifact_sha256));
        map.insert("schemaVersion".to_string(), json!(self.schema_version));
        map.insert("appliedVersions".to_string(), json!(self.applied_versions));
        if !self.reconsent_workspaces.is_empty() {
            map.insert(
                "reconsentWorkspaces".to_string(),
                json!(self.reconsent_workspaces),
            );
        }
        Value::Object(map)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PackageMode {
    Install,
    Upgrade,
}

struct SnapshotCleanup {
    created_dir: Option<PathBuf>,
}

impl Drop for SnapshotCleanup {
    fn drop(&mut self) {
        if let Some(dir) = self.created_dir.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

impl SnapshotCleanup {
    fn disarm(&mut self) {
        self.created_dir = None;
    }
}

fn validate_pre_upgrade_backup(path: &Path) -> Result<(), PlatformError> {
    super::super::backup::validate_pre_upgrade_backup(path)
}

/// 安装/升级/重装包入口（CLI 运维路径；HTTP 不暴露安装/升级）。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn apply_package_from_dir(
    client: &mut Client,
    data_dir: &Path,
    package_dir: &Path,
    registry: &PublisherRegistry,
    confirm_destructive: bool,
    pre_upgrade_backup: Option<&Path>,
    runtime: &AppRuntimeRegistry,
    mode: PackageMode,
    actor_type: &str,
    actor_id: Option<&str>,
    request_id: Option<&str>,
) -> Result<AppLifecycleReport, PlatformError> {
    let failure_action = match mode {
        PackageMode::Install => "app.install-failed",
        PackageMode::Upgrade => "app.upgrade-failed",
    };
    let package = match verify_app_package(package_dir, registry) {
        Ok(package) => package,
        Err(error) => {
            let detail = AuditDetail {
                code: Some(error.code),
                ..Default::default()
            };
            let _ = write_instance_audit_standalone(
                client,
                failure_action,
                "failure",
                actor_type,
                actor_id,
                request_id,
                None,
                &detail,
            )
            .await;
            return Err(error);
        }
    };
    let manifest = &package.manifest;
    let app_id = manifest.id.clone();
    let mut cleanup = SnapshotCleanup { created_dir: None };
    let tx = match begin_scoped_tx(client, &DbScope::Maintenance).await {
        Ok(tx) => tx,
        Err(_) => {
            // 无法开启数据库事务时也无法写入审计；直接失败返回。
            return Err(app_err("app.lifecycle", "无法开启应用生命周期事务"));
        }
    };
    let existing_row = match tx
        .query_opt(
            "SELECT version, status, artifact_sha256, manifest_sha256, manifest_json, \
                    publisher_control_epoch, schema_version \
             FROM hivepost_platform.server_apps WHERE app_id = $1 FOR UPDATE",
            &[&app_id],
        )
        .await
    {
        Ok(row) => row,
        Err(_) => {
            let _ = tx.rollback().await;
            let detail = AuditDetail {
                app_id: Some(app_id.clone()),
                app_version: Some(package.manifest.version.clone()),
                artifact_sha256: Some(package.artifact_sha256.clone()),
                code: Some("internal.error"),
                ..Default::default()
            };
            let _ = write_instance_audit_standalone(
                client,
                failure_action,
                "failure",
                actor_type,
                actor_id,
                request_id,
                Some(&app_id),
                &detail,
            )
            .await;
            return Err(app_err("app.lifecycle", "读取应用安装记录失败"));
        }
    };
    let old_status = existing_row.as_ref().map(|row| row.get::<_, String>(1));
    let old_version: Option<String> = existing_row.as_ref().map(|row| row.get::<_, String>(0));
    let old_manifest_json = existing_row.as_ref().map(|row| row.get::<_, String>(4));
    let old_control_epoch = existing_row
        .as_ref()
        .map(|row| row.get::<_, i64>(5))
        .unwrap_or(0);
    let applied_schema_version = existing_row
        .as_ref()
        .map(|row| row.get::<_, i32>(6))
        .unwrap_or(0);

    let inner: Result<Option<AppLifecycleReport>, PlatformError> = async {
        // 入口状态前置校验（状态机语义）。
        match mode {
            PackageMode::Install => {
                if let Some(status) = old_status.as_deref() {
                    if status != "uninstalled_retained" {
                        if let Some(from) = old_version.as_deref() {
                            match compare_app_versions(&manifest.version, from) {
                                Some(Ordering::Greater) => {
                                    return Err(app_err(
                                        "app.lifecycle",
                                        "应用已安装，升级请使用 app-upgrade",
                                    ));
                                }
                                Some(Ordering::Less) => {
                                    return Err(app_err("app.lifecycle", "应用版本不得降级"));
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            PackageMode::Upgrade => {
                if existing_row.is_none() {
                    return Err(app_err("app.lifecycle", "应用未安装，不能升级"));
                }
            }
        }
        // 破坏性迁移：需显式确认 + 升级前备份凭据（备份清单/组件存在）。
        let pending_destructive = manifest
            .migrations
            .iter()
            .skip(applied_schema_version.max(0) as usize)
            .any(|item| item.destructive);
        if pending_destructive {
            if !confirm_destructive {
                return Err(app_err(
                    "app.migration",
                    "破坏性迁移需要显式确认（--confirm-destructive）",
                ));
            }
            match pre_upgrade_backup {
                Some(path) if validate_pre_upgrade_backup(path).is_ok() => {}
                _ => {
                    return Err(app_err(
                        "app.migration",
                        "破坏性迁移需要先完成升级前备份（--pre-upgrade-backup）",
                    ));
                }
            }
        }
        let install_report =
            install_app_package_in_tx(&tx, &package, confirm_destructive, runtime, true).await?;
        let operation = if install_report.from_version.is_none() {
            "install"
        } else if old_status.as_deref() == Some("uninstalled_retained") {
            "reinstall"
        } else if install_report.idempotent {
            match mode {
                PackageMode::Install => "install",
                PackageMode::Upgrade => "upgrade",
            }
        } else {
            "upgrade"
        };
        let mut reconsent_workspaces: Vec<String> = Vec::new();
        let idempotent_plain = install_report.idempotent
            && install_report.from_version.is_some()
            && old_status.as_deref() != Some("uninstalled_retained");
        if !idempotent_plain {
            if operation == "reinstall" {
                tx.execute(
                    "UPDATE hivepost_platform.workspace_apps SET status = 'disabled', \
                     updated_at = now() WHERE app_id = $1 AND status = 'retained'",
                    &[&app_id],
                )
                .await
                .map_err(|_| app_err("app.lifecycle", "更新保留工作区状态失败"))?;
            } else if operation == "upgrade" {
                let old_manifest_raw = old_manifest_json.as_deref().unwrap_or("");
                let old_manifest = parse_app_manifest_shape(old_manifest_raw.as_bytes())
                    .map_err(|_| app_err("app.migration", "既有应用清单不可解析"))?;
                let old_consent = compute_app_consent_sha256(&old_manifest)?;
                let new_consent = compute_app_consent_sha256(&package.manifest)?;
                let changed = old_consent != new_consent
                    || old_control_epoch.max(0) as u64 != package.publisher_control_epoch;
                if changed {
                    let rows = tx
                        .query(
                            "UPDATE hivepost_platform.workspace_apps SET status = 'needs-reconsent', \
                             updated_at = now() WHERE app_id = $1 AND status = 'enabled' \
                             RETURNING workspace_id",
                            &[&app_id],
                        )
                        .await
                        .map_err(|_| app_err("app.lifecycle", "更新工作区重同意状态失败"))?;
                    for row in rows {
                        let workspace_id: String = row.get(0);
                        let detail = AuditDetail {
                            app_id: Some(app_id.clone()),
                            app_version: Some(package.manifest.version.clone()),
                            artifact_sha256: Some(package.artifact_sha256.clone()),
                            code: Some("app.reconsent-required"),
                            ..Default::default()
                        };
                        write_workspace_audit_tx(
                            &tx,
                            &workspace_id,
                            "app.reconsent-required",
                            "success",
                            actor_type,
                            actor_id,
                            request_id,
                            Some(&app_id),
                            &detail,
                        )
                        .await
                        .map_err(|_| app_err("app.lifecycle", "写入重同意审计失败"))?;
                        reconsent_workspaces.push(workspace_id);
                    }
                } else {
                    tx.execute(
                        "UPDATE hivepost_platform.workspace_apps SET enabled_version = $2, \
                         updated_at = now() WHERE app_id = $1 AND status = 'enabled'",
                        &[&app_id, &package.manifest.version],
                    )
                    .await
                    .map_err(|_| app_err("app.lifecycle", "更新工作区启用版本失败"))?;
                }
            }
        }
        // 包快照（幂等；失败回滚事务并清理本次创建目录）。
        let existed = snapshot_root(data_dir, &app_id, &package.artifact_sha256)
            .map(|path| path.is_dir())
            .unwrap_or(false);
        write_app_snapshot(package_dir, data_dir, &package)?;
        if !existed {
            if let Ok(path) = snapshot_root(data_dir, &app_id, &package.artifact_sha256) {
                cleanup.created_dir = Some(path);
            }
        }
        if idempotent_plain {
            return Ok(Some(AppLifecycleReport {
                app_id: app_id.clone(),
                from_version: install_report.from_version.clone(),
                to_version: package.manifest.version.clone(),
                operation: operation.to_string(),
                idempotent: true,
                artifact_sha256: package.artifact_sha256.clone(),
                schema_version: install_report.schema_version,
                applied_versions: Vec::new(),
                reconsent_workspaces,
            }));
        }
        let op_kind = match operation {
            "install" => "install",
            "reinstall" => "reinstall",
            _ => "upgrade",
        };
        insert_operation_tx(
            &tx,
            &app_id,
            op_kind,
            install_report.from_version.as_deref(),
            Some(&package.manifest.version),
            "succeeded",
            None,
            actor_type,
            actor_id,
            request_id,
        )
        .await?;
        let action = if operation == "upgrade" {
            "app.upgrade"
        } else {
            "app.install"
        };
        let detail = AuditDetail {
            app_id: Some(app_id.clone()),
            app_version: Some(package.manifest.version.clone()),
            artifact_sha256: Some(package.artifact_sha256.clone()),
            ..Default::default()
        };
        write_instance_audit_tx(
            &tx,
            action,
            "success",
            actor_type,
            actor_id,
            request_id,
            Some(&app_id),
            &detail,
        )
        .await
        .map_err(|_| app_err("app.lifecycle", "写入应用生命周期审计失败"))?;
        Ok(Some(AppLifecycleReport {
            app_id: app_id.clone(),
            from_version: install_report.from_version.clone(),
            to_version: package.manifest.version.clone(),
            operation: operation.to_string(),
            idempotent: false,
            artifact_sha256: package.artifact_sha256.clone(),
            schema_version: install_report.schema_version,
            applied_versions: install_report.applied_versions.clone(),
            reconsent_workspaces,
        }))
    }
    .await;

    match inner {
        Ok(Some(report)) => match tx.commit().await {
            Ok(()) => {
                cleanup.disarm();
                Ok(report)
            }
            Err(_) => {
                // 提交失败：清理本次创建的未提交快照并记录失败。
                // tx drop 无提交即回滚。
                let error = app_err("app.lifecycle", "提交应用生命周期事务失败");
                drop(cleanup);
                let op_kind = match report.operation.as_str() {
                    "install" => "install",
                    "reinstall" => "reinstall",
                    _ => "upgrade",
                };
                record_failed_operation(
                    client,
                    &app_id,
                    op_kind,
                    old_version.as_deref(),
                    Some(&package.manifest.version),
                    error.code,
                    actor_type,
                    actor_id,
                    request_id,
                )
                .await;
                let detail = AuditDetail {
                    app_id: Some(app_id.clone()),
                    app_version: Some(package.manifest.version.clone()),
                    artifact_sha256: Some(package.artifact_sha256.clone()),
                    code: Some(error.code),
                    ..Default::default()
                };
                let _ = write_instance_audit_standalone(
                    client,
                    failure_action,
                    "failure",
                    actor_type,
                    actor_id,
                    request_id,
                    Some(&app_id),
                    &detail,
                )
                .await;
                Err(error)
            }
        },
        Ok(None) => {
            let _ = tx.rollback().await;
            drop(cleanup);
            Err(app_err("app.lifecycle", "应用生命周期未产生结果"))
        }
        Err(error) => {
            let _ = tx.rollback().await;
            drop(cleanup);
            let op_kind = match mode {
                PackageMode::Install => {
                    if old_status.as_deref() == Some("uninstalled_retained") {
                        "reinstall"
                    } else {
                        "install"
                    }
                }
                PackageMode::Upgrade => {
                    if old_status.as_deref() == Some("uninstalled_retained") {
                        "reinstall"
                    } else {
                        "upgrade"
                    }
                }
            };
            record_failed_operation(
                client,
                &app_id,
                op_kind,
                old_version.as_deref(),
                Some(&package.manifest.version),
                error.code,
                actor_type,
                actor_id,
                request_id,
            )
            .await;
            let detail = AuditDetail {
                app_id: Some(app_id.clone()),
                app_version: Some(package.manifest.version.clone()),
                artifact_sha256: Some(package.artifact_sha256.clone()),
                code: Some(error.code),
                ..Default::default()
            };
            let _ = write_instance_audit_standalone(
                client,
                failure_action,
                "failure",
                actor_type,
                actor_id,
                request_id,
                Some(&app_id),
                &detail,
            )
            .await;
            if error.code == "app.migration" {
                let detail = AuditDetail {
                    app_id: Some(app_id.clone()),
                    app_version: Some(package.manifest.version.clone()),
                    artifact_sha256: Some(package.artifact_sha256.clone()),
                    code: Some("app.migration"),
                    ..Default::default()
                };
                let _ = write_instance_audit_standalone(
                    client,
                    "app.migration-failed",
                    "failure",
                    actor_type,
                    actor_id,
                    request_id,
                    Some(&app_id),
                    &detail,
                )
                .await;
            }
            Err(error)
        }
    }
}

// ───────────────────────── 实例级全局启停/卸载保留/purge ─────────────────────────

pub async fn list_apps(client: &mut Client) -> Result<Vec<Value>, PlatformError> {
    let rows = client
        .query(
            "SELECT app_id, name, version, publisher_id, namespace, status, schema_version, \
                    artifact_sha256, manifest_sha256, key_fingerprint, publisher_control_epoch, \
                    disabled_reason, \
                    (EXTRACT(EPOCH FROM installed_at) * 1000)::bigint, \
                    (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint, \
                    (EXTRACT(EPOCH FROM uninstalled_at) * 1000)::bigint \
             FROM hivepost_platform.server_apps ORDER BY app_id ASC",
            &[],
        )
        .await
        .map_err(|_| internal_error())?;
    let mut apps = Vec::new();
    for row in rows {
        let mut map = Map::new();
        map.insert("appId".to_string(), json!(row.get::<_, String>(0)));
        map.insert("name".to_string(), json!(row.get::<_, String>(1)));
        map.insert("version".to_string(), json!(row.get::<_, String>(2)));
        map.insert(
            "publisher".to_string(),
            json!({ "id": row.get::<_, String>(3), "namespace": row.get::<_, String>(4) }),
        );
        map.insert("status".to_string(), json!(row.get::<_, String>(5)));
        map.insert("schemaVersion".to_string(), json!(row.get::<_, i32>(6)));
        map.insert("artifactSha256".to_string(), json!(row.get::<_, String>(7)));
        map.insert("manifestSha256".to_string(), json!(row.get::<_, String>(8)));
        map.insert("keyFingerprint".to_string(), json!(row.get::<_, String>(9)));
        map.insert(
            "publisherControlEpoch".to_string(),
            json!(row.get::<_, i64>(10).max(0)),
        );
        if let Some(reason) = row.get::<_, Option<String>>(11) {
            map.insert("disabledReason".to_string(), json!(reason));
        }
        map.insert("installedAtMs".to_string(), json!(row.get::<_, i64>(12)));
        map.insert("updatedAtMs".to_string(), json!(row.get::<_, i64>(13)));
        if let Some(uninstalled) = row.get::<_, Option<i64>>(14) {
            map.insert("uninstalledAtMs".to_string(), json!(uninstalled));
        }
        apps.push(Value::Object(map));
    }
    Ok(apps)
}

pub async fn get_app_detail(
    client: &mut Client,
    registry_path: Option<&Path>,
    app_id: &str,
) -> Result<Value, PlatformError> {
    if sanitize_app_id(app_id).is_none() {
        return Err(app_err("app.not-found", "未找到应用"));
    }
    let row = client
        .query_opt(
            "SELECT app_id, name, version, publisher_id, namespace, key_fingerprint, \
                    publisher_control_epoch, artifact_sha256, manifest_sha256, manifest_json, \
                    runtime_class, status, disabled_reason, schema_version, \
                    (EXTRACT(EPOCH FROM installed_at) * 1000)::bigint, \
                    (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint, \
                    (EXTRACT(EPOCH FROM uninstalled_at) * 1000)::bigint \
             FROM hivepost_platform.server_apps WHERE app_id = $1",
            &[&app_id],
        )
        .await
        .map_err(|_| internal_error())?
        .ok_or_else(|| app_err("app.not-found", "未找到应用"))?;
    let manifest_json: String = row.get(9);
    let manifest_value: Value = serde_json::from_str(&manifest_json)
        .map_err(|_| app_err("app.migration", "应用清单不可解析"))?;
    let artifact_sha256: String = row.get(7);
    let parsed_manifest = parse_app_manifest_shape(manifest_json.as_bytes())
        .map_err(|_| app_err("app.migration", "应用清单不可用"))?;
    let registry = registry_status_value(registry_path, &parsed_manifest, &artifact_sha256);
    let migrations_rows = client
        .query(
            "SELECT version, name, checksum, destructive, app_version, execution_ms, \
                    (EXTRACT(EPOCH FROM applied_at) * 1000)::bigint \
             FROM hivepost_platform.server_app_migrations WHERE app_id = $1 ORDER BY version ASC",
            &[&app_id],
        )
        .await
        .map_err(|_| internal_error())?;
    let migrations: Vec<Value> = migrations_rows
        .into_iter()
        .map(|migration| {
            json!({
                "version": migration.get::<_, i32>(0),
                "name": migration.get::<_, String>(1),
                "checksum": migration.get::<_, String>(2),
                "destructive": migration.get::<_, bool>(3),
                "appVersion": migration.get::<_, String>(4),
                "executionMs": migration.get::<_, i64>(5),
                "appliedAtMs": migration.get::<_, i64>(6),
            })
        })
        .collect();
    let operation_rows = client
        .query(
            "SELECT id, kind, from_version, to_version, status, error_code, actor_type, \
                    (EXTRACT(EPOCH FROM started_at) * 1000)::bigint, \
                    (EXTRACT(EPOCH FROM finished_at) * 1000)::bigint \
             FROM hivepost_platform.server_app_operations WHERE app_id = $1 \
             ORDER BY started_at DESC, id DESC LIMIT 20",
            &[&app_id],
        )
        .await
        .map_err(|_| internal_error())?;
    let operations: Vec<Value> = operation_rows
        .into_iter()
        .map(|op| {
            let mut map = Map::new();
            map.insert("id".to_string(), json!(op.get::<_, String>(0)));
            map.insert("kind".to_string(), json!(op.get::<_, String>(1)));
            if let Some(from) = op.get::<_, Option<String>>(2) {
                map.insert("fromVersion".to_string(), json!(from));
            }
            if let Some(to) = op.get::<_, Option<String>>(3) {
                map.insert("toVersion".to_string(), json!(to));
            }
            map.insert("status".to_string(), json!(op.get::<_, String>(4)));
            if let Some(code) = op.get::<_, Option<String>>(5) {
                map.insert("errorCode".to_string(), json!(code));
            }
            map.insert("actorType".to_string(), json!(op.get::<_, String>(6)));
            map.insert("startedAtMs".to_string(), json!(op.get::<_, i64>(7)));
            if let Some(finished) = op.get::<_, Option<i64>>(8) {
                map.insert("finishedAtMs".to_string(), json!(finished));
            }
            Value::Object(map)
        })
        .collect();
    let mut out = Map::new();
    out.insert("appId".to_string(), json!(row.get::<_, String>(0)));
    out.insert("name".to_string(), json!(row.get::<_, String>(1)));
    out.insert("version".to_string(), json!(row.get::<_, String>(2)));
    out.insert(
        "publisher".to_string(),
        json!({ "id": row.get::<_, String>(3), "namespace": row.get::<_, String>(4) }),
    );
    out.insert("keyFingerprint".to_string(), json!(row.get::<_, String>(5)));
    out.insert(
        "publisherControlEpoch".to_string(),
        json!(row.get::<_, i64>(6).max(0)),
    );
    out.insert("artifactSha256".to_string(), json!(artifact_sha256));
    out.insert("manifestSha256".to_string(), json!(row.get::<_, String>(8)));
    out.insert("runtimeClass".to_string(), json!(row.get::<_, String>(10)));
    out.insert("status".to_string(), json!(row.get::<_, String>(11)));
    if let Some(reason) = row.get::<_, Option<String>>(12) {
        out.insert("disabledReason".to_string(), json!(reason));
    }
    out.insert("schemaVersion".to_string(), json!(row.get::<_, i32>(13)));
    out.insert("installedAtMs".to_string(), json!(row.get::<_, i64>(14)));
    out.insert("updatedAtMs".to_string(), json!(row.get::<_, i64>(15)));
    if let Some(uninstalled) = row.get::<_, Option<i64>>(16) {
        out.insert("uninstalledAtMs".to_string(), json!(uninstalled));
    }
    out.insert("manifest".to_string(), manifest_value);
    out.insert("migrations".to_string(), json!(migrations));
    out.insert("operations".to_string(), json!(operations));
    out.insert("registry".to_string(), registry);
    Ok(Value::Object(out))
}

pub async fn set_global_disabled(
    client: &mut Client,
    app_id: &str,
    disabled: bool,
    reason: Option<&str>,
    actor_type: &str,
    actor_id: Option<&str>,
    request_id: Option<&str>,
) -> Result<Value, PlatformError> {
    if sanitize_app_id(app_id).is_none() {
        return Err(app_err("app.not-found", "未找到应用"));
    }
    let reason_clean: Option<String> = match reason {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.chars().count() > 200 {
                return Err(app_err("app.shape", "禁用原因不得超过 200 字"));
            }
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        None => None,
    };
    let tx = begin_scoped_tx(client, &DbScope::Maintenance)
        .await
        .map_err(|_| app_err("app.lifecycle", "无法开启应用生命周期事务"))?;
    let outcome: Result<(Value, bool), PlatformError> = async {
        let row = tx
            .query_opt(
                "SELECT name, version, status FROM hivepost_platform.server_apps \
                 WHERE app_id = $1 FOR UPDATE",
                &[&app_id],
            )
            .await
            .map_err(|_| internal_error())?
            .ok_or_else(|| app_err("app.not-found", "未找到应用"))?;
        let name: String = row.get(0);
        let version: String = row.get(1);
        let status: String = row.get(2);
        let target_status = if disabled { "disabled" } else { "installed" };
        if status == target_status {
            return Ok((
                json!({
                    "appId": app_id,
                    "name": name,
                    "version": version,
                    "status": status,
                    "idempotent": true,
                }),
                false,
            ));
        }
        match (disabled, status.as_str()) {
            (true, "installed") | (false, "disabled") => {}
            _ => return Err(app_err("app.lifecycle", "应用当前状态不允许该全局启停转换")),
        }
        if disabled {
            tx.execute(
                "UPDATE hivepost_platform.server_apps SET status = 'disabled', \
                 disabled_reason = $2, updated_at = now() WHERE app_id = $1",
                &[&app_id, &reason_clean],
            )
            .await
            .map_err(|_| app_err("app.lifecycle", "更新应用全局状态失败"))?;
        } else {
            tx.execute(
                "UPDATE hivepost_platform.server_apps SET status = 'installed', \
                 disabled_reason = NULL, updated_at = now() WHERE app_id = $1",
                &[&app_id],
            )
            .await
            .map_err(|_| app_err("app.lifecycle", "更新应用全局状态失败"))?;
        }
        let kind = if disabled { "disable" } else { "enable" };
        insert_operation_tx(
            &tx,
            app_id,
            kind,
            Some(&version),
            Some(&version),
            "succeeded",
            None,
            actor_type,
            actor_id,
            request_id,
        )
        .await?;
        let action = if disabled {
            "app.global-disabled"
        } else {
            "app.global-enabled"
        };
        let detail = AuditDetail {
            app_id: Some(app_id.to_string()),
            app_version: Some(version.clone()),
            ..Default::default()
        };
        write_instance_audit_tx(
            &tx,
            action,
            "success",
            actor_type,
            actor_id,
            request_id,
            Some(app_id),
            &detail,
        )
        .await
        .map_err(|_| app_err("app.lifecycle", "写入全局状态审计失败"))?;
        let mut out = Map::new();
        out.insert("appId".to_string(), json!(app_id));
        out.insert("name".to_string(), json!(name));
        out.insert("version".to_string(), json!(version));
        out.insert("status".to_string(), json!(target_status));
        if let Some(reason) = reason_clean {
            if disabled {
                out.insert("disabledReason".to_string(), json!(reason));
            }
        }
        out.insert("idempotent".to_string(), json!(false));
        Ok((Value::Object(out), true))
    }
    .await;
    match outcome {
        Ok((value, changed)) => {
            tx.commit()
                .await
                .map_err(|_| app_err("app.lifecycle", "提交应用全局状态失败"))?;
            let _ = changed;
            Ok(value)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    }
}

pub async fn uninstall_app_retained(
    client: &mut Client,
    app_id: &str,
    confirm: &str,
    actor_type: &str,
    actor_id: Option<&str>,
    request_id: Option<&str>,
) -> Result<Value, PlatformError> {
    if confirm != app_id {
        return Err(app_err("app.shape", "卸载确认参数与 appId 不一致"));
    }
    if sanitize_app_id(app_id).is_none() {
        return Err(app_err("app.not-found", "未找到应用"));
    }
    let tx = begin_scoped_tx(client, &DbScope::Maintenance)
        .await
        .map_err(|_| app_err("app.lifecycle", "无法开启应用生命周期事务"))?;
    let outcome: Result<Value, PlatformError> = async {
        let row = tx
            .query_opt(
                "SELECT name, version, status FROM hivepost_platform.server_apps \
                 WHERE app_id = $1 FOR UPDATE",
                &[&app_id],
            )
            .await
            .map_err(|_| internal_error())?
            .ok_or_else(|| app_err("app.not-found", "未找到应用"))?;
        let name: String = row.get(0);
        let version: String = row.get(1);
        let status: String = row.get(2);
        if status == "uninstalled_retained" {
            return Ok(json!({
                "appId": app_id,
                "name": name,
                "version": version,
                "status": "uninstalled_retained",
                "idempotent": true,
                "retainedWorkspaces": 0,
            }));
        }
        if !matches!(status.as_str(), "installed" | "disabled") {
            return Err(app_err("app.lifecycle", "应用当前状态不允许卸载"));
        }
        let retained = tx
            .execute(
                "UPDATE hivepost_platform.workspace_apps SET status = 'retained', \
                 updated_at = now() WHERE app_id = $1",
                &[&app_id],
            )
            .await
            .map_err(|_| app_err("app.lifecycle", "更新工作区保留状态失败"))?;
        tx.execute(
            "UPDATE hivepost_platform.server_apps SET status = 'uninstalled_retained', \
             uninstalled_at = now(), disabled_reason = NULL, updated_at = now() WHERE app_id = $1",
            &[&app_id],
        )
        .await
        .map_err(|_| app_err("app.lifecycle", "更新应用卸载状态失败"))?;
        insert_operation_tx(
            &tx,
            app_id,
            "uninstall",
            Some(&version),
            Some(&version),
            "succeeded",
            None,
            actor_type,
            actor_id,
            request_id,
        )
        .await?;
        let detail = AuditDetail {
            app_id: Some(app_id.to_string()),
            app_version: Some(version.clone()),
            counts: Some(retained as i64),
            ..Default::default()
        };
        write_instance_audit_tx(
            &tx,
            "app.uninstall",
            "success",
            actor_type,
            actor_id,
            request_id,
            Some(app_id),
            &detail,
        )
        .await
        .map_err(|_| app_err("app.lifecycle", "写入卸载审计失败"))?;
        Ok(json!({
            "appId": app_id,
            "name": name,
            "version": version,
            "status": "uninstalled_retained",
            "idempotent": false,
            "retainedWorkspaces": retained,
        }))
    }
    .await;
    match outcome {
        Ok(value) => {
            tx.commit()
                .await
                .map_err(|_| app_err("app.lifecycle", "提交卸载保留事务失败"))?;
            Ok(value)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    }
}

pub async fn purge_app_schema(
    client: &mut Client,
    app_id: &str,
    confirm: &str,
    actor_type: &str,
    actor_id: Option<&str>,
    request_id: Option<&str>,
) -> Result<Value, PlatformError> {
    if confirm != app_id {
        return Err(app_err("app.shape", "清理确认参数与 appId 不一致"));
    }
    let schema = app_schema_name(app_id)?;
    let tx = begin_scoped_tx(client, &DbScope::Maintenance)
        .await
        .map_err(|_| app_err("app.lifecycle", "无法开启应用生命周期事务"))?;
    let outcome: Result<Value, PlatformError> = async {
        let row = tx
            .query_opt(
                "SELECT version, status, artifact_sha256 FROM hivepost_platform.server_apps \
                 WHERE app_id = $1 FOR UPDATE",
                &[&app_id],
            )
            .await
            .map_err(|_| internal_error())?
            .ok_or_else(|| app_err("app.not-found", "未找到应用"))?;
        let version: String = row.get(0);
        let status: String = row.get(1);
        let artifact: String = row.get(2);
        if status != "uninstalled_retained" {
            return Err(app_err(
                "app.lifecycle",
                "仅已卸载保留态应用可清理残留 schema",
            ));
        }
        let remaining: i64 = tx
            .query_one(
                "SELECT count(*)::bigint FROM hivepost_platform.workspace_apps WHERE app_id = $1",
                &[&app_id],
            )
            .await
            .map_err(|_| internal_error())?
            .get(0);
        if remaining > 0 {
            return Err(app_err(
                "app.lifecycle",
                "仍有工作区保留应用数据，拒绝清理应用 schema",
            ));
        }
        tx.batch_execute(&format!(
            "DROP SCHEMA IF EXISTS \"{}\" CASCADE",
            schema.replace('"', "\"\"")
        ))
        .await
        .map_err(|_| app_err("app.lifecycle", "清理应用 schema 失败"))?;
        tx.execute(
            "DELETE FROM hivepost_platform.server_app_migrations WHERE app_id = $1",
            &[&app_id],
        )
        .await
        .map_err(|_| app_err("app.lifecycle", "清理应用迁移记录失败"))?;
        tx.execute(
            "DELETE FROM hivepost_platform.server_apps WHERE app_id = $1",
            &[&app_id],
        )
        .await
        .map_err(|_| app_err("app.lifecycle", "删除应用安装记录失败"))?;
        let detail = AuditDetail {
            app_id: Some(app_id.to_string()),
            app_version: Some(version.clone()),
            artifact_sha256: Some(artifact),
            ..Default::default()
        };
        write_instance_audit_tx(
            &tx,
            "app.schema-purged",
            "success",
            actor_type,
            actor_id,
            request_id,
            Some(app_id),
            &detail,
        )
        .await
        .map_err(|_| app_err("app.lifecycle", "写入清理审计失败"))?;
        Ok(json!({
            "appId": app_id,
            "appVersion": version,
            "schemaPurged": true,
            "schemaName": schema,
        }))
    }
    .await;
    match outcome {
        Ok(value) => {
            tx.commit()
                .await
                .map_err(|_| app_err("app.lifecycle", "提交应用 schema 清理失败"))?;
            Ok(value)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    }
}

// ───────────────────────── 工作区级治理（列表/启停/重同意/导出/删除） ─────────────────────────

async fn workspace_gate_tx(tx: &Transaction<'_>, workspace_id: &str) -> Result<(), PlatformError> {
    let row = tx
        .query_opt(
            "SELECT status, content_restricted FROM hivepost_platform.workspaces WHERE id = $1",
            &[&workspace_id],
        )
        .await
        .map_err(|_| internal_error())?;
    let Some(row) = row else {
        return Err(app_err("workspace.forbidden", "工作区不存在或无权访问"));
    };
    let status: String = row.get(0);
    let restricted: bool = row.get(1);
    if status == "deleted" || restricted {
        return Err(app_err("workspace.deleted", "工作区已删除或内容访问受限"));
    }
    Ok(())
}

async fn membership_role_tx(
    tx: &Transaction<'_>,
    workspace_id: &str,
    account_id: &str,
) -> Result<String, PlatformError> {
    let row = tx
        .query_opt(
            "SELECT role_id, status FROM hivepost_platform.workspace_memberships \
             WHERE workspace_id = $1 AND account_id = $2",
            &[&workspace_id, &account_id],
        )
        .await
        .map_err(|_| internal_error())?;
    let Some(row) = row else {
        return Err(app_err("workspace.forbidden", "工作区不存在或无权访问"));
    };
    let role_id: String = row.get(0);
    let status: String = row.get(1);
    if status != "active" {
        return Err(app_err("workspace.forbidden", "工作区不存在或无权访问"));
    }
    Ok(role_id)
}

async fn require_owner_or_admin(
    tx: &Transaction<'_>,
    workspace_id: &str,
    account_id: &str,
) -> Result<(), PlatformError> {
    let role = membership_role_tx(tx, workspace_id, account_id).await?;
    if !matches!(role.as_str(), "workspace_owner" | "workspace_admin") {
        return Err(app_err(
            "app.permission-denied",
            "仅工作区所有者或管理员可管理应用",
        ));
    }
    Ok(())
}

fn validate_granted_capabilities(
    manifest: &AppManifest,
    granted: &[String],
) -> Result<(), PlatformError> {
    if granted.len() > 8 {
        return Err(app_err("app.capability-denied", "授权能力数量超限"));
    }
    for (index, capability_id) in granted.iter().enumerate() {
        if capability_id.is_empty() || capability_id.len() > 64 {
            return Err(app_err("app.capability-denied", "授权能力标识非法"));
        }
        if granted[..index].iter().any(|seen| seen == capability_id) {
            return Err(app_err("app.capability-denied", "授权能力重复"));
        }
        if capability_id != DB_QUERY_CAPABILITY || manifest.capability(capability_id).is_none() {
            return Err(app_err(
                "app.capability-denied",
                "授权能力超出清单声明或平台白名单",
            ));
        }
    }
    Ok(())
}

/// 工作区应用列表（active 成员可读摘要；不含授权细项/内部原因/数据行）。
pub async fn list_workspace_apps(
    client: &mut Client,
    workspace_id: &str,
    account_id: &str,
) -> Result<Value, PlatformError> {
    let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.to_string()))
        .await
        .map_err(|_| internal_error())?;
    let outcome: Result<Value, PlatformError> = async {
        workspace_gate_tx(&tx, workspace_id).await?;
        let _role = membership_role_tx(&tx, workspace_id, account_id).await?;
        let rows = tx
            .query(
                "SELECT s.app_id, s.name, s.version, s.publisher_id, s.namespace, s.status, \
                        w.status, w.enabled_version \
                 FROM hivepost_platform.server_apps s \
                 LEFT JOIN hivepost_platform.workspace_apps w \
                   ON w.app_id = s.app_id AND w.workspace_id = $1 \
                 ORDER BY s.app_id ASC",
                &[&workspace_id],
            )
            .await
            .map_err(|_| internal_error())?;
        let apps: Vec<Value> = rows
            .into_iter()
            .map(|row| {
                let mut map = Map::new();
                map.insert("appId".to_string(), json!(row.get::<_, String>(0)));
                map.insert("name".to_string(), json!(row.get::<_, String>(1)));
                map.insert("version".to_string(), json!(row.get::<_, String>(2)));
                map.insert(
                    "publisher".to_string(),
                    json!({
                        "id": row.get::<_, String>(3),
                        "namespace": row.get::<_, String>(4),
                    }),
                );
                map.insert(
                    "installedStatus".to_string(),
                    json!(row.get::<_, String>(5)),
                );
                if let Some(status) = row.get::<_, Option<String>>(6) {
                    map.insert("workspaceStatus".to_string(), json!(status));
                }
                if let Some(enabled_version) = row.get::<_, Option<String>>(7) {
                    map.insert("enabledVersion".to_string(), json!(enabled_version));
                }
                Value::Object(map)
            })
            .collect();
        Ok(json!({ "workspaceId": workspace_id, "apps": apps }))
    }
    .await;
    match outcome {
        Ok(value) => {
            tx.commit().await.map_err(|_| internal_error())?;
            Ok(value)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    }
}

#[derive(Debug, Clone)]
pub struct WorkspaceAppUpdate {
    pub enabled: bool,
    pub consent: Option<bool>,
    pub granted_capabilities: Option<Vec<String>>,
    pub granted_data_domains: Option<Vec<String>>,
}

pub async fn set_workspace_app(
    client: &mut Client,
    runtime: &AppRuntimeRegistry,
    registry_path: Option<&Path>,
    workspace_id: &str,
    app_id: &str,
    account_id: &str,
    request_id: &str,
    update: &WorkspaceAppUpdate,
) -> Result<Value, PlatformError> {
    if sanitize_app_id(app_id).is_none() {
        return Err(app_err("app.not-found", "未找到应用"));
    }
    let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.to_string()))
        .await
        .map_err(|_| internal_error())?;
    let mut failure_version: Option<String> = None;
    let outcome: Result<Value, PlatformError> = async {
        workspace_gate_tx(&tx, workspace_id).await?;
        require_owner_or_admin(&tx, workspace_id, account_id).await?;
        let server_row = tx
            .query_opt(
                "SELECT version, status, artifact_sha256, manifest_json \
                 FROM hivepost_platform.server_apps WHERE app_id = $1 FOR UPDATE",
                &[&app_id],
            )
            .await
            .map_err(|_| internal_error())?
            .ok_or_else(|| app_err("app.not-found", "未找到应用"))?;
        let version: String = server_row.get(0);
        let server_status: String = server_row.get(1);
        let artifact_sha256: String = server_row.get(2);
        let manifest_json: String = server_row.get(3);
        let manifest = parse_app_manifest(manifest_json.as_bytes()).map_err(|error| {
            if error.code == "app.compat" {
                error
            } else {
                app_err("app.migration", "应用清单不可用")
            }
        })?;
        if manifest.id != app_id || manifest.version != version {
            return Err(app_err("app.migration", "应用安装记录与清单不一致"));
        }
        failure_version = Some(version.clone());
        if update.enabled {
            // 保留态先于实例状态判断：保留态只能走重装→disabled→重新同意启用。
            let existing = tx
                .query_opt(
                    "SELECT status FROM hivepost_platform.workspace_apps \
                     WHERE workspace_id = $1 AND app_id = $2 FOR UPDATE",
                    &[&workspace_id, &app_id],
                )
                .await
                .map_err(|_| internal_error())?;
            let prior_status = existing.as_ref().map(|row| row.get::<_, String>(0));
            if prior_status.as_deref() == Some("retained") {
                return Err(app_err(
                    "app.lifecycle",
                    "保留态应用需重装后重新同意启用",
                ));
            }
            if server_status != "installed" {
                return Err(app_err("app.not-enabled", "应用未安装或已被实例全局禁用"));
            }
            runtime.validate_module(&manifest)?;
            check_app_registry_path(registry_path, &manifest, &artifact_sha256)?;
            let schema = app_schema_name(app_id)?;
            validate_app_schema_for_manifest(&tx, &schema, &manifest).await?;
            if update.consent != Some(true) {
                return Err(app_err("app.shape", "启用或重同意必须显式 consent:true"));
            }
            let Some(capabilities) = update.granted_capabilities.as_ref() else {
                return Err(app_err("app.shape", "缺少 grantedCapabilities"));
            };
            validate_granted_capabilities(&manifest, capabilities)?;
            let Some(domains) = update.granted_data_domains.as_ref() else {
                return Err(app_err("app.shape", "缺少 grantedDataDomains"));
            };
            if domains.len() != 1 || domains[0] != "app-data" {
                return Err(app_err(
                    "app.data-domain-denied",
                    "仅允许授权 app-data 数据域",
                ));
            }
            let consent = compute_app_consent_sha256(&manifest)?;
            let capabilities_value = json!(capabilities);
            tx.execute(
                "INSERT INTO hivepost_platform.workspace_apps \
                 (workspace_id, app_id, status, enabled_version, consent_sha256, \
                  granted_capabilities, granted_data_domains, consented_by, consented_at, \
                  updated_by, updated_at, created_at) \
                 VALUES ($1, $2, 'enabled', $3, $4, $5, '[\"app-data\"]'::jsonb, $6, now(), $6, now(), now()) \
                 ON CONFLICT (workspace_id, app_id) DO UPDATE SET \
                  status = 'enabled', enabled_version = EXCLUDED.enabled_version, \
                  consent_sha256 = EXCLUDED.consent_sha256, \
                  granted_capabilities = EXCLUDED.granted_capabilities, \
                  granted_data_domains = EXCLUDED.granted_data_domains, \
                  consented_by = EXCLUDED.consented_by, consented_at = now(), \
                  updated_by = EXCLUDED.updated_by, updated_at = now()",
                &[
                    &workspace_id,
                    &app_id,
                    &manifest.version,
                    &consent,
                    &capabilities_value,
                    &account_id,
                ],
            )
            .await
            .map_err(|_| app_err("app.lifecycle", "写入工作区应用启用状态失败"))?;
            if manifest.lifecycle.tenant_provision {
                let module = runtime
                    .module(&manifest.entry.runtime_module)
                    .ok_or_else(|| app_err("app.compat", "应用运行时模块未编入当前服务端"))?;
                let sdk = AppSdk::open_for_hook(&tx, &manifest, workspace_id)
                    .await
                    .map_err(|_| app_err("app.hook", "应用开通钩子无法执行"))?;
                let hook_ctx = AppHookContext::new(
                    account_id,
                    workspace_id,
                    &manifest.id,
                    &manifest.version,
                    request_id,
                    sdk,
                );
                failure_version = Some(manifest.version.clone());
                let _ = execute_hook(HookKind::Provision, &module, hook_ctx).await?;
            }
            let action = if prior_status.as_deref() == Some("needs-reconsent") {
                "app.reconsented"
            } else {
                "app.enabled"
            };
            let detail = AuditDetail {
                app_id: Some(app_id.to_string()),
                app_version: Some(manifest.version.clone()),
                artifact_sha256: Some(artifact_sha256.clone()),
                ..Default::default()
            };
            write_workspace_audit_tx(
                &tx,
                workspace_id,
                action,
                "success",
                "account",
                Some(account_id),
                Some(request_id),
                Some(app_id),
                &detail,
            )
            .await
            .map_err(|_| app_err("app.lifecycle", "写入工作区应用审计失败"))?;
            Ok(json!({
                "appId": app_id,
                "workspaceId": workspace_id,
                "status": "enabled",
                "enabledVersion": manifest.version,
                "consentSha256": consent,
                "grantedCapabilities": capabilities,
                "grantedDataDomains": ["app-data"],
            }))
        } else {
            let existing = tx
                .query_opt(
                    "SELECT status FROM hivepost_platform.workspace_apps \
                     WHERE workspace_id = $1 AND app_id = $2 FOR UPDATE",
                    &[&workspace_id, &app_id],
                )
                .await
                .map_err(|_| internal_error())?;
            let Some(existing) = existing else {
                return Ok(json!({
                    "appId": app_id,
                    "workspaceId": workspace_id,
                    "status": "disabled",
                    "idempotent": true,
                }));
            };
            let status: String = existing.get(0);
            match status.as_str() {
                "disabled" => Ok(json!({
                    "appId": app_id,
                    "workspaceId": workspace_id,
                    "status": "disabled",
                    "idempotent": true,
                })),
                "enabled" | "needs-reconsent" => {
                    tx.execute(
                        "UPDATE hivepost_platform.workspace_apps SET status = 'disabled', \
                         updated_by = $3, updated_at = now() \
                         WHERE workspace_id = $1 AND app_id = $2",
                        &[&workspace_id, &app_id, &account_id],
                    )
                    .await
                    .map_err(|_| app_err("app.lifecycle", "更新工作区应用禁用状态失败"))?;
                    let detail = AuditDetail {
                        app_id: Some(app_id.to_string()),
                        app_version: Some(version.clone()),
                        ..Default::default()
                    };
                    write_workspace_audit_tx(
                        &tx,
                        workspace_id,
                        "app.disabled",
                        "success",
                        "account",
                        Some(account_id),
                        Some(request_id),
                        Some(app_id),
                        &detail,
                    )
                    .await
                    .map_err(|_| app_err("app.lifecycle", "写入工作区应用审计失败"))?;
                    Ok(json!({
                        "appId": app_id,
                        "workspaceId": workspace_id,
                        "status": "disabled",
                        "idempotent": false,
                    }))
                }
                "retained" => Err(app_err(
                    "app.lifecycle",
                    "保留态应用不能直接启用或禁用",
                )),
                _ => Err(app_err("app.lifecycle", "工作区应用状态非法")),
            }
        }
    }
    .await;
    match outcome {
        Ok(value) => {
            tx.commit()
                .await
                .map_err(|_| app_err("app.lifecycle", "提交工作区应用状态失败"))?;
            Ok(value)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            let audit_action = match error.code {
                "app.hook" => Some("app.hook-failed"),
                "app.migration" => Some("app.migration-failed"),
                _ => None,
            };
            if let Some(action) = audit_action {
                let detail = AuditDetail {
                    app_id: Some(app_id.to_string()),
                    app_version: failure_version,
                    code: Some(error.code),
                    ..Default::default()
                };
                let _ = write_workspace_audit_standalone(
                    client,
                    workspace_id,
                    action,
                    "failure",
                    "account",
                    Some(account_id),
                    Some(request_id),
                    Some(app_id),
                    &detail,
                )
                .await;
            }
            Err(error)
        }
    }
}

#[derive(Debug, Clone)]
pub struct AppExportResult {
    pub document: Value,
    pub bytes: Vec<u8>,
}

/// Owner/Admin 显式导出（运行 exportHook；响应不写日志/审计正文，仅摘要）。
pub async fn export_workspace_app(
    client: &mut Client,
    runtime: &AppRuntimeRegistry,
    workspace_id: &str,
    app_id: &str,
    account_id: &str,
    request_id: &str,
) -> Result<AppExportResult, PlatformError> {
    if sanitize_app_id(app_id).is_none() {
        return Err(app_err("app.not-found", "未找到应用"));
    }
    let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.to_string()))
        .await
        .map_err(|_| internal_error())?;
    let mut failure_version: Option<String> = None;
    let outcome: Result<AppExportResult, PlatformError> = async {
        workspace_gate_tx(&tx, workspace_id).await?;
        require_owner_or_admin(&tx, workspace_id, account_id).await?;
        let server_row = tx
            .query_opt(
                "SELECT version, artifact_sha256, manifest_sha256, manifest_json \
                 FROM hivepost_platform.server_apps WHERE app_id = $1",
                &[&app_id],
            )
            .await
            .map_err(|_| internal_error())?
            .ok_or_else(|| app_err("app.not-found", "未找到应用"))?;
        let version: String = server_row.get(0);
        let artifact_sha256: String = server_row.get(1);
        let manifest_sha256: String = server_row.get(2);
        let manifest_json: String = server_row.get(3);
        let manifest = parse_app_manifest(manifest_json.as_bytes()).map_err(|error| {
            if error.code == "app.compat" {
                error
            } else {
                app_err("app.migration", "应用清单不可用")
            }
        })?;
        if manifest.id != app_id || manifest.version != version {
            return Err(app_err("app.migration", "应用安装记录与清单不一致"));
        }
        failure_version = Some(version.clone());
        runtime.validate_module(&manifest)?;
        let workspace_row = tx
            .query_opt(
                "SELECT status FROM hivepost_platform.workspace_apps \
                 WHERE workspace_id = $1 AND app_id = $2 FOR UPDATE",
                &[&workspace_id, &app_id],
            )
            .await
            .map_err(|_| internal_error())?
            .ok_or_else(|| app_err("app.not-enabled", "工作区未启用该应用"))?;
        let status: String = workspace_row.get(0);
        if !matches!(
            status.as_str(),
            "enabled" | "disabled" | "needs-reconsent" | "retained"
        ) {
            return Err(app_err("app.not-enabled", "工作区应用状态不允许导出"));
        }
        let schema = app_schema_name(app_id)?;
        validate_app_schema_for_manifest(&tx, &schema, &manifest).await?;
        let module = runtime
            .module(&manifest.entry.runtime_module)
            .ok_or_else(|| app_err("app.compat", "应用运行时模块未编入当前服务端"))?;
        let sdk = AppSdk::open_for_hook(&tx, &manifest, workspace_id)
            .await
            .map_err(|_| app_err("app.hook", "应用导出钩子无法执行"))?;
        let hook_ctx = AppHookContext::new(
            account_id,
            workspace_id,
            &manifest.id,
            &manifest.version,
            request_id,
            sdk,
        );
        let data = execute_hook(HookKind::Export, &module, hook_ctx).await?;
        let Some(data_map) = data.as_object() else {
            return Err(app_err("app.hook", "应用导出钩子返回结构非法"));
        };
        let mut counts: i64 = 0;
        for value in data_map.values() {
            if let Some(items) = value.as_array() {
                counts = counts
                    .checked_add(items.len() as i64)
                    .ok_or_else(|| app_err("app.quota", "导出行数溢出"))?;
            }
        }
        let exported_at_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0);
        let document = json!({
            "format": "hivepost-app-export",
            "schema": 1,
            "appId": manifest.id,
            "appVersion": manifest.version,
            "workspaceId": workspace_id,
            "exportedAtMs": exported_at_ms,
            "manifestSha256": manifest_sha256,
            "data": data,
        });
        let bytes =
            serde_json::to_vec(&document).map_err(|_| app_err("app.hook", "导出内容序列化失败"))?;
        if bytes.len() as u64 > manifest.effective_limits.max_export_bytes {
            return Err(app_err("app.quota", "导出内容超过 maxExportBytes 配额"));
        }
        let sha256 = super::package::sha256_hex_bytes(&bytes);
        let detail = AuditDetail {
            app_id: Some(app_id.to_string()),
            app_version: Some(version.clone()),
            artifact_sha256: Some(artifact_sha256.clone()),
            counts: Some(counts),
            bytes: Some(bytes.len() as u64),
            sha256: Some(sha256),
            ..Default::default()
        };
        write_workspace_audit_tx(
            &tx,
            workspace_id,
            "app.exported",
            "success",
            "account",
            Some(account_id),
            Some(request_id),
            Some(app_id),
            &detail,
        )
        .await
        .map_err(|_| app_err("app.lifecycle", "写入导出审计失败"))?;
        Ok(AppExportResult { document, bytes })
    }
    .await;
    match outcome {
        Ok(result) => {
            tx.commit()
                .await
                .map_err(|_| app_err("app.lifecycle", "提交导出事务失败"))?;
            Ok(result)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            let audit_action = match error.code {
                "app.hook" => Some("app.hook-failed"),
                "app.migration" => Some("app.migration-failed"),
                _ => None,
            };
            if let Some(action) = audit_action {
                let detail = AuditDetail {
                    app_id: Some(app_id.to_string()),
                    app_version: failure_version,
                    code: Some(error.code),
                    ..Default::default()
                };
                let _ = write_workspace_audit_standalone(
                    client,
                    workspace_id,
                    action,
                    "failure",
                    "account",
                    Some(account_id),
                    Some(request_id),
                    Some(app_id),
                    &detail,
                )
                .await;
            }
            Err(error)
        }
    }
}

/// Owner/Admin 显式删除本工作区应用数据（仅 disabled/retained；运行 deleteHook；不自动触发）。
pub async fn delete_workspace_app_data(
    client: &mut Client,
    runtime: &AppRuntimeRegistry,
    workspace_id: &str,
    app_id: &str,
    account_id: &str,
    request_id: &str,
    confirm: &str,
) -> Result<Value, PlatformError> {
    if confirm != app_id {
        return Err(app_err("app.shape", "删除确认参数与 appId 不一致"));
    }
    if sanitize_app_id(app_id).is_none() {
        return Err(app_err("app.not-found", "未找到应用"));
    }
    let tx = begin_scoped_tx(client, &DbScope::Workspace(workspace_id.to_string()))
        .await
        .map_err(|_| internal_error())?;
    let mut failure_version: Option<String> = None;
    let outcome: Result<Value, PlatformError> = async {
        workspace_gate_tx(&tx, workspace_id).await?;
        require_owner_or_admin(&tx, workspace_id, account_id).await?;
        let server_row = tx
            .query_opt(
                "SELECT version, artifact_sha256, manifest_json \
                 FROM hivepost_platform.server_apps WHERE app_id = $1",
                &[&app_id],
            )
            .await
            .map_err(|_| internal_error())?
            .ok_or_else(|| app_err("app.not-found", "未找到应用"))?;
        let version: String = server_row.get(0);
        let artifact_sha256: String = server_row.get(1);
        let manifest_json: String = server_row.get(2);
        let manifest = parse_app_manifest(manifest_json.as_bytes()).map_err(|error| {
            if error.code == "app.compat" {
                error
            } else {
                app_err("app.migration", "应用清单不可用")
            }
        })?;
        if manifest.id != app_id || manifest.version != version {
            return Err(app_err("app.migration", "应用安装记录与清单不一致"));
        }
        failure_version = Some(version.clone());
        runtime.validate_module(&manifest)?;
        let workspace_row = tx
            .query_opt(
                "SELECT status FROM hivepost_platform.workspace_apps \
                 WHERE workspace_id = $1 AND app_id = $2 FOR UPDATE",
                &[&workspace_id, &app_id],
            )
            .await
            .map_err(|_| internal_error())?
            .ok_or_else(|| app_err("app.not-enabled", "工作区未启用该应用"))?;
        let status: String = workspace_row.get(0);
        if !matches!(status.as_str(), "disabled" | "retained") {
            return Err(app_err(
                "app.lifecycle",
                "仅禁用或保留态应用可删除本工作区数据",
            ));
        }
        let schema = app_schema_name(app_id)?;
        validate_app_schema_for_manifest(&tx, &schema, &manifest).await?;
        let module = runtime
            .module(&manifest.entry.runtime_module)
            .ok_or_else(|| app_err("app.compat", "应用运行时模块未编入当前服务端"))?;
        let sdk = AppSdk::open_for_hook(&tx, &manifest, workspace_id)
            .await
            .map_err(|_| app_err("app.hook", "应用删除钩子无法执行"))?;
        let hook_ctx = AppHookContext::new(
            account_id,
            workspace_id,
            &manifest.id,
            &manifest.version,
            request_id,
            sdk,
        );
        let result = execute_hook(HookKind::Delete, &module, hook_ctx).await?;
        let counts = result
            .as_object()
            .and_then(|map| {
                let entries = map.get("entries").and_then(Value::as_i64).unwrap_or(0);
                let categories = map.get("categories").and_then(Value::as_i64).unwrap_or(0);
                entries.checked_add(categories)
            })
            .ok_or_else(|| app_err("app.hook", "应用删除钩子返回结构非法"))?;
        if status == "retained" {
            tx.execute(
                "DELETE FROM hivepost_platform.workspace_apps \
                 WHERE workspace_id = $1 AND app_id = $2",
                &[&workspace_id, &app_id],
            )
            .await
            .map_err(|_| app_err("app.lifecycle", "移除保留工作区应用行失败"))?;
        }
        let detail = AuditDetail {
            app_id: Some(app_id.to_string()),
            app_version: Some(version.clone()),
            artifact_sha256: Some(artifact_sha256.clone()),
            counts: Some(counts),
            ..Default::default()
        };
        write_workspace_audit_tx(
            &tx,
            workspace_id,
            "app.data.deleted",
            "success",
            "account",
            Some(account_id),
            Some(request_id),
            Some(app_id),
            &detail,
        )
        .await
        .map_err(|_| app_err("app.lifecycle", "写入删除数据审计失败"))?;
        Ok(json!({
            "appId": app_id,
            "workspaceId": workspace_id,
            "status": if status == "retained" { "removed" } else { "disabled" },
            "counts": counts,
        }))
    }
    .await;
    match outcome {
        Ok(value) => {
            tx.commit()
                .await
                .map_err(|_| app_err("app.lifecycle", "提交删除数据事务失败"))?;
            Ok(value)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            let audit_action = match error.code {
                "app.hook" => Some("app.hook-failed"),
                "app.migration" => Some("app.migration-failed"),
                _ => None,
            };
            if let Some(action) = audit_action {
                let detail = AuditDetail {
                    app_id: Some(app_id.to_string()),
                    app_version: failure_version,
                    code: Some(error.code),
                    ..Default::default()
                };
                let _ = write_workspace_audit_standalone(
                    client,
                    workspace_id,
                    action,
                    "failure",
                    "account",
                    Some(account_id),
                    Some(request_id),
                    Some(app_id),
                    &detail,
                )
                .await;
            }
            Err(error)
        }
    }
}

// ───────────────────────── CLI 运维包装（连接/注册表/内置模块） ─────────────────────────

async fn cli_client(database_url: &str) -> Result<Client, PlatformError> {
    let config = DatabaseConfig::parse(database_url)?;
    connect_verified(&config).await
}

/// CLI：安装第一方应用包（重复同包幂等；已安装升级走 `app-upgrade`）。
pub async fn cli_app_install(
    database_url: &str,
    data_dir: &Path,
    package_dir: &Path,
    registry_path: &Path,
    confirm_destructive: bool,
) -> Result<AppLifecycleReport, PlatformError> {
    let registry = load_publisher_registry(registry_path)?;
    let mut client = cli_client(database_url).await?;
    let runtime = crate::first_party_apps::builtin_registry();
    apply_package_from_dir(
        &mut client,
        data_dir,
        package_dir,
        &registry,
        confirm_destructive,
        None,
        &runtime,
        PackageMode::Install,
        "service",
        Some("hivepost-server-ops"),
        None,
    )
    .await
}

/// CLI：升级/重装第一方应用包（严格版本递增；破坏性迁移需确认 + 升级前备份）。
pub async fn cli_app_upgrade(
    database_url: &str,
    data_dir: &Path,
    package_dir: &Path,
    registry_path: &Path,
    confirm_destructive: bool,
    pre_upgrade_backup: Option<&Path>,
) -> Result<AppLifecycleReport, PlatformError> {
    let registry = load_publisher_registry(registry_path)?;
    let mut client = cli_client(database_url).await?;
    let runtime = crate::first_party_apps::builtin_registry();
    apply_package_from_dir(
        &mut client,
        data_dir,
        package_dir,
        &registry,
        confirm_destructive,
        pre_upgrade_backup,
        &runtime,
        PackageMode::Upgrade,
        "service",
        Some("hivepost-server-ops"),
        None,
    )
    .await
}

pub async fn cli_app_list(database_url: &str) -> Result<Value, PlatformError> {
    let mut client = cli_client(database_url).await?;
    let apps = list_apps(&mut client).await?;
    Ok(json!({ "apps": apps }))
}

pub async fn cli_app_disable(
    database_url: &str,
    app_id: &str,
    reason: Option<&str>,
) -> Result<Value, PlatformError> {
    let mut client = cli_client(database_url).await?;
    set_global_disabled(
        &mut client,
        app_id,
        true,
        reason,
        "service",
        Some("hivepost-server-ops"),
        None,
    )
    .await
}

pub async fn cli_app_enable(database_url: &str, app_id: &str) -> Result<Value, PlatformError> {
    let mut client = cli_client(database_url).await?;
    set_global_disabled(
        &mut client,
        app_id,
        false,
        None,
        "service",
        Some("hivepost-server-ops"),
        None,
    )
    .await
}

pub async fn cli_app_uninstall(
    database_url: &str,
    app_id: &str,
    confirm: &str,
) -> Result<Value, PlatformError> {
    let mut client = cli_client(database_url).await?;
    uninstall_app_retained(
        &mut client,
        app_id,
        confirm,
        "service",
        Some("hivepost-server-ops"),
        None,
    )
    .await
}

pub async fn cli_app_purge_schema(
    database_url: &str,
    app_id: &str,
    confirm: &str,
) -> Result<Value, PlatformError> {
    let mut client = cli_client(database_url).await?;
    purge_app_schema(
        &mut client,
        app_id,
        confirm,
        "service",
        Some("hivepost-server-ops"),
        None,
    )
    .await
}

/// 供恢复流程写入快照时复用的冲突错误包装（保持单一实现入口）。
#[allow(dead_code)]
pub(crate) fn write_restore_snapshot_files(
    data_dir: &Path,
    app_id: &str,
    artifact_sha256: &str,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(PathBuf, bool), PlatformError> {
    write_snapshot_files(
        data_dir,
        app_id,
        artifact_sha256,
        files,
        "server-backup.target-not-empty",
    )
}
