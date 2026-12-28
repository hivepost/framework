//! S2-B 应用窄 SDK 与 `db.query` 能力门控（ADR 0109 §4.1–§4.2）。
//!
//! 应用只能经 [`AppSdk`] 对清单声明集合执行类型化 CRUD/计数：
//! - 每次调用逐项检查清单声明、平台白名单、工作区授权与参数覆盖；
//! - 集合/表/列标识符仅来自清单校验与数据库内省，值一律参数化；
//! - 自动注入并校验 `workspace_id = 当前工作区`，不暴露原始 SQL/裸事务/平台表/内核入口；
//! - 请求与行 JSON 大小、行数配额与查询行数上限 fail-closed。

use super::super::PlatformError;
use super::manifest::{
    app_err, AppManifest, DB_QUERY_CAPABILITY, PLATFORM_MAX_QUERY_ROWS,
    PLATFORM_MAX_ROW_VALUE_JSON_BYTES,
};
use serde_json::Value;
use std::collections::BTreeSet;
use tokio_postgres::Transaction;

fn capability_denied(message: impl Into<String>) -> PlatformError {
    app_err("app.capability-denied", message.into())
}

fn shape_error(message: impl Into<String>) -> PlatformError {
    app_err("app.shape", message.into())
}

fn quota_error(message: impl Into<String>) -> PlatformError {
    app_err("app.quota", message.into())
}

fn not_enabled_error(message: impl Into<String>) -> PlatformError {
    app_err("app.not-enabled", message.into())
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// 能力/集合/操作门控（fail-closed；供运行时网关与 SDK 调用共用）。
pub fn check_db_query_gate(
    manifest: &AppManifest,
    granted_capabilities: &[String],
    collection: &str,
    operation: &str,
) -> Result<(), PlatformError> {
    let Some(declared) = manifest.collection(collection) else {
        return Err(capability_denied("集合未在清单声明"));
    };
    if declared.domain != "app-data" {
        return Err(app_err(
            "app.data-domain-denied",
            "集合不属于 app-data 数据域",
        ));
    }
    if !manifest.data_domains.app_data {
        return Err(app_err(
            "app.data-domain-denied",
            "应用未授权 app-data 数据域",
        ));
    }
    let Some(capability) = manifest.capability(DB_QUERY_CAPABILITY) else {
        return Err(capability_denied("未声明 db.query 能力"));
    };
    if capability.scope != "workspace" {
        return Err(capability_denied("能力 scope 非 workspace"));
    }
    let Some(params) = capability.params.as_ref() else {
        return Err(capability_denied("db.query 能力缺少参数约束"));
    };
    if !params.collections.iter().any(|item| item == collection) {
        return Err(capability_denied(
            "集合未包含在 db.query.params.collections",
        ));
    }
    if !params.operations.iter().any(|item| item == operation) {
        return Err(capability_denied("操作未包含在 db.query.params.operations"));
    }
    if !granted_capabilities
        .iter()
        .any(|item| item == DB_QUERY_CAPABILITY)
    {
        return Err(capability_denied("工作区未授权 db.query 能力"));
    }
    if granted_capabilities.iter().any(|item| {
        item != DB_QUERY_CAPABILITY
            || manifest
                .capability(item)
                .is_none_or(|cap| cap.id != DB_QUERY_CAPABILITY)
    }) {
        return Err(capability_denied("工作区授权能力超出清单或白名单"));
    }
    Ok(())
}

struct TableMeta {
    columns: BTreeSet<String>,
    primary_key: Vec<String>,
}

impl TableMeta {
    fn pk_without_workspace(&self) -> Vec<String> {
        self.primary_key
            .iter()
            .filter(|col| col.as_str() != "workspace_id")
            .cloned()
            .collect()
    }
}

/// 窄 SDK 实例（生命周期绑定在平台工作区作用域事务上）。
pub struct AppSdk<'a, 'c> {
    tx: &'a Transaction<'c>,
    manifest: &'a AppManifest,
    schema: String,
    workspace_id: String,
    granted_capabilities: Vec<String>,
}

impl<'a, 'c> AppSdk<'a, 'c> {
    /// 打开 SDK：要求事务已设 `workspace` 作用域且与工作区一致，应用已安装且当前工作区已启用。
    pub async fn open(
        tx: &'a Transaction<'c>,
        manifest: &'a AppManifest,
        workspace_id: &str,
    ) -> Result<Self, PlatformError> {
        Self::open_inner(tx, manifest, workspace_id, false).await
    }

    /// 生命周期钩子专用打开方式（ADR 0109 §7.1/§5.3）：允许工作区应用处于
    /// `disabled`/`needs-reconsent`/`retained` 与实例 `disabled`/`uninstalled_retained`，
    /// 供 Owner/Admin 数据权利入口（导出/删除）与租户开通钩子使用；能力/SDK 门控不变。
    pub async fn open_for_hook(
        tx: &'a Transaction<'c>,
        manifest: &'a AppManifest,
        workspace_id: &str,
    ) -> Result<Self, PlatformError> {
        Self::open_inner(tx, manifest, workspace_id, true).await
    }

    async fn open_inner(
        tx: &'a Transaction<'c>,
        manifest: &'a AppManifest,
        workspace_id: &str,
        hook: bool,
    ) -> Result<Self, PlatformError> {
        if workspace_id.is_empty() || workspace_id.len() > 128 {
            return Err(shape_error("工作区 id 非法"));
        }
        let scope_row = tx
            .query_one(
                "SELECT current_setting('hivepost.scope_kind', true), \
                        current_setting('hivepost.workspace_id', true)",
                &[],
            )
            .await
            .map_err(|_| not_enabled_error("无法确认工作区作用域"))?;
        let scope_kind: Option<String> = scope_row.get(0);
        let scope_workspace: Option<String> = scope_row.get(1);
        if scope_kind.as_deref() != Some("workspace")
            || scope_workspace.as_deref() != Some(workspace_id)
        {
            return Err(capability_denied("SDK 必须在匹配的工作区作用域事务内使用"));
        }
        let server_row = tx
            .query_opt(
                "SELECT version, status, runtime_class FROM hivepost_platform.server_apps \
                 WHERE app_id = $1",
                &[&manifest.id],
            )
            .await
            .map_err(|_| not_enabled_error("读取应用安装状态失败"))?
            .ok_or_else(|| not_enabled_error("应用未安装"))?;
        let server_version: String = server_row.get(0);
        let server_status: String = server_row.get(1);
        let runtime_class: String = server_row.get(2);
        let server_status_ok = if hook {
            matches!(
                server_status.as_str(),
                "installed" | "disabled" | "uninstalled_retained"
            )
        } else {
            server_status == "installed"
        };
        if !server_status_ok || runtime_class != "first-party" || server_version != manifest.version
        {
            return Err(not_enabled_error("应用未安装/已全局禁用或版本不匹配"));
        }
        let workspace_row = tx
            .query_opt(
                "SELECT status, enabled_version, consent_sha256, granted_capabilities, \
                        granted_data_domains \
                 FROM hivepost_platform.workspace_apps \
                 WHERE workspace_id = $1 AND app_id = $2",
                &[&workspace_id, &manifest.id],
            )
            .await
            .map_err(|_| not_enabled_error("读取工作区应用状态失败"))?
            .ok_or_else(|| not_enabled_error("工作区未启用该应用"))?;
        let status: String = workspace_row.get(0);
        let enabled_version: Option<String> = workspace_row.get(1);
        let consent: Option<String> = workspace_row.get(2);
        let granted_value: Value = workspace_row.get(3);
        let granted_domains: Value = workspace_row.get(4);
        let consent_shape_ok = consent.as_deref().is_none_or(|value| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
        if !consent_shape_ok {
            return Err(not_enabled_error("工作区同意指纹格式非法"));
        }
        if status == "enabled" {
            let expected_consent = super::consent::compute_app_consent_sha256(manifest)?;
            if enabled_version.as_deref() != Some(manifest.version.as_str())
                || consent.as_deref() != Some(expected_consent.as_str())
            {
                return Err(not_enabled_error("工作区应用未启用或需要重新同意"));
            }
        } else if hook {
            if !matches!(status.as_str(), "disabled" | "needs-reconsent" | "retained") {
                return Err(not_enabled_error("工作区应用状态不允许钩子执行"));
            }
        } else {
            return Err(not_enabled_error("工作区应用未启用或需要重新同意"));
        }
        let domains_ok = granted_domains
            .as_array()
            .map(|items| {
                items.len() == 1
                    && items
                        .first()
                        .and_then(Value::as_str)
                        .is_some_and(|value| value == "app-data")
            })
            .unwrap_or(false);
        if !domains_ok {
            return Err(app_err(
                "app.data-domain-denied",
                "工作区未授权 app-data 数据域",
            ));
        }
        let granted_capabilities = parse_granted_capabilities(&granted_value)?;
        for granted in &granted_capabilities {
            if granted != DB_QUERY_CAPABILITY {
                return Err(capability_denied("工作区授权包含未实现或未声明能力"));
            }
            if manifest.capability(granted).is_none() {
                return Err(capability_denied("工作区授权包含未声明能力"));
            }
        }
        let schema = super::manifest::app_schema_name(&manifest.id)?;
        Ok(Self {
            tx,
            manifest,
            schema,
            workspace_id: workspace_id.to_string(),
            granted_capabilities,
        })
    }

    fn gate(&self, collection: &str, operation: &str) -> Result<(), PlatformError> {
        check_db_query_gate(
            self.manifest,
            &self.granted_capabilities,
            collection,
            operation,
        )
    }

    async fn table_meta(&self, collection: &str) -> Result<TableMeta, PlatformError> {
        let column_rows = self
            .tx
            .query(
                "SELECT column_name::text FROM information_schema.columns \
                 WHERE table_schema = $1 AND table_name = $2 ORDER BY ordinal_position",
                &[&self.schema, &collection],
            )
            .await
            .map_err(|_| app_err("app.migration", "应用集合表元数据不可用"))?;
        if column_rows.is_empty() {
            return Err(app_err("app.migration", "应用集合表缺失"));
        }
        let columns: BTreeSet<String> = column_rows
            .into_iter()
            .map(|row| row.get::<_, String>(0))
            .collect();
        if !columns.contains("workspace_id") {
            return Err(app_err("app.migration", "应用集合表缺少 workspace_id"));
        }
        let pk_rows = self
            .tx
            .query(
                "SELECT a.attname::text FROM pg_constraint c \
                 JOIN pg_class tc ON tc.oid = c.conrelid \
                 JOIN pg_namespace tn ON tn.oid = tc.relnamespace \
                 JOIN LATERAL unnest(c.conkey) AS k(attnum) ON true \
                 JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum \
                 WHERE tn.nspname = $1 AND tc.relname = $2 AND c.contype = 'p' \
                 ORDER BY a.attname",
                &[&self.schema, &collection],
            )
            .await
            .map_err(|_| app_err("app.migration", "应用集合表主键元数据不可用"))?;
        let primary_key = pk_rows
            .into_iter()
            .map(|row| row.get::<_, String>(0))
            .collect();
        Ok(TableMeta {
            columns,
            primary_key,
        })
    }

    fn qualified(&self, collection: &str) -> String {
        format!("{}.{}", quote_ident(&self.schema), quote_ident(collection))
    }

    fn validate_row_size(&self, value: &Value) -> Result<(), PlatformError> {
        let bytes = serde_json::to_vec(value)
            .map_err(|_| shape_error("请求 JSON 无法序列化"))?
            .len();
        if bytes > PLATFORM_MAX_ROW_VALUE_JSON_BYTES {
            return Err(quota_error("单行/值 JSON 超过 64 KiB 上限"));
        }
        if bytes as u64 > self.manifest.effective_limits.max_request_bytes {
            return Err(quota_error("请求体超过应用 maxRequestBytes 配额"));
        }
        Ok(())
    }

    fn validate_key(&self, key: &Value, meta: &TableMeta) -> Result<Vec<String>, PlatformError> {
        let pk = meta.pk_without_workspace();
        if pk.is_empty() {
            return Err(shape_error("集合表没有可用于定位行的主键"));
        }
        let Some(map) = key.as_object() else {
            return Err(shape_error("行键必须是 JSON 对象"));
        };
        if map.len() != pk.len()
            || !pk.iter().all(|column| map.contains_key(column))
            || map.contains_key("workspace_id")
        {
            return Err(shape_error("行键必须且只能包含主键列"));
        }
        if map.values().any(Value::is_null) {
            return Err(shape_error("行键值不能为 null"));
        }
        self.validate_row_size(key)?;
        Ok(pk)
    }

    fn strip_workspace(mut value: Value) -> Value {
        if let Value::Object(map) = &mut value {
            map.remove("workspace_id");
        }
        value
    }

    fn map_db_error(error: tokio_postgres::Error) -> PlatformError {
        if error
            .as_db_error()
            .is_some_and(|db| db.code().code() == "42501")
        {
            return capability_denied("工作区作用域拒绝写入/读取");
        }
        shape_error("应用数据操作被拒绝（参数或约束非法）")
    }

    async fn workspace_row_count(&self, collection: &str) -> Result<i64, PlatformError> {
        let sql = format!(
            "SELECT count(*)::bigint FROM {} AS t WHERE t.workspace_id = $1",
            self.qualified(collection)
        );
        let row = self
            .tx
            .query_one(sql.as_str(), &[&self.workspace_id])
            .await
            .map_err(Self::map_db_error)?;
        Ok(row.get(0))
    }

    /// 列出本工作区集合行（默认/最大 200 行/请求）。
    pub async fn list(
        &self,
        collection: &str,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> Result<Vec<Value>, PlatformError> {
        self.gate(collection, "list")?;
        let limit = limit.unwrap_or(50);
        if limit == 0 || limit > PLATFORM_MAX_QUERY_ROWS {
            return Err(shape_error("查询 limit 必须在 1–200"));
        }
        let offset = offset.unwrap_or(0);
        let meta = self.table_meta(collection).await?;
        let order_by = {
            let pk = meta.pk_without_workspace();
            if pk.is_empty() {
                "t.ctid".to_string()
            } else {
                pk.iter()
                    .map(|column| format!("t.{}", quote_ident(column)))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        };
        let sql = format!(
            "SELECT to_jsonb(t) FROM {} AS t WHERE t.workspace_id = $1 \
             ORDER BY {order_by} LIMIT $2 OFFSET $3",
            self.qualified(collection)
        );
        let limit_i64 = i64::from(limit);
        let offset_i64 = i64::from(offset);
        let rows = self
            .tx
            .query(sql.as_str(), &[&self.workspace_id, &limit_i64, &offset_i64])
            .await
            .map_err(Self::map_db_error)?;
        Ok(rows
            .into_iter()
            .map(|row| Self::strip_workspace(row.get::<_, Value>(0)))
            .collect())
    }

    /// 统计本工作区集合行数。
    pub async fn count(&self, collection: &str) -> Result<i64, PlatformError> {
        self.gate(collection, "count")?;
        let meta = self.table_meta(collection).await?;
        let _ = meta;
        self.workspace_row_count(collection).await
    }

    /// 按主键值读取单行（自动限定当前工作区）。
    pub async fn get(&self, collection: &str, key: &Value) -> Result<Option<Value>, PlatformError> {
        self.gate(collection, "get")?;
        let meta = self.table_meta(collection).await?;
        let pk = self.validate_key(key, &meta)?;
        let table = self.qualified(collection);
        let predicate = pk
            .iter()
            .map(|column| format!("t.{} = k.{}", quote_ident(column), quote_ident(column)))
            .collect::<Vec<_>>()
            .join(" AND ");
        let sql = format!(
            "SELECT to_jsonb(t) FROM {table} AS t, \
             jsonb_populate_record(NULL::{table}, $2::jsonb) AS k \
             WHERE t.workspace_id = $1 AND {predicate} LIMIT 1"
        );
        let row = self
            .tx
            .query_opt(sql.as_str(), &[&self.workspace_id, key])
            .await
            .map_err(Self::map_db_error)?;
        Ok(row.map(|row| Self::strip_workspace(row.get::<_, Value>(0))))
    }

    /// 插入单行（自动注入 `workspace_id`；拒绝客户端伪造 `workspace_id`）。
    pub async fn insert(&self, collection: &str, row: &Value) -> Result<Value, PlatformError> {
        self.gate(collection, "insert")?;
        let meta = self.table_meta(collection).await?;
        let Some(map) = row.as_object() else {
            return Err(shape_error("插入行必须是 JSON 对象"));
        };
        if map.contains_key("workspace_id") {
            return Err(shape_error("插入行不得包含 workspace_id"));
        }
        if map.is_empty() {
            return Err(shape_error("插入行不能为空对象"));
        }
        let mut keys: Vec<String> = Vec::new();
        for (key, value) in map {
            if !meta.columns.contains(key) {
                return Err(shape_error("插入行包含未知列"));
            }
            if value.is_null() {
                // 允许显式 null，由数据库约束校验；仍纳入列清单保持类型化。
            }
            keys.push(key.clone());
        }
        keys.sort();
        self.validate_row_size(row)?;
        let current = self.workspace_row_count(collection).await?;
        if current >= self.manifest.effective_limits.max_rows_per_workspace as i64 {
            return Err(quota_error("工作区应用行数超过 maxRowsPerWorkspace 配额"));
        }
        let table = self.qualified(collection);
        let column_list = std::iter::once("workspace_id".to_string())
            .chain(keys.iter().cloned())
            .map(|column| quote_ident(&column))
            .collect::<Vec<_>>()
            .join(", ");
        let select_list = std::iter::once("$1".to_string())
            .chain(
                keys.iter()
                    .map(|column| format!("r.{}", quote_ident(column))),
            )
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "INSERT INTO {table} AS t ({column_list}) \
             SELECT {select_list} FROM jsonb_populate_record(NULL::{table}, $2::jsonb) AS r \
             RETURNING to_jsonb(t) AS row"
        );
        let result = self
            .tx
            .query_opt(sql.as_str(), &[&self.workspace_id, row])
            .await
            .map_err(Self::map_db_error)?;
        let inserted = result
            .ok_or_else(|| shape_error("插入未返回行"))?
            .get::<_, Value>(0);
        Ok(Self::strip_workspace(inserted))
    }

    /// 按主键值更新单行（禁止改动主键与 `workspace_id`；未命中返回 None）。
    pub async fn update(
        &self,
        collection: &str,
        key: &Value,
        patch: &Value,
    ) -> Result<Option<Value>, PlatformError> {
        self.gate(collection, "update")?;
        let meta = self.table_meta(collection).await?;
        let pk = self.validate_key(key, &meta)?;
        let Some(patch_map) = patch.as_object() else {
            return Err(shape_error("更新补丁必须是 JSON 对象"));
        };
        if patch_map.is_empty() {
            return Err(shape_error("更新补丁不能为空对象"));
        }
        let pk_all: BTreeSet<&str> = meta
            .primary_key
            .iter()
            .map(String::as_str)
            .chain(std::iter::once("workspace_id"))
            .collect();
        let mut patch_keys: Vec<String> = Vec::new();
        for column in patch_map.keys() {
            if !meta.columns.contains(column) {
                return Err(shape_error("更新补丁包含未知列"));
            }
            if pk_all.contains(column.as_str()) {
                return Err(shape_error("更新补丁不得修改主键或 workspace_id"));
            }
            patch_keys.push(column.clone());
        }
        patch_keys.sort();
        self.validate_row_size(patch)?;
        let table = self.qualified(collection);
        let set_list = patch_keys
            .iter()
            .map(|column| format!("{} = r.{}", quote_ident(column), quote_ident(column)))
            .collect::<Vec<_>>()
            .join(", ");
        let predicate = pk
            .iter()
            .map(|column| format!("t.{} = k.{}", quote_ident(column), quote_ident(column)))
            .collect::<Vec<_>>()
            .join(" AND ");
        let sql = format!(
            "UPDATE {table} AS t SET {set_list} \
             FROM jsonb_populate_record(NULL::{table}, $2::jsonb) AS r, \
                  jsonb_populate_record(NULL::{table}, $3::jsonb) AS k \
             WHERE t.workspace_id = $1 AND {predicate} \
             RETURNING to_jsonb(t) AS row"
        );
        let row = self
            .tx
            .query_opt(sql.as_str(), &[&self.workspace_id, patch, key])
            .await
            .map_err(Self::map_db_error)?;
        Ok(row.map(|row| Self::strip_workspace(row.get::<_, Value>(0))))
    }

    /// 按主键值删除单行（仅当前工作区；未命中返回 None）。
    pub async fn delete(
        &self,
        collection: &str,
        key: &Value,
    ) -> Result<Option<Value>, PlatformError> {
        self.gate(collection, "delete")?;
        let meta = self.table_meta(collection).await?;
        let pk = self.validate_key(key, &meta)?;
        let table = self.qualified(collection);
        let predicate = pk
            .iter()
            .map(|column| format!("t.{} = k.{}", quote_ident(column), quote_ident(column)))
            .collect::<Vec<_>>()
            .join(" AND ");
        let sql = format!(
            "DELETE FROM {table} AS t \
             USING jsonb_populate_record(NULL::{table}, $2::jsonb) AS k \
             WHERE t.workspace_id = $1 AND {predicate} \
             RETURNING to_jsonb(t) AS row"
        );
        let row = self
            .tx
            .query_opt(sql.as_str(), &[&self.workspace_id, key])
            .await
            .map_err(Self::map_db_error)?;
        Ok(row.map(|row| Self::strip_workspace(row.get::<_, Value>(0))))
    }
}

fn parse_granted_capabilities(value: &Value) -> Result<Vec<String>, PlatformError> {
    let Some(items) = value.as_array() else {
        return Err(capability_denied("工作区授权能力字段非法"));
    };
    if items.len() > 8 {
        return Err(capability_denied("工作区授权能力数量超限"));
    }
    let mut out = Vec::new();
    for item in items {
        let Some(text) = item.as_str() else {
            return Err(capability_denied("工作区授权能力字段非法"));
        };
        if text.is_empty() || text.len() > 64 {
            return Err(capability_denied("工作区授权能力字段非法"));
        }
        if out.iter().any(|existing| existing == text) {
            return Err(capability_denied("工作区授权能力重复"));
        }
        out.push(text.to_string());
    }
    Ok(out)
}
