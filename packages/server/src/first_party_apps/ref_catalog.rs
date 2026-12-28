//! 一次性非产品参考应用 `app-ref-catalog`「参考目录」Runtime A 模块（ADR 0109 §5）。
//!
//! 仅经窄 `db.query` SDK 对声明集合 `categories` / `entries` 做类型化 CRUD；
//! 不映射任何具体业务领域模型，不直接接触数据库/网络/文件系统/内核/会话。
//! v1.0.0 迁移 1；v1.1.0 迁移 2 追加 `entries.priority` 与 `PATCH /entries/{entryId}/priority`。

use crate::platform::apps::manifest::app_err;
use crate::platform::apps::runtime::{AppHookContext, AppModule, AppRequestContext, AppResponse};
use crate::platform::apps::sdk::AppSdk;
use crate::platform::PlatformError;
use async_trait::async_trait;
use serde_json::{json, Map, Value};

pub const APP_ID: &str = "app-ref-catalog";
const SUPPORTED_VERSIONS: &[&str] = &["1.0.0", "1.1.0"];

pub struct RefCatalogModule;

fn shape(message: &str) -> PlatformError {
    app_err("app.shape", message)
}

fn not_found(message: &str) -> PlatformError {
    app_err("app.not-found", message)
}

fn ensure_object(body: &Value) -> Result<&Map<String, Value>, PlatformError> {
    body.as_object()
        .ok_or_else(|| shape("请求体必须是 JSON 对象"))
}

fn ensure_known_fields(map: &Map<String, Value>, allowed: &[&str]) -> Result<(), PlatformError> {
    if map.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(shape("请求体包含未知字段"));
    }
    Ok(())
}

fn validate_text(
    value: &Value,
    min_chars: usize,
    max_chars: usize,
    multiline: bool,
) -> Result<String, PlatformError> {
    let Some(text) = value.as_str() else {
        return Err(shape("字段必须是字符串"));
    };
    let trimmed = if multiline { text } else { text.trim() };
    if multiline && text.chars().any(|ch| ch == '\0') {
        return Err(shape("字段包含非法字符"));
    }
    let count = if multiline {
        trimmed.chars().count()
    } else {
        text.trim().chars().count()
    };
    if count < min_chars || count > max_chars {
        return Err(shape("字段长度超出允许范围"));
    }
    if !multiline && text.chars().any(|ch| (ch as u32) < 0x20 || ch == '\u{7f}') {
        return Err(shape("字段包含非法控制字符"));
    }
    Ok(if multiline {
        trimmed.to_string()
    } else {
        text.trim().to_string()
    })
}

fn validate_category_id(value: &Value) -> Result<String, PlatformError> {
    let Some(text) = value.as_str() else {
        return Err(shape("categoryId 必须是字符串"));
    };
    let Some(hex) = text.strip_prefix("cat_") else {
        return Err(shape("categoryId 格式非法"));
    };
    if hex.len() != 16
        || !hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(shape("categoryId 格式非法"));
    }
    Ok(text.to_string())
}

fn validate_entry_id(raw: &str) -> Result<String, PlatformError> {
    let Some(hex) = raw.strip_prefix("ent_") else {
        return Err(shape("entryId 格式非法"));
    };
    if hex.len() != 16
        || !hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(shape("entryId 格式非法"));
    }
    Ok(raw.to_string())
}

fn validate_status(value: &Value) -> Result<String, PlatformError> {
    let Some(text) = value.as_str() else {
        return Err(shape("status 必须是字符串"));
    };
    if !matches!(text, "draft" | "published") {
        return Err(shape("status 只允许 draft 或 published"));
    }
    Ok(text.to_string())
}

fn parse_query_u32(raw: &str, min: u32, max: u32) -> Result<u32, PlatformError> {
    if raw.is_empty() || raw.len() > 10 || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(shape("分页参数必须是十进制非负整数"));
    }
    let value = raw.parse::<u32>().map_err(|_| shape("分页参数越界"))?;
    if value < min || value > max {
        return Err(shape("分页参数超出允许范围"));
    }
    Ok(value)
}

fn entry_id_from_route(ctx: &AppRequestContext<'_, '_, '_>) -> Result<String, PlatformError> {
    let raw = ctx
        .param("entryId")
        .ok_or_else(|| shape("缺少 entryId 路径参数"))?;
    validate_entry_id(raw)
}

async fn list_categories(
    ctx: &AppRequestContext<'_, '_, '_>,
) -> Result<AppResponse, PlatformError> {
    let mut items: Vec<Value> = Vec::new();
    let mut offset: u32 = 0;
    loop {
        let page = ctx.db().list("categories", Some(200), Some(offset)).await?;
        let len = page.len();
        items.extend(page);
        if len < 200 {
            break;
        }
        offset = offset
            .checked_add(200)
            .ok_or_else(|| shape("分类分页越界"))?;
    }
    Ok(AppResponse::ok(json!({ "categories": items })))
}

async fn create_category(
    ctx: &AppRequestContext<'_, '_, '_>,
) -> Result<AppResponse, PlatformError> {
    let map = ensure_object(ctx.body())?;
    ensure_known_fields(map, &["name"])?;
    let name_value = map.get("name").ok_or_else(|| shape("缺少 name 字段"))?;
    let name = validate_text(name_value, 1, 80, false)?;
    let id = ctx.new_id("cat");
    let row = ctx
        .db()
        .insert(
            "categories",
            &json!({
                "id": id,
                "name": name,
                "created_by": ctx.account_id(),
            }),
        )
        .await?;
    Ok(AppResponse::created(json!({ "category": row })))
}

async fn list_entries(ctx: &AppRequestContext<'_, '_, '_>) -> Result<AppResponse, PlatformError> {
    for key in ctx.query_params().keys() {
        if key != "limit" && key != "offset" {
            return Err(shape("查询参数只允许 limit 与 offset"));
        }
    }
    let limit = match ctx.query("limit") {
        Some(raw) => parse_query_u32(raw, 1, 100)?,
        None => 50,
    };
    let offset = match ctx.query("offset") {
        Some(raw) => parse_query_u32(raw, 0, u32::MAX)?,
        None => 0,
    };
    let entries = ctx.db().list("entries", Some(limit), Some(offset)).await?;
    let total = ctx.db().count("entries").await?;
    Ok(AppResponse::ok(json!({
        "entries": entries,
        "limit": limit,
        "offset": offset,
        "total": total,
    })))
}

async fn get_entry(ctx: &AppRequestContext<'_, '_, '_>) -> Result<AppResponse, PlatformError> {
    let entry_id = entry_id_from_route(ctx)?;
    let row = ctx
        .db()
        .get("entries", &json!({ "id": entry_id }))
        .await?
        .ok_or_else(|| not_found("条目不存在"))?;
    Ok(AppResponse::ok(json!({ "entry": row })))
}

async fn create_entry(ctx: &AppRequestContext<'_, '_, '_>) -> Result<AppResponse, PlatformError> {
    let map = ensure_object(ctx.body())?;
    ensure_known_fields(map, &["categoryId", "title", "body", "status"])?;
    let category_id = validate_category_id(
        map.get("categoryId")
            .ok_or_else(|| shape("缺少 categoryId 字段"))?,
    )?;
    let title = validate_text(
        map.get("title").ok_or_else(|| shape("缺少 title 字段"))?,
        1,
        160,
        false,
    )?;
    let body = match map.get("body") {
        Some(value) => validate_text(value, 0, 10_000, true)?,
        None => String::new(),
    };
    let status = match map.get("status") {
        Some(value) => validate_status(value)?,
        None => "draft".to_string(),
    };
    let id = ctx.new_id("ent");
    let row = ctx
        .db()
        .insert(
            "entries",
            &json!({
                "id": id,
                "category_id": category_id,
                "title": title,
                "body": body,
                "status": status,
                "created_by": ctx.account_id(),
                "updated_by": ctx.account_id(),
            }),
        )
        .await?;
    Ok(AppResponse::created(json!({ "entry": row })))
}

async fn update_entry(ctx: &AppRequestContext<'_, '_, '_>) -> Result<AppResponse, PlatformError> {
    let entry_id = entry_id_from_route(ctx)?;
    let map = ensure_object(ctx.body())?;
    ensure_known_fields(map, &["categoryId", "title", "body", "status"])?;
    if map.is_empty() {
        return Err(shape("更新补丁不能为空"));
    }
    let mut patch = Map::new();
    if let Some(value) = map.get("categoryId") {
        patch.insert(
            "category_id".to_string(),
            json!(validate_category_id(value)?),
        );
    }
    if let Some(value) = map.get("title") {
        patch.insert(
            "title".to_string(),
            json!(validate_text(value, 1, 160, false)?),
        );
    }
    if let Some(value) = map.get("body") {
        patch.insert(
            "body".to_string(),
            json!(validate_text(value, 0, 10_000, true)?),
        );
    }
    if let Some(value) = map.get("status") {
        patch.insert("status".to_string(), json!(validate_status(value)?));
    }
    patch.insert("updated_by".to_string(), json!(ctx.account_id()));
    let updated = ctx
        .db()
        .update("entries", &json!({ "id": entry_id }), &Value::Object(patch))
        .await?
        .ok_or_else(|| not_found("条目不存在"))?;
    Ok(AppResponse::ok(json!({ "entry": updated })))
}

async fn update_entry_priority(
    ctx: &AppRequestContext<'_, '_, '_>,
) -> Result<AppResponse, PlatformError> {
    if ctx.app_version() != "1.1.0" {
        return Err(not_found("条目不存在"));
    }
    let entry_id = entry_id_from_route(ctx)?;
    let map = ensure_object(ctx.body())?;
    ensure_known_fields(map, &["priority"])?;
    let Some(value) = map.get("priority") else {
        return Err(shape("缺少 priority 字段"));
    };
    let Some(priority) = value.as_i64() else {
        return Err(shape("priority 必须是整数"));
    };
    if !(0..=5).contains(&priority) {
        return Err(shape("priority 必须在 0–5 之间"));
    }
    let updated = ctx
        .db()
        .update(
            "entries",
            &json!({ "id": entry_id }),
            &json!({ "priority": priority, "updated_by": ctx.account_id() }),
        )
        .await?
        .ok_or_else(|| not_found("条目不存在"))?;
    Ok(AppResponse::ok(json!({ "entry": updated })))
}

async fn delete_entry(ctx: &AppRequestContext<'_, '_, '_>) -> Result<AppResponse, PlatformError> {
    let entry_id = entry_id_from_route(ctx)?;
    let deleted = ctx
        .db()
        .delete("entries", &json!({ "id": entry_id }))
        .await?;
    if deleted.is_none() {
        return Err(not_found("条目不存在"));
    }
    Ok(AppResponse::ok(json!({ "deleted": true })))
}

async fn list_all_rows(db: &AppSdk<'_, '_>, collection: &str) -> Result<Vec<Value>, PlatformError> {
    let mut items: Vec<Value> = Vec::new();
    let mut offset: u32 = 0;
    loop {
        let page = db.list(collection, Some(200), Some(offset)).await?;
        let len = page.len();
        items.extend(page);
        if len < 200 {
            break;
        }
        offset = offset
            .checked_add(200)
            .ok_or_else(|| shape("集合分页越界"))?;
    }
    Ok(items)
}

async fn provision_hook(ctx: &AppHookContext<'_, '_, '_>) -> Result<Value, PlatformError> {
    let count = ctx.db().count("categories").await?;
    if count == 0 {
        // 确定性内置默认分类 id（满足冻结校验 ^cat_[0-9a-f]{16}$，对应 ADR 0109 §5.3 语义）。
        ctx.db()
            .insert(
                "categories",
                &json!({
                    "id": "cat_0000000000000000",
                    "name": "默认分类",
                    "created_by": ctx.account_id(),
                }),
            )
            .await?;
    }
    let total = ctx.db().count("categories").await?;
    Ok(json!({ "categories": total }))
}

async fn export_hook(ctx: &AppHookContext<'_, '_, '_>) -> Result<Value, PlatformError> {
    let categories = list_all_rows(ctx.db(), "categories").await?;
    let entries = list_all_rows(ctx.db(), "entries").await?;
    Ok(json!({ "categories": categories, "entries": entries }))
}

async fn delete_hook(ctx: &AppHookContext<'_, '_, '_>) -> Result<Value, PlatformError> {
    let entries = list_all_rows(ctx.db(), "entries").await?;
    for row in &entries {
        let id = row
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| shape("条目行缺少 id"))?;
        let _ = ctx.db().delete("entries", &json!({ "id": id })).await?;
    }
    let categories = list_all_rows(ctx.db(), "categories").await?;
    for row in &categories {
        let id = row
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| shape("分类行缺少 id"))?;
        let _ = ctx.db().delete("categories", &json!({ "id": id })).await?;
    }
    Ok(json!({
        "entries": entries.len(),
        "categories": categories.len(),
    }))
}

#[async_trait]
impl AppModule for RefCatalogModule {
    fn id(&self) -> &'static str {
        APP_ID
    }

    fn supported_versions(&self) -> &'static [&'static str] {
        SUPPORTED_VERSIONS
    }

    async fn handle_request(
        &self,
        ctx: AppRequestContext<'_, '_, '_>,
    ) -> Result<AppResponse, PlatformError> {
        match (ctx.method(), ctx.route_path()) {
            ("GET", "/categories") => list_categories(&ctx).await,
            ("POST", "/categories") => create_category(&ctx).await,
            ("GET", "/entries") => list_entries(&ctx).await,
            ("GET", "/entries/{entryId}") => get_entry(&ctx).await,
            ("POST", "/entries") => create_entry(&ctx).await,
            ("PATCH", "/entries/{entryId}") => update_entry(&ctx).await,
            ("PATCH", "/entries/{entryId}/priority") => update_entry_priority(&ctx).await,
            ("DELETE", "/entries/{entryId}") => delete_entry(&ctx).await,
            _ => Err(not_found("未找到应用路由")),
        }
    }

    async fn provision(&self, ctx: AppHookContext<'_, '_, '_>) -> Result<Value, PlatformError> {
        provision_hook(&ctx).await
    }

    async fn export(&self, ctx: AppHookContext<'_, '_, '_>) -> Result<Value, PlatformError> {
        export_hook(&ctx).await
    }

    async fn delete(&self, ctx: AppHookContext<'_, '_, '_>) -> Result<Value, PlatformError> {
        delete_hook(&ctx).await
    }
}
