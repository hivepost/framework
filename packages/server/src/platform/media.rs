//! 媒体与附件（内容寻址对象存储 + 平台元数据表 + 尺寸变体 + 配额 + 孤儿清理）：
//!
//! - 对象文件存放在站点 `data/media/objects/<sha[..2]>/<sha256>`（原始文件与尺寸变体均内容寻址，
//!   同一内容只存一份）；平台表 `media_assets` 只保存元数据、变体索引与归属信息；
//! - 上传由服务端按魔数嗅探 MIME 并校验尺寸（不信任客户端声明）：仅接受 PNG/JPEG/WebP/GIF、
//!   PDF、纯文本/Markdown；SVG/HTML 等活动内容一律拒绝；
//! - 图片生成 480w（small）/ 960w（medium）尺寸变体（PNG/JPEG/WebP，仅缩小不放大），
//!   变体元数据存 `variants` JSONB，公开服务按 `/media/{sha256}` 不可变缓存提供；
//! - 上传/总量配额：单文件 8MiB、媒体库 200MiB / 2000 个资产；被内容引用（封面或正文图片块）
//!   的资产删除返回 409，孤儿清理只删除未被任何内容引用的资产与对象文件；
//! - 控制台接口（仅实例管理员 + CSRF，由保护路由守卫强制）：
//!   `GET /api/console/content/media`、`POST .../media/upload`（原始字节上传）、
//!   `POST .../media/{id}`、`DELETE .../media/{id}`、`POST .../media/cleanup`；
//! - 成员创作台只开放图片上传：`POST /api/studio/content/media/upload`（任意登录账号 +
//!   CSRF，复用同一魔数嗅探/配额/去重/审计链路，归属上传账号）；
//!   审计 `content.media.upload/update/delete/cleanup`（不记录文件正文）。
//! - 公开服务：`GET /media/{sha256}`（严格内容寻址、ETag/304、不可变缓存、下载/内联策略）。

use super::auth::PlatformSession;
use super::logging::RequestContext;
use super::web::PlatformWebState;
use super::workspace::json_error;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

pub const MAX_MEDIA_UPLOAD_BYTES: usize = 8 * 1024 * 1024;
pub const MEDIA_QUOTA_BYTES: u64 = 200 * 1024 * 1024;
pub const MAX_MEDIA_ASSETS: i64 = 2000;
const MAX_IMAGE_DIMENSION: u32 = 12_000;
const MAX_IMAGE_PIXELS: u64 = 60_000_000;
const MAX_ALT_CHARS: usize = 300;
const MAX_TITLE_CHARS: usize = 120;
const MAX_FILENAME_CHARS: usize = 120;
const SMALL_WIDTH: u32 = 480;
const MEDIUM_WIDTH: u32 = 960;

#[derive(Debug, Clone)]
struct MediaError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl MediaError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "content.not-found", "媒体不存在")
    }

    fn into_response(self) -> Response {
        json_error(self.status, self.code, self.message)
    }
}

fn db_failure() -> MediaError {
    MediaError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "content.db",
        "媒体数据库操作失败",
    )
}

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buffer);
    hex::encode(buffer)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn is_valid_sha256(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .chars()
            .all(|ch| ch.is_ascii_digit() || ('a'..='f').contains(&ch))
}

pub(crate) fn media_object_path(data_dir: &Path, sha256: &str) -> PathBuf {
    data_dir
        .join("media")
        .join("objects")
        .join(&sha256[..2])
        .join(sha256)
}

fn write_media_blob(data_dir: &Path, sha256: &str, bytes: &[u8]) -> Result<(), String> {
    let path = media_object_path(data_dir, sha256);
    if path.is_file() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|_| "创建媒体对象目录失败".to_string())?;
    }
    let tmp = path.with_extension(format!("tmp-{}", random_hex(6)));
    fs::write(&tmp, bytes).map_err(|_| "写入媒体对象失败".to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    if path.is_file() {
        let _ = fs::remove_file(&tmp);
        return Ok(());
    }
    if fs::rename(&tmp, &path).is_err() {
        let _ = fs::remove_file(&tmp);
        if path.is_file() {
            return Ok(());
        }
        return Err("保存媒体对象失败".to_string());
    }
    Ok(())
}

fn sanitize_filename(raw: Option<&str>) -> String {
    let base = raw
        .unwrap_or("")
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    let cleaned: String = base
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_FILENAME_CHARS)
        .collect();
    let cleaned = cleaned.trim().trim_matches('.').trim();
    if cleaned.is_empty() {
        "upload".to_string()
    } else {
        cleaned.to_string()
    }
}

fn clean_alt(raw: &str) -> Result<String, MediaError> {
    let trimmed = raw.trim();
    if trimmed.chars().count() > MAX_ALT_CHARS || trimmed.chars().any(char::is_control) {
        return Err(MediaError::bad_request(
            "content.media-invalid",
            format!("alt 文本最多 {MAX_ALT_CHARS} 字符且不能包含控制字符"),
        ));
    }
    Ok(trimmed.to_string())
}

fn clean_title(raw: &str) -> Result<String, MediaError> {
    let trimmed = raw.trim();
    if trimmed.chars().count() > MAX_TITLE_CHARS || trimmed.chars().any(char::is_control) {
        return Err(MediaError::bad_request(
            "content.media-invalid",
            format!("标题最多 {MAX_TITLE_CHARS} 字符且不能包含控制字符"),
        ));
    }
    Ok(trimmed.to_string())
}

#[derive(Debug)]
struct Sniffed {
    mime: &'static str,
    width: Option<u32>,
    height: Option<u32>,
}

fn image_dimensions(bytes: &[u8]) -> Result<(u32, u32), MediaError> {
    let reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| MediaError::bad_request("content.media-type", "无法识别图片格式"))?;
    let (width, height) = reader
        .into_dimensions()
        .map_err(|_| MediaError::bad_request("content.media-type", "图片头损坏或尺寸非法"))?;
    if width == 0
        || height == 0
        || width > MAX_IMAGE_DIMENSION
        || height > MAX_IMAGE_DIMENSION
        || u64::from(width) * u64::from(height) > MAX_IMAGE_PIXELS
    {
        return Err(MediaError::bad_request(
            "content.media-type",
            "图片尺寸超过上限（单边最多 12000 像素、总像素最多 6000 万）",
        ));
    }
    Ok((width, height))
}

fn sniff_media(bytes: &[u8], filename: &str) -> Result<Sniffed, MediaError> {
    if bytes.is_empty() {
        return Err(MediaError::bad_request(
            "content.media-empty",
            "文件内容为空",
        ));
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        let (width, height) = image_dimensions(bytes)?;
        return Ok(Sniffed {
            mime: "image/png",
            width: Some(width),
            height: Some(height),
        });
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        let (width, height) = image_dimensions(bytes)?;
        return Ok(Sniffed {
            mime: "image/jpeg",
            width: Some(width),
            height: Some(height),
        });
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        let (width, height) = image_dimensions(bytes)?;
        return Ok(Sniffed {
            mime: "image/gif",
            width: Some(width),
            height: Some(height),
        });
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        let (width, height) = image_dimensions(bytes)?;
        return Ok(Sniffed {
            mime: "image/webp",
            width: Some(width),
            height: Some(height),
        });
    }
    if bytes.starts_with(b"%PDF-") && bytes.len() > 8 {
        return Ok(Sniffed {
            mime: "application/pdf",
            width: None,
            height: None,
        });
    }
    let has_nul = bytes.contains(&0);
    if !has_nul {
        if let Ok(text) = std::str::from_utf8(bytes) {
            let suspicious = text
                .chars()
                .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'));
            if !suspicious && !text.trim().is_empty() {
                let lower = filename.to_lowercase();
                let active_extension = [
                    ".svg", ".html", ".htm", ".xhtml", ".xml", ".js", ".mjs", ".css",
                ]
                .iter()
                .any(|suffix| lower.ends_with(suffix));
                let trimmed_lower = text.trim_start().to_lowercase();
                let active_markup = trimmed_lower.starts_with("<svg")
                    || trimmed_lower.starts_with("<!doctype html")
                    || trimmed_lower.starts_with("<html")
                    || trimmed_lower.starts_with("<script");
                if !active_extension && !active_markup {
                    let mime = if lower.ends_with(".md") || lower.ends_with(".markdown") {
                        "text/markdown"
                    } else {
                        "text/plain"
                    };
                    return Ok(Sniffed {
                        mime,
                        width: None,
                        height: None,
                    });
                }
            }
        }
    }
    Err(MediaError::bad_request(
        "content.media-type",
        "不支持的文件类型（仅支持 PNG/JPEG/WebP/GIF 图片、PDF 与纯文本/Markdown）",
    ))
}

struct BuiltVariant {
    name: &'static str,
    sha256: String,
    mime: &'static str,
    bytes: Vec<u8>,
    width: u32,
    height: u32,
}

fn build_variants(
    bytes: &[u8],
    mime: &str,
    width: Option<u32>,
    height: Option<u32>,
) -> Result<Vec<BuiltVariant>, MediaError> {
    let Some(width) = width else {
        return Ok(Vec::new());
    };
    let Some(height) = height else {
        return Ok(Vec::new());
    };
    if mime == "image/gif" {
        // GIF 可能为动画，保留原图，不生成静态尺寸变体。
        return Ok(Vec::new());
    }
    let (image_format, variant_mime): (image::ImageFormat, &'static str) = match mime {
        "image/png" => (image::ImageFormat::Png, "image/png"),
        "image/jpeg" => (image::ImageFormat::Jpeg, "image/jpeg"),
        "image/webp" => (image::ImageFormat::WebP, "image/webp"),
        _ => return Ok(Vec::new()),
    };
    let dynamic = image::load_from_memory(bytes)
        .map_err(|_| MediaError::bad_request("content.media-type", "图片无法解码或文件已损坏"))?;
    let mut out = Vec::new();
    for (name, target_width) in [("small", SMALL_WIDTH), ("medium", MEDIUM_WIDTH)] {
        if width <= target_width {
            continue;
        }
        let target_height =
            ((u64::from(height) * u64::from(target_width) / u64::from(width)).max(1)) as u32;
        let resized = dynamic.resize(
            target_width,
            target_height,
            image::imageops::FilterType::Lanczos3,
        );
        let mut encoded = Vec::new();
        if resized
            .write_to(&mut Cursor::new(&mut encoded), image_format)
            .is_err()
        {
            // 编码器不支持的图片格式组合：跳过该变体，原图仍可正常使用。
            continue;
        }
        if encoded.is_empty() {
            continue;
        }
        let variant_sha = sha256_hex(&encoded);
        out.push(BuiltVariant {
            name,
            sha256: variant_sha,
            mime: variant_mime,
            bytes: encoded,
            width: target_width,
            height: target_height,
        });
    }
    Ok(out)
}

fn variant_storage_bytes(variants: &Value) -> u64 {
    variants
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("sizeBytes").and_then(Value::as_u64))
                .sum()
        })
        .unwrap_or(0)
}

fn asset_view_from_row(row: &tokio_postgres::Row) -> Value {
    let sha256: String = row.get("sha256");
    let variants_text: String = row.try_get("variants_text").unwrap_or_else(|_| "[]".into());
    let mut variants: Value =
        serde_json::from_str(&variants_text).unwrap_or(Value::Array(Vec::new()));
    if let Some(items) = variants.as_array_mut() {
        for item in items.iter_mut() {
            if let Some(obj) = item.as_object_mut() {
                if let Some(variant_sha) = obj.get("sha256").and_then(Value::as_str) {
                    obj.insert("url".into(), Value::String(format!("/media/{variant_sha}")));
                }
            }
        }
    }
    json!({
        "id": row.get::<_, String>("id"),
        "sha256": sha256,
        "filename": row.get::<_, String>("filename"),
        "mime": row.get::<_, String>("mime"),
        "sizeBytes": row.get::<_, i64>("size_bytes"),
        "width": row.try_get::<_, Option<i32>>("width").ok().flatten(),
        "height": row.try_get::<_, Option<i32>>("height").ok().flatten(),
        "alt": row.try_get::<_, String>("alt").unwrap_or_default(),
        "title": row.try_get::<_, String>("title").unwrap_or_default(),
        "variants": variants,
        "url": format!("/media/{sha256}"),
        "usedBy": row.try_get::<_, i32>("used_by").unwrap_or(0),
        "createdAtMs": row.try_get::<_, i64>("created_at_ms").unwrap_or(0),
        "updatedAtMs": row.try_get::<_, i64>("updated_at_ms").unwrap_or(0),
    })
}

pub(crate) fn asset_storage_bytes(row: &tokio_postgres::Row) -> u64 {
    let size: i64 = row.try_get("size_bytes").unwrap_or(0);
    let variants_text: String = row.try_get("variants_text").unwrap_or_else(|_| "[]".into());
    let variants: Value = serde_json::from_str(&variants_text).unwrap_or(Value::Array(Vec::new()));
    size.max(0) as u64 + variant_storage_bytes(&variants)
}

async fn audit_media(
    state: &PlatformWebState,
    session: &PlatformSession,
    request_ctx: &RequestContext,
    action: &str,
    target_id: &str,
    detail: Value,
) {
    state
        .auth
        .record_instance_audit(
            Some(&session.account_id),
            "account",
            action,
            "success",
            Some(request_ctx.request_id.as_str()),
            Some("content_media"),
            Some(target_id),
            detail,
        )
        .await;
}

const ASSET_SELECT_SQL: &str =
    "SELECT m.id, m.sha256, m.filename, m.mime, m.size_bytes, m.width, m.height, m.alt, m.title,
        m.variants::text AS variants_text,
        (extract(epoch from m.created_at) * 1000)::bigint AS created_at_ms,
        (extract(epoch from m.updated_at) * 1000)::bigint AS updated_at_ms,
        (SELECT count(*)::int FROM hivepost_platform.content_entries e
         WHERE e.featured_media_id = m.id OR e.body::text LIKE '%' || m.sha256 || '%') AS used_by
 FROM hivepost_platform.media_assets m";

pub fn console_routes() -> Router<PlatformWebState> {
    Router::new()
        .route("/api/console/content/media", get(media_list))
        .route(
            "/api/console/content/media/upload",
            post(media_upload).layer(DefaultBodyLimit::max(MAX_MEDIA_UPLOAD_BYTES + 1)),
        )
        .route("/api/console/content/media/cleanup", post(media_cleanup))
        .route(
            "/api/console/content/media/{media_id}",
            post(media_update).delete(media_delete),
        )
}

/// 成员创作台媒体上传（仅原始字节上传；读取/编辑/删除仍只在控制台）。
pub fn studio_routes() -> Router<PlatformWebState> {
    Router::new().route(
        "/api/studio/content/media/upload",
        post(studio_media_upload).layer(DefaultBodyLimit::max(MAX_MEDIA_UPLOAD_BYTES + 1)),
    )
}

pub fn public_routes() -> Router<PlatformWebState> {
    Router::new().route("/media/{sha256}", get(media_public))
}

async fn media_list(State(state): State<PlatformWebState>) -> Response {
    let outcome = state
        .db
        .run(|client| {
            Box::pin(async move {
                let rows = client
                    .query(
                        &format!("{ASSET_SELECT_SQL} ORDER BY m.created_at DESC, m.id DESC"),
                        &[],
                    )
                    .await?;
                let assets: Vec<Value> = rows.iter().map(asset_view_from_row).collect();
                let mut disk_bytes = 0u64;
                for row in &rows {
                    disk_bytes += asset_storage_bytes(row);
                }
                Ok(json!({
                    "assets": assets,
                    "usage": {
                        "count": rows.len(),
                        "diskBytes": disk_bytes,
                        "quotaBytes": MEDIA_QUOTA_BYTES,
                        "maxAssets": MAX_MEDIA_ASSETS,
                    }
                }))
            })
        })
        .await;
    match outcome {
        Ok(view) => Json(view).into_response(),
        Err(_) => MediaError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "读取媒体库失败",
        )
        .into_response(),
    }
}

#[derive(Deserialize, Default)]
struct UploadQuery {
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    alt: Option<String>,
}

async fn media_upload(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Query(query): Query<UploadQuery>,
    body: Bytes,
) -> Response {
    media_upload_inner(state, session, request_ctx, query, body, false).await
}

async fn studio_media_upload(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    Query(query): Query<UploadQuery>,
    body: Bytes,
) -> Response {
    media_upload_inner(state, session, request_ctx, query, body, true).await
}

async fn media_upload_inner(
    state: PlatformWebState,
    session: PlatformSession,
    request_ctx: RequestContext,
    query: UploadQuery,
    body: Bytes,
    images_only: bool,
) -> Response {
    if body.len() > MAX_MEDIA_UPLOAD_BYTES {
        return MediaError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "content.media-size",
            "单个文件不能超过 8 MiB",
        )
        .into_response();
    }
    let filename = sanitize_filename(query.filename.as_deref());
    let alt = match clean_alt(query.alt.as_deref().unwrap_or("")) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let sniffed = match sniff_media(&body, &filename) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    if images_only && !sniffed.mime.starts_with("image/") {
        return MediaError::new(
            StatusCode::BAD_REQUEST,
            "content.media-type",
            "创作台仅支持上传图片（PNG/JPEG/WebP/GIF）",
        )
        .into_response();
    }
    let variants = match build_variants(&body, sniffed.mime, sniffed.width, sniffed.height) {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let sha256 = sha256_hex(&body);
    let variants_json: Vec<Value> = variants
        .iter()
        .map(|variant| {
            json!({
                "name": variant.name,
                "sha256": variant.sha256,
                "mime": variant.mime,
                "sizeBytes": variant.bytes.len(),
                "width": variant.width,
                "height": variant.height,
            })
        })
        .collect();
    let variants_text = Value::Array(variants_json).to_string();
    let author_id = session.account_id.clone();
    let data_dir = state.data_dir.clone();
    let blob_bytes = body.to_vec();
    let blob_sha = sha256.clone();
    let variant_blobs: Vec<(String, Vec<u8>)> = variants
        .iter()
        .map(|variant| (variant.sha256.clone(), variant.bytes.clone()))
        .collect();
    let variant_count = variant_blobs.len();
    let new_storage = body.len() as u64
        + variants
            .iter()
            .map(|variant| variant.bytes.len() as u64)
            .sum::<u64>();
    let sniffed_mime = sniffed.mime;
    let sniffed_width = sniffed.width.map(|value| value as i32);
    let sniffed_height = sniffed.height.map(|value| value as i32);
    let size_bytes = body.len() as i64;

    let outcome = state
        .db
        .run(move |client| {
            let filename = filename.clone();
            let alt = alt.clone();
            let sha256 = blob_sha.clone();
            let variants_text = variants_text.clone();
            let author_id = author_id.clone();
            let data_dir = data_dir.clone();
            let blob_bytes = blob_bytes.clone();
            let variant_blobs = variant_blobs.clone();
            Box::pin(async move {
                let existing = match client
                    .query_opt(
                        &format!("{ASSET_SELECT_SQL} WHERE m.sha256 = $1"),
                        &[&sha256],
                    )
                    .await
                {
                    Ok(row) => row,
                    Err(_) => return Ok(Err(db_failure())),
                };
                if let Some(row) = existing {
                    let view = asset_view_from_row(&row);
                    if !alt.is_empty() && view["alt"].as_str().unwrap_or("").is_empty() {
                        let _ = client
                            .execute(
                                "UPDATE hivepost_platform.media_assets SET alt = $2, updated_at = now() WHERE sha256 = $1",
                                &[&sha256, &alt],
                            )
                            .await;
                    }
                    return Ok(Ok((view, true)));
                }
                let rows = match client
                    .query("SELECT m.size_bytes, m.variants::text AS variants_text FROM hivepost_platform.media_assets m", &[])
                    .await
                {
                    Ok(rows) => rows,
                    Err(_) => return Ok(Err(db_failure())),
                };
                let mut used_bytes = 0u64;
                for row in &rows {
                    used_bytes += asset_storage_bytes(row);
                }
                if rows.len() as i64 >= MAX_MEDIA_ASSETS
                    || used_bytes.saturating_add(new_storage) > MEDIA_QUOTA_BYTES
                {
                    return Ok(Err(MediaError::new(
                        StatusCode::CONFLICT,
                        "content.media-quota",
                        "媒体库配额不足（最多 2000 个资产 / 200 MiB）",
                    )));
                }
                if write_media_blob(&data_dir, &sha256, &blob_bytes).is_err() {
                    return Ok(Err(MediaError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "content.media-io",
                        "保存媒体文件失败",
                    )));
                }
                for (variant_sha, bytes) in &variant_blobs {
                    if write_media_blob(&data_dir, variant_sha, bytes).is_err() {
                        return Ok(Err(MediaError::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "content.media-io",
                            "保存媒体变体失败",
                        )));
                    }
                }
                let media_id = format!("med_{}", random_hex(12));
                let inserted = client
                    .execute(
                        "INSERT INTO hivepost_platform.media_assets
                            (id, sha256, filename, mime, size_bytes, width, height, alt, title, variants, created_by)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, '', $9::text::jsonb, $10)",
                        &[
                            &media_id,
                            &sha256,
                            &filename,
                            &sniffed_mime,
                            &size_bytes,
                            &sniffed_width,
                            &sniffed_height,
                            &alt,
                            &variants_text,
                            &author_id,
                        ],
                    )
                    .await;
                if let Err(error) = inserted {
                    if error.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) {
                        if let Ok(Some(row)) = client
                            .query_opt(
                                &format!("{ASSET_SELECT_SQL} WHERE m.sha256 = $1"),
                                &[&sha256],
                            )
                            .await
                        {
                            return Ok(Ok((asset_view_from_row(&row), true)));
                        }
                    }
                    return Ok(Err(MediaError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "content.db",
                        "保存媒体元数据失败",
                    )));
                }
                let row = match client
                    .query_opt(
                        &format!("{ASSET_SELECT_SQL} WHERE m.id = $1"),
                        &[&media_id],
                    )
                    .await
                {
                    Ok(Some(row)) => row,
                    _ => {
                        return Ok(Err(MediaError::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "content.db",
                            "保存后读取媒体失败",
                        )))
                    }
                };
                Ok(Ok((asset_view_from_row(&row), false)))
            })
        })
        .await;
    match outcome {
        Ok(Ok((view, duplicate))) => {
            let media_id = view
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if !duplicate {
                audit_media(
                    &state,
                    &session,
                    &request_ctx,
                    "content.media.upload",
                    &media_id,
                    json!({
                        "sha256": sha256,
                        "mime": sniffed_mime,
                        "bytes": size_bytes,
                        "variants": variant_count,
                    }),
                )
                .await;
            }
            Json(json!({ "asset": view, "duplicate": duplicate })).into_response()
        }
        Ok(Err(error)) => error.into_response(),
        Err(error) if error.code == "platform.db-query" => MediaError::new(
            StatusCode::CONFLICT,
            "content.media-quota",
            "媒体库配额不足或数据库写入失败",
        )
        .into_response(),
        Err(_) => MediaError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "上传媒体失败",
        )
        .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MediaUpdateRequest {
    #[serde(default)]
    alt: Option<String>,
    #[serde(default)]
    title: Option<String>,
}

async fn media_update(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(media_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let request: MediaUpdateRequest = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return MediaError::bad_request(
                "content.request",
                "请求体不是合法 JSON、缺少必填字段或含未知字段",
            )
            .into_response()
        }
    };
    let alt = match request.alt.as_deref().map(clean_alt) {
        Some(Ok(value)) => Some(value),
        Some(Err(error)) => return error.into_response(),
        None => None,
    };
    let title = match request.title.as_deref().map(clean_title) {
        Some(Ok(value)) => Some(value),
        Some(Err(error)) => return error.into_response(),
        None => None,
    };
    let id_db = media_id.clone();
    let outcome = state
        .db
        .run(move |client| {
            let media_id = id_db.clone();
            let alt = alt.clone();
            let title = title.clone();
            Box::pin(async move {
                let current = match client
                    .query_opt(
                        "SELECT alt, title FROM hivepost_platform.media_assets WHERE id = $1",
                        &[&media_id],
                    )
                    .await
                {
                    Ok(row) => row,
                    Err(_) => return Ok(Err(db_failure())),
                };
                let Some(current) = current else {
                    return Ok(Err(MediaError::not_found()));
                };
                let next_alt = alt.unwrap_or_else(|| current.get::<_, String>("alt"));
                let next_title = title.unwrap_or_else(|| current.get::<_, String>("title"));
                if client
                    .execute(
                        "UPDATE hivepost_platform.media_assets
                         SET alt = $2, title = $3, updated_at = now()
                         WHERE id = $1",
                        &[&media_id, &next_alt, &next_title],
                    )
                    .await
                    .is_err()
                {
                    return Ok(Err(db_failure()));
                }
                match client
                    .query_opt(&format!("{ASSET_SELECT_SQL} WHERE m.id = $1"), &[&media_id])
                    .await
                {
                    Ok(Some(row)) => Ok(Ok(asset_view_from_row(&row))),
                    _ => Ok(Err(MediaError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "content.db",
                        "保存媒体元数据失败",
                    ))),
                }
            })
        })
        .await;
    match outcome {
        Ok(Ok(view)) => {
            let sha = view
                .get("sha256")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            audit_media(
                &state,
                &session,
                &request_ctx,
                "content.media.update",
                &media_id,
                json!({ "sha256": sha }),
            )
            .await;
            Json(json!({ "asset": view })).into_response()
        }
        Ok(Err(error)) => error.into_response(),
        Err(_) => MediaError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "保存媒体元数据失败",
        )
        .into_response(),
    }
}

fn referenced_shas_from_rows(rows: &[tokio_postgres::Row]) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for row in rows {
        let sha: String = row.get("sha256");
        out.insert(sha);
        let variants_text: String = row.try_get("variants_text").unwrap_or_else(|_| "[]".into());
        if let Ok(Value::Array(variants)) = serde_json::from_str::<Value>(&variants_text) {
            for variant in variants {
                if let Some(vsha) = variant.get("sha256").and_then(Value::as_str) {
                    out.insert(vsha.to_string());
                }
            }
        }
    }
    out
}

fn remove_unreferenced_blobs(
    data_dir: &Path,
    candidates: &[String],
    still_referenced: &std::collections::BTreeSet<String>,
) {
    for sha in candidates {
        if still_referenced.contains(sha) || !is_valid_sha256(sha) {
            continue;
        }
        let _ = fs::remove_file(media_object_path(data_dir, sha));
        if let Some(parent) = media_object_path(data_dir, sha).parent() {
            let _ = fs::remove_dir(parent);
        }
    }
}

async fn media_delete(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    AxumPath(media_id): AxumPath<String>,
) -> Response {
    let data_dir = state.data_dir.clone();
    let id_db = media_id.clone();
    let outcome = state
        .db
        .run(move |client| {
            let media_id = id_db.clone();
            let data_dir = data_dir.clone();
            Box::pin(async move {
                let row = match client
                    .query_opt(
                        "SELECT m.id, m.sha256, m.variants::text AS variants_text, m.size_bytes,
                                (SELECT count(*)::int FROM hivepost_platform.content_entries e
                                 WHERE e.featured_media_id = m.id OR e.body::text LIKE '%' || m.sha256 || '%') AS used_by
                         FROM hivepost_platform.media_assets m WHERE m.id = $1",
                        &[&media_id],
                    )
                    .await
                {
                    Ok(row) => row,
                    Err(_) => return Ok(Err(db_failure())),
                };
                let Some(row) = row else {
                    return Ok(Err(MediaError::not_found()));
                };
                let used_by: i32 = row.try_get("used_by").unwrap_or(0);
                if used_by > 0 {
                    return Ok(Err(MediaError::new(
                        StatusCode::CONFLICT,
                        "content.media-in-use",
                        "媒体仍被内容引用（封面或正文图片），请先解除引用",
                    )));
                }
                let sha: String = row.get("sha256");
                let variants_text: String =
                    row.try_get("variants_text").unwrap_or_else(|_| "[]".into());
                let size_bytes = asset_storage_bytes(&row);
                if client
                    .execute(
                        "DELETE FROM hivepost_platform.media_assets WHERE id = $1",
                        &[&media_id],
                    )
                    .await
                    .is_err()
                {
                    return Ok(Err(db_failure()));
                }
                let remaining = match client
                    .query(
                        "SELECT m.sha256, m.variants::text AS variants_text FROM hivepost_platform.media_assets m",
                        &[],
                    )
                    .await
                {
                    Ok(rows) => rows,
                    Err(_) => return Ok(Err(db_failure())),
                };
                let referenced = referenced_shas_from_rows(&remaining);
                let mut candidates: Vec<String> = Vec::new();
                candidates.push(sha.clone());
                if let Ok(Value::Array(variants)) = serde_json::from_str::<Value>(&variants_text) {
                    for variant in variants {
                        if let Some(vsha) = variant.get("sha256").and_then(Value::as_str) {
                            candidates.push(vsha.to_string());
                        }
                    }
                }
                remove_unreferenced_blobs(&data_dir, &candidates, &referenced);
                Ok(Ok((sha.clone(), size_bytes)))
            })
        })
        .await;
    match outcome {
        Ok(Ok((sha, freed_bytes))) => {
            audit_media(
                &state,
                &session,
                &request_ctx,
                "content.media.delete",
                &media_id,
                json!({ "sha256": sha, "freedBytes": freed_bytes }),
            )
            .await;
            Json(json!({ "deleted": true, "id": media_id })).into_response()
        }
        Ok(Err(error)) => error.into_response(),
        Err(_) => MediaError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "删除媒体失败",
        )
        .into_response(),
    }
}

async fn media_cleanup(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: Bytes,
) -> Response {
    let body_ok = body.iter().all(|b| b.is_ascii_whitespace())
        || serde_json::from_slice::<Value>(&body)
            .ok()
            .is_some_and(|value| value.as_object().is_some_and(|obj| obj.is_empty()));
    if !body_ok {
        return MediaError::bad_request("content.request", "清理请求只接受 {} 或空请求体")
            .into_response();
    }
    let data_dir = state.data_dir.clone();
    let outcome = state
        .db
        .run(move |client| {
            let data_dir = data_dir.clone();
            Box::pin(async move {
                let unused = match client
                    .query(
                        "SELECT m.id, m.sha256, m.variants::text AS variants_text, m.size_bytes
                         FROM hivepost_platform.media_assets m
                         WHERE NOT EXISTS (
                             SELECT 1 FROM hivepost_platform.content_entries e
                             WHERE e.featured_media_id = m.id OR e.body::text LIKE '%' || m.sha256 || '%'
                         )",
                        &[],
                    )
                    .await
                {
                    Ok(rows) => rows,
                    Err(_) => return Ok(Err(db_failure())),
                };
                let mut freed_bytes = 0u64;
                let mut candidates: Vec<String> = Vec::new();
                for row in &unused {
                    let id: String = row.get("id");
                    freed_bytes += asset_storage_bytes(row);
                    if client
                        .execute(
                            "DELETE FROM hivepost_platform.media_assets WHERE id = $1",
                            &[&id],
                        )
                        .await
                        .is_err()
                    {
                        return Ok(Err(db_failure()));
                    }
                    let sha: String = row.get("sha256");
                    candidates.push(sha);
                    let variants_text: String =
                        row.try_get("variants_text").unwrap_or_else(|_| "[]".into());
                    if let Ok(Value::Array(variants)) =
                        serde_json::from_str::<Value>(&variants_text)
                    {
                        for variant in variants {
                            if let Some(vsha) = variant.get("sha256").and_then(Value::as_str) {
                                candidates.push(vsha.to_string());
                            }
                        }
                    }
                }
                let remaining = match client
                    .query(
                        "SELECT m.sha256, m.variants::text AS variants_text FROM hivepost_platform.media_assets m",
                        &[],
                    )
                    .await
                {
                    Ok(rows) => rows,
                    Err(_) => return Ok(Err(db_failure())),
                };
                let referenced = referenced_shas_from_rows(&remaining);
                remove_unreferenced_blobs(&data_dir, &candidates, &referenced);
                Ok(Ok((unused.len(), freed_bytes)))
            })
        })
        .await;
    match outcome {
        Ok(Ok((removed, freed_bytes))) => {
            audit_media(
                &state,
                &session,
                &request_ctx,
                "content.media.cleanup",
                "orphans",
                json!({ "removed": removed, "freedBytes": freed_bytes }),
            )
            .await;
            Json(json!({ "removed": removed, "freedBytes": freed_bytes })).into_response()
        }
        Ok(Err(error)) => error.into_response(),
        Err(_) => MediaError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "content.db",
            "清理未使用媒体失败",
        )
        .into_response(),
    }
}

fn percent_encode_header_value(raw: &str) -> String {
    let mut out = String::new();
    for byte in raw.as_bytes() {
        let ch = *byte as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~') {
            out.push(ch);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn ascii_fallback_filename(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "download".to_string()
    } else {
        trimmed.chars().take(80).collect()
    }
}

async fn media_public(
    State(state): State<PlatformWebState>,
    AxumPath(sha256): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if !is_valid_sha256(&sha256) {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    let sha_db = sha256.clone();
    let row = state
        .db
        .run(move |client| {
            let sha = sha_db.clone();
            Box::pin(async move {
                client
                    .query_opt(
                        "SELECT sha256, mime, filename FROM hivepost_platform.media_assets
                         WHERE sha256 = $1
                            OR variants @> jsonb_build_array(jsonb_build_object('sha256', $1::text))
                         LIMIT 1",
                        &[&sha],
                    )
                    .await
            })
        })
        .await;
    let row = match row {
        Ok(Some(row)) => row,
        Ok(None) => return (StatusCode::NOT_FOUND, "not found").into_response(),
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "unavailable").into_response(),
    };
    let mime: String = row.get("mime");
    let filename: String = row.get("filename");
    let bytes = match fs::read(media_object_path(&state.data_dir, &sha256)) {
        Ok(bytes) => bytes,
        Err(_) => return (StatusCode::NOT_FOUND, "not found").into_response(),
    };
    let etag = format!("\"{sha256}\"");
    let cache = "public, max-age=31536000, immutable";
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let disposition = if mime.starts_with("image/") {
        "inline".to_string()
    } else {
        format!(
            "attachment; filename=\"{}\"; filename*=UTF-8''{}",
            ascii_fallback_filename(&filename),
            percent_encode_header_value(&filename)
        )
    };
    if if_none_match.split(',').any(|item| item.trim() == etag) {
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, etag)
            .header(header::CACHE_CONTROL, cache)
            .header(
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; sandbox",
            )
            .body(axum::body::Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CONTENT_LENGTH, bytes.len().to_string())
        .header(header::CACHE_CONTROL, cache)
        .header(header::ETAG, etag)
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; sandbox",
        )
        .body(axum::body::Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny_png(width: u32, height: u32) -> Vec<u8> {
        let image = image::RgbImage::from_fn(width, height, |x, y| {
            image::Rgb([(x % 251) as u8, (y % 241) as u8, ((x + y) % 239) as u8])
        });
        let mut out = Vec::new();
        image
            .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    }

    #[test]
    fn sniffing_rejects_active_content_and_accepts_supported_types() {
        assert_eq!(sanitize_filename(Some("../../evil.png")), "evil.png");
        assert_eq!(sanitize_filename(Some("  ")), "upload");
        let png = tiny_png(32, 16);
        let sniffed = sniff_media(&png, "a.png").unwrap();
        assert_eq!(sniffed.mime, "image/png");
        assert_eq!((sniffed.width, sniffed.height), (Some(32), Some(16)));
        let pdf = b"%PDF-1.7\n...";
        assert_eq!(sniff_media(pdf, "a.pdf").unwrap().mime, "application/pdf");
        assert_eq!(
            sniff_media("hello world\n".as_bytes(), "note.md")
                .unwrap()
                .mime,
            "text/markdown"
        );
        assert_eq!(
            sniff_media("hello world".as_bytes(), "note.txt")
                .unwrap()
                .mime,
            "text/plain"
        );
        for (bytes, name) in [
            (
                b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>".as_slice(),
                "x.svg",
            ),
            (
                b"<html><script>alert(1)</script></html>".as_slice(),
                "x.html",
            ),
            (b"\x00\x01\x02\x03".as_slice(), "x.bin"),
            (b"".as_slice(), "empty.txt"),
        ] {
            let error = sniff_media(bytes, name).unwrap_err();
            assert!(
                error.code == "content.media-type" || error.code == "content.media-empty",
                "{name}: {}",
                error.code
            );
        }
    }

    #[test]
    fn variants_are_downscaled_and_never_upscaled() {
        let wide = tiny_png(600, 300);
        let variants = build_variants(&wide, "image/png", Some(600), Some(300)).unwrap();
        assert_eq!(variants.len(), 1);
        assert_eq!(variants[0].name, "small");
        assert_eq!((variants[0].width, variants[0].height), (480, 240));
        assert_eq!(
            sniff_media(&variants[0].bytes, "v.png").unwrap().width,
            Some(480)
        );
        let small = tiny_png(120, 80);
        assert!(build_variants(&small, "image/png", Some(120), Some(80))
            .unwrap()
            .is_empty());
        let huge = tiny_png(1000, 400);
        let variants = build_variants(&huge, "image/png", Some(1000), Some(400)).unwrap();
        assert_eq!(variants.len(), 2);
        assert_eq!(variants[1].name, "medium");
        assert_eq!((variants[1].width, variants[1].height), (960, 384));
    }

    #[test]
    fn sha_and_header_helpers_are_strict() {
        assert!(is_valid_sha256(&"a".repeat(64)));
        assert!(!is_valid_sha256(&"A".repeat(64)));
        assert!(!is_valid_sha256("abc"));
        assert_eq!(ascii_fallback_filename("你好 world.pdf"), "world.pdf");
        assert_eq!(percent_encode_header_value("a b.txt"), "a%20b.txt");
    }
}
