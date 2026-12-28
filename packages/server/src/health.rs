use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use std::fs::OpenOptions;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 数据库就绪探针（平台模式注入 PostgreSQL 检查；单用户模式为 `None`）。
pub type ReadyCheck = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

#[derive(Clone)]
pub struct HealthState {
    pub ready_check: Option<ReadyCheck>,
    pub data_dir: PathBuf,
}

/// 存活与就绪探针（无需登录；返回最小状态，不泄露依赖地址/错误细节）。
pub fn routes(state: HealthState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(state)
}

async fn healthz() -> Response {
    no_store((StatusCode::OK, Json(json!({ "status": "ok" }))).into_response())
}

async fn readyz(State(state): State<HealthState>) -> Response {
    let db_ok = match state.ready_check.as_ref() {
        Some(check) => check().await,
        None => true,
    };
    let data_dir = state.data_dir.clone();
    let disk_ok = tokio::task::spawn_blocking(move || probe_disk(&data_dir))
        .await
        .unwrap_or(false);
    let database_state = if state.ready_check.is_none() {
        "not_configured"
    } else if db_ok {
        "ok"
    } else {
        "unavailable"
    };
    let disk_state = if disk_ok { "ok" } else { "unavailable" };
    let ready = db_ok && disk_ok;
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    no_store(
        (
            status,
            Json(json!({
                "status": if ready { "ready" } else { "not_ready" },
                "checks": {
                    "database": database_state,
                    "disk": disk_state,
                }
            })),
        )
            .into_response(),
    )
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

/// 磁盘探针：在数据目录创建并同步一个临时探针文件后删除；只读/满盘/目录丢失返回 false。
pub fn probe_disk(data_dir: &Path) -> bool {
    if !data_dir.is_dir() {
        return false;
    }
    for _ in 0..3 {
        let seq = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!(".readyz-{}-{}.tmp", std::process::id(), seq);
        let path = data_dir.join(name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                let ok = file.write_all(b"ok").and_then(|_| file.sync_all()).is_ok();
                drop(file);
                let _ = std::fs::remove_file(&path);
                return ok;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[test]
    fn disk_probe_detects_missing_and_writable_directory() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(probe_disk(tmp.path()));
        let missing = tmp.path().join("missing");
        assert!(!probe_disk(&missing));
    }

    #[tokio::test]
    async fn readyz_returns_503_when_disk_unavailable_and_minimal_body() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("missing");
        let app = routes(HealthState {
            ready_check: None,
            data_dir: missing,
        });
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["status"], "not_ready");
        assert_eq!(value["checks"]["disk"], "unavailable");
        assert_eq!(value["checks"]["database"], "not_configured");
    }

    #[tokio::test]
    async fn healthz_and_readyz_report_ok_for_legacy_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let app = routes(HealthState {
            ready_check: None,
            data_dir: tmp.path().to_path_buf(),
        });
        let health = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert_eq!(
            health.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let ready = app
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ready.status(), StatusCode::OK);
        let body = axum::body::to_bytes(ready.into_body(), 1024).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["status"], "ready");
        assert_eq!(value["checks"]["disk"], "ok");
        assert_eq!(value["checks"]["database"], "not_configured");
    }
}
