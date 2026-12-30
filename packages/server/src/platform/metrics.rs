//! `GET /metrics` 与进程内低基数指标（ADR 0110 §5.4 / D9）。
//!
//! - 非会话端点：回环来源可直接访问；非回环必须 `Authorization: Bearer <HIVEPOST_METRICS_TOKEN>`
//!   （常量时间比较；未配置 token 时非回环 403 `auth.forbidden`）；
//! - `Content-Type: text/plain; version=0.0.4; charset=utf-8`、`Cache-Control: no-store`、无 CORS；
//! - 只采集固定 route 模板与状态类，不采集请求体/查询串/头/Cookie/CSRF/令牌/口令/TOTP/
//!   用户或工作区 id/IP/对象 key/SQL/错误消息；
//! - 指标随进程重启清零（可接受；多实例各自暴露、由 Prometheus 聚合）。

use super::backup_status::load_backup_status;
use super::health::probe_disk;
use super::web::{PeerInfo, PlatformWebState};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hivepost_core::auth::constant_time_eq;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// 固定延迟桶（秒）；最后一项为 `+Inf`（累计计数）。
const DURATION_BUCKETS: [f64; 11] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];
const BUCKET_LABELS: [&str; 12] = [
    "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10", "+Inf",
];

#[derive(Default)]
struct MetricsState {
    requests: BTreeMap<(String, String, String), u64>,
    durations: BTreeMap<String, [u64; 12]>,
}

pub struct Metrics {
    state: Mutex<MetricsState>,
    in_flight: AtomicI64,
    login_failures: std::sync::atomic::AtomicU64,
    login_locked: std::sync::atomic::AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(MetricsState::default()),
            in_flight: AtomicI64::new(0),
            login_failures: std::sync::atomic::AtomicU64::new(0),
            login_locked: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn enter_request(&self) {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
    }

    pub fn leave_request(&self) {
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn record_http(&self, method: &str, path: &str, status: u16, duration_secs: f64) {
        let route = route_template(path).to_string();
        let status_class = match status {
            100..=199 => "1xx",
            200..=299 => "2xx",
            300..=399 => "3xx",
            400..=499 => "4xx",
            _ => "5xx",
        };
        let method = normalized_method(method);
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        *state
            .requests
            .entry((method.to_string(), route.clone(), status_class.to_string()))
            .or_insert(0) += 1;
        let bucket_counts = state.durations.entry(route).or_insert([0u64; 12]);
        if duration_secs.is_finite() {
            let mut start = DURATION_BUCKETS.len();
            for (index, limit) in DURATION_BUCKETS.iter().enumerate() {
                if duration_secs <= *limit {
                    start = index;
                    break;
                }
            }
            // 累计桶语义：命中桶及其后的所有桶（含 +Inf）各 +1。
            for count in bucket_counts.iter_mut().skip(start) {
                *count += 1;
            }
        } else {
            bucket_counts[11] += 1;
        }
    }

    /// 记录一次登录失败（口令错误/TOTP 错误等，无用户名/IP 标签）。
    pub fn record_login_failure(&self) {
        self.login_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// 记录一次因锁定被拒绝的登录（429 `auth.rate-limited`）。
    pub fn record_login_locked(&self) {
        self.login_locked.fetch_add(1, Ordering::Relaxed);
    }

    pub fn login_failures(&self) -> u64 {
        self.login_failures.load(Ordering::Relaxed)
    }

    pub fn login_locked(&self) -> u64 {
        self.login_locked.load(Ordering::Relaxed)
    }

    pub fn render(&self, snapshot: MetricsSnapshot) -> String {
        let state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut out = String::new();
        let version = env!("CARGO_PKG_VERSION");
        out.push_str("# HELP hivepost_build_info Build version information.\n");
        out.push_str("# TYPE hivepost_build_info gauge\n");
        out.push_str(&format!(
            "hivepost_build_info{{version=\"{}\"}} 1\n",
            escape_label(version)
        ));

        out.push_str("# HELP hivepost_http_requests_total Total HTTP requests by method, route template and status class.\n");
        out.push_str("# TYPE hivepost_http_requests_total counter\n");
        for ((method, route, status_class), count) in &state.requests {
            out.push_str(&format!(
                "hivepost_http_requests_total{{method=\"{}\",route=\"{}\",status_class=\"{}\"}} {}\n",
                escape_label(method),
                escape_label(route),
                escape_label(status_class),
                count
            ));
        }

        out.push_str("# HELP hivepost_http_request_duration_seconds HTTP request latency histogram (fixed buckets).\n");
        out.push_str("# TYPE hivepost_http_request_duration_seconds histogram\n");
        for (route, counts) in &state.durations {
            for (index, label) in BUCKET_LABELS.iter().enumerate() {
                out.push_str(&format!(
                    "hivepost_http_request_duration_seconds_bucket{{route=\"{}\",le=\"{}\"}} {}\n",
                    escape_label(route),
                    label,
                    counts[index]
                ));
            }
            out.push_str(&format!(
                "hivepost_http_request_duration_seconds_count{{route=\"{}\"}} {}\n",
                escape_label(route),
                counts[11]
            ));
        }

        out.push_str("# HELP hivepost_http_requests_in_flight In-flight HTTP requests.\n");
        out.push_str("# TYPE hivepost_http_requests_in_flight gauge\n");
        out.push_str(&format!(
            "hivepost_http_requests_in_flight {}\n",
            self.in_flight.load(Ordering::Relaxed).max(0)
        ));

        out.push_str("# HELP hivepost_auth_login_failures_total Total failed login attempts (no user/IP labels).\n");
        out.push_str("# TYPE hivepost_auth_login_failures_total counter\n");
        out.push_str(&format!(
            "hivepost_auth_login_failures_total {}\n",
            self.login_failures.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP hivepost_auth_login_locked_total Total login rejections due to active lockout.\n");
        out.push_str("# TYPE hivepost_auth_login_locked_total counter\n");
        out.push_str(&format!(
            "hivepost_auth_login_locked_total {}\n",
            self.login_locked.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP hivepost_backup_status_configured Whether the scheduled backup status file is present and valid.\n");
        out.push_str("# TYPE hivepost_backup_status_configured gauge\n");
        out.push_str(&format!(
            "hivepost_backup_status_configured {}\n",
            if snapshot.backup_configured { 1 } else { 0 }
        ));
        out.push_str("# HELP hivepost_backup_last_success_timestamp_seconds Unix timestamp of the last successful verified backup.\n");
        out.push_str("# TYPE hivepost_backup_last_success_timestamp_seconds gauge\n");
        out.push_str(&format!(
            "hivepost_backup_last_success_timestamp_seconds {}\n",
            snapshot.backup_last_success_seconds
        ));
        out.push_str("# HELP hivepost_backup_last_attempt_failed Whether the last scheduled backup attempt failed.\n");
        out.push_str("# TYPE hivepost_backup_last_attempt_failed gauge\n");
        out.push_str(&format!(
            "hivepost_backup_last_attempt_failed {}\n",
            if snapshot.backup_last_attempt_failed {
                1
            } else {
                0
            }
        ));

        out.push_str("# HELP hivepost_ready Overall readiness (database + disk writable).\n");
        out.push_str("# TYPE hivepost_ready gauge\n");
        out.push_str(&format!("hivepost_ready {}\n", bool_gauge(snapshot.ready)));
        out.push_str("# HELP hivepost_db_ready Database readiness.\n");
        out.push_str("# TYPE hivepost_db_ready gauge\n");
        out.push_str(&format!(
            "hivepost_db_ready {}\n",
            bool_gauge(snapshot.db_ready)
        ));
        out.push_str("# HELP hivepost_disk_writable Whether the data directory is writable.\n");
        out.push_str("# TYPE hivepost_disk_writable gauge\n");
        out.push_str(&format!(
            "hivepost_disk_writable {}\n",
            bool_gauge(snapshot.disk_writable)
        ));
        if let Some(free) = snapshot.disk_free_bytes {
            out.push_str("# HELP hivepost_disk_free_bytes Available bytes on the data directory filesystem.\n");
            out.push_str("# TYPE hivepost_disk_free_bytes gauge\n");
            out.push_str(&format!("hivepost_disk_free_bytes {free}\n"));
        }
        out
    }
}

fn bool_gauge(value: bool) -> u8 {
    if value {
        1
    } else {
        0
    }
}

fn escape_label(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn normalized_method(method: &str) -> &'static str {
    match method.to_ascii_uppercase().as_str() {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "PATCH" => "PATCH",
        "OPTIONS" => "OPTIONS",
        _ => "OTHER",
    }
}

/// 固定 route 模板（不含原始 id/查询串/对象 key/用户输入；未知路径折 `unmatched`）。
pub fn route_template(path: &str) -> &'static str {
    match path {
        "/" => return "/",
        "/login" => return "/login",
        "/console" => return "/console",
        "/healthz" => return "/healthz",
        "/readyz" => return "/readyz",
        "/metrics" => return "/metrics",
        "/api/auth/me" => return "/api/auth/me",
        "/api/auth/setup" => return "/api/auth/setup",
        "/api/auth/login" => return "/api/auth/login",
        "/api/auth/login/totp" => return "/api/auth/login/totp",
        "/api/auth/logout" => return "/api/auth/logout",
        "/api/auth/password" => return "/api/auth/password",
        "/api/auth/totp/setup" => return "/api/auth/totp/setup",
        "/api/auth/totp/confirm" => return "/api/auth/totp/confirm",
        "/api/auth/totp/disable" => return "/api/auth/totp/disable",
        "/api/account/root" => return "/api/account/root",
        "/api/account/devices" => return "/api/account/devices",
        "/api/account/privacy/export" => return "/api/account/privacy/export",
        "/api/console/privacy/export" => return "/api/console/privacy/export",
        "/api/invitations" => return "/api/invitations",
        "/api/workspaces" => return "/api/workspaces",
        _ => {}
    }
    if path.starts_with("/assets/") {
        return "static";
    }
    if path.starts_with("/apps/") {
        return "apps-page";
    }
    if path.starts_with("/api/account/") {
        return "/api/account/*";
    }
    if path.starts_with("/api/invitations/") {
        return "/api/invitations/*";
    }
    if let Some(rest) = path.strip_prefix("/api/workspaces/") {
        let segments: Vec<&str> = rest.split('/').collect();
        if segments.len() >= 2 {
            return match segments[1] {
                "" => "/api/workspaces/:id",
                "objects" if segments.len() == 2 => "/api/workspaces/:id/objects",
                "objects" => "/api/workspaces/:id/objects/*",
                "quota" => "/api/workspaces/:id/quota",
                "initialize" => "/api/workspaces/:id/initialize",
                "directory" => "/api/workspaces/:id/directory",
                "invitations" if segments.len() == 2 => "/api/workspaces/:id/invitations",
                "invitations" => "/api/workspaces/:id/invitations/*",
                "envelopes" if segments.len() == 2 => "/api/workspaces/:id/envelopes",
                "envelopes" => "/api/workspaces/:id/envelopes/*",
                "recovery-package" => "/api/workspaces/:id/recovery-package",
                "recovery-claim" => "/api/workspaces/:id/recovery-claim",
                "members" => "/api/workspaces/:id/members/*",
                "plugins" if segments.len() == 2 => "/api/workspaces/:id/plugins",
                "plugins" => "/api/workspaces/:id/plugins/*",
                _ => "/api/workspaces/:id/*",
            };
        }
        return "/api/workspaces/:id/*";
    }
    if let Some(rest) = path.strip_prefix("/api/platform/admin/") {
        let segments: Vec<&str> = rest.split('/').collect();
        return match (segments.first().copied().unwrap_or(""), segments.len()) {
            ("accounts", 1) => "/api/platform/admin/accounts",
            ("accounts", _) => "/api/platform/admin/accounts/*",
            ("instance", 2) if segments[1] == "profile" => "/api/platform/admin/instance/profile",
            ("instance", _) => "/api/platform/admin/instance/*",
            ("plugins", 1) => "/api/platform/admin/plugins",
            ("plugins", _) => "/api/platform/admin/plugins/*",
            ("workspaces", _) => "/api/platform/admin/workspaces/*",
            ("ops", 2) if segments[1] == "backup-status" => "/api/platform/admin/ops/backup-status",
            ("ops", _) => "/api/platform/admin/ops/*",
            _ => "/api/platform/admin/*",
        };
    }
    if path.starts_with("/api/apps/") {
        return "/api/apps/*";
    }
    if path.starts_with("/api/") {
        return "/api/*";
    }
    "unmatched"
}

pub struct MetricsSnapshot {
    pub backup_configured: bool,
    pub backup_last_success_seconds: u64,
    pub backup_last_attempt_failed: bool,
    pub ready: bool,
    pub db_ready: bool,
    pub disk_writable: bool,
    pub disk_free_bytes: Option<u64>,
}

#[cfg(unix)]
fn disk_free_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc == 0 {
        Some((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
    } else {
        None
    }
}

#[cfg(not(unix))]
fn disk_free_bytes(_path: &Path) -> Option<u64> {
    None
}

fn metrics_authorized(loopback: bool, headers: &HeaderMap) -> bool {
    if loopback {
        return true;
    }
    let configured = std::env::var("HIVEPOST_METRICS_TOKEN")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let Some(expected) = configured else {
        return false;
    };
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let provided = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim)
        .unwrap_or("");
    !provided.is_empty() && constant_time_eq(&expected, provided)
}

/// `GET /metrics` 处理器（挂在 web::router 的 public 组，经历 Host 守卫；不走会话/CSRF）。
pub async fn metrics_handler(
    State(state): State<PlatformWebState>,
    axum::Extension(peer): axum::Extension<PeerInfo>,
    headers: HeaderMap,
) -> Response {
    if !metrics_authorized(peer.loopback, &headers) {
        let mut response = (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "指标端点仅限本机或持有有效 Bearer 令牌", "code": "auth.forbidden" })),
        )
            .into_response();
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
        return response;
    }
    let db_ready = state.db.check_ready().await;
    let data_dir = state.data_dir.clone();
    let probe_dir = data_dir.clone();
    let disk_writable = tokio::task::spawn_blocking(move || probe_disk(&probe_dir))
        .await
        .ok()
        .unwrap_or(false);
    let free_dir = data_dir.clone();
    let disk_free = tokio::task::spawn_blocking(move || disk_free_bytes(&free_dir))
        .await
        .ok()
        .flatten();
    let backup = load_backup_status(&data_dir);
    let snapshot = MetricsSnapshot {
        backup_configured: backup.configured,
        backup_last_success_seconds: backup
            .last_success_at_ms
            .map(|ms| (ms.max(0) as u64) / 1000)
            .unwrap_or(0),
        backup_last_attempt_failed: backup.last_attempt_ok == Some(false),
        ready: db_ready && disk_writable,
        db_ready,
        disk_writable,
        disk_free_bytes: disk_free,
    };
    let body = state.metrics.render(snapshot);
    let mut response = (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

/// 供 `security_guard` 使用的请求计时守卫（异常路径也保证 in-flight 回落）。
pub struct RequestMetricsGuard {
    metrics: std::sync::Arc<Metrics>,
    started: Instant,
    method: String,
    path: String,
    finished: bool,
}

impl RequestMetricsGuard {
    pub fn start(metrics: std::sync::Arc<Metrics>, method: &str, path: &str) -> Self {
        metrics.enter_request();
        Self {
            metrics,
            started: Instant::now(),
            method: method.to_string(),
            path: path.to_string(),
            finished: false,
        }
    }

    pub fn finish(mut self, status: u16) {
        self.metrics.record_http(
            &self.method,
            &self.path,
            status,
            self.started.elapsed().as_secs_f64(),
        );
        self.metrics.leave_request();
        self.finished = true;
    }
}

impl Drop for RequestMetricsGuard {
    fn drop(&mut self) {
        // 未显式 finish（如提前返回）时回落 in-flight 且不记录状态码。
        if !self.finished {
            self.metrics.leave_request();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_templates_are_low_cardinality_and_hide_ids() {
        assert_eq!(route_template("/"), "/");
        assert_eq!(route_template("/console"), "/console");
        assert_eq!(route_template("/assets/app.abc.js"), "static");
        assert_eq!(
            route_template("/api/workspaces/ws_secretid/objects/record/abc"),
            "/api/workspaces/:id/objects/*"
        );
        assert_eq!(
            route_template("/api/workspaces/ws_a/objects"),
            "/api/workspaces/:id/objects"
        );
        assert_eq!(
            route_template("/api/workspaces/ws_a/quota"),
            "/api/workspaces/:id/quota"
        );
        assert_eq!(
            route_template("/api/platform/admin/workspaces/ws_a/quota"),
            "/api/platform/admin/workspaces/*"
        );
        assert_eq!(
            route_template("/api/platform/admin/ops/backup-status"),
            "/api/platform/admin/ops/backup-status"
        );
        assert_eq!(
            route_template("/api/apps/sample-app/workspaces/ws_x/entries"),
            "/api/apps/*"
        );
        assert_eq!(route_template("/random/unknown/path"), "unmatched");
        assert!(!route_template("/api/workspaces/ws_secretid/quota").contains("ws_secretid"));
    }

    #[test]
    fn metrics_auth_requires_bearer_token_for_non_loopback() {
        std::env::remove_var("HIVEPOST_METRICS_TOKEN");
        let empty = HeaderMap::new();
        assert!(metrics_authorized(true, &empty));
        assert!(!metrics_authorized(false, &empty));
        std::env::set_var("HIVEPOST_METRICS_TOKEN", "metrics-token-xyz");
        assert!(!metrics_authorized(false, &empty));
        let mut wrong = HeaderMap::new();
        wrong.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("Bearer wrong-token"),
        );
        assert!(!metrics_authorized(false, &wrong));
        let mut good = HeaderMap::new();
        good.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("Bearer metrics-token-xyz"),
        );
        assert!(metrics_authorized(false, &good));
        std::env::remove_var("HIVEPOST_METRICS_TOKEN");
    }

    #[test]
    fn metrics_render_counts_buckets_and_never_leaks_inputs() {
        let metrics = Metrics::new();
        metrics.enter_request();
        metrics.leave_request();
        metrics.record_http("GET", "/api/workspaces/ws_secret/objects", 200, 0.003);
        metrics.record_http("GET", "/api/workspaces/ws_secret/objects", 404, 0.7);
        metrics.record_login_failure();
        metrics.record_login_locked();
        let body = metrics.render(MetricsSnapshot {
            backup_configured: true,
            backup_last_success_seconds: 1_700_000_000,
            backup_last_attempt_failed: false,
            ready: true,
            db_ready: true,
            disk_writable: true,
            disk_free_bytes: Some(123456789),
        });
        assert!(body.contains(
            "hivepost_http_requests_total{method=\"GET\",route=\"/api/workspaces/:id/objects\",status_class=\"2xx\"} 1"
        ));
        assert!(body.contains(
            "hivepost_http_requests_total{method=\"GET\",route=\"/api/workspaces/:id/objects\",status_class=\"4xx\"} 1"
        ));
        assert!(body.contains("hivepost_http_request_duration_seconds_bucket{route=\"/api/workspaces/:id/objects\",le=\"0.005\"} 1"));
        assert!(body.contains("hivepost_http_request_duration_seconds_bucket{route=\"/api/workspaces/:id/objects\",le=\"1\"} 2"));
        assert!(body.contains("hivepost_http_request_duration_seconds_bucket{route=\"/api/workspaces/:id/objects\",le=\"+Inf\"} 2"));
        assert!(body.contains("hivepost_auth_login_failures_total 1"));
        assert!(body.contains("hivepost_auth_login_locked_total 1"));
        assert!(body.contains("hivepost_backup_last_success_timestamp_seconds 1700000000"));
        assert!(body.contains("hivepost_backup_status_configured 1"));
        assert!(body.contains("hivepost_backup_last_attempt_failed 0"));
        assert!(body.contains("hivepost_ready 1"));
        assert!(body.contains("hivepost_disk_free_bytes 123456789"));
        assert!(body.contains("hivepost_build_info{version="));
        assert!(!body.contains("ws_secret"));
        assert!(!body.contains("record/"));
    }
}
