//! 测试辅助：TOTP 绑定与带 TOTP 挑战的登录（ADR 0110 S3-D 认证加固后各 HTTP 测试共用）。
//!
//! 仅使用标准库 TCP HTTP 客户端（与各测试文件自带的 `http` 辅助解耦），
//! 密钥只保存在本测试进程内存（按 `端口:用户名` 索引），不写入任何输出。
#![allow(dead_code)]

use hivepost_server::platform::totp::{base32_decode, totp_code_at_step, TOTP_PERIOD_SECS};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone)]
struct TotpEntry {
    secret: String,
    recovery_codes: Arc<Mutex<Vec<String>>>,
}

static SECRETS: Mutex<BTreeMap<String, TotpEntry>> = Mutex::new(BTreeMap::new());
static LAST_BY_USER: Mutex<BTreeMap<String, TotpEntry>> = Mutex::new(BTreeMap::new());

fn registry_key(port: u16, username: &str) -> String {
    format!("{port}:{}", username.trim().to_lowercase())
}

fn decode_chunked(mut rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = rest.windows(2).position(|window| window == b"\r\n") {
        let size_line = String::from_utf8_lossy(&rest[..pos]);
        let size = usize::from_str_radix(size_line.trim().split(';').next().unwrap_or(""), 16)
            .unwrap_or(0);
        rest = &rest[pos + 2..];
        if size == 0 || rest.len() < size {
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size..];
        if rest.starts_with(b"\r\n") {
            rest = &rest[2..];
        }
    }
    out
}

struct SimpleResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl SimpleResp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    fn session_token(&self) -> String {
        for (key, value) in &self.headers {
            if key == "set-cookie" && value.contains("hivepost_session=") {
                let token = value
                    .split(';')
                    .next()
                    .and_then(|pair| pair.trim().strip_prefix("hivepost_session="))
                    .unwrap_or("");
                if !token.is_empty() {
                    return token.to_string();
                }
            }
        }
        String::new()
    }
}

fn http_raw(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> SimpleResp {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("连接测试服务器失败");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    for (key, value) in headers {
        request.push_str(&format!("{key}: {value}\r\n"));
    }
    if let Some(body) = body {
        if !headers
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case("content-type"))
        {
            request.push_str("Content-Type: application/json\r\n");
        }
        request.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        let _ = stream.write_all(request.as_bytes());
        let _ = stream.write_all(body);
    } else {
        request.push_str("\r\n");
        let _ = stream.write_all(request.as_bytes());
    }
    let _ = stream.flush();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("http header separator");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut body_bytes = raw[split + 4..].to_vec();
    let status = head
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0);
    let mut header_list = Vec::new();
    for line in head.lines().skip(1) {
        if let Some((key, value)) = line.split_once(':') {
            header_list.push((key.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    if header_list
        .iter()
        .any(|(key, value)| key == "transfer-encoding" && value.contains("chunked"))
    {
        body_bytes = decode_chunked(&body_bytes);
    }
    SimpleResp {
        status,
        headers: header_list,
        body: body_bytes,
    }
}

/// 由 base32 密钥计算当前时间步的 6 位 TOTP 验证码。
pub fn totp_now(secret_base32: &str) -> String {
    let secret = base32_decode(secret_base32).expect("base32 secret");
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);
    let step = now_ms / 1000 / TOTP_PERIOD_SECS;
    totp_code_at_step(&secret, step)
}

/// 为已登录的实例管理员会话绑定并确认 TOTP（setup + confirm），并登记密钥供后续登录挑战使用。
pub fn enroll_totp(
    port: u16,
    username: &str,
    password: &str,
    cookie: &str,
    csrf: &str,
) -> (String, Vec<String>) {
    let headers = vec![
        ("Cookie".to_string(), cookie.to_string()),
        ("X-Hivepost-CSRF".to_string(), csrf.to_string()),
    ];
    let body = json!({ "password": password }).to_string();
    let setup = http_raw(
        port,
        "POST",
        "/api/auth/totp/setup",
        &headers,
        Some(body.as_bytes()),
    );
    assert_eq!(
        setup.status,
        200,
        "TOTP setup 失败（{}）：{}",
        setup.status,
        String::from_utf8_lossy(&setup.body)
    );
    let value = setup.json();
    let secret = value["secret"].as_str().expect("totp secret").to_string();
    let recovery_codes: Vec<String> = value["recoveryCodes"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let code = totp_now(&secret);
    let confirm_body = json!({ "code": code }).to_string();
    let confirm = http_raw(
        port,
        "POST",
        "/api/auth/totp/confirm",
        &headers,
        Some(confirm_body.as_bytes()),
    );
    assert_eq!(
        confirm.status,
        200,
        "TOTP confirm 失败（{}）：{}",
        confirm.status,
        String::from_utf8_lossy(&confirm.body)
    );
    let entry = TotpEntry {
        secret: secret.clone(),
        recovery_codes: Arc::new(Mutex::new(recovery_codes.clone())),
    };
    SECRETS
        .lock()
        .expect("secrets lock")
        .insert(registry_key(port, username), entry.clone());
    LAST_BY_USER
        .lock()
        .expect("secrets lock")
        .insert(username.trim().to_lowercase(), entry);
    (secret, recovery_codes)
}

/// 读取某端口已登记的 TOTP 密钥与恢复码副本（用于同一测试内重启/恢复后换端口登记）。
pub fn snapshot_totp(port: u16, username: &str) -> Option<(String, Vec<String>)> {
    let guard = SECRETS.lock().expect("secrets lock");
    let entry = guard.get(&registry_key(port, username))?;
    let codes = entry.recovery_codes.lock().expect("codes lock").clone();
    Some((entry.secret.clone(), codes))
}

/// 把已绑定的 TOTP 密钥登记到新的服务端口（服务器重启换端口后复用同一账号密钥）。
pub fn register_totp(port: u16, username: &str, secret: &str, recovery_codes: &[String]) {
    let entry = TotpEntry {
        secret: secret.to_string(),
        recovery_codes: Arc::new(Mutex::new(recovery_codes.to_vec())),
    };
    SECRETS
        .lock()
        .expect("secrets lock")
        .insert(registry_key(port, username), entry.clone());
    LAST_BY_USER
        .lock()
        .expect("secrets lock")
        .insert(username.trim().to_lowercase(), entry);
}

/// 登录并在服务端要求时自动完成 TOTP 挑战；返回 `(status, sessionToken, bodyJson)`。
pub fn login_with_totp(port: u16, username: &str, password: &str) -> (u16, String, Value) {
    login_with_totp_presenting(port, username, password, None)
}

/// 同上，但登录请求携带既有会话 Cookie（验证会话轮换：旧会话在新会话签发时撤销）。
pub fn login_with_totp_presenting(
    port: u16,
    username: &str,
    password: &str,
    presented_cookie: Option<&str>,
) -> (u16, String, Value) {
    let headers: Vec<(String, String)> = presented_cookie
        .map(|cookie| vec![("Cookie".to_string(), cookie.to_string())])
        .unwrap_or_default();
    let body = json!({ "username": username, "password": password }).to_string();
    let resp = http_raw(
        port,
        "POST",
        "/api/auth/login",
        &headers,
        Some(body.as_bytes()),
    );
    let value = resp.json();
    if resp.status == 200 && value["mfaRequired"].as_bool() == Some(true) {
        let challenge_id = value["challengeId"].as_str().unwrap_or("").to_string();
        // 优先使用一次性恢复码（避免同一 30s 时间步内重复使用 TOTP 码触发单调防重放）；
        // 恢复码耗尽后回退当前 TOTP 码（若同一时间步已使用，需调用方等待下一时间步）。
        let (code, maybe_entry) = {
            let key = registry_key(port, username);
            let user_key = username.trim().to_lowercase();
            let entry = {
                let guard = SECRETS.lock().expect("secrets lock");
                guard.get(&key).cloned()
            };
            let entry = match entry {
                Some(entry) => Some(entry),
                None => LAST_BY_USER
                    .lock()
                    .expect("secrets lock")
                    .get(&user_key)
                    .cloned(),
            };
            match entry {
                Some(entry) => {
                    let mut codes = entry.recovery_codes.lock().expect("codes lock");
                    if !codes.is_empty() {
                        (codes.remove(0), None)
                    } else {
                        drop(codes);
                        (totp_now(&entry.secret), None)
                    }
                }
                None => (String::new(), Some(())),
            }
        };
        if maybe_entry.is_some() {
            panic!("测试未登记 {username} 的 TOTP 密钥（是否缺少 enroll_totp？）");
        }
        let totp_body = json!({ "challengeId": challenge_id, "code": code }).to_string();
        let totp_resp = http_raw(
            port,
            "POST",
            "/api/auth/login/totp",
            &headers,
            Some(totp_body.as_bytes()),
        );
        return (
            totp_resp.status,
            totp_resp.session_token(),
            totp_resp.json(),
        );
    }
    (resp.status, resp.session_token(), value)
}

/// 把测试中不再希望受管理员 TOTP 强制约束的账号标记为普通账号（非实例管理员），
/// 用标准 `login_with_totp` 仍可直接登录（普通账号不强制 TOTP）。
pub fn plain_login(port: u16, username: &str, password: &str) -> (u16, String, Value) {
    let body = json!({ "username": username, "password": password }).to_string();
    let resp = http_raw(port, "POST", "/api/auth/login", &[], Some(body.as_bytes()));
    (resp.status, resp.session_token(), resp.json())
}
