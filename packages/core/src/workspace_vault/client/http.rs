//! 平台 HTTP 会话与设备请求签名（ADR 0102 §8 / server-security-deployment §14）。
//! 会话仅内存存在；写请求自动带 X-Hivepost-CSRF；设备签名头由
//! WorkspaceRequestSignature（hivepost/workspace-request/v1）生成。

use super::*;
use crate::workspace_vault::canonical::{random_bytes, sha256_hex};
use crate::workspace_vault::request::WorkspaceRequestSignature;
use std::time::Duration;

struct HttpSession {
    token: String,
    csrf: String,
}

pub(crate) struct LoginInfo {
    pub account_id: String,
}

pub(crate) struct HttpResult {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub(crate) struct WorkspaceHttpClient {
    base_url: String,
    agent: ureq::Agent,
    session: Option<HttpSession>,
}

fn normalize_base_url(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.contains(char::is_whitespace)
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('\\')
    {
        return Err(cli_err(CODE_CLI, "服务端地址非法"));
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| cli_err(CODE_CLI, "服务端地址必须为 http(s)://host[:port]"))?;
    if rest.is_empty() || rest.contains('/') {
        return Err(cli_err(
            CODE_CLI,
            "服务端地址仅接受 scheme://host[:port]（不含路径）",
        ));
    }
    Ok(trimmed.to_string())
}

impl WorkspaceHttpClient {
    pub(crate) fn new(base_url: &str) -> Result<Self, CliError> {
        let base_url = normalize_base_url(base_url)?;
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .new_agent();
        Ok(Self {
            base_url,
            agent,
            session: None,
        })
    }

    pub(crate) fn has_session(&self) -> bool {
        self.session.is_some()
    }

    pub(crate) fn login(&mut self, username: &str, password: &str) -> Result<LoginInfo, CliError> {
        if username.trim().is_empty() || password.is_empty() {
            return Err(cli_err(CODE_CLI, "登录用户名或口令为空"));
        }
        let body = serde_json::to_vec(&json!({
            "username": username,
            "password": password,
        }))
        .map_err(|_| cli_err(CODE_CLI, "登录请求编码失败"))?;
        let response = self.send_raw(
            "POST",
            "/api/auth/login",
            Some("application/json"),
            &body,
            None,
            "",
            &[],
            MAX_JSON_RESPONSE_BYTES,
        )?;
        if response.status != 200 {
            return Err(map_error_response(&response));
        }
        let value: Value = serde_json::from_slice(&response.body)
            .map_err(|_| cli_err(CODE_HTTP, "登录响应不是合法 JSON"))?;
        let csrf = value["csrfToken"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| cli_err(CODE_HTTP, "登录响应缺少 csrfToken"))?
            .to_string();
        let account_id = value["user"]["id"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| cli_err(CODE_HTTP, "登录响应缺少用户 id"))?
            .to_string();
        let mut token = None;
        for (key, header_value) in &response.headers {
            if key != "set-cookie" || !header_value.contains("hivepost_session=") {
                continue;
            }
            for part in header_value.split(';') {
                let item = part.trim();
                if let Some(raw) = item.strip_prefix("hivepost_session=") {
                    if !raw.is_empty() {
                        token = Some(raw.to_string());
                    }
                }
            }
        }
        let token = token.ok_or_else(|| cli_err(CODE_HTTP, "登录响应缺少会话 Cookie"))?;
        self.session = Some(HttpSession { token, csrf });
        Ok(LoginInfo { account_id })
    }
}

impl WorkspaceHttpClient {
    #[allow(clippy::too_many_arguments)]
    fn send_raw(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: &[u8],
        signer: Option<&LocalIdentity>,
        workspace_id_for_sig: &str,
        extra_headers: &[(&str, &str)],
        max_body_bytes: usize,
    ) -> Result<HttpResult, CliError> {
        let url = format!("{}{}", self.base_url, path);
        let mut builder = ureq::http::Request::builder().method(method).uri(&url);
        builder = builder.header("Accept", "application/json");
        if let Some(content_type) = content_type {
            builder = builder.header("Content-Type", content_type);
        }
        if let Some(session) = &self.session {
            builder = builder.header("Cookie", format!("hivepost_session={}", session.token));
            if method != "GET" && method != "HEAD" {
                builder = builder.header("X-Hivepost-CSRF", &session.csrf);
            }
        }
        if let Some(identity) = signer {
            let signing_path = path.split('?').next().unwrap_or(path);
            let params = WorkspaceRequestSignature {
                method: method.to_string(),
                path: signing_path.to_string(),
                workspace_id: workspace_id_for_sig.to_string(),
                device_id: identity.device_id.clone(),
                timestamp_ms: now_ms(),
                nonce: hex::encode(random_bytes::<16>()),
                body_sha256: sha256_hex(body),
            };
            let message = params.signing_message().map_err(CliError::from_kernel)?;
            let signature = identity.keys.sign_message_hex(&message);
            builder = builder
                .header("X-Hivepost-Device", &identity.device_id)
                .header("X-Hivepost-Timestamp", params.timestamp_ms.to_string())
                .header("X-Hivepost-Nonce", &params.nonce)
                .header("X-Hivepost-Signature", &signature);
        }
        for (name, value) in extra_headers {
            builder = builder.header(*name, *value);
        }
        let request = builder
            .body(body.to_vec())
            .map_err(|_| cli_err(CODE_CLI, "构造 HTTP 请求失败"))?;
        let mut response = self
            .agent
            .run(request)
            .map_err(|_| cli_err(CODE_HTTP, "请求发送失败（网络或传输错误）"))?;
        let status = response.status().as_u16();
        let headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_ascii_lowercase(),
                    value.to_str().unwrap_or_default().to_string(),
                )
            })
            .collect();
        let body = response
            .body_mut()
            .with_config()
            .limit(max_body_bytes as u64)
            .read_to_vec()
            .map_err(|_| cli_err(CODE_HTTP, "读取响应失败或响应超过大小上限"))?;
        Ok(HttpResult {
            status,
            headers,
            body,
        })
    }
}

impl WorkspaceHttpClient {
    pub(crate) fn request_json(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        signer: Option<&LocalIdentity>,
        workspace_id_for_sig: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<Value, CliError> {
        let payload = match body {
            Some(value) => {
                serde_json::to_vec(value).map_err(|_| cli_err(CODE_CLI, "请求体编码失败"))?
            }
            None => Vec::new(),
        };
        let content_type = body.map(|_| "application/json");
        let response = self.send_raw(
            method,
            path,
            content_type,
            &payload,
            signer,
            workspace_id_for_sig,
            extra_headers,
            MAX_JSON_RESPONSE_BYTES,
        )?;
        if !(200..300).contains(&response.status) {
            return Err(map_error_response(&response));
        }
        if response.body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&response.body)
            .map_err(|_| cli_err(CODE_HTTP, "服务端响应不是合法 JSON"))
    }

    pub(crate) fn request_bytes(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        signer: Option<&LocalIdentity>,
        workspace_id_for_sig: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<Vec<u8>, CliError> {
        let content_type = if method == "GET" {
            None
        } else {
            Some("application/octet-stream")
        };
        let response = self.send_raw(
            method,
            path,
            content_type,
            body,
            signer,
            workspace_id_for_sig,
            extra_headers,
            MAX_BINARY_RESPONSE_BYTES,
        )?;
        if !(200..300).contains(&response.status) {
            return Err(map_error_response(&response));
        }
        Ok(response.body)
    }
}

fn map_error_response(response: &HttpResult) -> CliError {
    if let Ok(value) = serde_json::from_slice::<Value>(&response.body) {
        let code = value["code"].as_str().unwrap_or_default();
        let mapped = static_server_code(code);
        let message = value["error"]
            .as_str()
            .map(|text| {
                text.chars()
                    .filter(|ch| !ch.is_control())
                    .take(300)
                    .collect::<String>()
            })
            .filter(|text| !text.is_empty())
            .unwrap_or_else(|| "服务端拒绝请求".to_string());
        return cli_err(mapped, message);
    }
    cli_err(CODE_HTTP, format!("服务端返回 HTTP {}", response.status))
}
