//! 宿主模型网关（Agent 第一方系统应用的基础服务）：
//! - 只对接 OpenAI 兼容的 `POST {baseUrl}/chat/completions`（模型无关：云端厂商与本地推理服务通用）；
//! - 配置保存在控制台设置文件里（`apiKey` 只写不回显）；错误码固定，不包含密钥或服务端响应正文；
//! - 只负责单次补全调用（消息、工具定义、工具调用与用量解析）；多轮编排与审批归 Agent 运行时。

use super::PlatformError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;
pub const MIN_TIMEOUT_MS: u64 = 1_000;
pub const MAX_TIMEOUT_MS: u64 = 120_000;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_REQUEST_BYTES: usize = 512 * 1024;
const MAX_BASE_URL_CHARS: usize = 300;
const MAX_MODEL_CHARS: usize = 120;
const MAX_API_KEY_CHARS: usize = 512;

fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}

/// 持久化在控制台设置里的模型网关配置；`api_key` 属于敏感字段，不进入任何对外视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelGatewayConfig {
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl Default for ModelGatewayConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            model: String::new(),
            api_key: None,
            timeout_ms: DEFAULT_TIMEOUT_MS,
        }
    }
}

/// 控制台保存模型网关设置的输入：`api_key` 为空表示保持原密钥，`clear_api_key` 显式清除。
#[derive(Debug, Clone, Default)]
pub struct ModelGatewayInput {
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
    pub clear_api_key: bool,
    pub timeout_ms: Option<u64>,
}

/// 一次补全请求（OpenAI 兼容格式的消息与工具定义，由 Agent 运行时构造）。
#[derive(Debug, Clone, Default)]
pub struct ChatRequest {
    pub messages: Vec<Value>,
    pub tools: Vec<Value>,
}

/// 模型返回的一次工具调用（`arguments` 为模型给出的原始 JSON 字符串）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelToolCall {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

/// 一次补全调用的解析结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatResponse {
    pub model: Option<String>,
    pub content: String,
    pub tool_calls: Vec<ModelToolCall>,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
}

/// 校验并合并模型网关设置（空密钥保持旧值；`clearApiKey` 显式清除）。
pub fn apply_settings(
    existing: Option<&ModelGatewayConfig>,
    input: ModelGatewayInput,
) -> Result<ModelGatewayConfig, String> {
    let base_url = validate_base_url(&input.base_url)?;
    let model = validate_model(&input.model)?;
    let timeout_ms = match input.timeout_ms {
        Some(value) => validate_timeout(value)?,
        None => existing
            .map(|config| validate_timeout(config.timeout_ms))
            .transpose()?
            .unwrap_or(DEFAULT_TIMEOUT_MS),
    };
    let api_key = if input.clear_api_key {
        None
    } else {
        match input
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(raw) => Some(validate_api_key(raw)?),
            None => existing.and_then(|config| config.api_key.clone()),
        }
    };
    Ok(ModelGatewayConfig {
        base_url,
        model,
        api_key,
        timeout_ms,
    })
}

/// 控制台展示用视图：不回显 API Key，只给出是否已设置。
pub fn settings_view(config: Option<&ModelGatewayConfig>) -> Value {
    let config = config.cloned().unwrap_or_default();
    let configured = validate_stored(&config).is_ok();
    json!({
        "configured": configured,
        "config": {
            "baseUrl": config.base_url,
            "model": config.model,
            "apiKeySet": config.api_key.is_some(),
            "timeoutMs": config.timeout_ms,
        },
        "defaults": { "timeoutMs": DEFAULT_TIMEOUT_MS },
        "limits": {
            "baseUrlMaxChars": MAX_BASE_URL_CHARS,
            "modelMaxChars": MAX_MODEL_CHARS,
            "apiKeyMaxChars": MAX_API_KEY_CHARS,
            "minTimeoutMs": MIN_TIMEOUT_MS,
            "maxTimeoutMs": MAX_TIMEOUT_MS,
        },
    })
}

fn validate_stored(config: &ModelGatewayConfig) -> Result<ParsedEndpoint, String> {
    validate_base_url(&config.base_url)?;
    validate_model(&config.model)?;
    validate_timeout(config.timeout_ms)?;
    if let Some(key) = config.api_key.as_deref() {
        validate_api_key(key)?;
    }
    parse_endpoint(&config.base_url)
}

fn validate_model(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("模型名称不能为空".to_string());
    }
    if trimmed.chars().count() > MAX_MODEL_CHARS || trimmed.chars().any(char::is_control) {
        return Err(format!(
            "模型名称需为 1–{MAX_MODEL_CHARS} 个字符且不含控制字符"
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_timeout(value: u64) -> Result<u64, String> {
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&value) {
        return Err(format!(
            "超时需在 {MIN_TIMEOUT_MS}–{MAX_TIMEOUT_MS} 毫秒之间"
        ));
    }
    Ok(value)
}

fn validate_api_key(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("API Key 不能为空".to_string());
    }
    if trimmed.chars().count() > MAX_API_KEY_CHARS
        || trimmed
            .chars()
            .any(|c| !c.is_ascii() || c.is_ascii_control() || c == ' ')
    {
        return Err(format!(
            "API Key 需为 1–{MAX_API_KEY_CHARS} 个可打印 ASCII 字符"
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_base_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Base URL 不能为空".to_string());
    }
    if trimmed.chars().count() > MAX_BASE_URL_CHARS
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(format!(
            "Base URL 需为 1–{MAX_BASE_URL_CHARS} 个字符且不含空白或控制字符"
        ));
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err("Base URL 不能包含查询参数或片段（请只填到 /v1 路径）".to_string());
    }
    let normalized = trimmed.trim_end_matches('/').to_string();
    parse_endpoint(&normalized)?;
    Ok(normalized)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedEndpoint {
    tls: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_endpoint(base_url: &str) -> Result<ParsedEndpoint, String> {
    let (tls, rest) = if let Some(rest) = base_url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = base_url.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err("Base URL 需以 http:// 或 https:// 开头".to_string());
    };
    let (authority, prefix) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("Base URL 缺少主机名".to_string());
    }
    if authority.contains('@') {
        return Err("Base URL 不能包含用户信息（用户名/口令）".to_string());
    }
    let default_port = if tls { 443 } else { 80 };
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let Some(end) = inner.find(']') else {
            return Err("Base URL 的 IPv6 地址格式非法".to_string());
        };
        let host = &inner[..end];
        let tail = &inner[end + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(raw) = tail.strip_prefix(':') {
            parse_port(raw)?
        } else {
            return Err("Base URL 的主机格式非法".to_string());
        };
        if host.is_empty()
            || !host
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        {
            return Err("Base URL 的主机格式非法".to_string());
        }
        (format!("[{host}]"), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, raw)) => (host.to_string(), parse_port(raw)?),
            None => (authority.to_string(), default_port),
        }
    };
    if host.is_empty()
        || (!host.starts_with('[')
            && !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'))
    {
        return Err("Base URL 的主机名不合法".to_string());
    }
    let path = format!("{prefix}/chat/completions");
    Ok(ParsedEndpoint {
        tls,
        host,
        port,
        path,
    })
}

fn parse_port(raw: &str) -> Result<u16, String> {
    if raw.is_empty() || !raw.chars().all(|c| c.is_ascii_digit()) {
        return Err("Base URL 的端口不是数字".to_string());
    }
    let port = raw
        .parse::<u16>()
        .map_err(|_| "Base URL 的端口需在 1–65535 之间".to_string())?;
    if port == 0 {
        return Err("Base URL 的端口需在 1–65535 之间".to_string());
    }
    Ok(port)
}

fn protocol_error(message: impl Into<String>) -> PlatformError {
    PlatformError::new("model.protocol", message)
}

fn timeout_error() -> PlatformError {
    PlatformError::new("model.timeout", "模型服务响应超时")
}

/// 调用一次 OpenAI 兼容的 `/chat/completions`，返回解析后的内容、工具调用与用量。
pub fn chat_completion(
    config: &ModelGatewayConfig,
    request: &ChatRequest,
) -> Result<ChatResponse, PlatformError> {
    let endpoint =
        validate_stored(config).map_err(|message| PlatformError::new("model.config", message))?;
    let mut payload = json!({
        "model": config.model,
        "messages": request.messages,
        "stream": false,
    });
    if !request.tools.is_empty() {
        payload["tools"] = json!(request.tools);
        payload["tool_choice"] = json!("auto");
    }
    let body = serde_json::to_vec(&payload)
        .map_err(|_| PlatformError::new("model.config", "模型请求无法序列化"))?;
    if body.len() > MAX_REQUEST_BYTES {
        return Err(PlatformError::new(
            "model.request-too-large",
            format!(
                "模型请求 {} 字节，超过上限 {MAX_REQUEST_BYTES} 字节",
                body.len()
            ),
        ));
    }
    let timeout = Duration::from_millis(config.timeout_ms);
    let mut stream = connect(&endpoint, timeout)?;
    let host_header = if endpoint.host.starts_with('[') {
        if endpoint.port == if endpoint.tls { 443 } else { 80 } {
            endpoint.host.clone()
        } else {
            format!("{}:{}", endpoint.host, endpoint.port)
        }
    } else if endpoint.port == if endpoint.tls { 443 } else { 80 } {
        endpoint.host.clone()
    } else {
        format!("{}:{}", endpoint.host, endpoint.port)
    };
    let mut head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: hivepost-model-gateway/1\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        endpoint.path,
        host_header,
        body.len()
    );
    if let Some(key) = config.api_key.as_deref() {
        head.push_str(&format!("Authorization: Bearer {key}\r\n"));
    }
    head.push_str("\r\n");
    write_request(&mut stream, head.as_bytes(), &body, timeout)?;
    let (status, response_body) = read_response(&mut stream, timeout)?;
    if !(200..300).contains(&status) {
        return Err(status_error(status));
    }
    parse_chat_response(&response_body)
}

fn status_error(status: u16) -> PlatformError {
    match status {
        401 | 403 => PlatformError::new("model.auth", "模型服务鉴权失败，请检查 API Key"),
        429 => PlatformError::new("model.rate-limit", "模型服务限流（HTTP 429），请稍后重试"),
        400..=499 => PlatformError::new(
            "model.http",
            format!("模型服务返回 HTTP {status}，请检查 Base URL、模型名与请求格式"),
        ),
        _ => PlatformError::new("model.http", format!("模型服务返回 HTTP {status}")),
    }
}

/// 解析 `/chat/completions` 响应体（支持字符串内容与文本片段数组内容）。
pub fn parse_chat_response(body: &[u8]) -> Result<ChatResponse, PlatformError> {
    let root: Value =
        serde_json::from_slice(body).map_err(|_| protocol_error("模型服务响应不是合法 JSON"))?;
    let choices = root
        .get("choices")
        .and_then(Value::as_array)
        .ok_or_else(|| protocol_error("模型服务响应缺少 choices"))?;
    let choice = choices
        .first()
        .ok_or_else(|| protocol_error("模型服务未返回任何候选结果"))?;
    let message = choice
        .get("message")
        .and_then(Value::as_object)
        .ok_or_else(|| protocol_error("模型服务响应缺少 message"))?;
    let content = match message.get("content") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(parts)) => {
            let mut text = String::new();
            for part in parts {
                if part.get("type").and_then(Value::as_str) == Some("text") {
                    if let Some(chunk) = part.get("text").and_then(Value::as_str) {
                        text.push_str(chunk);
                    }
                }
            }
            text
        }
        _ => return Err(protocol_error("模型服务响应的 content 格式非法")),
    };
    let mut tool_calls = Vec::new();
    if let Some(list) = message.get("tool_calls").and_then(Value::as_array) {
        for item in list {
            if let Some(kind) = item.get("type").and_then(Value::as_str) {
                if kind != "function" {
                    return Err(protocol_error("模型服务返回了不支持的工具调用类型"));
                }
            }
            let function = item
                .get("function")
                .and_then(Value::as_object)
                .ok_or_else(|| protocol_error("模型服务工具调用缺少 function"))?;
            let name = function
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| protocol_error("模型服务工具调用缺少名称"))?
                .to_string();
            let arguments = match function.get("arguments") {
                None | Some(Value::Null) => "{}".to_string(),
                Some(Value::String(raw)) => raw.clone(),
                Some(Value::Object(_)) => function
                    .get("arguments")
                    .cloned()
                    .and_then(|value| serde_json::to_string(&value).ok())
                    .unwrap_or_else(|| "{}".to_string()),
                _ => return Err(protocol_error("模型服务工具调用参数格式非法")),
            };
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            tool_calls.push(ModelToolCall {
                id,
                name,
                arguments,
            });
        }
    }
    let usage = root.get("usage");
    let usage_field = |name: &str| -> u64 {
        usage
            .and_then(|value| value.get(name))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    let mut total_tokens = usage_field("total_tokens");
    let prompt_tokens = usage_field("prompt_tokens");
    let completion_tokens = usage_field("completion_tokens");
    if total_tokens == 0 {
        total_tokens = prompt_tokens.saturating_add(completion_tokens);
    }
    let model = root
        .get("model")
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok(ChatResponse {
        model,
        content,
        tool_calls,
        prompt_tokens,
        completion_tokens,
        total_tokens,
    })
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<native_tls::TlsStream<TcpStream>>),
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(stream) => stream.read(buf),
            Stream::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(stream) => stream.write(buf),
            Stream::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Stream::Plain(stream) => stream.flush(),
            Stream::Tls(stream) => stream.flush(),
        }
    }
}

fn connect(endpoint: &ParsedEndpoint, timeout: Duration) -> Result<Stream, PlatformError> {
    let connect_host = endpoint
        .host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(&endpoint.host);
    let addrs: Vec<_> = (connect_host, endpoint.port)
        .to_socket_addrs()
        .map_err(|error| {
            PlatformError::new("model.connect", format!("解析模型服务地址失败：{error}"))
        })?
        .collect();
    if addrs.is_empty() {
        return Err(PlatformError::new("model.connect", "无法解析模型服务地址"));
    }
    let mut last_error = None;
    let mut stream = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT.min(timeout)) {
            Ok(stream_ok) => {
                stream = Some(stream_ok);
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }
    let Some(stream) = stream else {
        return Err(PlatformError::new(
            "model.connect",
            format!(
                "连接模型服务 `{}:{}` 失败：{}",
                connect_host,
                endpoint.port,
                last_error
                    .map(|error| error.to_string())
                    .unwrap_or_else(|| "未知错误".to_string())
            ),
        ));
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_nodelay(true);
    if !endpoint.tls {
        return Ok(Stream::Plain(stream));
    }
    let connector = native_tls::TlsConnector::new()
        .map_err(|error| PlatformError::new("model.tls", format!("初始化 TLS 失败：{error}")))?;
    match connector.connect(connect_host, stream) {
        Ok(tls) => Ok(Stream::Tls(Box::new(tls))),
        Err(native_tls::HandshakeError::Failure(error)) => Err(PlatformError::new(
            "model.tls",
            format!("TLS 握手失败：{error}"),
        )),
        Err(native_tls::HandshakeError::WouldBlock(_)) => {
            Err(PlatformError::new("model.tls", "TLS 握手超时"))
        }
    }
}

fn write_request(
    stream: &mut Stream,
    head: &[u8],
    body: &[u8],
    timeout: Duration,
) -> Result<(), PlatformError> {
    let deadline = Instant::now() + timeout;
    let mut payload = Vec::with_capacity(head.len() + body.len());
    payload.extend_from_slice(head);
    payload.extend_from_slice(body);
    let mut written = 0usize;
    while written < payload.len() {
        if Instant::now() >= deadline {
            return Err(timeout_error());
        }
        match stream.write(&payload[written..]) {
            Ok(0) => return Err(protocol_error("模型服务连接已关闭")),
            Ok(n) => written += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(timeout_error())
            }
            Err(error) => {
                return Err(PlatformError::new(
                    "model.connect",
                    format!("发送模型请求失败：{error}"),
                ))
            }
        }
    }
    stream
        .flush()
        .map_err(|error| PlatformError::new("model.connect", format!("发送模型请求失败：{error}")))
}

fn read_some(
    stream: &mut Stream,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<usize, PlatformError> {
    loop {
        if Instant::now() >= deadline {
            return Err(timeout_error());
        }
        match stream.read(buf) {
            Ok(n) => return Ok(n),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(timeout_error())
            }
            Err(error) => {
                return Err(PlatformError::new(
                    "model.connect",
                    format!("读取模型服务响应失败：{error}"),
                ))
            }
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn read_response(stream: &mut Stream, timeout: Duration) -> Result<(u16, Vec<u8>), PlatformError> {
    let deadline = Instant::now() + timeout;
    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
            break pos;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(protocol_error("模型服务响应头过大"));
        }
        let n = read_some(stream, &mut buf, deadline)?;
        if n == 0 {
            return Err(protocol_error("模型服务提前关闭连接"));
        }
        raw.extend_from_slice(&buf[..n]);
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| protocol_error("模型服务响应状态行非法"))?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            content_length = value.parse::<usize>().ok();
        } else if name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
    }
    let mut body_raw = raw[header_end + 4..].to_vec();
    let body = if chunked {
        loop {
            if let Some(decoded) = decode_chunked(&body_raw)? {
                break decoded;
            }
            if body_raw.len() > MAX_RESPONSE_BYTES + 4096 {
                return Err(protocol_error("模型服务响应过大"));
            }
            let n = read_some(stream, &mut buf, deadline)?;
            if n == 0 {
                return Err(protocol_error("模型服务分块响应不完整"));
            }
            body_raw.extend_from_slice(&buf[..n]);
        }
    } else if let Some(length) = content_length {
        if length > MAX_RESPONSE_BYTES {
            return Err(protocol_error("模型服务响应过大"));
        }
        while body_raw.len() < length {
            let n = read_some(stream, &mut buf, deadline)?;
            if n == 0 {
                return Err(protocol_error("模型服务响应不完整"));
            }
            body_raw.extend_from_slice(&buf[..n]);
        }
        body_raw.truncate(length);
        body_raw
    } else {
        loop {
            if body_raw.len() > MAX_RESPONSE_BYTES {
                return Err(protocol_error("模型服务响应过大"));
            }
            let n = read_some(stream, &mut buf, deadline)?;
            if n == 0 {
                break;
            }
            body_raw.extend_from_slice(&buf[..n]);
        }
        body_raw
    };
    Ok((status, body))
}

/// 解析分块传输编码；数据不完整时返回 `Ok(None)` 表示需要继续读取。
fn decode_chunked(raw: &[u8]) -> Result<Option<Vec<u8>>, PlatformError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel) = find_subslice(&raw[pos..], b"\r\n") else {
            return Ok(None);
        };
        let line_end = pos + rel;
        let line = std::str::from_utf8(&raw[pos..line_end])
            .map_err(|_| protocol_error("模型服务分块编码非法"))?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| protocol_error("模型服务分块编码非法"))?;
        let data_start = line_end + 2;
        if size == 0 {
            if raw.len() >= data_start + 2 {
                return Ok(Some(out));
            }
            return Ok(None);
        }
        if out.len() + size > MAX_RESPONSE_BYTES {
            return Err(protocol_error("模型服务响应过大"));
        }
        let data_end = data_start + size;
        if raw.len() < data_end + 2 {
            return Ok(None);
        }
        if &raw[data_end..data_end + 2] != b"\r\n" {
            return Err(protocol_error("模型服务分块编码非法"));
        }
        out.extend_from_slice(&raw[data_start..data_end]);
        pos = data_end + 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_url_validation_normalizes_and_rejects_unsafe_forms() {
        let config = apply_settings(
            None,
            ModelGatewayInput {
                base_url: "  http://127.0.0.1:8080/v1/  ".to_string(),
                model: " qwen2.5 ".to_string(),
                api_key: Some(" sk-test-123 ".to_string()),
                clear_api_key: false,
                timeout_ms: None,
            },
        )
        .expect("合法配置");
        assert_eq!(config.base_url, "http://127.0.0.1:8080/v1");
        assert_eq!(config.model, "qwen2.5");
        assert_eq!(config.api_key.as_deref(), Some("sk-test-123"));
        assert_eq!(config.timeout_ms, DEFAULT_TIMEOUT_MS);
        let endpoint = parse_endpoint(&config.base_url).unwrap();
        assert!(!endpoint.tls);
        assert_eq!(endpoint.host, "127.0.0.1");
        assert_eq!(endpoint.port, 8080);
        assert_eq!(endpoint.path, "/v1/chat/completions");
        assert_eq!(
            parse_endpoint("https://api.example.com").unwrap().path,
            "/chat/completions"
        );
        assert_eq!(parse_endpoint("https://api.example.com").unwrap().port, 443);

        for bad in [
            "",
            "ftp://example.com",
            "http://user:pass@example.com/v1",
            "http://example.com/v1?x=1",
            "http://example.com/v1#frag",
            "http://exa mple.com",
            "http://example.com:0",
            "http://example.com:abc",
        ] {
            assert!(validate_base_url(bad).is_err(), "应拒绝：{bad}");
        }
        assert!(validate_api_key("sk\nbad").is_err());
        assert!(validate_api_key("has space").is_err());
        assert!(validate_model("").is_err());
        assert!(validate_timeout(200).is_err());
        assert!(validate_timeout(MAX_TIMEOUT_MS + 1).is_err());
    }

    #[test]
    fn apply_settings_keeps_or_clears_api_key() {
        let existing = ModelGatewayConfig {
            base_url: "http://127.0.0.1:8080/v1".to_string(),
            model: "m1".to_string(),
            api_key: Some("sk-old".to_string()),
            timeout_ms: 5000,
        };
        let kept = apply_settings(
            Some(&existing),
            ModelGatewayInput {
                base_url: "http://127.0.0.1:8080/v1".to_string(),
                model: "m2".to_string(),
                api_key: Some("   ".to_string()),
                clear_api_key: false,
                timeout_ms: None,
            },
        )
        .unwrap();
        assert_eq!(kept.api_key.as_deref(), Some("sk-old"));
        assert_eq!(kept.model, "m2");
        assert_eq!(kept.timeout_ms, 5000);

        let cleared = apply_settings(
            Some(&existing),
            ModelGatewayInput {
                base_url: "http://127.0.0.1:8080/v1".to_string(),
                model: "m2".to_string(),
                api_key: None,
                clear_api_key: true,
                timeout_ms: Some(1500),
            },
        )
        .unwrap();
        assert_eq!(cleared.api_key, None);
        assert_eq!(cleared.timeout_ms, 1500);

        let view = settings_view(Some(&existing));
        assert_eq!(view["configured"], true);
        assert_eq!(view["config"]["apiKeySet"], true);
        let text = view.to_string();
        assert!(!text.contains("sk-old"), "视图不得回显 API Key：{text}");
    }

    #[test]
    fn settings_view_reports_unconfigured_without_secret() {
        let view = settings_view(None);
        assert_eq!(view["configured"], false);
        assert_eq!(view["config"]["apiKeySet"], false);
        assert_eq!(view["config"]["timeoutMs"], DEFAULT_TIMEOUT_MS);
    }

    #[test]
    fn parse_chat_response_supports_content_and_tool_calls() {
        let body = json!({
            "model": "m-1",
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "先查一下健康状态",
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": { "name": "host__system-health", "arguments": "{}" }
                    }]
                }
            }],
            "usage": { "prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18 }
        });
        let parsed = parse_chat_response(body.to_string().as_bytes()).unwrap();
        assert_eq!(parsed.model.as_deref(), Some("m-1"));
        assert_eq!(parsed.content, "先查一下健康状态");
        assert_eq!(parsed.tool_calls.len(), 1);
        assert_eq!(parsed.tool_calls[0].id, "call_1");
        assert_eq!(parsed.tool_calls[0].name, "host__system-health");
        assert_eq!(parsed.tool_calls[0].arguments, "{}");
        assert_eq!(parsed.prompt_tokens, 11);
        assert_eq!(parsed.completion_tokens, 7);
        assert_eq!(parsed.total_tokens, 18);

        let array_content = json!({
            "choices": [{
                "message": {
                    "content": [
                        { "type": "text", "text": "你好" },
                        { "type": "text", "text": "，世界" }
                    ]
                }
            }]
        });
        let parsed = parse_chat_response(array_content.to_string().as_bytes()).unwrap();
        assert_eq!(parsed.content, "你好，世界");
        assert!(parsed.tool_calls.is_empty());
        assert_eq!(parsed.total_tokens, 0);

        let object_arguments = json!({
            "choices": [{
                "message": {
                    "tool_calls": [{
                        "function": { "name": "host__audit-query", "arguments": { "limit": 5 } }
                    }]
                }
            }]
        });
        let parsed = parse_chat_response(object_arguments.to_string().as_bytes()).unwrap();
        assert_eq!(parsed.tool_calls[0].id, "");
        assert_eq!(parsed.tool_calls[0].arguments, "{\"limit\":5}");

        assert!(parse_chat_response(b"not json").is_err());
        assert!(parse_chat_response(br#"{"choices":[]}"#).is_err());
        assert!(parse_chat_response(
            br#"{"choices":[{"message":{"tool_calls":[{"function":{}}]}}]}"#
        )
        .is_err());
    }

    #[test]
    fn http_status_maps_to_stable_error_codes() {
        assert_eq!(status_error(401).code, "model.auth");
        assert_eq!(status_error(403).code, "model.auth");
        assert_eq!(status_error(429).code, "model.rate-limit");
        assert_eq!(status_error(404).code, "model.http");
        assert_eq!(status_error(503).code, "model.http");
    }

    #[test]
    fn chunked_body_decodes_and_waits_for_more_data() {
        let complete = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(complete).unwrap().unwrap(), b"Wikipedia");
        let partial = b"4\r\nWi";
        assert!(decode_chunked(partial).unwrap().is_none());
        let bad = b"zz\r\n";
        assert!(decode_chunked(bad).is_err());
    }
}
