//! 宿主模型网关（Agent 第一方系统应用的基础服务）：
//! - 只对接 OpenAI 兼容的 `POST {baseUrl}/chat/completions`（模型无关：云端厂商与本地推理服务通用）；
//! - 配置保存在控制台设置文件里（`apiKey` 只写不回显）；错误码固定，不包含密钥或服务端响应正文；
//! - 只负责单次补全调用（消息、工具定义、工具调用与用量解析）；多轮编排与审批归 Agent 运行时。

use super::PlatformError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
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
const STREAM_POLL_INTERVAL: Duration = Duration::from_millis(100);
const MAX_STREAM_TOOL_CALL_SLOTS: usize = 64;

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

fn usage_fields(usage: Option<&Value>) -> (u64, u64, u64) {
    let field = |name: &str| -> u64 {
        usage
            .and_then(|value| value.get(name))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    let prompt_tokens = field("prompt_tokens");
    let completion_tokens = field("completion_tokens");
    let mut total_tokens = field("total_tokens");
    if total_tokens == 0 {
        total_tokens = prompt_tokens.saturating_add(completion_tokens);
    }
    (prompt_tokens, completion_tokens, total_tokens)
}

/// 调用一次 OpenAI 兼容的 `/chat/completions`，返回解析后的内容、工具调用与用量。
pub fn chat_completion(
    config: &ModelGatewayConfig,
    request: &ChatRequest,
) -> Result<ChatResponse, PlatformError> {
    let endpoint =
        validate_stored(config).map_err(|message| PlatformError::new("model.config", message))?;
    let body = build_chat_body(config, request, false)?;
    let timeout = Duration::from_millis(config.timeout_ms);
    let mut stream = connect(&endpoint, timeout)?;
    let host_header = host_header_for(&endpoint);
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

fn build_chat_body(
    config: &ModelGatewayConfig,
    request: &ChatRequest,
    stream: bool,
) -> Result<Vec<u8>, PlatformError> {
    let mut payload = json!({
        "model": config.model,
        "messages": request.messages,
        "stream": stream,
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
    Ok(body)
}

fn host_header_for(endpoint: &ParsedEndpoint) -> String {
    let default_port = if endpoint.tls { 443 } else { 80 };
    if endpoint.port == default_port {
        endpoint.host.clone()
    } else {
        format!("{}:{}", endpoint.host, endpoint.port)
    }
}

/// 流式调用 OpenAI 兼容的 `/chat/completions`（`stream: true`，SSE `data:` 分片）。
/// `on_delta` 收到文本增量；`keep_going` 返回 false 时停止读取并返回已累计响应（用于取消运行）。
/// 服务端忽略 `stream` 并直接返回 JSON 时自动按非流式响应解析。
pub fn chat_completion_streaming(
    config: &ModelGatewayConfig,
    request: &ChatRequest,
    on_delta: &mut dyn FnMut(&str),
    keep_going: &mut dyn FnMut() -> bool,
) -> Result<ChatResponse, PlatformError> {
    let endpoint =
        validate_stored(config).map_err(|message| PlatformError::new("model.config", message))?;
    let body = build_chat_body(config, request, true)?;
    let timeout = Duration::from_millis(config.timeout_ms);
    let mut stream = connect(&endpoint, timeout)?;
    let host_header = host_header_for(&endpoint);
    let mut head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: hivepost-model-gateway/1\r\nAccept: text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        endpoint.path,
        host_header,
        body.len()
    );
    if let Some(key) = config.api_key.as_deref() {
        head.push_str(&format!("Authorization: Bearer {key}\r\n"));
    }
    head.push_str("\r\n");
    write_request(&mut stream, head.as_bytes(), &body, timeout)?;
    let deadline = Instant::now() + timeout;
    let response_head = read_stream_head(&mut stream, deadline)?;
    if !(200..300).contains(&response_head.status) {
        return Err(status_error(response_head.status));
    }
    if !response_head
        .content_type
        .to_ascii_lowercase()
        .contains("text/event-stream")
    {
        let raw = read_remaining_body(
            &mut stream,
            response_head.leftover,
            response_head.chunked,
            response_head.content_length,
            deadline,
        )?;
        return parse_chat_response(&raw);
    }
    stream
        .set_read_timeout(Some(STREAM_POLL_INTERVAL))
        .map_err(|error| {
            PlatformError::new("model.connect", format!("设置流式读取超时失败：{error}"))
        })?;
    let mut pending_wire = response_head.leftover;
    let chunked = response_head.chunked;
    let content_length = response_head.content_length;
    let mut chunk_decoder = ChunkedDecoder::new();
    let mut body_total = 0usize;
    let mut sse_bytes: Vec<u8> = Vec::new();
    let mut parse = StreamParseState::new();
    let mut buf = [0u8; 8192];
    let mut cancelled = false;
    loop {
        let (decoded, transport_done) = if chunked {
            let (out, done) = chunk_decoder.push(&pending_wire)?;
            pending_wire.clear();
            (out, done)
        } else if let Some(length) = content_length {
            let remaining = length.saturating_sub(body_total);
            let take = pending_wire.len().min(remaining);
            let out: Vec<u8> = pending_wire.drain(..take).collect();
            body_total += out.len();
            let done = body_total >= length;
            (out, done)
        } else {
            (std::mem::take(&mut pending_wire), false)
        };
        if !decoded.is_empty() {
            sse_bytes.extend_from_slice(&decoded);
            process_sse_lines(&mut sse_bytes, &mut parse, on_delta)?;
        }
        if parse.done {
            break;
        }
        if transport_done {
            process_sse_tail(&mut sse_bytes, &mut parse, on_delta)?;
            break;
        }
        if !keep_going() {
            cancelled = true;
            break;
        }
        match read_stream_chunk(&mut stream, &mut buf, deadline, keep_going)? {
            StreamChunkRead::Data(n) => pending_wire.extend_from_slice(&buf[..n]),
            StreamChunkRead::Eof => {
                if chunked && !chunk_decoder.is_done() {
                    return Err(protocol_error("模型服务流式响应不完整"));
                }
                if let Some(length) = content_length {
                    if body_total < length {
                        return Err(protocol_error("模型服务流式响应不完整"));
                    }
                }
                process_sse_tail(&mut sse_bytes, &mut parse, on_delta)?;
                break;
            }
            StreamChunkRead::Cancelled => {
                cancelled = true;
                break;
            }
        }
    }
    if !cancelled && !parse.saw_event && parse.content.is_empty() && parse.tool_calls.is_empty() {
        return Err(protocol_error("模型服务流式响应为空"));
    }
    Ok(parse.into_response())
}

fn read_stream_chunk(
    stream: &mut Stream,
    buf: &mut [u8],
    deadline: Instant,
    keep_going: &mut dyn FnMut() -> bool,
) -> Result<StreamChunkRead, PlatformError> {
    loop {
        if Instant::now() >= deadline {
            return Err(timeout_error());
        }
        if !keep_going() {
            return Ok(StreamChunkRead::Cancelled);
        }
        match stream.read(buf) {
            Ok(0) => return Ok(StreamChunkRead::Eof),
            Ok(n) => return Ok(StreamChunkRead::Data(n)),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(error) => {
                return Err(PlatformError::new(
                    "model.connect",
                    format!("读取模型服务流式响应失败：{error}"),
                ))
            }
        }
    }
}

enum StreamChunkRead {
    Data(usize),
    Eof,
    Cancelled,
}

struct StreamResponseHead {
    status: u16,
    content_type: String,
    chunked: bool,
    content_length: Option<usize>,
    leftover: Vec<u8>,
}

fn read_stream_head(
    stream: &mut Stream,
    deadline: Instant,
) -> Result<StreamResponseHead, PlatformError> {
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
    let mut content_type = String::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-type" {
            content_type = value.to_string();
        } else if name == "content-length" {
            content_length = value.parse::<usize>().ok();
        } else if name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
    }
    Ok(StreamResponseHead {
        status,
        content_type,
        chunked,
        content_length,
        leftover: raw[header_end + 4..].to_vec(),
    })
}

fn read_remaining_body(
    stream: &mut Stream,
    mut raw: Vec<u8>,
    chunked: bool,
    content_length: Option<usize>,
    deadline: Instant,
) -> Result<Vec<u8>, PlatformError> {
    let mut buf = [0u8; 8192];
    if chunked {
        loop {
            if let Some(decoded) = decode_chunked(&raw)? {
                return Ok(decoded);
            }
            if raw.len() > MAX_RESPONSE_BYTES + 4096 {
                return Err(protocol_error("模型服务响应过大"));
            }
            let n = read_some(stream, &mut buf, deadline)?;
            if n == 0 {
                return Err(protocol_error("模型服务分块响应不完整"));
            }
            raw.extend_from_slice(&buf[..n]);
        }
    }
    if let Some(length) = content_length {
        if length > MAX_RESPONSE_BYTES {
            return Err(protocol_error("模型服务响应过大"));
        }
        while raw.len() < length {
            let n = read_some(stream, &mut buf, deadline)?;
            if n == 0 {
                return Err(protocol_error("模型服务响应不完整"));
            }
            raw.extend_from_slice(&buf[..n]);
        }
        raw.truncate(length);
        return Ok(raw);
    }
    loop {
        if raw.len() > MAX_RESPONSE_BYTES {
            return Err(protocol_error("模型服务响应过大"));
        }
        let n = read_some(stream, &mut buf, deadline)?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
    }
    Ok(raw)
}

#[derive(Default)]
struct PendingStreamToolCall {
    id: String,
    name: String,
    arguments: String,
}

struct StreamParseState {
    model: Option<String>,
    content: String,
    tool_calls: BTreeMap<usize, PendingStreamToolCall>,
    prompt_tokens: u64,
    completion_tokens: u64,
    total_tokens: u64,
    done: bool,
    saw_event: bool,
}

impl StreamParseState {
    fn new() -> Self {
        Self {
            model: None,
            content: String::new(),
            tool_calls: BTreeMap::new(),
            prompt_tokens: 0,
            completion_tokens: 0,
            total_tokens: 0,
            done: false,
            saw_event: false,
        }
    }

    fn into_response(self) -> ChatResponse {
        let tool_calls = self
            .tool_calls
            .into_values()
            .map(|call| ModelToolCall {
                id: call.id,
                name: call.name,
                arguments: if call.arguments.trim().is_empty() {
                    "{}".to_string()
                } else {
                    call.arguments
                },
            })
            .collect();
        let mut total_tokens = self.total_tokens;
        if total_tokens == 0 {
            total_tokens = self.prompt_tokens.saturating_add(self.completion_tokens);
        }
        ChatResponse {
            model: self.model,
            content: self.content,
            tool_calls,
            prompt_tokens: self.prompt_tokens,
            completion_tokens: self.completion_tokens,
            total_tokens,
        }
    }
}

fn process_sse_lines(
    sse_bytes: &mut Vec<u8>,
    parse: &mut StreamParseState,
    on_delta: &mut dyn FnMut(&str),
) -> Result<(), PlatformError> {
    while let Some(pos) = sse_bytes.iter().position(|byte| *byte == b'\n') {
        let line: Vec<u8> = sse_bytes.drain(..=pos).collect();
        process_sse_line(&line[..line.len().saturating_sub(1)], parse, on_delta)?;
        if parse.done {
            break;
        }
    }
    Ok(())
}

fn process_sse_tail(
    sse_bytes: &mut Vec<u8>,
    parse: &mut StreamParseState,
    on_delta: &mut dyn FnMut(&str),
) -> Result<(), PlatformError> {
    if parse.done || sse_bytes.is_empty() {
        return Ok(());
    }
    let tail = std::mem::take(sse_bytes);
    process_sse_line(&tail, parse, on_delta)
}

fn process_sse_line(
    raw_line: &[u8],
    parse: &mut StreamParseState,
    on_delta: &mut dyn FnMut(&str),
) -> Result<(), PlatformError> {
    let line = String::from_utf8_lossy(raw_line);
    let line = line.trim_end_matches('\r').trim();
    let Some(data) = line.strip_prefix("data:") else {
        return Ok(());
    };
    apply_stream_payload(parse, data.trim(), on_delta)
}

fn apply_stream_payload(
    parse: &mut StreamParseState,
    data: &str,
    on_delta: &mut dyn FnMut(&str),
) -> Result<(), PlatformError> {
    if data.is_empty() {
        return Ok(());
    }
    if data == "[DONE]" {
        parse.saw_event = true;
        parse.done = true;
        return Ok(());
    }
    let value: Value =
        serde_json::from_str(data).map_err(|_| protocol_error("模型服务流式分片不是合法 JSON"))?;
    parse.saw_event = true;
    if value.get("error").is_some() {
        return Err(PlatformError::new("model.http", "模型服务流式响应返回错误"));
    }
    if let Some(model) = value.get("model").and_then(Value::as_str) {
        parse.model = Some(model.to_string());
    }
    if let Some(usage) = value.get("usage") {
        let (prompt, completion, total) = usage_fields(Some(usage));
        if prompt > 0 {
            parse.prompt_tokens = prompt;
        }
        if completion > 0 {
            parse.completion_tokens = completion;
        }
        if total > 0 {
            parse.total_tokens = total;
        }
    }
    let Some(choice) = value
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|choices| choices.first())
    else {
        return Ok(());
    };
    let Some(delta) = choice.get("delta").and_then(Value::as_object) else {
        return Ok(());
    };
    match delta.get("content") {
        None | Some(Value::Null) => {}
        Some(Value::String(text)) => emit_delta(parse, text, on_delta),
        Some(Value::Array(parts)) => {
            for part in parts {
                if part.get("type").and_then(Value::as_str) == Some("text") {
                    if let Some(text) = part.get("text").and_then(Value::as_str) {
                        emit_delta(parse, text, on_delta);
                    }
                }
            }
        }
        _ => return Err(protocol_error("模型服务流式响应的 content 格式非法")),
    }
    if let Some(tool_calls) = delta.get("tool_calls").and_then(Value::as_array) {
        for item in tool_calls {
            let index = item.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
            if index >= MAX_STREAM_TOOL_CALL_SLOTS {
                return Err(protocol_error("模型服务流式工具调用索引非法"));
            }
            let entry = parse.tool_calls.entry(index).or_default();
            if let Some(id) = item.get("id").and_then(Value::as_str) {
                if !id.is_empty() {
                    entry.id = id.to_string();
                }
            }
            let Some(function) = item.get("function").and_then(Value::as_object) else {
                continue;
            };
            if let Some(name) = function.get("name").and_then(Value::as_str) {
                if !name.is_empty() {
                    entry.name.push_str(name);
                }
            }
            match function.get("arguments") {
                None | Some(Value::Null) => {}
                Some(Value::String(raw)) => entry.arguments.push_str(raw),
                Some(Value::Object(map)) => {
                    entry.arguments =
                        serde_json::to_string(map).unwrap_or_else(|_| "{}".to_string());
                }
                _ => return Err(protocol_error("模型服务流式工具调用参数格式非法")),
            }
        }
    }
    Ok(())
}

fn emit_delta(parse: &mut StreamParseState, text: &str, on_delta: &mut dyn FnMut(&str)) {
    if text.is_empty() {
        return;
    }
    parse.content.push_str(text);
    on_delta(text);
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
    let (prompt_tokens, completion_tokens, total_tokens) = usage_fields(usage);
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

impl Stream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        match self {
            Stream::Plain(stream) => stream.set_read_timeout(timeout),
            Stream::Tls(stream) => stream.get_ref().set_read_timeout(timeout),
        }
    }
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

/// 增量分块传输解码器：数据不完整时保留缓冲，后续 push 继续解码。
struct ChunkedDecoder {
    raw: Vec<u8>,
    decoded_total: usize,
    done: bool,
}

impl ChunkedDecoder {
    fn new() -> Self {
        Self {
            raw: Vec::new(),
            decoded_total: 0,
            done: false,
        }
    }

    fn is_done(&self) -> bool {
        self.done
    }

    fn push(&mut self, bytes: &[u8]) -> Result<(Vec<u8>, bool), PlatformError> {
        self.raw.extend_from_slice(bytes);
        let mut out = Vec::new();
        let mut pos = 0usize;
        loop {
            if self.done {
                break;
            }
            if self.raw.len() < pos + 2 {
                break;
            }
            let Some(rel) = find_subslice(&self.raw[pos..], b"\r\n") else {
                break;
            };
            let line_end = pos + rel;
            let line = std::str::from_utf8(&self.raw[pos..line_end])
                .map_err(|_| protocol_error("模型服务分块编码非法"))?;
            let size_text = line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_text, 16)
                .map_err(|_| protocol_error("模型服务分块编码非法"))?;
            let data_start = line_end + 2;
            if size == 0 {
                if self.raw.len() < data_start + 2 {
                    break;
                }
                if &self.raw[data_start..data_start + 2] == b"\r\n" {
                    pos = data_start + 2;
                    self.done = true;
                    break;
                }
                let Some(trailer_end) = find_subslice(&self.raw[data_start..], b"\r\n\r\n") else {
                    break;
                };
                pos = data_start + trailer_end + 4;
                self.done = true;
                break;
            }
            if self.decoded_total + out.len() + size > MAX_RESPONSE_BYTES {
                return Err(protocol_error("模型服务响应过大"));
            }
            let data_end = data_start + size;
            if self.raw.len() < data_end + 2 {
                break;
            }
            if &self.raw[data_end..data_end + 2] != b"\r\n" {
                return Err(protocol_error("模型服务分块编码非法"));
            }
            out.extend_from_slice(&self.raw[data_start..data_end]);
            pos = data_end + 2;
        }
        self.decoded_total += out.len();
        if pos > 0 {
            self.raw.drain(..pos);
        }
        Ok((out, self.done))
    }
}

/// 解析分块传输编码；数据不完整时返回 `Ok(None)` 表示需要继续读取。
fn decode_chunked(raw: &[u8]) -> Result<Option<Vec<u8>>, PlatformError> {
    let mut decoder = ChunkedDecoder::new();
    let (out, done) = decoder.push(raw)?;
    Ok(done.then_some(out))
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

        // 增量解码：分片边界跨块长度/数据/终止块时保留缓冲继续解析。
        let mut decoder = ChunkedDecoder::new();
        let (out, done) = decoder.push(b"4\r\nWi").unwrap();
        assert!(out.is_empty() && !done);
        let (out, done) = decoder.push(b"ki\r\n5\r\npedia\r\n0").unwrap();
        assert_eq!(out, b"Wikipedia");
        assert!(!done);
        let (out, done) = decoder.push(b"\r\n\r\n").unwrap();
        assert!(out.is_empty());
        assert!(done && decoder.is_done());
    }

    #[test]
    fn stream_sse_accumulates_content_tool_calls_usage_across_fragments() {
        let raw = concat!(
            "data: {\"model\":\"m-1\",\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"你好\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":[{\"type\":\"text\",\"text\":\"，世界\"}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"host__context-search\",\"arguments\":\"{\\\"query\\\":\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"stream\\\"}\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"call_2\",\"function\":{\"name\":\"agent-demo__echo\",\"arguments\":\"{}\"}}]}}]}\n\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":4,\"total_tokens\":13}}\n\n",
            "data: [DONE]\n\n"
        );
        let mut parse = StreamParseState::new();
        let mut deltas: Vec<String> = Vec::new();
        let mut on_delta = |text: &str| deltas.push(text.to_string());
        let mut sse: Vec<u8> = Vec::new();
        // 以 7 字节切分原始 SSE 字节流，覆盖跨 UTF-8 字符与跨行边界。
        for piece in raw.as_bytes().chunks(7) {
            sse.extend_from_slice(piece);
            process_sse_lines(&mut sse, &mut parse, &mut on_delta).unwrap();
        }
        assert_eq!(deltas, vec!["你好", "，世界"]);
        assert!(parse.done && parse.saw_event);
        let response = parse.into_response();
        assert_eq!(response.model.as_deref(), Some("m-1"));
        assert_eq!(response.content, "你好，世界");
        assert_eq!(response.tool_calls.len(), 2);
        assert_eq!(response.tool_calls[0].id, "call_1");
        assert_eq!(response.tool_calls[0].name, "host__context-search");
        assert_eq!(response.tool_calls[0].arguments, "{\"query\":\"stream\"}");
        assert_eq!(response.tool_calls[1].id, "call_2");
        assert_eq!(response.tool_calls[1].name, "agent-demo__echo");
        assert_eq!(response.prompt_tokens, 9);
        assert_eq!(response.completion_tokens, 4);
        assert_eq!(response.total_tokens, 13);

        // 尾部无换行的 data 行也能解析；错误分片稳定报错。
        let mut parse = StreamParseState::new();
        {
            let mut deltas: Vec<String> = Vec::new();
            let mut on_delta = |text: &str| deltas.push(text.to_string());
            process_sse_line(
                "data: {\"choices\":[{\"delta\":{\"content\":\"尾\"}}]}".as_bytes(),
                &mut parse,
                &mut on_delta,
            )
            .unwrap();
            assert_eq!(deltas, vec!["尾"]);
        }
        let mut bad = StreamParseState::new();
        let mut discard = |_text: &str| {};
        assert!(apply_stream_payload(&mut bad, "not-json", &mut discard).is_err());
        let error =
            apply_stream_payload(&mut bad, "{\"error\":{\"message\":\"bad\"}}", &mut discard)
                .unwrap_err();
        assert_eq!(error.code, "model.http");
    }
}
