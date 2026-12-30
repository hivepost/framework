//! S2-B `hivepost-app` schema 1 清单严格解析与校验（ADR 0109 §3.1）。
//!
//! 所有层严格拒绝未知字段、重复 JSON 键、非 UTF-8/控制字符、非整数数字与越界整数；
//! 验签前先做字节上限与 JSON 形状预检。错误映射到 `app.install-invalid` /
//! `app.compat` / `app.data-domain-denied`。

use super::super::PlatformError;
use serde::Deserialize;
use serde_json::{Map, Number, Value};
use std::cmp::Ordering;

pub const APP_MANIFEST_FORMAT: &str = "hivepost-app";
pub const APP_MANIFEST_SCHEMA: u32 = 1;
pub const APP_MANIFEST_FILE: &str = "hivepost-app.json";
pub const APP_MANIFEST_MAX_BYTES: usize = 64 * 1024;
pub const APP_SIGNATURE_FILE: &str = "hivepost-app.sig.json";
pub const APP_SIGNATURE_MAX_BYTES: usize = 4 * 1024;
pub const APP_SIGN_DOMAIN: &str = "hivepost-app-publish/v1";
pub const APP_SIGNATURE_SCHEMA: u32 = 1;
pub const APP_SIGNATURE_ALG: &str = "ed25519";

pub const PLATFORM_MAX_ROWS_PER_WORKSPACE: u64 = 200_000;
pub const PLATFORM_MAX_REQUEST_BYTES: u64 = 262_144;
pub const PLATFORM_MAX_EXPORT_BYTES: u64 = 8_388_608;
pub const PLATFORM_MAX_ROW_VALUE_JSON_BYTES: usize = 64 * 1024;
pub const PLATFORM_MAX_QUERY_ROWS: u32 = 200;

pub const DB_QUERY_CAPABILITY: &str = "db.query";
pub const DB_QUERY_OPERATIONS: &[&str] = &["list", "get", "insert", "update", "delete", "count"];
/// ADR 0109 §4.1 已知但 S2 未纳入白名单的能力（声明即 `app.compat`）。
pub const UNIMPLEMENTED_CAPABILITIES: &[&str] = &[
    "object-store",
    "jobs",
    "notifications",
    "payment",
    "http-client",
];

pub fn app_err(code: &'static str, message: impl Into<String>) -> PlatformError {
    PlatformError::new(code, message.into())
}

pub fn invalid(message: impl Into<String>) -> PlatformError {
    app_err("app.install-invalid", message)
}

pub fn compat(message: impl Into<String>) -> PlatformError {
    app_err("app.compat", message)
}

pub fn data_domain_denied(message: impl Into<String>) -> PlatformError {
    app_err("app.data-domain-denied", message)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPublisher {
    pub id: String,
    pub namespace: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppDataDomains {
    pub app_data: bool,
    pub vault: bool,
    pub public_media: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRetention {
    pub policy: String,
    pub max_days: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppCollection {
    pub name: String,
    pub domain: String,
    pub contains_personal_data: bool,
    pub exportable: bool,
    pub retention: AppRetention,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbQueryParams {
    pub collections: Vec<String>,
    pub operations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppCapability {
    pub id: String,
    pub why: String,
    pub scope: String,
    pub params: Option<DbQueryParams>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRole {
    pub id: String,
    pub name: String,
    pub base_role: String,
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRoute {
    pub method: String,
    pub path: String,
    pub permission: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppEntry {
    pub runtime_module: String,
    pub migrations: String,
    pub ui: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppMigration {
    pub version: u32,
    pub name: String,
    pub file: String,
    pub sha256: String,
    pub destructive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppLifecycle {
    pub tenant_provision: bool,
    pub export_hook: bool,
    pub delete_hook: bool,
    pub uninstall_retention: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppLimits {
    pub max_rows_per_workspace: u64,
    pub max_request_bytes: u64,
    pub max_export_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppManifest {
    pub format: String,
    pub schema: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    pub publisher: AppPublisher,
    pub platform_version: String,
    pub runtime_class: String,
    pub data_domains: AppDataDomains,
    pub collections: Vec<AppCollection>,
    pub capabilities: Vec<AppCapability>,
    pub roles: Vec<AppRole>,
    pub routes: Vec<AppRoute>,
    pub entry: AppEntry,
    pub migrations: Vec<AppMigration>,
    pub lifecycle: AppLifecycle,
    pub limits: AppLimits,
    pub effective_limits: AppLimits,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawManifest {
    format: String,
    schema: u32,
    id: String,
    name: String,
    version: String,
    publisher: RawPublisher,
    platform_version: String,
    runtime_class: String,
    data_domains: RawDataDomains,
    collections: Vec<RawCollection>,
    capabilities: Vec<RawCapability>,
    roles: Vec<RawRole>,
    routes: Vec<RawRoute>,
    public_routes: Vec<Value>,
    entry: RawEntry,
    migrations: Vec<RawMigration>,
    lifecycle: RawLifecycle,
    limits: RawLimits,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPublisher {
    id: String,
    namespace: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawDataDomains {
    app_data: bool,
    vault: bool,
    public_media: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawCollection {
    name: String,
    domain: String,
    contains_personal_data: bool,
    exportable: bool,
    retention: RawRetention,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawRetention {
    policy: String,
    #[serde(default)]
    max_days: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawCapability {
    id: String,
    why: String,
    scope: String,
    #[serde(default)]
    params: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawRole {
    id: String,
    name: String,
    base_role: String,
    permissions: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawRoute {
    method: String,
    path: String,
    permission: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawEntry {
    runtime_module: String,
    migrations: String,
    #[serde(default)]
    ui: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawMigration {
    version: u32,
    name: String,
    file: String,
    sha256: String,
    destructive: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawLifecycle {
    tenant_provision: bool,
    export_hook: bool,
    delete_hook: bool,
    uninstall_retention: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawLimits {
    max_rows_per_workspace: i64,
    max_request_bytes: i64,
    max_export_bytes: i64,
}

// ───────────── 严格 JSON 解析（拒绝重复键/浮点/越界整数/控制字符） ─────────────

struct StrictParser<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> StrictParser<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn error(&self, message: &str) -> PlatformError {
        invalid(format!("清单 JSON 非法：{message}"))
    }

    fn skip_ws(&mut self) {
        while let Some(byte) = self.input.get(self.pos) {
            if matches!(byte, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, PlatformError> {
        if depth > 32 {
            return Err(self.error("嵌套过深"));
        }
        self.skip_ws();
        match self.peek() {
            None => Err(self.error("意外结束")),
            Some(b'{') => self.parse_object(depth),
            Some(b'[') => self.parse_array(depth),
            Some(b'"') => self.parse_string().map(Value::String),
            Some(b't') => {
                self.expect_literal(b"true")?;
                Ok(Value::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal(b"false")?;
                Ok(Value::Bool(false))
            }
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok(Value::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.parse_integer(),
            Some(_) => Err(self.error("非法字符")),
        }
    }

    fn expect_literal(&mut self, literal: &[u8]) -> Result<(), PlatformError> {
        if self.input.get(self.pos..self.pos + literal.len()) == Some(literal) {
            self.pos += literal.len();
            Ok(())
        } else {
            Err(self.error("非法字面量"))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, PlatformError> {
        self.pos += 1; // {
        let mut map = Map::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.error("对象键必须是字符串"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.error("对象缺少冒号"));
            }
            self.pos += 1;
            let value = self.parse_value(depth + 1)?;
            if map.insert(key, value).is_some() {
                return Err(self.error("对象存在重复键"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.error("对象缺少逗号或右花括号")),
            }
        }
        Ok(Value::Object(map))
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, PlatformError> {
        self.pos += 1; // [
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            let value = self.parse_value(depth + 1)?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.error("数组缺少逗号或右中括号")),
            }
        }
        Ok(Value::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, PlatformError> {
        self.pos += 1; // "
        let mut out: Vec<u8> = Vec::new();
        loop {
            let byte = self.peek().ok_or_else(|| self.error("字符串未闭合"))?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    let text = String::from_utf8(out).map_err(|_| self.error("字符串非 UTF-8"))?;
                    if text.chars().any(|ch| (ch as u32) < 0x20 || ch == '\u{7f}') {
                        return Err(self.error("字符串包含非法控制字符"));
                    }
                    return Ok(text);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| self.error("转义序列未闭合"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let scalar = if (0xD800..=0xDBFF).contains(&code) {
                                if self.input.get(self.pos..self.pos + 2) != Some(b"\\u".as_slice())
                                {
                                    return Err(self.error("代理对不完整"));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.error("低位代理非法"));
                                }
                                0x10000
                                    + ((u32::from(code - 0xD800)) << 10)
                                    + u32::from(low - 0xDC00)
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(self.error("孤立低位代理"));
                            } else {
                                u32::from(code)
                            };
                            let ch = char::from_u32(scalar)
                                .ok_or_else(|| self.error("Unicode 标量非法"))?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(self.error("非法转义序列")),
                    }
                }
                0x00..=0x1F => return Err(self.error("字符串包含未转义控制字符")),
                _ => {
                    self.pos += 1;
                    out.push(byte);
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, PlatformError> {
        let slice = self
            .input
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| self.error("\\u 转义不完整"))?;
        let mut value = 0u16;
        for byte in slice {
            let digit = match byte {
                b'0'..=b'9' => u16::from(byte - b'0'),
                b'a'..=b'f' => u16::from(byte - b'a' + 10),
                b'A'..=b'F' => u16::from(byte - b'A' + 10),
                _ => return Err(self.error("\\u 转义十六进制非法")),
            };
            value = (value << 4) | digit;
        }
        self.pos += 4;
        Ok(value)
    }

    fn parse_integer(&mut self) -> Result<Value, PlatformError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.error("整数前导零非法"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.error("数字非法")),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self.error("清单不允许浮点数"));
        }
        let text = std::str::from_utf8(&self.input[start..self.pos])
            .map_err(|_| self.error("数字非 UTF-8"))?;
        let number = text.parse::<i64>().map_err(|_| self.error("整数越界"))?;
        Ok(Value::Number(Number::from(number)))
    }
}

/// 严格解析清单 JSON 字节；拒绝重复键、浮点、越界整数与任何控制字符。
pub(crate) fn parse_strict_json_bytes(bytes: &[u8]) -> Result<Value, PlatformError> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("JSON 不是合法 UTF-8"))?;
    if text.starts_with('\u{feff}') {
        return Err(invalid("JSON 不得包含 BOM"));
    }
    let mut parser = StrictParser::new(bytes);
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != bytes.len() {
        return Err(invalid("JSON 末尾存在多余内容"));
    }
    Ok(value)
}

// ───────────── 清单形状校验 ─────────────

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_app_id(value: &str) -> bool {
    if value.len() < 6 || value.len() > 40 {
        return false;
    }
    let Some(rest) = value.strip_prefix("app-") else {
        return false;
    };
    let bytes = rest.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    if let Some(last) = bytes.last() {
        if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
            return false;
        }
    }
    bytes
        .iter()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

fn valid_collection_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 2 || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
}

fn valid_role_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 2 || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..].iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_' || *byte == b'-'
    })
}

fn valid_permission(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 2 || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..].iter().all(|byte| {
        byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || *byte == b'.'
            || *byte == b'_'
            || *byte == b'-'
    })
}

fn valid_migration_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 2 || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
}

fn parse_version_triple(value: &str) -> Option<[u32; 3]> {
    if value.is_empty() || value.len() > 24 {
        return None;
    }
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let mut out = [0u32; 3];
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 6 {
            return None;
        }
        if *part != "0" && part.starts_with('0') {
            return None;
        }
        if !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        out[idx] = part.parse::<u32>().ok()?;
    }
    Some(out)
}

fn parse_rim_number(value: &str) -> bool {
    if value.is_empty() || value.len() > 6 {
        return false;
    }
    if value != "0" && value.starts_with('0') {
        return false;
    }
    value.bytes().all(|byte| byte.is_ascii_digit())
}

fn parse_platform_range(value: &str) -> Result<([u32; 3], Option<[u32; 3]>), PlatformError> {
    if value.is_empty() || value.len() > 64 {
        return Err(invalid("platformVersion 文法非法"));
    }
    let rest = value
        .strip_prefix(">=")
        .ok_or_else(|| invalid("platformVersion 必须以下界 >=M.m.p 开头"))?;
    let (lower_text, upper_text) = match rest.split_once(' ') {
        Some((lower, upper)) if !upper.is_empty() && !upper.contains(' ') => (
            lower,
            Some(
                upper
                    .strip_prefix('<')
                    .ok_or_else(|| invalid("platformVersion 上界必须以 < 开头"))?,
            ),
        ),
        Some(_) => return Err(invalid("platformVersion 文法非法")),
        None => (rest, None),
    };
    let parse = |text: &str, what: &str| -> Result<[u32; 3], PlatformError> {
        let parts: Vec<&str> = text.split('.').collect();
        if parts.len() != 3 || !parts.iter().all(|part| parse_rim_number(part)) {
            return Err(invalid(format!("platformVersion {what}版本号非法")));
        }
        let mut out = [0u32; 3];
        for (idx, part) in parts.iter().enumerate() {
            out[idx] = part
                .parse::<u32>()
                .map_err(|_| invalid("platformVersion 数字越界"))?;
        }
        Ok(out)
    };
    let lower = parse(lower_text, "下界")?;
    let upper = match upper_text {
        Some(text) => Some(parse(text, "上界")?),
        None => None,
    };
    if let Some(upper) = upper {
        if lower >= upper {
            return Err(invalid("platformVersion 下界必须小于上界"));
        }
    }
    Ok((lower, upper))
}

fn validate_route_path(path: &str) -> Result<(), PlatformError> {
    if path.is_empty() || path.len() > 128 || !path.starts_with('/') {
        return Err(invalid("路由 path 非法"));
    }
    if path.contains(['?', '#', '%', '\\', '*', ' ', '\t']) {
        return Err(invalid("路由 path 包含禁止字符"));
    }
    if path.len() > 1 && path.ends_with('/') {
        return Err(invalid("路由 path 不得以尾斜杠结尾"));
    }
    let mut params = 0usize;
    let mut saw_param = false;
    for segment in path[1..].split('/') {
        if segment.is_empty() {
            return Err(invalid("路由 path 包含空段"));
        }
        if segment.starts_with('{') || segment.ends_with('}') {
            if !(segment.starts_with('{') && segment.ends_with('}') && segment.len() >= 3) {
                return Err(invalid("路由参数段非法"));
            }
            let name = &segment[1..segment.len() - 1];
            let bytes = name.as_bytes();
            if bytes.is_empty()
                || !bytes[0].is_ascii_lowercase()
                || bytes.len() > 32
                || !bytes[1..].iter().all(|byte| byte.is_ascii_alphanumeric())
            {
                return Err(invalid("路由参数名非法"));
            }
            params += 1;
            saw_param = true;
            if params > 4 {
                return Err(invalid("路由参数超过 4 个"));
            }
        } else {
            if segment == "." || segment == ".." || segment.contains("..") {
                return Err(invalid("路由 path 不得包含路径穿越片段"));
            }
            if saw_param {
                // 允许参数后继续静态段；但需确保每段字符合法。
            }
            if !segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            {
                return Err(invalid("路由 path 段包含非法字符"));
            }
        }
    }
    Ok(())
}

/// 形状/schema 校验（不含平台兼容/数据域/白名单语义，后者在验签后执行）。
pub fn parse_app_manifest_shape(bytes: &[u8]) -> Result<AppManifest, PlatformError> {
    if bytes.len() > APP_MANIFEST_MAX_BYTES {
        return Err(invalid("应用清单超过 64 KiB 上限"));
    }
    let value = parse_strict_json_bytes(bytes)?;
    if !value.is_object() {
        return Err(invalid("应用清单顶层必须是对象"));
    }
    let raw: RawManifest = serde_json::from_value(value)
        .map_err(|_| invalid("应用清单字段缺失、类型错误或包含未知字段"))?;

    if raw.format != APP_MANIFEST_FORMAT {
        return Err(invalid("应用清单 format 必须为 hivepost-app"));
    }
    if raw.schema != APP_MANIFEST_SCHEMA {
        return Err(invalid("应用清单 schema 只支持 1"));
    }
    if !valid_app_id(&raw.id) {
        return Err(invalid("应用清单 id 非法（需 app- 前缀与允许字符）"));
    }
    let name = raw.name.trim().to_string();
    let name_chars = name.chars().count();
    if !(1..=80).contains(&name_chars) {
        return Err(invalid("应用清单 name 长度必须为 1–80"));
    }
    if parse_version_triple(&raw.version).is_none() {
        return Err(invalid("应用清单 version 必须是严格 MAJOR.MINOR.PATCH"));
    }
    if raw.publisher.id.is_empty()
        || raw.publisher.id.chars().count() > 128
        || raw.publisher.id.trim().is_empty()
    {
        return Err(invalid("应用清单 publisher.id 非法"));
    }
    if raw.publisher.namespace.is_empty()
        || raw.publisher.namespace.chars().count() > 128
        || raw.publisher.namespace.trim().is_empty()
    {
        return Err(invalid("应用清单 publisher.namespace 非法"));
    }
    let _ = parse_platform_range(&raw.platform_version)?;
    if raw.runtime_class.is_empty() || raw.runtime_class.len() > 64 {
        return Err(invalid("应用清单 runtimeClass 非法"));
    }

    let data_domains = AppDataDomains {
        app_data: raw.data_domains.app_data,
        vault: raw.data_domains.vault,
        public_media: raw.data_domains.public_media,
    };
    if raw.collections.is_empty() || raw.collections.len() > 32 {
        return Err(invalid("collections 数量必须为 1–32"));
    }
    let mut collections = Vec::new();
    let mut collection_names = Vec::new();
    for item in raw.collections {
        if !valid_collection_name(&item.name) {
            return Err(invalid("集合 name 非法"));
        }
        if collection_names.contains(&item.name) {
            return Err(invalid("集合 name 重复"));
        }
        if item.domain.is_empty() || item.domain.len() > 64 {
            return Err(invalid("集合 domain 非法"));
        }
        if item.retention.policy.is_empty() || item.retention.policy.len() > 64 {
            return Err(invalid("集合 retention.policy 非法"));
        }
        if let Some(max_days) = item.retention.max_days {
            if !(1..=3650).contains(&max_days) {
                return Err(invalid("集合 retention.maxDays 必须在 1–3650"));
            }
        }
        collection_names.push(item.name.clone());
        collections.push(AppCollection {
            name: item.name,
            domain: item.domain,
            contains_personal_data: item.contains_personal_data,
            exportable: item.exportable,
            retention: AppRetention {
                policy: item.retention.policy,
                max_days: item.retention.max_days,
            },
        });
    }
    if !data_domains.app_data {
        return Err(invalid("dataDomains.appData 必须为 true"));
    }

    if raw.capabilities.len() > 8 {
        return Err(invalid("capabilities 数量不得超过 8"));
    }
    let mut capabilities = Vec::new();
    let mut capability_ids = Vec::new();
    for item in raw.capabilities {
        if item.id.is_empty() || item.id.len() > 64 {
            return Err(invalid("capability id 非法"));
        }
        if !(item.id == DB_QUERY_CAPABILITY
            || UNIMPLEMENTED_CAPABILITIES.contains(&item.id.as_str()))
        {
            return Err(invalid("capability id 未知"));
        }
        if capability_ids.contains(&item.id) {
            return Err(invalid("capability id 重复"));
        }
        let why_chars = item.why.chars().count();
        if item.why.trim().is_empty() || why_chars > 200 {
            return Err(invalid("capability why 必须为 1–200 字"));
        }
        if item.scope != "workspace" {
            return Err(invalid("capability scope 只允许 workspace"));
        }
        let params = if item.id == DB_QUERY_CAPABILITY {
            let Some(Value::Object(map)) = item.params else {
                return Err(invalid("db.query 必须声明 params 对象"));
            };
            if map.len() != 2 || !map.contains_key("collections") || !map.contains_key("operations")
            {
                return Err(invalid("db.query params 仅允许 collections 与 operations"));
            }
            let collections =
                parse_string_set(map.get("collections"), "db.query.params.collections")?;
            if collections.is_empty() {
                return Err(invalid("db.query.params.collections 不能为空"));
            }
            for name in &collections {
                if !collection_names.contains(name) {
                    return Err(invalid("db.query.params.collections 含未声明集合"));
                }
            }
            let operations = parse_string_set(map.get("operations"), "db.query.params.operations")?;
            if operations.is_empty() {
                return Err(invalid("db.query.params.operations 不能为空"));
            }
            for operation in &operations {
                if !DB_QUERY_OPERATIONS.contains(&operation.as_str()) {
                    return Err(invalid("db.query.params.operations 含未知操作"));
                }
            }
            Some(DbQueryParams {
                collections,
                operations,
            })
        } else {
            None
        };
        capability_ids.push(item.id.clone());
        capabilities.push(AppCapability {
            id: item.id,
            why: item.why,
            scope: item.scope,
            params,
        });
    }

    if raw.roles.is_empty() || raw.roles.len() > 8 {
        return Err(invalid("roles 数量必须为 1–8"));
    }
    let mut roles = Vec::new();
    let mut role_ids = Vec::new();
    let mut base_roles = Vec::new();
    let mut all_permissions: Vec<String> = Vec::new();
    for item in raw.roles {
        if !valid_role_id(&item.id) {
            return Err(invalid("角色 id 非法"));
        }
        if role_ids.contains(&item.id) {
            return Err(invalid("角色 id 重复"));
        }
        let role_name = item.name.trim();
        if role_name.is_empty() || role_name.chars().count() > 80 {
            return Err(invalid("角色 name 必须为 1–80"));
        }
        if !matches!(
            item.base_role.as_str(),
            "owner" | "admin" | "editor" | "viewer"
        ) {
            return Err(invalid("角色 baseRole 非法"));
        }
        if base_roles.contains(&item.base_role) {
            return Err(invalid("角色 baseRole 必须唯一"));
        }
        if item.permissions.len() > 32 {
            return Err(invalid("角色 permissions 不得超过 32 项"));
        }
        let mut seen_permissions = Vec::new();
        for permission in &item.permissions {
            if !valid_permission(permission) {
                return Err(invalid("角色权限标识非法"));
            }
            if seen_permissions.contains(permission) {
                return Err(invalid("角色权限标识重复"));
            }
            seen_permissions.push(permission.clone());
            if !all_permissions.contains(permission) {
                all_permissions.push(permission.clone());
            }
        }
        role_ids.push(item.id.clone());
        base_roles.push(item.base_role.clone());
        roles.push(AppRole {
            id: item.id,
            name: role_name.to_string(),
            base_role: item.base_role,
            permissions: item.permissions,
        });
    }

    if !raw.public_routes.is_empty() {
        return Err(invalid("publicRoutes 必须为空数组"));
    }
    if raw.routes.is_empty() || raw.routes.len() > 64 {
        return Err(invalid("routes 数量必须为 1–64"));
    }
    let mut routes = Vec::new();
    let mut route_keys = Vec::new();
    for item in raw.routes {
        if !matches!(
            item.method.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
        ) {
            return Err(invalid("路由 method 非法"));
        }
        validate_route_path(&item.path)?;
        if !all_permissions.contains(&item.permission) {
            return Err(invalid("路由 permission 未被任何角色声明"));
        }
        let key = format!("{} {}", item.method, item.path);
        if route_keys.contains(&key) {
            return Err(invalid("路由 (method,path) 重复"));
        }
        route_keys.push(key);
        routes.push(AppRoute {
            method: item.method,
            path: item.path,
            permission: item.permission,
        });
    }

    if raw.entry.runtime_module != raw.id {
        return Err(invalid("entry.runtimeModule 必须等于应用 id"));
    }
    if raw.entry.migrations != "migrations/" {
        return Err(invalid("entry.migrations 必须为 migrations/"));
    }
    if let Some(ui) = &raw.entry.ui {
        if ui != "ui/" {
            return Err(invalid("entry.ui 只允许 ui/ 或 null"));
        }
    }

    if raw.migrations.is_empty() || raw.migrations.len() > 128 {
        return Err(invalid("migrations 数量必须为 1–128"));
    }
    let mut migrations = Vec::new();
    for (idx, item) in raw.migrations.into_iter().enumerate() {
        let expected_version = idx as u32 + 1;
        if item.version != expected_version {
            return Err(invalid("migrations version 必须从 1 连续递增"));
        }
        if !valid_migration_name(&item.name) {
            return Err(invalid("迁移 name 非法"));
        }
        let expected_file = format!("migrations/{:04}_{}.sql", item.version, item.name);
        if item.file != expected_file {
            return Err(invalid("迁移 file 与 version/name 不一致"));
        }
        if !is_lower_hex_64(&item.sha256) {
            return Err(invalid("迁移 sha256 必须为 64 位小写十六进制"));
        }
        migrations.push(AppMigration {
            version: item.version,
            name: item.name,
            file: item.file,
            sha256: item.sha256,
            destructive: item.destructive,
        });
    }

    if !raw.lifecycle.export_hook || !raw.lifecycle.delete_hook {
        return Err(invalid(
            "lifecycle 必须声明 exportHook=true 与 deleteHook=true",
        ));
    }
    if raw.lifecycle.uninstall_retention != "preserve-until-owner-delete" {
        return Err(invalid(
            "lifecycle.uninstallRetention 只允许 preserve-until-owner-delete",
        ));
    }
    let lifecycle = AppLifecycle {
        tenant_provision: raw.lifecycle.tenant_provision,
        export_hook: raw.lifecycle.export_hook,
        delete_hook: raw.lifecycle.delete_hook,
        uninstall_retention: raw.lifecycle.uninstall_retention,
    };

    let parse_limit = |value: i64, min: u64, max: u64, field: &str| -> Result<u64, PlatformError> {
        if value < 0 {
            return Err(invalid(format!("limits.{field} 非法")));
        }
        let value = value as u64;
        if value < min || value > max {
            return Err(invalid(format!("limits.{field} 超出允许范围")));
        }
        Ok(value)
    };
    let limits = AppLimits {
        max_rows_per_workspace: parse_limit(
            raw.limits.max_rows_per_workspace,
            1,
            PLATFORM_MAX_ROWS_PER_WORKSPACE,
            "maxRowsPerWorkspace",
        )?,
        max_request_bytes: parse_limit(
            raw.limits.max_request_bytes,
            4096,
            PLATFORM_MAX_REQUEST_BYTES,
            "maxRequestBytes",
        )?,
        max_export_bytes: parse_limit(
            raw.limits.max_export_bytes,
            65_536,
            PLATFORM_MAX_EXPORT_BYTES,
            "maxExportBytes",
        )?,
    };
    let effective_limits = AppLimits {
        max_rows_per_workspace: limits
            .max_rows_per_workspace
            .min(PLATFORM_MAX_ROWS_PER_WORKSPACE),
        max_request_bytes: limits.max_request_bytes.min(PLATFORM_MAX_REQUEST_BYTES),
        max_export_bytes: limits.max_export_bytes.min(PLATFORM_MAX_EXPORT_BYTES),
    };

    Ok(AppManifest {
        format: raw.format,
        schema: raw.schema,
        id: raw.id,
        name,
        version: raw.version,
        publisher: AppPublisher {
            id: raw.publisher.id,
            namespace: raw.publisher.namespace,
        },
        platform_version: raw.platform_version,
        runtime_class: raw.runtime_class,
        data_domains,
        collections,
        capabilities,
        roles,
        routes,
        entry: AppEntry {
            runtime_module: raw.entry.runtime_module,
            migrations: raw.entry.migrations,
            ui: raw.entry.ui,
        },
        migrations,
        lifecycle,
        limits,
        effective_limits,
    })
}

fn parse_string_set(value: Option<&Value>, field: &str) -> Result<Vec<String>, PlatformError> {
    let Some(Value::Array(items)) = value else {
        return Err(invalid(format!("{field} 必须是字符串数组")));
    };
    let mut out = Vec::new();
    for item in items {
        let Some(text) = item.as_str() else {
            return Err(invalid(format!("{field} 必须是字符串数组")));
        };
        if text.is_empty() || text.len() > 64 {
            return Err(invalid(format!("{field} 包含非法字符串")));
        }
        if out.iter().any(|existing| existing == text) {
            return Err(invalid(format!("{field} 不得包含重复项")));
        }
        out.push(text.to_string());
    }
    Ok(out)
}

/// 平台兼容/白名单/数据域语义校验（验签后执行，ADR 0109 §3.2 顺序）。
pub fn validate_app_platform_support(manifest: &AppManifest) -> Result<(), PlatformError> {
    if manifest.runtime_class != "first-party" {
        return Err(compat("runtimeClass 仅支持 first-party"));
    }
    let (lower, upper) = parse_platform_range(&manifest.platform_version)?;
    let current = parse_version_triple(env!("CARGO_PKG_VERSION"))
        .ok_or_else(|| compat("当前程序版本号无法解析"))?;
    if compare_version(&current, &lower) == Ordering::Less {
        return Err(compat("应用要求更高平台版本"));
    }
    if let Some(upper) = upper {
        if compare_version(&current, &upper) != Ordering::Less {
            return Err(compat("应用与当前平台版本不兼容"));
        }
    }
    if manifest.data_domains.vault || manifest.data_domains.public_media {
        return Err(data_domain_denied(
            "dataDomains.vault/publicMedia 在 S2 不得声明为 true",
        ));
    }
    for collection in &manifest.collections {
        if collection.domain != "app-data" {
            return Err(data_domain_denied("集合只允许 app-data 数据域"));
        }
        if !collection.exportable {
            return Err(invalid("集合 exportable 必须为 true"));
        }
        if collection.retention.policy != "workspace-policy" {
            return Err(invalid("集合 retention.policy 只允许 workspace-policy"));
        }
    }
    for capability in &manifest.capabilities {
        if capability.id == DB_QUERY_CAPABILITY {
            if capability.params.is_none() {
                return Err(invalid("db.query 缺少已校验 params"));
            }
        } else if UNIMPLEMENTED_CAPABILITIES.contains(&capability.id.as_str()) {
            return Err(compat("声明的能力当前平台未实现"));
        } else {
            return Err(invalid("未知能力"));
        }
    }
    Ok(())
}

/// 完整清单解析 + 平台兼容校验（非包安装路径直接调用）。
pub fn parse_app_manifest(bytes: &[u8]) -> Result<AppManifest, PlatformError> {
    let manifest = parse_app_manifest_shape(bytes)?;
    validate_app_platform_support(&manifest)?;
    Ok(manifest)
}

/// 判断给定平台版本（`M.m.p`）是否落在清单 `platformVersion` 区间内（升级兼容门控用）。
/// 区间或版本非法时返回 `false`（fail-closed）。
pub fn platform_version_allows(platform_version: &str, host_version: &str) -> bool {
    let (lower, upper) = match parse_platform_range(platform_version.trim()) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let Some(host) = parse_version_triple(host_version.trim()) else {
        return false;
    };
    if compare_version(&host, &lower) == Ordering::Less {
        return false;
    }
    if let Some(upper) = upper {
        if compare_version(&host, &upper) != Ordering::Less {
            return false;
        }
    }
    true
}

pub fn compare_version(left: &[u32; 3], right: &[u32; 3]) -> Ordering {
    left.cmp(right)
}

pub fn manifest_version_triple(manifest: &AppManifest) -> [u32; 3] {
    parse_version_triple(&manifest.version).unwrap_or([0, 0, 0])
}

pub fn compare_app_versions(left: &str, right: &str) -> Option<Ordering> {
    let left = parse_version_triple(left)?;
    let right = parse_version_triple(right)?;
    Some(compare_version(&left, &right))
}

/// 应用独立 schema 名称：`hivepost_app_<去掉 app- 且 - 换 _>`（≤49 字符）。
pub fn app_schema_name(app_id: &str) -> Result<String, PlatformError> {
    if !valid_app_id(app_id) {
        return Err(invalid("应用 id 非法，无法生成 schema 名"));
    }
    let suffix = app_id
        .strip_prefix("app-")
        .unwrap_or(app_id)
        .replace('-', "_");
    let name = format!("hivepost_app_{suffix}");
    if name.len() > 49 {
        return Err(invalid("应用 schema 名超过 49 字符"));
    }
    Ok(name)
}

impl AppManifest {
    pub fn collection(&self, name: &str) -> Option<&AppCollection> {
        self.collections.iter().find(|item| item.name == name)
    }

    pub fn capability(&self, id: &str) -> Option<&AppCapability> {
        self.capabilities.iter().find(|item| item.id == id)
    }

    /// 平台工作区基础角色精确映射到应用角色（无匹配返回 None）。
    pub fn resolve_app_role(&self, platform_role: &str) -> Option<&AppRole> {
        let expected = match platform_role {
            "workspace_owner" => "owner",
            "workspace_admin" => "admin",
            "workspace_editor" => "editor",
            "workspace_viewer" => "viewer",
            _ => return None,
        };
        self.roles.iter().find(|role| role.base_role == expected)
    }

    pub fn route(&self, method: &str, path: &str) -> Option<&AppRoute> {
        self.routes
            .iter()
            .find(|route| route.method == method && route.path == path)
    }
}

pub fn parse_app_id_parts(app_id: &str) -> Result<String, PlatformError> {
    app_schema_name(app_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_json_rejects_duplicate_keys_floats_and_control_chars() {
        assert!(parse_strict_json_bytes(br#"{"a":1,"a":2}"#).is_err());
        assert!(parse_strict_json_bytes(br#"{"a":1.0}"#).is_err());
        assert!(parse_strict_json_bytes(br#"{"a":1e3}"#).is_err());
        assert!(parse_strict_json_bytes(br#"{"a":"line\nbreak"}"#).is_err());
        assert!(parse_strict_json_bytes(br#"{"a":99999999999999999999999999}"#).is_err());
        assert!(parse_strict_json_bytes(br#"{"a":"ok"}"#).is_ok());
    }

    #[test]
    fn version_and_platform_range_grammar() {
        assert_eq!(parse_version_triple("1.0.0"), Some([1, 0, 0]));
        assert!(parse_version_triple("1.0").is_none());
        assert!(parse_version_triple("01.0.0").is_none());
        assert!(parse_version_triple("1.0.0-alpha").is_none());
        assert!(parse_platform_range(">=0.3.0 <0.5.0").is_ok());
        assert!(parse_platform_range(">=0.3.0").is_ok());
        assert!(parse_platform_range(">=0.5.0 <0.3.0").is_err());
        assert!(parse_platform_range("^0.3.0").is_err());
    }

    #[test]
    fn app_schema_name_derives_from_id() {
        assert_eq!(
            app_schema_name("app-demo-catalog").unwrap(),
            "hivepost_app_demo_catalog"
        );
        assert!(app_schema_name("bad-id").is_err());
    }
}
