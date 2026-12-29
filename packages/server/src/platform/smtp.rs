//! SMTP 宿主基础服务：配置校验与只写不回显的口令保存、RFC 5322 文本邮件构造、
//! 阻塞式 SMTP 客户端（明文 / STARTTLS / SSL-TLS、AUTH PLAIN / LOGIN）。
//!
//! 当前提供控制台设置与测试发送；后续邀请、口令重置、备份失败与升级通知复用
//! `send_mail`。模块不承载任何产品域文案，错误与审计不包含口令或认证载荷。

use super::PlatformError;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_REPLY_LINE: usize = 4096;
const MAX_REPLY_LINES: usize = 200;
const MAX_REPLY_SUMMARY_CHARS: usize = 200;
const MAX_HOST_CHARS: usize = 255;
const MAX_USERNAME_CHARS: usize = 254;
const MAX_PASSWORD_CHARS: usize = 512;
const MAX_FROM_NAME_CHARS: usize = 100;
const MAX_SUBJECT_CHARS: usize = 200;
const MAX_BODY_CHARS: usize = 200_000;
const DEFAULT_SMTP_PORT: u16 = 587;

/// SMTP 传输加密方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SmtpSecurity {
    /// 明文（仅推荐本机/内网中继使用）。
    None,
    /// 连上后通过 STARTTLS 升级（常见端口 587）。
    #[default]
    Starttls,
    /// 建立连接即 TLS（常见端口 465）。
    Tls,
}

impl SmtpSecurity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Starttls => "starttls",
            Self::Tls => "tls",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "starttls" => Some(Self::Starttls),
            "tls" => Some(Self::Tls),
            _ => None,
        }
    }
}

/// 持久化在控制台设置文件里的 SMTP 配置；`password` 属于敏感字段，不进入任何对外视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmtpConfig {
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    #[serde(default)]
    pub security: SmtpSecurity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default)]
    pub from_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_name: Option<String>,
    /// 系统通知接收邮箱（定时备份失败等通知发往这里；独立于发件人地址）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify_address: Option<String>,
}

fn default_smtp_port() -> u16 {
    DEFAULT_SMTP_PORT
}

impl Default for SmtpConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: DEFAULT_SMTP_PORT,
            security: SmtpSecurity::Starttls,
            username: None,
            password: None,
            from_address: String::new(),
            from_name: None,
            notify_address: None,
        }
    }
}

/// 控制台保存 SMTP 设置的输入：`password` 为空表示保持原口令，`clear_password` 显式清除。
#[derive(Debug, Clone, Default)]
pub struct SmtpSettingsInput {
    pub host: String,
    pub port: u16,
    pub security: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub clear_password: bool,
    pub from_address: String,
    pub from_name: Option<String>,
    /// `None` 保持原值；`Some("")` 清除；非空需为合法邮箱。
    pub notify_address: Option<String>,
}

/// 一封待发送的纯文本邮件。
#[derive(Debug, Clone)]
pub struct OutgoingMail {
    pub to: String,
    pub subject: String,
    pub text_body: String,
}

/// 校验并合并 SMTP 设置（空口令保持旧值；清空用户名同时清除口令）。
pub fn apply_settings(
    existing: Option<&SmtpConfig>,
    input: SmtpSettingsInput,
) -> Result<SmtpConfig, String> {
    let host = input.host.trim().to_string();
    validate_host(&host)?;
    if input.port == 0 {
        return Err("SMTP 端口需在 1–65535 之间".to_string());
    }
    let security = SmtpSecurity::parse(&input.security)
        .ok_or_else(|| "加密方式仅支持 none / starttls / tls".to_string())?;
    let username = clean_single_line(
        input.username.as_deref().unwrap_or(""),
        MAX_USERNAME_CHARS,
        "SMTP 用户名",
    )?;
    let from_address = input.from_address.trim().to_string();
    if !is_valid_email(&from_address) {
        return Err("发件人邮箱格式不合法".to_string());
    }
    let from_name = clean_single_line(
        input.from_name.as_deref().unwrap_or(""),
        MAX_FROM_NAME_CHARS,
        "发件人名称",
    )?;
    let notify_address = match input.notify_address.as_deref() {
        None => existing.and_then(|config| config.notify_address.clone()),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if is_valid_email(trimmed) {
                Some(trimmed.to_string())
            } else {
                return Err("通知接收邮箱格式不合法".to_string());
            }
        }
    };

    let new_password = input.password.as_deref().filter(|value| !value.is_empty());
    if input.clear_password && new_password.is_some() {
        return Err("不能同时设置新密码与清除密码".to_string());
    }
    let mut password = existing.and_then(|config| config.password.clone());
    if input.clear_password {
        password = None;
    }
    if let Some(value) = new_password {
        if value.chars().count() > MAX_PASSWORD_CHARS || value.chars().any(char::is_control) {
            return Err(format!(
                "SMTP 密码需不超过 {MAX_PASSWORD_CHARS} 个字符且不含控制字符"
            ));
        }
        password = Some(value.to_string());
    }
    if username.is_none() {
        password = None;
    } else if password.is_none() {
        return Err("填写 SMTP 用户名时需同时设置密码".to_string());
    }

    Ok(SmtpConfig {
        host,
        port: input.port,
        security,
        username,
        password,
        from_address,
        from_name,
        notify_address,
    })
}

/// 对外视图：永不回显口令，仅返回 `passwordSet`。
pub fn settings_view(config: Option<&SmtpConfig>) -> Value {
    let config = config.cloned().unwrap_or_default();
    let configured =
        !config.host.is_empty() && config.port != 0 && is_valid_email(&config.from_address);
    json!({
        "config": {
            "host": config.host,
            "port": config.port,
            "security": config.security.as_str(),
            "username": config.username.unwrap_or_default(),
            "passwordSet": config.password.is_some(),
            "fromAddress": config.from_address,
            "fromName": config.from_name.unwrap_or_default(),
            "notifyAddress": config.notify_address.unwrap_or_default(),
        },
        "configured": configured,
        "defaults": {
            "port": DEFAULT_SMTP_PORT,
            "security": SmtpSecurity::Starttls.as_str(),
        },
        "limits": {
            "hostMaxChars": MAX_HOST_CHARS,
            "usernameMaxChars": MAX_USERNAME_CHARS,
            "fromNameMaxChars": MAX_FROM_NAME_CHARS,
            "subjectMaxChars": MAX_SUBJECT_CHARS,
        },
    })
}

/// 构造测试邮件（主题带站点名，正文为固定说明与本地时间）。
pub fn build_test_mail(site_name: &str, to: &str, now_secs: u64) -> OutgoingMail {
    let site = site_name.trim();
    let site = if site.is_empty() { "HivePost" } else { site };
    let subject = format!("[{site}] SMTP 测试邮件");
    let text_body = format!(
        "这是一封来自「{site}」的 SMTP 测试邮件。\n\n\
         如果你收到这封邮件，说明发件服务器配置可以正常工作。\n\
         后续的成员邀请、口令重置与备份失败通知也会通过这里发送。\n\n\
         发送时间（UTC）：{}\n",
        format_rfc2822(now_secs)
    );
    OutgoingMail {
        to: to.trim().to_string(),
        subject,
        text_body,
    }
}

/// 通过已保存的 SMTP 配置发送一封纯文本邮件，返回 Message-ID。
pub fn send_mail(config: &SmtpConfig, mail: &OutgoingMail) -> Result<String, PlatformError> {
    validate_stored_config(config).map_err(|message| PlatformError::new("smtp.config", message))?;
    if !is_valid_email(&mail.to) {
        return Err(PlatformError::new("smtp.config", "收件人邮箱格式不合法"));
    }
    if mail.subject.trim().is_empty()
        || mail.subject.chars().count() > MAX_SUBJECT_CHARS
        || mail.subject.chars().any(|c| c.is_control() && c != '\t')
    {
        return Err(PlatformError::new(
            "smtp.config",
            format!("邮件主题需为 1–{MAX_SUBJECT_CHARS} 个字符且不含换行/控制字符"),
        ));
    }
    if mail.text_body.chars().count() > MAX_BODY_CHARS {
        return Err(PlatformError::new("smtp.config", "邮件正文过长"));
    }

    let now = now_unix_secs();
    let (message_id, message) = build_message(config, mail, now);
    let host = config.host.trim();
    let client_name = client_domain(&config.from_address);

    let mut conn = connect_tcp(host, config.port)?;
    if config.security == SmtpSecurity::Tls {
        conn = upgrade_tls(conn, host)?;
    }
    let greeting = read_reply(&mut conn, "连接")?;
    if greeting.code != 220 {
        return Err(reply_error("smtp.protocol", "连接", &greeting));
    }
    let mut caps = ehlo(&mut conn, &client_name)?;
    if config.security == SmtpSecurity::Starttls {
        if !caps.iter().any(|cap| {
            cap.split_whitespace()
                .any(|token| token.eq_ignore_ascii_case("STARTTLS"))
        }) {
            return Err(PlatformError::new(
                "smtp.tls",
                "SMTP 服务器未提供 STARTTLS，请改用 SSL/TLS 或核对服务商端口",
            ));
        }
        send_command(&mut conn, "STARTTLS")?;
        let reply = read_reply(&mut conn, "STARTTLS")?;
        if reply.code != 220 {
            return Err(reply_error("smtp.tls", "STARTTLS", &reply));
        }
        conn = upgrade_tls(conn, host)?;
        caps = ehlo(&mut conn, &client_name)?;
    }
    if let Some(username) = config.username.as_deref() {
        let password = config.password.as_deref().unwrap_or("");
        authenticate(&mut conn, &caps, username, password)?;
    }

    send_command(&mut conn, &format!("MAIL FROM:<{}>", config.from_address))?;
    let reply = read_reply(&mut conn, "MAIL FROM")?;
    if !(200..300).contains(&reply.code) {
        return Err(reply_error("smtp.rejected", "发件人（MAIL FROM）", &reply));
    }
    send_command(&mut conn, &format!("RCPT TO:<{}>", mail.to.trim()))?;
    let reply = read_reply(&mut conn, "RCPT TO")?;
    if !(200..300).contains(&reply.code) {
        return Err(reply_error("smtp.rejected", "收件人（RCPT TO）", &reply));
    }
    send_command(&mut conn, "DATA")?;
    let reply = read_reply(&mut conn, "DATA")?;
    if reply.code != 354 {
        return Err(reply_error("smtp.rejected", "DATA", &reply));
    }
    let mut payload = dot_stuff(&message);
    payload.extend_from_slice(b".\r\n");
    write_all(&mut conn, &payload, "DATA 内容")?;
    let reply = read_reply(&mut conn, "DATA 内容")?;
    if !(200..300).contains(&reply.code) {
        return Err(reply_error("smtp.rejected", "发送邮件内容", &reply));
    }
    let _ = send_command(&mut conn, "QUIT");
    let _ = read_reply(&mut conn, "QUIT");
    Ok(message_id)
}

fn validate_stored_config(config: &SmtpConfig) -> Result<(), String> {
    validate_host(config.host.trim())?;
    if config.port == 0 {
        return Err("SMTP 端口需在 1–65535 之间".to_string());
    }
    if !is_valid_email(&config.from_address) {
        return Err("发件人邮箱格式不合法".to_string());
    }
    if let Some(username) = config.username.as_deref() {
        if username.trim().is_empty() {
            return Err("SMTP 用户名不能为空".to_string());
        }
        let password = config.password.as_deref().unwrap_or("");
        if password.is_empty() {
            return Err("已填写 SMTP 用户名但缺少密码，请重新保存设置".to_string());
        }
    }
    Ok(())
}

fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() || host.chars().count() > MAX_HOST_CHARS {
        return Err(format!("SMTP 服务器地址需为 1–{MAX_HOST_CHARS} 个字符"));
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
    {
        return Err("SMTP 服务器地址只能包含字母、数字与 . - _ : [ ]".to_string());
    }
    if !host.chars().any(|c| c.is_ascii_alphanumeric()) {
        return Err("SMTP 服务器地址不合法".to_string());
    }
    Ok(())
}

fn clean_single_line(raw: &str, max_chars: usize, label: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > max_chars || trimmed.chars().any(char::is_control) {
        return Err(format!("{label}需不超过 {max_chars} 个字符且不含控制字符"));
    }
    Ok(Some(trimmed.to_string()))
}

/// 轻量邮箱格式校验：本地部分与域名语法、长度上限，拒绝空白/控制字符与换行。
pub fn is_valid_email(raw: &str) -> bool {
    let value = raw.trim();
    if value.is_empty()
        || value.len() > 254
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || local.len() > 64
        || domain.is_empty()
        || domain.contains('@')
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return false;
    }
    if !local
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~.".contains(c))
    {
        return false;
    }
    if !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
        || !domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return false;
    }
    if domain
        .split('.')
        .any(|label| label.is_empty() || label.starts_with('-') || label.ends_with('-'))
    {
        return false;
    }
    domain
        .rsplit('.')
        .next()
        .map(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
        .unwrap_or(false)
}

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn client_domain(from_address: &str) -> String {
    from_address
        .rsplit_once('@')
        .map(|(_, domain)| domain.to_string())
        .filter(|domain| {
            !domain.is_empty()
                && domain
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        })
        .unwrap_or_else(|| "localhost".to_string())
}

fn encode_word(raw: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(raw.as_bytes())
}

/// RFC 2047 编码：纯可打印 ASCII 原样返回；否则按 ≤45 字节分块编码为 encoded-word 并折叠。
fn encode_header_text(raw: &str) -> String {
    let printable_ascii = raw.chars().all(|c| (0x20..=0x7e).contains(&(c as u32)))
        && !raw.trim_start().starts_with("=?");
    if printable_ascii {
        return raw.to_string();
    }
    let mut words = Vec::new();
    let mut chunk = String::new();
    for ch in raw.chars() {
        if chunk.len() + ch.len_utf8() > 45 && !chunk.is_empty() {
            words.push(format!("=?UTF-8?B?{}?=", encode_word(&chunk)));
            chunk.clear();
        }
        chunk.push(ch);
    }
    if !chunk.is_empty() {
        words.push(format!("=?UTF-8?B?{}?=", encode_word(&chunk)));
    }
    words.join("\r\n ")
}

fn format_from_header(config: &SmtpConfig) -> String {
    match config
        .from_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        Some(name) => {
            let printable = name
                .chars()
                .all(|c| (0x20..=0x7e).contains(&(c as u32)) && c != '"' && c != '\\');
            let display = if printable {
                format!("\"{name}\"")
            } else {
                encode_header_text(name)
            };
            format!("{display} <{}>", config.from_address)
        }
        None => format!("<{}>", config.from_address),
    }
}

fn build_message(config: &SmtpConfig, mail: &OutgoingMail, now_secs: u64) -> (String, Vec<u8>) {
    let domain = client_domain(&config.from_address);
    let message_id = format!("<{:032x}@{}>", rand::random::<u128>(), domain);
    let mut out = String::new();
    out.push_str(&format!("Date: {}\r\n", format_rfc2822(now_secs)));
    out.push_str(&format!("From: {}\r\n", format_from_header(config)));
    out.push_str(&format!("To: <{}>\r\n", mail.to.trim()));
    out.push_str(&format!(
        "Subject: {}\r\n",
        encode_header_text(mail.subject.trim())
    ));
    out.push_str(&format!("Message-ID: {message_id}\r\n"));
    out.push_str("MIME-Version: 1.0\r\n");
    out.push_str("Content-Type: text/plain; charset=UTF-8\r\n");
    out.push_str("Content-Transfer-Encoding: base64\r\n");
    out.push_str("\r\n");
    let normalized = mail.text_body.replace("\r\n", "\n").replace('\n', "\r\n");
    let encoded = encode_word(&normalized);
    let bytes = encoded.as_bytes();
    let mut offset = 0;
    while offset < bytes.len() {
        let end = (offset + 76).min(bytes.len());
        out.push_str(&encoded[offset..end]);
        out.push_str("\r\n");
        offset = end;
    }
    (message_id, out.into_bytes())
}

fn dot_stuff(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 16);
    let mut at_line_start = true;
    for &byte in raw {
        if at_line_start && byte == b'.' {
            out.push(b'.');
        }
        out.push(byte);
        at_line_start = byte == b'\n';
    }
    out
}

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// 将 Unix 秒格式化为 RFC 2822 UTC 时间（避免额外时间库依赖）。
pub(crate) fn format_rfc2822(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let weekday = WEEKDAYS[((days + 4).rem_euclid(7)) as usize];
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!(
        "{weekday}, {day:02} {} {year:04} {hour:02}:{minute:02}:{second:02} +0000",
        MONTHS[(month - 1) as usize]
    )
}

/// 天数（自 1970-01-01）转公历年月日。
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

enum Connection {
    Plain(TcpStream),
    Tls(Box<native_tls::TlsStream<TcpStream>>),
}

impl Read for Connection {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for Connection {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

fn connect_tcp(host: &str, port: u16) -> Result<Connection, PlatformError> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|error| {
            PlatformError::new("smtp.connect", format!("解析 SMTP 服务器地址失败：{error}"))
        })?
        .collect();
    if addrs.is_empty() {
        return Err(PlatformError::new(
            "smtp.connect",
            "无法解析 SMTP 服务器地址",
        ));
    }
    let mut last_error = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                let _ = stream.set_nodelay(true);
                return Ok(Connection::Plain(stream));
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(PlatformError::new(
        "smtp.connect",
        format!(
            "连接 SMTP 服务器 {host}:{port} 失败：{}",
            last_error
                .map(|error| error.to_string())
                .unwrap_or_else(|| "未知错误".to_string())
        ),
    ))
}

fn upgrade_tls(conn: Connection, host: &str) -> Result<Connection, PlatformError> {
    let Connection::Plain(stream) = conn else {
        return Err(PlatformError::new("smtp.tls", "连接状态异常"));
    };
    let connector = native_tls::TlsConnector::new()
        .map_err(|error| PlatformError::new("smtp.tls", format!("初始化 TLS 失败：{error}")))?;
    match connector.connect(host, stream) {
        Ok(tls) => Ok(Connection::Tls(Box::new(tls))),
        Err(native_tls::HandshakeError::Failure(error)) => Err(PlatformError::new(
            "smtp.tls",
            format!("TLS 握手失败：{error}"),
        )),
        Err(native_tls::HandshakeError::WouldBlock(_)) => {
            Err(PlatformError::new("smtp.tls", "TLS 握手超时"))
        }
    }
}

fn io_error(code: &'static str, stage: &str, error: &std::io::Error) -> PlatformError {
    if matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        PlatformError::new("smtp.timeout", format!("{stage}超时"))
    } else {
        PlatformError::new(code, format!("{stage}失败：{error}"))
    }
}

fn write_all(conn: &mut Connection, bytes: &[u8], stage: &str) -> Result<(), PlatformError> {
    conn.write_all(bytes)
        .and_then(|()| conn.flush())
        .map_err(|error| io_error("smtp.protocol", stage, &error))
}

fn send_command(conn: &mut Connection, line: &str) -> Result<(), PlatformError> {
    write_all(conn, format!("{line}\r\n").as_bytes(), "发送命令")
}

struct Reply {
    code: u16,
    lines: Vec<String>,
}

impl Reply {
    fn summary(&self) -> String {
        let joined = self
            .lines
            .iter()
            .map(|line| line.trim())
            .collect::<Vec<_>>()
            .join(" ");
        let cleaned: String = joined
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let trimmed = cleaned.trim();
        if trimmed.chars().count() > MAX_REPLY_SUMMARY_CHARS {
            let mut out: String = trimmed.chars().take(MAX_REPLY_SUMMARY_CHARS).collect();
            out.push('…');
            out
        } else {
            trimmed.to_string()
        }
    }
}

fn reply_error(code: &'static str, stage: &str, reply: &Reply) -> PlatformError {
    PlatformError::new(
        code,
        format!("{stage}失败（{}）：{}", reply.code, reply.summary()),
    )
}

fn read_line(conn: &mut Connection, stage: &str) -> Result<Option<String>, PlatformError> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match conn.read(&mut byte) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                break;
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                if buf.len() >= MAX_REPLY_LINE {
                    return Err(PlatformError::new(
                        "smtp.protocol",
                        format!("{stage}失败：服务器响应行过长"),
                    ));
                }
                buf.push(byte[0]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(io_error("smtp.protocol", stage, &error)),
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

fn parse_reply_code(line: &str) -> Option<(u16, char)> {
    let bytes = line.as_bytes();
    if bytes.len() < 3 || !bytes[..3].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let code = line[..3].parse::<u16>().ok()?;
    let sep = match bytes.get(3) {
        Some(b'-') => '-',
        Some(b' ') | None => ' ',
        _ => return None,
    };
    Some((code, sep))
}

fn read_reply(conn: &mut Connection, stage: &str) -> Result<Reply, PlatformError> {
    let Some(first) = read_line(conn, stage)? else {
        return Err(PlatformError::new(
            "smtp.protocol",
            format!("{stage}失败：服务器关闭了连接"),
        ));
    };
    let Some((code, sep)) = parse_reply_code(&first) else {
        return Err(PlatformError::new(
            "smtp.protocol",
            format!("{stage}失败：无法解析服务器响应"),
        ));
    };
    let mut lines = vec![first];
    let mut current_sep = sep;
    while current_sep == '-' {
        if lines.len() >= MAX_REPLY_LINES {
            return Err(PlatformError::new(
                "smtp.protocol",
                format!("{stage}失败：服务器响应行数过多"),
            ));
        }
        let Some(line) = read_line(conn, stage)? else {
            return Err(PlatformError::new(
                "smtp.protocol",
                format!("{stage}失败：服务器提前关闭了连接"),
            ));
        };
        let Some((next_code, next_sep)) = parse_reply_code(&line) else {
            return Err(PlatformError::new(
                "smtp.protocol",
                format!("{stage}失败：无法解析服务器响应"),
            ));
        };
        if next_code != code {
            return Err(PlatformError::new(
                "smtp.protocol",
                format!("{stage}失败：服务器多行响应状态码不一致"),
            ));
        }
        current_sep = next_sep;
        lines.push(line);
    }
    Ok(Reply { code, lines })
}

fn parse_capabilities(reply: &Reply) -> Vec<String> {
    let multi = reply.lines.len() > 1;
    reply
        .lines
        .iter()
        .enumerate()
        .filter_map(|(index, line)| {
            if multi && index == 0 {
                return None;
            }
            let content = line.get(4..).unwrap_or("").trim();
            if content.is_empty() {
                None
            } else {
                Some(content.to_string())
            }
        })
        .collect()
}

fn ehlo(conn: &mut Connection, client_name: &str) -> Result<Vec<String>, PlatformError> {
    send_command(conn, &format!("EHLO {client_name}"))?;
    let reply = read_reply(conn, "EHLO")?;
    if reply.code == 250 {
        return Ok(parse_capabilities(&reply));
    }
    if (500..600).contains(&reply.code) {
        send_command(conn, &format!("HELO {client_name}"))?;
        let helo = read_reply(conn, "HELO")?;
        if helo.code == 250 {
            return Ok(Vec::new());
        }
        return Err(reply_error("smtp.protocol", "HELO", &helo));
    }
    Err(reply_error("smtp.protocol", "EHLO", &reply))
}

fn auth_mechanisms(capabilities: &[String]) -> Vec<String> {
    let mut mechanisms = Vec::new();
    for capability in capabilities {
        let upper = capability.to_ascii_uppercase();
        let rest = upper
            .strip_prefix("AUTH ")
            .or_else(|| upper.strip_prefix("AUTH="));
        if let Some(rest) = rest {
            for token in rest.split_whitespace() {
                mechanisms.push(token.to_string());
            }
        }
    }
    mechanisms
}

fn authenticate(
    conn: &mut Connection,
    capabilities: &[String],
    username: &str,
    password: &str,
) -> Result<(), PlatformError> {
    let mechanisms = auth_mechanisms(capabilities);
    let engine = base64::engine::general_purpose::STANDARD;
    if mechanisms.iter().any(|mechanism| mechanism == "PLAIN") {
        let token = engine.encode(format!("\0{username}\0{password}"));
        send_command(conn, &format!("AUTH PLAIN {token}"))?;
        let mut reply = read_reply(conn, "SMTP 认证")?;
        if reply.code == 334 {
            send_command(conn, &token)?;
            reply = read_reply(conn, "SMTP 认证")?;
        }
        if reply.code == 235 {
            return Ok(());
        }
        return Err(reply_error("smtp.auth", "SMTP 认证", &reply));
    }
    if mechanisms.iter().any(|mechanism| mechanism == "LOGIN") {
        send_command(conn, "AUTH LOGIN")?;
        let reply = read_reply(conn, "SMTP 认证")?;
        if reply.code != 334 {
            return Err(reply_error("smtp.auth", "SMTP 认证", &reply));
        }
        send_command(conn, &engine.encode(username))?;
        let reply = read_reply(conn, "SMTP 认证")?;
        if reply.code != 334 {
            return Err(reply_error("smtp.auth", "SMTP 认证", &reply));
        }
        send_command(conn, &engine.encode(password))?;
        let reply = read_reply(conn, "SMTP 认证")?;
        if reply.code == 235 {
            return Ok(());
        }
        return Err(reply_error("smtp.auth", "SMTP 认证", &reply));
    }
    Err(PlatformError::new(
        "smtp.auth",
        "SMTP 服务器未提供 PLAIN/LOGIN 认证方式",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input() -> SmtpSettingsInput {
        SmtpSettingsInput {
            host: "  smtp.example.com ".into(),
            port: 587,
            security: "starttls".into(),
            username: Some(" mailer ".into()),
            password: Some("Smtp-Pass-2026".into()),
            clear_password: false,
            from_address: "noreply@example.com".into(),
            from_name: Some(" HivePost ".into()),
            notify_address: Some(" admin@example.com ".into()),
        }
    }

    #[test]
    fn email_validation_accepts_common_addresses_and_rejects_bad_ones() {
        assert!(is_valid_email("owner@example.com"));
        assert!(is_valid_email("first.last+tag@sub.example.co"));
        assert!(!is_valid_email(""));
        assert!(!is_valid_email("no-at-sign"));
        assert!(!is_valid_email("a@b"));
        assert!(!is_valid_email("a b@example.com"));
        assert!(!is_valid_email("a@example.com\r\nBcc: evil@example.com"));
        assert!(!is_valid_email(".lead@example.com"));
        assert!(!is_valid_email("a@-example.com"));
        assert!(!is_valid_email("a@example.c"));
    }

    #[test]
    fn apply_settings_keeps_password_when_blank_and_clears_explicitly() {
        let initial = apply_settings(None, sample_input()).unwrap();
        assert_eq!(initial.host, "smtp.example.com");
        assert_eq!(initial.username.as_deref(), Some("mailer"));
        assert_eq!(initial.password.as_deref(), Some("Smtp-Pass-2026"));
        assert_eq!(initial.from_name.as_deref(), Some("HivePost"));
        assert_eq!(initial.security, SmtpSecurity::Starttls);

        let mut update = sample_input();
        update.password = Some(String::new());
        update.from_name = Some("通知中心".into());
        let kept = apply_settings(Some(&initial), update).unwrap();
        assert_eq!(kept.password.as_deref(), Some("Smtp-Pass-2026"));
        assert_eq!(kept.from_name.as_deref(), Some("通知中心"));

        let mut clear = sample_input();
        clear.username = None;
        clear.password = None;
        clear.clear_password = true;
        let cleared = apply_settings(Some(&initial), clear).unwrap();
        assert!(cleared.password.is_none());
        assert!(cleared.username.is_none());

        let mut conflict = sample_input();
        conflict.clear_password = true;
        assert!(apply_settings(Some(&initial), conflict).is_err());

        let mut missing_password = sample_input();
        missing_password.password = None;
        assert!(apply_settings(None, missing_password).is_err());

        let mut bad_security = sample_input();
        bad_security.security = "ssl3".into();
        assert!(apply_settings(None, bad_security).is_err());

        let mut bad_address = sample_input();
        bad_address.from_address = "bad\r\naddress".into();
        assert!(apply_settings(None, bad_address).is_err());

        let mut bad_notify = sample_input();
        bad_notify.notify_address = Some("not-an-email".into());
        assert!(apply_settings(None, bad_notify).is_err());

        // 省略通知邮箱保持旧值；空字符串清除。
        let mut omit_notify = sample_input();
        omit_notify.notify_address = None;
        let kept_notify = apply_settings(Some(&initial), omit_notify).unwrap();
        assert_eq!(
            kept_notify.notify_address.as_deref(),
            Some("admin@example.com")
        );
        let mut clear_notify = sample_input();
        clear_notify.notify_address = Some(String::new());
        let cleared_notify = apply_settings(Some(&initial), clear_notify).unwrap();
        assert!(cleared_notify.notify_address.is_none());

        let mut bad_port = sample_input();
        bad_port.port = 0;
        assert!(apply_settings(None, bad_port).is_err());
    }

    #[test]
    fn settings_view_never_exposes_password() {
        let config = apply_settings(None, sample_input()).unwrap();
        let view = settings_view(Some(&config));
        assert_eq!(view["configured"], true);
        assert_eq!(view["config"]["passwordSet"], true);
        assert_eq!(view["config"]["username"], "mailer");
        assert_eq!(view["config"]["security"], "starttls");
        assert_eq!(view["config"]["notifyAddress"], "admin@example.com");
        let text = view.to_string();
        assert!(!text.contains("Smtp-Pass-2026"));
        assert!(view["config"].get("password").is_none());

        let empty = settings_view(None);
        assert_eq!(empty["configured"], false);
        assert_eq!(empty["config"]["passwordSet"], false);
        assert_eq!(empty["config"]["port"], 587);
        assert_eq!(empty["config"]["security"], "starttls");
    }

    #[test]
    fn message_contains_rfc_headers_and_base64_body() {
        let config = apply_settings(None, sample_input()).unwrap();
        let mail = OutgoingMail {
            to: "inbox@example.com".into(),
            subject: "测试 主题".into(),
            text_body: "你好，\n第二行\n.leading dot\n".into(),
        };
        let (message_id, bytes) = build_message(&config, &mail, 1_709_164_800);
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.starts_with("Date: Thu, 29 Feb 2024 00:00:00 +0000\r\n"));
        assert!(text.contains("From: \"HivePost\" <noreply@example.com>\r\n"));
        assert!(text.contains("To: <inbox@example.com>\r\n"));
        assert!(text.contains("Subject: =?UTF-8?B?"));
        assert!(text.contains(&format!("Message-ID: {message_id}\r\n")));
        assert!(text.contains("Content-Transfer-Encoding: base64\r\n\r\n"));
        let body = text.split("\r\n\r\n").nth(1).unwrap();
        let joined: String = body.chars().filter(|c| *c != '\r' && *c != '\n').collect();
        let decoded = String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(joined)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(decoded, "你好，\r\n第二行\r\n.leading dot\r\n");
        let stuffed = String::from_utf8(dot_stuff(b"a\r\n.leading dot\r\nb\r\n")).unwrap();
        assert_eq!(stuffed, "a\r\n..leading dot\r\nb\r\n");
    }

    #[test]
    fn rfc2822_formats_epoch_and_leap_day() {
        assert_eq!(format_rfc2822(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert_eq!(
            format_rfc2822(1_709_164_800),
            "Thu, 29 Feb 2024 00:00:00 +0000"
        );
        assert_eq!(
            format_rfc2822(1_767_052_800),
            "Tue, 30 Dec 2025 00:00:00 +0000"
        );
    }

    #[test]
    fn test_mail_uses_site_name_and_plain_text() {
        let mail = build_test_mail("演示站点", "inbox@example.com", 0);
        assert_eq!(mail.to, "inbox@example.com");
        assert_eq!(mail.subject, "[演示站点] SMTP 测试邮件");
        assert!(mail.text_body.contains("演示站点"));
        assert!(mail.text_body.contains("Thu, 01 Jan 1970 00:00:00 +0000"));
    }

    #[test]
    fn stored_config_rejects_incomplete_credentials() {
        let mut config = apply_settings(None, sample_input()).unwrap();
        config.password = None;
        let error = send_mail(
            &config,
            &OutgoingMail {
                to: "inbox@example.com".into(),
                subject: "hi".into(),
                text_body: "body".into(),
            },
        )
        .unwrap_err();
        assert_eq!(error.code, "smtp.config");
    }
}
