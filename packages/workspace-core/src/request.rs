//! 工作区设备请求签名与防重放窗口（ADR 0102 §8，S1 切片 2B）。
//!
//! 纯格式/验签层：不读写数据库、不依赖同步中继签名域（`hivepost/sync-relay/v1`）
//! 或同步中继 nonce 存储；服务器宿主在 2B HTTP 路由层使用本模块做设备证明。
//!
//! 签名输入固定为：
//! `UTF8("hivepost/workspace-request/v1\n") + canonical({method, path, workspaceId, deviceId, timestampMs, nonce, bodySha256})`
//!
//! - `method`：大写 HTTP 方法（`GET` / `POST` / `PUT` / `DELETE` 等）；
//! - `path`：请求 URI 路径（以 `/` 开头，不含查询串，按实际传输原样）；
//! - `workspaceId`：目标工作区 id；无工作区上下文（如创建自动生成 id 的工作区）为空串；
//! - `deviceId`：`dv_<32 位小写 hex>`；
//! - `timestampMs`：Unix 毫秒，服务器按 ±5 分钟窗口校验；
//! - `nonce`：16 字节随机数的 32 位小写 hex，窗口内按 `(deviceId, nonce)` 不复用；
//! - `bodySha256`：请求原始字节（空正文即空字节）的 SHA-256 小写 hex。
//!
//! 稳定错误码：`workspace.request`（畸形/字段非法/超窗/验签失败）、
//! `workspace.request-replay`（窗口内 nonce 重放）。

use super::canonical::*;
use crate::error::KernelError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DOMAIN_WORKSPACE_REQUEST: &str = "hivepost/workspace-request/v1";
pub const REQUEST_TIMESTAMP_WINDOW_MS: u64 = 5 * 60 * 1000;
pub const REQUEST_NONCE_HEX_LEN: usize = 32;
pub const REQUEST_BODY_SHA256_HEX_LEN: usize = 64;
pub const CODE_REQUEST: &str = "workspace.request";
pub const CODE_REQUEST_REPLAY: &str = "workspace.request-replay";

const MAX_METHOD_LEN: usize = 16;
const MAX_PATH_LEN: usize = 2048;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceRequestSignature {
    pub method: String,
    pub path: String,
    pub workspace_id: String,
    pub device_id: String,
    pub timestamp_ms: u64,
    pub nonce: String,
    pub body_sha256: String,
}

impl WorkspaceRequestSignature {
    pub fn validate_fields(&self) -> Result<(), KernelError> {
        if self.method.is_empty()
            || self.method.len() > MAX_METHOD_LEN
            || !self
                .method
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b == b'-')
        {
            return Err(err(CODE_REQUEST, "设备请求 method 非法"));
        }
        if self.path.is_empty()
            || self.path.len() > MAX_PATH_LEN
            || !self.path.starts_with('/')
            || self
                .path
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || b == b'?' || b == b'#')
        {
            return Err(err(
                CODE_REQUEST,
                "设备请求 path 必须为不含查询串的绝对路径",
            ));
        }
        if !self.workspace_id.is_empty() {
            validate_workspace_id(&self.workspace_id, CODE_REQUEST)?;
        }
        validate_device_id(&self.device_id, "deviceId", CODE_REQUEST)?;
        if self.timestamp_ms == 0 {
            return Err(err(CODE_REQUEST, "设备请求 timestampMs 必须大于 0"));
        }
        if !is_lower_hex_exact(&self.nonce, REQUEST_NONCE_HEX_LEN / 2) {
            return Err(err(CODE_REQUEST, "设备请求 nonce 必须为 32 位小写十六进制"));
        }
        if !is_lower_hex_exact(&self.body_sha256, REQUEST_BODY_SHA256_HEX_LEN / 2) {
            return Err(err(
                CODE_REQUEST,
                "设备请求 bodySha256 必须为 64 位小写十六进制",
            ));
        }
        Ok(())
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, KernelError> {
        self.validate_fields()?;
        canonicalize_serializable(self)
    }

    /// 完整签名输入：域分隔前缀 + `"\n"` + 规范化 JSON 字节。
    pub fn signing_message(&self) -> Result<Vec<u8>, KernelError> {
        let canonical = self.canonical_json()?;
        Ok(domain_separated_message(
            DOMAIN_WORKSPACE_REQUEST,
            &canonical,
        ))
    }
}

/// `bodySha256` 字段值：请求原始字节的 SHA-256 小写 hex（空正文即空字节摘要）。
pub fn workspace_request_body_sha256(body: &[u8]) -> String {
    sha256_hex(body)
}

pub fn sign_workspace_request(
    sig_secret_hex: &str,
    request: &WorkspaceRequestSignature,
) -> Result<String, KernelError> {
    let message = request.signing_message()?;
    let secret = ed25519_secret_from_hex(sig_secret_hex, CODE_REQUEST)?;
    Ok(sign_message_hex(&secret, &message))
}

pub fn verify_workspace_request_signature(
    public_key_hex: &str,
    request: &WorkspaceRequestSignature,
    signature_hex: &str,
) -> Result<(), KernelError> {
    let message = request.signing_message()?;
    verify_message_signature_hex(
        public_key_hex,
        &message,
        signature_hex,
        CODE_REQUEST,
        "设备请求",
    )
}

/// 时间窗 + 验签（不含 nonce 重放记录；调用方在验签通过后记录 nonce）。
pub fn verify_workspace_request_at(
    public_key_hex: &str,
    request: &WorkspaceRequestSignature,
    signature_hex: &str,
    now_ms: u64,
    window_ms: u64,
) -> Result<(), KernelError> {
    request.validate_fields()?;
    if now_ms.abs_diff(request.timestamp_ms) > window_ms {
        return Err(err(CODE_REQUEST, "设备请求时间戳超出允许时间窗"));
    }
    verify_workspace_request_signature(public_key_hex, request, signature_hex)
}

/// 设备请求 nonce 防重放窗口（按 `(deviceId, nonce)`，TTL 由调用方给定）。
///
/// 单实例/进程内存储，与同步中继 nonce 存储完全分离；过期条目在记录时惰性清理。
#[derive(Debug, Default)]
pub struct RequestNonceWindow {
    seen: BTreeMap<(String, String), u64>,
}

impl RequestNonceWindow {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(
        &mut self,
        device_id: &str,
        nonce: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<(), KernelError> {
        let device_id = device_id.trim();
        validate_device_id(device_id, "deviceId", CODE_REQUEST)?;
        if !is_lower_hex_exact(nonce, REQUEST_NONCE_HEX_LEN / 2) {
            return Err(err(CODE_REQUEST, "设备请求 nonce 必须为 32 位小写十六进制"));
        }
        if ttl_ms == 0 {
            return Err(err(CODE_REQUEST, "设备请求 nonce 窗口必须大于 0"));
        }
        self.seen.retain(|_, expires_at| *expires_at > now_ms);
        let key = (device_id.to_string(), nonce.to_string());
        if let Some(expires_at) = self.seen.get(&key) {
            if *expires_at > now_ms {
                return Err(err(CODE_REQUEST_REPLAY, "设备请求 nonce 在窗口内重放"));
            }
        }
        self.seen.insert(key, now_ms.saturating_add(ttl_ms));
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}
