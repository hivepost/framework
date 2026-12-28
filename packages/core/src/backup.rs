//! 整柜加密备份与服务器密文备份仓（ADR 0043）。
//!
//! 第一版切片聚焦「内核真源」：
//! - 容器复用 ADR 0005 的 `HPEXP001` 帧形状：`magic(8) + (u32 BE headerLen + headerJson + payload)*`，
//!   最后一条是 manifest，header 带 `mac = HMAC-SHA256(HKDF(VMK, "hivepost/backup-mac/v1"), manifestPayload)`；
//! - `envelope` 记录原样携带 `vault.json` / `escrow.json`（本身是密封/份额信封，不含明文秘密），
//!   恢复时先用口令或恢复码/保管人码解出 VMK，再验 MAC；
//! - `facts` 与 `blob` 载荷用 VMK 派生的域分离密钥做 AES-256-GCM 加密后再进容器
//!   （新内核 facts.jsonl 是明文事实链，不能原样出柜）；
//! - 导出只读、不写事实、不改数据目录（无副作用）；恢复先全部验完再写入空目标目录（暂存目录 + 原子改名）；
//! - 服务器密文备份仓 `BackupStore` 只做 HPEXP001 结构/摘要校验并按内容摘要存取密文包，不持有 VMK。

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::error::KernelError;
use crate::event_log::{compute_fact_hash, Fact, GENESIS_HASH};
use crate::vault::{self, CloudEscrowBundle, RecoveryInputs, VaultFile};

pub const BACKUP_FORMAT: &str = "hivepost-backup";
pub const BACKUP_FORMAT_VERSION: u32 = 1;
pub const HPEXP_MAGIC: &[u8; 8] = b"HPEXP001";
pub const MAX_BACKUP_BLOBS: usize = 2048;
pub const MAX_BACKUP_BLOB_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_BACKUP_TOTAL_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_BACKUP_HEADER_BYTES: usize = 16 * 1024;

const KIND_ENVELOPE: &str = "envelope";
const KIND_FACTS: &str = "facts";
const KIND_BLOB: &str = "blob";
const PATH_VAULT: &str = "vault.json";
const PATH_ESCROW: &str = "escrow.json";
const PATH_FACTS: &str = "facts.jsonl";
const PATH_SYNC_STATE: &str = "sync/state.sealed.json";

/// 产品域备份扩展点（ADR 0116）：域文件收集、路径归属、闭包路径与恢复校验。
pub trait BackupDomain: Send + Sync {
    fn closure_id(&self) -> Option<&'static str> {
        None
    }

    fn collect_files(
        &self,
        data_dir: &Path,
        out: &mut BTreeMap<String, PathBuf>,
    ) -> Result<(), KernelError>;

    fn owns_path(&self, rel: &str) -> bool;

    /// 数据目录里是否存在本域用户数据（恢复目标非空判定用）。
    fn has_data_dir(&self, _data_dir: &Path) -> bool {
        false
    }

    fn required_closure_paths(&self, _facts: &[Fact]) -> Result<Vec<String>, KernelError> {
        Ok(Vec::new())
    }

    fn validate_export(
        &self,
        _facts: &[Fact],
        _files: &BTreeMap<String, PathBuf>,
        _vmk: &[u8; 32],
    ) -> Result<(), KernelError> {
        Ok(())
    }

    fn validate_restored_blob(
        &self,
        _path: &str,
        _plaintext: &[u8],
        _facts: &[Fact],
        _vmk: &[u8; 32],
        _enforce_closure: bool,
    ) -> Result<(), KernelError> {
        Ok(())
    }

    fn extend_restore_payload(
        &self,
        _facts: &[Fact],
        _payload: &mut serde_json::Map<String, Value>,
    ) -> Result<(), KernelError> {
        Ok(())
    }
}

/// 当前注入域声明的闭包口径（取首个非空声明）。
pub fn closure_id_for(domains: &[Arc<dyn BackupDomain>]) -> Option<String> {
    domains
        .iter()
        .find_map(|domain| domain.closure_id())
        .map(str::to_string)
}

fn collect_domain_files(
    data_dir: &Path,
    out: &mut BTreeMap<String, PathBuf>,
    domains: &[Arc<dyn BackupDomain>],
) -> Result<(), KernelError> {
    for domain in domains {
        domain.collect_files(data_dir, out)?;
    }
    Ok(())
}

fn validate_domain_export(
    facts: &[Fact],
    files: &BTreeMap<String, PathBuf>,
    vmk: &[u8; 32],
    domains: &[Arc<dyn BackupDomain>],
) -> Result<(), KernelError> {
    for domain in domains {
        domain.validate_export(facts, files, vmk)?;
    }
    Ok(())
}

/// 单备份文件字节上限：容器 magic + 全部帧头上限 + 明文载荷上限（ADR 0095）。
pub fn max_backup_package_bytes() -> usize {
    HPEXP_MAGIC.len()
        + (MAX_BACKUP_BLOBS + 8) * (4 + MAX_BACKUP_HEADER_BYTES)
        + MAX_BACKUP_TOTAL_BYTES
}

pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

pub(crate) fn random_token() -> String {
    hex::encode(random_bytes::<8>())
}

fn backup_io(stage: &str, err: std::io::Error) -> KernelError {
    KernelError::coded("backup.io", format!("{stage}：{err}"))
}

/// 无 VMK 结构预检摘要（ADR 0095）：不含明文、路径清单或任何秘密。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupFileSummary {
    pub format: String,
    pub format_version: u32,
    pub closure: Option<String>,
    pub created_at_ms: u64,
    pub vault_seq: u64,
    pub bytes: usize,
    pub sha256: String,
    pub entry_count: usize,
    pub envelope_count: usize,
    pub blob_count: usize,
    pub has_state_device: bool,
    pub has_sync_state: bool,
}

fn shape(message: impl Into<String>) -> KernelError {
    KernelError::coded("backup.shape", message)
}

fn verify(message: impl Into<String>) -> KernelError {
    KernelError::coded("backup.verify", message)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

fn derive_key(vmk: &[u8; 32], info: &[u8]) -> Result<[u8; 32], KernelError> {
    let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), vmk);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out)
        .map_err(|_| shape("备份密钥派生失败"))?;
    Ok(out)
}

fn seal_payload(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, KernelError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| shape("备份载荷加密初始化失败"))?;
    let nonce = random_bytes::<12>();
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .map_err(|_| shape("备份载荷加密失败"))?;
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn open_payload(key: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>, KernelError> {
    if payload.len() < 12 + 16 {
        return Err(verify("备份载荷密文过短"));
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| shape("备份载荷解密初始化失败"))?;
    cipher
        .decrypt(Nonce::from_slice(&payload[..12]), &payload[12..])
        .map_err(|_| verify("备份载荷解密失败（密钥或密文不匹配）"))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        block[..32].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; BLOCK];
    let mut outer_pad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        inner_pad[i] ^= block[i];
        outer_pad[i] ^= block[i];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupEntry {
    kind: String,
    path: String,
    size: u64,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupManifest {
    format: String,
    format_version: u32,
    created_at_ms: u64,
    vault_seq: u64,
    entries: Vec<BackupEntry>,
    /// 闭包口径；旧包无此字段（None），恢复时按旧包兼容规则跳过备份闭包强制检查。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    closure: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupEntryView {
    pub kind: String,
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

impl From<&BackupEntry> for BackupEntryView {
    fn from(entry: &BackupEntry) -> Self {
        Self {
            kind: entry.kind.clone(),
            path: entry.path.clone(),
            size: entry.size,
            sha256: entry.sha256.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupExport {
    pub format: String,
    pub format_version: u32,
    pub created_at_ms: u64,
    pub vault_seq: u64,
    pub entries: Vec<BackupEntryView>,
    #[serde(skip_serializing)]
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct BackupUnlockInputs<'a> {
    pub password: Option<&'a str>,
    pub recovery_code: Option<&'a str>,
    pub keeper_code: Option<&'a str>,
    pub host_cloud_key: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupRestore {
    pub format: String,
    pub vault_seq: u64,
    pub fact_count: usize,
    pub restored_files: Vec<String>,
    pub bytes: usize,
}

fn push_framed_record(
    buf: &mut Vec<u8>,
    header: &Value,
    payload: &[u8],
) -> Result<(), KernelError> {
    let header_bytes = serde_json::to_vec(header)?;
    if header_bytes.is_empty() || header_bytes.len() > MAX_BACKUP_HEADER_BYTES {
        return Err(shape("备份记录头超长"));
    }
    buf.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(&header_bytes);
    buf.extend_from_slice(payload);
    Ok(())
}

struct Framed<'a> {
    header: Value,
    payload: &'a [u8],
}

fn parse_frames(package: &[u8]) -> Result<Vec<Framed<'_>>, KernelError> {
    if package.len() < HPEXP_MAGIC.len() || &package[..HPEXP_MAGIC.len()] != HPEXP_MAGIC {
        return Err(shape("备份 magic 不是 HPEXP001"));
    }
    let mut offset = HPEXP_MAGIC.len();
    let mut frames = Vec::new();
    while offset < package.len() {
        if frames.len() > MAX_BACKUP_BLOBS + 4 {
            return Err(shape("备份记录数量超出上限"));
        }
        if offset + 4 > package.len() {
            return Err(shape("备份记录头长度截断"));
        }
        let header_len =
            u32::from_be_bytes(package[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if header_len == 0
            || header_len > MAX_BACKUP_HEADER_BYTES
            || offset + header_len > package.len()
        {
            return Err(shape("备份记录头长度非法"));
        }
        let header: Value = serde_json::from_slice(&package[offset..offset + header_len])
            .map_err(|_| shape("备份记录头不是合法 JSON"))?;
        if !header.is_object() {
            return Err(shape("备份记录头必须是对象"));
        }
        offset += header_len;
        let size = header
            .get("size")
            .and_then(Value::as_u64)
            .ok_or_else(|| shape("备份记录头缺少 size"))? as usize;
        if size > MAX_BACKUP_TOTAL_BYTES || offset + size > package.len() {
            return Err(shape("备份记录载荷长度非法"));
        }
        let payload = &package[offset..offset + size];
        offset += size;
        frames.push(Framed { header, payload });
    }
    if frames.is_empty() {
        return Err(shape("备份不含任何记录"));
    }
    Ok(frames)
}

fn is_lower_hex(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_backup_path(
    raw: &str,
    kind: &str,
    domains: &[Arc<dyn BackupDomain>],
) -> Result<PathBuf, KernelError> {
    if raw.is_empty() || raw.len() > 240 || raw.contains('\\') || raw.contains('\0') {
        return Err(shape("备份路径非法"));
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return Err(shape("备份路径不能是绝对路径"));
    }
    let mut components = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => {
                let text = part.to_str().ok_or_else(|| shape("备份路径不是 UTF-8"))?;
                if text.is_empty() {
                    return Err(shape("备份路径含空段"));
                }
                components.push(text);
            }
            _ => return Err(shape("备份路径不能包含 . / .. 或根路径")),
        }
    }
    match kind {
        KIND_ENVELOPE => {
            if raw != PATH_VAULT && raw != PATH_ESCROW {
                return Err(shape("envelope 记录只能是 vault.json 或 escrow.json"));
            }
        }
        KIND_FACTS => {
            if raw != PATH_FACTS {
                return Err(shape("facts 记录只能是 facts.jsonl"));
            }
        }
        KIND_BLOB => {
            let core_allowed = raw == PATH_SYNC_STATE
                || (components.first().copied() == Some("vault") && components.len() >= 2);
            let domain_allowed = domains.iter().any(|domain| domain.owns_path(raw));
            if !(core_allowed || domain_allowed) {
                return Err(shape(format!("blob 记录路径不在允许白名单：{raw}")));
            }
        }
        _ => return Err(shape(format!("未知备份记录类型：{kind}"))),
    }
    Ok(path.to_path_buf())
}

fn validate_kind(kind: &str) -> Result<(), KernelError> {
    if !matches!(kind, KIND_ENVELOPE | KIND_FACTS | KIND_BLOB) {
        return Err(shape(format!("未知备份记录类型：{kind}")));
    }
    Ok(())
}

struct ParsedEntry<'a> {
    entry: BackupEntry,
    payload: &'a [u8],
}

struct ParsedShape<'a> {
    manifest: BackupManifest,
    manifest_payload: &'a [u8],
    mac_hex: String,
    entries: Vec<ParsedEntry<'a>>,
}

impl<'a> ParsedShape<'a> {
    fn find(&self, kind: &str, path: &str) -> Option<&'a [u8]> {
        self.entries
            .iter()
            .find(|item| item.entry.kind == kind && item.entry.path == path)
            .map(|item| item.payload)
    }
}

/// 校验 HPEXP001 帧结构、manifest、逐条摘要与路径白名单（不验 MAC，不需要 VMK）。
fn validate_shape<'a>(
    package: &'a [u8],
    enforce_limits: bool,
    domains: &[Arc<dyn BackupDomain>],
) -> Result<ParsedShape<'a>, KernelError> {
    let frames = parse_frames(package)?;
    if frames.len() < 4 {
        return Err(shape(
            "备份至少需要 vault.json、escrow.json、facts 与 manifest",
        ));
    }
    let manifest_frame = frames.last().unwrap();
    if manifest_frame.header.get("kind").and_then(Value::as_str) != Some("manifest") {
        return Err(shape("备份最后一条必须是 manifest"));
    }
    let mac_hex = manifest_frame
        .header
        .get("mac")
        .and_then(Value::as_str)
        .ok_or_else(|| shape("备份 manifest 缺少 mac"))?
        .to_string();
    if mac_hex.len() != 64
        || !mac_hex
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err(shape("备份 manifest mac 非法"));
    }
    let manifest: BackupManifest = serde_json::from_slice(manifest_frame.payload)
        .map_err(|_| shape("备份 manifest 内容非法"))?;
    if manifest.format != BACKUP_FORMAT
        || manifest.format_version != BACKUP_FORMAT_VERSION
        || manifest.created_at_ms == 0
        || manifest.entries.is_empty()
        || manifest.entries.len() > MAX_BACKUP_BLOBS + 3
    {
        return Err(shape("备份 manifest 字段非法"));
    }
    if let Some(closure) = manifest.closure.as_deref() {
        if !domains
            .iter()
            .any(|domain| domain.closure_id() == Some(closure))
        {
            return Err(shape("备份 manifest 闭包口径不受支持"));
        }
    }
    let data_frames = &frames[..frames.len() - 1];
    if data_frames.len() != manifest.entries.len() {
        return Err(shape("备份 manifest 条目数量与数据记录不一致"));
    }
    let mut seen_paths = std::collections::BTreeSet::new();
    let mut has_vault = false;
    let mut has_escrow = false;
    let mut has_facts = false;
    let mut total_bytes: usize = 0;
    let mut entries = Vec::with_capacity(data_frames.len());
    for (frame, entry) in data_frames.iter().zip(manifest.entries.iter()) {
        validate_kind(&entry.kind)?;
        validate_backup_path(&entry.path, &entry.kind, domains)?;
        if !seen_paths.insert(entry.path.clone()) {
            return Err(shape(format!("备份路径重复：{}", entry.path)));
        }
        match entry.kind.as_str() {
            KIND_ENVELOPE => match entry.path.as_str() {
                PATH_VAULT => has_vault = true,
                PATH_ESCROW => has_escrow = true,
                _ => {}
            },
            KIND_FACTS => has_facts = true,
            _ => {}
        }
        let frame_kind = frame.header.get("kind").and_then(Value::as_str);
        let frame_path = frame.header.get("path").and_then(Value::as_str);
        let frame_size = frame.header.get("size").and_then(Value::as_u64);
        let frame_sha = frame.header.get("sha256").and_then(Value::as_str);
        if frame_kind != Some(entry.kind.as_str())
            || frame_path != Some(entry.path.as_str())
            || frame_size != Some(entry.size)
            || frame_sha != Some(entry.sha256.as_str())
        {
            return Err(shape("备份记录头与 manifest 不一致"));
        }
        if frame.payload.len() as u64 != entry.size {
            return Err(shape("备份记录载荷长度与 manifest 不一致"));
        }
        if entry.sha256.len() != 64
            || !entry
                .sha256
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            || sha256_hex(frame.payload) != entry.sha256
        {
            return Err(shape("备份记录载荷摘要与 manifest 不一致"));
        }
        if enforce_limits {
            if entry.size > MAX_BACKUP_TOTAL_BYTES as u64 {
                return Err(KernelError::coded(
                    "backup.too-large",
                    "备份单条记录超过大小上限",
                ));
            }
            if entry.kind == KIND_BLOB && entry.size > MAX_BACKUP_BLOB_BYTES as u64 {
                return Err(KernelError::coded(
                    "backup.too-large",
                    "备份文件记录超过大小上限",
                ));
            }
            total_bytes = total_bytes
                .checked_add(frame.payload.len())
                .ok_or_else(|| shape("备份大小溢出"))?;
            if total_bytes > MAX_BACKUP_TOTAL_BYTES {
                return Err(KernelError::coded("backup.too-large", "备份总大小超过上限"));
            }
        }
        entries.push(ParsedEntry {
            entry: entry.clone(),
            payload: frame.payload,
        });
    }
    if !has_vault || !has_escrow || !has_facts {
        return Err(shape(
            "备份缺少 vault.json / escrow.json / facts.jsonl 必需记录",
        ));
    }
    Ok(ParsedShape {
        manifest,
        manifest_payload: manifest_frame.payload,
        mac_hex,
        entries,
    })
}

fn add_blob_file(
    out: &mut BTreeMap<String, PathBuf>,
    rel: String,
    path: PathBuf,
) -> Result<(), KernelError> {
    if out.contains_key(&rel) {
        return Err(shape(format!("备份路径重复：{rel}")));
    }
    out.insert(rel, path);
    if out.len() > MAX_BACKUP_BLOBS {
        return Err(KernelError::coded(
            "backup.too-large",
            format!("备份文件数量超过上限 {MAX_BACKUP_BLOBS}"),
        ));
    }
    Ok(())
}

fn collect_blob_files(
    data_dir: &Path,
    out: &mut BTreeMap<String, PathBuf>,
    domains: &[Arc<dyn BackupDomain>],
) -> Result<(), KernelError> {
    fn walk(dir: &Path, rel: &str, out: &mut BTreeMap<String, PathBuf>) -> Result<(), KernelError> {
        if !dir.exists() {
            return Ok(());
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                return Err(shape("备份不接受符号链接"));
            }
            let name = entry
                .file_name()
                .to_str()
                .ok_or_else(|| shape("备份路径不是 UTF-8"))?
                .to_string();
            let child_rel = format!("{rel}/{name}");
            if file_type.is_dir() {
                walk(&entry.path(), &child_rel, out)?;
            } else if file_type.is_file() {
                validate_backup_path(&child_rel, KIND_BLOB, &[])?;
                add_blob_file(out, child_rel, entry.path())?;
            }
        }
        Ok(())
    }
    walk(&data_dir.join("vault"), "vault", out)?;
    collect_domain_files(data_dir, out, domains)?;
    let sync_state = data_dir.join(PATH_SYNC_STATE);
    match fs::symlink_metadata(&sync_state) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(shape("备份不接受符号链接"));
        }
        Ok(meta) if meta.file_type().is_file() => {
            validate_backup_path(PATH_SYNC_STATE, KIND_BLOB, domains)?;
            add_blob_file(out, PATH_SYNC_STATE.to_string(), sync_state)?;
        }
        Ok(_) => return Err(shape("同步状态备份路径不是普通文件")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn validate_sync_state_bytes(bytes: &[u8]) -> Result<(), KernelError> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| KernelError::coded("backup.closure", "同步状态文件不是合法 JSON"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| KernelError::coded("backup.closure", "同步状态文件形状非法"))?;
    let format_ok = obj.get("format").and_then(Value::as_str) == Some("hivepost-sync-state");
    let schema_ok = obj.get("schema").and_then(Value::as_u64) == Some(1);
    let nonce_ok = obj
        .get("nonce")
        .and_then(Value::as_str)
        .map(|v| v.len() == 24 && is_lower_hex(v))
        .unwrap_or(false);
    let ciphertext_ok = obj
        .get("ciphertext")
        .and_then(Value::as_str)
        .map(|v| !v.is_empty() && v.len() % 2 == 0 && is_lower_hex(v))
        .unwrap_or(false);
    if !(format_ok && schema_ok && nonce_ok && ciphertext_ok) {
        return Err(KernelError::coded(
            "backup.closure",
            "同步状态文件形状或版本不受支持",
        ));
    }
    Ok(())
}

fn facts_snapshot_bytes(facts: &[Fact]) -> Result<Vec<u8>, KernelError> {
    let mut bytes = Vec::new();
    for fact in facts {
        let line = serde_json::to_string(fact)?;
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\n');
    }
    Ok(bytes)
}

fn validate_facts_snapshot(bytes: &[u8]) -> Result<(Vec<Fact>, u64), KernelError> {
    let raw = std::str::from_utf8(bytes).map_err(|_| verify("facts 快照不是合法 UTF-8"))?;
    let mut facts: Vec<Fact> = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let fact: Fact = serde_json::from_str(line)
            .map_err(|_| verify(format!("facts 快照第 {} 行不是合法事实", idx + 1)))?;
        let expected_seq = facts.len() as u64 + 1;
        if fact.seq != expected_seq {
            return Err(verify("facts 快照 seq 不连续"));
        }
        let expected_prev = facts
            .last()
            .map(|item: &Fact| item.hash.as_str())
            .unwrap_or(GENESIS_HASH);
        if fact.prev != expected_prev {
            return Err(verify("facts 快照 prev 断链"));
        }
        let expected_hash = compute_fact_hash(
            fact.seq,
            &fact.id,
            &fact.kind,
            fact.time_ms,
            &fact.actor,
            &fact.prev,
            &fact.payload,
        );
        if fact.hash != expected_hash {
            return Err(verify("facts 快照 hash 不匹配（被改动）"));
        }
        facts.push(fact);
    }
    let max_seq = facts.last().map(|item| item.seq).unwrap_or(0);
    Ok((facts, max_seq))
}

fn push_backup_entry(
    buf: &mut Vec<u8>,
    entries: &mut Vec<BackupEntry>,
    kind: &str,
    path: &str,
    payload: &[u8],
) -> Result<(), KernelError> {
    let digest = sha256_hex(payload);
    let header = json!({
        "kind": kind,
        "path": path,
        "size": payload.len(),
        "sha256": digest,
    });
    push_framed_record(buf, &header, payload)?;
    entries.push(BackupEntry {
        kind: kind.to_string(),
        path: path.to_string(),
        size: payload.len() as u64,
        sha256: digest,
    });
    Ok(())
}

/// 导出整柜内核真源备份：只读、不追加事实、不改数据目录；返回 HPEXP001 容器字节。
pub fn export_backup(
    data_dir: &Path,
    facts: &[Fact],
    vmk: &[u8; 32],
    now_ms: u64,
) -> Result<BackupExport, KernelError> {
    export_backup_with_domains(data_dir, facts, vmk, now_ms, &[])
}

/// 同 `export_backup`，但按注入的产品域扩展收集域文件并校验闭包。
pub fn export_backup_with_domains(
    data_dir: &Path,
    facts: &[Fact],
    vmk: &[u8; 32],
    now_ms: u64,
    domains: &[Arc<dyn BackupDomain>],
) -> Result<BackupExport, KernelError> {
    let vault_path = data_dir.join(PATH_VAULT);
    let escrow_path = data_dir.join(PATH_ESCROW);
    if !vault_path.is_file() || !escrow_path.is_file() {
        return Err(KernelError::NotAllowed("先初始化保险柜，再导出备份".into()));
    }
    let vault_raw = fs::read(&vault_path)?;
    let escrow_raw = fs::read(&escrow_path)?;
    // 解析确认信封形状合法（这些文件只含密文/参数，不含明文秘密）。
    let _vault: VaultFile =
        serde_json::from_slice(&vault_raw).map_err(|_| shape("vault.json 不是合法保险柜信封"))?;
    let escrow: CloudEscrowBundle =
        serde_json::from_slice(&escrow_raw).map_err(|_| shape("escrow.json 不是合法托管包"))?;
    vault::validate_escrow(&escrow).map_err(|_| shape("escrow.json 校验失败"))?;

    let facts_bytes = facts_snapshot_bytes(facts)?;
    let facts_key = derive_key(vmk, b"hivepost/backup-facts-v1")?;
    let blob_key = derive_key(vmk, b"hivepost/backup-blob-v1")?;
    let mac_key = derive_key(vmk, b"hivepost/backup-mac/v1")?;
    let facts_payload = seal_payload(&facts_key, &facts_bytes)?;

    let mut blob_files = BTreeMap::new();
    collect_blob_files(data_dir, &mut blob_files, domains)?;
    let mut missing_closure: Vec<String> = Vec::new();
    for domain in domains {
        let required_paths = domain.required_closure_paths(facts)?;
        for rel in required_paths {
            if !blob_files.contains_key(&rel) && !missing_closure.contains(&rel) {
                missing_closure.push(rel);
            }
        }
    }
    if !missing_closure.is_empty() {
        return Err(KernelError::coded(
            "backup.closure",
            format!(
                "备份闭包不完整，拒绝导出：缺少 {}",
                missing_closure.join(", ")
            ),
        ));
    }
    validate_domain_export(facts, &blob_files, vmk, domains)?;
    let mut blob_entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(blob_files.len());
    let mut total_bytes = vault_raw.len() + escrow_raw.len() + facts_payload.len();
    if total_bytes > MAX_BACKUP_TOTAL_BYTES {
        return Err(KernelError::coded("backup.too-large", "备份总大小超过上限"));
    }
    for (rel, path) in blob_files {
        let plain = fs::read(&path)?;
        if plain.len() > MAX_BACKUP_BLOB_BYTES {
            return Err(KernelError::coded(
                "backup.too-large",
                format!("备份文件超过大小上限：{rel}"),
            ));
        }
        total_bytes = total_bytes
            .checked_add(plain.len() + 28)
            .ok_or_else(|| shape("备份大小溢出"))?;
        if total_bytes > MAX_BACKUP_TOTAL_BYTES {
            return Err(KernelError::coded("backup.too-large", "备份总大小超过上限"));
        }
        let sealed = seal_payload(&blob_key, &plain)?;
        blob_entries.push((rel, sealed));
    }

    let mut buf = Vec::new();
    buf.extend_from_slice(HPEXP_MAGIC);
    let mut entries: Vec<BackupEntry> = Vec::new();
    push_backup_entry(
        &mut buf,
        &mut entries,
        KIND_ENVELOPE,
        PATH_VAULT,
        &vault_raw,
    )?;
    push_backup_entry(
        &mut buf,
        &mut entries,
        KIND_ENVELOPE,
        PATH_ESCROW,
        &escrow_raw,
    )?;
    push_backup_entry(
        &mut buf,
        &mut entries,
        KIND_FACTS,
        PATH_FACTS,
        &facts_payload,
    )?;
    for (rel, sealed) in &blob_entries {
        push_backup_entry(&mut buf, &mut entries, KIND_BLOB, rel, sealed)?;
    }
    let manifest = BackupManifest {
        format: BACKUP_FORMAT.to_string(),
        format_version: BACKUP_FORMAT_VERSION,
        created_at_ms: now_ms,
        vault_seq: facts.last().map(|fact| fact.seq).unwrap_or(0),
        entries: entries.clone(),
        closure: closure_id_for(domains),
    };
    let manifest_payload = serde_json::to_vec(&manifest)?;
    let mac = hmac_sha256(&mac_key, &manifest_payload);
    let manifest_header = json!({
        "kind": "manifest",
        "size": manifest_payload.len(),
        "mac": hex::encode(mac),
    });
    push_framed_record(&mut buf, &manifest_header, &manifest_payload)?;

    let entry_views: Vec<BackupEntryView> = entries.iter().map(BackupEntryView::from).collect();
    Ok(BackupExport {
        format: BACKUP_FORMAT.to_string(),
        format_version: BACKUP_FORMAT_VERSION,
        created_at_ms: manifest.created_at_ms,
        vault_seq: manifest.vault_seq,
        entries: entry_views,
        bytes: buf,
    })
}

fn unlock_vmk(
    vault: &VaultFile,
    escrow: &CloudEscrowBundle,
    inputs: &BackupUnlockInputs<'_>,
) -> Result<([u8; 32], &'static str), KernelError> {
    if let Some(password) = inputs.password {
        match vault::unlock_by_password(vault, password) {
            Ok(vmk) => return Ok((vmk, "password")),
            Err(err) => {
                let has_recovery = inputs.recovery_code.is_some()
                    || inputs.keeper_code.is_some()
                    || inputs.host_cloud_key.is_some();
                if !has_recovery {
                    return Err(err);
                }
            }
        }
    }
    let has_recovery = inputs.recovery_code.is_some()
        || inputs.keeper_code.is_some()
        || inputs.host_cloud_key.is_some();
    if !has_recovery {
        return Err(KernelError::coded(
            "backup.unlock-required",
            "恢复备份需要口令或恢复码/保管人码",
        ));
    }
    let host_key = inputs.host_cloud_key;
    let unlocked = vault::recover_vault(
        escrow,
        host_key.as_ref(),
        &RecoveryInputs {
            password: inputs.password,
            recovery_code: inputs.recovery_code,
            keeper_code: inputs.keeper_code,
        },
    )?;
    Ok((unlocked.vmk, "recovery"))
}

fn write_file_atomic_raw(path: &Path, bytes: &[u8]) -> Result<(), KernelError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", hex::encode(random_bytes::<6>())));
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            let mut file = fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// 从文件读取 HPEXP001 备份包：先查长度上限，再整文件读入；错误统一映射 `backup.io` / `backup.too-large`。
pub fn read_backup_file_checked(path: &Path) -> Result<Vec<u8>, KernelError> {
    if path.as_os_str().is_empty() {
        return Err(KernelError::coded("backup.io", "备份文件路径为空"));
    }
    let meta = fs::metadata(path).map_err(|e| backup_io("无法读取备份文件信息", e))?;
    if !meta.is_file() {
        return Err(KernelError::coded("backup.io", "备份路径不是普通文件"));
    }
    if meta.len() > max_backup_package_bytes() as u64 {
        return Err(KernelError::coded(
            "backup.too-large",
            format!("备份文件超过上限（{} 字节）", max_backup_package_bytes()),
        ));
    }
    fs::read(path).map_err(|e| backup_io("读取备份文件失败", e))
}

/// 无 VMK 结构预检：magic/帧/manifest/路径/摘要/上限（不验 MAC、不解密）。
pub fn inspect_backup_package(package: &[u8]) -> Result<BackupFileSummary, KernelError> {
    inspect_backup_package_with_domains(package, &[])
}

/// 同 `inspect_backup_package`，但按注入的产品域扩展校验域路径与闭包口径。
pub fn inspect_backup_package_with_domains(
    package: &[u8],
    domains: &[Arc<dyn BackupDomain>],
) -> Result<BackupFileSummary, KernelError> {
    if package.len() > max_backup_package_bytes() {
        return Err(KernelError::coded(
            "backup.too-large",
            format!("备份文件超过上限（{} 字节）", max_backup_package_bytes()),
        ));
    }
    let parsed = validate_shape(package, true, domains)?;
    let mut envelope_count = 0usize;
    let mut blob_count = 0usize;
    let mut has_state_device = false;
    let mut has_sync_state = false;
    for item in &parsed.entries {
        match item.entry.kind.as_str() {
            KIND_ENVELOPE => envelope_count += 1,
            KIND_BLOB => {
                blob_count += 1;
                if item.entry.path == "device.json" || item.entry.path.ends_with("/device.json") {
                    has_state_device = true;
                }
                if item.entry.path == PATH_SYNC_STATE {
                    has_sync_state = true;
                }
            }
            _ => {}
        }
    }
    Ok(BackupFileSummary {
        format: parsed.manifest.format.clone(),
        format_version: parsed.manifest.format_version,
        closure: parsed.manifest.closure.clone(),
        created_at_ms: parsed.manifest.created_at_ms,
        vault_seq: parsed.manifest.vault_seq,
        bytes: package.len(),
        sha256: sha256_hex(package),
        entry_count: parsed.entries.len(),
        envelope_count,
        blob_count,
        has_state_device,
        has_sync_state,
    })
}

pub fn inspect_backup_file(path: &Path) -> Result<BackupFileSummary, KernelError> {
    inspect_backup_file_with_domains(path, &[])
}

pub fn inspect_backup_file_with_domains(
    path: &Path,
    domains: &[Arc<dyn BackupDomain>],
) -> Result<BackupFileSummary, KernelError> {
    let package = read_backup_file_checked(path)?;
    inspect_backup_package_with_domains(&package, domains)
}

/// 原子写入备份包：同级临时文件 + sync_all + 改名；Unix 0600；不留下半截目标文件。
pub fn write_backup_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), KernelError> {
    if path.as_os_str().is_empty() {
        return Err(KernelError::coded("backup.io", "保存路径为空"));
    }
    if bytes.len() > max_backup_package_bytes() {
        return Err(KernelError::coded(
            "backup.too-large",
            format!("备份文件超过上限（{} 字节）", max_backup_package_bytes()),
        ));
    }
    if path.is_dir() {
        return Err(KernelError::coded(
            "backup.io",
            "保存路径是目录，不能写入备份文件",
        ));
    }
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    if !parent.is_dir() {
        return Err(KernelError::coded("backup.io", "保存目录不存在"));
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| KernelError::coded("backup.io", "保存文件名非法"))?;
    let tmp = parent.join(format!(
        ".{file_name}.backup-tmp-{}",
        hex::encode(random_bytes::<6>())
    ));
    let write_res = (|| -> Result<(), KernelError> {
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|e| backup_io("创建备份临时文件失败", e))?;
        file.write_all(bytes)
            .map_err(|e| backup_io("写入备份文件失败", e))?;
        file.sync_all()
            .map_err(|e| backup_io("同步备份文件失败", e))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if path.exists() {
        let old = parent.join(format!(
            ".{file_name}.backup-old-{}",
            hex::encode(random_bytes::<4>())
        ));
        fs::rename(path, &old).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            backup_io("替换旧备份文件失败", e)
        })?;
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::rename(&old, path);
            let _ = fs::remove_file(&tmp);
            return Err(backup_io("替换备份文件失败", e));
        }
        let _ = fs::remove_file(&old);
    } else {
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            backup_io("保存备份文件失败", e)
        })?;
    }
    Ok(())
}

/// 从 HPEXP001 备份恢复到空目录：先全量验结构/解锁 VMK/验 MAC/解密验摘要/验证事实链，
/// 写入同级暂存目录后再原子改名为目标目录；任一步失败目标目录保持未污染。
pub fn restore_backup(
    package: &[u8],
    target_dir: &Path,
    inputs: &BackupUnlockInputs<'_>,
) -> Result<BackupRestore, KernelError> {
    restore_backup_with_domains(package, target_dir, inputs, &[])
}

pub fn restore_backup_with_domains(
    package: &[u8],
    target_dir: &Path,
    inputs: &BackupUnlockInputs<'_>,
    domains: &[Arc<dyn BackupDomain>],
) -> Result<BackupRestore, KernelError> {
    restore_backup_with_vmk(package, target_dir, inputs, domains)
        .map(|(restore, _, _, _, _)| restore)
}

/// 同 `restore_backup`，但向同 crate 的宿主恢复编排返回已解出的 VMK、闭包口径、条目数与
/// 解锁方式（`password` 口令单解 / `recovery` 经 escrow 阈值路径；VMK 仅进程内存使用，不序列化）。
pub(crate) fn restore_backup_with_vmk(
    package: &[u8],
    target_dir: &Path,
    inputs: &BackupUnlockInputs<'_>,
    domains: &[Arc<dyn BackupDomain>],
) -> Result<(BackupRestore, [u8; 32], Option<String>, usize, &'static str), KernelError> {
    if let Ok(meta) = fs::metadata(target_dir) {
        if !meta.is_dir() {
            return Err(KernelError::coded(
                "backup.target-not-empty",
                "恢复目标必须是空目录或尚未存在的路径",
            ));
        }
        if fs::read_dir(target_dir)?.next().is_some() {
            return Err(KernelError::coded(
                "backup.target-not-empty",
                "恢复目标目录不是空目录",
            ));
        }
    }
    let parsed = validate_shape(package, true, domains)?;
    let vault_json = parsed
        .find(KIND_ENVELOPE, PATH_VAULT)
        .ok_or_else(|| shape("备份缺少 vault.json"))?;
    let escrow_json = parsed
        .find(KIND_ENVELOPE, PATH_ESCROW)
        .ok_or_else(|| shape("备份缺少 escrow.json"))?;
    let facts_payload = parsed
        .find(KIND_FACTS, PATH_FACTS)
        .ok_or_else(|| shape("备份缺少 facts 记录"))?;
    let vault: VaultFile =
        serde_json::from_slice(vault_json).map_err(|_| shape("备份中的 vault.json 非法"))?;
    let escrow: CloudEscrowBundle =
        serde_json::from_slice(escrow_json).map_err(|_| shape("备份中的 escrow.json 非法"))?;
    vault::validate_escrow(&escrow).map_err(|_| shape("备份中的 escrow.json 校验失败"))?;

    let (vmk, unlock_method) = unlock_vmk(&vault, &escrow, inputs)?;
    let mac_key = derive_key(&vmk, b"hivepost/backup-mac/v1")?;
    let expected_mac = hmac_sha256(&mac_key, parsed.manifest_payload);
    let provided_mac =
        hex::decode(&parsed.mac_hex).map_err(|_| verify("备份 manifest MAC 非法"))?;
    if !constant_time_eq(&expected_mac, &provided_mac) {
        return Err(verify(
            "备份 manifest MAC 校验失败（口令/恢复码错误或包被改动）",
        ));
    }

    let facts_key = derive_key(&vmk, b"hivepost/backup-facts-v1")?;
    let blob_key = derive_key(&vmk, b"hivepost/backup-blob-v1")?;
    let facts_bytes = open_payload(&facts_key, facts_payload)?;
    let (facts, max_seq) = validate_facts_snapshot(&facts_bytes)?;
    let fact_count = facts.len();
    if max_seq != parsed.manifest.vault_seq {
        return Err(verify("备份 vaultSeq 与事实快照不一致"));
    }
    let mut blob_entries_by_path: BTreeMap<&str, &[u8]> = BTreeMap::new();
    for item in &parsed.entries {
        if item.entry.kind == KIND_BLOB {
            blob_entries_by_path.insert(item.entry.path.as_str(), item.payload);
        }
    }
    let enforce_closure = parsed.manifest.closure.is_some();
    let mut missing: Vec<String> = Vec::new();
    for domain in domains {
        let required = domain.required_closure_paths(&facts)?;
        for rel in required {
            if !blob_entries_by_path.contains_key(rel.as_str()) && !missing.contains(&rel) {
                missing.push(rel);
            }
        }
    }
    if !missing.is_empty() {
        return Err(KernelError::coded(
            "backup.closure",
            format!("备份缺少闭包条目：{}", missing.join(", ")),
        ));
    }
    if enforce_closure {
        if let Some(sync_payload) = blob_entries_by_path.get(PATH_SYNC_STATE) {
            let sync_plain = open_payload(&blob_key, sync_payload)?;
            validate_sync_state_bytes(&sync_plain)?;
        }
    }
    for item in &parsed.entries {
        if item.entry.kind != KIND_BLOB {
            continue;
        }
        for domain in domains {
            if !domain.owns_path(&item.entry.path) {
                continue;
            }
            let plain = open_payload(&blob_key, item.payload)?;
            if plain.len() > MAX_BACKUP_BLOB_BYTES {
                return Err(KernelError::coded(
                    "backup.too-large",
                    "域状态文件解出后超过大小上限",
                ));
            }
            domain.validate_restored_blob(
                &item.entry.path,
                &plain,
                &facts,
                &vmk,
                enforce_closure,
            )?;
        }
    }

    let mut files: Vec<(String, Vec<u8>)> = vec![
        (PATH_VAULT.to_string(), vault_json.to_vec()),
        (PATH_ESCROW.to_string(), escrow_json.to_vec()),
        (PATH_FACTS.to_string(), facts_bytes),
    ];
    for item in &parsed.entries {
        if item.entry.kind != KIND_BLOB {
            continue;
        }
        validate_backup_path(&item.entry.path, KIND_BLOB, domains)?;
        let plain = open_payload(&blob_key, item.payload)?;
        if plain.len() > MAX_BACKUP_BLOB_BYTES {
            return Err(KernelError::coded(
                "backup.too-large",
                "备份文件解出后超过大小上限",
            ));
        }
        files.push((item.entry.path.clone(), plain));
    }

    let parent = target_dir.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let target_name = target_dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| shape("恢复目标目录名非法"))?
        .to_string();
    let staging = parent.join(format!(
        ".{target_name}.restore-{}",
        hex::encode(random_bytes::<8>())
    ));
    if staging.exists() {
        return Err(KernelError::Conflict("恢复暂存目录已存在".into()));
    }
    fs::create_dir_all(&staging)?;
    let write_all = (|| -> Result<(), KernelError> {
        for (rel, bytes) in &files {
            let path = staging.join(validate_backup_path(
                rel,
                if rel == PATH_VAULT || rel == PATH_ESCROW {
                    KIND_ENVELOPE
                } else if rel == PATH_FACTS {
                    KIND_FACTS
                } else {
                    KIND_BLOB
                },
                domains,
            )?);
            write_file_atomic_raw(&path, bytes)?;
        }
        Ok(())
    })();
    if let Err(e) = write_all {
        let _ = fs::remove_dir_all(&staging);
        return Err(e);
    }

    let commit = (|| -> Result<(), KernelError> {
        if target_dir.exists() {
            fs::remove_dir(target_dir)?;
        }
        fs::rename(&staging, target_dir)?;
        Ok(())
    })();
    if let Err(e) = commit {
        let _ = fs::remove_dir_all(&staging);
        return Err(e);
    }

    let mut restored_files: Vec<String> = files.into_iter().map(|(rel, _)| rel).collect();
    restored_files.sort();
    Ok((
        BackupRestore {
            format: BACKUP_FORMAT.to_string(),
            vault_seq: parsed.manifest.vault_seq,
            fact_count,
            restored_files,
            bytes: package.len(),
        },
        vmk,
        parsed.manifest.closure.clone(),
        parsed.entries.len(),
        unlock_method,
    ))
}

// ───────────── 服务器密文备份仓 ─────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredBackup {
    pub backup_id: String,
    pub format: String,
    pub created_at_ms: u64,
    pub vault_seq: u64,
    pub bytes: usize,
    pub sha256: String,
}

/// 只存密文的备份仓：不持有 VMK、不解析明文；按内容摘要幂等落盘，跨进程锁串行化写入。
pub struct BackupStore {
    root: PathBuf,
    domains: Vec<Arc<dyn BackupDomain>>,
}

impl BackupStore {
    pub fn open(root: PathBuf) -> Result<Self, KernelError> {
        Self::open_with_domains(root, Vec::new())
    }

    pub fn open_with_domains(
        root: PathBuf,
        domains: Vec<Arc<dyn BackupDomain>>,
    ) -> Result<Self, KernelError> {
        fs::create_dir_all(root.join("objects"))?;
        Ok(Self { root, domains })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn put(&self, package: &[u8]) -> Result<StoredBackup, KernelError> {
        let parsed = validate_shape(package, true, &self.domains)?;
        let format = parsed.manifest.format.clone();
        let created_at_ms = parsed.manifest.created_at_ms;
        let vault_seq = parsed.manifest.vault_seq;
        drop(parsed);
        let digest = sha256_hex(package);
        let objects = self.root.join("objects");
        fs::create_dir_all(&objects)?;
        let lock_path = self.root.join("store.lock");
        let lock_file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        lock_file.lock()?;
        let dest = objects.join(format!("{digest}.hpbak"));
        if dest.exists() {
            let existing = fs::read(&dest)?;
            if sha256_hex(&existing) != digest {
                return Err(verify("备份仓对象与内容摘要不一致"));
            }
        } else {
            let tmp = objects.join(format!(
                ".{digest}.tmp-{}",
                hex::encode(random_bytes::<6>())
            ));
            let write_res = (|| -> Result<(), KernelError> {
                let mut file = fs::OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&tmp)?;
                file.write_all(package)?;
                file.sync_all()?;
                fs::rename(&tmp, &dest)?;
                Ok(())
            })();
            if let Err(e) = write_res {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        }
        drop(lock_file);
        Ok(StoredBackup {
            backup_id: digest.clone(),
            format,
            created_at_ms,
            vault_seq,
            bytes: package.len(),
            sha256: digest,
        })
    }

    pub fn list(&self) -> Result<Vec<StoredBackup>, KernelError> {
        let objects = self.root.join("objects");
        if !objects.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&objects)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let Some(id) = name.strip_suffix(".hpbak") else {
                continue;
            };
            if id.len() != 64
                || !id
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            {
                continue;
            }
            let bytes = fs::read(entry.path())?;
            if sha256_hex(&bytes) != id {
                return Err(verify("备份仓对象与内容摘要不一致"));
            }
            let parsed = validate_shape(&bytes, true, &self.domains)?;
            out.push(StoredBackup {
                backup_id: id.to_string(),
                format: parsed.manifest.format.clone(),
                created_at_ms: parsed.manifest.created_at_ms,
                vault_seq: parsed.manifest.vault_seq,
                bytes: bytes.len(),
                sha256: id.to_string(),
            });
        }
        out.sort_by(|a, b| a.backup_id.cmp(&b.backup_id));
        Ok(out)
    }

    pub fn get(&self, backup_id: &str) -> Result<Vec<u8>, KernelError> {
        if backup_id.len() != 64
            || !backup_id
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return Err(shape("备份 id 非法"));
        }
        let path = self.root.join("objects").join(format!("{backup_id}.hpbak"));
        if !path.is_file() {
            return Err(KernelError::coded(
                "backup.not-found",
                format!("备份仓里找不到：{backup_id}"),
            ));
        }
        let bytes = fs::read(&path)?;
        if sha256_hex(&bytes) != backup_id {
            return Err(verify("备份仓对象与内容摘要不一致"));
        }
        Ok(bytes)
    }

    pub fn delete(&self, backup_id: &str, by: &str) -> Result<bool, KernelError> {
        let _ = crate::action::clean_text(by, "by", 64)?;
        if backup_id.len() != 64
            || !backup_id
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return Err(shape("备份 id 非法"));
        }
        let lock_path = self.root.join("store.lock");
        let lock_file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        lock_file.lock()?;
        let path = self.root.join("objects").join(format!("{backup_id}.hpbak"));
        let removed = match fs::remove_file(&path) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        drop(lock_file);
        Ok(removed)
    }
}
