//! 控制台「备份」数据面：列出站点备份目录、打包下载（stored zip）、导入备份 zip、恢复计划。
//!
//! 备份由 `platform::backup::create_backup` 生成（加密备份目录：`manifest.json`、`kernel.hpbak`、
//! `platform.enc` 等）。这里只负责：
//! - 站点备份目录定位（`<site>/backups/`；环境变量模式回退到 `<data_dir>/backups/`）；
//! - 备份目录清单（名称、创建时间、体积、文件数，仅含合法 manifest 的目录）；
//! - 名称校验与把备份目录打成单文件 zip（stored，无压缩；文件名固定时间戳，便于复现）；
//! - 导入备份 zip（安全解包：拒绝绝对路径/`..`/反斜杠/符号链接/加密条目，stored 与 deflate）；
//! - 恢复计划文件（控制台校验确认后写入，离线 `restore-site` 执行成功后清除；不含口令）。

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// 备份 zip 上传上限（未压缩上限 + 头部/压缩冗余余量）。
pub const MAX_BACKUP_UPLOAD_BYTES: u64 = MAX_BACKUP_ZIP_BYTES + 16 * 1024 * 1024;

pub const BACKUP_MANIFEST_FILE: &str = "manifest.json";
/// 单个备份打包后的上限（未压缩字节）。
pub const MAX_BACKUP_ZIP_BYTES: u64 = 256 * 1024 * 1024;
/// 单个备份最多文件数（含嵌套目录）。
pub const MAX_BACKUP_FILES: usize = 5000;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_NAME_LEN: usize = 80;

/// 站点备份目录：站点模式为 `<site>/backups`；无法判定站点根时回退 `<data_dir>/backups`。
pub fn backups_dir(data_dir: &Path) -> PathBuf {
    match site_root_from_data_dir(data_dir) {
        Some(root) => root.join("backups"),
        None => data_dir.join("backups"),
    }
}

/// `data_dir` 位于 `<site>/data` 时返回站点根 `<site>`。
pub fn site_root_from_data_dir(data_dir: &Path) -> Option<PathBuf> {
    if data_dir.file_name().and_then(|name| name.to_str()) != Some("data") {
        return None;
    }
    data_dir.parent().map(Path::to_path_buf)
}

/// 恢复前安全备份目录名前缀（`restore-site` 在覆盖前自动创建）；默认受保护。
pub const PRE_RESTORE_PREFIX: &str = "pre-restore-";
/// 定时备份目录名前缀；由定时任务自己的 retention 管理。
pub const SCHEDULED_PREFIX: &str = "scheduled-";

/// 是否为恢复前安全备份（`pre-restore-*`）。
pub fn is_pre_restore_backup(name: &str) -> bool {
    name.starts_with(PRE_RESTORE_PREFIX)
}

/// 是否为定时备份（`scheduled-*`）。
pub fn is_scheduled_backup(name: &str) -> bool {
    name.starts_with(SCHEDULED_PREFIX)
}

/// 备份目录名是否安全（单段路径：字母数字与 `.` `_` `-`，不以 `.` 开头）。
pub fn is_valid_backup_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Unix 毫秒时间戳（备份目录/恢复计划命名用）。
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// 生成新的备份目录名（Unix 毫秒时间戳；调用方应确保目录不存在）。
pub fn new_backup_name() -> String {
    format!("backup-{}", now_unix_ms())
}

/// 生成上传导入的备份目录名（`uploaded-<毫秒>`；调用方应确保目录不存在）。
pub fn new_upload_name() -> String {
    format!("uploaded-{}", now_unix_ms())
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupEntry {
    pub name: String,
    pub created_at_ms: u64,
    pub size_bytes: u64,
    pub files: usize,
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf, u64)>) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    let mut children: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    children.sort();
    for path in children {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return false;
        };
        if meta.file_type().is_dir() {
            if !collect_files(root, &path, out) {
                return false;
            }
        } else if meta.file_type().is_file() {
            let rel = match path.strip_prefix(root) {
                Ok(rel) => rel.to_string_lossy().replace('\\', "/"),
                Err(_) => return false,
            };
            out.push((rel, path, meta.len()));
        } else {
            // 符号链接/设备文件不进备份包。
            continue;
        }
    }
    true
}

fn read_manifest_created_at(dir: &Path) -> Option<(u64, u64, usize)> {
    let manifest_path = dir.join(BACKUP_MANIFEST_FILE);
    let meta = fs::metadata(&manifest_path).ok()?;
    if !meta.is_file() || meta.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    let raw = fs::read_to_string(&manifest_path).ok()?;
    let value: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let format = value.get("format").and_then(|v| v.as_str()).unwrap_or("");
    if !format.starts_with("hivepost-server-backup") {
        return None;
    }
    let created_at_ms = value
        .get("createdAtMs")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let mut files = Vec::new();
    if !collect_files(dir, dir, &mut files) {
        return None;
    }
    let total: u64 = files.iter().map(|(_, _, size)| *size).sum();
    Some((created_at_ms, total, files.len()))
}

/// 列出合法备份（按创建时间倒序，最多 50 条）。
pub fn list_backups(data_dir: &Path, limit: usize) -> Vec<BackupEntry> {
    let dir = backups_dir(data_dir);
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out: Vec<BackupEntry> = Vec::new();
    for entry in entries.filter_map(|e| e.ok()) {
        let name = entry.file_name().to_string_lossy().to_string();
        if !is_valid_backup_name(&name) || !entry.path().is_dir() {
            continue;
        }
        let Some((created_at_ms, size_bytes, files)) = read_manifest_created_at(&entry.path())
        else {
            continue;
        };
        out.push(BackupEntry {
            name,
            created_at_ms,
            size_bytes,
            files,
        });
    }
    out.sort_by(|a, b| {
        b.created_at_ms
            .cmp(&a.created_at_ms)
            .then_with(|| a.name.cmp(&b.name))
    });
    out.truncate(limit.max(1));
    out
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut value = i as u32;
        for _ in 0..8 {
            value = if value & 1 == 1 {
                0xEDB8_8320 ^ (value >> 1)
            } else {
                value >> 1
            };
        }
        *slot = value;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for byte in bytes {
        crc = table[((crc ^ u32::from(*byte)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

/// 把备份目录打成 stored zip（仅普通文件，相对路径排序；上限见常量）。
pub fn zip_backup_dir(dir: &Path) -> Result<Vec<u8>, &'static str> {
    let mut files: Vec<(String, PathBuf, u64)> = Vec::new();
    if !collect_files(dir, dir, &mut files) {
        return Err("console.backup-zip");
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    if files.len() > MAX_BACKUP_FILES {
        return Err("console.backup-too-large");
    }
    let total: u64 = files.iter().map(|(_, _, size)| *size).sum();
    if total > MAX_BACKUP_ZIP_BYTES {
        return Err("console.backup-too-large");
    }
    if files.is_empty() {
        return Err("console.backup-empty");
    }
    // 固定 DOS 时间 2025-01-01 00:00:00，保证同一备份下载字节稳定。
    const DOS_DATE: u16 = ((2025 - 1980) << 9) | (1 << 5) | 1;
    const DOS_TIME: u16 = 0;
    const FLAG_UTF8: u16 = 0x0800;
    let mut out: Vec<u8> = Vec::with_capacity(total as usize + files.len() * 96 + 22);
    let mut central: Vec<u8> = Vec::new();
    for (name, path, size) in &files {
        let data = fs::read(path).map_err(|_| "console.backup-zip")?;
        if data.len() as u64 != *size {
            return Err("console.backup-zip");
        }
        let name_bytes = name.as_bytes();
        if name_bytes.len() > u16::MAX as usize {
            return Err("console.backup-zip");
        }
        let offset = u32::try_from(out.len()).map_err(|_| "console.backup-too-large")?;
        let size32 = u32::try_from(data.len()).map_err(|_| "console.backup-too-large")?;
        let crc = crc32_ieee(&data);
        // 本地文件头（stored）
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&FLAG_UTF8.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&DOS_TIME.to_le_bytes());
        out.extend_from_slice(&DOS_DATE.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size32.to_le_bytes());
        out.extend_from_slice(&size32.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&data);
        // 中央目录头
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&FLAG_UTF8.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&DOS_TIME.to_le_bytes());
        central.extend_from_slice(&DOS_DATE.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size32.to_le_bytes());
        central.extend_from_slice(&size32.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0u8; 8]); // extra/comment/disk/attrs
        central.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let cd_offset = u32::try_from(out.len()).map_err(|_| "console.backup-too-large")?;
    let cd_size = u32::try_from(central.len()).map_err(|_| "console.backup-too-large")?;
    let count = u16::try_from(files.len()).map_err(|_| "console.backup-too-large")?;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok(out)
}

/// 备份目录的清单条目（合法备份目录才返回）。
pub fn backup_entry_for_dir(dir: &Path, name: &str) -> Option<BackupEntry> {
    let (created_at_ms, size_bytes, files) = read_manifest_created_at(dir)?;
    Some(BackupEntry {
        name: name.to_string(),
        created_at_ms,
        size_bytes,
        files,
    })
}

/// 删除 backups 根目录下的一个合法备份目录（直系子目录且含合法 `manifest.json`）。
/// 拒绝名称穿越、位于根外的符号链接目标与非备份目录；不存在返回 `not-found`。
pub fn remove_backup_dir(backups_root: &Path, name: &str) -> Result<(), &'static str> {
    if !is_valid_backup_name(name) {
        return Err("invalid-name");
    }
    let canonical_root = fs::canonicalize(backups_root).map_err(|_| "not-found")?;
    let canonical_dir = fs::canonicalize(backups_root.join(name)).map_err(|_| "not-found")?;
    if canonical_dir.parent() != Some(canonical_root.as_path()) {
        return Err("outside-root");
    }
    if !canonical_dir.is_dir() || !canonical_dir.join(BACKUP_MANIFEST_FILE).is_file() {
        return Err("not-found");
    }
    fs::remove_dir_all(&canonical_dir).map_err(|_| "io")?;
    Ok(())
}

fn le_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let slice = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn le_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// 校验 zip 条目相对路径：只允许相对普通路径（`/` 分隔，无绝对路径、盘符、`..`、空段、
/// 反斜杠、控制字符与过长路径）。
fn safe_zip_entry_path(name: &str) -> Option<String> {
    if name.is_empty() || name.len() > 1024 || name.starts_with('/') || name.contains('\\') {
        return None;
    }
    if name.chars().any(char::is_control) {
        return None;
    }
    let trimmed = name.strip_suffix('/').unwrap_or(name);
    if trimmed.is_empty() {
        return None;
    }
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." || segment.contains(':') {
            return None;
        }
    }
    Some(trimmed.to_string())
}

/// 把备份 zip 安全解包到 `dest_dir`（仅普通文件与目录；支持 stored 与 deflate；拒绝绝对路径、
/// `..`、反斜杠、符号链接、加密条目与 zip64；文件数与解包总量上限同下载打包）。
/// `dest_dir` 必须不存在；成功后校验 `manifest.json` 为 HivePost 服务器备份，失败时清理 `dest_dir`。
pub fn extract_backup_zip(zip: &[u8], dest_dir: &Path) -> Result<(), &'static str> {
    if dest_dir.exists() {
        return Err("console.backup-target-exists");
    }
    let result = extract_backup_zip_inner(zip, dest_dir);
    if result.is_err() {
        let _ = fs::remove_dir_all(dest_dir);
    }
    result
}

fn extract_backup_zip_inner(zip: &[u8], dest_dir: &Path) -> Result<(), &'static str> {
    use std::io::Read;
    const EOCD_SIG: u32 = 0x0605_4b50;
    const CD_SIG: u32 = 0x0201_4b50;
    const LFH_SIG: u32 = 0x0403_4b50;
    if zip.len() < 22 {
        return Err("console.backup-corrupt");
    }
    // 从末尾向前找 EOCD（zip 注释最长 65535 字节）。
    let search_floor = zip.len().saturating_sub(22 + 65535);
    let mut eocd = None;
    let mut scan = zip.len() - 22;
    loop {
        if le_u32(zip, scan) == Some(EOCD_SIG)
            && scan + 22 + le_u16(zip, scan + 20).unwrap_or(0) as usize == zip.len()
        {
            eocd = Some(scan);
            break;
        }
        if scan == search_floor {
            break;
        }
        scan -= 1;
    }
    let eocd = eocd.ok_or("console.backup-corrupt")?;
    let disk_no = le_u16(zip, eocd + 4).ok_or("console.backup-corrupt")?;
    let cd_disk = le_u16(zip, eocd + 6).ok_or("console.backup-corrupt")?;
    let entries_on_disk = le_u16(zip, eocd + 8).ok_or("console.backup-corrupt")?;
    let total_entries = le_u16(zip, eocd + 10).ok_or("console.backup-corrupt")?;
    let cd_size = le_u32(zip, eocd + 12).ok_or("console.backup-corrupt")? as usize;
    let cd_offset = le_u32(zip, eocd + 16).ok_or("console.backup-corrupt")? as usize;
    if disk_no != 0 || cd_disk != 0 || entries_on_disk != total_entries {
        return Err("console.backup-corrupt");
    }
    if total_entries == u16::MAX
        || cd_size == u32::MAX as usize
        || cd_offset == u32::MAX as usize
        || total_entries as usize > MAX_BACKUP_FILES
    {
        return Err(if total_entries as usize > MAX_BACKUP_FILES {
            "console.backup-too-large"
        } else {
            "console.backup-unsupported"
        });
    }
    if total_entries == 0 {
        return Err("console.backup-corrupt");
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|end| *end <= eocd)
        .ok_or("console.backup-corrupt")?;
    fs::create_dir_all(dest_dir).map_err(|_| "console.backup-io")?;
    let mut cursor = cd_offset;
    let mut files = 0usize;
    let mut total_uncompressed = 0u64;
    for _ in 0..total_entries {
        if le_u32(zip, cursor) != Some(CD_SIG) {
            return Err("console.backup-corrupt");
        }
        let flags = le_u16(zip, cursor + 8).ok_or("console.backup-corrupt")?;
        let method = le_u16(zip, cursor + 10).ok_or("console.backup-corrupt")?;
        let crc = le_u32(zip, cursor + 16).ok_or("console.backup-corrupt")?;
        let comp_size = le_u32(zip, cursor + 20).ok_or("console.backup-corrupt")? as usize;
        let uncomp_size = le_u32(zip, cursor + 24).ok_or("console.backup-corrupt")? as u64;
        let name_len = le_u16(zip, cursor + 28).ok_or("console.backup-corrupt")? as usize;
        let extra_len = le_u16(zip, cursor + 30).ok_or("console.backup-corrupt")? as usize;
        let comment_len = le_u16(zip, cursor + 32).ok_or("console.backup-corrupt")? as usize;
        let external = le_u32(zip, cursor + 38).ok_or("console.backup-corrupt")?;
        let local_offset = le_u32(zip, cursor + 42).ok_or("console.backup-corrupt")? as usize;
        let name_start = cursor + 46;
        let name_bytes = zip
            .get(name_start..name_start + name_len)
            .ok_or("console.backup-corrupt")?;
        let name = std::str::from_utf8(name_bytes).map_err(|_| "console.backup-corrupt")?;
        cursor = name_start
            .checked_add(name_len)
            .and_then(|value| value.checked_add(extra_len))
            .and_then(|value| value.checked_add(comment_len))
            .ok_or("console.backup-corrupt")?;
        if cursor > cd_end {
            return Err("console.backup-corrupt");
        }
        // 加密条目与符号链接条目一律拒绝。
        if flags & 0x0001 != 0 || (external >> 16) & 0o170000 == 0o120000 {
            return Err("console.backup-unsupported");
        }
        let is_dir = name.ends_with('/');
        let rel = safe_zip_entry_path(name).ok_or("console.backup-corrupt")?;
        let target = dest_dir.join(&rel);
        if is_dir {
            fs::create_dir_all(&target).map_err(|_| "console.backup-io")?;
            continue;
        }
        files += 1;
        if files > MAX_BACKUP_FILES {
            return Err("console.backup-too-large");
        }
        if uncomp_size == u32::MAX as u64 || comp_size == u32::MAX as usize {
            return Err("console.backup-unsupported");
        }
        total_uncompressed = total_uncompressed
            .checked_add(uncomp_size)
            .ok_or("console.backup-too-large")?;
        if total_uncompressed > MAX_BACKUP_ZIP_BYTES {
            return Err("console.backup-too-large");
        }
        if method != 0 && method != 8 {
            return Err("console.backup-unsupported");
        }
        if le_u32(zip, local_offset) != Some(LFH_SIG) {
            return Err("console.backup-corrupt");
        }
        let lfh_name_len = le_u16(zip, local_offset + 26).ok_or("console.backup-corrupt")? as usize;
        let lfh_extra_len =
            le_u16(zip, local_offset + 28).ok_or("console.backup-corrupt")? as usize;
        let data_start = local_offset
            .checked_add(30)
            .and_then(|value| value.checked_add(lfh_name_len))
            .and_then(|value| value.checked_add(lfh_extra_len))
            .ok_or("console.backup-corrupt")?;
        let data_end = data_start
            .checked_add(comp_size)
            .ok_or("console.backup-corrupt")?;
        let data = zip
            .get(data_start..data_end)
            .ok_or("console.backup-corrupt")?;
        let bytes: Vec<u8> = if method == 0 {
            if comp_size as u64 != uncomp_size {
                return Err("console.backup-corrupt");
            }
            data.to_vec()
        } else {
            let mut decoder = flate2::read::DeflateDecoder::new(data);
            let mut out = Vec::with_capacity(uncomp_size.min(1024 * 1024) as usize);
            (&mut decoder)
                .take(uncomp_size.saturating_add(1))
                .read_to_end(&mut out)
                .map_err(|_| "console.backup-corrupt")?;
            out
        };
        if bytes.len() as u64 != uncomp_size || crc32_ieee(&bytes) != crc {
            return Err("console.backup-corrupt");
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|_| "console.backup-io")?;
        }
        fs::write(&target, &bytes).map_err(|_| "console.backup-io")?;
    }
    if cursor != cd_end {
        return Err("console.backup-corrupt");
    }
    if backup_entry_for_dir(dest_dir, "check").is_none() {
        return Err("console.backup-not-a-backup");
    }
    Ok(())
}

/// 恢复计划文件名（位于备份目录根部；`list_backups` 只收子目录，不会当备份列出）。
pub const RESTORE_PLAN_FILE: &str = ".restore-plan.json";
pub const RESTORE_PLAN_SCHEMA: u32 = 1;
/// 恢复计划建议有效期（24 小时）：超期仅提示重新校验/安排，不自动删除计划文件。
pub const RESTORE_PLAN_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// 已安排的恢复计划：控制台校验并确认后写入，离线 `restore-site` 执行成功后清除。不含口令。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RestorePlan {
    pub schema: u32,
    pub backup_name: String,
    pub backup_created_at_ms: u64,
    pub requested_by: String,
    pub requested_at_ms: u64,
    pub program_version: String,
}

pub fn restore_plan_path(data_dir: &Path) -> PathBuf {
    backups_dir(data_dir).join(RESTORE_PLAN_FILE)
}

pub fn read_restore_plan(data_dir: &Path) -> Option<RestorePlan> {
    let raw = fs::read_to_string(restore_plan_path(data_dir)).ok()?;
    let plan: RestorePlan = serde_json::from_str(&raw).ok()?;
    if plan.schema != RESTORE_PLAN_SCHEMA || !is_valid_backup_name(&plan.backup_name) {
        return None;
    }
    Some(plan)
}

pub fn write_restore_plan(data_dir: &Path, plan: &RestorePlan) -> Result<(), &'static str> {
    let dir = backups_dir(data_dir);
    fs::create_dir_all(&dir).map_err(|_| "console.restore-plan-io")?;
    let raw = serde_json::to_vec_pretty(plan).map_err(|_| "console.restore-plan-io")?;
    fs::write(restore_plan_path(data_dir), raw).map_err(|_| "console.restore-plan-io")
}

/// 清除恢复计划；返回是否确实删除了计划文件。
pub fn clear_restore_plan(data_dir: &Path) -> bool {
    fs::remove_file(restore_plan_path(data_dir)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write_backup(root: &Path, name: &str, created: u64, payload: &[u8]) {
        let dir = root.join("backups").join(name);
        fs::create_dir_all(dir.join("workspace-objects")).unwrap();
        fs::write(
            dir.join("manifest.json"),
            serde_json::json!({
                "format": "hivepost-server-backup",
                "formatVersion": 2,
                "createdAtMs": created,
            })
            .to_string(),
        )
        .unwrap();
        fs::write(dir.join("kernel.hpbak"), payload).unwrap();
        fs::write(dir.join("workspace-objects/obj.bin"), b"obj").unwrap();
    }

    #[test]
    fn backup_names_are_single_safe_segments() {
        assert!(is_valid_backup_name("backup-1798484000000"));
        assert!(is_valid_backup_name("b_1.2-3"));
        for bad in [
            "", ".", "..", ".hidden", "a/b", "a\\b", "a b", "a:b", "../x",
        ] {
            assert!(!is_valid_backup_name(bad), "应拒绝：{bad}");
        }
        assert!(is_valid_backup_name(&"a".repeat(80)));
        assert!(!is_valid_backup_name(&"a".repeat(81)));
    }

    #[test]
    fn lists_only_valid_backups_newest_first_and_ignores_junk() {
        let tmp = tempdir().unwrap();
        let data_dir = tmp.path().join("site").join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let site_root = tmp.path().join("site");
        write_backup(&site_root, "backup-100", 100, b"a");
        write_backup(&site_root, "backup-300", 300, b"bbb");
        // 非备份目录、隐藏目录、无 manifest 目录都不进入清单。
        fs::create_dir_all(site_root.join("backups/not-a-backup")).unwrap();
        fs::create_dir_all(site_root.join("backups/.tmp")).unwrap();
        fs::create_dir_all(site_root.join("backups/backup-empty")).unwrap();
        let list = list_backups(&data_dir, 50);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "backup-300");
        assert_eq!(list[0].created_at_ms, 300);
        assert_eq!(list[1].name, "backup-100");
        assert_eq!(list[1].files, 3);
        let manifest_len = fs::metadata(site_root.join("backups/backup-100/manifest.json"))
            .unwrap()
            .len();
        assert_eq!(list[1].size_bytes, manifest_len + 1 + 3);
        // 非 data/ 的 data_dir 回退到 <data_dir>/backups。
        assert!(list_backups(tmp.path(), 50).is_empty());
        assert_eq!(backups_dir(&data_dir), site_root.join("backups"));
        assert_eq!(backups_dir(tmp.path()), tmp.path().join("backups"));
    }

    #[test]
    fn zip_reads_back_stored_files_and_is_deterministic() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("site");
        let data_dir = root.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        write_backup(&root, "backup-1", 1, b"kernel-bytes");
        let dir = root.join("backups/backup-1");
        let first = zip_backup_dir(&dir).unwrap();
        let second = zip_backup_dir(&dir).unwrap();
        assert_eq!(first, second, "同一备份目录打包结果应逐字节一致");
        assert_eq!(&first[..4], b"PK\x03\x04");

        // 解析本地文件头（stored），收集文件名与内容。
        let mut offset = 0usize;
        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        while &first[offset..offset + 4] == b"PK\x03\x04" {
            let size =
                u32::from_le_bytes(first[offset + 18..offset + 22].try_into().unwrap()) as usize;
            let name_len =
                u16::from_le_bytes(first[offset + 26..offset + 28].try_into().unwrap()) as usize;
            let name =
                String::from_utf8_lossy(&first[offset + 30..offset + 30 + name_len]).to_string();
            let start = offset + 30 + name_len;
            entries.push((name, first[start..start + size].to_vec()));
            offset = start + size;
        }
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec!["kernel.hpbak", "manifest.json", "workspace-objects/obj.bin"]
        );
        assert_eq!(entries[0].1, b"kernel-bytes");
        assert_eq!(entries[2].1, b"obj");
    }

    #[test]
    fn zip_rejects_empty_directory() {
        let tmp = tempdir().unwrap();
        assert_eq!(zip_backup_dir(tmp.path()), Err("console.backup-empty"));
    }
    fn build_zip(entries: &[(&str, &[u8], u16)]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let mut central: Vec<u8> = Vec::new();
        for (name, data, method) in entries {
            let name_bytes = name.as_bytes();
            let body: Vec<u8> = if *method == 8 {
                use flate2::write::DeflateEncoder;
                use std::io::Write;
                let mut encoder = DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(data).unwrap();
                encoder.finish().unwrap()
            } else {
                data.to_vec()
            };
            let crc = crc32_ieee(data);
            let offset = out.len() as u32;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0x0800u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&body);
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0x0800u16.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(body.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0u8; 8]);
            central.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }
        let cd_offset = out.len() as u32;
        let cd_size = central.len() as u32;
        let count = entries.len() as u16;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    const VALID_MANIFEST: &[u8] =
        br#"{"format":"hivepost-server-backup","formatVersion":2,"createdAtMs":42}"#;

    #[test]
    fn extract_roundtrips_downloaded_zip() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("site");
        fs::create_dir_all(root.join("data")).unwrap();
        write_backup(&root, "backup-7", 7, b"kernel-bytes");
        let zip = zip_backup_dir(&root.join("backups/backup-7")).unwrap();
        let dest = tmp.path().join("imported");
        extract_backup_zip(&zip, &dest).unwrap();
        assert_eq!(
            fs::read(dest.join("kernel.hpbak")).unwrap(),
            b"kernel-bytes"
        );
        assert_eq!(
            fs::read(dest.join("workspace-objects/obj.bin")).unwrap(),
            b"obj"
        );
        let entry = backup_entry_for_dir(&dest, "imported").unwrap();
        assert_eq!(entry.created_at_ms, 7);
        assert_eq!(entry.files, 3);
        // 目标已存在时拒绝覆盖。
        assert_eq!(
            extract_backup_zip(&zip, &dest),
            Err("console.backup-target-exists")
        );
    }

    #[test]
    fn extract_supports_deflated_entries_and_nested_dirs() {
        let tmp = tempdir().unwrap();
        let zip = build_zip(&[
            ("manifest.json", VALID_MANIFEST, 8),
            ("platform.enc", b"{\"ciphertext\":\"deadbeef\"}", 8),
            ("workspace-objects/", b"", 0),
            ("workspace-objects/obj.bin", b"object-bytes", 8),
        ]);
        let dest = tmp.path().join("imported");
        extract_backup_zip(&zip, &dest).unwrap();
        assert_eq!(
            fs::read(dest.join("platform.enc")).unwrap(),
            b"{\"ciphertext\":\"deadbeef\"}"
        );
        assert_eq!(
            fs::read(dest.join("workspace-objects/obj.bin")).unwrap(),
            b"object-bytes"
        );
        assert!(backup_entry_for_dir(&dest, "imported").is_some());
    }

    #[test]
    fn extract_rejects_unsafe_paths_corruption_and_non_backups() {
        let tmp = tempdir().unwrap();
        for bad_name in [
            "../evil.txt",
            "/abs.txt",
            "a\\b.txt",
            "a/../../evil.txt",
            "a//b.txt",
            "a:b.txt",
            "./x.txt",
        ] {
            let zip = build_zip(&[("manifest.json", VALID_MANIFEST, 0), (bad_name, b"x", 0)]);
            let dest = tmp.path().join("bad");
            assert_eq!(
                extract_backup_zip(&zip, &dest),
                Err("console.backup-corrupt"),
                "应拒绝路径：{bad_name}"
            );
            assert!(!dest.exists(), "失败后应清理目标目录：{bad_name}");
        }
        // 不支持的压缩方式。
        let weird = build_zip(&[("manifest.json", VALID_MANIFEST, 0), ("x.bin", b"x", 99)]);
        assert_eq!(
            extract_backup_zip(&weird, &tmp.path().join("weird")),
            Err("console.backup-unsupported")
        );
        // 内容被篡改（CRC 不匹配）。
        let mut tampered =
            build_zip(&[("manifest.json", VALID_MANIFEST, 0), ("x.bin", b"hello", 0)]);
        let pos = tampered.windows(5).position(|w| w == b"hello").unwrap();
        tampered[pos] = b'j';
        assert_eq!(
            extract_backup_zip(&tampered, &tmp.path().join("tampered")),
            Err("console.backup-corrupt")
        );
        // 缺少合法清单。
        let not_backup = build_zip(&[("readme.txt", b"hi", 0)]);
        assert_eq!(
            extract_backup_zip(&not_backup, &tmp.path().join("plain")),
            Err("console.backup-not-a-backup")
        );
        // 截断/空数据。
        assert_eq!(
            extract_backup_zip(b"PK", &tmp.path().join("short")),
            Err("console.backup-corrupt")
        );
        assert_eq!(
            extract_backup_zip(&tampered[..tampered.len() / 2], &tmp.path().join("cut")),
            Err("console.backup-corrupt")
        );
    }

    #[test]
    fn extract_enforces_file_count_limit() {
        let tmp = tempdir().unwrap();
        let mut entries: Vec<(String, Vec<u8>, u16)> = Vec::new();
        entries.push(("manifest.json".to_string(), VALID_MANIFEST.to_vec(), 0));
        for i in 0..MAX_BACKUP_FILES {
            entries.push((format!("f{i}.bin"), Vec::new(), 0));
        }
        let refs: Vec<(&str, &[u8], u16)> = entries
            .iter()
            .map(|(name, data, method)| (name.as_str(), data.as_slice(), *method))
            .collect();
        let zip = build_zip(&refs);
        assert_eq!(
            extract_backup_zip(&zip, &tmp.path().join("many")),
            Err("console.backup-too-large")
        );
    }

    #[test]
    fn restore_plan_roundtrips_and_ignores_invalid_files() {
        let tmp = tempdir().unwrap();
        let data_dir = tmp.path().join("site").join("data");
        fs::create_dir_all(&data_dir).unwrap();
        assert!(read_restore_plan(&data_dir).is_none());
        assert!(!clear_restore_plan(&data_dir));

        let plan = RestorePlan {
            schema: RESTORE_PLAN_SCHEMA,
            backup_name: "backup-100".to_string(),
            backup_created_at_ms: 100,
            requested_by: "owner".to_string(),
            requested_at_ms: 200,
            program_version: "0.3.2".to_string(),
        };
        write_restore_plan(&data_dir, &plan).unwrap();
        assert_eq!(read_restore_plan(&data_dir), Some(plan.clone()));
        // 恢复计划文件不是备份目录，不会出现在备份清单里。
        assert!(list_backups(&data_dir, 50).is_empty());
        assert!(clear_restore_plan(&data_dir));
        assert!(read_restore_plan(&data_dir).is_none());

        // 非法备份名/未知 schema/坏 JSON 均按无计划处理。
        fs::write(
            restore_plan_path(&data_dir),
            r#"{"schema":1,"backupName":"../evil","backupCreatedAtMs":1,"requestedBy":"x","requestedAtMs":2,"programVersion":"0.3.2"}"#,
        )
        .unwrap();
        assert!(read_restore_plan(&data_dir).is_none());
        fs::write(
            restore_plan_path(&data_dir),
            r#"{"schema":9,"backupName":"backup-1","backupCreatedAtMs":1,"requestedBy":"x","requestedAtMs":2,"programVersion":"0.3.2"}"#,
        )
        .unwrap();
        assert!(read_restore_plan(&data_dir).is_none());
        fs::write(restore_plan_path(&data_dir), "{oops").unwrap();
        assert!(read_restore_plan(&data_dir).is_none());
    }
}
