//! 控制台「备份」卡片的数据面：列出站点备份目录、打包下载（stored zip）。
//!
//! 备份由 `platform::backup::create_backup` 生成（加密备份目录：`manifest.json`、`kernel.hpbak`、
//! `platform.enc` 等）。这里只负责：
//! - 站点备份目录定位（`<site>/backups/`；环境变量模式回退到 `<data_dir>/backups/`）；
//! - 备份目录清单（名称、创建时间、体积、文件数，仅含合法manifest的目录）；
//! - 名称校验与把备份目录打成单文件 zip（stored，无压缩；文件名固定时间戳，便于复现）。

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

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

/// 备份目录名是否安全（单段路径：字母数字与 `.` `_` `-`，不以 `.` 开头）。
pub fn is_valid_backup_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// 生成新的备份目录名（Unix 毫秒时间戳；调用方应确保目录不存在）。
pub fn new_backup_name() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);
    format!("backup-{ms}")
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
}
