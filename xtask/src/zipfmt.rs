//! 确定性 zip 写入器（仅依赖 `flate2` 的 raw deflate 与 `crc32fast`）。
//!
//! 目标：同一组输入总是产出逐字节相同的 zip（固定时间戳、排序条目、无额外字段、固定压缩级别），
//! 便于校验与复现。支持普通文件（deflate 或 stored）与目录条目；UTF-8 文件名；Unix 权限位。

use std::io::Write;

use flate2::write::DeflateEncoder;
use flate2::Compression;

/// 固定 DOS 日期 2025-01-01、时间 00:00:00（避免打包时间影响可复现性）。
const FIXED_DOS_DATE: u16 = ((2025 - 1980) << 9) | (1 << 5) | 1;
const FIXED_DOS_TIME: u16 = 0;
/// 通用标志位：bit 11 = 文件名为 UTF-8。
const FLAG_UTF8: u16 = 0x0800;
const METHOD_STORE: u16 = 0;
const METHOD_DEFLATE: u16 = 8;
const VERSION_NEEDED: u16 = 20;
/// version made by：高字节 3 = Unix，低字节 20 = 2.0。
const VERSION_MADE_BY: u16 = (3 << 8) | VERSION_NEEDED;
/// 固定压缩级别（deflate 输出确定）。
const DEFLATE_LEVEL: u32 = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntry {
    /// zip 内路径（用 `/` 分隔；目录以 `/` 结尾）。
    pub name: String,
    pub data: Vec<u8>,
    /// Unix 权限位（如 0o644 / 0o755）。
    pub mode: u32,
    pub dir: bool,
}

impl ZipEntry {
    pub fn file(name: impl Into<String>, data: Vec<u8>, mode: u32) -> Self {
        Self {
            name: normalize_name(&name.into()),
            data,
            mode,
            dir: false,
        }
    }

    pub fn dir(name: impl Into<String>) -> Self {
        let raw = name.into();
        let trimmed = raw.trim_end_matches('/');
        Self {
            name: format!("{}/", normalize_name(trimmed)),
            data: Vec::new(),
            mode: 0o755,
            dir: true,
        }
    }
}

fn normalize_name(name: &str) -> String {
    name.replace('\\', "/").trim_start_matches('/').to_string()
}

fn deflate_raw(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::new(DEFLATE_LEVEL));
    encoder
        .write_all(raw)
        .map_err(|e| format!("压缩 {} 字节失败：{e}", raw.len()))?;
    encoder.finish().map_err(|e| format!("结束压缩失败：{e}"))
}

/// 构造完整 zip 字节（条目按名称排序；同名条目报错）。
pub fn build_zip(entries: &[ZipEntry]) -> Result<Vec<u8>, String> {
    let mut sorted: Vec<&ZipEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    for pair in sorted.windows(2) {
        if pair[0].name == pair[1].name {
            return Err(format!("zip 条目重名：{}", pair[0].name));
        }
    }
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    let mut offsets: Vec<u32> = Vec::with_capacity(sorted.len());
    for entry in &sorted {
        let name_bytes = entry.name.as_bytes();
        if name_bytes.len() > u16::MAX as usize {
            return Err(format!("zip 条目名称过长：{}", entry.name));
        }
        if entry.dir && !entry.data.is_empty() {
            return Err(format!("目录条目不能携带数据：{}", entry.name));
        }
        let local_offset =
            u32::try_from(out.len()).map_err(|_| "zip 超过 4 GiB 上限".to_string())?;
        offsets.push(local_offset);
        let crc = if entry.dir {
            0
        } else {
            crc32fast::hash(&entry.data)
        };
        let (method, payload): (u16, Vec<u8>) = if entry.dir {
            (METHOD_STORE, Vec::new())
        } else {
            let compressed = deflate_raw(&entry.data)?;
            if compressed.len() < entry.data.len() {
                (METHOD_DEFLATE, compressed)
            } else {
                (METHOD_STORE, entry.data.clone())
            }
        };
        let compressed_size =
            u32::try_from(payload.len()).map_err(|_| "zip 条目超过 4 GiB 上限".to_string())?;
        let uncompressed_size =
            u32::try_from(entry.data.len()).map_err(|_| "zip 条目超过 4 GiB 上限".to_string())?;

        // 本地文件头
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&VERSION_NEEDED.to_le_bytes());
        out.extend_from_slice(&FLAG_UTF8.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&FIXED_DOS_TIME.to_le_bytes());
        out.extend_from_slice(&FIXED_DOS_DATE.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&compressed_size.to_le_bytes());
        out.extend_from_slice(&uncompressed_size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&payload);

        // 中央目录头
        let external_attrs: u32 = if entry.dir {
            (entry.mode << 16) | 0x10
        } else {
            entry.mode << 16
        };
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&VERSION_MADE_BY.to_le_bytes());
        central.extend_from_slice(&VERSION_NEEDED.to_le_bytes());
        central.extend_from_slice(&FLAG_UTF8.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&FIXED_DOS_TIME.to_le_bytes());
        central.extend_from_slice(&FIXED_DOS_DATE.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&compressed_size.to_le_bytes());
        central.extend_from_slice(&uncompressed_size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&external_attrs.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let cd_offset = u32::try_from(out.len()).map_err(|_| "zip 超过 4 GiB 上限".to_string())?;
    let cd_size = u32::try_from(central.len()).map_err(|_| "zip 超过 4 GiB 上限".to_string())?;
    let entry_count =
        u16::try_from(sorted.len()).map_err(|_| "zip 条目数超过 65535 上限".to_string())?;
    out.extend_from_slice(&central);
    // 中央目录结束记录
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok(out)
}

/// 测试辅助：解析 zip 并解出全部条目（仅支持本模块写出的 stored/deflate + 无 zip64 的包）。
#[cfg(test)]
pub(crate) fn read_zip(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    use std::io::Read;
    let eocd = bytes
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .ok_or("缺少 EOCD")?;
    let total = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]) as usize;
    let cd_offset = u32::from_le_bytes([
        bytes[eocd + 16],
        bytes[eocd + 17],
        bytes[eocd + 18],
        bytes[eocd + 19],
    ]) as usize;
    let mut cursor = cd_offset;
    let mut out = Vec::with_capacity(total);
    for _ in 0..total {
        if &bytes[cursor..cursor + 4] != b"PK\x01\x02" {
            return Err("中央目录头签名错误".into());
        }
        let method = u16::from_le_bytes([bytes[cursor + 10], bytes[cursor + 11]]);
        let comp_size =
            u32::from_le_bytes(bytes[cursor + 20..cursor + 24].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes([bytes[cursor + 28], bytes[cursor + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[cursor + 30], bytes[cursor + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[cursor + 32], bytes[cursor + 33]]) as usize;
        let local_offset =
            u32::from_le_bytes(bytes[cursor + 42..cursor + 46].try_into().unwrap()) as usize;
        let name = String::from_utf8_lossy(&bytes[cursor + 46..cursor + 46 + name_len]).to_string();
        cursor += 46 + name_len + extra_len + comment_len;

        let l_name_len =
            u16::from_le_bytes([bytes[local_offset + 26], bytes[local_offset + 27]]) as usize;
        let l_extra_len =
            u16::from_le_bytes([bytes[local_offset + 28], bytes[local_offset + 29]]) as usize;
        let data_start = local_offset + 30 + l_name_len + l_extra_len;
        let payload = &bytes[data_start..data_start + comp_size];
        let data = match method {
            METHOD_STORE => payload.to_vec(),
            METHOD_DEFLATE => {
                let mut decoder = flate2::read::DeflateDecoder::new(payload);
                let mut buf = Vec::new();
                decoder.read_to_end(&mut buf).map_err(|e| e.to_string())?;
                buf
            }
            other => return Err(format!("不支持的压缩方式 {other}")),
        };
        out.push((name, data));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_files_dirs_and_unicode_and_is_deterministic() {
        let entries = vec![
            ZipEntry::file("b/说明.txt", "你好 zip".as_bytes().to_vec(), 0o644),
            ZipEntry::dir("data"),
            ZipEntry::file("a.txt", vec![b'x'; 4096], 0o755),
        ];
        let first = build_zip(&entries).unwrap();
        let second = build_zip(&entries).unwrap();
        assert_eq!(first, second, "同一组输入应产出逐字节相同的 zip");
        // 打乱顺序同样确定（内部按名称排序）。
        let mut reversed = entries.clone();
        reversed.reverse();
        assert_eq!(build_zip(&reversed).unwrap(), first);

        let parsed = read_zip(&first).unwrap();
        let names: Vec<&str> = parsed.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["a.txt", "b/说明.txt", "data/"]);
        assert_eq!(parsed[0].1, vec![b'x'; 4096]);
        assert_eq!(parsed[1].1, "你好 zip".as_bytes());
        assert!(parsed[2].1.is_empty());
    }

    #[test]
    fn rejects_duplicate_and_misused_entries() {
        let dup = vec![
            ZipEntry::file("a.txt", b"1".to_vec(), 0o644),
            ZipEntry::file("/a.txt", b"2".to_vec(), 0o644),
        ];
        assert!(build_zip(&dup).unwrap_err().contains("重名"));

        let bad_dir = ZipEntry {
            name: "d/".into(),
            data: b"x".to_vec(),
            mode: 0o755,
            dir: true,
        };
        assert!(build_zip(&[bad_dir]).unwrap_err().contains("目录条目"));
    }
}
