//! 应用包只读快照与白名单 UI 资源读取（ADR 0109 §3.2 / §5.2）。
//!
//! 安装/升级后的包快照位于 `<data_dir>/apps/<appId>/<artifactSha256>/`；
//! 写入前重新按已验证文件集校验 `artifactSha256`，拒绝目录被篡改后的复制；
//! 页面/静态资源只允许读取快照 `ui/` 下已声明的白名单扩展名，拒绝路径穿越/符号链接。

use super::super::PlatformError;
use super::manifest::{app_err, app_schema_name, invalid, APP_MANIFEST_FILE, APP_SIGNATURE_FILE};
use super::package::{
    compute_artifact_sha256, sha256_hex_bytes, VerifiedAppPackage, APP_UI_FILE_MAX_BYTES,
};
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn safe_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && !segment.contains('\\')
        && !segment.contains(':')
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn safe_ui_rel(rel: &str) -> bool {
    let Some(rest) = rel.strip_prefix("ui/") else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('/') || rel.contains('\\') || rel.contains("//") {
        return false;
    }
    rest.split('/').all(safe_segment)
}

pub fn snapshot_root(
    data_dir: &Path,
    app_id: &str,
    artifact_sha256: &str,
) -> Result<PathBuf, PlatformError> {
    app_schema_name(app_id)?;
    if !is_lower_hex_64(artifact_sha256) {
        return Err(app_err("app.install-invalid", "应用产物摘要非法"));
    }
    Ok(data_dir.join("apps").join(app_id).join(artifact_sha256))
}

fn write_private_dir(path: &Path) -> Result<(), PlatformError> {
    fs::create_dir_all(path).map_err(|_| invalid("无法创建应用快照目录"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|_| invalid("无法设置应用快照目录权限"))?;
    }
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), PlatformError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|_| invalid("无法创建应用快照子目录"))?;
    }
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|_| invalid("无法写入应用快照文件"))?;
    file.write_all(bytes)
        .map_err(|_| invalid("无法写入应用快照文件"))?;
    file.flush().map_err(|_| invalid("无法写入应用快照文件"))?;
    Ok(())
}

fn collect_verified_snapshot_files(
    package_dir: &Path,
    package: &VerifiedAppPackage,
) -> Result<BTreeMap<String, Vec<u8>>, PlatformError> {
    let mut files = BTreeMap::new();
    files.insert(APP_MANIFEST_FILE.to_string(), package.manifest_raw.clone());
    files.insert(
        APP_SIGNATURE_FILE.to_string(),
        package.signature_json.as_bytes().to_vec(),
    );
    if package.migrations.len() != package.manifest.migrations.len() {
        return Err(app_err("app.signature-invalid", "应用快照迁移清单不一致"));
    }
    for (meta, source) in package
        .manifest
        .migrations
        .iter()
        .zip(package.migrations.iter())
    {
        if meta.version != source.version
            || meta.name != source.name
            || meta.sha256 != source.sha256
            || meta.destructive != source.destructive
            || sha256_hex_bytes(source.sql.as_bytes()) != source.sha256
        {
            return Err(app_err("app.signature-invalid", "应用快照迁移摘要不一致"));
        }
        if !safe_segment(meta.file.rsplit('/').next().unwrap_or(""))
            || !meta.file.starts_with("migrations/")
        {
            return Err(app_err("app.signature-invalid", "应用快照迁移路径非法"));
        }
        files.insert(meta.file.clone(), source.sql.as_bytes().to_vec());
    }
    for rel in &package.ui_files {
        if !safe_ui_rel(rel) {
            return Err(app_err("app.signature-invalid", "应用快照 UI 路径非法"));
        }
        let path = package_dir.join(rel);
        let meta = fs::symlink_metadata(&path)
            .map_err(|_| app_err("app.signature-invalid", "应用快照 UI 文件缺失"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(app_err("app.signature-invalid", "应用快照 UI 文件类型非法"));
        }
        let len = meta.len() as usize;
        if len > APP_UI_FILE_MAX_BYTES {
            return Err(app_err("app.signature-invalid", "应用快照 UI 文件超过上限"));
        }
        let bytes = fs::read(&path)
            .map_err(|_| app_err("app.signature-invalid", "应用快照 UI 文件读取失败"))?;
        if bytes.len() != len {
            return Err(app_err(
                "app.signature-invalid",
                "应用快照 UI 文件读取大小不一致",
            ));
        }
        files.insert(rel.clone(), bytes);
    }
    if compute_artifact_sha256(&files) != package.artifact_sha256 {
        return Err(app_err(
            "app.signature-invalid",
            "应用快照摘要与已验证产物不一致",
        ));
    }
    Ok(files)
}

/// 将已验证包写入只读快照目录（幂等；同摘要已存在则复用，不覆盖）。
pub fn write_app_snapshot(
    package_dir: &Path,
    data_dir: &Path,
    package: &VerifiedAppPackage,
) -> Result<PathBuf, PlatformError> {
    let files = collect_verified_snapshot_files(package_dir, package)?;
    let final_dir = snapshot_root(data_dir, &package.manifest.id, &package.artifact_sha256)?;
    if final_dir.is_dir() {
        return Ok(final_dir);
    }
    let parent = final_dir
        .parent()
        .ok_or_else(|| invalid("应用快照父目录非法"))?
        .to_path_buf();
    write_private_dir(&parent)?;
    let mut suffix = [0u8; 8];
    OsRng.fill_bytes(&mut suffix);
    let temp_dir = parent.join(format!(".tmp-{}", hex::encode(suffix)));
    write_private_dir(&temp_dir)?;
    let write_result: Result<(), PlatformError> = (|| {
        for (rel, bytes) in &files {
            let target = temp_dir.join(rel);
            write_private_file(&target, bytes)?;
        }
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_dir_all(&temp_dir);
        return Err(error);
    }
    match fs::rename(&temp_dir, &final_dir) {
        Ok(()) => Ok(final_dir),
        Err(_) => {
            let _ = fs::remove_dir_all(&temp_dir);
            if final_dir.is_dir() {
                Ok(final_dir)
            } else {
                Err(invalid("无法提交应用快照目录"))
            }
        }
    }
}

fn content_type_for(name: &str) -> Option<&'static str> {
    let ext = name.rsplit('.').next()?;
    match ext {
        "html" => Some("text/html; charset=utf-8"),
        "js" => Some("text/javascript; charset=utf-8"),
        "css" => Some("text/css; charset=utf-8"),
        "svg" => Some("image/svg+xml"),
        "png" => Some("image/png"),
        "webp" => Some("image/webp"),
        _ => None,
    }
}

/// 读取快照 `ui/` 下白名单文件；路径穿越/非白名单/缺失/符号链接返回 None。
pub fn read_snapshot_ui_file(
    root: &Path,
    rel: &str,
) -> Result<Option<(String, Vec<u8>)>, PlatformError> {
    if rel.is_empty()
        || rel.len() > 512
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.contains('%')
    {
        return Ok(None);
    }
    let mut segments = Vec::new();
    for segment in rel.split('/') {
        if !safe_segment(segment) {
            return Ok(None);
        }
        segments.push(segment);
    }
    let name = segments.last().copied().unwrap_or("");
    let Some(content_type) = content_type_for(name) else {
        return Ok(None);
    };
    let mut path = root.join("ui");
    let ui_meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(_) => return Ok(None),
    };
    if ui_meta.file_type().is_symlink() || !ui_meta.is_dir() {
        return Ok(None);
    }
    for (idx, segment) in segments.iter().enumerate() {
        path = path.join(segment);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => return Ok(None),
        };
        if meta.file_type().is_symlink() {
            return Ok(None);
        }
        let last = idx + 1 == segments.len();
        if last {
            if !meta.is_file() || meta.len() as usize > APP_UI_FILE_MAX_BYTES {
                return Ok(None);
            }
        } else if !meta.is_dir() {
            return Ok(None);
        }
    }
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(_) => return Ok(None),
    };
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(None),
    };
    if bytes.len() as u64 != meta.len() {
        return Ok(None);
    }
    Ok(Some((content_type.to_string(), bytes)))
}

/// 读取快照 `ui/index.html`（仅普通文件）。
pub fn read_snapshot_index(root: &Path) -> Result<Option<Vec<u8>>, PlatformError> {
    Ok(read_snapshot_ui_file(root, "index.html")?.map(|(_, bytes)| bytes))
}

fn collect_snapshot_dir(
    root: &Path,
    prefix: &str,
    out: &mut BTreeMap<String, Vec<u8>>,
    total: &mut usize,
) -> Result<(), PlatformError> {
    let entries = fs::read_dir(root).map_err(|_| invalid("应用快照目录不可读"))?;
    let mut names: Vec<(String, std::path::PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| invalid("应用快照目录项不可读"))?;
        let name = entry
            .file_name()
            .to_str()
            .ok_or_else(|| invalid("应用快照文件名非 UTF-8"))?
            .to_string();
        names.push((name, entry.path()));
    }
    names.sort_by(|left, right| left.0.cmp(&right.0));
    for (name, path) in names {
        if !safe_segment(&name) {
            return Err(invalid("应用快照文件名非法"));
        }
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let meta = fs::symlink_metadata(&path).map_err(|_| invalid("应用快照文件不可读"))?;
        if meta.file_type().is_symlink() {
            return Err(invalid("应用快照不接受符号链接"));
        }
        if meta.is_dir() {
            collect_snapshot_dir(&path, &rel, out, total)?;
        } else if meta.is_file() {
            if out.len() >= super::package::APP_PACKAGE_MAX_FILES {
                return Err(invalid("应用快照文件数超过上限"));
            }
            let len = usize::try_from(meta.len()).map_err(|_| invalid("应用快照文件过大"))?;
            *total = total
                .checked_add(len)
                .ok_or_else(|| invalid("应用快照大小溢出"))?;
            if *total > super::package::APP_PACKAGE_MAX_BYTES {
                return Err(invalid("应用快照总大小超过上限"));
            }
            let bytes = fs::read(&path).map_err(|_| invalid("应用快照文件读取失败"))?;
            if bytes.len() != len {
                return Err(invalid("应用快照文件读取大小不一致"));
            }
            out.insert(rel, bytes);
        } else {
            return Err(invalid("应用快照包含非常规文件"));
        }
    }
    Ok(())
}

/// 读取整份应用包快照文件（`<data_dir>/apps/<appId>/<artifactSha256>/`）。
pub fn read_snapshot_files(
    data_dir: &Path,
    app_id: &str,
    artifact_sha256: &str,
) -> Result<BTreeMap<String, Vec<u8>>, PlatformError> {
    let root = snapshot_root(data_dir, app_id, artifact_sha256)?;
    let meta = fs::symlink_metadata(&root).map_err(|_| invalid("应用包快照缺失"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(invalid("应用包快照必须是普通目录"));
    }
    let mut files = BTreeMap::new();
    let mut total = 0usize;
    collect_snapshot_dir(&root, "", &mut files, &mut total)?;
    Ok(files)
}

/// 将快照文件集原子写入 `<data_dir>/apps/<appId>/<artifactSha256>/`；
/// 已存在且内容完全一致时幂等复用（返回 `created=false`），内容不同返回 `conflict_code`。
pub fn write_snapshot_files(
    data_dir: &Path,
    app_id: &str,
    artifact_sha256: &str,
    files: &BTreeMap<String, Vec<u8>>,
    conflict_code: &'static str,
) -> Result<(PathBuf, bool), PlatformError> {
    let final_dir = snapshot_root(data_dir, app_id, artifact_sha256)?;
    match fs::symlink_metadata(&final_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(app_err(conflict_code, "应用快照路径已存在且不是普通目录"));
            }
            let existing = read_snapshot_files(data_dir, app_id, artifact_sha256)
                .map_err(|_| app_err(conflict_code, "应用快照目录不可读或已损坏"))?;
            if &existing == files {
                return Ok((final_dir, false));
            }
            return Err(app_err(conflict_code, "应用快照目录已存在且内容不同"));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(invalid("检查应用快照目录失败")),
    }
    let parent = final_dir
        .parent()
        .ok_or_else(|| invalid("应用快照父目录非法"))?
        .to_path_buf();
    write_private_dir(&parent)?;
    let mut suffix = [0u8; 8];
    OsRng.fill_bytes(&mut suffix);
    let temp_dir = parent.join(format!(".tmp-{}", hex::encode(suffix)));
    write_private_dir(&temp_dir)?;
    let write_result: Result<(), PlatformError> = (|| {
        for (rel, bytes) in files {
            if rel.is_empty()
                || rel.starts_with('/')
                || rel.contains('\\')
                || !rel.split('/').all(safe_segment)
            {
                return Err(invalid("应用快照相对路径非法"));
            }
            write_private_file(&temp_dir.join(rel), bytes)?;
        }
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_dir_all(&temp_dir);
        return Err(error);
    }
    match fs::rename(&temp_dir, &final_dir) {
        Ok(()) => Ok((final_dir, true)),
        Err(_) => {
            let _ = fs::remove_dir_all(&temp_dir);
            if final_dir.is_dir() {
                let existing = read_snapshot_files(data_dir, app_id, artifact_sha256)
                    .map_err(|_| app_err(conflict_code, "应用快照目录不可读或已损坏"))?;
                if &existing == files {
                    Ok((final_dir, false))
                } else {
                    Err(app_err(conflict_code, "应用快照目录已存在且内容不同"))
                }
            } else {
                Err(invalid("无法提交应用快照目录"))
            }
        }
    }
}
