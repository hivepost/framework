//! 升级系统 4D · 跨平台发布替换与重启协议（`releases/<version>/` + `current` 切换）：
//!
//! - 部署形态识别：站点目录模式（可原地替换/切换/自重启）、systemd 服务、容器镜像部署；
//!   systemd 与容器形态不原地修改程序文件、不自重启，只给出重建/重新部署提示
//!   （可用 `HIVEPOST_DEPLOYMENT=site|systemd|container` 显式覆盖自动识别）；
//! - 发布目录：`<site>/releases/<version>/` 存放完整更新包载荷（程序 + 内置资产），
//!   由解包目录原子安装（先写临时目录再替换）；`<site>/current` 指向当前生效发布
//!   （Unix 为相对符号链接、Windows 为目录联接），切换为原子重命名/替换；
//! - 回滚点文件快照排除 `releases/`（发布目录由 `current` 指针管理，恢复站点文件后
//!   按恢复出的 `VERSION` 重新对齐 `current`，避免快照膨胀与悬空指针）；
//! - 程序文件（`hivepost-server` / `hivepost-server-ops`）落盘时在 Unix 上恢复可执行权限；
//! - 4D-2 的重启协议（Unix 自重启、Windows updater helper）复用本模块的发布目录与指针语义。

use super::site_backup;
use hivepost_host::update_manifest::compare_versions;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub(crate) const RELEASES_DIR: &str = "releases";
pub(crate) const CURRENT_LINK: &str = "current";
pub(crate) const DEPLOYMENT_ENV: &str = "HIVEPOST_DEPLOYMENT";
pub(crate) const RESTART_GRACE_ENV: &str = "HIVEPOST_RESTART_GRACE_MS";
pub(crate) const MAX_RELEASES: usize = 5;

/// 部署形态：站点目录可原地升级；systemd / 容器只提示重新部署（不原地改文件、不自重启）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeploymentForm {
    Site,
    Systemd,
    Container,
}

impl DeploymentForm {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            DeploymentForm::Site => "site",
            DeploymentForm::Systemd => "systemd",
            DeploymentForm::Container => "container",
        }
    }
}

/// 纯函数版形态判定（便于单测）：显式覆盖优先，其次容器标记，其次 systemd 标记，默认站点目录。
pub(crate) fn evaluate_deployment_form(
    override_value: Option<&str>,
    container_marker: bool,
    systemd_marker: bool,
) -> DeploymentForm {
    match override_value
        .map(|value| value.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("site") => return DeploymentForm::Site,
        Some("systemd") => return DeploymentForm::Systemd,
        Some("container") => return DeploymentForm::Container,
        _ => {}
    }
    if container_marker {
        DeploymentForm::Container
    } else if systemd_marker {
        DeploymentForm::Systemd
    } else {
        DeploymentForm::Site
    }
}

/// 当前进程的部署形态：`HIVEPOST_DEPLOYMENT` 覆盖 > 容器标记 > systemd 标记 > 站点目录。
pub(crate) fn detect_deployment_form() -> DeploymentForm {
    let override_value = std::env::var(DEPLOYMENT_ENV).ok();
    let container_env = std::env::var("container")
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false);
    #[cfg(unix)]
    let container_marker = container_env
        || Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists();
    #[cfg(not(unix))]
    let container_marker = container_env;
    #[cfg(unix)]
    let systemd_marker = std::env::var("INVOCATION_ID")
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false)
        || std::env::var("JOURNAL_STREAM")
            .map(|value| !value.trim().is_empty())
            .unwrap_or(false);
    #[cfg(not(unix))]
    let systemd_marker = false;
    evaluate_deployment_form(override_value.as_deref(), container_marker, systemd_marker)
}

/// 重启方式：Unix 自重启；Windows 由 updater helper 待进程退出后替换并拉起。
pub(crate) fn restart_mode() -> &'static str {
    if cfg!(windows) {
        "helper"
    } else if cfg!(unix) {
        "self"
    } else {
        "manual"
    }
}

/// 非站点目录形态的部署提示（不原地改文件）。
pub(crate) fn manual_guidance(form: DeploymentForm, version: Option<&str>) -> Option<String> {
    let target = version.unwrap_or("<version>");
    match form {
        DeploymentForm::Site => None,
        DeploymentForm::Container => Some(format!(
            "当前以容器形态运行：升级不原地修改程序文件，也不自重启。请构建或拉取包含 v{target} 的新镜像并重建容器（保留挂载的 config/、data/、backups/ 等数据卷）。"
        )),
        DeploymentForm::Systemd => Some(format!(
            "当前以 systemd 服务形态运行：升级不原地修改程序文件，也不自重启。请将新版本部署到 releases/{target}/ 并切换 current 后执行 systemctl restart <服务名>。"
        )),
    }
}

/// 控制台更新视图的部署形态与发布目录摘要（只暴露相对信息，不回显绝对路径）。
pub(crate) fn deployment_view(data_dir: &Path) -> Value {
    let form = detect_deployment_form();
    let root = site_backup::site_root_from_data_dir(data_dir);
    let in_place = form == DeploymentForm::Site && root.is_some();
    let current_release = root.as_ref().and_then(|dir| read_current_version(dir));
    let releases = root
        .as_ref()
        .map(|dir| list_releases(dir))
        .unwrap_or_default();
    let guidance = if in_place {
        None
    } else if root.is_none() && form == DeploymentForm::Site {
        Some("当前不是站点目录模式：不支持原地替换与自重启。".to_string())
    } else {
        manual_guidance(form, None)
    };
    json!({
        "form": form.as_str(),
        "inPlaceUpgrade": in_place,
        "restartMode": if in_place { restart_mode() } else { "manual" },
        "currentRelease": current_release,
        "releases": releases,
        "guidance": guidance,
    })
}

/* -------------------- 版本标签与发布目录 -------------------- */

/// 发布版本标签只允许数字与点（与升级事务目标版本校验一致，杜绝路径穿越）。
pub(crate) fn valid_version_label(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 32
        && !version.starts_with('.')
        && !version.ends_with('.')
        && version
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
}

pub(crate) fn releases_dir(root: &Path) -> PathBuf {
    root.join(RELEASES_DIR)
}

pub(crate) fn release_dir(root: &Path, version: &str) -> PathBuf {
    releases_dir(root).join(version)
}

pub(crate) fn current_link_path(root: &Path) -> PathBuf {
    root.join(CURRENT_LINK)
}

#[allow(dead_code)]
pub(crate) fn server_binary_name() -> &'static str {
    if cfg!(windows) {
        "hivepost-server.exe"
    } else {
        "hivepost-server"
    }
}

/// 发布目录内存在的服务端程序（兼容测试与跨平台包名 `hivepost-server` / `hivepost-server.exe`）。
pub(crate) fn release_server_binary(dir: &Path) -> Option<PathBuf> {
    for name in ["hivepost-server", "hivepost-server.exe"] {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub(crate) fn release_has_server(dir: &Path) -> bool {
    release_server_binary(dir).is_some()
}

fn random_suffix() -> String {
    let mut raw = [0u8; 4];
    OsRng.fill_bytes(&mut raw);
    hex::encode(raw)
}

/// 程序文件（服务端/运维程序）在 Unix 上恢复可执行权限；其它文件与非 Unix 平台不处理。
pub(crate) fn set_executable_if_program(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Some(name) = path.file_name().and_then(|value| value.to_str()) {
            if name == "hivepost-server" || name == "hivepost-server-ops" {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

pub(crate) struct InstalledRelease {
    pub files: u64,
    pub bytes: u64,
}

/// 把解包目录（完整更新包载荷）原子安装到 `releases/<version>/`：
/// 先复制到 `releases/.tmp-*`，再改名替换目标发布目录；跳过受保护的用户数据路径。
pub(crate) fn install_release(
    root: &Path,
    version: &str,
    source: &Path,
    is_protected: &dyn Fn(&str) -> bool,
) -> Result<InstalledRelease, String> {
    if !valid_version_label(version) {
        return Err("发布版本标签非法".to_string());
    }
    if !source.is_dir() {
        return Err("解包目录不存在，无法安装发布目录".to_string());
    }
    let releases = releases_dir(root);
    fs::create_dir_all(&releases).map_err(|e| format!("创建发布目录失败：{e}"))?;
    let tmp_dir = releases.join(format!(".tmp-{}-{}", version, random_suffix()));
    let final_dir = releases.join(version);
    let build_result = (|| -> Result<InstalledRelease, String> {
        fs::create_dir_all(&tmp_dir).map_err(|e| format!("创建临时发布目录失败：{e}"))?;
        let mut files = 0u64;
        let mut bytes = 0u64;
        copy_release_tree(source, &tmp_dir, "", is_protected, &mut files, &mut bytes)?;
        Ok(InstalledRelease { files, bytes })
    })();
    let installed = match build_result {
        Ok(value) => value,
        Err(message) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(message);
        }
    };
    let old_dir = releases.join(format!(".old-{}-{}", version, random_suffix()));
    let mut moved_old = false;
    if final_dir.exists() {
        if fs::rename(&final_dir, &old_dir).is_err() {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err("替换已有发布目录失败".to_string());
        }
        moved_old = true;
    }
    if fs::rename(&tmp_dir, &final_dir).is_err() {
        if moved_old {
            let _ = fs::rename(&old_dir, &final_dir);
        }
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err("提交发布目录失败".to_string());
    }
    if moved_old {
        let _ = fs::remove_dir_all(&old_dir);
    }
    Ok(installed)
}

fn copy_release_tree(
    src: &Path,
    dst: &Path,
    prefix: &str,
    is_protected: &dyn Fn(&str) -> bool,
    files: &mut u64,
    bytes: &mut u64,
) -> Result<(), String> {
    let mut children: Vec<PathBuf> = fs::read_dir(src)
        .map_err(|e| format!("读取解包目录失败：{e}"))?
        .filter_map(|entry| entry.ok().map(|value| value.path()))
        .collect();
    children.sort();
    for path in children {
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| "解包文件名为非法 UTF-8".to_string())?
            .to_string();
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("读取解包文件信息失败：{e}"))?;
        if meta.is_dir() {
            let child_dst = dst.join(&name);
            fs::create_dir_all(&child_dst).map_err(|e| format!("创建发布子目录失败：{e}"))?;
            copy_release_tree(&path, &child_dst, &rel, is_protected, files, bytes)?;
        } else if meta.is_file() {
            if is_protected(&rel) {
                continue;
            }
            let target = dst.join(&name);
            let data = fs::read(&path).map_err(|e| format!("读取解包文件失败（{rel}）：{e}"))?;
            fs::write(&target, &data).map_err(|e| format!("写入发布文件失败（{rel}）：{e}"))?;
            set_executable_if_program(&target);
            *files += 1;
            *bytes = bytes.saturating_add(data.len() as u64);
        }
    }
    Ok(())
}

/// 删除指定发布目录（仅 `releases/<合法版本>`；`current` 指向的发布永不删除）。
pub(crate) fn remove_release(root: &Path, version: &str) -> bool {
    if !valid_version_label(version) {
        return false;
    }
    if read_current_version(root).as_deref() == Some(version) {
        return false;
    }
    let dir = release_dir(root, version);
    if dir.is_dir() {
        fs::remove_dir_all(&dir).is_ok()
    } else {
        false
    }
}

/// 列出已安装发布版本（仅含服务端程序的目录，按版本升序）。
pub(crate) fn list_releases(root: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(releases_dir(root)) else {
        return Vec::new();
    };
    let mut versions: Vec<String> = entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            let meta = entry.metadata().ok()?;
            if !meta.is_dir() {
                return None;
            }
            let name = entry.file_name().to_str()?.to_string();
            if !valid_version_label(&name) {
                return None;
            }
            if release_has_server(&entry.path()) {
                Some(name)
            } else {
                None
            }
        })
        .collect();
    versions.sort_by(|left, right| match compare_versions(left, right) {
        Some(ordering) => ordering.then_with(|| left.cmp(right)),
        None => left.cmp(right),
    });
    versions
}

/// 删除超出保留数量的旧发布（永不删除 `current` 指向的发布）；返回被清理的版本列表。
pub(crate) fn prune_releases(root: &Path, keep: usize) -> Vec<String> {
    let current = read_current_version(root);
    let versions = list_releases(root);
    let keep = keep.max(1);
    let mut removed = Vec::new();
    if versions.len() <= keep {
        return removed;
    }
    let cutoff = versions.len() - keep;
    for version in &versions[..cutoff] {
        if current.as_deref() == Some(version.as_str()) {
            continue;
        }
        if remove_release(root, version) {
            removed.push(version.clone());
        }
    }
    removed
}

/// 清理 `releases/` 下遗留的临时/旧目录（`.tmp-*`、`.old-*`）。
pub(crate) fn cleanup_release_artifacts(root: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(releases_dir(root)) else {
        return 0;
    };
    let mut removed = 0u64;
    for entry in entries.filter_map(|value| value.ok()) {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if (name.starts_with(".tmp-") || name.starts_with(".old-"))
            && fs::remove_dir_all(entry.path()).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

/* -------------------- current 指针（Unix 符号链接 / Windows 目录联接） -------------------- */

/// 读取 `current` 指向的发布版本；不存在/非法/悬空时返回 None。
pub(crate) fn read_current_version(root: &Path) -> Option<String> {
    let target = fs::read_link(current_link_path(root)).ok()?;
    let name = target.file_name()?.to_str()?.to_string();
    if !valid_version_label(&name) {
        return None;
    }
    if target
        .parent()
        .and_then(|parent| parent.file_name())
        .and_then(|parent| parent.to_str())
        != Some(RELEASES_DIR)
    {
        return None;
    }
    Some(name)
}

/// 删除 `current` 链接/联接（符号链接用删文件，Windows 目录联接用删空目录）。
pub(crate) fn remove_current_link(root: &Path) -> bool {
    let link = current_link_path(root);
    if fs::symlink_metadata(&link).is_err() {
        return false;
    }
    if fs::remove_dir(&link).is_ok() {
        return true;
    }
    fs::remove_file(&link).is_ok()
}

#[cfg(unix)]
fn create_current_link_at(link: &Path, root: &Path, version: &str) -> Result<(), String> {
    let target = Path::new(RELEASES_DIR).join(version);
    let _ = root;
    std::os::unix::fs::symlink(target, link).map_err(|e| format!("创建 current 符号链接失败：{e}"))
}

#[cfg(windows)]
fn create_current_link_at(link: &Path, root: &Path, version: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let root_abs = std::path::absolute(root).unwrap_or_else(|_| root.to_path_buf());
    let target = root_abs.join(RELEASES_DIR).join(version);
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(&target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| format!("创建 current 目录联接失败：{e}"))?;
    if !status.success() {
        return Err("创建 current 目录联接失败".to_string());
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn create_current_link_at(_link: &Path, _root: &Path, _version: &str) -> Result<(), String> {
    Err("当前平台不支持 current 发布链接".to_string())
}

/// 把 `current` 原子切换到 `releases/<version>/`。
pub(crate) fn switch_current(root: &Path, version: &str) -> Result<(), String> {
    if !valid_version_label(version) {
        return Err("发布版本标签非法".to_string());
    }
    let release = release_dir(root, version);
    if !release.is_dir() || !release_has_server(&release) {
        return Err(format!("发布目录 releases/{version} 缺失或不完整"));
    }
    fs::create_dir_all(root).map_err(|e| format!("创建站点目录失败：{e}"))?;
    let links_dir = root.join(format!(".current-{}", random_suffix()));
    fs::create_dir_all(&links_dir).map_err(|e| format!("创建切换临时目录失败：{e}"))?;
    let tmp_link = links_dir.join("link");
    let result = (|| -> Result<(), String> {
        create_current_link_at(&tmp_link, root, version)?;
        let current = current_link_path(root);
        #[cfg(unix)]
        {
            // Unix：rename 原子替换已有符号链接。
            if fs::rename(&tmp_link, &current).is_err() {
                return Err("原子切换 current 失败".to_string());
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            // Windows/non-unix：先移走旧联接/文件，再把新联接改名就位；失败时还原旧联接。
            let mut moved_old: Option<PathBuf> = None;
            if fs::symlink_metadata(&current).is_ok() {
                let old = root.join(format!(".current-old-{}", random_suffix()));
                if fs::rename(&current, &old).is_err() {
                    return Err("移走旧 current 失败".to_string());
                }
                moved_old = Some(old);
            }
            if fs::rename(&tmp_link, &current).is_err() {
                if let Some(old) = &moved_old {
                    let _ = fs::rename(old, &current);
                }
                return Err("切换 current 失败".to_string());
            }
            if let Some(old) = moved_old {
                let _ = fs::remove_dir(&old).or_else(|_| fs::remove_file(&old));
            }
            Ok(())
        }
    })();
    let _ = fs::remove_dir_all(&links_dir);
    result
}

/// 回滚点恢复站点文件后对齐 `current`：指向存在的发布；发布不存在时按恢复出的 `VERSION`
/// 尝试回到对应发布，仍不存在则移除悬空链接。
pub(crate) fn repair_current_link(root: &Path) {
    let link = current_link_path(root);
    if fs::symlink_metadata(&link).is_err() {
        return;
    }
    if let Some(version) = read_current_version(root) {
        if release_dir(root, &version).is_dir() && release_has_server(&release_dir(root, &version))
        {
            return;
        }
    }
    let version = fs::read_to_string(root.join("VERSION"))
        .ok()
        .and_then(|text| parse_version_file(&text));
    match version {
        Some(version)
            if release_dir(root, &version).is_dir()
                && release_has_server(&release_dir(root, &version)) =>
        {
            let _ = switch_current(root, &version);
        }
        _ => {
            remove_current_link(root);
        }
    }
}

fn parse_version_file(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("version=") {
            let value = rest.trim();
            if valid_version_label(value) {
                return Some(value.to_string());
            }
        }
    }
    None
}

/* -------------------- 优雅退出与重启后端口重试（4D-2 复用） -------------------- */

static SHUTDOWN_NOTIFY: OnceLock<tokio::sync::Notify> = OnceLock::new();

fn shutdown_notify() -> &'static tokio::sync::Notify {
    SHUTDOWN_NOTIFY.get_or_init(tokio::sync::Notify::new)
}

/// 响应写完后再触发优雅退出（供切换/重启接口调用）。
#[allow(dead_code)]
pub(crate) fn request_graceful_shutdown_soon() {
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(120)).await;
            shutdown_notify().notify_one();
        });
    }
}

/// 供 `axum::serve(...).with_graceful_shutdown(...)` 等待的退出信号。
#[allow(dead_code)]
pub(crate) async fn shutdown_signal() {
    shutdown_notify().notified().await;
}

/// 重启后的新进程在宽限期内重试绑定监听地址（等待旧进程释放端口）。
/// 宽限期由 `HIVEPOST_RESTART_GRACE_MS` 控制（未设置时不重试，保持原行为）。
pub(crate) async fn bind_listener_with_retry(
    addr: &str,
) -> Result<tokio::net::TcpListener, std::io::Error> {
    let grace_ms = std::env::var(RESTART_GRACE_ENV)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(0)
        .min(60_000);
    let deadline = Instant::now() + Duration::from_millis(grace_ms);
    loop {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => return Ok(listener),
            Err(error) => {
                if Instant::now() >= deadline {
                    return Err(error);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn deployment_form_prefers_override_then_container_then_systemd() {
        assert_eq!(
            evaluate_deployment_form(None, false, false),
            DeploymentForm::Site
        );
        assert_eq!(
            evaluate_deployment_form(None, true, false),
            DeploymentForm::Container
        );
        assert_eq!(
            evaluate_deployment_form(None, true, true),
            DeploymentForm::Container
        );
        assert_eq!(
            evaluate_deployment_form(None, false, true),
            DeploymentForm::Systemd
        );
        assert_eq!(
            evaluate_deployment_form(Some(" site "), true, true),
            DeploymentForm::Site
        );
        assert_eq!(
            evaluate_deployment_form(Some("SYSTEMD"), false, false),
            DeploymentForm::Systemd
        );
        assert_eq!(
            evaluate_deployment_form(Some("Container"), false, false),
            DeploymentForm::Container
        );
        assert_eq!(
            evaluate_deployment_form(Some("unknown"), false, true),
            DeploymentForm::Systemd
        );
    }

    #[test]
    fn version_labels_reject_path_traversal_and_empty_segments() {
        for ok in ["0.4.0", "10.2", "1"] {
            assert!(valid_version_label(ok), "{ok}");
        }
        for bad in [
            "", ".", "..", "0.4.0.", ".4.0", "0.4/a", "0.4\\a", "v0.4.0", "0.4.0-x",
        ] {
            assert!(!valid_version_label(bad), "{bad}");
        }
    }

    #[test]
    fn install_switch_and_prune_releases_keeps_current() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("site");
        let unpacked = tmp.path().join("unpacked");
        fs::create_dir_all(unpacked.join("plugins/demo")).unwrap();
        fs::write(unpacked.join("hivepost-server"), b"bin-1").unwrap();
        fs::write(unpacked.join("VERSION"), b"version=0.4.0\n").unwrap();
        fs::write(unpacked.join("plugins/demo/plugin.json"), b"{}").unwrap();
        fs::create_dir_all(unpacked.join("data")).unwrap();
        fs::write(unpacked.join("data/skip.txt"), b"skip").unwrap();

        let installed =
            install_release(&root, "0.4.0", &unpacked, &|rel| rel.starts_with("data/")).unwrap();
        assert_eq!(installed.files, 3);
        assert!(release_dir(&root, "0.4.0").join("VERSION").is_file());
        assert!(!release_dir(&root, "0.4.0").join("data/skip.txt").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(release_dir(&root, "0.4.0").join("hivepost-server"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o111, 0o111, "服务端程序应恢复可执行权限");
        }
        assert_eq!(list_releases(&root), vec!["0.4.0".to_string()]);
        assert_eq!(read_current_version(&root), None);

        switch_current(&root, "0.4.0").unwrap();
        assert_eq!(read_current_version(&root), Some("0.4.0".to_string()));
        assert!(current_link_path(&root).join("VERSION").is_file());
        // 原子再切换（覆盖已有 current）。
        fs::write(unpacked.join("VERSION"), b"version=0.5.0\n").unwrap();
        install_release(&root, "0.5.0", &unpacked, &|rel| rel.starts_with("data/")).unwrap();
        switch_current(&root, "0.5.0").unwrap();
        assert_eq!(read_current_version(&root), Some("0.5.0".to_string()));
        assert!(current_link_path(&root).join("VERSION").is_file());

        // 清理旧发布永不删除 current 指向的版本。
        let removed = prune_releases(&root, 1);
        assert_eq!(removed, vec!["0.4.0".to_string()]);
        assert_eq!(list_releases(&root), vec!["0.5.0".to_string()]);
        assert_eq!(read_current_version(&root), Some("0.5.0".to_string()));

        // current 指向的发布不可删除；移除 current 后才能清理。
        assert!(!remove_release(&root, "0.5.0"));
        remove_current_link(&root);
        assert!(remove_release(&root, "0.5.0"));
        assert!(list_releases(&root).is_empty());
        assert!(!current_link_path(&root).exists());
    }

    #[test]
    fn repair_current_link_drops_dangling_link_or_restores_matching_release() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("site");
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join("VERSION"),
            "product=hivepost-server\nversion=0.4.0\n",
        )
        .unwrap();
        // 悬空 current（指向的发布已被删除）且没有可对应的发布 → 移除。
        let release_09 = release_dir(&root, "0.9.0");
        fs::create_dir_all(&release_09).unwrap();
        fs::write(release_09.join("hivepost-server"), b"x").unwrap();
        switch_current(&root, "0.9.0").unwrap();
        fs::remove_dir_all(&release_09).unwrap();
        repair_current_link(&root);
        assert!(!current_link_path(&root).exists());

        // 恢复出的 VERSION 对应已有发布 → 指回该发布。
        let release_04 = release_dir(&root, "0.4.0");
        fs::create_dir_all(&release_04).unwrap();
        fs::write(release_04.join("hivepost-server"), b"x").unwrap();
        switch_current(&root, "0.4.0").unwrap();
        // 模拟 current 指向不存在发布：先把当前链接移走，再建一个指向 0.9.0 的悬空链接。
        remove_current_link(&root);
        fs::create_dir_all(&release_09).unwrap();
        fs::write(release_09.join("hivepost-server"), b"x").unwrap();
        switch_current(&root, "0.9.0").unwrap();
        fs::remove_dir_all(&release_09).unwrap();
        repair_current_link(&root);
        assert_eq!(read_current_version(&root), Some("0.4.0".to_string()));
        assert!(current_link_path(&root).join("hivepost-server").is_file());
    }
}
