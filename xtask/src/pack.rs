//! 打包 hivepost-server 站点 zip 发行包：程序 + 内置资产 + 示例站点文件。

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::template::{verify_template, TemplateReport};
use crate::zipfmt::{build_zip, ZipEntry};

/// 主程序与运维程序的可执行文件名（不含平台后缀）。
pub const SERVER_BIN: &str = "hivepost-server";
pub const OPS_BIN: &str = "hivepost-server-ops";

#[derive(Debug, Clone)]
pub struct PackOptions {
    pub version: String,
    pub target: String,
    pub bin_dir: PathBuf,
    pub template_dir: PathBuf,
    pub plugins_dir: PathBuf,
    pub out_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct PackResult {
    pub zip_path: PathBuf,
    pub sha256_path: PathBuf,
    pub sha256: String,
    pub entry_count: usize,
    pub zip_bytes: usize,
    pub template: TemplateReport,
}

/// 平台后缀（Windows 为 `.exe`）。
pub fn exe_suffix() -> &'static str {
    if cfg!(windows) {
        ".exe"
    } else {
        ""
    }
}

/// 当前构建平台的发行包标识（如 `windows-x64`、`linux-x64`、`macos-arm64`）。
pub fn platform_target() -> String {
    let os = std::env::consts::OS;
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{os}-{arch}")
}

/// `VERSION` 内容（键值行；程序版本 + 目标平台 + 站点 data/配置 schema，便于人工核对）。
pub fn version_file_contents(version: &str, target: &str) -> String {
    format!(
        "product=hivepost-server\nversion={version}\ntarget={target}\nsiteConfigSchema={}\nsiteStateSchema={}\n",
        hivepost_host::site::SITE_CONFIG_SCHEMA,
        hivepost_host::site_upgrade::SITE_STATE_SCHEMA
    )
}

fn walk_tree(root: &Path, prefix: &str, out: &mut Vec<ZipEntry>) -> Result<(), String> {
    let mut names: Vec<String> = fs::read_dir(root)
        .map_err(|e| format!("读取目录失败（{}）：{e}", root.display()))?
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    names.sort();
    for name in names {
        let path = root.join(&name);
        let entry_name = format!("{prefix}{name}");
        if path.is_dir() {
            walk_tree(&path, &format!("{entry_name}/"), out)?;
        } else if path.is_file() {
            let data =
                fs::read(&path).map_err(|e| format!("读取文件失败（{}）：{e}", path.display()))?;
            out.push(ZipEntry::file(entry_name, data, 0o644));
        }
    }
    Ok(())
}

/// 组装发行包条目（排序前的原始集合；zip 写入时会再排序）。
pub fn collect_entries(opts: &PackOptions) -> Result<(Vec<ZipEntry>, TemplateReport), String> {
    let template = verify_template(&opts.template_dir, &opts.plugins_dir)
        .map_err(|e| format!("站点模板校验失败：{e}"))?;
    let suffix = exe_suffix();
    let mut entries: Vec<ZipEntry> = Vec::new();

    // 1) 程序
    for bin in [SERVER_BIN, OPS_BIN] {
        let file_name = format!("{bin}{suffix}");
        let path = opts.bin_dir.join(&file_name);
        let data = fs::read(&path)
            .map_err(|e| format!("读取程序失败（{}）：{e}；请先构建", path.display()))?;
        if data.is_empty() {
            return Err(format!("程序文件为空：{}", path.display()));
        }
        entries.push(ZipEntry::file(file_name, data, 0o755));
    }

    // 2) 版本与说明
    entries.push(ZipEntry::file(
        "VERSION",
        version_file_contents(&opts.version, &opts.target).into_bytes(),
        0o644,
    ));
    let readme = fs::read(opts.template_dir.join("README.txt"))
        .map_err(|e| format!("读取模板 README.txt 失败：{e}"))?;
    entries.push(ZipEntry::file("README.txt", readme, 0o644));

    // 3) 示例配置 + 示例主题 + 示例应用
    let example_config = fs::read(
        opts.template_dir
            .join("config")
            .join("hivepost.example.json"),
    )
    .map_err(|e| format!("读取示例配置失败：{e}"))?;
    entries.push(ZipEntry::file(
        "config/hivepost.example.json",
        example_config,
        0o644,
    ));
    for sub in ["themes", "apps"] {
        let root = opts.template_dir.join(sub);
        if root.is_dir() {
            walk_tree(&root, &format!("{sub}/"), &mut entries)?;
        }
    }

    // 4) 内置官方插件（作为站点 plugins/ 的初始内容，覆盖升级时随包更新）
    let mut plugin_dirs: Vec<String> = fs::read_dir(&opts.plugins_dir)
        .map_err(|e| format!("读取内置插件目录失败：{e}"))?
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().is_dir())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    plugin_dirs.sort();
    for dir in plugin_dirs {
        walk_tree(
            &opts.plugins_dir.join(&dir),
            &format!("plugins/{dir}/"),
            &mut entries,
        )?;
    }

    // 5) 空目录（运行时也会按需创建，这里让解压后的目录结构一目了然）
    for dir in [
        "config", "data", "themes", "plugins", "apps", "backups", "logs",
    ] {
        entries.push(ZipEntry::dir(dir));
    }

    // 安全约束：发行包绝不携带站点配置或用户数据。
    for entry in &entries {
        if entry.name == "config/hivepost.json" {
            return Err("发行包不得包含 config/hivepost.json".into());
        }
        for user_dir in ["data/", "backups/", "logs/"] {
            if entry.name.starts_with(user_dir) && entry.name != user_dir {
                return Err(format!("发行包不得包含用户数据目录内容：{}", entry.name));
            }
        }
    }
    Ok((entries, template))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// 打包并写出 `<out_dir>/hivepost-server-<version>-<target>.zip` 及 `.sha256` 校验文件。
pub fn package_site(opts: &PackOptions) -> Result<PackResult, String> {
    let (entries, template) = collect_entries(opts)?;
    let entry_count = entries.len();
    let bytes = build_zip(&entries)?;
    let sha256 = sha256_hex(&bytes);
    fs::create_dir_all(&opts.out_dir)
        .map_err(|e| format!("创建输出目录失败（{}）：{e}", opts.out_dir.display()))?;
    let zip_name = format!("hivepost-server-{}-{}.zip", opts.version, opts.target);
    let zip_path = opts.out_dir.join(&zip_name);
    fs::write(&zip_path, &bytes)
        .map_err(|e| format!("写入发行包失败（{}）：{e}", zip_path.display()))?;
    let sha256_path = opts.out_dir.join(format!("{zip_name}.sha256"));
    fs::write(&sha256_path, format!("{sha256}  {zip_name}\n"))
        .map_err(|e| format!("写入校验文件失败（{}）：{e}", sha256_path.display()))?;
    Ok(PackResult {
        zip_path,
        sha256_path,
        sha256,
        entry_count,
        zip_bytes: bytes.len(),
        template,
    })
}

/// 读取 `packages/server/Cargo.toml` 里 hivepost-server 的版本号。
pub fn read_server_version(server_manifest: &Path) -> Result<String, String> {
    let raw = fs::read_to_string(server_manifest)
        .map_err(|e| format!("读取 {} 失败：{e}", server_manifest.display()))?;
    let mut in_package = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed == "[package]" {
            in_package = true;
            continue;
        }
        if trimmed.starts_with('[') {
            in_package = false;
        }
        if in_package {
            if let Some(rest) = trimmed.strip_prefix("version") {
                if let Some(value) = rest.trim().strip_prefix('=') {
                    let version = value.trim().trim_matches('"');
                    if !version.is_empty() {
                        return Ok(version.to_string());
                    }
                }
            }
        }
    }
    Err(format!(
        "在 {} 的 [package] 里找不到 version",
        server_manifest.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zipfmt::read_zip;
    use tempfile::tempdir;

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .to_path_buf()
    }

    fn opts_with_fake_bins(bin_dir: &Path, out_dir: &Path) -> PackOptions {
        let root = repo_root();
        PackOptions {
            version: "9.8.7".into(),
            target: "test-x64".into(),
            bin_dir: bin_dir.to_path_buf(),
            template_dir: root.join("packages/server/site-template"),
            plugins_dir: root.join("packages/core/plugins"),
            out_dir: out_dir.to_path_buf(),
        }
    }

    #[test]
    fn real_template_and_plugins_pass_verification() {
        let root = repo_root();
        let report = verify_template(
            &root.join("packages/server/site-template"),
            &root.join("packages/core/plugins"),
        )
        .expect("仓库内站点模板与内置插件应通过校验");
        assert!(report.themes.iter().any(|id| id == "hivepost-sample"));
        assert!(report.apps.iter().any(|id| id == "hivepost-sample"));
        for id in [
            "fact-log",
            "user-admin",
            "notes",
            "public-notice",
            "task-receipt",
        ] {
            assert!(report.plugins.iter().any(|p| p == id), "缺少内置插件 {id}");
        }
        assert!(report
            .config_example
            .database_url
            .contains("sslmode=disable"));
    }

    #[test]
    fn template_containing_installed_config_or_user_data_is_rejected() {
        let root = repo_root();
        let tmp = tempdir().unwrap();
        let template = tmp.path().join("template");
        copy_dir_all(&root.join("packages/server/site-template"), &template);
        fs::write(template.join("config/hivepost.json"), r#"{"schema":1}"#).unwrap();
        let err = verify_template(&template, &root.join("packages/core/plugins")).unwrap_err();
        assert!(err.contains("config/hivepost.json"), "{err}");

        fs::remove_file(template.join("config/hivepost.json")).unwrap();
        fs::create_dir_all(template.join("data")).unwrap();
        fs::write(template.join("data/user.txt"), "x").unwrap();
        let err = verify_template(&template, &root.join("packages/core/plugins")).unwrap_err();
        assert!(err.contains("data"), "{err}");
    }

    #[test]
    fn package_layout_is_complete_deterministic_and_never_ships_user_data() {
        let tmp = tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let suffix = exe_suffix();
        fs::write(
            bin_dir.join(format!("{SERVER_BIN}{suffix}")),
            vec![b'S'; 2048],
        )
        .unwrap();
        fs::write(bin_dir.join(format!("{OPS_BIN}{suffix}")), vec![b'O'; 512]).unwrap();

        let out = tmp.path().join("out");
        let opts = opts_with_fake_bins(&bin_dir, &out);
        let first = package_site(&opts).expect("打包应成功");
        let second = package_site(&opts).expect("重复打包应成功");
        assert_eq!(first.sha256, second.sha256, "zip 应可复现");
        assert!(first
            .zip_path
            .ends_with("hivepost-server-9.8.7-test-x64.zip"));
        assert!(first.sha256_path.is_file());
        let sidecar = fs::read_to_string(&first.sha256_path).unwrap();
        assert!(sidecar.starts_with(&first.sha256));
        assert!(sidecar.contains("hivepost-server-9.8.7-test-x64.zip"));

        let bytes = fs::read(&first.zip_path).unwrap();
        let parsed = read_zip(&bytes).unwrap();
        let names: Vec<&str> = parsed.iter().map(|(n, _)| n.as_str()).collect();
        for expected in [
            format!("{SERVER_BIN}{suffix}").as_str(),
            format!("{OPS_BIN}{suffix}").as_str(),
            "VERSION",
            "README.txt",
            "config/hivepost.example.json",
            "themes/hivepost-sample/theme.json",
            "apps/hivepost-sample/app.json",
            "plugins/fact-log/plugin.json",
            "plugins/notes/app/index.js",
            "data/",
            "backups/",
            "logs/",
            "config/",
            "themes/",
            "plugins/",
            "apps/",
        ] {
            assert!(names.contains(&expected), "发行包缺少条目：{expected}");
        }
        assert!(!names.contains(&"config/hivepost.json"));
        assert!(!names
            .iter()
            .any(|n| n.starts_with("data/") && *n != "data/"));

        let server_data = &parsed
            .iter()
            .find(|(n, _)| *n == format!("{SERVER_BIN}{suffix}"))
            .unwrap()
            .1;
        assert_eq!(server_data.len(), 2048);
        let version = &parsed.iter().find(|(n, _)| n == "VERSION").unwrap().1;
        let version_text = String::from_utf8_lossy(version);
        assert!(version_text.contains("version=9.8.7"), "{version_text}");
        assert!(version_text.contains("target=test-x64"), "{version_text}");
        assert!(
            version_text.contains(&format!(
                "siteStateSchema={}",
                hivepost_host::site_upgrade::SITE_STATE_SCHEMA
            )),
            "{version_text}"
        );
    }

    #[test]
    fn reads_server_version_from_manifest() {
        let root = repo_root();
        let version = read_server_version(&root.join("packages/server/Cargo.toml")).unwrap();
        let parts: Vec<&str> = version.split('.').collect();
        assert_eq!(parts.len(), 3, "版本号应为 x.y.z：{version}");
        assert!(parts
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit())));
    }

    fn copy_dir_all(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let to = dst.join(entry.file_name());
            if entry.path().is_dir() {
                copy_dir_all(&entry.path(), &to);
            } else {
                fs::copy(entry.path(), &to).unwrap();
            }
        }
    }
}
