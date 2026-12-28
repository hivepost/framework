//! `cargo run -p xtask -- <命令>`：HivePost 仓库任务入口。
//!
//! 命令：
//! - `package-server`：构建（可选）并打包 hivepost-server 站点 zip 发行包
//!   （程序 + 内置资产 + 示例 config/themes/plugins/apps）；缺省输出到 `<repo>/release/server/`。
//! - `verify-template`：只校验站点模板与内置插件，不打包。

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use xtask::pack::{
    package_site, platform_target, read_server_version, PackOptions, OPS_BIN, SERVER_BIN,
};
use xtask::template::verify_template;

const USAGE: &str = "\
用法:
  cargo run -p xtask -- package-server [选项]
  cargo run -p xtask -- verify-template

package-server 选项:
  --profile <name>     二进制所在构建目录（默认 release；debug 用于本地快速验证）
  --skip-build         不调用 cargo build，直接使用已有二进制
  --bin-dir <dir>      直接指定二进制目录（隐含 --skip-build）
  --out-dir <dir>      输出目录（默认 <repo>/release/server）
  --template-dir <dir> 站点模板目录（默认 <repo>/packages/server/site-template）
  --plugins-dir <dir>  内置插件目录（默认 <repo>/packages/core/plugins）
  --version <x.y.z>    覆盖版本号（默认读 packages/server/Cargo.toml）
  -h, --help           显示帮助";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask 位于仓库根下的 xtask/")
        .to_path_buf()
}

fn take_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("{flag} 缺少取值"))
}

fn run_verify(root: &Path, template_dir: &Path, plugins_dir: &Path) -> Result<(), String> {
    let report = verify_template(template_dir, plugins_dir)?;
    println!(
        "模板校验通过（{}）：主题 {:?}，应用 {:?}，内置插件 {} 个",
        root.display(),
        report.themes,
        report.apps,
        report.plugins.len()
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let root = repo_root();
    let command = args[0].as_str();
    let mut profile = "release".to_string();
    let mut skip_build = false;
    let mut bin_dir: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut template_dir = root.join("packages/server/site-template");
    let mut plugins_dir = root.join("packages/core/plugins");
    let mut version_override: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--profile" => match take_value(&args, &mut i, "--profile") {
                Ok(value) => profile = value,
                Err(e) => return fail(&e),
            },
            "--skip-build" => skip_build = true,
            "--bin-dir" => match take_value(&args, &mut i, "--bin-dir") {
                Ok(value) => {
                    bin_dir = Some(PathBuf::from(value));
                    skip_build = true;
                }
                Err(e) => return fail(&e),
            },
            "--out-dir" => match take_value(&args, &mut i, "--out-dir") {
                Ok(value) => out_dir = Some(PathBuf::from(value)),
                Err(e) => return fail(&e),
            },
            "--template-dir" => match take_value(&args, &mut i, "--template-dir") {
                Ok(value) => template_dir = PathBuf::from(value),
                Err(e) => return fail(&e),
            },
            "--plugins-dir" => match take_value(&args, &mut i, "--plugins-dir") {
                Ok(value) => plugins_dir = PathBuf::from(value),
                Err(e) => return fail(&e),
            },
            "--version" => match take_value(&args, &mut i, "--version") {
                Ok(value) => version_override = Some(value),
                Err(e) => return fail(&e),
            },
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other => return fail(&format!("未知参数：{other}\n\n{USAGE}")),
        }
        i += 1;
    }

    match command {
        "verify-template" => match run_verify(&root, &template_dir, &plugins_dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(&e),
        },
        "package-server" => {
            let version = match version_override {
                Some(value) => value,
                None => match read_server_version(&root.join("packages/server/Cargo.toml")) {
                    Ok(value) => value,
                    Err(e) => return fail(&e),
                },
            };
            let resolved_bin_dir = match bin_dir {
                Some(dir) => dir,
                None => {
                    if !skip_build {
                        if let Err(e) = build_binaries(&root, &profile) {
                            return fail(&e);
                        }
                    }
                    root.join("target").join(&profile)
                }
            };
            let out = out_dir.unwrap_or_else(|| root.join("release").join("server"));
            let target = platform_target();
            let opts = PackOptions {
                version: version.clone(),
                target: target.clone(),
                bin_dir: resolved_bin_dir.clone(),
                template_dir: template_dir.clone(),
                plugins_dir: plugins_dir.clone(),
                out_dir: out,
            };
            match package_site(&opts) {
                Ok(result) => {
                    println!("发行包已生成：{}", result.zip_path.display());
                    println!(
                        "  版本 {} · 平台 {} · {} 个条目 · {} 字节（{:.2} MiB）",
                        version,
                        target,
                        result.entry_count,
                        result.zip_bytes,
                        result.zip_bytes as f64 / (1024.0 * 1024.0)
                    );
                    println!(
                        "  模板：示例主题 {:?}，示例应用 {:?}，内置插件 {} 个",
                        result.template.themes,
                        result.template.apps,
                        result.template.plugins.len()
                    );
                    println!("  SHA-256：{}", result.sha256);
                    println!("  校验文件：{}", result.sha256_path.display());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        other => fail(&format!("未知命令：{other}\n\n{USAGE}")),
    }
}

fn build_binaries(root: &Path, profile: &str) -> Result<(), String> {
    let mut command = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    command
        .current_dir(root)
        .args(["build", "-p", "hivepost-server", "--bins"]);
    if profile == "release" {
        command.arg("--release");
    } else if profile != "debug" && profile != "dev" {
        command.args(["--profile", profile]);
    }
    println!(
        "构建程序：cargo build -p hivepost-server --bins{}",
        if profile == "release" {
            " --release"
        } else if profile == "debug" {
            ""
        } else {
            " --profile <profile>"
        }
    );
    let status = command
        .status()
        .map_err(|e| format!("启动 cargo build 失败：{e}"))?;
    if !status.success() {
        return Err(format!(
            "cargo build 失败（退出码 {}）；可用 --skip-build 复用已有二进制",
            status.code().unwrap_or(-1)
        ));
    }
    let _ = (SERVER_BIN, OPS_BIN);
    Ok(())
}

fn fail(message: &str) -> ExitCode {
    eprintln!("错误：{message}");
    ExitCode::from(1)
}
