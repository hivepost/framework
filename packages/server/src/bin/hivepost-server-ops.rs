//! `hivepost-server-ops` 可执行入口：整实例备份 / 离线校验 / 恢复与平台运维命令。

use std::process::ExitCode;

fn main() -> ExitCode {
    hivepost_server::ops::run()
}
