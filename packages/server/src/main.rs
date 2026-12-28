//! `hivepost-server` 可执行入口：通用 HivePost 服务器宿主（不含任何产品扩展）。
//!
//! 产品服务器复用同一宿主：在自身二进制入口先调用
//! `hivepost_server::ext::set_product(...)` 注册产品扩展，再调用 `hivepost_server::entry::run_main()`。

use std::process::ExitCode;

fn main() -> ExitCode {
    hivepost_server::entry::run_main()
}
