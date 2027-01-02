#![allow(dead_code)]

pub mod apps;
pub mod auth;
pub mod pg;
pub mod smtp;

use std::net::TcpListener;
use std::sync::Mutex;

/// 进程内临时端口分配：同一测试二进制并行用例的 `free_port` 若立即复用刚释放的
/// 临时端口，会让多个站点进程争抢同一端口（后来者绑定失败/提前退出导致 `connect refused`）。
/// 串行分配并记录最近端口，避免短时间重复分配；跨进程冲突由调用方/服务绑定重试兜底。
static RECENT_PORTS: Mutex<Vec<u16>> = Mutex::new(Vec::new());

pub fn free_port() -> u16 {
    let mut recent = RECENT_PORTS
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    for _ in 0..256 {
        let probe = TcpListener::bind("127.0.0.1:0").expect("分配临时端口失败");
        let port = probe.local_addr().expect("读取临时端口失败").port();
        drop(probe);
        if recent.contains(&port) {
            continue;
        }
        if recent.len() >= 1024 {
            recent.remove(0);
        }
        recent.push(port);
        return port;
    }
    panic!("无法分配未复用的临时端口");
}
