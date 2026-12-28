//! 工作区保险柜格式与纯密码学层（ADR 0102 / ADR 0107 切片 A）。
//!
//! 纯格式/密码学实现已抽至 `hivepost-workspace-core`（native + wasm32 单一实现），
//! 本模块仅 re-export 保持既有模块路径与公开 API/行为不变；`client` 仍留在内核
//! （CLI 与桌面 NAPI 共用会话门面）。

pub mod client;

pub use hivepost_workspace_core::*;
