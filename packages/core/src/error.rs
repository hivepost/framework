//! 内核错误类型：统一复用 `hivepost-workspace-core` 的 `KernelError` 定义，
//! 保证工作区纯格式/密码学层与宿主模块使用同一错误类型。

pub use hivepost_workspace_core::error::KernelError;
