#![allow(clippy::too_many_arguments)]

//! `hivepost-server` 的库入口：通用日志/健康探针 +（feature `platform`）服务器端平台底座
//! （S0-1…S0-4：配置/数据库/迁移/平台认证/工作区适配/整实例备份恢复/应用平台），
//! 供宿主与运维二进制及集成测试共享。单用户模式不启用 `platform` feature。

pub mod entry;
pub mod ext;
pub mod health;
pub mod logging;

#[cfg(feature = "platform")]
pub mod first_party_apps;
#[cfg(feature = "platform")]
pub mod ops;
#[cfg(feature = "platform")]
pub mod platform;
#[cfg(feature = "platform")]
pub mod site_host;
