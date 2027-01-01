//! 服务器端平台底座：配置校验、PostgreSQL 最小层与迁移器、健康/就绪探针、
//! 结构化日志骨架（S0-1）、平台认证/会话/可配置后台路由（S0-2）、
//! 工作区/插件适配（S0-3）与整实例备份恢复（S0-4）。不含业务域模型。

pub mod admin_plugins;
pub mod agent;
pub mod agent_bridge;
pub mod agent_context;
pub mod api_tokens;
pub mod apps;
pub mod auth;
pub mod backup;
pub mod backup_retention;
pub mod backup_schedule;
pub mod backup_status;
pub mod capability_api;
pub mod config;
pub mod console;
pub mod content;
pub mod db;
pub mod deployment;
pub mod event_api;
pub mod events;
pub mod extension_updates;
pub mod external_users;
pub mod host_tools;
pub mod instance;
pub mod integrations_api;
pub mod media;
pub mod metrics;
pub mod migrations;
pub mod model_gateway;
pub mod notices;
pub mod notify;
pub mod password_policy;
pub mod plugin_blocks;
pub mod privacy;
pub mod profile;
pub mod public_site;
pub mod quota;
pub mod recovery_rate;
pub mod rollback_points;
pub mod routing;
pub mod routing_console;
pub mod site_backup;
pub mod smtp;
pub mod tasks;
pub mod tenant_domains;
pub mod totp;
pub mod updates;
pub mod web;
pub mod webhooks;
pub mod workspace;
pub mod workspace_e2ee;
pub mod workspace_e2ee_http;

pub use crate::health;
pub use crate::logging;

use std::fmt;

/// 平台底座稳定错误码与脱敏消息；不承载任何口令/Cookie/令牌/连接串原文。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformError {
    pub code: &'static str,
    pub message: String,
}

impl PlatformError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn config(message: impl Into<String>) -> Self {
        Self::new("platform.config", message)
    }

    pub fn migration(message: impl Into<String>) -> Self {
        Self::new("platform.migration", message)
    }
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}：{}", self.code, self.message)
    }
}

impl std::error::Error for PlatformError {}
