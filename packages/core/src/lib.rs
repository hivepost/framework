#![allow(
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::needless_range_loop
)]

pub mod acceptance;
pub mod action;
pub mod app_run;
pub mod auth;
pub mod backup;
pub mod bundle;
pub mod capability;
pub mod digest;
pub mod engine;
pub mod error;
pub mod event_log;
pub mod identity_signer;
pub mod jobs;
pub mod js_runtime;
pub mod kernel;
pub mod layout;
pub mod manifest;
pub mod mcp;
pub mod publish;
pub mod publisher;
pub mod registry_sync;
pub mod review;
pub mod state_lifecycle;
pub mod sync;
pub mod sync_outbox;
pub mod sync_relay;
pub mod vault;
pub mod workspace_vault;

pub use error::KernelError;

/// 共享工作台静态资源：桌面宿主（Electron）与服务器宿主编译/加载同一份控制台页面。
pub mod web_assets {
    pub const INDEX_HTML: &str = include_str!("../workbench/index.html");
    pub const APP_JS: &str = include_str!("../workbench/app.js");
    pub const STYLE_CSS: &str = include_str!("../workbench/style.css");
    pub const PANEL_SDK_JS: &str = include_str!("../workbench/panel-sdk.js");
}
