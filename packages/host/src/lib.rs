//! HivePost 壳/宿主基础层（开源产品通用部分，零产品域代码）。
//!
//! 模块：
//! - `app_manifest`：应用目录与清单（`app.json`）——只认识清单形状，不认识具体应用；
//! - `theme`：主题装配（内置通用主题 + 应用/外部主题目录 + 用户设置覆盖）；
//! - `site`：WordPress 式站点目录与配置（`config/hivepost.json`、`data/`、`themes/`、`plugins/`、`apps/`、`backups/`、`logs/`）；
//! - `site_upgrade`：站点状态与覆盖升级自动迁移（`data/site-state.json`、降级拒绝、站点迁移链）；
//! - `update_manifest`：更新清单契约 v1（签名发布元数据解析、范围校验与 Ed25519 验签）。
//!
//! 边界：本 crate 只依赖 `hivepost-core`，不出现任何产品域依赖或产品名；
//! 产品能力通过内核扩展 trait（`BackupDomain` / `StateAudit` / `IdentitySigner` / `AppRunExtension`）注入。

pub mod api;
pub mod app_manifest;
pub mod blocks;
pub mod extension_update_manifest;
pub mod public_page;
pub mod site;
pub mod site_upgrade;
pub mod theme;
pub mod update_manifest;
