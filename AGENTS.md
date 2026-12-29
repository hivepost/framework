# AGENTS · hivepost/framework

- 本仓是 HivePost 开源产品（内核 + 壳 + 主题/插件/应用 + 平台底座）：`packages/core`（内核）、`packages/workspace-*`（工作区原语）、`packages/host`（站点/配置/应用清单/主题/通用宿主 HTTP API/通用产品壳）、`packages/server`（通用服务器宿主与 PostgreSQL 平台底座、`hivepost-server` / `hivepost-server-ops`）；产品域实现与产品测试不放进本仓。
- 产品接入只走扩展点：`hivepost_server::ext::ServerProduct`（品牌/内核扩展/备份域/单用户路由/工作区路由/上下文运行器/一方应用）、`hivepost_host::api::register_capability_resolver`、`register_default_builtin_theme`、`HIVEPOST_*` 环境变量。
- 模块边界：宿主通过 trait 注入扩展（`AppRunExtension`、`BackupDomain`、`StateAudit`、`IdentitySigner`）；未注入时保持 fail-closed（`domain.service-unavailable`）。
- `packages/{core,host,server}/src`、`packages/host/workbench` 与 `packages/workspace-core/src` 保持零产品域词与产品名（包括环境变量、schema、备份格式字面量）。
- 发行包：`cargo run -p xtask -- package-server --profile release` 产出 `release/server/hivepost-server-<版本>-<平台>.zip`（程序 + 内置官方插件 + `packages/server/site-template/` 示例 config/theme/app + README；不含 `config/hivepost.json` 与用户数据）。`packages/server/site-template/` 与 `packages/core/plugins/` 由 xtask 校验（示例配置/主题/应用/插件清单必须合法），覆盖升级的站点状态与迁移在 `packages/host/src/site_upgrade.rs`。
- 进度账：每完成一个切片在 `docs/journal.md` 最上方追加一条（做了什么 / 验证 / 提交 / 下一步，4–5 行）；HivePost 的切片只在 hivepost 提交，不往其它仓库写进度记录。
- 发版节奏：版本号与 tag 只在用户明确要求发版时统一升级并打 tag（一次带上自上次 tag 以来的全部切片）；平时切片不 bump 各包 `Cargo.toml` 版本、不打 tag、不推 Release。
- CI 与发版：`.github/workflows/ci.yml` 与本地收口门禁一致（fmt / clippy `-D warnings` / `cargo test --workspace` + PostgreSQL 17 service / `xtask verify-template`）；推 `v*` tag 触发 `.github/workflows/release.yml` 产出三平台 zip + `.sha256` 并创建 GitHub Release（`workflow_dispatch` 仅上传产物）。
- 收口门禁：`cargo test --workspace -j 1` 全绿；`cargo fmt --all -- --check`；`cargo clippy --workspace --all-targets -- -D warnings`；`git diff --check`。
