# HivePost 开发进度账（journal）

> 约定：每完成一个切片，在最上方追加一条（做了什么 / 验证 / 提交 / 下一步，4–5 行）。
> 不搞版本号、快照与文档门禁；HivePost 的切片只提交 hivepost，不往其它仓库写进度记录。

## 2026-12-30 · 4F-1 升级系统：更新通知与站内系统提醒（SMTP 事件 + Agent 提醒收件箱）
- 做了什么：升级生命周期发布宿主事件——`updates.rs` 应用成功发布 `system.upgrade.succeeded`，应用失败发布 `system.upgrade.failed`，自动回滚成功再发布 `system.upgrade.rollback`；`extension_updates.rs` 逐项发布 `extension.update.succeeded/failed`（`extension.update.*` 加入 `core/src/manifest.rs` 的 `HOST_EVENT_KINDS` 白名单，插件可只读订阅）；`notify.rs` 增加更新事件标签与 `is_update_event_kind`，SMTP 通知正文补充扩展类型/ID/阶段/原因/错误码；新增 `server/platform/notices.rs` 站内系统提醒（`data/ops/system-notices.json`，schema 1、0600、原子写、最多 50 条，`push_notice`/`recent_notices`/`summary`/`mark_read`/`mark_all_read`），`events.rs` 对更新/扩展事件自动追加脱敏提醒（版本、阶段、扩展 id、错误码，不含正文/令牌）；`GET /api/console/updates` 暴露 `notifications`（最近更新发信记录）与 `notices`（未读数+最近提醒），`GET /api/console/agent` 暴露 `notices`；新增保护路由 `POST /api/console/notices/{notice_id}/read`、`POST /api/console/notices/read-all`（仅实例管理员 + CSRF，404 `notice.not-found`，审计 `system.notice.read`）；控制台更新页新增「更新通知」卡（站内提醒/单条或全部已读/最近发信记录），Agent 页新增「系统提醒」卡并补中英词条；README 中英与架构基线 §4.4/§8 同步。
- 验证：`notices.rs` 单测（有界保留 50 条/倒序/已读持久化/不存在返回 false/0600/损坏文件回退）；`tests/updates.rs` 扩展断言（可用更新写入站内提醒文件、更新视图 `notices` 未读与 `notifications` 记录 `skipped smtp.unconfigured`、Agent 视图可见提醒、标记已读后未读清零且持久化、未知提醒 404 `notice.not-found`、缺 CSRF 403、成员 403）；`tests/event_contract.rs` 宿主事件白名单 12→14 并断言新事件；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）、`node --check` console.js/i18n.js、`xtask verify-template`、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：4F-2 维护窗口与自动安全更新开关（`updates` 设置扩展、窗口计算、设置接口与审计）；随后 4F-3 自动安全更新任务。

## 2026-12-30 · 4E 升级系统：扩展更新管道（签名清单检查、暂存校验、插件/主题/应用应用与权限确认）
- 做了什么：新增 `packages/host/src/extension_update_manifest.rs`：签名 `extension-update-manifest` v1 契约（channel、publishedAt、extensions[]：kind=plugin/theme/app、id、version、minFromVersion/requiresHost、package{sha256,sizeBytes,url?}、releaseNotes；官方更新公钥 `HIVEPOST_UPDATE_PUBLIC_KEY` Ed25519 验签 fail-closed；重复 kind+id/非法 id/版本/URL/约束校验与签名参考实现）；新增 `server/platform/extension_updates.rs` 并挂载控制台路由 `GET /api/console/updates/extensions`、`POST .../check`、`.../stage`、`.../upload?kind=&id=&version=`（`web.rs` `application/zip` 例外）、`.../apply`（仅实例管理员 + CSRF，`ExtensionOpGuard` 互斥）：检查对比内核插件/主题视图/`server_apps` 版本，执行 requiresHost/minFromVersion/降级门控并写 `data/ops/extension-update-state.json`（0600 原子）与审计 `extension.update.check`，`GET /api/console/updates` 内嵌 `extensionUpdates` 摘要；暂存支持 URL 下载与离线 zip 上传，校验大小/SHA-256、自实现严格 ZIP 解包（stored/deflate、CRC-32、路径穿越/隐藏段/保留目录/重复条目/大小与条目上限）、按类型校验（插件 Manifest+发布者验签+宿主/能力门控、主题 `theme::validate_theme_package_dir`（新增 host 公共校验函数）、应用 `verify_app_package`+平台版本门控），原子落盘 `updates/extensions/<kind>/<id>/<version>/`，审计 `extension.update.start`/失败 `extension.update.fail`；应用单项或批量（≤16，逐项继续）：插件 `kernel.stage_update_from_path` + `confirm_update`（新增权限/信任重置需 `confirmPermissions`，否则 409 `extension.permissions-unconfirmed` 附 `permissionsAdded/trustReset`；数据保留、更新后停用待重新启用），主题备份+原子替换+装配校验失败回退、保留 `data/themes/state.json`，应用复用 `apply_package_from_dir`（`PackageMode::Upgrade` 公开为 pub(crate)；破坏性迁移 `extension.destructive-confirm` 仍走运维 CLI）；成功清理暂存与状态并审计 `extension.update.success`；控制台「扩展更新」卡（离线清单检查、逐项下载暂存/离线上传/应用、权限确认弹窗、批量应用）并补中英词条；README 中英与架构基线 §4.4/§8 同步。
- 验证：host 单测（验签通过/篡改与缺信任根 fail-closed、kind/id/版本/requiresHost/重复条目拒绝）；`tests/extension_updates.rs` 使用真实 PG + 种子发布者注册表 + 签名插件/主题/应用更新包：检查离线签名清单（available/not-installed/downgrade/requires-host/source-too-old）、错签名拒绝与 lastError、视图 `extensionUpdates` 摘要、审计成功/失败、成员 403 与缺 CSRF 403；暂存失败（包内主题 id 不符、摘要/大小不符、缺 CSRF）、URL 下载与离线上传、重复暂存 409；插件新增权限未确认 409 + 确认后版本/数据保留/停用待启用/待确认清除；主题更新版本与资源生效且 `data/themes/state.json` 原样保留；应用 1.0.0→1.1.0 升级；批量主题+应用 2/2 成功与批量部分失败逐项结果；审计 `extension.update.start/success/fail` 校验；`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）、`node --check` console.js/i18n.js、`xtask verify-template`、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：4F 更新页通知/维护窗口/自动安全更新开关（扩展更新通知、SMTP/Agent 提醒、自动安全更新显式开关）；发版等用户指令。

## 2026-12-30 · 4D-2 升级系统：跨平台重启协议（Unix 自重启 + Windows updater helper + 启动收尾）
- 做了什么：`deployment.rs` 新增重启协议：`request_graceful_shutdown_soon`（响应后 120ms 优雅退出、1.5s 兜底强制退出释放端口）、`shutdown_signal` 接入站点 `axum::serve(...).with_graceful_shutdown`；Unix `spawn_self_restart`（按原参数+`--site-dir` 拉起新发布程序并设 `HIVEPOST_RESTART_GRACE_MS=20000`，`bind_listener_with_retry` 期间重试绑定）；Windows `spawn_upgrade_helper`（`hivepost-server __hivepost-upgrade-helper --plan <file>`，`entry.rs` 入口优先分派内部 helper 模式）+ `write_restart_plan`/`acquire_restart_lock`（`data/ops/upgrade-restart.lock` 独占锁，旧进程持有到退出；计划文件 `data/ops/upgrade-restart-plan.json` 0600）+ `run_upgrade_helper`（等待锁释放 → `switch_current` 目录联接切换 → 重定向 `logs/upgrade-restart.log` 拉起新程序 → 写 `data/ops/upgrade-restart-result.json`；失败回退事务 `switched → applied` 并尽力切回原发布）；`updates.rs` 事务新增 `restart: { mode, scheduledAtMs, launchedPid?, helperPid?, planFile? }`，`upgrade_switch` 分支实现 Unix 自重启与 Windows helper 调度（失败回滚 current/终止子进程/清理计划）、审计 `system.upgrade.success` `stage: switched` 增加 `restartMode`/`launchedPid`/`helperPid`；新增 `finalize_restart_on_boot`（`entry.rs` 平台路由装配时调用：识别 `switched` 且 `current == toVersion` 的事务，清理事务与发布临时目录、裁剪旧发布、更新重启结果并审计 `system.upgrade.success` `stage: restarted` 系统身份）；`upgrade` 视图暴露 `restart` 与 `lastRestart`；控制台「部署形态」卡显示最近重启结果，「升级准备」卡显示重启方式/PID，切换按钮提示自动重启并对断网按重启中自动刷新；README 中英与架构基线 §4.4/§8 同步。
- 验证：新增集成测试 `packages/server/tests/upgrade_restart.rs`：updater helper 失败路径（缺发布程序 → 退出非零、结果 `ok:false`、计划清理、事务回退 `applied`）、成功路径（测试进程持锁时 helper 等待不完成 → 释放锁后切换 current、拉起新程序、结果 `ok:true`/`launchedPid`、计划清理、日志落盘、`current` 指向 0.4.0）；端到端切换重启（真实 PG + 真实服务端二进制装入 `releases/0.4.0/`：switch 返回 `switched` 与平台对应 `restart.mode`、旧进程退出、新进程接管同端口、`upgrade.inProgress=false`、`currentRelease=0.4.0`、`lastRestart.ok=true`/`finalizedAtMs>0`、事务清除、审计 `stage: restarted` 且 `actorType: system`）；`tests/upgrade_apply.rs` 适配“切换即重启”（仅保留阶段不符 switch 409 与发布安装/回滚断言，切换/重启链路移到 `upgrade_restart.rs`）；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）全绿、`node --check` console.js/i18n.js、`xtask verify-template`、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：4E 扩展更新管道（插件/主题/应用复用验签+暂存+兼容门控+重新加载与权限确认）；随后 4F 更新页通知/维护窗口/自动安全更新开关。

## 2026-12-30 · 4D-1 升级系统：部署形态识别与发布目录切换协议（releases/<version>/ + current）
- 做了什么：新增 `server/platform/deployment.rs`：部署形态识别（`site`/`systemd`/`container`，`HIVEPOST_DEPLOYMENT` 覆盖，自动识别容器标记与 systemd `INVOCATION_ID`/`JOURNAL_STREAM`）、非站点形态只给重建/重新部署提示（容器重建镜像、systemd 部署后 `systemctl restart`）；`releases/<version>/` 原子安装（临时目录替换、跳过受保护用户路径、Unix 恢复 `hivepost-server*` 可执行位）、最多保留 5 个旧发布且永不删 current 指向的发布、清理 `.tmp-*`/`.old-*`；`current` 指针读取/切换/清理/按 `VERSION` 修复（Unix 相对符号链接原子 rename，Windows 目录联接）；`updates.rs`：`apply` 成功后安装 `releases/<目标版本>/` 写入事务 `release` 并在失败自动回滚时清理；新增 `POST /api/console/updates/upgrade/switch`（要求 `applied`，切 current、事务进入 `switched` 记录 `switchedAtMs`、旧发布清理、审计 `system.upgrade.success` `stage: switched`；`switched` 禁止取消/重复切换，`prepare` 对已切换且 current 匹配的旧事务自动收尾）；容器/systemd 形态 `apply`/`switch` 返回 409 `upgrade.manual-deploy` 且不写站点文件；`GET /api/console/updates` 新增 `deployment: { form, inPlaceUpgrade, restartMode, currentRelease, releases, guidance }`；回滚点快照排除 `releases/` 与 `current` 并在恢复后对齐 `current`（`restore_point_for_upgrade` 同步）；`write_upgrade_file`/回滚点文件恢复在 Unix 恢复程序可执行位；`site_host` 绑定监听走 `bind_listener_with_retry`（`HIVEPOST_RESTART_GRACE_MS` 宽限重试）；控制台「系统 → 更新」新增「部署形态」卡、「切换到新发布」按钮与已切换提示，补中英词条；README 中英与架构基线 §4.4/§8 同步。
- 验证：`deployment` 单测（形态判定覆盖/容器优先、版本标签校验、发布安装/切换/保留清理、悬空 current 修复）；`tests/upgrade_apply.rs` 扩展（应用后发布目录 `releases/0.4.0/` 与事务 `release` 字段、switch 后 `current` 指向 0.4.0/阶段 `switched`/`switchedAtMs`/重复切换与取消 409、回滚清理失败版本发布且 current 仍指 0.4.0、审计 `stage: switched`；容器形态视图 `inPlaceUpgrade=false`/guidance、准备-暂存-解包后 apply 409 `upgrade.manual-deploy` 且不写 VERSION/不建 releases/事务保持可取消/审计 `reason: manual-deploy`、缺 CSRF 403；systemd 形态视图与 systemctl 提示）；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）全绿、`node --check` console.js/i18n.js、`xtask verify-template`、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：4D-2 重启协议（Unix 自重启：spawn 新发布程序 + 端口重试 + 优雅退出；Windows updater helper：等待旧进程退出锁 → 切换 current → 拉起新进程；新进程启动收尾 `switched` 事务与审计）。

## 2026-12-30 · 4C-3 升级系统：解包校验、应用到站点、健康检查与失败自动回滚
- 做了什么：`updates.rs` 事务新增 `unpacked`/`appliedAtMs` 与阶段 `package-unpacked`/`applied`：ZIP 解析重构为 `parse_package_zip`（返回条目元数据，校验本地头/数据边界，禁止 `updates/` 条目），新增 `extract_package_entries`（解出 stored/deflate 条目、校验解压大小与 CRC-32）；新增 `POST /api/console/updates/upgrade/unpack`（要求 `package-staged`，重验暂存包 SHA-256，解包到临时目录后原子替换 `updates/unpacked/<version>/`，校验 `VERSION` 含目标版本、内置插件清单可解析、示例配置与主题 JSON 合法，失败保持 `package-staged` 可重试，审计 `system.upgrade.start` 成功 `stage: package-unpacked` / 失败 `stage: unpacking`）；新增 `POST /api/console/updates/upgrade/apply`（要求 `package-unpacked`，覆盖程序与内置资产并跳过 `config/hivepost.json`、`data/`、`backups/`、`logs/`、`updates/`，程序文件替换失败时改名旧文件回退以兼容运行中可执行文件；随后 `post_apply_health` 检查站点配置/状态、已装插件清单与主题 JSON、宿主站点健康无 error；成功 → `applied`（待重启）、还原维护状态、清理 staging/unpacked、审计 `system.upgrade.success`（含 `restartPending: true`）；失败 → 调 `rollback_points::restore_point_for_upgrade`（新增 `pub(crate)` 入口复用回滚点恢复）自动回滚文件与数据库、还原升级前维护状态、清理升级产物与事务、审计 `system.upgrade.fail`（`reason: apply-failed`、`rolledBack`）与 `system.upgrade.rollback`（`op: restore`、`auto: true`），返回 500 `upgrade.apply-failed`）；`applied` 阶段取消返回 409 `upgrade.state`，下次 `prepare` 自动收尾清理上轮 `applied` 事务；取消在 `package-unpacked` 阶段同时清理解包目录；`upgrade` 视图暴露 `unpacked`/`appliedAtMs`；控制台「升级准备」卡新增「解包并校验」「应用到站点」与已应用待重启提示，补中英词条；README 中英与架构基线 §4.4/§8 同步。
- 验证：新增集成测试 `packages/server/tests/upgrade_apply.rs`（真实 PG + 站点目录模式 + 假更新包源 + 自构造 ZIP）：阶段不符解包/应用 409 `upgrade.state`、暂存包被篡改解包 409 `upgrade.package-hash`、解包成功（`updates/unpacked/0.4.0` 与事务 `package-unpacked`）、应用成功（文件覆盖、用户 `config/hivepost.json` 保留、维护模式还原、staging/unpacked 清理、事务 `applied`、`applied` 取消 409）、内置插件清单非法的包解包 409 `upgrade.package` 且事务保持 `package-staged` 可取消、应用阶段健康检查失败（站点放入非法插件）自动回滚到升级回滚点（VERSION/README 还原、新增文件清理、事务清除、维护状态还原、回滚点保留、`upgrade.apply-failed` 指明回滚点）、审计 `system.upgrade.success`/`system.upgrade.start`（`package-unpacked`/`unpacking`）/`system.upgrade.fail`（`apply-failed`+`rolledBack`）/`system.upgrade.rollback`（`auto: true`）、成员 403 与缺 CSRF 403。`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）全绿、`node --check` console.js/i18n.js、`xtask verify-template`、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：4D 跨平台替换/重启协议（`releases/<version>/` + `current` 切换、Unix 原子切换自重启、Windows updater helper、容器/systemd 提示）。

## 2026-12-30 · 4C-2 升级系统：更新包 staging 推进（下载/离线包上传 + ZIP 结构校验 + 事务 package-staged）
- 做了什么：`updates.rs` 升级事务新增 `packageUrl`/`packageSizeBytes`/`staged`（`StagedPackage`：source/file/bytes/sha256/entries/uncompressedBytes/stagedAtMs），升级准备写入清单包地址与大小；新增 `POST /api/console/updates/upgrade/stage`（JSON `{}`；按事务 `packageUrl` 下载）与 `POST /api/console/updates/upgrade/stage/upload`（原始 ZIP 上传，路由级 `DefaultBodyLimit` 512MiB；`web.rs` `content_type_acceptable` 把该路由加入仅有的两个 `application/zip` 例外之一）；两者仅实例管理员 + CSRF + `UpgradeOpGuard`（并发 409 `upgrade.busy`），要求事务阶段 `rollback-point-ready`（已暂存/其它阶段 409 `upgrade.state`，无事务 409 `upgrade.none`），校验大小与清单一致（409 `upgrade.package-size`）、SHA-256 与验签清单一致（409 `upgrade.package-hash`）、自实现 ZIP 校验（读 EOCD/中央目录/本地文件头：拒绝路径穿越与绝对路径/反斜杠/盘符、重复条目（忽略大小写）、非存储/deflate 压缩方式、ZIP64、单条/总量超限、异常压缩比压缩炸弹、缺 `VERSION` 或 `hivepost-server`(exe) 程序、含 `config/hivepost.json` 或 `data/`/`backups/`/`logs/` 内容；错误码 `upgrade.package`）；通过后原子写入 `updates/staging/<版本>/package.zip` 并把事务推进 `package-staged`（写入失败清理）；失败保持 `rollback-point-ready` 可重试，无包地址 409 `upgrade.source`，下载源错误 502 `upgrade.fetch`；取消升级准备同时清理 `updates/staging/<版本>` 并保留回滚点（审计 `stagedRemoved`）；下载走通用化 `http_get_bytes`（支持更大响应上限与独立超时 120s，chunked/Content-Length 同样限长）；审计 `system.upgrade.start` 记 `stage: package-staged` 成功与 `stage: staging` 失败（仅元信息、不含包正文）；`upgrade` 视图暴露 `packageSizeBytes` 与 `staged`；控制台「升级准备」卡新增「下载并暂存更新包」「离线更新包」文件上传与暂存详情（来源/字节/摘要/条目数/暂存时间）并补中英词条；README 中英与架构基线 §4.4/§8 同步。
- 验证：新增集成测试 `packages/server/tests/upgrade_stage.rs`（真实 PG + 站点目录模式 + 假更新包源 + 自构造 ZIP）：无事务 409 `upgrade.none`；准备后同长度篡改包 409 `upgrade.package-hash` 且事务保持可重试；截断包 409 `upgrade.package-size`；源 500 → 502 `upgrade.fetch`；合法包下载暂存成功（事务 `package-staged`、staged 元数据、`updates/staging/0.4.0/package.zip` 内容一致、事务文件 0600）；重复暂存 409 `upgrade.state`；取消清理 staging 目录并保留回滚点；离线包：无 URL 409 `upgrade.source`、路径穿越 ZIP 409 `upgrade.package`、截断上传 409 `upgrade.package-size`、缺程序 ZIP 409 `upgrade.package`、合法离线包暂存成功（source=offline）；审计 `system.upgrade.start` 含 `package-staged`（feed/offline）成功与各失败码；请求体非法 400；成员 403 与缺 CSRF 403（含上传路由）。`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）全绿、`node --check` console.js/i18n.js、`xtask verify-template`、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：4C-3 暂存包解包校验与事务应用阶段（程序/资产替换计划、健康检查、失败自动回滚到升级回滚点，审计 `system.upgrade.success/fail/rollback`）；随后 4D 跨平台替换/重启。

## 2026-12-30 · 4C-1 升级系统：升级前自动创建回滚点（升级准备/取消 + 升级事务与维护模式）
- 做了什么：`updates.rs` 把 4A 检查抽成可复用的 `resolve_manifest_value` + `evaluate_update`（返回含清单/阻断项的评估结果），新增 `POST /api/console/updates/upgrade/prepare` 与 `POST /api/console/updates/upgrade/abort`（仅实例管理员 + CSRF）：准备先重新执行全量门控（验签/通道/平台/降级/最低来源版本/站点 schema/扩展兼容；阻断返回 409 `update.incompatible` 并附 `blockers`，已最新返回 409 `upgrade.not-available`），再以 `create_new` 原子占位升级锁与事务文件 `data/ops/upgrade-transaction.json`（0600；schema 1：令牌、阶段 `preparing`→`rollback-point-ready`、from/to 版本、通道、包哈希、密钥指纹、准备前维护开关与文案、时间戳；令牌不进视图/审计），记录准备前维护状态后自动开启维护模式（`站点正在升级，请稍候。`），调用 `rollback_points::create_point_with_trigger(state, "upgrade")` 自动创建 `trigger: upgrade` 回滚点（`rollback_points.rs` 新增该入口与 `pub(crate)` 审计辅助，快照排除 `data/ops/upgrade-transaction.json`）；创建回滚点/切换维护/写事务失败会恢复维护状态并清除事务；成功时写 `lastCheck`、审计 `system.upgrade.rollback`（`op: create`、`trigger: upgrade`）与 `system.upgrade.start`（stage/版本/哈希/密钥指纹/回滚点 id），并发准备返回 409 `upgrade.in-progress`；取消读取事务、恢复准备前维护状态（含自定义文案）、删除事务文件、保留回滚点并审计 `system.upgrade.fail`（`reason: aborted`；无事务返回 409 `upgrade.none`）；`GET /api/console/updates` 与检查/准备/取消响应内嵌 `upgrade: { inProgress, transaction }`（不含令牌）；控制台「系统 → 更新」新增「升级准备」卡（阶段徽标、目标版本、升级回滚点、开始时间、取消按钮）并在可用更新卡片提供「开始升级准备（自动创建回滚点）」（离线清单需当场粘贴的原始清单，官方源重新拉取校验），补中英词条；README 中英与架构基线 §4.4/§8 同步。
- 验证：新增集成测试 `packages/server/tests/upgrade_prepare.rs`（真实 PG + 站点目录模式 + 假官方签名密钥）：错签名清单 400 且无事务/回滚点/维护；已安装锁定宿主插件时 409 `update.incompatible` 带 `blockers` 且无副作用；同版本 409 `upgrade.not-available`；有效清单准备成功 → 事务视图 `rollback-point-ready`/目标版本/包哈希/回滚点 id、不回显令牌、事务文件 0600 与 32 位 hex 令牌且不含更新日志正文、维护模式开启为升级提示、自动回滚点 `trigger=upgrade` 且校验通过、审计 `system.upgrade.start` 成功与失败、`system.upgrade.rollback` `trigger=upgrade` 且审计不含更新日志正文/令牌；进行中再次准备 409 `upgrade.in-progress` 不新增回滚点；取消后事务清除、维护关闭、升级回滚点保留，重复取消 409 `upgrade.none`；准备前开启自定义维护时准备期间为升级提示、取消后还原原开关与原文案；请求体非法 400；成员 403 与缺 CSRF 403。`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）全绿、`node --check` console.js/i18n.js、`xtask verify-template`、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：4C-2 更新包 staging（`updates/` 路径/大小校验、SHA-256 与验签解包）、事务阶段推进与健康检查、失败自动回滚到升级回滚点并审计 `system.upgrade.success/fail/rollback`；随后 4D 跨平台替换/重启。

## 2026-12-30 · 4B 升级系统：宿主内部回滚点（数据库逻辑快照 + 站点文件快照，加密校验与恢复）
- 做了什么：新增 `server/platform/rollback_points.rs` 并挂载保护路由 `GET/POST /api/console/updates/rollback-points`、`GET/DELETE .../{id}`、`POST .../{id}/verify`、`POST .../{id}/restore`（仅实例管理员 + CSRF）：每个回滚点存 `data/ops/rollback-points/<pointId>/`（`manifest.json` 带 HMAC-SHA256 MAC、`database.bin`、`files.bin`；0600、原子写、索引 `index.json`、最多保留 5 个超出淘汰最旧）；宿主临时密钥 `data/ops/rollback-key`（32 字节随机 hex、0600、首次使用生成，仅宿主持有、API/审计/状态不回显、不进用户备份/不进快照），经 HKDF-SHA256 派生 AES-256-GCM 与 HMAC 密钥；快照先 gzip 再加密，二进制容器 `HPRBFILE1` 存站点文件（`VERSION`、`config/`、`themes/`、`plugins/`、`apps/`、`data/` 本机状态等；排除 `backups/`、`logs/`、`updates/`、`data/ops/rollback-points/` 与宿主密钥；大小/数量上限、拒绝符号链接与路径穿越）；`backup.rs` 抽出 `import_platform_payload_in_tx` 并新增 `export_platform_snapshot` / `validate_platform_snapshot` / `restore_platform_snapshot`（复用平台表 + 应用数据闭包导出语义；恢复在单事务内 `DROP SCHEMA hivepost_platform` 与全部 `hivepost_app_*` 后按快照重建导入，失败整事务回滚）；恢复流程：完整校验（密钥 → 清单 MAC → 密文摘要 → 解密 gzip → 明文摘要 → 数据库结构 → 文件容器/路径）→ 内存留存恢复前文件快照 → 自动开启维护模式（原状态与文案记录）→ 替换站点文件并移除快照外新增文件 → 单事务恢复数据库（失败回退文件）→ 还原恢复前维护状态；失败回退并返回 `rollback.restore`，密钥缺失 `rollback.key`，篡改 `rollback.corrupt`，并发 `rollback.busy`，不存在 `rollback.not-found`，请求体非法 `rollback.request`；每次操作审计 `system.upgrade.rollback`（`detail.op = create|verify|restore|delete`，只记 id/摘要/计数与耗时）；`console.rs` 增 `set_maintenance_status` 并把 `backup_database_url` 提为 `pub(crate)`；`updates.rs` 的 `GET /api/console/updates` 与检查响应内嵌 `rollback` 摘要（`capable`/`keyReady`/`maxPoints`/`count`/`latest`/`points`）；控制台「系统 → 更新」页新增「回滚点」卡（列表、创建、校验、恢复、删除，带确认对话框与建议重启提示），补中英词条；README 中英与架构基线 §3/§4.4/§8 同步。
- 验证：新增集成测试 `packages/server/tests/rollback_points.rs`（真实 PG + 站点目录模式）：更新视图回滚点摘要（capable/keyReady/count/latest）、创建回滚点落盘（密钥/索引/清单 0600、清单与索引不含文件正文与密钥）、列表/详情/校验通过、篡改 `files.bin` 后 verify/restore 均 `rollback.corrupt` 且站点文件不动、删除宿主密钥 `rollback.key`、替换密钥被清单 MAC 拒绝、还原后通过；篡改数据库（新增账号）+ 改/删/增站点文件 + 开启维护模式后恢复 → 文件与数据库一致回滚（临时账号登录失败、被删文件还原、新增文件移除）、`backups/` 排除目录保持不动、回滚点自身与密钥保留、恢复前维护状态还原并可关闭；404/400/删除校验；审计覆盖 create/verify/restore/delete 成功与 failure 且不含文件正文/密钥；成员 403 与缺 CSRF 403；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）全绿、`node --check` console.js/i18n.js、`xtask verify-template`、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：4C 更新引擎事务（`updates/` staging 路径/大小校验与验签解包、升级锁、升级前自动创建 `trigger: upgrade` 回滚点、维护模式、健康检查与失败自动回滚、审计 `system.upgrade.start/success/fail/rollback`）；随后 4D 跨平台替换/重启与 4E 扩展更新管道。

## 2026-12-30 · 4A 升级系统：更新清单契约与兼容门控（更新检查 + 控制台「更新」页）
- 做了什么：新增 `host/src/update_manifest.rs`（`update-manifest` v1 契约：schema/channel(stable/security)/version/minFromVersion/schemaRange/platforms/package(sha256+sizeBytes+可选 url)/releaseNotes/publishedAt + Ed25519 `signature`（去掉签名后 JCS 规范化验签，复用 `core::digest::verify_signature`），严格形状/范围校验与稳定错误码 `update.manifest`/`update.signature`/`update.trust-root`）；新增 `server/platform/updates.rs` 并挂载保护路由 `GET /api/console/updates`、`POST /api/console/updates/check`（仅实例管理员 + CSRF）：信任根 `HIVEPOST_UPDATE_PUBLIC_KEY`（SPKI base64url，逗号分隔）、官方源 `HIVEPOST_UPDATE_FEED_URL`（http/https 拉取，含 Content-Length 与 chunked 解码、大小上限），离线清单优先；门控顺序：验签 → 通道一致 → 目标平台 → 降级拒绝（`update.downgrade`）→ 最低来源版本（`update.source-too-old`）→ 站点 schema（损坏 `update.state`、超前 fail-closed `update.state-ahead`、区间 `update.schema-range`）→ 已安装扩展兼容（内核已装插件 `hostVersion`、`server_apps` 平台应用 `platformVersion`，`apps/manifest.rs` 增 `platform_version_allows`）→ 阻断状态 `blocked` + `blockers`；状态落 `data/ops/update-state.json`（0600、原子写：`lastCheck`/`lastError`/`announcedVersion`）；通道偏好存 `console/settings.json` 的 `updates.channel`；每次检查审计 `system.update.check`（只记通道/来源/状态/版本/包哈希/密钥指纹/阻断数，不记更新日志正文）；新版本首次可用时发布 `system.upgrade.available`（同版本只公告一次，沿用现有升级通知订阅）；控制台新增「系统 → 更新」页（当前站点/通道选择/信任根状态与指纹/官方源状态/离线清单粘贴校验/最近检查结果与兼容性检查、阻断项/最近失败）并补 CSS 与中英词条；README 中英与架构基线 §3/§4.4/§8 同步。
- 验证：新增单元测试（`update_manifest` 验签/篡改/未知字段/范围非法/版本比较；`updates` URL 解析与 HTTP/分块响应解析）与集成测试 `packages/server/tests/updates.rs`（真实 PG + 假官方更新源 + 假密钥）：视图不泄露公钥原文、非信任密钥与篡改清单一律 `update.signature` 拒绝且不发布可用事件、降级/来源过低/schema 区间/schema 超前/通道不符均按码拒绝、同版本 `up-to-date`、已安装锁定宿主插件（`hostVersion ^0.3.0`）阻断 0.4.0 并有 `blockers`、卸载后 `available` 且 `system.upgrade.available` 只发布一次、官方源 chunked 拉取成功、通道切换持久化、源 500 → `update.fetch`、审计含成功/失败记录且不含更新日志正文、状态文件 0600、成员 403 与缺 CSRF 403；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）全绿、`node --check` console.js/i18n.js、`xtask verify-template`、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：4B 回滚点（数据库逻辑快照 + 程序/站点文件清单快照，宿主临时密钥保护，创建/校验/恢复 API 与 `system.upgrade.rollback` 审计）；随后 4C 更新引擎事务（staging 校验、升级锁、维护模式、健康检查与失败自动回滚）。

## 2026-12-30 · 3C Agent 桌面桥契约 v1（本地能力与保险柜解密执行路由）
- 做了什么：新增 `server/platform/agent_bridge.rs` 与 `PlatformWebState.bridge`（状态 `data/ops/agent-bridge.json`：0600、原子写、文件签名跨进程重载、最多 8 节点/40 任务）：控制台配对 API `GET /api/console/agent/bridge`、`POST .../bridge/nodes`（节点令牌 `hbnode_*` 只回显一次、状态仅存 SHA-256，审计 `agent.bridge.node.create`）、`DELETE .../bridge/nodes/{node_id}`（撤销令牌并让在途任务失败）、`GET .../bridge/jobs/{job_id}`、`POST .../jobs/{id}/approve|deny`（审计 `agent.bridge.approve/deny`，不记输入正文）；公开节点契约端点（Bearer 节点令牌，缺/错统一 401 `bridge.auth`）：`POST /api/agent-bridge/v1/register`（声明 1–16 个本地能力：id/title/purpose/sideEffect/vault/可选 input schema；审计 `agent.bridge.node.register`）、`POST /api/agent-bridge/v1/poll`（领取已批准任务 `queued→claimed`）、`POST /api/agent-bridge/v1/jobs/{job_id}/result`（`completed` 带 result 或 `failed` 带 error.message；`vault: true` 能力强制结果为 JSON 对象即脱敏摘要对象，输入载荷在结束/拒绝/撤销后清理，结果正文在回填模型后清理只留 SHA-256/字节数）。`agent.rs` 工具目录合并已注册节点能力为 `desktop__<nodeId>__<capabilityId>`（`sourceType: desktop`、`bridge`/`vault` 标记，保险柜能力描述注明本地解密只回传摘要），模型调用经 `agent_bridge::request_job` 登记 `bridge-*` 待确认任务（始终人工批准、不参与 `auto-read-host`），`resolve_pending` 按 `bridge-` 前缀解析结果/失败/拒绝/过期回填模型，运行取消时终止在途桥任务；`web.rs` 挂载控制台路由与公开节点路由；控制台 Agent 页新增「桌面桥」卡（节点列表/能力标签/撤销/生成节点令牌一次性展示、最近桥任务与批准/拒绝）及审批框对桥任务的分态操作（批准、拒绝、刷新状态、继续运行），补 CSS 与中英词条；README 与架构基线同步。
- 验证：新增集成测试 `packages/server/tests/agent_bridge.rs`（真实 PG + 假模型 + 假节点）：配对令牌只回显一次且状态/视图/审计不含令牌明文、节点注册鉴权 401/200、Agent 工具目录出现 `desktop__node-000001__vault-note` 且模型工具定义含保险柜说明、模型请求保险柜能力生成 `bridge-*` 待确认任务且未批准前 poll 领取不到、批准后队列/重复批准 409、节点 poll 领取含输入、保险柜能力非对象结果 400 `bridge.result`、提交脱敏摘要对象成功且完成后 input 清理/仅留 resultSha256+resultBytes、继续运行回填摘要并完成、拒绝路径回填 `capability.denied`、撤销节点后令牌 401/工具消失/调用已撤销工具即时回填 `capability.not-found`、审计含五类 `agent.bridge.*` 且不含令牌/输入明文/结果正文、状态文件不含令牌与正文、成员 403 与缺 CSRF 403；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）407 passed / 0 failed / 1 ignored、`node --check` console.js/i18n.js、`xtask verify-template`、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：Agent 上下文检索与对话/任务界面完善（流式输出、会话搜索等）；随后升级系统（§4）；或进入架构完成后的旗舰场景验收。

## 2026-12-30 · 3B Agent 运行生命周期与定时任务调度（取消/重试 + agent.scheduled 接入 tasks.rs）
- 做了什么：`server/platform/agent.rs` 增运行生命周期接口——`POST .../runs/{run_id}/cancel`（取消等待审批或进行中运行：状态置 `cancelled`、拒绝全部待确认调用（宿主工具 `host_tools::decide`、插件动作 `kernel.decide_capability_invocation`）、为每个待确认调用补齐 `agent.cancelled` 工具占位、发布新事件 `agent.run.cancelled`、审计 `agent.run.cancelled`）、`POST .../runs/{run_id}/retry`（仅最近一次 `failed`/`cancelled` 运行：补齐缺失工具结果占位保证对话对模型合法、创建新运行并记 `retriedFrom`、重新驱动模型/工具闭环、审计 `agent.run.retry`），已完成运行取消/重试 409 `agent.run-state`；新增 Agent 定时任务定义（`agent.json` 的 `scheduledTasks`，标题/提示词/间隔 1–168 小时/启停/专属对话/上次运行，最多 8 个）与控制台接口 `POST /api/console/agent/scheduled`、`POST/DELETE .../{task_id}`、`POST .../{task_id}/run`（立即执行，审计 `agent.scheduled.create/update/delete/run` 不记提示词正文），每次执行在专属对话追加提示词并驱动闭环（受 `toolPolicy` 约束）；`tasks.rs` 新增内置任务 `agent.scheduled`（有启用定时任务时每小时检查，调用 `agent::run_scheduled_in_ops` 在 ops 进程按各自 `lastRunAtMs`+间隔执行到期任务，构造最小平台状态：平台数据库 + 内核 + 本机状态，返回 `detail.tasks` 汇总；无到期任务不连模型；失败/网关未配置映射稳定错误码；所在对话仍有等待审批运行则跳过）；`AgentStore` 增加文件签名检测，在每次加锁访问前重载被 ops 等其它进程改写的 `agent.json`；`core/manifest.rs` 白名单新增 `agent.run.cancelled`；控制台 Agent 页增运行历史（状态/轮数/Token/错误、最新运行的取消与重试按钮）与「定时任务」卡（列表、立即执行/启停/删除、新增表单），补 CSS 与中英词条；README 与架构基线同步。
- 验证：`packages/server/tests/agent_gateway.rs` 扩展（真实 PG + 假模型服务 + 真实 ops CLI）：取消等待审批运行后状态 cancelled/待确认调用 denied/补齐工具占位/事件日志含 `agent.run.cancelled`；取消后重试生成 `retriedFrom` 新运行并完成；已完成运行取消与重试 409；失败运行（模型 401）重试恢复完成；定时任务创建/校验（空标题 400）、立即执行在专属对话完成并更新 lastRunAtMs/lastStatus、ops `task-run --task agent.scheduled` 执行另一个到期任务（返回 completed、对话在服务端可见、提示词与回复入库）、二次运行无到期任务不调用模型、控制台任务页含 `agent.scheduled`、更新停用与删除/重复删除 404；审计含取消/重试/定时任务六类动作且不含提示词与回复正文；`tasks.rs` 单测与 `site_backup_schedule.rs` 任务数/跳过原因断言同步；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）406 passed / 0 failed / 1 ignored、`node --check`、`xtask verify-template`、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：Agent 剩余闭环——桌面桥契约（本地能力与保险柜解密执行路由）、上下文检索与对话/任务界面完善（流式输出等）；随后升级系统（§4）。也可先做旗舰场景验收准备。

## 2026-12-30 · 3A+ Agent 工具审批策略（仅自动批准宿主只读工具）+ Agent 事件发布与插件订阅
- 做了什么：`server/platform/agent.rs` 在 `data/ops/agent.json` 增 `toolPolicy`（默认 `manual` 全部人工；`auto-read-host` 仅宿主内置只读工具自动批准），新增 `POST /api/console/agent/policy`（仅实例管理员，非法模式 400 `agent.policy`，审计 `agent.policy.update`）与 `GET /api/console/agent` 的 `toolPolicy` 视图（模式列表 + 自动批准范围 = 宿主内置只读工具；插件动作永不在范围）；`auto-read-host` 下模型请求宿主内置只读工具仍经统一能力面登记（调用方 `model`/`agent`），随即以决定者 `agent-policy` 调用 `host_tools::decide` 批准并 `host_tools::execute` 执行，结果/失败回填为工具消息并同轮继续，插件动作与非只读工具仍进入 `waiting_approval`；自动批准失败回退人工待确认；每次自动批准写审计 `agent.tool.auto_approved`（策略名、工具名、输出摘要/字节数或失败码）。`core/manifest.rs` 的宿主事件白名单 `HOST_EVENT_KINDS` 新增 `agent.run.waiting_approval` / `agent.run.completed` / `agent.run.failed`；运行时在进入等待审批、完成、失败（含模型错误、网关未配置、最大轮数、续跑失败）时经 `events::publish_event` 发布脱敏载荷（对话/运行 id、待确认数/工具名、轮数、Token 用量、错误码，不含正文），插件可按现有 `events[]` 契约只读订阅；控制台 Agent 页新增「工具审批策略」卡（策略选择、自动批准工具标签与保存），补 CSS 与中英词条；README 与架构基线同步。
- 验证：集成测试 `packages/server/tests/agent_gateway.rs` 扩展（内置演示插件 `agent-demo`：动作 `echo` + 订阅 `agent.run.completed`）：策略非法 400、切 `auto-read-host` 后模型请求 `host__backup-status` 自动登记并执行、能力面记录 `decidedBy = agent-policy` 且运行直接完成、同策略下插件动作 `agent-demo__echo` 仍需人工批准并经批准执行回填完成、事件日志含 `agent.run.completed`/`agent.run.waiting_approval` 且不含回复正文、`event-deliveries.json` 记录 `agent-demo` 的 `run-completed` 投递 `ok`、切回 `manual`、审计含 `agent.policy.update` 与 `agent.tool.auto_approved` 且不含正文/密钥；`event_contract` 白名单断言 8 → 11；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）406 passed / 0 failed / 1 ignored、`node --check` console.js/i18n.js、`xtask verify-template`（9 个内置插件）、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：3B 任务/运行调度（Agent 运行历史/取消/重试 + 定时 Agent 任务接入 `tasks.rs` + 统一运行记录/调度器命令 + 控制台任务板）。

## 2026-12-30 · 3A Agent 第一方系统应用最小闭环（模型网关 + 工具调用闭环 + 控制台 Agent 页）
- 做了什么：新增 `server/platform/model_gateway.rs`（宿主模型网关：只对接 OpenAI 兼容 `POST {baseUrl}/chat/completions`，Base URL 仅 http/https 且拒绝用户信息/查询串，模型名/超时/API Key 存 `data/console/settings.json`，Key 只写不回显/留空保持/可显式清除，固定错误码 `model.config/auth/rate-limit/http/timeout/connect/tls/protocol` 不含响应正文或密钥，支持工具定义、工具调用与用量解析、分块响应与内容片段数组）；新增 `server/platform/agent.rs`（第一方系统应用运行时：`data/ops/agent.json` 0600 原子写、最多 20 对话/每对话 100 消息，工具目录由宿主内置只读工具与可用可执行插件动作合并，模型返回工具调用即经统一能力面登记待确认（`source=model`、`client=agent`、`reason=agent run <id>`），运行进入 `waiting_approval`，控制台批准执行或拒绝后继续运行把工具输出（超长截断）/`capability.denied`/失败原因回填模型进入下一轮，未知/不可用工具或非法参数即时回填 `capability.not-found`/`capability.input-invalid` 并在同一次运行内继续；单次运行最多 6 次模型调用、单轮最多 6 个工具调用；等待审批期间新消息 409 `agent.run-active`；审计只记 `agent.gateway.update/test`、`agent.conversation.create/delete`、`agent.message.send`、`agent.tool.request`、`agent.run.continue/completed/failed` 元信息）；`console.rs` 增模型网关配置读写，`web.rs`/`entry.rs` 装配 `PlatformWebState.agent` 与 `/api/console/agent*` 路由（仅实例管理员）；控制台新增「工作台 → Agent」页（网关配置/测试连接、对话列表与新建/删除、消息与工具调用/结果展示、待审批调用输入预览与批准并执行/拒绝、发送与继续），补 CSS 与中英词条；README 与架构基线（Agent 层现状、代码位置速查）同步。
- 验证：新增集成测试 `packages/server/tests/agent_gateway.rs`（真实 PG + 本地假 OpenAI 服务：网关保存不回显/留空保密钥/测试连接带 Bearer 探针、未配置 409、发消息→模型请求 `host__system-health`→待确认调用 caller 为 model/agent→未审批 continue 不调模型、批准执行后继续回填输出并完成、用量累计、未知工具即时错误回填自动续跑、拒绝路径回填 `capability.denied` 且清理输入、模型 401 记 `model.auth` 不回显正文/密钥、审计含八类动作且不含消息/回复正文与密钥、删除对话与 404、成员 403、缺 CSRF 403）；model_gateway 单测 6 项；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）406 passed / 0 failed / 1 ignored、`node --check` console.js/i18n.js、`xtask verify-template`（9 个内置插件）、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：阶段 3 后续切片——3B 任务/运行调度（Agent 定时任务、运行历史/取消/重试与统一运行记录接入 `tasks.rs`）；3C 审批策略与事件发布（只读工具自动批准策略、`agent.*` 事件发布与插件订阅）；3D 对话/任务界面完善（流式输出、任务板）；3E 桌面桥契约（本地能力与保险柜解密执行路由）。

## 2026-12-30 · 1D-3e 扩展契约 v2 事件订阅声明（Manifest events + 只读投影投递 + 控制台事件页）
- 做了什么：`core/manifest.rs` 增 `events[]` 订阅声明（`id`/`event`/`action`/`title`/`purpose`，最多 16 项、id 唯一、字段严格）与宿主事件白名单 `HOST_EVENT_KINDS`（`task.succeeded/failed`、`backup.scheduled.succeeded/failed`、`system.upgrade.available/succeeded/failed/rollback`）；订阅动作必须是 `actions[]` 中只读、`confirm=false`、`binding.entry=app` 的本机动作，`acceptance` 已知字段同步。`core/capability.rs` 增 `CapabilityEventView`/`CapabilityEventCatalogView`/`EventDeliveryOutcome`；`core/kernel.rs` 增 `open_read_only`（只读投影，不追加宿主能力声明）、`run_app_with(record_facts)`（false 时不落 `app.ran`/`permission.used`、不建插件数据目录、不消耗一次性授权）、`event_catalog` 与 `dispatch_event`（按 kind 匹配已启用/策略通过/权限已授予的订阅，以 `{"kind","atMs","payload"}` 只读投影运行，输出只记 sha256 与字节数）。`server/platform/events.rs` 在 `publish_event` 后增加插件订阅分发（独立只读投影内核、支持 `HIVEPOST_PUBLISHER_REGISTRY`、结果原子写 `data/ops/event-deliveries.json`，0600、最多 100 条、最近倒序查询；任何失败不阻断事件发布）；新增 `event_api.rs` `GET /api/console/events`（仅实例管理员，返回宿主事件白名单、订阅目录/可用性/缺权限与最近投递）；控制台新增「系统 → 事件」页并补 i18n 英译；新增内置官方插件 `task-receipt`（订阅 `task.succeeded`/`task.failed`，种子密钥签名）；README 中英与架构基线同步。
- 验证：新增 `packages/core/tests/event_contract.rs`（目录权限门控、成功/输入校验失败投递、只读投影不改写 facts、停用/撤销权限阻断）与 `packages/server/tests/event_contract.rs`（真实 PG + ops `task-run` 全链路：事件页未登录 401、授权前不可用、`task.succeeded` 产生成功/输入校验失败/执行失败三条投递记录且不泄露输出正文、`facts.jsonl` 字节不变、服务端后续内核写入正常、停用/撤权不投递、恢复后续投）；manifest 单测、events 投递日志限长单测；`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）399 passed / 0 failed / 1 ignored、`node --check` console.js/i18n.js/task-receipt JS、`xtask verify-template`（9 个内置插件）、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：进入 Agent 第一方系统应用最小闭环（模型网关、工具调用、任务/运行、审批/审计、对话+任务界面、桌面桥契约）；随后落地升级系统（插件/Agent 事件发布可后续补）。

## 2026-12-30 · 1D-3d 公开只读页纵切（Manifest publicPages + 公开服务层 + 主题 publicLayout 服务端渲染）
- 做了什么：扩展契约 v2 增公开只读页：`core/manifest.rs` 增 `publicPages[]`（`path` 限定 `/p/`、`title`、`action`；校验本机插件、`needs.public-entry` + `network`、动作只读/`confirm=false`/`binding.entry=app`、最多 8 项，字段严格）；`kernel.rs` 增 `run_public_page`（按路径匹配已启用、策略通过且已授权 `read-local`/`network`/动作权限的插件，以 `{"path": ...}` 调用只读动作；未公开/未授权统一 `public.not-found` fail-closed）；`host/public_page.rs` 定义页面文档契约（`title`/`description`/`blocks`: heading/paragraph/list/cards/note，未知字段/长度/数量严格校验）、主题 `publicLayout` 契约（stack/heading/text/page + 占位符，严格解析）与全部 HTML 转义的服务端渲染器/默认外壳；`theme.rs` 校验并视图暴露 `publicLayout`，内置默认主题与示例主题补 `publicLayout`；`server/public_site.rs` 挂 `GET /p/{*path}` 公开服务层（维护模式 503、主题化 404、通用 500、严格 CSP 无脚本、`no-store`、外置 `/assets/public.<hash>.css`）；服务器宿主能力加 `public-entry`（含备份用 profile 同步）；新增内置官方示例插件 `public-notice`（`/p/notice`，种子密钥签名）；README 中英与架构基线同步。
- 验证：新增 `tests/public_site.rs` 全链路（未安装/未授权/撤销权限/停用/卸载均 fail-closed 404 不跳登录；授权后默认主题渲染与 HTML 转义/CSP/样式表；坏页面契约 500 不泄露；切换主题与保存设置转义；维护模式 503 与恢复）；单测覆盖 manifest `publicPages` 规则、host 页面文档/`publicLayout`/渲染转义、theme `publicLayout` 校验与 web 公开样式资产；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）394 passed / 0 failed / 1 ignored、`node --check` 新插件 JS、`xtask verify-template`（8 个内置插件）、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：补扩展契约 v2 事件声明；再进入 Agent 第一方系统应用与升级系统（公开层后续接类型化内容/媒体/缓存）。

## 2026-12-30 · 1D-3c 宿主内置只读工具（工具注册表样板：健康 / 审计 / 备份 / 账号）
- 做了什么：新增 `packages/server/src/platform/host_tools.rs`：把宿主已有能力声明为与插件动作同形的只读工具（`pluginId="host"`，`sourceType="builtin"`）：`system-health`（复用抽取出的 `console::collect_site_health`）、`audit-query`（复用拆出的 `PlatformAuth::list_instance_audit_scoped`，支持动作前缀/分页/工作区过滤）、`backup-status`（`backup_status` + `site_backup::list_backups`）、`users-list`（复用拆出的 `PlatformAuth::list_accounts_unchecked`）；每次调用先登记待确认（`tool-NNNNNN`，10 分钟过期），控制台批准后执行，拒绝/过期/执行后清理输入；输出只存本机 `data/ops/host-tool-invocations.json`（原子写、0600、最多 50 条），平台审计只记 `capability.*` 元信息；`PlatformWebState` 增 `host_tools` 注册表并在 `entry.rs` 初始化；`capability_api.rs` 合并宿主工具到 `/api/console/capabilities`、按 `host` / `tool-` 前缀分发请求/详情/批准/拒绝/执行，并在 `/mcp` 合并 `tools/list`、拦截 `host__*` 的 `tools/call`（同一长等待确认与自动执行）与 `hivepost://invocations/tool-*` 资源读取；`i18n.js` 补 9 条宿主工具英译；README 中英同步。
- 验证：新增集成测试 `host_builtin_tools_end_to_end`（目录含 4 个宿主工具且 MCP 暴露、MCP system-health 待确认→控制台批准执行输出五项检查、MCP audit-query 长等待期间控制台批准后返回带 `capability.*` 事件的输出、控制台 users-list / backup-status 批准执行输出、拒绝后清理输入且执行报 `capability.state`、非法输入 `capability.input-invalid`、未知工具 -32602、资源读取执行输出、审计含宿主工具四类动作且不含调用说明、状态文件落盘）；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）、`node --check`、`xtask verify-template`、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：公开只读页纵切（Manifest 公开路由/页面契约 + 公开服务层 + 主题渲染）；再进入 Agent 第一方系统应用与升级系统。

## 2026-12-30 · 1D-3b 服务端工具能力面 + MCP 兼容端点 + 控制台工具页
- 做了什么：新增 `packages/server/src/platform/capability_api.rs`：`/api/console/capabilities`（目录+调用记录+MCP 状态）、`POST /api/console/capabilities/request`、`GET .../invocations/{id}`、`POST .../{id}/approve|deny|execute`（均仅实例管理员，`protected_guard` 强制 CSRF），写操作记平台实例审计 `capability.request/approve/deny/execute`（只记元信息与摘要）；`POST /mcp` 公共端点，配置 `HIVEPOST_MCP_TOKEN` 时以 Bearer 令牌鉴权（未配置 403 `mcp.disabled`，令牌错误 401），复用内核 `mcp::handle_message` 提供 `initialize` / `tools/list` / `tools/call` / `resources/*`；`tools/call` 登记后长轮询等待控制台批准（`x-hivepost-wait-ms` 默认 30s、上限 300s，80ms 轮询），批准后自动执行并返回输出，拒绝/失败/超时分别返回工具结果；`PlatformWebState` 增 `mcp_token`，`entry.rs` 读取环境变量并同步日志身份标记；`web.rs` 挂载路由；控制台新增「管理 → 工具」页：MCP 状态卡、待确认调用（输入 JSON 预览、批准并执行 / 拒绝）、工具目录（副作用/权限/可用性徽标与「试运行」JSON 表单）、调用记录与详情（输入输出摘要）；`console.css`/`i18n.js` 同步。README 中英同步。
- 验证：新增集成测试 `console_capabilities` 两项（自定义动作插件安装/启用/授权前不可用且 MCP 不暴露、授权后 `tools/list` 仅暴露 `cap-demo__echo`、MCP 短等待返回 pending、控制台查看输入并批准执行输出回显、MCP 长等待期间由控制台批准后返回 executed 输出、控制台登记/非法输入/未批准执行/拒绝清理输入、审计含四类动作且不含正文、成员 403、缺 CSRF 403、未配置令牌 403 `mcp.disabled`）；`cargo fmt`、`clippy -D warnings`、`cargo test --workspace`（真实 PG）、`node --check`、`xtask verify-template`、模块边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：扩展契约 v2 补公开路由/页面与事件声明并做公开只读页纵切；宿主备份/审计/用户管理迁成内置工具样板；再进入 Agent 第一方应用与升级系统。

## 2026-12-30 · 1D-3a 双语词典长尾补齐 + 动态文案模板
- 做了什么：`web_app/i18n.js` 词典由 307 条扩到约 1150 条：补齐控制台（总览/设置/邮件/任务/健康/审计/扩展/主题/维护/备份恢复/两步验证/账号与安全）、工作区（普通工作区、保险柜 E2E、成员与治理、设备/邀请/恢复向导、插件配置、账号安全与 TOTP 全流程）、登录/忘记密码、安装向导与服务端常见 API 错误提示的英译；翻译引擎新增 `{name}` 占位模板匹配（精确词条优先、模板按长度倒序，如「每 {n} 小时」「最近 {shown} 条（共 {total} 条）」「权限与授权（已授予 {a} / 共 {b} 项）」），捕获片段会再做一次词典/模板翻译以支持嵌套（如角色、历史范围、到期时间拼接）；文本节点先按原文再按去空白文本匹配；原生 `confirm`/`alert` 文案同样走词典与模板。README 中英同步。
- 验证：Node 桩环境验证 25 条典型词典/模板/嵌套捕获用例全通过；源码扫描剩余未覆盖字面量均为拼接片段（对应模板已覆盖整句）；`node --check i18n.js` 等全部前端脚本、`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）全绿；`xtask verify-template`、模块边界门禁、`git diff --check` 通过。
- 提交：hivepost（main）。
- 下一步：P1 扩展契约 v2（页面/公开路由/工具/事件契约 + 工具注册表 + MCP 兼容 `tools/list` / `tools/call`）。

## 2026-12-30 · 1D-2z 界面中英双语层（控制台 / 登录 / 安装 / 工作区外壳）
- 做了什么：新增 `web_app/i18n.js`（中→英精确词典 + DOM 文本/placeholder/title/aria-label 遍历 + MutationObserver 处理动态渲染；语言存 `localStorage.hivepost.lang`，切换后重载；未收录文案回退中文）；`web.rs` 嵌入并按内容寻址分发 `/assets/i18n.*.js`，登录/控制台/工作区页面注入双语脚本，控制台顶栏、登录页、安装向导与工作区状态栏新增中/英切换按钮；安装页新增 `/i18n.js` 路由与样式；词典覆盖登录/忘记密码重置/安装向导/控制台导航与主要页面（总览/设置分类/邮件/任务/健康/审计/扩展/维护/关于）及工作区基础外壳词条；README 中英同步。
- 验证：`node --check i18n.js/login.js/install.js/console.js/app.js`、`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）全绿；`xtask verify-template`、模块边界门禁、`git diff --check` 通过；`web_app_assets_are_content_addressed_and_whitelisted` 断言 i18n 资产可访问且三类页面注入脚本。
- 提交：hivepost（main）。
- 下一步：补齐词典未覆盖的长说明/动态提示与工作区更多细节文案；继续扩展契约 v2。

## 2026-12-30 · 1D-2y 通知补全：账号邀请 / 忘记口令重置 / 升级事件通知
- 做了什么：平台迁移 v11 新增 `account_action_tokens`（仅存 SHA-256 令牌哈希，约定 30 分钟重置 / 7 天邀请，单次使用；临时认证表不进备份清单）；`auth.rs` 的 `create_account` 支持可选邮箱（校验+唯一）并新增 `issue_account_action_token` / `complete_account_action_token`（重发/再次申请作废旧令牌，确认后撤销既有会话、作废其余令牌并写 `account.password.reset` 审计）；`notify.rs` 增 `notify_recipient` 与邀请/重置/升级通知邮件（收件人为账号邮箱或通知接收邮箱）；`events.rs` 订阅 `system.upgrade.*` 事件发升级通知；`web.rs` 新增公开接口 `POST /api/auth/password-reset/request`（统一提示防枚举 + 恢复限速器限速）与 `POST /api/auth/password-reset/confirm`，创建账号带邮箱时发送邀请；登录页新增「忘记密码？」申请表单与 `/login?reset=<令牌>` 设置新口令表单；控制台 `users.manage` 与内置 user-admin 插件创建设置邮箱字段并触发邀请；README 中英同步。
- 验证：集成测试 `account_invite_password_reset_and_upgrade_notifications`（创建带邮箱账号→邀请邮件与审计→弱口令拒绝→令牌设置新口令并校验旧口令失效/令牌单次/明文不落库→按邮箱/用户名申请重置、未知标识同提示不发信、重发作废旧令牌→升级事件发信且通知日志记录）；schema 版本断言同步到 v11；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）全绿；`node --check login.js/console.js`、`xtask verify-template`、模块边界门禁、`git diff --check` 通过。
- 提交：hivepost（main）。
- 下一步：界面中英（控制台/登录/安装 + 工作区）。

## 2026-12-30 · 1D-2x 扩展页来源/验签/权限/卸载 UI（走实例管理接口）
- 做了什么：`console.js` 扩展页重做插件卡片：展示来源徽标（官方内置/市场/侧载/自建）、验签徽标（已验签/未验签）、判定与发布者、SHA-256 摘要、自动更新状态、下架记录/安全公告/功能受限提示；折叠式「权限与授权」面板列出清单声明的每项权限（id、说明、已授予/已授予（仅一次）/已拒绝/未授予）与授予/拒绝/撤销按钮；已安装插件新增带确认对话框的卸载（说明撤销所有工作区启用/授权并保留数据）；安装/启停/权限/卸载与 Agent 工作台重试统一走 `/api/platform/admin/plugins/*`（仅实例管理员 + 实例级审计）；`console.css` 增权限面板样式；README 中英同步。
- 验证：`node --check console.js`、`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）全绿；`xtask verify-template`、模块边界门禁、`git diff --check` 通过；底层权限/卸载/审计行为沿用既有 `platform_s3_web_governance` 集成测试。
- 提交：hivepost（main）。
- 下一步：界面中英（控制台/登录/工作区基础词条切换）或扩展包侧载预检/来源展示补全。

## 2026-12-30 · 1D-2w 通用任务调度 + 宿主事件总线
- 做了什么：新增 `platform/events.rs`（宿主事件总线：事件追加到 `data/ops/events.jsonl`（Unix 0600、256KB 自动压缩为最近 200 条）、非法事件名/非对象载荷安全收敛；内置订阅者把 `backup.scheduled.failed` 分发给失败通知服务，不阻断调用方）；新增 `platform/tasks.rs`（内置任务注册表 `backup.scheduled` / `notifications.compact`、统一运行记录 `data/ops/task-runs.json`（0600，原子写入）、到期判断（备份兼容既有 `backup-status.json` 记录）、统一运行报告、每次运行发布 `task.succeeded` / `task.failed`、`tasks_view` 控制台视图与统一外部定时器命令）；`backup_schedule.rs` 改为经事件总线发布 `backup.scheduled.succeeded` / `backup.scheduled.failed`（不再直接调通知）；`notify.rs` 增 `compact_notifications`；`ops.rs` 新增 `task-run --site-dir/--data-dir [--password-file] [--task <id>] [--due-only]`（输出 JSON 报告，实际执行失败时非零退出，跳过不算失败）；`console.rs` 新增 `GET /api/console/tasks`（仅实例管理员）；`console.js` 侧栏「系统 → 任务」页：统一命令复制、内置任务列表（启用/到期徽标、间隔/保留/下次预计、最近运行）、最近事件列表；README 中英同步。
- 验证：tasks/events 单测 5 项（到期与间隔、兼容备份状态记录、通知整理任务落运行记录与事件且 24h 内不重复、缺口令错误、控制台视图；事件持久化/非法输入/失败事件触发通知记录）；`site_backup_schedule` 集成测试扩展（控制台任务视图、`task-run --due-only` 执行到期通知整理并跳过未到期备份、显式执行备份任务并记录运行/事件且不发失败邮件、`--task --due-only` 跳过、缺口令非零退出 `task.password-required`、未知任务 `task.not-found`、不泄露口令）；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）全绿；`node --check console.js`、`xtask verify-template`、模块边界门禁、`git diff --check` 通过。
- 提交：hivepost（main）。
- 下一步：扩展权限/卸载/来源 UI（插件页补权限授予/撤销/拒绝、卸载确认、来源与签名信息）；再做界面中英。

## 2026-12-30 · 1D-2v 控制台站点健康检查（数据库 / 磁盘 / 邮件 / 备份 / 维护）
- 做了什么：`console.rs` 新增 `GET /api/console/health`（仅实例管理员）：数据库（`PlatformDb::check_ready`）、数据目录可写（复用 `health::probe_disk` 写后即删探针）、SMTP 与通知接收邮箱（未配置/不完整/缺通知邮箱/完整）、定时备份（启用计划沿用 `schedule_plan_view` 告警，未启用时提示最近失败记录）、维护模式五项检查，返回总体 `status`（error > warning > ok）、版本与 checkedAtMs，只报告状态不回显连接串/口令/邮箱等细节；`console.js` 侧栏「系统 → 站点健康」页：总体状态卡 + 检查项列表（正常/注意/异常徽标、摘要、处理建议）+ 重新检查；`console.css` 增 `badge.err`；命令面板自动收录；README 中英同步。
- 验证：集成测试 `console_health_reports_checks_and_guards_admin`（初始五项状态与总体 warning、无连接串/口令泄露；完整 SMTP 后总体 ok 且不泄露口令/邮箱；缺通知邮箱 warning；开启维护模式与写入失败备份状态后对应项 warning；普通成员 403）；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）全绿；`node --check console.js`、`xtask verify-template`、模块边界门禁、`git diff --check` 通过。
- 提交：hivepost（main）。
- 下一步：按基线 §6 推进通用任务/事件调度；扩展权限/卸载/来源 UI 与界面中英。

## 2026-12-30 · 1D-2u 控制台审计日志查看（实例 + 当前工作区）
- 做了什么：`auth.rs` 新增 `list_instance_audit`（仅实例管理员；合并查询实例级与当前会话工作区级 `audit_events`——分别走 `DbScope::Instance` 与 `DbScope::Workspace` RLS，按 id 倒序合并；支持动作前缀筛选（≤64 位字母/数字/`._-`）、`limit` 夹取 1–100、`beforeId` 游标分页并返回 `hasMore`/`nextBeforeId`；操作者优先显示账号名，关联不到时退回 actor_id）；`console.rs` 新增 `GET /api/console/audit`（仅实例管理员）；`console.js` 侧栏「系统 → 审计」页：动作前缀筛选/清除、表格展示时间/范围/操作者/动作/结果/目标/详情、加载更多；命令面板自动收录；`console.css` 新增筛选行样式；README 中英同步。
- 验证：集成测试 `console_audit_log_lists_filters_paginates_and_guards_admin`（真实站点产生设置/维护/账号/SMTP 审计事件：最新在前、字段完整、动作前缀筛选、limit=2 游标分页不重复、非法筛选与分页参数 400、普通成员 403）；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）全绿；`node --check console.js`、`xtask verify-template`、模块边界门禁、`git diff --check` 通过。
- 提交：hivepost（main）。
- 下一步：站点健康检查（数据库/磁盘/SMTP/备份/维护）接入控制台；再推进通用任务/事件调度。

## 2026-12-30 · 1D-2t 系统通知基础 + 定时备份失败邮件通知
- 做了什么：SMTP 配置新增可选「通知接收邮箱」`notifyAddress`（省略保持旧值、空串清除、非空校验邮箱，视图与请求均不含口令）；新增 `packages/server/src/platform/notify.rs`（未配置 SMTP/未填通知邮箱记为 `skipped`，发送成功/失败记录 `sent`/`failed` 与错误码/摘要，追加到 `data/ops/notifications.jsonl`（Unix 0600、256KB 自动压缩为最近 200 条），提供最近通知倒序读取）；`backup_schedule.rs` 在定时备份失败（含目录准备失败与备份/校验失败）后发送失败通知（主题 `[站点名] 定时备份失败`，正文含 UTC 时间、错误码、说明与处理建议），通知结果不影响原错误码与备份状态；控制台 `/api/console/smtp` 响应附带最近 10 条通知，设置「邮件」页新增通知接收邮箱字段与「最近通知」列表；测试用假 SMTP 抽到 `tests/support/smtp.rs` 共用；README 中英同步。
- 验证：notify 单测 2 项（跳过原因/日志权限与最近倒序、失败邮件主题正文）+ 集成测试（SMTP 配置校验通知邮箱、保存视图与通知列表；定时备份错口令真实走 ops 触发失败邮件并在通知日志记录 `sent`/收件人/Message-ID，正口令成功不重复发信）；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）全绿；`node --check console.js`、`xtask verify-template`、模块边界门禁、`git diff --check` 通过。
- 提交：hivepost（main）。
- 下一步：按基线 §6 推进通用任务/事件调度与审计查看/站点健康；邀请与口令重置流程落地后复用同一通知服务。

## 2026-12-30 · 1D-2s SMTP 宿主服务与测试发送（服务层基础）
- 做了什么：新增 `packages/server/src/platform/smtp.rs`（配置校验与只写不回显口令、`settings_view`、RFC 2822/2047 纯文本邮件构造、阻塞式 SMTP 客户端：不加密 / STARTTLS / SSL-TLS，`native-tls` 证书校验，AUTH PLAIN/LOGIN，点转义与超时，错误码 `smtp.config/connect/tls/auth/rejected/protocol/timeout`，错误与审计不含口令或认证载荷）；`console.rs` 将 `smtp` 存入 `data/console/settings.json`（Unix 0600），新增 `GET/POST /api/console/smtp` 与 `POST /api/console/smtp/test`（仅实例管理员 + CSRF，留空口令保持原值，清空用户名同时清口令，审计 `console.smtp.update` / `console.smtp.test`）；`console.js/css` 设置新增「邮件」分类（服务器/端口/加密/用户名密码/发件人表单 + 测试发送卡，两列栅格窄屏折叠）；README 中英同步。
- 验证：新增 smtp 单测 7 项与控制台集成测试 `console_smtp_settings_and_test_send`（本地假 SMTP：保存不回显、测试发送收信正文/头校验、留空保密码、认证失败 502 不含密码、缺 STARTTLS 明确 `smtp.tls`、清口令、成员 403、缺 CSRF 403、未配置 409）；`cargo fmt --all`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（真实 PG）全绿；`node --check console.js`、`xtask verify-template`、模块边界门禁、`git diff --check` 通过。
- 提交：hivepost（main）。
- 下一步：接邀请/口令重置/备份失败通知复用 SMTP 服务；按基线 §6 继续通用任务/事件调度。

## 2026-12-30 · 1D-2r 架构基线文档（定位 / 参考系 / 升级 / 完成判据）
- 做了什么：新增 `docs/architecture-baseline.md`：明确双面服务器定位（对外服务面 + 对内 Agent，Agent 为第一方系统应用跑在扩展契约上）、三数据平面与两套身份、WordPress 与 Halo 参考系分工（只借功能模型/交互，不照搬实现与历史包袱）、14 项架构基线表（决定 + 现状/代码位置）、WordPress 式升级系统（回滚点=宿主内部 DB+文件快照不依赖备份口令；自动更新默认关仅安全更新可选；更新源只认官方签名源+手动离线包；8 步事务流程与验收用例）、架构完成 5 条判据、推进顺序与不做清单。
- 验证：docs-only 变更；边界门禁、`git diff --check`、fmt / clippy `-D warnings`、`cargo test --workspace`（真实 PG）364 passed / 0 failed / 1 ignored 全绿。
- 提交：hivepost（main）。
- 下一步：按基线 §6 推进——先服务层基础（SMTP + 通用任务/事件调度 + 审计/站点健康），同时冻结扩展契约 v2；升级系统待扩展版本约束与调度器后落地。

## 2026-12-29 · 1D-2q 合并入口：/ 为工作区、/console 仅实例管理员、清理 /app 与 /admin
- 做了什么：单一登录页 `/login` 后按角色分流（实例管理员 → `/console`，普通成员 → `/`，既有管理员需改密 → `/?onboarding=password`）；工作区应用搬到 `/`；`/console` 改为仅实例管理员可进（普通成员 302 回 `/`），`/api/console/*` 非管理员 403 `console.forbidden`；移除 `/app`、`/app/`、`/admin` 路由与旧 admin/home 页面及资产（admin.js/css、home.js/css），静态资源前缀改为 `/assets/`；删除 `HIVEPOST_ADMIN_PATH` / `admin_path` 配置与透传；控制台「设置 → 使用模式」吸收原 `/admin` 的三档预览卡片（读取/切换 `/api/platform/admin/instance/profile`），「扩展」页补回 Agent 工作台安装失败重试卡；登录页 next 白名单收敛为 `["/", "/console"]`；metrics 路由模板与测试同步。
- 验证：`cargo test --workspace`（真实 PG）364 passed / 0 failed / 1 ignored；fmt / clippy `-D warnings` 绿；`node --check` app.js/console.js/login.js/install.js；`xtask verify-template`、边界门禁、`git diff --check` 全绿。
- 提交：hivepost（main）。
- 下一步：浏览器走查 `/`、`/console#/settings`（使用模式卡片）并重启演示站；发版等口令。

## 2026-12-29 · 1D-2p 实例安装档位改为可视化预览卡片
- 做了什么：`/admin`「安装档位」从下拉框 + `workspaceMode=…/默认工作区 id` 技术文本改为三张可视化选项卡（个人/团队/空白），每张带内联 SVG 界面示意（个人单工作区无邀请、团队多工作区+成员+邀请、空白无工作区+创建工作区）与适用说明/要点；当前档位显示「当前档位」徽标并默认选中，切到其他档位才启用「保存档位」；提示安装默认「个人」档，进入后台随时可切换且不删除迁移数据；admin.css 增卡片/自动适配/选中态/焦点态与示意图配色。
- 验证：`node --check` admin.js 通过；fmt / clippy `-D warnings` 绿；`cargo test --workspace`（真实 PG）365 passed / 0 failed / 1 ignored；`xtask verify-template` 通过；边界门禁绿；`git diff --check` 通过；浏览器实测 `/admin` 档位卡片与切换按钮状态正常。
- 提交：hivepost（main）。
- 下一步：继续界面走查（如安装首启档位卡片同步预览、备份/恢复页细节）；发版等口令。

## 2026-12-29 · 1D-2o 补充：ops TOTP 重置提示文案
- 做了什么：`ops.rs` `admin-reset-totp` 输出的 `note` 从「下次登录需重新绑定 TOTP」改为「下次登录用口令即可，可在设置中重新绑定 TOTP」（与 1D-2o 可选策略一致）；README 登录页说明同步。
- 验证：fmt / clippy `-D warnings` 绿；`cargo test --workspace`（真实 PG）365 passed / 0 failed / 1 ignored；node --check 通过；`git diff --check` 通过。
- 提交：hivepost（main）。
- 下一步：演示站已重置 owner TOTP，口令直登成功并进入控制台；继续界面走查/迭代；发布等口令。

## 2026-12-29 · 1D-2o 两步验证改为所有账号可选（取消实例管理员强制绑定）
- 做了什么：去掉实例管理员首次登录强制绑定 TOTP 的拦截——`PlatformSession` 删除 `totp_setup_required` 字段，`auth.rs` 登录不再置位、`totp_disable` 去掉管理员禁止自助停用限制（所有账号均可用口令+验证码/恢复码停用），`web.rs` 删除受限会话 `auth.totp-setup-required` 拦截与 `onboarding=totp` 跳转、`/api/auth/me` 与改密响应去掉 `totpSetupRequired`；app.js 删除强制绑定引导分支与「管理员必须保持启用」文案，账号与安全面板对所有账号提供绑定/重新绑定/停用；登录页页脚说明与 README 中英同步改为「两步验证为可选安全设置，设置 → 账号与安全绑定，启用后登录需验证码或恢复码」；测试同步更新（未绑定管理员可正常访问受保护接口、管理员可自助停用再重绑、ops 重置后口令直登）。
- 验证：`cargo test --workspace`（真实 PG）365 passed / 0 failed / 1 ignored；fmt / clippy `-D warnings` 绿；`node --check` app.js/console.js 通过；`xtask verify-template` 通过；边界门禁绿；`git diff --check` 通过。
- 提交：hivepost（main）。
- 下一步：重置演示站 owner 的 TOTP 并验证口令直登 + 可选绑定；继续走查界面；发版等口令。

## 2026-12-29 · 1D-2n 修复控制台空命令面板遮罩拦截点击
- 做了什么：进入控制台实测发现整页发灰且设置分类按钮点不动——`console.css` 的 `.palette { display: grid; background: rgba(...) }` 覆盖了空 `<div id="console-palette" hidden>` 的用户代理 `hidden` 规则，导致不可见的空命令面板遮罩常驻覆盖全屏拦截点击；`console.css` 增全局 `[hidden] { display: none !important; }`（与 `app.css`/`login.css` 对齐），隐藏的 palette/toast 恢复生效。
- 验证：浏览器实测控制台概览正常高亮、设置页分类切换与表单可点；`node --check` console.js/app.js 通过；fmt / clippy `-D warnings` 绿；`cargo test --workspace`（真实 PG）365 passed / 0 failed / 1 ignored；`xtask verify-template` 通过；边界门禁绿；`git diff --check` 通过。
- 提交：hivepost（main）。
- 下一步：继续在演示站走查控制台设置（备份卡/恢复向导/账号与安全）与细节；发版等用户口令。

## 2026-12-29 · 1D-2m 首次强制绑定 TOTP 引导页聚焦
- 做了什么：`/app` 在 `restricted === "totp"` 时隐藏「修改口令」整块与通用长说明，标题改为「开启两步验证」，只保留状态、强制提示与「绑定 TOTP 两步验证」按钮；点击按钮展开重新认证表单后自动聚焦登录密码输入框；非受限的账号与安全面板保持修改口令 + TOTP 管理不变。
- 验证：`node --check` app.js/console.js 通过；fmt / clippy `-D warnings` 绿；`cargo test --workspace`（真实 PG）365 passed / 0 failed / 1 ignored；`xtask verify-template` 通过；边界门禁绿；`git diff --check` 通过。
- 提交：hivepost（main）。
- 下一步：演示站点重建二进制并重启后实测绑定流程；发件/通知设置或备份删除清理；发布等用户口令。

## 2026-12-29 · 1D-2l 两步验证入口移入设置 + 点击绑定后才重新认证
- 做了什么：控制台「设置 → 账号与安全」卡新增两步验证入口按钮（未开启「绑定两步验证」/已开启「重新绑定两步验证」）；点击弹出分步对话框——第 1 步重新输入当前登录密码（已启用时还需当前验证码/恢复码）→ `POST /api/auth/totp/setup`；第 2 步显示本地生成二维码（`data:image/svg+xml`）、可复制手动密钥、折叠的 otpauth URI 与一次性恢复码，输入 6 位码确认 → `POST /api/auth/totp/confirm` 后刷新总览并提示成功；`/app`（含首次强制引导）的账号与安全面板改为先显示「绑定/重新绑定 TOTP 两步验证」按钮，点击后才展开重新认证表单（可取消），提交成功后才展示二维码与确认表单；引导文案同步改为提示点击按钮；console.css 增绑定对话框/二维码/密钥/恢复码样式。
- 验证：后端接口与 1D-2k 集成测试不变；`node --check` console.js/app.js 通过；fmt / clippy `-D warnings` 绿；`cargo test --workspace`（真实 PG）365 passed / 0 failed / 1 ignored；`xtask verify-template` 通过；边界门禁绿；`git diff --check` 通过。
- 提交：hivepost（main）。
- 下一步：把二维码控制台流程在演示站点实测；发件/通知设置或备份删除清理；需要发布时说一声统一 bump 五包并打 tag（`v0.3.3` 含 1D-2g/2h/2i/2j/2k/2l）。

## 2026-12-29 · 1D-2k TOTP 绑定二维码 + 登录密码说明
- 做了什么：新增依赖 `qrcode = { version = "0.14", default-features = false, features = ["svg"] }`；`totp::otpauth_qr_svg` 本地把 `otpauth://` URI 渲染为 ≥200px 的 SVG 二维码（仅图形，不含 URI/密钥明文/脚本/外部图片，超容量返回 `None`）；`/api/auth/totp/setup` 响应新增 `qrSvg`（与 `secret`/`otpauthUri` 同为一次性绑定材料，不写日志/审计）；app.js 绑定材料区显示二维码（`data:image/svg+xml` `<img>`，CSP `img-src data:` 放行）并保留手动密钥/URI；app.css 增 `.totp-qr`；文案澄清——修改口令区注明「当前口令/新口令都是登录密码，不改可留空跳过」，TOTP 区标签改为「登录密码（重新认证，不是新密码）」并补充说明：已登录仍重输密码属于 GitHub/Google/AWS 等敏感账号操作的二次确认惯例（防止离开电脑时被他人绑定/替换 2FA），服务器只校验不保存；README 中英补 TOTP 二维码绑定。
- 测试：totp 单测新增 `otpauth_qr_svg_is_local_svg_without_uri_text_or_scripts`（本地 SVG、无 `otpauth`/`owner`/`secret=`/`<script`/`<image`、超长 5000 字节返回 None）；`console_settings` 第 1 步 TOTP setup 断言 `qrSvg` 为完整 SVG、含 `viewBox`、无脚本/外部图/明文 URI。`cargo test --workspace`（真实 PG）365 passed / 0 failed / 1 ignored；fmt / clippy `-D warnings` 绿；`node --check` app.js/console.js 通过；`xtask verify-template` 通过；边界门禁绿；`git diff --check` 通过。
- 提交：hivepost（main）。
- 下一步：重启演示站点加载新二进制；备份删除清理或发件/通知设置；需要发布时说一声统一 bump 五包并打 tag（`v0.3.3` 含 1D-2g/2h/2i/2j/2k）。

## 2026-12-29 · 1D-2j 恢复向导提示完善（备份版本超前 + 恢复计划过期）
- 做了什么：`backup.rs` `read_manifest` 区分未来格式版本与非法版本——`formatVersion > SERVER_BACKUP_VERSION` 返回 `server-backup.version-ahead`，平台 schema 超前返回 `platform.schema-ahead`，两者消息均带版本号与「请升级程序后再恢复」（schema<=0 归 `server-backup.corrupt`）；console `backup_verify_error` 将两类超前映射 400，响应在保留 `code=console.backup-verify` 的同时新增 `reason`（底层错误码）；`site_backup::RESTORE_PLAN_TTL_MS = 24h`，恢复计划视图加 `expiresAtMs` / `expired`（超期仅提示、不自动删除）；console.js `api()` 透传 `reason`，恢复向导增持久错误横幅（版本超前时提示当前程序版本无法校验/恢复、须先升级程序），计划横幅增「已过期」徽标、有效期行与过期说明，切换/上传/校验成功清空错误。
- 测试：backup 单测（v99 formatVersion → version-ahead 含 v99/升级提示；future schema → schema-ahead 带版本；schema 0 → corrupt）；`platform_s3_install_profile.rs` 未来 formatVersion 断言更新为 version-ahead；`console_settings.rs` 第 13 步补计划 expired/expiresAtMs、伪造 future-schema/future-format 备份校验 400+reason+升级提示、超期计划 expired=true。`cargo test --workspace`（真实 PG）364 passed / 0 failed / 1 ignored；fmt / clippy `-D warnings` 绿；`node --check` 通过；`xtask verify-template` 通过；边界门禁绿；`git diff --check` 通过。
- 提交：hivepost（main）。
- 下一步：发件/通知设置；需要发布时说一声统一 bump 五包并打 tag（`v0.3.3` 将含 1D-2g/1D-2h/1D-2i/1D-2j）。

## 2026-12-29 · 1D-2i 定时备份调度接入控制台（backup-scheduled + 计划/部署配置）
- 做了什么：新增 `platform/backup_schedule.rs`——ops 一次性执行器 `backup-scheduled`（系统定时器调用）：`--site-dir`（读 `config/hivepost.json` 的 databaseUrl）或 `--data-dir`+`--database-url`、`--password-file`、`--retention`（默认 7，1–30）；独占文件锁 `data/ops/backup-scheduled.lock`（`File::try_lock`，冲突退 `backup.scheduled-busy` 且不写状态）→ `create_backup` 到 `backups/scheduled-<ms>/` → `verify_backup` 只读校验（失败删半成品）→ 原子写 `data/ops/backup-status.json`（沿用 schema 1，0700/0600，成功保留上次失败历史、失败保留上次成功/备份 ID 与校验）→ 只清理超出保留份数的 `scheduled-*`（不碰 `backup-*`/`uploaded-*`/`pre-restore-*`，且 `.restore-plan.json` 引用的备份受保护且不占保留名额）；失败写失败状态（白名单错误码，`sanitize_status_label`）并退出非零。`backup_status.rs` 增 `BackupAttemptRecord` / `record_backup_attempt`。console：`GET/POST /api/console/backup-schedule`（仅实例管理员 + CSRF + 审计 `console.backup.schedule`；间隔 1–168、保留 1–30，存 `data/console/settings.json` 的 `backupSchedule`）；返回计划视图（下次预计 = 最近尝试 + 间隔、逾期、超过 2 个周期无执行记录或最近失败告警）与部署片段（含真实站点路径的 systemd service+timer / cron / Windows schtasks，按间隔优劣给出说明；口令文件仅占位 `config/backup-password`，不生成口令）；console.js 备份卡升级为「定时备份」（计划/最近结果/告警、启用/间隔/保留保存、可折叠部署片段与复制按钮），备份状态只读卡并入；更新 admin.js/web.rs 中不存在的 `backup-scheduled.sh`/runbook 提示指向 `hivepost-server-ops backup-scheduled`。
- 测试：backup_status 单测 +1（成功/失败回写保留历史、标签清洗、0600/0700、无秘密）；backup_schedule 单测 +5（配置校验、计划视图 stale/overdue/failure/never-ran、保留清理只动旧 `scheduled-*` 且保护恢复计划引用、锁互斥与名字分配、三种部署片段与不可表达间隔提示）；`console_settings.rs` 第 14 步（权限 403/CSRF/参数越界 400 不改存盘/保存持久化/部署片段含站点路径与保留份数且无口令/状态联动下次预计、stale+失败双告警、停用无告警）；新 `tests/site_backup_schedule.rs`（真实 PG+站点：错口令失败状态且零备份→正口令备份/校验/状态→保留 1 份清理旧 `scheduled-*` 不动手动/恢复前/上传→恢复计划引用受保护→清计划后连删旧份→跨进程锁冲突不改状态→参数校验不改状态→控制台视图读到真实状态与部署片段）。`cargo test --workspace`（真实 PG）364 passed / 0 failed / 1 ignored；fmt / clippy `-D warnings` 绿；`node --check` console.js/admin.js/install.js 通过；`xtask verify-template` 通过；边界门禁绿；`git diff --check` 通过。
- 提交：hivepost（main）。
- 下一步：恢复向导前端提示（备份版本高于当前程序 + 恢复计划过期）；发件/通知设置；需要对外发布时统一 bump 五包版本并打 tag（`v0.3.3` 将含 1D-2g/1D-2h/1D-2i）。

## 2026-12-29 · 1D-2h 备份恢复向导（导入 / 校验 / 恢复计划 + 离线 restore-site）
- 做了什么：`site_backup.rs` 增 zip 安全解包 `extract_backup_zip`（EOCD/中央目录解析、stored + deflate、CRC 校验、5000 文件 / 256 MiB 上限；拒绝绝对路径、`..`、反斜杠、盘符、加密条目、符号链接与 zip64；解包后校验 `manifest.json` 为服务器备份）与恢复计划读写（`backups/.restore-plan.json`：schema / backupName / backupCreatedAtMs / requestedBy / requestedAtMs / programVersion，不含口令）；`backup.rs` 增 `restore_site_backup`（只读 `verify_backup` → 同口令 `create_backup` 生成 `backups/pre-restore-<ms>` 安全备份 → 移开 `data/`、`lock_timeout=5s` 清理 `hivepost_platform` 与 `hivepost_app_*` schema → 复用 `restore_backup` 导入 → 成功清旧数据目录与恢复计划，失败自动从安全备份回滚或放回原数据目录并明确提示）；ops 增 `restore-site <backup-dir> --site-dir <dir> --password-file <p> [--database-url] [--plugins-dir] [--publisher-registry] [--publisher-registry-out] [--platform-hsm-key] [--skip-pre-restore-backup]`（database-url 缺省读站点配置）；console API：`POST /api/console/backups/upload`（原始 zip 体，`application/zip` 仅该路由的 content-type 白名单例外；仅实例管理员 + CSRF；审计 `console.backup.upload`）、`POST /api/console/backups/{name}/verify`（只读完整校验，校验失败 400 `console.backup-verify`，审计 `console.backup.verify`）、`GET/POST/DELETE /api/console/restore/plan`（成员 403；`confirm=true` 必填；重新校验口令；同备份幂等、换备份且已有计划 409 `console.restore-plan-exists`；成功写计划 + 开启维护模式 + 审计 `console.restore.plan`，取消审计 `console.restore.plan.cancel`）；console.js「恢复向导」卡片（计划横幅 + 离线命令与取消、备份下拉/上传 zip、口令校验、报告摘要、确认对话框「安排恢复」）；站点启动日志提示待执行的恢复计划（含离线命令）；server 依赖加 `flate2`。
- 测试：site_backup 单测 +5（下载 zip 回环解包、deflate/嵌套目录、危险路径/不支持压缩/篡改 CRC/缺清单/截断拒绝、5000 文件上限、恢复计划回环与坏文件忽略）；`console_settings.rs` 第 13 步（上传权限/CSRF/坏 zip/成功导入；校验 403/错口令 400/非法名 400/不存在 404/成功报告；计划 403/缺 confirm 400/错口令 400 不落盘/成功写计划 + 开维护 + 成员 503/409 换备份/幂等/GET 视图含路径/DELETE 幂等/取消不关维护）；新 `tests/site_restore.rs`（真实 PG：安装 → 保险柜 → 备份 → 备份后改动（新账号/站点改名/data 标记/恢复计划）→ 停服 → 错口令与缺失备份目录不改动任何东西 → `restore-site` 恢复：安全备份落盘、data/DB 回备份点、配置保留、计划清除、无 pre-restore 残留、DB before-user 在/after-user 无/schema v10 → 重启 readyz 200、备份前账号可登录、备份后账号 401）。`cargo test --workspace`（真实 PG）357 passed / 0 failed / 1 ignored；fmt / clippy `-D warnings` 绿；`node --check console.js` 通过；边界门禁绿。
- 提交：hivepost（main）。
- 下一步：推 `v0.3.3`（含 1D-2g / 1D-2h）；恢复报告展示备份版本高于当前程序时的前端提示；定时备份调度接入控制台；发件/通知设置。

## 2026-12-29 · 1D-2g 品牌位统一检查（TOTP 发行方 + 站点日志）
- 做了什么：审计全仓 `product().brand()` / 字面 `HivePost`，区分「产品品牌位」（保持 HivePost：安装向导页、环境变量模式进程日志、实例管理/关于品牌、`ext` 默认品牌、注释与 MCP 文案）与「站点身份位」（应显示站点名）：TOTP 认证器发行方改用 `console::effective_site_name`——`totp::otpauth_uri_with_issuer` 新增（issuer 为空回退 `HivePost`，标签/查询串 RFC 3986 百分号编码），`totp_setup` 增 `issuer` 参数，返回值 `issuer` 与 `otpauthUri` 带站点名，`/api/auth/totp/setup` 传入站点名；`site_host` 已安装站点启动日志改为「{站点名}」站点已启动、安装完成日志改为站点名（未安装日志与安装页保留产品品牌，尚无站点）。
- 测试：totp 单测新增自定义 issuer（中文/空格编码）与空 issuer 回退；`console_settings.rs` 断言 `/api/auth/totp/setup` 返回 `issuer=设置测试站` 且 `otpauthUri` 以编码后的站点名 issuer 开头；`cargo test --workspace`（真实 PG）351 passed / 0 failed / 1 ignored；fmt / clippy `-D warnings` 绿；边界门禁绿。
- 提交：hivepost（main）。
- 下一步：备份恢复向导（上传 / 口令校验 / 恢复前确认与维护窗口提示）；发件/通知类文案（若后续加）。

## 2026-12-29 · 1D-2f users.manage 受控写桥（宿主确认 + 审计）
- 做了什么：`POST /api/console/users/manage`（仅实例管理员 + CSRF；复用 `PlatformAuth`：`create` / `set-role` / `set-password` / `set-disabled` / `delete`；`create` 角色映射 `instance_admin`→实例管理员 + `workspace_admin`、`user`→普通用户 + `workspace_viewer`；返回面板期望的 `{users, roles, canManage:true, me}`；未知动作/缺参数 400 `console.users`；自我操作/末位管理员/口令策略与 `account.*` 审计沿用平台既有实现）；console.js：`users.read` 改为 `canManage:true`；新增 `users.manage` 桥（复核实例管理员 → 父页面确认对话框 `showConfirmDialog`：动作/目标账号/变更摘要/口令隐藏/危险警示，取消返回 `user.cancelled`，确认后 POST，错误带 `code` 回传）；`api()` 保留响应错误码；console.css 新增 modal 样式；其它未声明接口仍 `console.rpc.readonly`。
- 验证：`console_settings.rs` 第 12 步（成员 403 / 缺 CSRF 403 / 未知动作与缺参 400 / 创建 `ops2` 可登录 / 改角色 `instance_admin` / 重置密码旧密 401 新密 200 / 禁用后不可登录 → 启用可登录 / 自我禁用与自我删除 400 `auth.self-action` / 删除后列表移除）。`cargo test --workspace`（真实 PG）351 passed / 0 failed / 1 ignored；fmt / clippy `-D warnings` 绿；`node --check console.js` 通过；边界门禁绿。
- 提交：hivepost（main）。
- 下一步：推 `v0.3.2`（含 1D-2e 备份 + 1D-2f 写桥）；品牌位统一检查；备份上传/恢复向导。

## 2026-12-29 · 1D-2e 控制台备份：列表、立即备份与下载
- 做了什么：新增 `platform/site_backup.rs`（`<site>/backups` 定位与回退、名称白名单校验、`list_backups` 仅列合法 manifest 目录按时间倒序、stored zip 打包 `zip_backup_dir` 上限 256 MiB / 5000 文件 / 固定时间戳可复现、自实现 CRC32 零新依赖）；console.rs 新增 `GET /api/console/backups`、`POST /api/console/backups`（仅实例管理员 + CSRF + 审计 `console.backup.create`；口令 8–256 字符仅本次使用；复用 `create_backup`，需站点配置 databaseUrl + `<site>/plugins` + 保险柜已初始化且口令一致；互斥 409）、`GET /api/console/backups/{name}/download`（仅实例管理员；名称白名单 + 规范化路径校验 + `spawn_blocking` 打包；`application/zip` + `Content-Disposition` 附件 + no-store；审计 `console.backup.download`；400/403/404/413）；console.js「备份」拆成状态卡 +「手动备份与下载」卡（口令输入、立即备份、列表带时间/体积/文件数与下载按钮；非管理员只读提示）；README 中英更新。
- 验证：site_backup 单测 4 项（名称校验、清单排序/忽略垃圾/回退、zip 回环与确定性、空目录拒绝）；`console_settings.rs` 扩展（列表空/成员 403/短口令 400/缺 CSRF 403/未初始化保险柜 500 提示/初始化后创建成功落盘 manifest+platform.enc/列表含新备份/下载 zip 头与内容/成员下载 403/非法名 400/不存在 404）。`cargo test --workspace`（真实 PG）351 passed / 0 failed / 1 ignored；fmt / clippy `-D warnings` 绿；`node --check console.js` 通过；边界门禁绿。
- 提交：hivepost（main）。
- 下一步：`users.manage` 写桥（宿主确认 + 审计）；备份上传/恢复向导；推 v0.3.2 发布含 1D-2d/1D-2e 的新包。

## 2026-12-29 · 1D-2d 站点名统一（登录/首页/控制台标题）+ 登录页维护公告
- 做了什么：站点名三级来源 `console::effective_site_name`：控制台设置覆盖 → 站点配置 `config/hivepost.json` 的 `siteName`（安装向导写入）→ 产品品牌；`WebAppAssets` 五个页面渲染函数接收站点名（HTML 转义）替换 `__BRAND__`（登录 / 工作区首页 / `/app` / 实例管理 / 控制台标题与抬头、`data-brand`）；登录页新增 `__MAINTENANCE_NOTICE__` 槽，维护开启时显示「维护模式已开启」+ 转义后的提示文案（login.css 新增 `.notice`），关闭不渲染；维护提示页标题/抬头改用站点名；`/api/console/overview` 与设置 `defaultSiteName` 改取站点配置（安装后总览不再停留在品牌名）。
- 测试：web.rs 单测 `pages_render_effective_site_name_and_maintenance_notice_safely`；console.rs 单测 `site_name_falls_back_to_site_config_then_console_override`；`site_install.rs` 总览/重置断言改为安装站点名；`console_settings.rs` 增登录页标题、维护公告转义与关闭隐藏、控制台改名覆盖到登录/控制台/工作区/总览、留空回落站点配置。`cargo test --workspace`（真实 PG）347 passed / 0 failed / 1 ignored；fmt / clippy `-D warnings` 绿。
- 提交：hivepost（main）。
- 下一步：`users.manage` 写桥（宿主确认 + 审计）；备份一键导出/下载；品牌位（安装向导/邮件等）统一检查。

## 2026-12-29 · 1D-4 实测：首发 v0.3.0 GitHub Release（三平台 zip）
- CI：修复 `clippy::single_element_loop` 并钉 Rust 1.96.0 后 main CI 全绿（fmt / clippy / 接真实 PostgreSQL 17 service 的 `cargo test --workspace` / `xtask verify-template`，约 6 分钟）。
- Release：tag `v0.3.0`（指向 `69dcd02`）三平台矩阵全部构建成功（windows-x64 / linux-x64 / macos-arm64，各含 zip + `.sha256`）；首跑 publish job 因未 checkout 仓库，`gh release create --verify-tag` 报 `fatal: not a git repository`；已给 publish job 补 `actions/checkout@v5`（`fetch-depth: 0`）、两 workflow checkout 升 v5，macOS 臂标 `optional`（`continue-on-error`，runner 容量不足排队超时不再阻塞发布），publish 条件为 `!cancelled() && startsWith(ref,'refs/tags/v')`。
- 本轮 v0.3.0：从成功构建的 run 52373539614 下载三平台产物并用 `sha256sum -c` 全部校验 OK 后，`gh release create v0.3.0 ... --generate-notes --verify-tag` 发布（6 个资产：3 zip + 3 sha256；https://github.com/hivepost/framework/releases/tag/v0.3.0 ）；后续 tag 由修好的 workflow 自动发布。
- 验证：YAML 解析通过；产物校验 OK；新 main CI 由本次推送触发。
- 下一步：`users.manage` 写桥（宿主确认 + 审计）；备份一键导出/下载；站点名接入登录/首页标题。

## 2026-12-29 · 1D-2c 控制台设置区扩项（维护模式 / 备份状态 / 2FA 状态）
- 做了什么：控制台设置文件增 `maintenanceEnabled` / `maintenanceMessage`（schema 1 兼容旧文件，缺失/损坏回退关闭）；`POST /api/console/maintenance`（仅实例管理员 + CSRF + 审计 `console.maintenance.update`，文案 1–200 字符且禁控制字符）；`protected_guard` 维护模式拦截非实例管理员（`/api/auth/*` 与实例管理员豁免）：`/api/*` → 503 JSON `site.maintenance` + `Retry-After: 120`，页面 → 503 极简维护提示页（无脚本、仅内联样式 CSP、文案 HTML 转义）；`security_guard` 保留处理器已设置的更严格 CSP；总览 `account.totpEnabled`。console.js 设置区新增「维护模式」「备份」分类：「维护模式」卡片（开关 + 提示文案保存，非管理员只读）；「备份」卡片（只读调度摘要，复用 `GET /api/platform/admin/ops/backup-status`，仅实例管理员可见）；「账号与安全」加 TOTP 状态行。
- 顺带修 CI：Actions 首次 CI 失败——新版 stable clippy 报 `clippy::single_element_loop`（`packages/core/src/kernel.rs` 单元素循环改直写）；两 workflow 的 Rust 工具链钉到 `dtolnay/rust-toolchain@1.96.0`（与本地一致，避免 stable 漂移）。
- 验证：`cargo test --workspace`（真实 PG）345 passed / 0 failed / 1 ignored（新增 console 单测 1 项 + `tests/console_settings.rs` 1 项：安装 → TOTP → 开启维护（含 HTML 特殊字符文案）→ 成员页面/接口 503 与转义/CSP → 未登录仍 302 → 管理员不受限 → 关闭恢复 → 成员改维护 403 → 超长文案 400 → 备份状态管理员可读/成员 403）；fmt / clippy `-D warnings` 绿；`node --check console.js` 通过；边界门禁绿。
- 提交：hivepost（main）。
- 下一步：`users.manage` 写桥（宿主确认 + 审计）；维护模式接入登录页提示；备份一键导出/下载（复用 ops 备份模块）；站点名接入登录/首页标题。

## 2026-12-29 · 1D-4 发行包 CI 工作流
- 做了什么：`.github/workflows/ci.yml`（push main / PR：fmt 检查、clippy `-D warnings`、`cargo test --workspace` 接 PostgreSQL 17 service 注入 `HIVEPOST_TEST_ADMIN_DATABASE_URL`、`xtask verify-template`）；`.github/workflows/release.yml`（tag `v*` 或手动触发：Linux / Windows / macOS 三平台矩阵构建 + `xtask package-server`，上传 zip + `.sha256`；tag 时 `gh release create` 发布 GitHub Release）。
- 验证：两份 YAML 解析校验通过；Release 打包步骤本地实跑 `cargo run --release -p xtask -- package-server --profile release --skip-build` 复现同一 SHA-256（`943338ef…b0cb1`，确定性打包）；Actions 首轮真跑需推到远端后用 tag / 手动触发确认。
- 提交：hivepost（main）。
- 下一步：推首个 `v0.3.0` tag 实测 Release 流水线；或 1D-2 设置区扩项（维护模式 / 备份状态与下载 / 账号安全 2FA 入口）。

## 2026-12-29 · 1D-3 服务器 zip 发行包与覆盖升级自动迁移
- 做了什么：`xtask`（确定性 zip + 模板校验，产出 `release/server/hivepost-server-<版本>-<平台>.zip` + `.sha256`）；`packages/server/site-template/`（示例 config / 主题 / 应用 / README.txt）；`hivepost_host::site_upgrade`（`data/site-state.json`、版本化站点迁移链、降级/超前/损坏 fail-closed）；启动自动迁移（站点状态 → 数据库 schema → 内核状态）；exe 目录含 `config/` + `plugins/` 时自动作为站点根。
- 验证：`cargo test --workspace`（真实 PG）343 passed / 0 failed / 1 ignored；fmt / clippy `-D warnings` 绿；release zip 15.35 MiB / 42 条目，解压实跑安装 + 模拟覆盖升级（0.2.0 → 0.3.0、v9 → v10 库）自动迁移通过。
- 提交：hivepost `8cedd16`（main）。
- 下一步：CI 打包/发布工作流、跨平台交叉打包、站点配置 schema 迁移、覆盖后的陈旧文件清理；或 1D-2 设置区扩项（发件 / 2FA / 备份 / 维护模式）。

## 2026-12-29 · 1D-2b 插件接入控制台视图
- 做了什么：`GET /api/console/sections`（已启用 console-section 插件）+ `GET /console/plugin/{id}` 只读沙箱面板页（注入面板 SDK，严格 CSP + SAMEORIGIN）；`console.js` 左栏动态分组 + iframe 桥（`facts.read` / `users.read` 只读，`users.manage` 拒绝并指引实例管理页）；`panel-sdk.js` 导出 `runtime`。
- 验证：真实 PG `cargo test --workspace` 325 passed；实机站点控制台左栏出现「事实日志」「用户管理」并渲染真实数据。
- 提交：hivepost `4e0007c`（main）。
- 下一步：`users.manage` 写桥（人工确认 + 审计）、设置区扩项、发行包与覆盖升级（1D-3）。

## 2026-12-29 · 1D-2a 站点控制台最小骨架 + 实机验证
- 做了什么：`/console`（左栏固定槽位 + 面包屑 + `Ctrl/⌘ K` 命令面板 + 亮/暗切换）；控制台 API（总览 / 站点设置 / 主题 / 应用；写入需工作区写权限 + CSRF + 平台审计）；视图：总览 / 内容 / 外观 / 扩展 / 设置。
- 修复：`workspace_access` 改为按会话绑定工作区 + 成员角色授权（不再写死 `ws_default`），新装站点不再 403。
- 验证：真实 PG 全套 325 passed；便携 PostgreSQL 17 实机跑通安装向导 + 控制台 `/console`。
- 提交：hivepost `36b8d94`、`3684d1c`（main）。
- 下一步：插件接入控制台视图（1D-2b）。

## 2026-12-29 · 安装向导按反馈收敛 + 平台迁移 10
- 做了什么：向导字段对齐「数据库连接串（测试连接）→ 站点名称 → 用户名 → 电子邮箱 → 密码 → 确认密码」；去掉安装档位 / 工作区名称（固定 personal、默认工作区名=站点名、Agent 工作台不启用）；迁移 10 `platform_account_email`（`accounts.email` + 大小写不敏感唯一部分索引）；登录支持用户名或邮箱；文案统一「密码」。
- 验证：hivepost 319 passed、fmt / clippy 绿；`site_install` 4 项（含邮箱与必填校验）。
- 提交：hivepost `14b856a` + CSS 修复（main）。
- 下一步：控制台骨架（1D-2a）。

## 2026-12-29 · 1D-1 WordPress 式站点目录模式与安装向导
- 做了什么：`hivepost-server --site-dir <dir>`（或 `HIVEPOST_SITE_ROOT`）一个目录即站点（`config/hivepost.json` + `data/`、`themes/`、`plugins/`、`apps/`、`backups/`、`logs/`）；未安装只暴露安装向导（`/`、`/install.css|js`、`/healthz` 200、`/readyz` 503）与 `/api/install/test-db`、`/api/install/run`（回环或 `HIVEPOST_SETUP_TOKEN`；互斥 409；advisory lock 内建首位管理员与默认工作区后原子写配置；库已有账号 409 不写配置）；安装完成同进程热切换为已安装平台路由。
- 验证：`tests/site_install.rs` 4 项（真实 PG 全流程）；hivepost 319 passed、fmt / clippy 绿。
- 提交：hivepost `ca30d34`（main）。
- 下一步：控制台最小骨架（1D-2a）。

## 2026-12-29 · 历史测试欠账清理
- 做了什么：修正迁入 `packages/server` 后 `CARGO_MANIFEST_DIR/../core` 夹具路径；schema v10 断言与迁移列表更新；TOTP 测试辅助改 `snapshot_totp` / `register_totp` 按端口登记，消除并行串扰。
- 验证：真实 PG `cargo test --workspace` 323 passed / 0 failed。
- 提交：hivepost `24a7823`（main）。
- 下一步：1D-2b。

## 2026-12-29 · 服务器与平台底座归属收口
- 做了什么：服务器宿主与平台底座唯一归属 `hivepost/packages/server`（`platform` feature 可选，`--no-default-features` 不编译平台、不链接 PostgreSQL）；`ServerProduct` 扩展点 + `HIVEPOST_*` 环境变量统一；移除过渡包装；模块边界门禁断言服务器只在 hivepost 且零产品名。
- 验证：hivepost 319 passed；边界门禁通过；仓内零产品名残留。
- 提交：hivepost `8b067f1`（main）。
- 下一步：1D-1 站点目录模式。
