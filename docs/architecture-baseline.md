# HivePost 架构基线（参考系、升级与完成判据）

> 状态：2026-12-31 基线 v1（随 0.4.0 发版同步）。用途：内部对照表，所有架构切片以此为准；不是对外宣传文案。
> 参考系：WordPress（20 年验证的公开应用服务器 + 扩展生态）、Halo（现代 Console 与克制的核心边界）。

## 1. 定位

HivePost 是**双面服务器**：

- **对外服务面**：自托管的公开站点与应用（内容站、电商、社区等由插件/应用组合出来，Core 不写死业务域）。
- **对内 Agent 面**：常驻服务器、贯穿服务器与桌面的操作者，调用宿主功能、插件与数据完成任务。
- **同一底座**：认证、权限、数据、扩展、备份、升级、审计。

两条硬边界：

1. **Agent 是第一方系统应用，不写进内核特权路径**：它使用与其他扩展相同的契约（页面 / 公开路由 / 工具 / 事件）以及宿主提供的模型网关、调度、审批、审计能力。
2. **三数据平面不混**：
   - 对外服务数据（公开内容/商品/动态）：服务端可读、可搜索、可缓存；
   - 私有工作区数据：服务端可读，供 Agent 使用；
   - 保险柜：端到端加密，服务端不可读；Agent 只能把解密后的动作路由给会话/桌面节点执行。
3. **两套身份**：操作者（实例管理员 / 工作区成员）与外部用户（访客/客户/社区成员）分离；Agent 只能代表操作者行动。外部用户契约现在预留接口，不落业务表。

## 2. 参考系分工

| 参考 | 提供什么 | 不照搬什么 |
|---|---|---|
| WordPress | 公开应用服务器原语：内容类型/分类法/字段、媒体、用户能力、服务端渲染与主题层级、固定链接、插件生命周期、Cron、邮件、REST、导入导出、隐私工具 | PHP 进程内 hook、`options/postmeta` 无类型存储、五角色照搬、单页后台上世纪交互、核心内评论/电商、multisite |
| Halo | 现代 Console 交互：命令面板、批量操作、可搜索单页设置、设计令牌组件；备份加密/保留/恢复向导；主题预览；核心克制、商城/多语言/云备份放插件 | 商城与付费功能、控制台换肤、Java 技术栈、具体视觉样式 |

## 3. 架构基线表

| 领域 | 基线决定 | 现状 / 代码位置 |
|---|---|---|
| 安装与站点生命周期 | 站点目录 + 版本化迁移 + 超前 fail-closed + 覆盖升级；升级另见 §4 | `entry.rs` `site_host.rs` `packages/host/site*`；升级系统 4A–4G 已全部落地：更新发现/验签/兼容门控、回滚点、升级事务/暂存/解包/应用/健康检查与失败自动回滚、`releases/<version>/` 与 `current` 切换、Unix 自重启/Windows updater helper、自动安全更新闭环、扩展更新管道、更新通知/站内提醒/导航红点、回滚入口强化（`host/update_manifest.rs` `platform/updates.rs` `platform/rollback_points.rs` `platform/deployment.rs` `platform/extension_updates.rs`，控制台「系统 → 更新」，见 §4.4 进度） |
| 路由与登录 | 服务器交付分工：`/` 公开站点前端、`/space/{username}` 公开个人空间、`/workspace` 私有工作区/保险柜、`/console` 站点后台、`/login` 统一登录 | 已落地 R1：`/` 由 `public_site.rs` 用当前主题渲染公开首页（最新已发布内容卡片、canonical/robots/OG/ETag、严格 CSP、维护 503）；`/space/{username}` 公开个人空间（按启用账号用户名大小写不敏感匹配，仅已发布内容，本人显示「进入工作区」且 no-store，未知 404，作者链接自内容详情页）；旧工作区应用迁到 `/workspace`（需登录，旧 `/` 不再返回）；`/login` 统一登录，`next` 白名单 `/workspace`、`/console`，管理员默认 `/console`，普通成员默认 `/space/{username}`，强制改密 `/workspace?onboarding=password`，普通成员访问 `/console` 302 回 `/space/{username}` |
| 控制台交互 | Halo 式：命令面板、批量操作、设置可搜索、骨架屏、设计令牌 | `web_app/console.*`：已有侧栏/命令面板/亮暗/设置分类；第一批交互补齐已落地：设计令牌（`console.css` 亮/暗语义颜色/间距/圆角/字号/阴影/层级变量）、统一骨架屏（`console.js` 统一骨架组件接入总览/内容/媒体/备份/设置等加载态，含错误重试切换）、设置搜索（`console.js` 分类与设置项中英关键词过滤、分类命中提示与空态，保持一致保存行为）；第二批已落地：批量操作框架（`console.js` 当前列表多选/全选、批量工具栏、逐项顺序执行与部分失败汇总弹窗，接入内容/媒体/备份列表的批量发布/撤回/归档/删除，删除二次确认与恢复前安全备份二次确认，勾选状态跨筛选自动裁剪，复用既有单项接口与审计） |
| 内容模型 | 类型化内容契约（PG 表/JSONB，不建 EAV/options 垃圾场），服务端可读 | 已落地 C1-A：迁移 12（`content_types` 字段契约 JSONB + 种子 `post`/`page`、`content_entries` 结构化正文块 + `fields` + 状态、`content_terms`/`content_entry_terms`）；`platform/content.rs` 控制台条目/类型/分类法 CRUD、严格校验与 `content.*` 审计；控制台「管理 → 内容」管理页；平台备份 schema v12（29 表）；正文写入支持 `:::plugin/<pluginId>/<blockId>` 指令（`name: value` 字段行，`:::` 结束），按已启用插件块注册表严格校验插件块（未知块/字段/缺失必填/重复字段/未闭合返回 `400 content.body`）；控制台内容块编辑器最小闭环已落地：结构化区块卡片编辑（段落/标题/列表/引用/代码/图片/提示框 + 插件块字段表单，`GET /api/console/content` 返回 `pluginBlocks` 元数据）、`POST /api/console/content/preview` 服务端预览与逐块校验（返回 `{valid, issues[], blocks, html}`，复用站点注册表与媒体存在性校验，HTML 全转义）、保存接受结构化 `blocks` 数组并规范化持久化（旧 `body` 标记接口兼容） |
| 媒体/附件 | 内容寻址、MIME 校验、尺寸变体、alt、配额、孤儿清理、纳入备份 | 已落地 C1-B：迁移 13（`media_assets` + `content_entries.featured_media_id`）；`platform/media.rs` 内容寻址对象存储 `data/media/objects/`、魔数嗅探（图片/PDF/纯文本，拒绝活动内容）、480w/960w 变体、alt/标题、单文件 8MiB 与 200MiB/2000 资产配额、引用中禁止删除与孤儿清理、审计 `content.media.*`、公开 `/media/{sha}` 不可变缓存与 304；控制台「管理 → 媒体」；备份清单 `media` 闭包 + `restore-site` / 回滚点覆盖媒体对象 |
| 公开渲染与主题 | 服务端渲染公开层 + 主题隔离 + 缓存 + 严格 CSP；与后台隔离 | 已有 `/p/*` 插件公开页（no-store）+ `/c/{type}` 分页列表与 `/c/{type}/{slug}` 详情（正文块/图片变体/封面/分类标签/自定义字段），主题 `publicLayout` 服务端渲染、严格 CSP/转义、维护 503；统一块（组件）契约已落地（`packages/host/src/blocks.rs` + `public_page.rs`）：单一 `BlockNode { type, schemaVersion, props, children }` 模型与命名空间注册表（`core/*` 语义 10 类 + `core/layout/*` 布局 4 类），props schema（类型/必填/枚举/范围/格式）、子节点规则（stack 仅 layout 1–16、深度 ≤6；语义块不可入 stack）、允许上下文（page 仅外壳布局树；`heading` 别名按上下文区分正文/布局标题）、版本迁移（写入持久化 `schemaVersion:1`、旧数据缺省 0 迁移）、统一服务端渲染与安全降级（未知类型/超前版本仅输出转义文本或跳过）；插件自定义块 S4 已落地（`blocks.rs` `PluginBlockDef`/`BlockRegistry::with_plugin_blocks`、`platform/plugin_blocks.rs` 从已启用插件清单构建注册表、固定安全模板 `hp-plugin-block` 转义渲染、正文/插件公开页支持、停用插件时内容安全降级与公开页 404）；公开契约支持全部语义块（含 image srcset/sizes/alt/caption/宽高）；C1-B 缓存与 SEO：ETag/304 + `Cache-Control: public, max-age=0, must-revalidate`、canonical/robots/OG/Twitter、`/robots.txt`、`/sitemap.xml`（仅已发布） |
| 用户与权限 | 操作者/外部用户两身份；实例管理员 + 工作区角色 + 插件权限分级；Agent 代表操作者 | 操作者侧完整（`auth.rs` `console.rs` `admin_plugins.rs`）；外部用户契约 v1 预留收口（`platform/external_users.rs`：`ExternalUserProvider` 注入、`ExternalPrincipal` 仅 public scope / 不签发操作者会话 / 不可被 Agent 代表、`/api/external/v1/*` 默认 503 fail-closed、响应 no-store；不落业务表） |
| 扩展契约 | Manifest v2：页面 + 公开路由 + 工具 + 事件；签名 + 能力沙箱 + 审计 | 现有插件/应用生命周期与权限后端；工具（actions + 工具注册表/MCP）、`publicPages` 公开路由/页面契约、`events` 事件订阅契约（白名单宿主事件 + 插件自定义事件 `plugin.<插件 id>.<事件 id>` → 只读动作投递）、插件自定义事件发布 `publishEvents[]`（`host.publishEvent` 注入点 + 内核来源/权限/策略/载荷校验 + 宿主代发布接口 `POST /api/console/events/publish` + 审计 `system.event.publish`）、插件自定义块声明 `blocks[]`（块注册表 S4：`plugin/<插件 id>/<块 id>`、声明字段校验、已启用插件注册表、安全模板渲染）与宿主事件发布（Agent 运行、升级/扩展更新、任务/备份事件）均已落地 |
| 主题 | 列表/启用/设置；补预览/截图/包校验；负责公开层渲染 | `theme`（host）已有基础与 `publicLayout` 公开页契约（节点校验/服务端渲染/严格 CSP）、主题包校验（`validate_theme_package_dir`）与扩展更新主题管道；主题预览与缩略图已落地：`GET /api/themes/{theme_id}/preview` 用候选主题的 `publicLayout` 与已保存设置值服务端渲染示例公开页（不切换当前启用主题、`noindex,nofollow`、`no-store`、严格公开页 CSP、文本转义），`GET /api/themes/{theme_id}/screenshot` 服务端生成无脚本 SVG 缩略图（主题名/版本/描述/标题说明/安全颜色 token 转义；`theme_preview_data`/`render_theme_screenshot_svg`/`theme_screenshot_svg` 在 `host/src/theme.rs`）；控制台「外观」页展示缩略图与新窗口「预览」入口；仍为服务端渲染预览与 SVG 缩略图，不依赖真实浏览器截图 |
| 备份与恢复 | 加密 zip、校验、恢复计划、定时 runner + retention、版本超前 fail-closed | `backup.rs` `site_backup.rs` `backup_schedule.rs` `backup_status.rs` `backup_retention.rs` `ops.rs`；schema v13（30 表）与媒体对象 `media` 闭包随整站备份/校验/恢复（缺失/篡改 fail-closed）；回滚点包含 `data/media/`；定时备份失败邮件通知已落地（`notify.rs` + 事件总线）；备份生命周期补全已落地：手动备份删除（`DELETE /api/console/backups/{name}`，仅实例管理员 + CSRF + 显式确认，名称/路径穿越校验，404/409 恢复计划引用保护，`pre-restore-*` 需 `confirmProtected` 二次确认，审计 `console.backup.delete` 仅元信息）+ 普通备份保留策略（`backup_retention.rs`：`GET/POST /api/console/backup-retention` 持久化与审计 `console.backup.retention`、只读预览 `.../preview`、确认清理 `.../cleanup` 与审计 `console.backup.cleanup`；永不清理 `.restore-plan.json` 引用、`pre-restore-*`、`scheduled-*` 与升级回滚点，清理前取定时备份锁）；控制台「设置 → 备份」提供删除按钮与保留策略卡（预览/确认清理/中英词条） |
| 邮件/通知 | SMTP 为宿主基础服务 + 测试发送 + 邀请/重置/备份失败/升级通知 | 已落地：`platform/smtp.rs`（配置校验/口令只写不回显、STARTTLS/SSL-TLS、测试发送）、`platform/notify.rs`（通知接收邮箱、最近通知记录、失败事件发信）；账号邀请/口令重置、定时备份失败、升级与扩展更新事件均复用同一 SMTP/事件通知通道；控制台「设置 → 邮件」与「更新通知」卡 |
| 调度与事件 | 通用任务调度 + 事件总线（不只备份）；仍允许系统定时器触发 | 已有外部定时驱动的任务调度（含 `agent.scheduled` 到期执行 Agent 定时任务、`update.auto` 自动安全更新）、宿主事件总线与插件事件订阅投递（`tasks.rs` `events.rs` `event_api.rs`）；Agent 运行事件（`agent.run.waiting_approval/completed/failed/cancelled`）、升级/扩展更新事件与任务/备份事件均已发布；插件自定义事件发布闭环已落地（`publishEvents[]` 声明、命名空间/启用/策略/权限/载荷校验、`host.publishEvent` 与 `POST /api/console/events/publish` 发布、只读订阅投递、审计 `system.event.publish`、控制台目录与发布表单/最近事件） |
| API/集成 | 作用域 Token、Webhook、**MCP 兼容工具协议**；复用设备密钥/MCP token | 已落地作用域 Token 与 Webhook 最小闭环：`platform/api_tokens.rs`（仅哈希 `data/ops/api-tokens.json`、固定作用域白名单、5 分钟–365 天有效期、撤销/过期/账号停用即时失效、控制台管理接口与集成 Bearer 接口 `/api/integrations/v1/*`、审计 `integration.token.*`）、`platform/webhooks.rs`（`data/ops/webhooks.json` 订阅与 HSM 密封 `whsec_*` 密钥、复用宿主事件白名单与插件自定义事件、`webhook-events.jsonl` 队列与进程内 worker、`webhook-payloads/` 待投递 spool、HMAC-SHA256 签名与 `X-HivePost-Signature`/`X-HivePost-Timestamp`、3 次指数退避重试 + 每订阅 60s/20 次限流、审计 `integration.webhook.*`）、`platform/integrations_api.rs`（Bearer 只读展示，响应 no-store）；控制台「系统 → 集成」页；MCP 兼容工具协议见工具/Agent 行 |
| Agent 层 | 模型网关、工具注册表、任务/运行/调度、上下文检索、审批/审计、桌面桥 | 第一方系统应用最小闭环已落地：模型网关（`model_gateway.rs`：OpenAI 兼容 `/chat/completions`、密钥只写不回显、固定错误码）、对话+运行与工具调用闭环（`agent.rs`：模型工具调用经统一能力面登记待确认 → 控制台批准执行 → 结果回填模型继续，未知/非法工具即时回填错误）、运行生命周期（取消：拒绝待确认调用/补齐工具占位/发布 `agent.run.cancelled`；重试失败或已取消运行：`retriedFrom` + 补齐缺失工具结果）、工具审批策略（`toolPolicy`：默认 `manual` 全人工；`auto-read-host` 仅宿主内置只读工具登记后自动批准执行，插件动作永不自动，审计 `agent.tool.auto_approved`）、Agent 事件发布（`agent.run.waiting_approval/completed/failed/cancelled` 入白名单可被插件只读订阅）、Agent 定时任务（定义/启停/立即执行 + 宿主任务 `agent.scheduled` 接入 `tasks.rs`，ops 进程按间隔到期执行并共享 `agent.json` 状态）、桌面桥契约 v1（`agent_bridge.rs`：节点令牌只回显一次/仅存哈希、节点 register/poll/result Bearer 契约、本地能力暴露为 `desktop__<nodeId>__<capId>` 工具、桥任务始终人工批准、保险柜能力仅回传脱敏摘要对象、审计与状态只留元信息/哈希且结果回填后清理）、站点上下文检索（`agent_context.rs`：实例管理员在控制台 Agent 页选择只读脱敏来源 `content` 已发布内容 / `media` 媒体元数据 / `notices` 系统提醒并配置长度上限 500–8000 字符，默认不启用；`POST /api/console/agent/context` 校验持久化并审计 `agent.context.update`；每次运行按最近用户消息装配带来源引用 `content:<type>/<slug>` / `media:<sha256>` / `notice:<id>` 的有界上下文块，片段仅作为临时 `system` 消息发给模型，不落对话/运行状态/审计/事件——运行只保存 `context` 元信息（来源、引用、字符数、truncated、digest 与片段长度/哈希）并审计 `agent.context.assemble`；模型可调用复用统一能力面审批与审计的宿主只读工具 `host__context-search`，仅可检索已启用来源，未启用 fail-closed）、流式输出（`model_gateway.rs` 发送 `stream: true` 并增量解析 OpenAI 兼容 SSE 分片/工具调用/用量/chunked 传输，非 SSE JSON 响应与未产生增量前的 HTTP 400/协议错误回退非流式；`agent.rs` 的 `?stream=1` 对消息/继续/重试返回 NDJSON `start`/`delta`/`done`/`error`，增量不落状态/审计/事件、最终消息只存一条，取消在分片间与 100ms 空闲轮询中止读取且不存半截消息；控制台 Agent 页流式气泡与「取消生成」按钮）、控制台「工作台 → Agent」页（网关配置/测试、策略切换、上下文来源配置与引用展示、定时任务管理、桌面桥配对与任务审批、对话列表与标题/ID 搜索、状态筛选、标题原地重命名（`POST /api/console/agent/conversations/{id}/rename`，审计 `agent.conversation.rename` 仅记 id 与字符数）、消息/工具调用/工具结果复制、运行历史切换查看详情与完整上下文引用明细、消息/审批/运行历史与取消重试）；第一方 Agent 页会话与交互最小闭环已补齐；`agent-workbench` 仍为可选插件壳 |
| i18n | UI 先中/英；内容多语言插件化 | UI 中英双语已落地：`web_app/i18n.js` 精确词典 + `{name}` 占位模板 + DOM 观察器，控制台/登录/安装/工作区可切换且覆盖长尾文案与原生确认框；内容多语言保持插件化（未做） |
| 数据安全 | 三数据平面 + E2EE + 审计 + 限速 + 可选 TOTP + strict CSP/CSRF | `auth.rs` `totp.rs` `workspace_e2ee*.rs` `web.rs`；审计查看已落地（控制台「审计」页 `GET /api/console/audit`，实例 + 当前工作区管理操作、动作前缀筛选与游标分页，仅实例管理员）；自助隐私导出已落地（`platform/privacy.rs`：`GET /api/account/privacy/export` 本人 + `GET /api/console/privacy/export?username=` 仅实例管理员；ZIP 含 manifest/account/workspaces/content/media/activity，脱敏排除口令哈希/令牌/TOTP/设备密钥/账号根密钥/工作区端到端密文/其他账号数据，写审计 `account.privacy.export`） |
| 分发与生态 | 先本地/官方签名源 + 发布者信任根，市场后置；不开放任意来源 | `admin_plugins.rs` `apps/*` + 发布者注册表 |

## 4. 升级系统（WordPress 式，已定策略）

### 4.1 策略（已采纳）

1. **回滚点不依赖备份口令**：升级前自动创建宿主内部回滚点 = 数据库逻辑快照 + 程序/站点文件清单快照，由宿主临时密钥保护，仅宿主可读；用户加密备份仍是灾备，不用于每次升级回滚。
2. **自动更新默认关闭**：仅管理员可显式开启「安全更新自动安装」；功能/大版本更新永远手动确认。升级前仍进入维护模式并创建回滚点。
3. **更新源只认官方签名源 + 手动离线包**：在线更新强制验签（发布签名 + SHA-256）；离线/内网环境可上传更新包，同样强制验签与校验；不接第三方镜像、不执行未签名包。

### 4.2 升级对象

- 程序本体（`hivepost-server` 二进制、内嵌/外置 assets、站点模板）
- 主题、插件、应用（含新增权限需重新确认）
- 数据 schema / 站点迁移（沿用现有自动迁移）
- 站点配置与数据目录不动：`config/`、`data/`、`backups/`、`logs/`、用户内容保留

### 4.3 一次升级的事务流程

1. **发现更新**：控制台「更新」页 + 导航红点：当前版本、可用版本、更新日志、兼容性（宿主/插件/主题 `requiresHost`、`schemaRange`）；`stable` / `security` 通道；支持离线包上传。
2. **前置检查**：实例管理员 + CSRF；升级锁（防并发）；磁盘/写权限；待执行迁移；不兼容扩展提示；自动开启维护模式。
3. **回滚点**：创建数据库逻辑快照 + 程序/站点文件清单快照；失败则中止升级。
4. **下载与验签**：更新清单（版本、下载地址、SHA-256、发布签名、说明、迁移范围）；写入 `updates/` staging，路径/大小校验；验签失败拒绝。
5. **应用与重启**：暂存解包 → 停服/切换到新 release（Unix 原子切换 + 自重启；Windows 由 updater helper 待进程退出后替换并拉起；容器部署只更新镜像并提示重建，不原地改文件）→ 运行站点/DB/内核迁移。
6. **验收与回滚**：健康检查（DB、迁移、插件加载、模板校验）；写审计 `system.upgrade`（from/to、包哈希、签名、回滚点）；成功后清维护模式。任一阶段失败：自动回滚程序与数据、恢复维护状态并报告。
7. **扩展更新**：插件/主题/应用复用同一管道（注册表或离线包 → 验签 → 版本兼容 → staging 安装保留数据 → 重新加载）；新增权限弹确认；支持单项与批量更新。
8. **通知**：更新可用/成功/失败写审计，接 SMTP 与 Agent 提醒；支持维护窗口。

### 4.4 需新增的契约与模块

- `update-manifest`：签名发布元数据（渠道、版本、最低来源版本、schema 范围、包哈希、签名、说明）。
- 扩展清单新增 `requiresHost`、`schemaRange`（升级兼容门控）。
- **更新引擎**：staging、事务日志、升级锁、回滚点生成/恢复、健康检查；与现有维护模式、备份校验、`site_upgrade` 迁移、降级/超前 fail-closed 衔接。
- **跨平台重启/替换协议**：Linux/macOS 原子切换 + 自重启；Windows updater helper；systemd/容器运行差异处理。
- 控制台「更新」页：状态、日志、进度、离线包上传、回滚入口；仅实例管理员可见。
- 审计动作：`system.update.check` / `system.upgrade.start` / `system.upgrade.success` / `system.upgrade.fail` / `system.upgrade.rollback` / `extension.update.*`。
- 验收用例：错签名拒绝、降级拒绝、schema 超前拒绝、升级中断可回滚、回滚恢复数据库与程序文件、非管理员 403、缺 CSRF 403、不兼容扩展阻断、升级后健康检查全绿。

**落地进度**：
- 4A 已完成：`update-manifest` v1 契约与 Ed25519 验签（`packages/host/src/update_manifest.rs`）；官方签名源 / 离线清单检查、通道 / 平台 / 降级 / 最低来源版本 / 站点 schema（含超前 fail-closed）/ 扩展兼容门控（插件 `hostVersion`、平台应用 `platformVersion`）、`data/ops/update-state.json`、审计 `system.update.check`、事件 `system.upgrade.available`（同版本只公告一次）与 `GET/POST /api/console/updates*`（`packages/server/src/platform/updates.rs`）；控制台「系统 → 更新」页。已覆盖错签名拒绝、降级拒绝、schema 超前拒绝/区间拒绝、非管理员 403、缺 CSRF 403、不兼容扩展阻断。
- 4B 已完成：回滚点（`packages/server/src/platform/rollback_points.rs`：`data/ops/rollback-points/<pointId>/`，数据库逻辑快照 + 站点文件快照，gzip + AES-256-GCM + HKDF 派生密钥 + 清单 HMAC-SHA256，宿主临时密钥 `data/ops/rollback-key` 0600、不回显；`data/ops/backup.rs` 增 `export_platform_snapshot` / `restore_platform_snapshot`（单事务清空并重建平台/应用 schema）；控制台接口 `GET/POST /api/console/updates/rollback-points`、`GET/DELETE .../{id}`、`POST .../{id}/verify|restore`；恢复自动维护模式并还原、失败回退、排除 `backups/ logs/ updates/ rollback-points/`；审计 `system.upgrade.rollback`（`detail.op = create|verify|restore|delete`）；4A 更新检查视图内嵌 `rollback` 摘要；控制台「回滚点」卡）。已覆盖篡改/缺密钥拒绝、文件与数据库一致回滚、排除目录不动、维护状态还原、删除与 404/400、成员 403 与缺 CSRF 403。
- 4C-1 已完成（升级前自动创建回滚点）：`updates.rs` 抽出可复用评估 `evaluate_update` 并新增 `POST /api/console/updates/upgrade/prepare` / `POST /api/console/updates/upgrade/abort`：重新执行 4A 全量门控 → 原子占位升级锁/事务文件 `data/ops/upgrade-transaction.json`（`create_new`、0600、stage `preparing` → `rollback-point-ready`、令牌不回显）→ 自动开启维护模式（记录准备前状态/文案）→ 调 `rollback_points::create_point_with_trigger(trigger = upgrade)` 自动创建升级回滚点 → 审计 `system.upgrade.rollback`（`op: create`、`trigger: upgrade`）与 `system.upgrade.start`；失败撤销准备（恢复维护、删除事务）；取消恢复准备前维护状态、清除事务并保留回滚点、审计 `system.upgrade.fail`；`GET /api/console/updates` 增 `upgrade: { inProgress, transaction }`；控制台新增「升级准备」卡与「开始升级准备（自动创建回滚点）」；已覆盖错签名/阻断（附 `blockers`）/已最新/并发 409、准备即建升级回滚点并进入维护、取消还原自定义维护状态且保留回滚点、重复取消 `upgrade.none`、成员 403 与缺 CSRF 403。
- 4C-2 已完成（更新包 staging 推进）：`POST /api/console/updates/upgrade/stage`（按事务 `package.url` 下载）与 `POST .../stage/upload`（离线包上传，`Content-Type: application/zip` 例外路由）：事务必须为 `rollback-point-ready`；校验包大小（`upgrade.package-size`）、SHA-256（`upgrade.package-hash`）与自实现 ZIP 结构检查（`upgrade.package`：路径穿越/绝对路径/重复条目/压缩方式/ZIP64/压缩炸弹/缺 `VERSION` 或 `hivepost-server`/禁用 `config/hivepost.json` 与 `data/` `backups/` `logs/` 内容）；原子写入 `updates/staging/<version>/package.zip`，事务推进 `package-staged` 并记录来源/字节/摘要/条目数/解压大小/时间；失败保持可重试，已暂存 409 `upgrade.state`，无地址 409 `upgrade.source`，源错误 502 `upgrade.fetch`；取消清理 staging 目录并保留回滚点；审计 `system.upgrade.start`（`stage: package-staged` 成功 / `stage: staging` 失败）；控制台「升级准备」卡支持下载暂存、离线包上传与暂存详情；已覆盖 hash/size/截断/500/路径穿越/缺程序/离线包/取消清理/成员 403/缺 CSRF 403。
- 4C-3 已完成（解包、应用、健康检查与失败自动回滚）：`POST /api/console/updates/upgrade/unpack`（重验摘要、解出 stored/deflate 条目并校验大小与 CRC-32、原子解包 `updates/unpacked/<version>/`、校验 VERSION/内置插件清单/示例配置/主题 JSON）、`POST /api/console/updates/upgrade/apply`（保护路径跳过、程序改名回退替换、应用后健康检查：配置/状态/插件清单/主题 JSON/宿主站点健康无 error）；成功 → `applied`（待重启）、还原维护状态、清理 staging/unpacked、审计 `system.upgrade.success`；失败 → `rollback_points::restore_point_for_upgrade` 自动回滚、清除事务、审计 `system.upgrade.fail`（`reason: apply-failed`）与 `system.upgrade.rollback`（`auto: true`）返回 `upgrade.apply-failed`；`applied` 禁止取消，下次准备时自动收尾；集成测试 `tests/upgrade_apply.rs` 覆盖阶段校验、篡改摘要、非法插件资产、正常应用、健康检查失败自动回滚（文件/数据库/维护状态/审计）、成员 403 与缺 CSRF 403。
- 4D-1 已完成（发布目录与切换协议）：`packages/server/src/platform/deployment.rs` 部署形态识别（站点目录 / systemd / 容器，`HIVEPOST_DEPLOYMENT` 覆盖，容器/systemd 只提示重新部署、拒绝 `apply`/`switch` 返回 `409 upgrade.manual-deploy` 且不原地改文件）、`releases/<version>/` 原子安装（跳过受保护路径、Unix 恢复程序可执行位）、`current` 切换（Unix 相对符号链接原子 rename、Windows 目录联接）、`apply` 同时安装发布目录并在失败回滚时清理、`POST /api/console/updates/upgrade/switch`（`applied` → `switched`、旧发布保留最多 5 个且不删 current、审计 `system.upgrade.success stage: switched`）、`GET /api/console/updates` 暴露 `deployment` 视图、回滚点排除 `releases/`+`current` 并在恢复后按 `VERSION` 对齐 `current`；控制台「部署形态」卡与「切换到新发布」；集成测试 `tests/upgrade_apply.rs` 覆盖发布安装/切换/回滚清理、容器与 systemd 视图及拒绝。
- 4D-2 已完成（跨平台重启协议）：`POST /api/console/updates/upgrade/switch` 切换并重启——Unix 原子切换 `current` 符号链接后以原子参数+`--site-dir` 拉起新发布程序（`HIVEPOST_RESTART_GRACE_MS` 端口重试），事务记录 `restart: { mode: "self", launchedPid }`，旧进程响应后优雅退出（1.5s 兜底强制退出）；Windows 写 `data/ops/upgrade-restart-plan.json`（0600）+ 持有 `data/ops/upgrade-restart.lock` 并启动分离 updater helper（`__hivepost-upgrade-helper --plan <file>`），helper 等待旧进程退出（锁释放）后切换 `current` 目录联接、重定向日志拉起新程序并写 `data/ops/upgrade-restart-result.json`，失败回退事务阶段 `switched → applied`；新进程启动 `finalize_restart_on_boot` 清理 `switched` 事务、裁剪旧发布、标记结果并审计 `system.upgrade.success`（`stage: restarted`）；`upgrade.lastRestart` 视图；控制台展示重启进度/结果并自动刷新；集成测试 `tests/upgrade_restart.rs` 覆盖 helper 等待锁/切换/拉起/失败回退与完整重启收尾（Linux CI 覆盖 Unix 自重启，本机覆盖 Windows helper）。
- 4E 已完成（扩展更新管道）：`packages/host/src/extension_update_manifest.rs` 签名 `extension-update-manifest` v1（kind/id/version/minFromVersion/requiresHost/package/releaseNotes，官方更新公钥验签 fail-closed）；`packages/server/src/platform/extension_updates.rs` 检查（插件/主题/应用已安装版本对比、requiresHost/minFromVersion/降级门控、`data/ops/extension-update-state.json`、审计 `extension.update.check`）、暂存（URL 下载/离线 `application/zip` 上传、大小+SHA-256、严格 ZIP 解包与分类型校验、`updates/extensions/<kind>/<id>/<version>/`、审计 `extension.update.start/fail`）、应用（单项/批量≤16、插件内核 `stage_update_from_path`+`confirm_update` 与新增权限/信任变更 `confirmPermissions` 二次确认、主题备份+原子替换+装配校验保留 `data/themes/state.json`、应用复用 `apply_package_from_dir` 保留数据、成功清理并审计 `extension.update.success/fail`）；`GET /api/console/updates` 内嵌 `extensionUpdates`，控制台「扩展更新」卡（检查/暂存/上传/应用/批量/权限确认）；集成测试 `tests/extension_updates.rs` 覆盖验签/降级/宿主/来源版本门控、下载与离线上传、摘要/大小/包内身份校验、插件新增权限二次确认与数据保留、主题状态保留、应用升级、批量部分失败、成员 403 与缺 CSRF 403。
- 4F-1 已完成（更新通知与站内提醒）：升级应用成功/失败/自动回滚与扩展更新成功/失败发布宿主事件（`system.upgrade.succeeded/failed/rollback`、`extension.update.succeeded/failed`，后两者加入 `HOST_EVENT_KINDS` 白名单）；既有订阅者发送 SMTP 通知；`packages/server/src/platform/notices.rs` 维护站内系统提醒 `data/ops/system-notices.json`（0600、最多 50 条、脱敏摘要），`GET /api/console/updates` 暴露 `notifications`/`notices`，`GET /api/console/agent` 暴露 `notices`，`POST /api/console/notices/{id}/read` 与 `POST /api/console/notices/read-all`（实例管理员 + CSRF，审计 `system.notice.read`）；控制台更新页「更新通知」卡与 Agent 页「系统提醒」卡；集成测试 `tests/updates.rs` 覆盖可用提醒、更新页/Agent 视图、已读持久化与成员 403/缺 CSRF 403。
- 4F-2 已完成（维护窗口与自动安全更新开关）：`console/settings.json` 的 `updates` 扩展为 `{ channel, autoSecurityEnabled, maintenanceWindow }`（默认关闭/默认未启用；旧设置与损坏值安全归一化；通道切换保留开关与窗口）；`POST /api/console/updates/settings`（仅实例管理员 + CSRF）校验通道与 UTC 周窗口（1–7 星期/开始分钟/15–720 分钟，可跨午夜，错误码 `update.channel`/`update.window`）并审计 `system.update.settings`；`GET /api/console/updates` 暴露 `settings`、`window`（`allowedNow`/`inWindow`/`nextStartAtMs`/`windowEndsAtMs`）与真实 `autoUpdate`；控制台新增「自动安全更新与维护窗口」卡（显式开启确认、UTC 窗口表单与运行态展示）；单测覆盖窗口跨午夜/星期换算/非法窗口/归一化，`tests/updates.rs` 覆盖默认关闭、非法拒绝、保存持久化与审计、通道切换保留设置、成员 403/缺 CSRF 403。
- 4F-3 已完成（自动安全更新任务）：`tasks.rs` 新增内置任务 `update.auto`（仅 `autoSecurityEnabled` 时启用，每小时检查；维护窗口启用时窗口外 `skippedReason: outside-maintenance-window`，显式 `--task` 同样受限；`GET /api/console/tasks` 展示）；`updates.rs` 新增 `run_auto_security_in_ops`（ops 进程最小平台状态；只认官方源签名清单并强制 `security` 通道，stable 清单跳过无副作用；完整 4A 门控，阻断失败 `update.incompatible`；通过后复用升级准备 `trigger: "auto"` + 回滚点 + 维护模式、暂存/解包/应用与健康检查，失败自动回滚；合成系统会话使审计为 `system` 身份且带 `auto: true`，请求 id `auto-security-update`；应用成功发布 `system.upgrade.succeeded` 与站内提醒；`update-state.json` 记录 `autoLastAttempt`，失败同版本 6 小时冷却；事务停在 `applied` 待管理员确认切换发布/重启）；`upgrade` 视图暴露事务 `trigger` 与 `autoUpdate.lastAttempt`，控制台更新页显示最近自动安全更新与自动触发提示；集成测试 `tests/upgrade_auto.rs` 覆盖默认关闭、仅 security、错签名拒绝、窗口外跳过、窗口内全链路应用到 `applied` 及已有事务跳过。
- 4G-1 已完成（自动安全更新闭环到 switched）：`update.auto` 应用成功（事务 `applied`、`trigger: auto`、`security`、站点形态）后 ops 原子写入 `data/ops/upgrade-switch-request.json`（schema 1、0600，令牌/目标版本/`requestedAtMs`/来源 `auto`）；服务端启动平台路由后挂载 watcher（`HIVEPOST_SWITCH_REQUEST_POLL_MS` 默认 2000ms，`0` 关闭），校验事务阶段/令牌/目标版本/`trigger=auto`/`security`/站点形态/24h TTL 后先删请求防重入，以系统会话（`actorType: system`、`auto: true`、请求 id `auto-switch-request`）复用 `switch_release_inner` 完成 Unix 自重启 / Windows updater helper，新进程 `finalize_restart_on_boot` 收尾到 `restarted`（审计 `trigger`/`auto`）；无效/过期/部署形态不符/stale/不匹配请求删除并审计 `system.upgrade.switch-request`（failure）且不重试，切换失败保留 `applied` 并留审计；apply 失败回滚、abort、新准备、手动切换、启动收尾与回滚点恢复清理/失效旧请求；`upgrade.switchRequest` 视图与更新页「已请求切换重启」提示；集成测试 `tests/upgrade_switch_request.rs` 覆盖丢弃审计与真实请求→切换/重启→新进程收尾，`tests/upgrade_auto.rs` 断言请求文件与关闭/非 security 不产生请求。
- 4G-2 已完成（更新导航红点与待切换发布提示）：新增轻量接口 `GET /api/console/updates/badge`（仅实例管理员，成员 403）与 `GET /api/console/overview` 内嵌 `updateBadge`（可用/阻断/待切换/待重启/切换请求/事务阶段/未读提醒/计数/色调，不泄露令牌/密钥/路径）；控制台侧栏「系统 → 更新」红点数字徽标、全局待切换横幅与「前往更新页」入口；进入控制台、更新/回滚/扩展/提醒已读与重启后刷新徽标，待处理自动切换请求时更新页定时刷新；中英词条与 CSS 同步；测试覆盖徽标权限（成员 403）、可用/阻断/事务阶段/待切换状态变化与令牌不泄露。
- 4G-3 已完成（回滚入口强化 + 维护窗口本地时区显示）：回滚点恢复清理升级事务与待切换请求（请求文件排除出快照），响应返回 `restored.health`（站点配置/状态/插件/主题 + 站点健康脱敏摘要、`failedChecks`、`restartRecommended`）与 `restored.upgradeCleared`；restore 审计记录 `healthStatus`/`healthFailedChecks`/`healthCheckCount`/`upgradeTransactionRemoved`/`switchRequestRemoved`/`restartRecommended`；控制台确认对话框分项说明数据库/文件/发布指针对齐/清理/重启建议，回滚点卡标记升级事务关联并支持一键恢复、展示恢复结果/健康检查/下一步指引；维护窗口存储与后端计算保持 UTC，控制台表单与展示按浏览器本地时区换算并标注 UTC 等价（跨日星期位移、保存换算回 UTC）；窗口状态单测与回滚点恢复健康/审计/清理测试覆盖。

## 5. 架构完成判据

1. **对外服务面最小闭环**（WordPress 核心子集对等）：类型化内容 + 媒体 + 服务端渲染公开主题 + 外部用户/权限 + 缓存/SEO；用一条最小只读公开页验证。
2. **扩展契约 v2**：页面 + 公开路由 + 工具 + 事件；权限/审批/审计贯穿；工具协议兼容 MCP；现有备份、日志、用户管理迁成样板；用一条「对话调用一个真实工具」验证。
3. **Agent 层（第一方系统应用）**：模型网关 → 工具注册/调用 → 任务运行与调度 → 审批/审计 → 对话+任务界面 → 桌面桥契约（本地能力与保险柜解密执行）。
4. **升级系统**：按 §4 落地并通过验收用例。
5. **运维基础**：SMTP、通用调度/事件、审计查看、站点健康、UI 中英、备份生命周期补全。

## 6. 推荐推进顺序

0. 本基线文档冻结（本文件）。
1. 服务层基础：SMTP + 测试发送 → 通用任务/事件调度 → 审计查看 + 站点健康 → 扩展权限/卸载/来源 UI → UI 中英。
2. 扩展契约 v2 + 工具注册表 + MCP 兼容协议；迁移现有能力；补两条验证纵切（公开只读页、Agent 调工具）。
3. Agent 第一方系统应用最小闭环（模型网关、任务/运行、审批、对话+任务界面）；桌面桥协议。
4. 升级系统（依赖 §4.4 的扩展版本约束与调度器；可与 2/3 并行推进验证与回滚点）。
5. 架构完成后，再选旗舰场景（电商/社区/内容站）作为综合验收。

## 7. 明确不做（核心）

- WordPress 式进程内任意 hook、无类型 EAV/options 垃圾场、五角色照搬、multisite、核心内评论/电商/页面构建器。
- 控制台多套外观主题、商城/订阅、第三方镜像自动更新、未签名扩展自动安装。
- 全站端到端加密同时要求服务端 Agent 后台读取明文（二者不可同时成立）。
- 常驻内置调度守护进程、Redis/ES 等外部重依赖。

## 8. 代码位置速查

- 入口/路由/认证壳：`packages/server/src/platform/web.rs`（`/workspace` 工作区页、`/console` 后台、`/login` 统一登录与角色分流、`next` 白名单、守卫）、`public_site.rs`（`/` 公开首页、`/space/{username}` 公开个人空间、`/c/*`、`/p/*`）、`console.rs`、`entry.rs`、`site_host.rs`
- 公开页渲染与统一块契约：`packages/host/src/blocks.rs`（块类型注册表/节点模型/props schema/迁移/渲染/安全降级；插件自定义块 `PluginBlockDef`/`BlockRegistry::with_plugin_blocks` 与固定安全模板渲染）、`packages/host/src/public_page.rs`（`PublicPageDocument::parse_with_registry`/`PublicRenderContext.block_registry` 与 `PublicLayout` 走同一注册表）、`packages/host/src/theme.rs`（主题装配/设置/`theme_preview_data` 预览数据/`render_theme_screenshot_svg` 缩略图）；`packages/core/src/manifest.rs`（`publicPages` / `blocks[]` 插件自定义块声明校验 / `plugin_block_key`）、`packages/core/src/kernel.rs`（`run_public_page`、`extension_enabled_plugin_manifests`）；类型化内容：`packages/server/src/platform/content.rs`（内容模型/控制台 API/公开读取/站点地图查询/公开首页与个人空间查询，写入持久化 `schemaVersion` 并走注册表校验，支持 `:::plugin/...` 插件块指令；结构化 `blocks` 数组保存与 `POST /api/console/content/preview` 预览/校验，`GET /api/console/content` 返回 `pluginBlocks`；公开详情返回作者用户名）、`packages/server/src/platform/plugin_blocks.rs`（从已启用插件清单装配块注册表）、`packages/server/src/platform/public_site.rs`（`/p/*`、`/c/{type}`、`/robots.txt`、`/sitemap.xml`、ETag/304 与 SEO 元信息，按站点块注册表解析/渲染插件块并在停用时安全降级）、`packages/server/src/platform/migrations.rs`（迁移 12/13）；主题预览/缩略图接口：`packages/server/src/platform/console.rs`（`GET /api/themes/{theme_id}/preview|screenshot`）；媒体：`packages/server/src/platform/media.rs`（内容寻址对象、变体、配额、公开 `/media/{sha}`）；外部用户契约：`packages/server/src/platform/external_users.rs`；前端：`packages/server/src/platform/web_app/console.js`（管理 → 内容结构化块编辑器：区块卡片、插件块字段表单、服务端预览/校验；内容 / 媒体 / 外观主题缩略图与预览；扩展页展示插件自定义块；打开工作区链接 `/workspace`）、`web_app/app.js`（工作区应用 `/workspace` 的登录/退出/改密跳转）、`web_app/login.js`（`next` 目标 `/workspace`、`/console` 校验）、`web_app/public.css`（`hp-plugin-block` 样式）
- 事件契约：`packages/core/src/manifest.rs`（`events` / `publishEvents` / 插件事件 `plugin.<插件 id>.<事件 id>` / `event_kind_known`）、`kernel.rs`（`event_catalog` / `dispatch_event` / `plan_plugin_event_publish` / `open_read_only`）、`js_runtime.rs`（`host.publishEvent` 注入）；`packages/server/src/platform/events.rs`（宿主/插件事件发布与只读订阅投递）、`event_api.rs`（`GET /api/console/events`、`POST /api/console/events/publish`）、`notices.rs`（站内系统提醒 `data/ops/system-notices.json`）；插件自定义事件发布经能力面（`capability_api.rs`）与工作区应用运行（`workspace.rs`）在动作成功后发布并审计 `system.event.publish`
- Agent：`packages/server/src/platform/model_gateway.rs`（模型网关；非流式与 `stream: true` SSE 增量解析、chunked 增量解码与回退）、`agent.rs`（第一方系统应用运行时：对话/运行、工具调用闭环与定时任务、会话重命名 `POST /api/console/agent/conversations/{id}/rename` 与审计 `agent.conversation.rename`、NDJSON 流式运行 `?stream=1` 与取消中止、控制台 `/api/console/agent*`）、`agent_context.rs`（站点上下文检索：来源目录/配置校验、只读脱敏装配与长度上限、来源引用、`host__context-search` 工具实现）、`host_tools.rs`（宿主内置只读工具注册表，含 `context-search`）、`agent_bridge.rs`（桌面桥契约 v1：节点配对/令牌、`/api/agent-bridge/v1/*` 节点端点、桥任务与保险柜摘要约束）、`web.rs` `PlatformWebState.agent`/`bridge`、`console.rs`（`console/settings.json` 的 `modelGateway`）、`web_app/console.js`（工作台 → Agent：上下文来源配置卡、会话搜索/状态筛选与重命名、消息复制、运行详情与上下文引用明细、流式回复气泡/取消生成）、`tests/agent_gateway.rs`、`tests/agent_context.rs`、`tests/agent_stream.rs`
- 升级：`packages/host/src/update_manifest.rs`（更新清单契约 v1 / 范围校验 / 验签）、`packages/host/src/site_upgrade.rs`（站点状态与覆盖升级迁移）、`packages/server/src/platform/updates.rs`（更新检查 API + 兼容门控 + 官方源拉取 + `data/ops/update-state.json` + 升级准备/取消/暂存/解包/应用/切换 `upgrade-transaction.json` + `updates/staging/` 与 `updates/unpacked/`）、`packages/server/src/platform/deployment.rs`（部署形态识别、`releases/<version>/` 安装、`current` 切换/修复与清理、重启计划/updater helper/自重启与端口重试）、`packages/host/src/extension_update_manifest.rs` 与 `packages/server/src/platform/extension_updates.rs`（签名扩展更新清单、检查/暂存/上传/应用与权限确认、`updates/extensions/`、`data/ops/extension-update-state.json`）、`web_app/console.js`（系统 → 更新 / 扩展更新卡 / 更新通知卡 / 自动安全更新与维护窗口卡）、`packages/host/src/update_manifest.rs` 相关更新设置与 UTC 维护窗口（`updates.rs`、`console/settings.json` 的 `updates` 字段，`POST /api/console/updates/settings`）、自动安全更新任务（`tasks.rs` 的 `update.auto`、`updates.rs` 的 `run_auto_security_in_ops`、`tests/upgrade_auto.rs`）、切换请求 watcher 与协作重启（`updates.rs` 的 `upgrade-switch-request.json` / `spawn_switch_request_watcher` / `switch_release_inner`、`tests/upgrade_switch_request.rs`）、更新徽标（`updates.rs` 的 `badge_view` / `GET /api/console/updates/badge`、`console.rs` overview 内嵌 `updateBadge`、`console.js` 侧栏徽标/待切换横幅）、`packages/server/src/platform/rollback_points.rs`（回滚点：宿主临时密钥加密快照、校验/恢复/删除 API、审计 `system.upgrade.rollback`）、`packages/server/src/platform/backup.rs`（复用平台表/应用数据导出，新增回滚点数据库快照导出/恢复）、`console.rs`（`console/settings.json` 的 `updates.channel`、维护模式内部切换）、`web_app/console.js`（系统 → 更新 / 回滚点）
- 身份/安全：`auth.rs`、`totp.rs`、`password_policy.rs`、`recovery_rate.rs`、`metrics.rs`、`privacy.rs`（自助隐私导出）
- 集成（API Token / Webhook）：`packages/server/src/platform/api_tokens.rs`（`data/ops/api-tokens.json`、作用域白名单、控制台 `/api/console/integrations/tokens`、Bearer 鉴权）、`webhooks.rs`（`data/ops/webhooks.json`、`webhook-events.jsonl`、`webhook-payloads/`、`spawn_delivery_worker`、控制台 `/api/console/integrations/webhooks`）、`integrations_api.rs`（`/api/integrations/v1/*`）、`events.rs`（发布钩子入队）、`entry.rs`（worker 启动）、`web_app/console.js`（系统 → 集成）、`tests/integrations.rs`
- 工作区与加密：`workspace.rs`、`workspace_e2ee.rs`、`workspace_e2ee_http.rs`
- 扩展/应用：`admin_plugins.rs`、`instance.rs`、`apps/`、`packages/core`、`packages/host`
- 备份与恢复：`backup.rs`、`site_backup.rs`、`backup_schedule.rs`、`backup_status.rs`、`backup_retention.rs`、`ops.rs`
- 前端资源：`platform/web_app/{login,app,console,install}.{js,css}`（内嵌进二进制）；控制台设计令牌、骨架屏/设置搜索与批量操作样式（`.batch-bar`/`.batch-check-cell`/`.media-card.is-selected`）在 `web_app/console.css`，统一骨架屏组件、设置分类/设置项搜索索引与交互、错误重试态、批量操作框架（`createBatchBar`/`runBatchItems`/`showBatchResultDialog`/`reportBatchOutcome`）及内容/媒体/备份批量动作、系统 → 事件页（插件自定义事件目录/发布表单/最近事件）在 `web_app/console.js`，对应中英词条在 `web_app/i18n.js`
- 测试：`packages/server/tests/*`
