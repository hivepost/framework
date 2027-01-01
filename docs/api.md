# HTTP API 与页面路由参考

本文档是 `hivepost-server` 的**接口地图与通用约定**：认证、CSRF、错误格式、页面路由、API 分组与权限归属。
每个功能的字段级契约与测试断言见根目录 [README.md](../README.md) 对应章节与 `packages/server/tests/*`。

## 1. 通用约定

### 1.1 会话与 CSRF

- 登录成功后服务端下发 Cookie `hivepost_session=<token>`：`Path=/; HttpOnly; SameSite=Strict`；非回环绑定或显式 `HIVEPOST_COOKIE_SECURE` 时附加 `Secure`；配置 `HIVEPOST_BASE_DOMAIN` 时追加 `Domain=<主域名>`（退出登录的清除 Cookie 使用同一作用域，主域名登录一次即可在 `studio.<base>` 使用创作台）。
- 会话是平台会话（PostgreSQL 存储），与工作区端到端密钥、集成 API Token、`HIVEPOST_MCP_TOKEN` 完全隔离。
- **所有会改变状态的会话接口**（`POST` / `PUT` / `DELETE` / `PATCH`）都要求请求头 `X-Hivepost-CSRF: <session.csrfToken>`；令牌由 `GET /api/auth/me` 返回。缺失或不匹配返回 `403 auth.csrf`。
- 强制改密（口令策略版本过期）的受限会话只允许打开 `/account` 等页面壳与改密接口，其他接口返回 `403 auth.password-change-required`。
- 统一登录：`POST /api/auth/login`（`username` / `password`，启用 TOTP 时再带验证码或恢复码进入 `/api/auth/login/totp` 挑战流程）。登录响应携带 `redirectTo`：实例管理员默认 `/console`，普通成员默认 `/space/{handle}`；登录页 `next` 白名单仅 `/workspace`、`/console`、`/account`、`/studio`，强制改密跳 `/account?onboarding=password`。
- 无默认账号口令。首次初始化与站点安装（`/api/auth/setup`、`/api/install/run` 等）默认只允许回环来源；非回环要求 `HIVEPOST_SETUP_TOKEN` + `X-Hivepost-Setup-Token`。

### 1.2 错误响应

业务错误统一 JSON：

```json
{ "code": "agent.not-found", "error": "对话或运行不存在（或无权访问）" }
```

常见状态码与错误码前缀：

| HTTP | 含义 | 典型 `code` |
|---|---|---|
| 400 | 字段校验失败 / 非法配置 | `agent.message`、`update.window`、`content.body`、`agent.policy` |
| 401 | 未登录 / 会话失效 | `auth.required` |
| 403 | 权限、CSRF、受限会话、只读配置、Host/Origin 守卫 | `auth.csrf`、`auth.host`、`auth.origin`、`console.forbidden`、`auth.password-change-required`、`workspace.forbidden`、`agent.read-only`、`agent.tool-forbidden` |
| 404 | 不存在或无权访问（成员跨账号访问统一 404，不泄露存在性）；创作台子域名不提供的接口 | `agent.not-found`、`content.not-found`、`http.not-found` |
| 405 | 子域名主机不接受该方法的请求（如公开空间子域名上的写请求） | `http.method-not-allowed` |
| 409 | 状态冲突 / 需二次确认 | `upgrade.in-progress`、`upgrade.state`、`extension.permissions-unconfirmed` |
| 422 | JSON 提取器拒绝（缺字段、未知字段、类型不符） | 无业务 `code`，返回 axum 纯文本；例如成员发送消息必须提交 `{"text":"..."}` |
| 5xx | 内部错误 / 上游失败 | `agent.internal`、`model.*`、`upgrade.fetch` |

### 1.3 流式响应（NDJSON）

Agent 的消息发送、继续、重试支持 `?stream=1`：响应 `Content-Type: application/x-ndjson; charset=utf-8`、`Cache-Control: no-store`、`X-Accel-Buffering: no`。事件按行 JSON：

- `{"type":"start","conversationId":"...","runId":"..."}`：运行已创建，可用于中途取消；
- `{"type":"delta","text":"..."}`：模型增量文本（只推给当前响应，不落盘/审计/事件）；
- `{"type":"done","conversation":{...}}`：运行结束时的对话快照；
- `{"type":"error","code":"...","message":"..."}`。

不传 `stream=1` 时同一路由返回普通 JSON。取消运行走独立接口 `.../runs/{runId}/cancel`。

### 1.4 其他

- 请求体 JSON 上限受各路由限制；目前接受 `application/zip` 的上传路由仅备份导入、升级离线包与扩展离线包。
- 所有页面与静态资源响应带 CSP；公开页为严格 CSP（无脚本、仅同源外置样式与同源/受控图片），公开内容可缓存（ETag/304），登录后页面 `no-store`；RSS 订阅源为 `application/rss+xml; charset=utf-8` 并带 ETag/304。
- 静态资产位于 `/assets/<name>.<hash>.js|css`（内容寻址、内嵌进二进制）。
- 维护模式：非实例管理员访问页面返回 503 维护提示页、接口返回 `503 site.maintenance`，登录页显示公告。

## 2. 页面路由

| 路径 | 权限 | 说明 |
|---|---|---|
| `GET /` | 公开 | 主题渲染的公开站点首页（最新已发布内容卡片；维护模式 503） |
| `GET /space/{handle}` | 公开 | 公开个人空间（按公开 handle 解析；旧 handle 302 到新地址；停用/未知 404；本人登录可见「进入工作区」「创作台」「账户设置」入口且 `no-store`） |
| `GET /c/{type_key}`、`/c/{type_key}/{slug}` | 公开 | 类型化内容列表与详情页（作者链接到 `/space/{handle}`；草稿隐藏） |
| `GET /feed.xml`、`/c/{type_key}/feed.xml`、`/space/{handle}/feed.xml` | 公开 | RSS 2.0 订阅源：全站 / 按类型 / 按作者最新 30 条已发布内容（绝对链接、`ETag` + 条件请求 304；按作者旧 handle 302 到当前 handle；未知类型或账号 404；维护模式 503）。公开页 `<head>` 输出 `<link rel="alternate" type="application/rss+xml">` 自动发现 |
| `GET /p/{*path}` | 公开（需插件声明并获授权） | 插件公开只读页（见 [extensions.md](extensions.md) §2.3） |
| `GET /robots.txt`、`/sitemap.xml` | 公开 | SEO 端点（sitemap 含 `/` 与启用账号的当前 `/space/{handle}` 及已发布内容） |
| `GET /media/{sha256}` | 公开 | 内容寻址媒体对象与变体（非法/未知 404） |
| `GET /login` | 公开 | 唯一登录页（含忘记口令申请/重置、强制改密引导） |
| `GET /install`（安装向导相关） | 未安装时 | 安装向导页面与静态资源（`/install.js`、`/install.css`、`/i18n.js` 等） |
| `GET /console` | 实例管理员 | 站点控制台（普通成员访问 302 回自己的 `/space/{handle}`） |
| `GET /workspace` | 任意登录账号 | 工作区应用：工作区、首次体验、保险柜与**成员 Agent 工作台**（`#agent-workbench` 锚点） |
| `GET /studio` | 任意登录账号 | 成员创作台（本人内容结构化块编辑、预览校验、媒体选择/上传） |
| `GET /account` | 任意登录账号 | 账户设置：账号安全（改密、TOTP、隐私导出）与公开资料（handle/显示名/简介/头像） |
| `/app`、`/admin` | — | 旧路径保持 `404` |

### 2.1 子域名主机（`HIVEPOST_BASE_DOMAIN`）

未设置 `HIVEPOST_BASE_DOMAIN` 时只有上表的纯路径路由。设置为规范站点主机（如 `example.com` 或 `localhost:4318`）后派生两台主机并在路由匹配之前分发：

| 主机 | 请求 | 结果 |
|---|---|---|
| 主域名 | `GET/HEAD /space/{handle}`、`/space/{handle}/feed.xml` | `302` → `<scheme>://space.<base>/{handle}`（及 `/{handle}/feed.xml`），`Cache-Control: no-store` |
| 主域名 | `GET/HEAD /studio` | `302` → `<scheme>://studio.<base>/`，`no-store` |
| 主域名 | 其余路径与非 GET 方法 | 保持上表既有行为 |
| `space.<base>` | `GET/HEAD /{handle}`、`/{handle}/feed.xml` | 内部改写为 `/space/{handle}`（规范地址即 `/{handle}`；旧 handle `302` 到 `/{current}`） |
| `space.<base>` | `GET/HEAD /assets/*`、`/media/*` | 直接服务（公开样式表、头像与图片） |
| `space.<base>` | 其余 `GET/HEAD` 路径 | `302` → `<scheme>://<base><同路径与查询串>`，`no-store` |
| `space.<base>` | 非 `GET/HEAD` | `405` `http.method-not-allowed`（只读子域名） |
| `studio.<base>` | `GET/HEAD /`（与 `/studio`） | 内部改写为 `/studio`（创作台页面；未登录 `302` → `<scheme>://<base>/login?next=%2Fstudio`） |
| `studio.<base>` | `GET/HEAD /assets/*`、`/media/*`；`/api/studio/*`、`/api/auth/me`、`/api/auth/logout` | 直接服务（写请求仍需同站 `Origin` 与 CSRF） |
| `studio.<base>` | 其余 `/api/*` | `404` `http.not-found` |
| `studio.<base>` | 其余 `GET/HEAD` 路径 | `302` → `<scheme>://<base><同路径与查询串>`，`no-store` |
| `studio.<base>` | 其余非 `GET/HEAD` 请求 | `405` `http.method-not-allowed` |

- Host/Origin 守卫先于分发：派生主机（含端口）精确加入允许列表，任何其它主机仍 `403 auth.host`。
- 规范化后的对外地址（`canonical`、RSS 频道/自链接、订阅源自动发现、`robots.txt`、`sitemap.xml`）：站点级与内容页在主域名，个人空间与作者订阅源在 `space.<base>/{handle}`；维护模式在公开空间子域名返回 503 维护页，在创作台子域名对非管理员返回 503。
- 配置非法（协议前缀、路径、IP 字面量、非法端口等）在启动期 fail-closed（`subdomain.config`）。

## 3. API 分组

> 下表按权限域分组；同一路由可能同时支持 `GET`/`POST`/`DELETE`，这里列主路径与代表动词。

### 3.1 认证与会话（公开 / 任意登录）

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/api/auth/me` | 当前会话、CSRF 令牌、用户公开字段、角色、安装档位、`redirectTo`、受限状态 |
| `POST` | `/api/auth/login`、`/api/auth/login/totp`、`/api/auth/logout` | 登录 / TOTP 挑战 / 退出 |
| `POST` | `/api/auth/setup` | 首次初始化实例管理员（远程需一次性令牌） |
| `POST` | `/api/auth/password`、`/api/auth/password-reset/request`、`/api/auth/password-reset/confirm` | 改密 / 忘记口令申请 / 令牌重置 |
| `POST` | `/api/auth/totp/setup`、`/api/auth/totp/confirm`、`/api/auth/totp/disable` | TOTP 绑定 / 确认 / 停用 |
| — | `/api/install/test-db`、`/api/install/run` | 站点安装向导：测试数据库连接 / 执行迁移与管理创建 |

### 3.2 账户设置（任意登录账号，仅本人数据）

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET/POST` | `/api/account/profile` | 公开资料：自定义 handle（保留字/大小写不敏感唯一/旧 handle 历史 302）、显示名称、简介、头像 |
| `GET` | `/api/account/privacy/export` | 自助导出 ZIP（`account.json` / `workspaces.json` / `content.json` / `media.json` / `activity.json` + 清单摘要；不含密钥与令牌） |
| `GET/POST` | `/api/account/root`、`/api/account/devices*` | 账号根与设备（端到端工作区凭据；未登记时 `GET /api/account/root` 返回 404，是页面跳过初始化分支的正常约定） |

### 3.3 成员创作台（任意登录账号，仅本人内容）

所有写入强制 SQL `author_id` 归属校验，越权一律 404 `content.not-found`；控制台类型/分类法写接口不对成员开放。

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/api/studio/content` | 本人内容与媒体概览 |
| `POST` | `/api/studio/content/preview` | 服务端预览/校验结构化 `blocks` 或轻量标记正文 |
| `POST` | `/api/studio/content/entries`、`GET/POST/DELETE /api/studio/content/entries/{id}`、`POST .../entries/{id}/status` | 创建/读取/更新/状态变更（草稿/发布/撤回/归档）/删除 |
| `POST` | `/api/studio/content/media/upload` | 上传图片到本人媒体库（仅 PNG/JPEG/WebP/GIF，魔数嗅探，单文件 8 MiB，去重/配额） |

### 3.4 成员 Agent 工作台（任意登录账号，仅本人对话与运行）

`/workspace` 内视图对应的 API 前缀为 `/api/agent/*`；所有读写先做 SQL 归属校验（`agent_conversations` 表），跨账号访问一律 404 `agent.not-found`。配置只读，写配置返回 `403 agent.read-only`；`/api/console/agent*` 对成员保持 `403 console.forbidden`。

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/api/agent` | 本人对话摘要 + 只读实例配置（网关配置不含 API Key、工具策略、上下文来源、定时任务、桌面桥、工具目录） |
| `GET` | `/api/agent/{gateway,policy,context,tools,scheduled,bridge}` | 只读配置视图 |
| `POST/GET/DELETE` | `/api/agent/conversations`、`GET/DELETE /api/agent/conversations/{id}`、`POST .../rename` | 对话列表/新建（账号上限 20，空闲对话回收）/重命名/删除 |
| `POST` | `/api/agent/conversations/{id}/messages?stream=1` | 发送消息（请求体必须 `{"text":"..."}`），可选 NDJSON 流 |
| `POST` | `.../runs/{runId}/continue?stream=1`、`.../retry?stream=1`、`.../cancel` | 继续 / 重试 / 取消运行 |
| `POST` | `.../runs/{runId}/pending/{invocationId}/approve`、`.../deny` | 批准并执行 / 拒绝待审批工具调用（只允许成员安全子集内工具，否则 `403 agent.tool-forbidden`） |

**成员工具目录最小权限**：只暴露宿主内置只读 `host__context-search`（仅检索管理员已启用的上下文来源）与已启用插件的只读动作（`sideEffect: read`）；`host__system-health` / `host__audit-query` / `host__backup-status` / `host__users-list`、写/需确认插件动作与桌面桥能力不会出现在 `/api/agent`、`/api/agent/tools` 与成员对话的模型工具列表里。

### 3.5 控制台（仅实例管理员 + CSRF）

| 分组 | 代表路径 | 说明 |
|---|---|---|
| 总览 / 区块 | `GET /api/console/overview`、`GET /api/console/sections` | 总览（含 `updateBadge`、待切换提示）；插件控制台槽位 |
| 站点设置 | `GET/POST /api/console/maintenance`、`GET/POST /api/console/smtp`、`POST /api/console/smtp/test`、`GET/POST /api/console/updates/settings` | 维护模式、SMTP 配置与测试发信（口令只写不回显）、更新通道/自动安全更新/维护窗口 |
| 用户与账号安全 | `POST /api/console/users/manage`、`POST /api/console/privacy/export`、插件 `user-admin` 的 `users.manage` | 账号管理（创建/重置/停用等，见 `console.rs`）、按用户名代导出隐私归档、初始邀请/口令重置 |
| 内容与媒体 | `/api/console/content`、`/api/console/content/entries*`、`/api/console/content/preview`、`/api/console/content/types*`、`/api/console/content/terms*`、`/api/console/content/media*` | 类型化内容、字段契约、分类标签、媒体库、结构化块预览校验 |
| 主题与扩展 | `/api/themes*`、`/api/themes/{id}/preview|screenshot`、`/api/platform/admin/plugins*`、`/api/platform/admin/apps*`、`/api/console/capabilities*` | 主题列表/设置/预览/缩略图；插件与应用安装、启用、授权/拒绝/撤销、卸载；能力动作目录与待确认调用批准/执行/拒绝 |
| Agent 管理 | `/api/console/agent`、`/api/console/agent/gateway|gateway/test|policy|context`、`/api/console/agent/conversations*`（含 `rename`、`messages?stream=1`、`runs/{runId}/continue|cancel|retry`）、`/api/console/agent/scheduled*`、`/api/console/agent/bridge/{nodes,jobs}` | 模型网关（保存/测试）、工具策略、上下文来源、会话与运行、定时任务、桌面桥节点配对与任务决定 |
| 升级与更新 | `/api/console/updates`、`.../badge`、`.../check`、`.../settings`、`.../extensions*`、`.../upgrade/{prepare,abort,stage,unpack,apply,switch}`、`.../rollback-points*` | 更新检查、扩展更新、升级事务各阶段、回滚点创建/校验/恢复/删除 |
| 备份与恢复 | `/api/console/backups*`（含 `{name}/download|verify`）、`/api/console/backup-retention`、`/api/console/backup-retention/{preview,cleanup}` | 备份列表/创建/下载/删除、备份校验、保留策略与清理 |
| 任务、事件、提醒 | `/api/console/tasks`、`/api/console/events`、`/api/console/events/publish`、`/api/console/notices/{id}/read`、`/api/console/notices/read-all` | 内置任务与到期状态、事件目录/发布/最近事件、站内系统提醒 |
| 健康与审计 | `GET /api/console/health`、`GET /api/console/audit` | 五项站点健康检查、实例/工作区审计分页查询 |
| 集成 | `/api/console/integrations/tokens*`、`/api/console/integrations/webhooks*` | API Token 与 Webhook 管理 |

### 3.6 集成接口（Bearer Token / Webhook）

| 方法 | 路径 | 说明 |
|---|---|---|
| — | `/api/integrations/v1/{tokens,webhooks,events}` | 集成 API：使用控制台创建的 API Token（作用域白名单、过期/撤销/停用即时失效），**独立于**登录会话与 CSRF |
| `POST` | `/api/external/v1/authenticate`、`/api/external/v1/status` | 外部用户契约（预留：外部用户与操作者身份分离） |
| — | 出站 Webhook | 事件发布入队后异步投递（`data/ops/webhooks.json`、`webhook-events.jsonl`、`webhook-payloads/`）；请求头 `X-HivePost-Signature` 签名 |

### 3.7 Agent 桌面桥与 MCP

| 方法 | 路径 | 说明 |
|---|---|---|
| `POST` | `/api/agent-bridge/v1/register`、`/poll`、`/jobs/{jobId}/result` | 桌面节点契约 v1：节点令牌 `hbnode_*`（仅配对时回显一次，状态文件只存 SHA-256）；声明本地能力、领取已批准任务、提交脱敏结果 |
| — | `POST /mcp` | 需 `HIVEPOST_MCP_TOKEN`，Bearer 鉴权；JSON-RPC 2.0 / MCP：`initialize`、`tools/list`、`tools/call`、`resources/*`。工具名 `<pluginId>__<actionId>` 或 `host__<tool>`；`tools/call` 等待控制台批准（`x-hivepost-wait-ms`，默认 30s、上限 300s），超时返回 `pending_confirmation` 并可在批准后取回结果 |

### 3.8 运维端点（无会话）

| 端点 | 鉴权 | 说明 |
|---|---|---|
| `GET /readyz` | 无 | 就绪探针：数据库与数据目录检查 |
| `GET /metrics` | 回环免令牌，非回环 Bearer `HIVEPOST_METRICS_TOKEN` | Prometheus 文本格式低基数指标（HTTP 请求/延迟、登录失败/锁定、备份状态、构建信息等），不采集请求体、查询串、Cookie、令牌或用户/工作区标识 |

工作区端到端加密相关接口（`/api/workspaces*`、`/api/vault*`、`/api/plugins*`、`/api/facts`、`/api/actions*`、`/api/jobs*` 等）属于 `/workspace` 内的普通工作区与保险柜运行时，按工作区成员角色与设备签名校验，详见 README「工作区与保险柜」与 `packages/server/src/platform/workspace*.rs`。
