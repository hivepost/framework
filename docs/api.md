# HTTP API 与页面路由参考

本文档是 `hivepost-server` 的**接口地图与通用约定**：认证、CSRF、错误格式、页面路由、API 分组与权限归属。
每个功能的字段级契约与测试断言见根目录 [README.md](../README.md) 对应章节与 `packages/server/tests/*`。

## 1. 通用约定

### 1.1 会话与 CSRF

- 登录成功后服务端下发 Cookie `hivepost_session=<token>`：`Path=/; HttpOnly; SameSite=Strict`；非回环绑定或显式 `HIVEPOST_COOKIE_SECURE` 时附加 `Secure`。默认是主机绑定 Cookie（不带 `Domain`）；仅当路由绑定表显式启用 `sessionScope: shared-parent` 时追加 `Domain=<规范主域名>`（退出登录的清除 Cookie 使用同一作用域）。
- 主机间登录交接坚持 host-only：`POST /api/auth/handoff` 签发一次性 code（TTL 90s，库中只存 SHA-256 哈希），目标主机 `POST /api/auth/handoff/exchange`（API）或租户主机页面 `POST /_handoff`（表单落地）原子单次消费后签发**目标主机 host-only 会话**（`Set-Cookie` 无 `Domain`），不依赖 `shared-parent`。目标可为精确主机、规范主域名或租户主机（详见 §2.1）。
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
| 401 | 未登录 / 会话失效 / 登录交接码无效 | `auth.required`、`auth.handoff-invalid` |
| 403 | 权限、CSRF、受限会话、只读配置、Host/Origin 守卫 | `auth.csrf`、`auth.host`、`auth.origin`、`console.forbidden`、`auth.password-change-required`、`workspace.forbidden`、`agent.read-only`、`agent.tool-forbidden` |
| 404 | 不存在或无权访问（成员跨账号访问统一 404，不泄露存在性）；精确绑定主机未开放的业务接口或未绑定主机 | `agent.not-found`、`content.not-found`、`http.not-found` |
| 405 | 主机/业务面不接受该方法或该写入（只读的公开空间主机、精确主机上的未归属写入、非规范别名主机写入） | `http.method-not-allowed` |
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
| `GET /login` | 公开 | 唯一登录页（含忘记口令申请/重置、强制改密引导）；URL 带 `returnToTenant=<租户主机>` 时登录成功后经 `/api/auth/handoff` 一次性 code 以跨源表单 POST 到 `<租户主机>/_handoff`（宿主 CSP 仅追加绑定表租户主机到 `form-action`） |
| `POST /_handoff` | 仅在有效租户主机（`application/x-www-form-urlencoded`，`code` ≤ 256 字节） | 租户主机登录交接一次性落地：成功 `303 See Other` 到 `/` + host-only `Set-Cookie` + `no-store`；失败统一通用 `401` 错误页（不区分原因、不回显 code、`no-store`）；主域名/其它主机 `404`，租户主机上非 `POST` `405`；维护模式 `503` |
| `GET /install`（安装向导相关） | 未安装时 | 安装向导页面与静态资源（`/install.js`、`/install.css`、`/i18n.js` 等） |
| `GET /console` | 实例管理员 | 站点控制台（普通成员访问 302 回自己的 `/space/{handle}`） |
| `GET /workspace` | 任意登录账号 | 工作区应用：工作区、首次体验、保险柜与**成员 Agent 工作台**（`#agent-workbench` 锚点） |
| `GET /studio` | 任意登录账号 | 成员创作台（本人内容结构化块编辑、预览校验、媒体选择/上传） |
| `GET /account` | 任意登录账号 | 账户设置：账号安全（改密、TOTP、隐私导出）与公开资料（handle/显示名/简介/头像） |
| `/app`、`/admin` | — | 旧路径保持 `404` |

### 2.1 路由绑定表（`config/routes.json`，后置配置）

安装后由运维在站点 `config/routes.json` 写入（或由控制台写入，热加载、无需重启）；未配置时使用内置默认绑定，等价于上表的纯路径模型。
**一台后端、多个主机/路径入口绑定不同业务面与前端**：每条绑定 `{ id, host, pathPrefix, surface, canonical?, frontend?, sessionScope?, handle? }` 把 `(host, pathPrefix)` 挂载点映射到 `surface`（`public-site` / `space` / `studio` / `account` / `workspace` / `console`）。顶层可写 `schema`（必须 `1`）、`primaryHost`（规范主域名）、`aliasRedirect`（`temporary` 默认 → `302` + `no-store`；`permanent` → `301`）。`host` 可为 `*`、精确主机或通配租户主机 `*.domain[:端口]`（仅 `surface=space`、`pathPrefix=/`、`canonical=true`，每表最多一条）；`handle` 只用于精确主机自定义域（`surface=space`、`pathPrefix=/`、`canonical=true`），详见 [tenant-hosts.md](tenant-hosts.md)。

```json
{
  "schema": 1,
  "primaryHost": "example.com",
  "bindings": [
    { "id": "site",    "host": "example.com",       "pathPrefix": "/",         "surface": "public-site" },
    { "id": "space",   "host": "space.example.com", "pathPrefix": "/",         "surface": "space" },
    { "id": "studio",  "host": "studio.example.com","pathPrefix": "/",         "surface": "studio" },
    { "id": "account", "host": "example.com",       "pathPrefix": "/account",  "surface": "account" },
    { "id": "workspace","host": "example.com",      "pathPrefix": "/workspace","surface": "workspace" },
    { "id": "console", "host": "example.com",       "pathPrefix": "/console",  "surface": "console" },
    { "id": "tenants", "host": "*.example.com",     "pathPrefix": "/",         "surface": "space" },
    { "id": "shop",    "host": "shop.example.org",  "pathPrefix": "/",         "surface": "space", "handle": "alice" }
  ]
}
```

| 场景 | 请求 | 结果 |
|---|---|---|
| 默认/未配置 | 上表全部路径 | 直通（`*` 绑定、全部 canonical、Cookie 主机绑定） |
| 主域名（已把业务面绑定到精确主机） | `GET/HEAD /space/{handle}`（及 `/feed.xml`）、`/studio`、`/console` 等 | `302`（或 `aliasRedirect: permanent` 时 `301`）→ 对应业务面 canonical 绑定的绝对地址（挂载前缀替换原生基路径） |
| 主域名（路径模型） | `/space/{handle}`、`/studio`、`/workspace` 等 | 命中该主机上对应原生前缀绑定，直通 |
| 租户通配子域（`{handle}.<base>`） | `GET/HEAD /`、`/feed.xml` | 改写为 `/space/{handle}` 与 `/space/{handle}/feed.xml`（canonical 指向租户根，作者 feed 指向租户 `/feed.xml`）；访客页含最小「登录」入口（相对路径 `/login?returnToTenant=<当前租户主机>`，经租户主机 `302` 回主域名登录页）；其它 GET/HEAD → 主域名同路径；写请求 `405`；`/api/*` → `404`（最小 handoff POST 除外）；`POST /_handoff` 页面落点直通（其它方法 `405`）；保留字/非法 handle 子域 → `404` |
| 自定义域精确主机（`host` + `handle`） | `GET/HEAD /`、`/feed.xml` | 同租户主机只读语义，固定映射到该 `handle` 的公开空间；规范入口（canonical / feed / 站点地图 / 主域名旧路径跳转）优先取自定义域，其次 `{handle}.<base>` |
| 精确主机（如 `space.example.com`） | `GET/HEAD /{handle}`、`/{handle}/feed.xml` | 改写为 `/space/{handle}`（旧 handle 留当前主机 `302` → `/{current}`）；根 `/` → 主域名 `/`；其余 GET/HEAD → 主域名同路径；非 GET/HEAD → `405`（有通配/自定义域时页面 canonical 指向租户主机） |
| 精确主机（`studio.example.com` / `admin.example.com`） | `GET/HEAD /`（及原生 `/studio`、`/console`） | 改写为 `/studio` 或 `/console` |
| 任意绑定主机 | `GET /assets/*`、`/media/*` | 直通（共享静态资源/媒体） |
| 精确主机 | `/api/studio/*`、`/api/console/*`、`/api/auth/me` 等该主机绑定业务面的接口 | 直通（写请求仍须同站 `Origin` + CSRF；非 canonical 别名主机拒绝写入 `405`） |
| 任意绑定主机 | `POST /api/auth/handoff`、`POST /api/auth/handoff/exchange` | 显式直通（主机间登录交接的最小路径，不归属业务面；只读 `space` 主机也只额外放行这两条 POST；非规范别名主机写仍 `405`） |
| 仅在有效租户主机 | `POST /_handoff` | 显式直通的页面表单落地路径（不归属业务面、不是 `/api/*`）；主域名/精确主机/保留字子域 `404`，租户主机上非 POST `405` |
| 精确主机 | 其它 `/api/*` | `404` `http.not-found` |
| 精确主机 | 其它页面 GET/HEAD | `302` → 主域名同路径与查询串；其余写请求 `405` |
| 别名绑定（`canonical: false`，如 `www.example.com` → `public-site`） | GET/HEAD | 跳转（302/301）到该业务面 canonical 绑定的规范地址 |
| 未绑定任何主机 | 任意 | Host 守卫 `403 auth.host`（精确主机绑定会动态加入允许集合）；若因精确绑定存在而该主机无可用绑定 → `404 http.not-found` |

- **Host/Origin 守卫**：允许集合 = 基础集合（回环、绑定地址、`HIVEPOST_ALLOWED_HOSTS`）∪ 绑定表精确主机 ∪ 通配租户主机（`*.domain` 下单 label 合法 DNS 主机）∪ `primaryHost`，热加载即时生效。`Origin` 与 `Host` 使用同一集合。
- **Cookie 作用域**：`sessionScope: shared-parent` 才在会话/清除 Cookie 上追加 `Domain=<primaryHost 去掉端口>`（要求所有精确主机都在该主域名之下）；默认 `host-only`。需要登录态的业务面（`studio`/`account`/`workspace`/`console`）绑到独立精确主机时可直接使用 `host-only`，由下方的主机间登录交接（一次性 code）完成跨主机登录，无需共享父域 Cookie；仅在需要父域自动共享登录态时显式启用 `shared-parent`（控制台保存视为危险变更）。
- **校验（fail-closed）**：每个业务面恰好一个**站点级** canonical 绑定（租户通配/自定义域绑定不计入该计数）；`(host, pathPrefix)` 唯一；`host` 可为 `*`、`主机[:端口]` 或通配 `*.主机[:端口]`（通配限定 `surface=space`、`pathPrefix=/`、`canonical=true`、`base` 在 `primaryHost` 之下且端口一致、每表最多一条、不得声明 `handle`）；自定义域精确主机 + `handle` 限定 `surface=space`、`pathPrefix=/`、`canonical=true`，`handle` 合法非保留且每表唯一、主机不与其它绑定共享/不等于主域名/不为主域名下保留子域；`pathPrefix` 不能与 `/api`、`/assets`、`/media` 冲突；`frontend` 目前只接受业务面默认前端；存在精确/租户主机绑定时必须能确定规范主域名；启动期非法拒绝启动（`routing.config`）；运行期非法更新保留上一份有效表并在 stderr 报告，删除文件恢复内置默认。
- **对外链接**：`canonical`、RSS 频道/自链接、订阅源自动发现、`robots.txt`、`sitemap.xml` 全部按绑定表 canonical 入口生成（站点与内容页取 `public-site`，个人空间与作者订阅源取 `space`；个人空间有自定义域时优先自定义域，其次 `{handle}.<base>` 通配租户主机，否则既有 `space` 绑定）；租户主机公开页 canonical 在租户根、feed 在租户 `/feed.xml`，RSS 条目仍指向主域名内容页；维护模式在公开空间/租户主机返回 503 维护页、在创作台/控制台主机对非管理员返回 503。
- **兼容写法**：`HIVEPOST_BASE_DOMAIN=<主域名>` 展开为内置绑定表（`*` 路径绑定中 `space`/`studio` 为非 canonical 跳转 + `space.<base>`、`studio.<base>` 精确主机绑定 + `*.base` 租户通配只读空间绑定 + `shared-parent`）；与 `config/routes.json` 互斥；精确 `space.<base>`/`studio.<base>` 优先于通配，主域名 `/space/{handle}` 直接跳到 `{handle}.<base>`，保留字子域 `404`。
- **主机间登录交接（host-only + 一次性 code）**：`POST /api/auth/handoff`（登录态 + `X-Hivepost-CSRF`，请求体 `{ targetHost, nextPath? }`）在当前主机为目标主机签发一次性 code：`targetHost` 可为当前生效绑定表的精确主机绑定、规范主域名，或租户主机（通配派生的 `{handle}.<base>[:端口]` 或自定义域精确主机；大小写/端口规范化与 `resolve` 通配匹配一致，存入 `auth_handoff_codes.target_host` 的值与租户主机 `exchange` 收到的 `Host` 逐字节相等）。租户目标额外 fail-closed 校验：派生 label 合法且非 `RESERVED_TENANT_LABELS` 保留字、派生 handle 必须是某启用账号（`status = 'active'`）的**当前**公开 handle（`lower(COALESCE(public_handle, username))`，旧 handle `previous_handles` 不作目标）；不存在/保留字/旧 handle/停用账号/未绑定/当前主机/协议/路径/IP 字面量/非法输入统一 `400 auth.handoff-target` 且错误文案不区分具体原因。`nextPath`：精确主机/主域名目标仅接受既有登录 next 白名单（`/workspace`、`/console`、`/account`、`/studio`），租户主机目标仅接受 `/` 或缺省（等价 `/`，其余含 `/workspace` 等一律 `400 auth.handoff-next`）；拒绝 `//`、`scheme://`、反斜杠、控制字符与白名单外路径。响应 `{ code, targetHost, expiresInSec: 90, expiresAtMs, nextPath }` 且 `Cache-Control: no-store`，明文 code 仅本次回显。`POST /api/auth/handoff/exchange` 为公开路由（`protected_guard` 之外，仍经 Host/Origin 守卫；请求体 `{ code, nextPath? }`；租户主机上非根 `nextPath` 同样 `400 auth.handoff-next`）：迁移 16 的 `auth_handoff_codes` 表只存 code 的 SHA-256 哈希、`account_id`、`target_host`、可选 `next_path`、`expires_at` 与 `consumed_at`，以 `UPDATE ... WHERE consumed_at IS NULL AND expires_at > now() AND target_host = $host` 原子单次消费（防并发重放），过期/已用/主机不符/伪造/空 code 统一 `401 auth.handoff-invalid`；消费成功后签发目标主机 host-only 会话（`Set-Cookie` 永不带 `Domain`，`Cache-Control: no-store`，响应会话 JSON 与登录一致并带 `redirectTo`），会话语义与正常登录一致（停用账号拒绝、受限会话/强制改密保持、TOTP 账号必须已在原主机完成 MFA；账号存在未消费且未过期的 `login_challenges`（TOTP pending）时兑换同样拒绝并消费 code）。审计 `auth.handoff.issue` / `auth.handoff.exchange`（成功与失败）只记 `accountId`、`targetHost`、`reason`、`ttlSecs`（签发）与 `requestId`（签发成功另有 `hasNextPath` 布尔），不落明文 code、独立 handle 或 next 路径值；过期/已消费记录在后续签发/兑换时机会式清理；账号停用时兑换拒绝，改密/重置口令/确认 TOTP 时未消费交接码同步失效。
- **租户主机登录闭环（页面）**：租户主机公开页 CSP 保持 `script-src` 禁止（不改公共页 CSP、不引入脚本）；访客视图只增加最小「登录」入口，链接为站内相对路径 `/login?returnToTenant=<当前租户主机>`（公开页 href 契约仅允许站内相对路径），访问时由租户主机 `302` 到主域名 `/login?returnToTenant=<当前租户主机>`（保留查询串）。主域名登录页外链脚本 `login.js` 在密码登录成功、`/api/auth/login/totp` 成功（以及已登录访问 `/login` 的自动跳转）读取非空 `returnToTenant`：`POST /api/auth/handoff`（`X-Hivepost-CSRF`，`{"targetHost": returnToTenant}`）取得 `{ code, targetHost }` 后，**只用服务端返回的 `targetHost`** 动态创建隐藏表单 `action = location.protocol + "//" + targetHost + "/_handoff"`、`POST`、隐藏 input `name="code"` 提交（整页导航；code 只走 POST 请求体，不进 URL/Referrer）；任一步失败忽略 `returnToTenant` 回落原 `safeNextTarget(next, isAdmin, data.redirectTo)` 并清理表单元素。登录页 CSP 保持严格策略，仅在绑定表存在租户主机时于 `form-action 'self'` 追加绑定表租户主机来源（通配 `*.base` 与自定义域精确主机），无租户绑定时与默认 CSP 完全一致。租户主机 `POST /_handoff` 只在有效租户主机受理（其它主机 `404`、租户主机非 `POST` `405`）：解析 `application/x-www-form-urlencoded` 表单 `code`（≤ 256 字节，响应体 ≤ 4 KiB），复用 `exchange_handoff`，成功 `303 See Other` 到 `/` + host-only `Set-Cookie`（无 `Domain`）+ `Cache-Control: no-store`；失败统一通用 `401` 错误页（`no-store`，文案不区分过期/已用/主机不符/伪造/空 code/停用/受限/TOTP pending，页面不回显 code，审计仍为 `auth.handoff.exchange`）。**已知限制**：租户主机保持只读，`/api/auth/me` 等业务接口仍 `404`；owner 视图的「进入工作区 / 创作台 / 账户设置」链接在租户主机会 `302` 回主域名，而主域名没有该 host-only 会话，可能落到登录页；本切片不做反向交接、不启用 `shared-parent`。
- **控制台编辑与预览**：控制台「系统 → 路由与域名」接口 `GET/POST/DELETE /api/console/routing`、`POST /api/console/routing/preview`（实例管理员 + CSRF）只读写 `config/routes.json`：`GET` 返回来源（`routes-file` / `base-domain-env` / `builtin-default`）、`canEdit`、`envLocked`、`lastError` 与当前绑定表；`POST` 先按 `RoutingTable::from_json` 校验，危险变更（删除/更换 canonical 绑定、修改 `primaryHost`、开启 `shared-parent`、新增/变更/删除租户通配或自定义域映射 `tenant-domain`）返回 `409 routing.confirm-required` 与 `dangers[]`，携带 `confirmDangerous: true` 才落盘（原子写、Unix `0600`，热加载立即生效；`HIVEPOST_BASE_DOMAIN` 生效时 `409 routing.env-conflict`）；`DELETE` 删除 `config/routes.json` 恢复内置默认（未使用文件时 `409 routing.not-configured`）；`preview` 接收 `{ host, method?, path }`，先判 Host 守卫（`403 auth.host`），再返回 `continue`（含 `rewrittenPath`，租户主机根为 `/space/{handle}`）/ `redirect`（`status`/`location`/`cacheControl`）/ `reject`（`status`/`code`/`message`）。审计 `routing.binding.update` / `routing.binding.delete` 仅记元信息（绑定数量、增删改计数、变更字段键含 `handle`、主域名、别名重定向、`dangerousKinds`），不落整表。

## 3. API 分组

> 下表按权限域分组；同一路由可能同时支持 `GET`/`POST`/`DELETE`，这里列主路径与代表动词。

### 3.1 认证与会话（公开 / 任意登录）

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/api/auth/me` | 当前会话、CSRF 令牌、用户公开字段、角色、安装档位、`redirectTo`、受限状态 |
| `POST` | `/api/auth/login`、`/api/auth/login/totp`、`/api/auth/logout` | 登录 / TOTP 挑战 / 退出 |
| `POST` | `/api/auth/handoff`、`/api/auth/handoff/exchange` | 主机间登录交接：已登录主机 + CSRF 签发一次性 code（`{ targetHost, nextPath? }`，目标可为精确主机、规范主域名或租户主机，TTL 90s）；目标主机公开兑换并签发 host-only 会话（`{ code, nextPath? }`；租户主机页面落地为 `POST /_handoff` 表单；失败统一 `401 auth.handoff-invalid`）；审计 `auth.handoff.issue` / `auth.handoff.exchange` 仅元信息 |
| `POST` | `/api/auth/setup` | 首次初始化实例管理员（远程需一次性令牌） |
| `POST` | `/api/auth/password`、`/api/auth/password-reset/request`、`/api/auth/password-reset/confirm` | 改密 / 忘记口令申请 / 令牌重置 |
| `POST` | `/api/auth/totp/setup`、`/api/auth/totp/confirm`、`/api/auth/totp/disable` | TOTP 绑定 / 确认 / 停用 |
| — | `/api/install/test-db`、`/api/install/run` | 站点安装向导：测试数据库连接 / 执行迁移与管理创建 |

### 3.2 账户设置（任意登录账号，仅本人数据）

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET/POST` | `/api/account/profile` | 公开资料：自定义 handle（保留字/大小写不敏感唯一/旧 handle 历史 302）、显示名称、简介、头像 |
| `GET/POST` | `/api/account/domain-requests` | 租户自定义域申请（本人）：`GET` 列出本人申请（`{ requests: [...] }`，永不回显 token/哈希）；`POST { host }` 创建申请，返回 `201 { request, dnsRecord: { type: "TXT", name: "_hivepost.<host>", value: "<token>" } }`（`value` 仅本次回显，库中只存 SHA-256 哈希） |
| `POST` | `/api/account/domain-requests/{id}/verify` | 触发真实 DNS TXT 验证（`_hivepost.<host>`，匹配即 `verified`）；已 `verified` 重复调用幂等返回；未命中 `409 tenant-domain.verify-pending`（不泄露记录值）；每账号 60 秒最多 10 次，超出 `429 tenant-domain.rate-limit` |
| `DELETE` | `/api/account/domain-requests/{id}` | 删除本人 `pending`/`verified` 申请并释放 host；`approved`/`rejected` 返回 `409 tenant-domain.not-cancellable`；他人/不存在统一 `404 tenant-domain.not-found` |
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
| 路由与域名 | `GET/POST/DELETE /api/console/routing`、`POST /api/console/routing/preview`、`POST /api/console/routing/tenant-bindings/sync-handle` | 路由绑定表只读视图（来源/热加载错误）、编辑保存写回 `config/routes.json`（校验 + 原子写 0600 + 危险变更二次确认）、恢复内置默认、Host+method+path 解析预览；`sync-handle`（`{ bindingId, confirmDangerous? }`）将失效自定义域绑定的 `handle` 同步为原账号改名后的当前公开 handle（复用同一原子写/热加载/危险确认/审计，`via: "tenant-handle-sync"`；错误 `404 routing.binding-not-found`、`409 routing.sync-not-applicable|routing.handle-current|routing.handle-sync-unavailable|routing.handle-sync-conflict|routing.confirm-required|routing.not-configured`）；审计 `routing.binding.update`/`routing.binding.delete` 仅元信息 |
| 用户与账号安全 | `POST /api/console/users/manage`、`POST /api/console/privacy/export`、插件 `user-admin` 的 `users.manage` | 账号管理（创建/重置/停用等，见 `console.rs`）、按用户名代导出隐私归档、初始邀请/口令重置 |
| 内容与媒体 | `/api/console/content`、`/api/console/content/entries*`、`/api/console/content/preview`、`/api/console/content/types*`、`/api/console/content/terms*`、`/api/console/content/media*` | 类型化内容、字段契约、分类标签、媒体库、结构化块预览校验 |
| 主题与扩展 | `/api/themes*`、`/api/themes/{id}/preview|screenshot`、`/api/platform/admin/plugins*`、`/api/platform/admin/apps*`、`/api/console/capabilities*` | 主题列表/设置/预览/缩略图；插件与应用安装、启用、授权/拒绝/撤销、卸载；能力动作目录与待确认调用批准/执行/拒绝 |
| Agent 管理 | `/api/console/agent`、`/api/console/agent/gateway|gateway/test|policy|context`、`/api/console/agent/conversations*`（含 `rename`、`messages?stream=1`、`runs/{runId}/continue|cancel|retry`）、`/api/console/agent/scheduled*`、`/api/console/agent/bridge/{nodes,jobs}` | 模型网关（保存/测试）、工具策略、上下文来源、会话与运行、定时任务、桌面桥节点配对与任务决定 |
| 升级与更新 | `/api/console/updates`、`.../badge`、`.../check`、`.../settings`、`.../extensions*`、`.../upgrade/{prepare,abort,stage,unpack,apply,switch}`、`.../rollback-points*` | 更新检查、扩展更新、升级事务各阶段、回滚点创建/校验/恢复/删除 |
| 备份与恢复 | `/api/console/backups*`（含 `{name}/download|verify`）、`/api/console/backup-retention`、`/api/console/backup-retention/{preview,cleanup}` | 备份列表/创建/下载/删除、备份校验、保留策略与清理 |
| 任务、事件、提醒 | `/api/console/tasks`、`/api/console/events`、`/api/console/events/publish`、`/api/console/notices/{id}/read`、`/api/console/notices/read-all` | 内置任务与到期状态、事件目录/发布/最近事件、站内系统提醒 |
| 自定义域申请 | `GET /api/console/routing/domain-requests`、`POST /api/console/routing/domain-requests/{id}/approve`、`POST /api/console/routing/domain-requests/{id}/reject` | 列出申请（默认仅 `pending`/`verified`，`?status=all` 含终态；字段不含 token/token_hash）；批准 `verified` 申请（复用路由控制台同一写盘/热加载流程，向 `config/routes.json` 追加 `{ id: "tenant-domain-<requestId>", host, pathPrefix: "/", surface: "space", canonical: true, handle }`）；拒绝（可选 `{ reason? }` ≤ 500 字去控制字符）；仅实例管理员 + CSRF；审计 `tenant.domain.approve` / `tenant.domain.reject` 仅元信息 |
| 健康与审计 | `GET /api/console/health`、`GET /api/console/audit` | 六项站点健康检查（`database`/`disk`/`smtp`/`backup`/`maintenance`/`routing`）、实例/工作区审计分页查询 |

**站点健康检查（`GET /api/console/health`）**：返回 `{ status, version, checkedAtMs, checks[] }`；`status` 为所有检查项的最高级别（`error` > `warning` > `ok`），`checks[]` 固定六项并将 `id`/`label`/`status`/`summary`/`detail` 呈现给控制台。新增第六项 `routing`（标签「路由与租户域」，只读）：
- `config/routes.json` 运行期热加载失败（`lastError`，仍沿用上一份有效绑定表、重启会拒绝启动）→ `error`（不附 `staleBindings`）；
- 现存租户绑定中 `handle` 已不是启用账号当前公开 handle → `warning`：`summary` 含失效数量与首个示例 `host`（如 `发现 2 个失效租户绑定（首个：shop.example.org）`），`detail` 指引到「系统 → 路由与域名」，并附 `staleBindings: [{ bindingId, host, kind: "custom-domain"|"wildcard", handle, syncHandle }]`；`kind: "custom-domain"` 为精确自定义域绑定（绑定里的 `handle` 失效，`syncHandle` 仅在旧 handle 唯一对应某启用账号改名后的当前合法 handle 且未被占用时给出，否则 `null`）；`kind: "wildcard"` 为通配 `*.base` 下停用账号（未被启用账号占用）的当前 handle 子域（会 404）；启用账号改名后的旧 handle 子域仍 302 到新规范入口，不算失效；
- 全部有效或未启用租户绑定 → `ok`。
响应仍不返回连接串、口令、密钥或路径；`host__system-health` 复用同一输出。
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

### 3.9 租户自定义域申请（v1：申请单 + DNS TXT 验证 + 管理员审批）

设计约定见 [tenant-hosts.md](tenant-hosts.md) §9。所有接口在 `protected_guard` 内（登录态；写请求必须带 `X-Hivepost-CSRF`），错误统一 `{ code, error }` 且 `Cache-Control: no-store`；成员接口按当前账号隔离，管理员接口仅实例管理员（`/api/console/*` 非管理员 `403 console.forbidden`）。**验证通过不会自动生效**：必须管理员批准后才写入 `config/routes.json` 并热加载；`routes.json` 仍是唯一路由真相源，不引入 DB 解析叠加层。

**状态机**：`pending` →（DNS TXT 命中）`verified` →（管理员批准）`approved`；`pending`/`verified` →（管理员拒绝）`rejected`（记录 `decided_at/decided_by/decision_reason`）；`pending`/`verified` 可被本人删除（行删除、释放 host）；`approved`/`rejected` 终态不可取消/拒绝/再批准，同一 host 仅在非终态/已通过时唯一（`rejected` 后可重新申请）。

**成员接口（`/api/account/domain-requests`）**

- `GET /api/account/domain-requests` → `200 { requests: [{ id, host, status, handle, createdAtMs, verifiedAtMs, decidedAtMs, decisionReason, record? }] }`；`record` 仅 `pending`/`verified` 时含 `{ type: "TXT", name: "_hivepost.<host>" }`（**不含 value**）。任何列表/验证响应不回显 token 或 `token_hash`。
- `POST /api/account/domain-requests`，请求体 `{ host }`（`deny_unknown_fields`）：host 小写规范化（纯主机名、至少两个 label、总长 ≤ 253、每 label 1–63 位 `[a-z0-9-]` 且首尾非 `-`；拒绝协议/路径/端口/空白/控制字符/`*`/尾点/IP 字面量/单 label，拒绝等于或位于规范主域名之下、拒绝等于现有精确主机绑定）；账号当前公开 handle 必须为合法非保留租户 label；每账号最多 **5** 条 `pending/verified/approved` 申请；同 host 活跃申请唯一。成功 `201 { request, dnsRecord: { type: "TXT", name: "_hivepost.<host>", value: "<token>" } }`（`token` 为 ≥ 32 字节随机 hex，仅此一次回显；DB 只存 `token_hash = sha256(token)`）。错误：`400 tenant-domain.invalid`（请求体非法）、`400 tenant-domain.host-invalid`（格式/主域名/现有绑定冲突，统一文案不细分）、`409 tenant-domain.handle-required`、`409 tenant-domain.conflict`、`429 tenant-domain.quota`。
- `POST /api/account/domain-requests/{id}/verify`（请求体 `{}`）：仅本人 `pending`/`verified`（`verified` 幂等直接返回当前）；真实 DNS TXT 查询 `_hivepost.<host>`（5 秒超时、至少重试 1 次；多段字符字符串拼接、去空白/首尾引号；候选值 `sha256` 与库中 `token_hash` 常量时间比较；解析失败/无记录/超时一律未通过，fail-closed），未命中 `409 tenant-domain.verify-pending`（不泄露记录值或期望值）；命中置 `verified` + `verified_at=now()`；每账号 60 秒最多 10 次，超出 `429 tenant-domain.rate-limit`；他人/不存在 `404 tenant-domain.not-found`；`approved`/`rejected` `409 tenant-domain.invalid-state`。
- `DELETE /api/account/domain-requests/{id}`：仅本人 `pending`/`verified` 可删，成功 `200 { ok: true }`；`404 tenant-domain.not-found`；终态 `409 tenant-domain.not-cancellable`。

**管理员接口（`/api/console/routing/domain-requests`，实例管理员 + CSRF）**

- `GET /api/console/routing/domain-requests[?status=all]` → `200 { requests: [{ id, host, handle, accountId, username, status, createdAtMs, verifiedAtMs, decidedAtMs, decisionReason }] }`（默认仅 `pending`/`verified`，`status=all` 含终态；其它值 `400 tenant-domain.query`；绝不返回 token/token_hash）。
- `POST /api/console/routing/domain-requests/{id}/approve`（`{}`）：仅 `verified` 可批准（`pending` → `409 tenant-domain.not-verified`；其它终态 → `409 tenant-domain.invalid-state`；不存在 → `404 tenant-domain.not-found`）。前置校验（全部 fail-closed，失败不改 `routes.json` 与申请状态）：路由来源必须为 `routes-file`（`HIVEPOST_BASE_DOMAIN` → `409 routing.env-conflict`；内置默认未落盘 → `409 routing.not-configured`）、当前表必须有 `primaryHost`（否则 `409 routing.primary-required`）、申请人账号仍 `active` 且当前公开 handle 仍为合法租户 label（否则 `409 tenant-domain.handle-invalid`，绑定使用当前 handle）、host 不与现有绑定/主域名/通配 base 冲突且整表通过 `RoutingTable::from_json`（否则 `409 tenant-domain.host-conflict`）。成功时在事务内锁定申请行（`FOR UPDATE`，并发审批只成功一次），复用路由控制台共享写盘入口给 `config/routes.json` 追加 `{ id: "tenant-domain-<requestId>", host, pathPrefix: "/", surface: "space", canonical: true, handle }`（校验/原子写 Unix `0600`/热加载），再置 `status='approved'`、`decided_at`、`decided_by`，返回 `200 { request, bindingId, routing }`；审计 `tenant.domain.approve`（`accountId`、`host`、`handle`、`requestId`、`bindingId`）并复用 `routing.binding.update` 元信息（`via: "tenant-domain-approval"`、`dangerousKinds: ["tenant-domain"]`，不落整表）。
- `POST /api/console/routing/domain-requests/{id}/reject`，请求体 `{ reason? }`（`deny_unknown_fields`，去控制字符后 ≤ 500 字，超长 `400 tenant-domain.reason`）：仅 `pending`/`verified` 可拒绝，成功 `200 { request }`（`status='rejected'`、`decision_reason` 落库）；不存在 `404 tenant-domain.not-found`；终态 `409 tenant-domain.invalid-state`；审计 `tenant.domain.reject`（含 `host`、`requestId`、`hasReason`）。

**审计动作**：`tenant.domain.request`（`accountId`、`host`、`requestId`）、`tenant.domain.verify`（成功 `reason=matched` / 失败 `reason=failed|rate-limit`）、`tenant.domain.approve`、`tenant.domain.reject`、`tenant.domain.cancel`；均为实例审计元信息，绝不记录明文 token 或 `token_hash`。

**已知限制**：已批准并写入 `routes.json` 的绑定不会随 handle 改名或账号停用自动回收/更新；撤销方式是由管理员在「系统 → 路由与域名」删除或替换该绑定，或对失效自定义域绑定执行 `POST /api/console/routing/tenant-bindings/sync-handle` 同步 handle（站点健康 `routing` 项告警并指引，见 [tenant-hosts.md](tenant-hosts.md) §10）。HivePost 不做验证即生效与自动 TLS 签发，上线前需自行配置该域名的 DNS A/AAAA/CNAME 与证书（见 [deployment.md](deployment.md) §3.1.1）。

工作区端到端加密相关接口（`/api/workspaces*`、`/api/vault*`、`/api/plugins*`、`/api/facts`、`/api/actions*`、`/api/jobs*` 等）属于 `/workspace` 内的普通工作区与保险柜运行时，按工作区成员角色与设备签名校验，详见 README「工作区与保险柜」与 `packages/server/src/platform/workspace*.rs`。
