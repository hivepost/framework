# 配置参考（站点目录、启动参数、环境变量与数据文件）

本文档对应 `hivepost-server` / `hivepost-server-ops` 在**站点目录模式**（`--site-dir <dir>` 或 `HIVEPOST_SITE_ROOT`）下的配置面。
字段名、校验规则与上限均取自 `packages/host/src/site.rs`、`packages/server/src/entry.rs`、`packages/server/src/platform/` 与 `packages/host/src/api.rs`。

## 1. 站点目录布局

一个站点目录就是一个完整部署（WordPress 式：程序与内置资产随包覆盖，站点数据留在原地）：

```text
<site>/
  config/
    hivepost.json           # 安装向导写入的站点配置（0600）；存在即已安装
    hivepost.example.json   # 发行包示例配置（不会被自动加载）
    routes.json             # 可选：路由绑定表（安装后由运维/控制台写入，热加载；升级不触碰）
  data/                     # 站点运行时数据（迁移只增不删，升级保留）
    site-state.json         # 站点版本与站点迁移历史
    console/settings.json   # 控制台设置（维护模式、SMTP、模型网关、更新通道与维护窗口、备份保留策略等；0600）
    host/platform-hsm.key   # 平台 HSM 密钥（首次启动自动生成 32 字节随机 hex、0600）
    ops/                    # 运行态状态文件（0600、原子写）：Agent 对话/桥任务/宿主工具调用、任务运行、备份状态、更新状态、审计与事件、集成令牌/Webhook 等
    plugins/ themes/ ...   # 内核状态、插件安装文件、主题选择状态、内容/媒体等运行时数据
  themes/                   # 站点主题目录（含示例主题 hivepost-sample/）
  plugins/                  # 站点插件目录（含内置官方插件）
  apps/                     # 站点应用目录（含示例应用 hivepost-sample/）
  backups/                  # 整站备份与恢复前安全备份（pre-restore-*）；含 .restore-plan.json
  logs/                     # 结构化 JSONL 日志
  updates/                  # 控制台升级暂存/解包目录（仅升级后出现）
  releases/  current        # 站点形态原地升级的不可变发布目录与指针（仅升级后出现）
```

## 2. `config/hivepost.json`

安装向导写入；除升级与管理员操作外不修改。序列化键为 camelCase：

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `schema` | number | 否（默认 `1`） | 只支持 `1`，其他值 fail-closed（`site.config`） |
| `listen` | string | 否（默认 `127.0.0.1:4318`） | `host:port`；`host` 不能为空或含空白，`port` 必须为 1–65535。命令行 `--host` / `--port` 显式给出时优先 |
| `databaseUrl` | string | 是 | 必须以 `postgres://` 或 `postgresql://` 开头、不能含空白，且**必须显式带 `sslmode=disable`**（平台当前只支持本机/私网明文 PostgreSQL；TLS 连接未实现，缺失即拒绝启动） |
| `siteName` | string | 否 | 站点名称（安装向导写入 1–80 字符；可在控制台设置覆盖） |

- 文件不存在：视为**未安装**，进程只提供安装向导（`/`、`/api/install/test-db`、`/api/install/run`）。
- 文件存在但非法：启动 fail-closed。
- 写入采用临时文件 + 原子替换；Unix 上权限 `0600`；父目录不存在时先创建标准目录。

## 2.1 `config/routes.json`（路由绑定表，可选，后置配置）

站点安装完成后按需创建；不存在时使用内置默认绑定（纯路径模型：任意基础允许主机上 `/`、`/space`、`/studio`、`/account`、`/workspace`、`/console` 原生直通、Cookie 主机绑定）。文件**按请求指纹热加载**：校验通过即整体替换（无需重启），非法内容保留上一份有效表并在 stderr 报告（`RoutingStore::last_error`）；启动时文件非法则 fail-closed（`routing.config`）。

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `schema` | number | 否 | 只支持 `1` |
| `primaryHost` | string | 否 | 规范主域名（`主机[:端口]`，小写主机名，拒绝协议/路径/IP 字面量/IPv6）。省略时取 `public-site` 的精确 canonical 绑定主机；存在精确主机绑定时必须能确定 |
| `aliasRedirect` | string | 否 | `temporary`（默认，302 + `Cache-Control: no-store`）或 `permanent`（301，允许缓存）；用于非 canonical 绑定跳转与未归属路径回主域名 |
| `bindings[]` | array | 是 | 非空；每项 `{ id, host, pathPrefix, surface, canonical, frontend, sessionScope, handle }` |
| `bindings[].id` | string | 是 | 1–64 位 ASCII 字母/数字/`-`/`_`，全表唯一 |
| `bindings[].host` | string | 是 | `*`（任意基础允许主机）、精确主机（`example.com`、`example.com:4318`）或通配租户主机（`*.example.com`，可带端口须与 `primaryHost` 一致）。精确主机与通配租户主机自动加入 Host/Origin 允许集合；通配主机只允许 `surface=space`、`pathPrefix=/`、`canonical=true`，每表最多一条 |
| `bindings[].pathPrefix` | string | 否 | 默认 `/`；以 `/` 开头、不以 `/` 结尾（`/` 除外）、不含 `..`/空白/百分号；不能是 `/api`、`/assets`、`/media` 保留前缀；同一主机内 `(host, pathPrefix)` 唯一 |
| `bindings[].surface` | string | 是 | `public-site` / `space` / `studio` / `account` / `workspace` / `console` |
| `bindings[].canonical` | bool | 否 | 默认 `true`；每个业务面**恰好一个站点级** canonical 绑定（租户通配/自定义域绑定不计入该计数，但自身必须为 `true`）；`false` 为别名入口（跳转到该业务面 canonical 地址） |
| `bindings[].frontend` | string | 否 | 预留给业务面自定义前端；当前必须省略或等于该业务面默认前端（`theme` / `public` / `studio` / `account` / `workspace` / `console`） |
| `bindings[].sessionScope` | string | 否 | `host-only`（默认，会话 Cookie 不带 `Domain`）或 `shared-parent`（会话与清除 Cookie 追加 `Domain=<规范主域名去端口>`）。需要登录态的业务面（`studio`/`account`/`workspace`/`console`）绑到独立精确主机时默认 `host-only`，跨主机登录走一次性 code 登录交接（`POST /api/auth/handoff` → 目标主机 `POST /api/auth/handoff/exchange`，详见 [api.md](api.md) §2.1）；仅当需要父域自动共享登录态时才显式启用 `shared-parent`（且精确主机须位于规范主域名之下，控制台保存需二次确认） |
| `bindings[].handle` | string | 否 | 仅自定义域绑定：配合精确主机 + `surface=space` + `pathPrefix=/` + `canonical=true`，把该主机只映射到指定公开 handle 的只读空间；3–32 位小写字母/数字/`-`/`_`、首尾字母数字、非保留字、每表每 handle 唯一；主机不能等于 `primaryHost`、不与其它绑定共享、不为主域名下保留子域 |

- 语义与分发规则见 [api.md](api.md) §2.1，租户子域/自定义域设计约定（含租户主机登录态与 `POST /_handoff` 落地）见 [tenant-hosts.md](tenant-hosts.md) §8、租户自定义域自助申请（申请单 + DNS TXT 验证 + 管理员审批写入 `routes.json`）见 §9 与 [api.md](api.md) §3.9。租户自定义域审批要求当前路由来源为 `routes-file` 且绑定表已声明 `primaryHost`（否则分别返回 `409 routing.env-conflict` / `routing.not-configured` / `routing.primary-required`）。主机间登录交接（`POST /api/auth/handoff`、`POST /api/auth/handoff/exchange`）只需绑定表中有精确主机绑定、规范主域名或租户主机（通配派生 `{handle}.<base>` / 自定义域，且 handle 为启用账号当前公开 handle）即可使用，不要求 `shared-parent`；一次性 code 表 `auth_handoff_codes`（迁移 16）只存 SHA-256 哈希、TTL 90s、单次消费，不进平台备份清单。登录页 CSP 在存在租户绑定时仅把绑定表租户主机来源追加到 `form-action`（无租户绑定与默认一致；公共页 CSP 不变）。
- 控制台「系统 → 路由与域名」可查看当前生效表与来源、编辑保存写回该文件（保存前校验、临时文件原子替换、Unix `0600`、热加载立即生效）、恢复内置默认（删除文件），并做 Host + method + path 解析预览；危险变更（删除/更换 canonical 绑定、修改 `primaryHost`、开启 `shared-parent`、新增/变更/删除租户通配或自定义域 `tenant-domain`）需二次确认；保存与恢复记审计 `routing.binding.update` / `routing.binding.delete`（仅元信息，字段键含 `handle`）。`HIVEPOST_BASE_DOMAIN` 生效时该页面只读（写接口返回 `409 routing.env-conflict`）。
- 环境变量模式（未使用站点目录）下该文件路径为 `<data-dir>/config/routes.json`。
- 与 `HIVEPOST_BASE_DOMAIN` 互斥（同时配置启动 fail-closed）。若同时存在，请删除其一（推荐 `routes.json`）。

## 3. 启动参数（`hivepost-server`）

| 参数 | 说明 |
|---|---|
| `--site-dir <dir>` | 站点目录。缺省时：先看 `HIVEPOST_SITE_ROOT`；再若**可执行文件所在目录**同时含 `config/` 与 `plugins/`（发行包解压目录），自动作为站点根 |
| `--data-dir <dir>` | 非站点（环境变量/开发）模式的 `data/` 目录 |
| `--plugins-dir <dir>` | 非站点模式的插件源目录 |
| `--host <addr>` / `--port <port>` | 覆盖监听地址与端口（优先于 `config/hivepost.json` 的 `listen`） |
| `--platform-hsm-key <hex32>` | 平台 HSM 密钥（32 字节 = 64 位 hex）。缺省读取 `HIVEPOST_PLATFORM_HSM_KEY`，再缺省读 `data/host/platform-hsm.key`，不存在则自动生成 |
| `--publisher-registry <path>` | 发布者信任根（发布者注册表 JSON）。覆盖 `HIVEPOST_PUBLISHER_REGISTRY` |
| `--registry-sync-url <url>` | 定期从远端同步发布者注册表的地址。覆盖 `HIVEPOST_REGISTRY_SYNC_URL` |
| `--registry-sync-interval-ms <n>` | 注册表同步间隔（毫秒）。覆盖 `HIVEPOST_REGISTRY_SYNC_INTERVAL_MS` |
| `--registry-envelope <path>` | 本地注册表信封文件（离线签名同步）。覆盖 `HIVEPOST_REGISTRY_ENVELOPE` |
| `--help` / `-h` | 打印用法并退出 |

`hivepost-server-ops` 的全部子命令（备份、恢复、任务、应用/插件运维、`admin-reset-totp`）见 [deployment.md](deployment.md) 与 `packages/server/src/ops.rs` 的 `USAGE`。运维程序**只从文件读口令**（`--password-file`），不接受命令行明文口令。

## 4. 环境变量

### 4.1 运行与站点

| 变量 | 默认 | 说明 |
|---|---|---|
| `HIVEPOST_SITE_ROOT` | 无 | 等价于 `--site-dir`；命令行显式参数优先 |
| `HIVEPOST_DATABASE_URL` | 无 | 平台/运维进程在未从站点配置或 `--database-url` 取得连接串时读取；校验规则同 `databaseUrl`（必须显式 `sslmode=disable`） |
| `HIVEPOST_LOG_LEVEL` | `info` | 只能是 `error` / `warn` / `info` / `debug`；其他值 fail-closed |
| `HIVEPOST_ALLOWED_HOSTS` | 无 | 逗号分隔的额外 `Host` 请求头白名单项（小写），补充 Host 守卫的派生允许项 |
| `HIVEPOST_BASE_DOMAIN` | 无（关闭） | `config/routes.json` 的内置便捷写法：给定规范站点主机（如 `example.com` 或带端口的 `localhost:4318`）时展开为内置绑定表（`*` 主机上 `/`、`/account`、`/workspace`、`/console` canonical 直通，`/space`、`/studio` 路径非 canonical 跳转，另加 `space.<base>` / `studio.<base>` 精确主机 canonical 绑定与 `*.base` 租户通配只读空间绑定，会话 `shared-parent`）。只接受主机名（可带 `:端口`），拒绝协议前缀、路径、凭据、IP 字面量与 IPv6；非法值启动期 fail-closed（`routing.config`）；与 `config/routes.json` 互斥。`{handle}.<base>` 租户子域与精确主机优先级见 [api.md](api.md) §2.1 与 [tenant-hosts.md](tenant-hosts.md) |
| `HIVEPOST_DNS_RESOLVER` | 无（系统解析器） | 可选：租户自定义域 DNS TXT 验证使用的 DNS 解析器覆盖（`<ip>:<port>`，IP 字面量，仅 UDP）；未设置时使用系统解析器配置（`hickory-resolver` 读取 `/etc/resolv.conf` 或 Windows DNS 设置）。仅用于自托管内网 DNS 与测试；解析失败/超时一律按验证未通过处理（fail-closed） |
| `HIVEPOST_COOKIE_SECURE` | 关闭 | 为会话 Cookie 强制附加 `Secure`。非回环绑定或显式开启时附加 `Secure`（要求 HTTPS 反向代理） |
| `HIVEPOST_PLATFORM_HSM_KEY` | 自动生成 | 32 字节 hex 平台密钥；与 `data/host/platform-hsm.key` 二选一（显式优先） |
| `HIVEPOST_PUBLISHER_REGISTRY` | 无 | 发布者信任根文件路径 |
| `HIVEPOST_REGISTRY_SYNC_URL` / `HIVEPOST_REGISTRY_SYNC_INTERVAL_MS` / `HIVEPOST_REGISTRY_ENVELOPE` | 无 | 发布者注册表同步（远端 / 间隔毫秒 / 本地信封） |
| `HIVEPOST_APPS_DIR` | 无 | 追加的应用根目录（系统路径列表，每根下每个子目录是一个应用） |
| `HIVEPOST_APP_DIR` | 无 | 单个应用目录，并让其声明的主题成为新数据目录首屏默认 |
| `HIVEPOST_THEMES_DIR` | 无 | 追加的主题根目录（每个子目录是 `<id>/theme.json`） |
| `HIVEPOST_WEB_ASSETS_DIR` | 无 | 开发用：从构建产物目录加载浏览器 WASM（`hivepost_workspace_wasm.wasm`），而非内嵌资源 |
| `HIVEPOST_WORKSPACE_DELETE_RETENTION_DAYS` | `7` | 已删除工作区的保留天数（上限 `365`） |
| `HIVEPOST_ENABLE_BACKGROUND_JOBS` | 关闭 | **仅调试构建**读取；`1` 时为内核调试开启 `background-jobs` 能力，发布构建忽略 |

### 4.2 首次初始化

| 变量 | 说明 |
|---|---|
| `HIVEPOST_SETUP_TOKEN` | 一次性初始化令牌。首次创建实例管理员（及站点安装向导）默认只允许本机回环访问；非回环/远程部署必须设置该变量，并在请求中通过 `X-Hivepost-Setup-Token` 请求头提交 |

### 4.3 Agent、指标与 MCP

| 变量 | 说明 |
|---|---|
| `HIVEPOST_MCP_TOKEN` | 设置后启用兼容 MCP 的 `POST /mcp`（Bearer 鉴权；`initialize` / `tools/list` / `tools/call` / `resources/*`）。未设置时该端点返回“未启用” |
| `HIVEPOST_METRICS_TOKEN` | `GET /metrics` 的非回环访问令牌（`Authorization: Bearer <token>`，常量时间比较）；回环来源可免令牌直接访问；未配置时非回环返回 403 |

### 4.4 更新与升级

| 变量 | 默认 | 说明 |
|---|---|---|
| `HIVEPOST_UPDATE_PUBLIC_KEY` | 无 | 官方更新验签公钥（Ed25519，SPKI base64url；逗号分隔可配多把）。`update-manifest` v1 与 `extension-update-manifest` v1 共用 |
| `HIVEPOST_UPDATE_FEED_URL` | 无 | 签名更新清单（`update-manifest` v1）的官方源地址；自动安全更新只认它并强制 `security` 通道 |
| `HIVEPOST_EXTENSION_FEED_URL` | 无 | 签名扩展更新清单（`extension-update-manifest` v1）的官方源地址 |
| `HIVEPOST_DEPLOYMENT` | 自动识别 | 部署形态覆盖：`site` / `systemd` / `container`。`systemd` 与 `container` 形态不原地改写程序文件（升级时提示重建镜像或重启服务） |
| `HIVEPOST_RESTART_GRACE_MS` | 未设置（不重试） | 跨平台重启时新进程在旧进程退出期间重试绑定监听地址的宽限期（毫秒）；由服务端自动注入子进程 |
| `HIVEPOST_SWITCH_REQUEST_POLL_MS` | `2000` | 自动更新「切换重启请求」watcher 轮询间隔；`0` 关闭（测试用） |

### 4.5 同步中继（可选）

设置 `HIVEPOST_SYNC_RELAY=1` 时进程提供同步中继服务（默认仅回环）：

| 变量 | 说明 |
|---|---|
| `HIVEPOST_SYNC_RELAY_TOKEN` | 中继访问令牌 |
| `HIVEPOST_SYNC_RELAY_ALLOW_REMOTE` | `1` 允许非回环来源（会打印警告：必须置于 HTTPS 反向代理后并限制来源） |
| `HIVEPOST_SYNC_RELAY_MAX_ENVELOPE_BYTES` / `_MAX_MAILBOX_ENVELOPES` / `_MAX_MAILBOX_BYTES` / `_MAX_REQUESTS_PER_WINDOW` | 中继配额与限流上限 |

### 4.6 开发与测试（非部署用）

| 变量 | 说明 |
|---|---|
| `HIVEPOST_TEST_PG_BIN` | 集成测试用 PostgreSQL `bin` 目录（如 `D:/Software/pg17/pgsql/bin`），测试夹具用它拉起临时集群 |
| `HIVEPOST_TEST_ADMIN_DATABASE_URL` | 集成测试用管理员数据库连接串（CI 用 PostgreSQL service） |
| `HIVEPOST_DEV_USERNAME` / `HIVEPOST_DEV_PASSWORD` | 仅内核/参考宿主调试入口的默认开发口令覆盖（默认 `admin` / `admin12345`），**生产禁用** |

## 5. `data/` 运行时文件（常见项）

所有状态文件采用原子写，Unix 上敏感文件权限 `0600`；敏感字段（API Key、口令、节点令牌、恢复码等）不进入 API 响应、审计、备份或日志正文。

| 路径 | 内容 |
|---|---|
| `data/site-state.json` | 站点版本与站点迁移历史（见 `packages/host/src/site_upgrade.rs`） |
| `data/host/platform-hsm.key` | 平台 HSM 密钥（32 字节随机 hex）；丢失将导致依赖它的平台密文不可解 |
| `data/console/settings.json` | 控制台设置：维护模式、SMTP、`modelGateway`、`updates`（通道/自动安全更新/维护窗口）、备份保留策略等 |
| `data/ops/agent.json` | Agent 对话、消息、运行、待审批调用、工具策略、上下文来源配置（含 `accountId` 归属） |
| `data/ops/host-tool-invocations.json` | 宿主内置只读工具的待确认/已执行调用（最多 50 条，执行后清理输入） |
| `data/ops/agent-bridge.json` | 桌面桥节点（只存令牌 SHA-256 与状态）与桥任务（最多 40 条） |
| `data/ops/task-runs.json` | 内置任务最近运行记录（`backup.scheduled` / `notifications.compact` / `agent.scheduled` / `update.auto`） |
| `data/ops/backup-status.json` | 定时备份最近状态（控制台备份卡与健康检查读取） |
| `data/ops/notifications.jsonl` | 通知发信日志（超过 256KB 自动压缩为最近 200 条） |
| `data/ops/system-notices.json` | 站内系统提醒（最多 50 条） |
| `data/ops/update-state.json` / `extension-update-state.json` | 更新检查结果、自动安全更新最近尝试（同版本失败冷却 6 小时）、扩展更新状态 |
| `data/ops/upgrade-transaction.json` / `upgrade-switch-request.json` | 升级事务（阶段、令牌、回滚点关联）与自动更新切换重启请求 |
| `data/ops/rollback-points/`、`data/ops/rollback-key` | 回滚点快照（最多 5 个）与宿主本机临时加密密钥 |
| `data/ops/api-tokens.json` / `webhooks.json` / `webhook-events.jsonl` / `webhook-payloads/` | 集成 API Token、Webhook 配置、投递日志与载荷 |
| `logs/` | 结构化日志（JSONL，含 `http.request` 等事件） |

完整清单以 `packages/server/src/platform/*.rs` 中各模块顶部的路径常量与注释为准；备份排除项、恢复前安全备份前缀与保留策略见 [deployment.md](deployment.md) 的「备份与恢复」。

## 6. 平台数据库与 schema

- 连接 PostgreSQL 时自动应用待执行迁移：**带校验和与数据库锁**，已应用的迁移不会被改写；连接串要求见 §2。
- 当前平台 schema 版本：**v17**（迁移 15 新增 `agent_conversations` 对话归属表；迁移 16 新增临时认证表 `auth_handoff_codes` 存主机间登录交接一次性 code 的 SHA-256 哈希；迁移 17 新增临时工作流表 `tenant_domain_requests` 存租户自定义域申请单与 token 的 SHA-256 哈希；两者均与 `login_challenges` 同类、不进备份清单，平台备份表清单仍为 31 表）。schema 常量位于 `packages/server/src/platform/migrations.rs`，备份表清单随迁移演进（`BACKUP_TABLES_V15` / `BACKUP_TABLES_V16` / `BACKUP_TABLES_V17` 等）。
- 降级保护：站点数据 schema 或版本高于当前程序时启动 fail-closed（`site.state-ahead` / `site.version-ahead`）。
- 应用库禁止使用 PostgreSQL 超级用户角色；迁移、备份、恢复都在非超级用户应用角色下完成。

## 7. 日志

- 级别：`HIVEPOST_LOG_LEVEL`（`error` / `warn` / `info` / `debug`，默认 `info`）。
- 格式：结构化 JSONL；请求日志记录 `actor`、`event`、`latency_ms`、`level`、`method`、`path`、`request_id`、`status`、`ts_ms`、`workspace`，不记录查询串、Cookie、CSRF、令牌、口令或请求体。
- 输出：`logs/` 目录下的日志文件与进程标准输出/标准错误；启动期配置错误（如非法日志级别、损坏的 `config/hivepost.json`、`sslmode` 缺失）在终端打印明确原因并退出。
- 控制台审计（实例级与工作区级）存 PostgreSQL 审计表，可在控制台「系统 → 审计」按动作前缀筛选查看，并随平台备份/回滚点导出。
