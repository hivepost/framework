# 部署与运维手册

面向把 HivePost 跑在真实机器上的部署者：从准备 PostgreSQL 到进程守护、定时任务、备份恢复、升级回滚、监控与安全清单。
配置字段与全部环境变量见 [configuration.md](configuration.md)；扩展与接口分别见 [extensions.md](extensions.md)、[api.md](api.md)。

## 1. 前置条件

- **PostgreSQL 17**（应用库必须使用**非超级用户**应用角色；建议独立空库）。
- 连接串必须显式带 `sslmode=disable`（平台当前只支持本机/私网明文连接；TLS 数据库连接未实现，缺失即拒绝启动）。
- 站点目录可写（`data/`、`backups/`、`logs/`）；`config/hivepost.json` 与 `data/` 属于站点状态，升级不动它们。
- 生产建议使用发行包 zip（内置程序、官方插件、示例主题/应用与 `README.txt`）。

## 2. 首次部署

### 2.1 方式 A：发行包 zip（推荐）

```bash
cargo run -p xtask -- package-server --profile release
# 产物：release/server/hivepost-server-<版本>-<平台>.zip（附 .sha256）
```

解压到目标目录后直接运行（无需参数，exe 所在目录含 `config/` 与 `plugins/` 时自动作为站点根）：

```bash
./hivepost-server            # 默认监听 127.0.0.1:4318
```

也可以先复制示例配置再启动（跳过安装向导写配置，但仍需在 `/login` 初始化首个实例管理员）：

```bash
cp config/hivepost.example.json config/hivepost.json   # 修改 databaseUrl / listen / siteName
```

### 2.2 方式 B：源码构建

```bash
cargo build -p hivepost-server --bins
./target/debug/hivepost-server --site-dir /srv/hivepost --port 4318
```

### 2.3 安装向导与首个实例管理员

- 站点未安装（无 `config/hivepost.json`）时，`http://127.0.0.1:4318/` 提供安装向导：测试 PostgreSQL 连接 → 执行迁移建库 → 创建首个实例管理员与默认工作区 → 原子写入 `config/hivepost.json` 并在同一进程内切到已安装站点（无需重启）。
- 无默认账号口令。**远程/非回环安装或初始化**必须设置 `HIVEPOST_SETUP_TOKEN`，并在请求中通过 `X-Hivepost-Setup-Token` 请求头提交该一次性令牌；缺省只允许本机回环。
- 安装失败不残留半安装状态：配置只在管理员创建成功后才写入。

## 3. 进程守护、反向代理与 HTTPS

### 3.1 监听与 Host 守卫

- 缺省只监听 `127.0.0.1:4318`。公网部署建议保持回环监听，由反向代理（Nginx / Caddy 等）终止 TLS。
- 所有请求都要通过 **Host 守卫**：允许的 `Host` 头默认只包含 `localhost:<port>`、`127.0.0.1:<port>`、`[::1]:<port>` 与非通配绑定地址本身。走公网域名时，把域名加入 `HIVEPOST_ALLOWED_HOSTS`（逗号分隔、小写，如 `example.com,example.com:443`）。
- 监听非回环地址或设置 `HIVEPOST_COOKIE_SECURE=1` 时，会话 Cookie 自动附加 `Secure`（`HttpOnly; SameSite=Strict`）。Cookie 只承载 `hivepost_session`。

### 3.1.1 多主机 / 子域名绑定（`config/routes.json`，可选，后置配置）

- **一台后端、多个入口**：安装后在站点 `config/routes.json` 写明每条 `(host, pathPrefix) → surface` 绑定（`public-site` / `space` / `studio` / `account` / `workspace` / `console`），即可让 `space.example.com` 承载公开个人空间、`studio.example.com` 承载创作台、`admin.example.com` 承载控制台，或把多个业务面挂到主域名的不同路径前缀。也可在控制台「系统 → 路由与域名」查看/编辑该文件（校验后原子写回、Unix `0600`）、恢复内置默认并预览 Host + method + path 解析结果（危险变更二次确认，审计仅记元信息）。文件热加载：保存后下一个请求即生效，非法内容保留上一份有效表；字段表见 [configuration.md](configuration.md) §2.1、分发规则见 [api.md](api.md) §2.1。
- **兼容写法**：`HIVEPOST_BASE_DOMAIN=<规范站点主机>`（公网如 `example.com`，本地如 `localhost:4318`）等价于内置的 `space.<base>` / `studio.<base>` 精确子域 + `*.base` 租户只读空间子域绑定表（与 `routes.json` 互斥）；精确 `space`/`studio` 主机优先于通配。
- **租户子域与自定义域（`*.domain` / `handle`）**：在 `routes.json` 用 `{ "host": "*.example.com", "surface": "space" }` 开放 `{handle}.<base>` 只读公开空间，或用精确主机 + `"handle": "<公开 handle>"` 绑定自定义域；租户主机只读（GET/HEAD 根页与 `/feed.xml`，其余回主域名、写 405、接口 404），默认 host-only Cookie，跨主机登录走一次性 code 交接。通配主机、自定义域与保留子域规则见 [tenant-hosts.md](tenant-hosts.md) 与 [api.md](api.md) §2.1。
- **租户自定义域自助申请（v1：申请单 + DNS TXT 验证 + 管理员审批）**：成员在账户设置提交自定义域申请，并在该域名的 DNS 添加 `TXT` 记录 `_hivepost.<host>`（值仅创建时显示一次）；验证通过只表示所有权成立，**不会自动生效**——需实例管理员在控制台「系统 → 路由与域名」的「自定义域申请」中批准后，才把精确绑定写入 `config/routes.json` 并热加载。审批前请先为该域名配好指向反向代理的 DNS `A`/`AAAA`/`CNAME` 记录与 TLS 证书（HivePost 不做自动签发，审批也不校验 A/AAAA）；反向代理需原样转发 `Host`。DNS 验证默认走系统解析器，内网/自测可用 `HIVEPOST_DNS_RESOLVER=<ip>:port` 指向 UDP DNS。撤销已批准域名由管理员在路由编辑器中删除/替换该绑定（不自动随 handle 改名/账号停用回收）。详见 [tenant-hosts.md](tenant-hosts.md) §9 与 [api.md](api.md) §3.9。
- **DNS、证书与反向代理**：为绑定表中的精确主机（如 `space`、`studio`、`admin` 与自定义域）各建指向反向代理的 `A`/`AAAA`/`CNAME` 记录；启用通配租户子域时额外配置 `*.domain` 通配 DNS，并为证书准备通配 SAN（`*.domain`，ACME 可用 DNS-01）或按需逐主机签发。反向代理必须把**原始 `Host` 头（含配置使用的端口）与 `Origin`** 原样转发给 `hivepost-server`（不要改写成上游 `127.0.0.1:4318`），把所有主机路由到同一后端；不要在代理层记录请求体或查询串。
- **Host/Origin 守卫**：精确主机与通配租户主机（`*.domain` 下合法单段 DNS label，含端口匹配）随绑定表动态并入允许列表，移除绑定即失效；未绑定的未知主机仍 `403 auth.host`；语法合法但保留/无对应 handle 的租户子域 `404`。
- **Cookie 作用域与主机间登录交接（host-only）**：默认 `host-only`（各主机各自会话、不设 `Domain`）。把需要登录态的业务面（`studio`/`account`/`workspace`/`console`）绑到独立精确主机时可直接使用 `host-only`：已登录主机调用 `POST /api/auth/handoff`（同站 `Origin` + CSRF，目标为绑定表精确主机、规范主域名或租户主机）签发 90s 一次性 code，浏览器在目标主机 `POST /api/auth/handoff/exchange`（API）或租户主机页面 `POST /_handoff`（`application/x-www-form-urlencoded` 表单落地，`303` 到 `/`）兑换并得到目标主机 host-only 会话（`Set-Cookie` 无 `Domain`、`Cache-Control: no-store`；库中只存 code 的 SHA-256 哈希、消费后标记、过期/已用/主机不符统一 `401 auth.handoff-invalid`；停用账号/受限会话/TOTP pending 拒绝）。code 只出现在 POST JSON/表单请求体，不进入 URL/查询串/日志/审计/Referrer；租户主机访客页的登录入口是相对路径经 302 到主域名 `/login?returnToTenant=<租户主机>`，主域名登录页 CSP 仅对绑定表中的租户主机追加 `form-action` 来源。反向代理不要记录请求体或查询串，必须把带 `POST` body 的 `/_handoff` 原样转发（不要改写路径、不要把它重定向到登录页、不要缓存 `POST` 响应、不要剥离 `Host`/`Origin`），并保证两台主机均走 HTTPS、原样透传 `Host` 与 `Origin`（`Origin` 守卫按同一允许主机集合校验）。仅当需要父域自动共享登录态时才显式设置 `sessionScope: shared-parent`（会话/清除 Cookie 追加 `Domain=<主域名>`，所有精确主机须位于该主域名之下）；自托管单主域多主机且接受共享认证边界的场景才使用它。HTTPS 部署同时设置 `HIVEPOST_COOKIE_SECURE=1`，HSTS 已带 `includeSubDomains`。
- **跳转策略**：非 canonical 别名入口（如 `www.example.com`）与精确主机上的未归属路径跳转到规范入口；`aliasRedirect` 默认 `temporary`（`302` + `Cache-Control: no-store`，便于调整绑定），确认长期稳定后可改为 `permanent`（`301`）。
- 维护模式在 `space` 等公开主机返回 503 维护页，在创作台/控制台主机对非管理员返回 503、实例管理员仍可进入。

### 3.2 进程守护

- 任意进程管理器（systemd、Windows 服务包装、容器编排）均可；只需保证同一站点目录只有一个 `hivepost-server` 实例在跑（迁移与升级锁在数据库/文件层面互斥）。
- 部署形态会被自动识别（站点目录 / systemd / 容器），也可以用 `HIVEPOST_DEPLOYMENT=site|systemd|container` 显式覆盖。**systemd 与容器形态**不会原地改写程序文件：控制台升级在 `apply`/`switch` 阶段返回 `409 upgrade.manual-deploy`，提示重建镜像或部署后 `systemctl restart`。
- 站点形态（`site`）支持站点目录内升级：程序装入 `releases/<版本>/` 并通过 `current` 指针切换，Unix 自重启、Windows 由分离的 updater helper 切换（`hivepost-server __hivepost-upgrade-helper --plan <file>`）。

## 4. 定时任务（外部定时器 + `hivepost-server-ops`）

宿主不内置常驻调度守护进程；到期判断与执行由 `hivepost-server-ops task-run` 完成，外部定时器只需**每小时（或按需）调用一次**：

```bash
hivepost-server-ops task-run --site-dir . --password-file /etc/hivepost/backup.pass --due-only
```

内置任务（`--task <id>` 可显式指定；`--due-only` 只执行到期任务）：

| 任务 id | 说明 |
|---|---|
| `backup.scheduled` | 按控制台「设置 → 备份」的计划与保留份数执行一次加密整站备份并校验 |
| `notifications.compact` | 把通知日志压缩为最近 200 条（每天一次） |
| `agent.scheduled` | 执行到期的 Agent 定时任务（间隔 1–168 小时） |
| `update.auto` | 自动安全更新：仅当管理员显式开启且处于 UTC 维护窗口内时运行，只认官方源并强制 `security` 通道；同版本失败冷却 6 小时 |

- 控制台「任务」页会给出适配当前部署的定时器命令与最近运行记录（`data/ops/task-runs.json`）。
- 备份类任务需要备份口令文件（建议 `chmod 600`，**不要**把口令写进命令行或环境变量）。
- 也可以直接用 `backup-scheduled` 做纯定时备份（只创建/校验/清理 `scheduled-*` 备份，不跑其他任务）：

```bash
hivepost-server-ops backup-scheduled --site-dir . --password-file /etc/hivepost/backup.pass --retention 7
```

systemd timer / cron / Windows 任务计划的最小示例（控制台设置 → 备份会按站点参数生成可直接复制的片段）：

```ini
# /etc/systemd/system/hivepost-tasks.service
[Service]
Type=oneshot
WorkingDirectory=/srv/hivepost
ExecStart=/srv/hivepost/hivepost-server-ops task-run --site-dir /srv/hivepost --password-file /etc/hivepost/backup.pass --due-only

# /etc/systemd/system/hivepost-tasks.timer
[Timer]
OnCalendar=hourly
Persistent=true
[Install]
WantedBy=timers.target
```

```cron
0 * * * * /srv/hivepost/hivepost-server-ops task-run --site-dir /srv/hivepost --password-file /etc/hivepost/backup.pass --due-only >> /var/log/hivepost-tasks.log 2>&1
```

## 5. 备份与恢复

### 5.1 在线操作（控制台，仅实例管理员 + CSRF）

- 「设置 → 备份」：立即创建加密整站备份到 `backups/`、下载备份 zip、导入备份 zip、配置定时备份计划与保留策略（只删除命中的普通备份，保护 `.restore-plan.json` 引用、`pre-restore-*` 与定时备份等受保护项）。
- 「恢复向导」：先校验备份口令，再安排恢复（写入 `backups/.restore-plan.json` 并开启维护模式；计划 24 小时内有效）。

### 5.2 离线恢复（`hivepost-server-ops`）

停掉 `hivepost-server` 后执行（口令只从文件读取，输出脱敏 JSON 摘要）：

| 命令 | 用途 |
|---|---|
| `hivepost-server-ops verify <backup-dir> --password-file <path>` | 离线校验备份完整性与口令 |
| `hivepost-server-ops restore-site <backup-dir> --site-dir <dir> --password-file <path>` | 整站恢复：替换 `data/` 与数据库平台/应用 schema；保留 `config/`、`themes/`、`plugins/`、`apps/`、`backups/`、`logs/`。恢复前自动创建安全备份 `backups/pre-restore-<毫秒>`，失败自动回滚（默认会先做恢复前安全备份，可用 `--skip-pre-restore-backup` 跳过） |
| `hivepost-server-ops restore-workspace <backup-dir> --workspace-id <id> --data-dir <dir> --password-file <path> --database-url <url>` | 单工作区恢复 |
| `hivepost-server-ops backup --data-dir <dir> --out <backup-dir> --password-file <path> --database-url <url>` | 环境变量/数据目录模式下手动备份 |

- 恢复后站点版本与数据库 schema 跟随备份；下次启动按覆盖升级规则自动迁移。来自更新版本程序的备份会被拒绝并提示先升级程序。
- 恢复前安全备份（`pre-restore-*`）默认受保留策略保护；控制台删除需要二次确认（`confirmProtected: true`）。
- 环境中没有站点目录时，用 `--data-dir` + `--database-url`（或 `HIVEPOST_DATABASE_URL`）指定位置。

## 6. 升级与回滚

- **覆盖升级（站点形态）**：停服 → 备份 `config/hivepost.json`、`data/`、`backups/` 与数据库 → 解压新 zip 覆盖同一目录（只覆盖程序、`VERSION`、`README.txt`、示例配置、内置 `plugins/`、示例主题/应用）→ 启动。启动时自动迁移站点状态（`data/site-state.json`，版本化站点迁移）、数据库 schema（校验和 + 锁）与内核状态（`align_state`）；降级启动与数据超前一律 fail-closed。
- **控制台升级（系统 → 更新，仅实例管理员）**：
  1. **检查**：验签 `update-manifest` v1（`HIVEPOST_UPDATE_PUBLIC_KEY` 信任根，来源为粘贴的离线清单或 `HIVEPOST_UPDATE_FEED_URL`）；校验通道、平台、`minFromVersion`、`schemaRange`、降级与扩展兼容（阻断项写状态 `blocked`）。
  2. **准备**：自动开启维护模式并创建升级回滚点（`data/ops/rollback-points/`，最多 5 个；宿主本机密钥加密 + MAC 防篡改）。
  3. **暂存**：从清单 `package.url` 下载或上传离线 zip（`application/zip`），校验大小、SHA-256 与 ZIP 结构（禁止路径穿越、`config/hivepost.json`、`data/` 等）。
  4. **解包校验 → 应用**：校验资产后覆盖站点（跳过 `config/hivepost.json`、`data/`、`backups/`、`logs/`、`updates/`），健康检查失败自动回滚到升级回滚点；成功后事务进入 `applied`。
  5. **切换重启**：把 `current` 指向 `releases/<版本>/`（Unix 原子符号链接 / Windows 目录联接），Unix 自重启、Windows updater helper 重启；新进程启动时收尾并审计 `stage: restarted`。
  - **自动安全更新**：默认关闭，管理员在更新页显式开启并可设 UTC 维护窗口；`update.auto` 任务在窗口内只认官方源 `HIVEPOST_UPDATE_FEED_URL` 且仅接受 `security` 通道，应用到 `applied` 后经 `data/ops/upgrade-switch-request.json` 由服务端 watcher 自动切换重启（`HIVEPOST_SWITCH_REQUEST_POLL_MS`，默认 2000ms）。
  - **扩展更新（插件 / 主题 / 应用）**：`GET /api/console/updates/extensions` 与 `check/stage/upload/apply` 接口，签名 `extension-update-manifest` v1（同一官方更新公钥）；应用插件新增权限或信任重置需 `confirmPermissions: true`。
  - **回滚点**：创建 / 校验 / 恢复 / 删除（最多 5 个）。恢复会先完整校验、自动进入维护模式、按快照覆盖站点文件并在单事务内重建数据库 schema，完成后建议重启；升级准备、回滚点与恢复都会相互清理/失效旧的升级事务与待切换请求。
- **运维 CLI 扩展管理**：`hivepost-server-ops` 还提供 `app-install / app-upgrade / app-list / app-disable / app-enable / app-uninstall / app-purge-schema` 与 `plugin-list / plugin-install / plugin-enable / plugin-disable / plugin-uninstall / plugin-grant / plugin-revoke / plugin-deny / admin-reset-totp`（破坏性应用迁移需 `--confirm-destructive`，配合 `--pre-upgrade-backup`）。
- **发版**：版本号与 tag 只在明确发版时统一升级并打 `v*` tag；`.github/workflows/release.yml` 产出三平台 zip + `.sha256` 并创建 GitHub Release；`.github/workflows/ci.yml` 与本地门禁一致（fmt / clippy `-D warnings` / `cargo test --workspace` + PostgreSQL 17 / `xtask verify-template`）。

## 7. 监控与故障排查

| 端点 / 位置 | 说明 |
|---|---|
| `GET /readyz` | 就绪探针（无需登录）：`{"checks":{"database":"ok","disk":"ok"},"status":"ready"}`；数据库或数据目录不可用时返回非 ready |
| `GET /metrics` | Prometheus 文本指标（`text/plain; version=0.0.4`，无 CORS、`no-store`）。回环可直接访问；非回环需要 `Authorization: Bearer <HIVEPOST_METRICS_TOKEN>`；未配置令牌时非回环 403。只含低基数标签（路由模板、状态类），**不含**用户/工作区 id、IP、查询串、错误消息 |
| 控制台「系统 → 站点健康」 | 数据库可写、数据目录可写、SMTP 与通知邮箱、定时备份状态、维护模式五项检查与总体状态 |
| `logs/` 与标准输出 | 结构化 JSONL；请求日志含 `request_id`、`actor`、`status`、`latency_ms` |
| 控制台「系统 → 审计」 | 实例与工作区管理操作审计（动作、结果、目标、元信息），不含正文与密钥 |
| 控制台「系统 → 任务 / 事件」 | 内置任务到期与最近运行；宿主与插件事件记录 |

常见启动期错误（终端给出明确原因并退出）：

- `sslmode` 缺失 / 连接串格式非法 / 数据库账号为超级用户 → 按 `configuration.md` §2 修正。
- `site.version-ahead` / `state-ahead` → 程序比站点数据旧，换回同版本或更新版本程序，不要手工改 `site-state.json`。
- 移动站点目录后 Host 守卫拒绝 → 检查 `listen` 与 `HIVEPOST_ALLOWED_HOSTS`。
- 首次初始化 403 → 远程场景未带 `X-Hivepost-Setup-Token` 或未设置 `HIVEPOST_SETUP_TOKEN`。

## 8. 安全清单（公网部署）

- [ ] 反向代理终止 TLS；服务本身保持回环监听；`HIVEPOST_ALLOWED_HOSTS` 只列实际域名。
- [ ] 若启用多主机绑定（`config/routes.json` 或 `HIVEPOST_BASE_DOMAIN`）：绑定主机与通配 `*.domain` 的 DNS 已指向反向代理，通配/自定义域 TLS 证书覆盖全部主机，代理原样透传 `Host`（含端口）/`Origin` 且不记录请求体/查询串；全部主机均走 HTTPS。跨主机登录默认使用 host-only + 一次性 code 交接（`/api/auth/handoff*`，TTL 90s、单次消费、库中只存哈希）；仅在确需父域自动共享会话时使用 `sessionScope: shared-parent`，并审计该主域名下所有子域。
- [ ] 若启用租户子域/自定义域：确认保留子域（`www`/`space`/`studio`/`admin`/`api`/`assets`/`media`/`mail`/`ns*` 等）不指向租户空间；自定义域 `handle` 归属经控制台危险变更二次确认并留审计；租户主机只读最小面（根/`feed.xml`/共享资产媒体）与维护模式 503 行为已验证；租户主机登录交接 `POST /_handoff` 经代理原样转发（路径不改写、body 不记录、不缓存、保留 Host/Origin），且租户主机登录态为 host-only（无 `Domain`）、不启用 `shared-parent`。
- [ ] 若开放租户自定义域申请：已确认 DNS TXT `_hivepost.<host>` 验证只做所有权校验、批准前已完成该域名 DNS A/AAAA/CNAME 与 TLS 证书配置（不自动签发）；审批经实例管理员二次确认，拒绝原因/审批审计仅元信息；`HIVEPOST_DNS_RESOLVER`（若设置）仅指向受信内网 DNS 且解析失败按未通过处理。
- [ ] 会话 Cookie 带 `Secure`（非回环或 `HIVEPOST_COOKIE_SECURE=1`）。
- [ ] PostgreSQL 使用非超级用户应用角色与独立数据库；连接串权限收紧（`config/hivepost.json` 0600）。
- [ ] 妥善备份 `data/host/platform-hsm.key` 与 `data/ops/rollback-key`（丢失将无法解开对应密文/回滚点）；备份 zip、`backups/` 目录与备份口令分开存放。
- [ ] 首个管理员使用强口令并开启 TOTP 两步验证；定期在控制台导出本人数据/审阅审计。
- [ ] 定时任务与备份计划已配置并实测一次 `task-run --due-only` 与 `backup-scheduled`。
- [ ] 更新验签信任根 `HIVEPOST_UPDATE_PUBLIC_KEY` 已配置；自动安全更新若开启，维护窗口与官方源已核对。
- [ ] `HIVEPOST_METRICS_TOKEN`、`HIVEPOST_MCP_TOKEN`、同步中继令牌（若启用）为高熵随机值并限制访问来源。
- [ ] 站点目录权限最小化；`logs/`、`data/`、`backups/` 不对公网暴露。
