# 租户子域与自定义域（`{handle}.<base>` / `*.domain` / `handle` 绑定）

> 状态：切片 ③ 设计备忘与实现约定（2027-01-02），切片 ④ 补充租户主机登录态（§8）。面向后续维护者：解释“为什么这样定”，
> 字段与接口细节见 [configuration.md](configuration.md) §2.1 与 [api.md](api.md) §2.1。
> 本仓保持无产品域私有信息：示例只用占位域名。

## 1. 目标与非目标

**目标**

- 同一张路由绑定表（`config/routes.json`，或兼容写法 `HIVEPOST_BASE_DOMAIN`）支持：
  - 通配租户主机 `*.domain[:port]`：`{handle}.<domain>` 映射到该公开 handle 的**只读公开空间**（`space` 面）；
  - 自定义域：精确主机 + `handle` 字段，把该域名只绑定到某个公开 handle 的只读公开空间。
- 精确主机绑定（含既有 `space`/`studio`/`admin`/`www` 等）永远优先于通配绑定；`*` 主机只在无精确/通配匹配时兜底。
- 默认 host-only Cookie；租户主机只读公开，不开放登录页；租户访客经主域名登录页 + 一次性 code 可取得租户主机的 host-only 登录态（切片 ④，见 §8），不启用 `shared-parent`、不做反向交接。
- canonical / RSS / 站点地图 / 旧 handle 跳转统一输出租户规范入口。

**非目标**

- 不做租户自助绑定自定义域（当前只由实例管理员通过 `config/routes.json` 或控制台「系统 → 路由与域名」维护）。
- 不新增独立 `domains.json`：避免两个数据源冲突、热加载不同步与优先级二义性。
- 租户主机不接受普通写请求、不开放控制台/创作台/工作区/Agent 接口，不做租户自定义前端（唯一例外：主机级认证设施的最小交接路径 `POST /api/auth/handoff*` 与页面落地 `POST /_handoff`，见 [api.md](api.md) §2.1 与 §8）。
- 不改业务面接口归属规则（精确主机仍只开放其绑定业务面的接口），不加 `host:"*"` 全量 API 兜底。

## 2. 数据模型（仍在 `config/routes.json`）

每条绑定仍为 `{ id, host, pathPrefix, surface, canonical?, frontend?, sessionScope? }`，新增可选 `handle`：

| 形态 | 配置示例 | 规则 |
|---|---|---|
| 通配租户主机 | `{ "id": "tenants", "host": "*.example.com", "surface": "space", "canonical": true }` | `host` 以 `*.` 开头（可带端口，须与 `primaryHost` 端口一致）；`surface` 必须 `space`、`pathPrefix` 必须 `/`、`canonical` 必须 `true`；**不能**声明 `handle`（由子域 label 推导）；每张表最多一条通配绑定；`base` 必须在 `primaryHost` 之下（等于主域名或其子域）。 |
| 自定义域 | `{ "id": "shop", "host": "shop.example.org", "surface": "space", "canonical": true, "handle": "alice" }` | `host` 必须精确主机；`surface=space`、`pathPrefix=/`、`canonical=true`；`handle` 为 3–32 位小写公开 handle（字母/数字/`-`/`_`，首尾字母数字，非保留字）；每张表每个 handle 最多一个自定义域；该主机不能与其它绑定共享；不能等于 `primaryHost`；不能是主域名下的保留子域（如 `www.example.com`）。 |
| 保留的旧形态 | `{ "id": "space", "host": "space.example.com", "surface": "space" }` | 既有共享空间主机语义不变（`/{handle}` 服务所有 handle），其优先于通配；页面 canonical 会指向租户主机（若有）。 |

- **canonical 计数**：每个业务面仍恰好一个**站点级** canonical 绑定；通配/自定义域这类租户绑定具有 `canonical: true`（对其主机是规范入口），但不计入站点级每业务面计数，也不作为 `canonical_binding(surface)` 的站点级规范目标。
- **规范地址优先级（对某个 handle）**：自定义域（`handle` 匹配）> `{handle}.<domain>` 通配 > 旧 `space` 绑定。
- **运行时解析**：
  - 精确主机绑定（不论是否租户）> 匹配的通配主机绑定 > `*` 绑定；
  - 通配子域 label 需为合法 DNS label 且满足租户 handle 规则（3–32 位小写字母/数字/连字符，首尾字母数字，非保留字）；
  - 自定义域主机只要配置合法即绑定固定 `handle`。

## 3. 租户主机行为（安全边界）

- **只读 `space` 面**：
  - `GET/HEAD /` → 内部改写 `/space/{handle}`（渲染该 handle 的公开主页，canonical 指向租户规范根）；
  - `GET/HEAD /feed.xml` → 内部改写 `/space/{handle}/feed.xml`（作者 RSS；条目链接仍指向主域名内容页）；
  - `GET/HEAD /assets/*` 与 `/media/*` 共享直通；
  - 其它 GET/HEAD 路径 → 302（或 `aliasRedirect: permanent` 时 301）回主域名同路径与查询串；
  - 其它写请求 → `405 http.method-not-allowed`（仅显式的最小 handoff POST 路径按切片 ② 例外，且需登录态/兑换语义）；
  - `/api/*` → `404 http.not-found`（不改接口归属，不开放登录/控制台/创作台等接口）。
- **保留字 / 非法 handle 子域**：语法合法的通配子域命中通配绑定后，如果 label 是保留字或非法 handle → `404 http.not-found`（不跳主域名、不回退 `*` 全量路由）；语法非法的主机（如含下划线）仍由 Host 守卫 `403 auth.host`。
  - 固定保留表见 `packages/server/src/platform/routing.rs` 的 `RESERVED_TENANT_LABELS`（覆盖 `www`、`api`、`assets`、`media`、`static`、`cdn`、`space`、`studio`、`admin`、`console`、`account`、`workspace`、`login`、`auth`、`install`、`metrics`、`readyz`、`status`、`mail`、`smtp`、`imap`、`ns1`、`ns2` 及既有保留路径/handle 等）。
  - 自动冲突：与任意精确主机绑定的首 label 同名的子域可被精确绑定覆盖（优先于通配）；未被精确绑定的保留子域一律 404。
- **Cookie / 登录**：租户主机只读公开，不开放登录页；Cookie 默认 host-only。租户主机登录态只通过一次性 code 交接取得：已登录主机会话调用 `POST /api/auth/handoff`（目标为目标租户主机，`nextPath` 仅 `/` 或缺省）→ 租户主机页面 `POST /_handoff`（或 API `POST /api/auth/handoff/exchange`）原子单次消费（一次性 code、TTL 90s、`Set-Cookie` 无 `Domain`）→ 租户主机 host-only 会话；流程、CSP 与已知限制见 §8。
- **维护模式**：与既有公开空间主机一致，维护期间公开页/feed/robots/sitemap 返回 503 维护提示（无脚本）。

## 4. 规范地址、旧 handle 与兼容写法

- 存在通配/自定义域时：
  - `space_public_url` / canonical：`https://{handle}.<base>/`（自定义域优先为 `https://<custom-host>/`）；
  - 作者 feed 规范地址：`.../feed.xml`；RSS 频道 `link` 与 `atom:link rel="self"` 用租户地址，条目 `link/guid` 仍用主域名内容地址；
  - 站点地图 `/space/{handle}` 条目输出租户规范地址；主域名内容条目仍输出主域名地址；
  - 主域名上的 `GET/HEAD /space/{handle}`、`/space/{handle}/feed.xml` 直接 302 到租户规范入口；
  - 旧 handle 302：旧租户子域（如 `old.<base>`）与旧 `space` 主机上的旧 handle 都跳到当前 handle 的租户规范入口（含 feed 时保留 `/feed.xml`）；未知/停用 handle 仍 404。
- **`HIVEPOST_BASE_DOMAIN` 兼容模式**：展开时额外生成一条通配租户绑定 `*.base`（与既有绑定同 `sessionScope: shared-parent`），因此 `{handle}.<base>` 可用；精确的 `space.<base>` / `studio.<base>` 仍优先；主域名 `/space/{handle}` 直接跳到租户主机；保留字子域 404。
- 自定义域变更/删除影响对外入口与规范地址，控制台保存视为危险变更 `tenant-domain`，需 `confirmDangerous: true`；保存/恢复审计元信息新增 `handle` 字段键与 `dangerousKinds`，不落整表。

## 5. 控制台与审计

- 控制台「系统 → 路由与域名」沿用同一编辑器/预览器：
  - 只读视图与编辑草稿保留可选 `handle` 字段；编辑行新增「租户 handle」输入（留空 = 普通/通配绑定）；保存时非空才提交；
  - 解析预览直接走同一 `RoutingTable::resolve`：租户主机根路径显示改写 `/space/{handle}`，保留字子域显示 `reject 404 http.not-found`，语法非法主机显示 `reject 403 auth.host`；
  - 危险类型新增 `tenant-domain`（新增/变更/删除通配或自定义域映射）；
  - 审计 `routing.binding.update` / `routing.binding.delete` 仍只记数量、字段键（含 `handle`）、主域名、别名策略与 `dangerousKinds`。
- `HIVEPOST_BASE_DOMAIN` 生效时控制台只读（含新通配绑定），写接口仍 `409 routing.env-conflict`。

## 6. 测试与验收要点

- 单元测试（`routing.rs`）：通配/自定义域解析与优先级、租户只读 405/404、保留字/非法 handle、canonical 规范地址、旧 handle 跳转地址、危险变更 `tenant-domain`、非法配置矩阵（通配面/挂载/端口/最多一条、自定义 handle 格式/保留/重复/主机冲突/主域名冲突/保留子域）。
- 集成测试（`tests/tenant_hosts.rs`，真实 PostgreSQL 17 + 站点进程）：
  - routes.json 模式：租户根/feed/canonical/站点地图、只读与 404/405、旧 handle 302、控制台预览/新增删除自定义域危险确认与审计、自定义域主机行为与规范地址优先级、冲突校验；
  - base-domain 模式：`*.base` 租户子域、`space`/`studio` 精确优先、保留字 404、主域名 `/space/{handle}` 直跳租户主机。
- 既有 `tests/routes.rs`、`tests/subdomain.rs`、`tests/auth_handoff.rs` 与全量测试保持通过。
- 租户主机登录态（切片 ④）：`tests/tenant_handoff.rs` 覆盖租户目标签发/兑换/页面落地 `POST /_handoff`/登录入口与 CSP/只读边界/维护模式/审计（见 §8）。

## 7. 部署与运维要求（DNS / 证书 / 反代）

- 通配租户子域需要为 `*.domain` 配置通配 DNS（`A`/`AAAA`/`CNAME`）指向反向代理，并为通配证书准备 `*.domain` SAN（或按需使用 ACME DNS-01）。
- 自定义域需要独立 DNS 指向同一后端，并把主机名加入 TLS 证书/代理配置。
- 反向代理必须原样透传 `Host`（含端口，若绑定表带端口）与 `Origin`；全部主机走 HTTPS；设置 `HIVEPOST_COOKIE_SECURE=1`；不要记录请求体/查询串。
- 租户/自定义域主机只服务公开只读面；如在代理层额外做访问控制或缓存，保持 `Cache-Control`/`ETag` 语义（公开页 ETag/304，canonical 指向租户规范地址）。
- 安全清单新增项：通配 DNS/证书覆盖确认、保留子域不指向租户、自定义域归属与审计、维护模式检查。

## 8. 租户主机登录态（切片 ④：host-only + 一次性 code 页面闭环）

**目标**：租户访客在主域名登录后，把登录态以 host-only 会话落到目标租户主机，使租户 `GET /` 按 owner 视图渲染（本人可见 owner 链接）；不启用 `shared-parent`、不引入公共页脚本、不放宽公共页 CSP（`PUBLIC_PAGE_CSP` 保持无脚本/`form-action 'none'`）。

**流程（页面）**

1. 租户主机访客视图（有效租户主机且无会话）在公开页 blocks 末尾追加最小「登录」`links` 块：href 为站内相对路径 `/login?returnToTenant=<当前租户主机 authority>`（公开页 href 契约只允许以单个 `/` 开头的相对路径）；访问时租户主机 `302` 到主域名 `/login?returnToTenant=<同一 authority>`（保留查询串）。
2. 主域名 `/login` 外链脚本 `login.js` 读取 URL 参数 `returnToTenant`；在密码登录成功、`/api/auth/login/totp` 成功与已登录自动跳转路径上，若拿到 `csrfToken`：`POST /api/auth/handoff`（`X-Hivepost-CSRF`，`{"targetHost": returnToTenant}`）→ 只使用服务端返回的 `targetHost`（不信任 URL 参数拼主机，防 open redirect）动态创建隐藏表单 `action = location.protocol + "//" + targetHost + "/_handoff"`、`POST`、隐藏 input `name="code"` 提交整页导航（code 只走 POST body，不进 URL/查询串/Referrer）；失败时清理表单并回落原 `safeNextTarget(...)` 逻辑。
3. 租户主机 `POST /_handoff`（页面表单 `application/x-www-form-urlencoded`，`code` ≤ 256 字节，响应体 ≤ 4 KiB）：仅在有效租户主机受理（主域名/精确主机/保留字子域 `404`，租户主机非 `POST` `405`）；解析 `code` 后复用 `exchange_handoff`（`target_host` = 当前请求主机、`presented` = 现有会话 Cookie），成功 `303 See Other` 到 `/` + host-only `Set-Cookie`（永不带 `Domain`）+ `Cache-Control: no-store`；失败统一通用 `401` 错误页（`no-store`，文案不区分过期/已用/主机不符/伪造/空 code/停用账号/受限/TOTP 未完成，页面不回显 code）。审计仍为 `auth.handoff.exchange`（仅元信息）。

**签发与目标约束**（`POST /api/auth/handoff`）

- 目标可以是精确主机绑定、规范主域名或租户主机（租户通配 `{handle}.<base>[:端口]` 派生，或自定义域精确主机）；主机规范化（小写、端口）与 `resolve` 通配匹配口径一致，存入 `auth_handoff_codes.target_host` 的值与租户主机 `exchange` 收到的 `request_host_lower` 逐字节相等。
- 租户目标在路由纯函数判定之外额外做一次 DB 校验（`routing.rs` 不查库，由 `web.rs` 校验）：派生 handle 必须是合法非保留 label，且是某启用账号（`status='active'`）的**当前**公开 handle（`lower(COALESCE(public_handle, username))`）；旧 handle（`previous_handles`）不得作为目标。所有失败（不存在/保留字/旧 handle/停用/未绑定/当前主机/协议/路径/IP/非法输入）统一 `400 auth.handoff-target` 且文案不区分具体原因，审计 detail 仅既有元信息（`targetHost`、`reason`、`requestId` 等）。
- 租户目标 `nextPath` 只接受 `/` 或缺省（等价 `/`），拒绝 `/workspace`、`/console`、`/account`、`/studio` 等（`400 auth.handoff-next`）；精确主机/主域名目标维持 `allowed_login_next_paths` 白名单不变。租户主机 `exchange` 请求体带非根 `nextPath` 同样 `400 auth.handoff-next`。

**兑换语义（与切片 ② 一致并加强）**

- 原子单次消费、并发双花至多一次成功；`Set-Cookie` host-only（无 `Domain`）、`Cache-Control: no-store`；过期/已用/主机不符/伪造/空 code 统一 `401 auth.handoff-invalid`；停用账号拒绝、强制改密/受限会话语义保持。
- TOTP 账号必须已在原主机完成 MFA；若账号仍存在未消费且未过期的登录挑战（`login_challenges`，即 TOTP pending），兑换同样拒绝（消费 code，审计 `reason=totp-pending`）。

**登录页 CSP**

- `/login` 保持严格 `DEFAULT_CSP`（无内联脚本/内联样式/第三方资源）；仅当绑定表存在租户主机时，在 `form-action 'self'` 后追加绑定表中的租户主机来源（通配 `*.base` 与自定义域精确主机，`scheme` 随 `HIVEPOST_COOKIE_SECURE`），以允许跨源表单提交 `POST /_handoff`。无租户绑定时 CSP 与默认完全一致；`PUBLIC_PAGE_CSP` 不做任何修改。

**仍只读与维护模式**

- 租户主机仍只读：`/api/auth/me` 等 `/api/*` 保持 `404`（`Surface::Space::owns_api` 不放宽），其它写请求 `405`；仅显式新增 `POST /_handoff` 一条页面路径与既有两条 handoff API POST。
- 维护模式开启时租户主机主页与 `POST /_handoff` 仍返回 `503` 维护页；保留字/非法 handle 子域仍 `404`。

**已知限制**

- 租户主机 owner 视图的「进入工作区 / 创作台 / 账户设置」链接指向主域名路径，点击后由租户主机 `302` 回主域名；由于 host-only 且主域名没有该租户主机的会话（除非用户在主域名另有会话），可能落到登录页。本切片不做反向交接（主域名 → 租户的自动再交接）、不启用 `shared-parent`、不在租户主机开放业务接口。
- 登录页与租户落地页均为整页导航；租户页无脚本，登录入口是相对链接经 302 到主域名登录页。

**测试**

- `tests/tenant_handoff.rs`（真实 PostgreSQL 17 + 站点进程）：租户目标签发（端口/大小写规范化、当前 handle 校验、旧 handle/停用/保留字/未绑定/非法输入统一文案）、租户目标 `nextPath` 规则与精确主机白名单、租户主机 API 兑换与失败矩阵（过期/已用/主机不符/伪造/空/停用/受限/TOTP pending）、并发双花仅一次、`POST /_handoff`（303 + host-only Cookie + no-store；失败通用 401 不回显 code；主域名 404；GET 405）、访客登录入口与主域名登录页模板/CSP 断言、`/api/auth/me` 404 与其它写 405、维护模式 503、审计仅元信息；`routing.rs` / `web.rs` / `public_site.rs` 单测补充目标/落地路由/CSP/表单解析；`node --check` 校验 `login.js`/`i18n.js`。

## 9. 租户自定义域自助申请（v1：申请单 + DNS TXT 验证 + 管理员审批）

**目标**：成员可自助提交自定义域申请（受配额与 host 校验约束），通过 DNS TXT 证明域名所有权，再由实例管理员审批后由管理员侧写入 `config/routes.json` 的精确租户绑定 `{ id: "tenant-domain-<requestId>", host, pathPrefix: "/", surface: "space", canonical: true, handle }`，热加载后按既有租户只读空间主机语义生效。接口与错误码见 [api.md](api.md) §3.9。

**流程**

1. **申请**（成员，`/api/account/domain-requests`）：提交 `{ host }`；服务端规范化并校验纯主机名（小写、无协议/路径/端口/通配/IP/单 label，且不等于/不位于规范主域名之下、不等于任何现有精确主机绑定）；要求账号当前公开 handle 是合法非保留租户 label；每账号最多 5 条活跃（`pending/verified/approved`）申请、同一 host 活跃申请唯一；创建成功后生成随机 token，**明文只在本次 `201` 响应 `dnsRecord.value` 回显一次**，数据库仅存 `token_hash = sha256(token)`；列表/验证/审批/拒绝响应与审计均不回显 token 或哈希。
2. **DNS TXT 验证**（成员，`POST .../{id}/verify`）：真实 DNS 查询 `_hivepost.<host>` 的 TXT 记录（5 秒超时、至少重试 1 次；多段字符字符串拼接、去空白与首尾引号；对候选值计算 SHA-256 与库中 `token_hash` 常量时间比较）；命中置 `verified` + `verified_at`，未命中/无记录/解析失败/超时一律 `409 tenant-domain.verify-pending`（不泄露记录值，fail-closed）；`verified` 重复调用幂等返回；每账号每 60 秒最多 10 次（超出 `429 tenant-domain.rate-limit`）。默认使用系统 DNS 解析器，自托管内网 DNS 可用 `HIVEPOST_DNS_RESOLVER=<ip:port>` 覆盖（仅 UDP，仍然解析不到即未通过）。
3. **管理员审批**（实例管理员，`/api/console/routing/domain-requests/{id}/approve`）：仅 `verified` 可批准（`pending` → `409 tenant-domain.not-verified`）；前置校验 fail-closed：路由来源必须为 `routes-file`（`HIVEPOST_BASE_DOMAIN` 生效 `409 routing.env-conflict`；未落盘内置默认 `409 routing.not-configured`）、当前表有确定 `primaryHost`（否则 `409 routing.primary-required`）、申请人账号仍启用且当前公开 handle 仍为合法租户 label（否则 `409 tenant-domain.handle-invalid`，使用当前 handle 生成绑定）、host 不与现有绑定/主域名/通配 base 冲突且整表通过 `RoutingTable::from_json`（否则 `409 tenant-domain.host-conflict`，不写盘、状态不变）。批准在事务内以 `FOR UPDATE` 锁定申请行（并发审批只成功一次），复用路由控制台共享写盘入口（`write_routing_table`：原子写 + Unix `0600` + 热加载）追加精确绑定，再置 `approved`；审计 `tenant.domain.approve` 并复用 `routing.binding.update` 元信息（`via: "tenant-domain-approval"`）。
4. **热生效**：新主机立刻按既有租户主机语义工作（`GET /` → `/space/{handle}`、`/feed.xml`、canonical/RSS/站点地图指向该自定义域、写 `405`、`/api/*` `404` 仅保留既有 handoff 最小路径、主域名 `/space/{handle}` 302 到自定义域），不新增任何解析特例。
5. **拒绝/取消**：管理员可拒绝 `pending`/`verified` 申请并记录可选原因（≤ 500 字，去控制字符）；成员可删除自己 `pending`/`verified` 申请释放 host；`approved`/`rejected` 终态不可取消/拒绝，拒绝后同 host 可重新申请。

**明确不做（v1）**

- 验证通过不自动生效（必须管理员批准后才写路由）；不按需 ACME/自动签发证书；不开放租户自助直写 `routes.json`；不做租户子子域（`*.shop.example.com`）；不接受 IP 字面量/带端口域名；不做反向登录交接。

**「验证即生效」留待后续的条件**

- 需要配套的能力：按需 TLS/ACME 签发与续期、单域/账号配额与滥用防护、悬空域（账号停用/handle 变更）自动回收与冷却期、域名争议与人工复核流；这些落地前维持「管理员审批后才写入 `routes.json`」。

**已知限制**

- 已批准并写入 `routes.json` 的绑定不会随 handle 改名或账号停用自动回收或改写 `handle`；需要撤销/更换时由管理员在控制台「系统 → 路由与域名」删除或替换该绑定（删除/更换租户绑定会触发危险变更二次确认）。
- 审批前需运维自行把该域名 DNS（`A`/`AAAA`/`CNAME`）指向反代并准备 TLS 证书；DNS 验证使用 TXT `_hivepost.<host>`；审批不校验 A/AAAA 记录是否存在。
- 测试：`tests/tenant_domains.rs`（真实 PG 17 + 站点进程 + 本地 UDP 假 DNS 应答器）覆盖迁移 16→17、成员鉴权/CSRF、创建与哈希存储、host 校验矩阵、handle 要求、配额/冲突、DNS 匹配/错值/无记录/畸形应答/超时/重复幂等/限流、审批写盘与热加载、前置条件（env/内置默认/无 primaryHost/handle 失效/停用/等待期冲突）、拒绝/取消、并发审批仅一次与审计元信息。
