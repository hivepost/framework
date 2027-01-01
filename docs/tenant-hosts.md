# 租户子域与自定义域（`{handle}.<base>` / `*.domain` / `handle` 绑定）

> 状态：切片 ③ 设计备忘与实现约定（2027-01-02）。面向后续维护者：解释“为什么这样定”，
> 字段与接口细节见 [configuration.md](configuration.md) §2.1 与 [api.md](api.md) §2.1。
> 本仓保持无产品域私有信息：示例只用占位域名。

## 1. 目标与非目标

**目标**

- 同一张路由绑定表（`config/routes.json`，或兼容写法 `HIVEPOST_BASE_DOMAIN`）支持：
  - 通配租户主机 `*.domain[:port]`：`{handle}.<domain>` 映射到该公开 handle 的**只读公开空间**（`space` 面）；
  - 自定义域：精确主机 + `handle` 字段，把该域名只绑定到某个公开 handle 的只读公开空间。
- 精确主机绑定（含既有 `space`/`studio`/`admin`/`www` 等）永远优先于通配绑定；`*` 主机只在无精确/通配匹配时兜底。
- 默认 host-only Cookie；租户主机只读、不开放登录页；跨主机登录仍走切片 ② 的一次性 code 交接。
- canonical / RSS / 站点地图 / 旧 handle 跳转统一输出租户规范入口。

**非目标**

- 不做租户自助绑定自定义域（当前只由实例管理员通过 `config/routes.json` 或控制台「系统 → 路由与域名」维护）。
- 不新增独立 `domains.json`：避免两个数据源冲突、热加载不同步与优先级二义性。
- 租户主机不接受写请求、不开放控制台/创作台/工作区/Agent 接口，不做租户自定义前端。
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
- **Cookie / 登录**：租户主机只读公开，不开放登录页；Cookie 默认 host-only。若未来需要在租户主机使用登录态，只能通过切片 ② 的 `POST /api/auth/handoff` + `POST /api/auth/handoff/exchange`（一次性 code、TTL 90s、Set-Cookie 无 `Domain`）。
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

## 7. 部署与运维要求（DNS / 证书 / 反代）

- 通配租户子域需要为 `*.domain` 配置通配 DNS（`A`/`AAAA`/`CNAME`）指向反向代理，并为通配证书准备 `*.domain` SAN（或按需使用 ACME DNS-01）。
- 自定义域需要独立 DNS 指向同一后端，并把主机名加入 TLS 证书/代理配置。
- 反向代理必须原样透传 `Host`（含端口，若绑定表带端口）与 `Origin`；全部主机走 HTTPS；设置 `HIVEPOST_COOKIE_SECURE=1`；不要记录请求体/查询串。
- 租户/自定义域主机只服务公开只读面；如在代理层额外做访问控制或缓存，保持 `Cache-Control`/`ETag` 语义（公开页 ETag/304，canonical 指向租户规范地址）。
- 安全清单新增项：通配 DNS/证书覆盖确认、保留子域不指向租户、自定义域归属与审计、维护模式检查。
