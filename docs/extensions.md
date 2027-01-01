# 扩展开发指南（主题 / 插件 / 应用）

HivePost 坚持「小内核 + 壳 + 包」：业务能力与外观通过主题（theme）、插件（plugin）、应用（app）三种包加入，而不是写进内核或宿主。
本文档覆盖三类包的清单契约、能力与权限模型、扩展点（动作 / 公开只读页 / 事件 / 自定义块 / 后台任务）、签名与发布者信任、生命周期与本地调试。
字段校验的权威实现在 `packages/core/src/manifest.rs`、`packages/host/src/theme.rs`、`packages/host/src/app_manifest.rs`、`packages/host/src/blocks.rs`。

## 1. 三类包速览

| 包 | 入口文件 | 位置（示例） | 提供什么 |
|---|---|---|---|
| **主题** | `theme.json` | `packages/server/site-template/themes/hivepost-sample/`、内置 `workbench/themes/` | 布局树（`layout`）、公开页外壳（`publicLayout`）、可调设置（`settings`）、样式 token（`tokens`） |
| **插件** | `plugin.json` | `packages/core/plugins/*`（`notes`、`public-notice`、`fact-log`、`user-admin`、`agent-workbench` 等） | 能力（JS/WASM 入口）、权限声明、控制台槽位、能力动作、公开只读页、事件订阅/发布、自定义块、后台任务 |
| **应用** | `app.json` | `packages/server/site-template/apps/hivepost-sample/`、`packages/host/apps/*` | 组合主题、场景（bundle）、插件与打开载荷（`open { plugin, payload }`） |

> 另有平台级应用（`packages/server/src/platform/apps/`，`/api/platform/admin/apps*` 管理，带签名应用包与破坏性迁移门控），属于服务端平台底座而非静态宿主清单，这里不展开。

## 2. 插件清单（`plugin.json`）

示例（`packages/core/plugins/public-notice/plugin.json`，带一个只读动作与公开页）：

```json
{
  "schema": 1,
  "id": "public-notice",
  "name": "官方公开页样例 · 站点公告",
  "version": "0.1.0",
  "runs": "local",
  "hostVersion": ">=0.3.0",
  "needs": { "js-runtime": "required", "public-entry": "required" },
  "data": { "where": "local-vault", "operator": null },
  "permissions": [
    { "id": "read-local", "why": "公开页只读动作只返回站点公告的结构化内容。" },
    { "id": "network", "why": "声明公开只读页会把 /p/notice 暴露给访客，需管理员明确授予。" }
  ],
  "requires": [],
  "keeps": ["public-notice"],
  "main": "app/index.js",
  "actions": [{
    "id": "render-notice",
    "title": "生成站点公告公开页",
    "purpose": "返回 /p/notice 公开只读页的结构化页面文档",
    "permission": "read-local",
    "input": { "type": "object", "additionalProperties": false,
      "properties": { "path": { "type": "string", "minLength": 1, "maxLength": 128 } } },
    "output": { "type": "object" },
    "sideEffect": "read",
    "confirm": false,
    "binding": { "entry": "app" }
  }],
  "publicPages": [{ "path": "/p/notice", "title": "站点公告", "action": "render-notice" }]
}
```

### 2.1 基础字段

| 字段 | 说明 |
|---|---|
| `schema` | 固定 `1` |
| `id` | 1–64 字符，小写字母/数字/连字符，不能以连字符开头或结尾；全局唯一（同时是插件命名空间） |
| `name` / `version` | 展示名；版本形如 `x.y` 或 `x.y.z` |
| `runs` | `local`（本机插件）或 `remote-entry`（远程入口；配合 `remoteEndpoint`，界面必须展示联网地址） |
| `hostVersion` | 兼容的宿主版本范围（如 `>=0.3.0`） |
| `needs` | 能力声明表：`能力词 -> required / optional`（词表见 `KNOWN_NEEDS`，含 `js-runtime`、`wasm-engine`、`network`、`public-entry`、`crypto-sha256`、`cloud-recovery`、`always-online`、`background-jobs` 等）。宿主实际是否提供由 `HostProfile` 决定 |
| `data` | 数据位置声明（如 `where: "local-vault"`）；决定备份/导出行为 |
| `permissions` | 权限声明数组 `{ id, why }`；`id` 取自 `PERMISSION_SCOPES`：`read-local`、`write-local-file`、`write-public-ledger`、`export-external`、`network`、`device-hardware`。`why` 是给管理员看的授权理由 |
| `requires` | 依赖的其他插件/能力（声明与校验用，不代替授权） |
| `keeps` | 卸载/升级时保留的数据命名空间 |
| `main` | 本机 JS 应用入口（受限 QuickJS 运行时） |
| `engine` | WASM 引擎入口（Wasmtime） |
| `panel` | 插件包内 UI 面板入口（相对路径） |
| `provides` / `console` / `consoleApis` | 控制台槽位：声明 `provides: ["console-section"]` + `console: { slot, title }`，并用 `consoleApis` 白名单声明面板经宿主桥可调用的只读接口（如 `facts.read`）。面板以沙箱 iframe（`sandbox="allow-scripts"`）加载 |

### 2.2 能力动作 `actions[]`

动作是插件对外（控制台试运行、Agent 工具目录、MCP、公开只读页、事件处理）暴露的机器可读契约：

| 字段 | 说明 |
|---|---|
| `id` | 小写字母/数字/连字符，1–48 字符，首尾不能是连字符 |
| `title` / `purpose` | 展示标题（≤60 字符）/ 用途（≤200 字符） |
| `permission` | 可选；必须已在 `permissions` 中声明，执行前仍需管理员授予 |
| `input` / `output` | JSON Schema（`input` 必须 `type: object`；两者序列化 ≤16 KiB） |
| `sideEffect` | `read` / `local-write` / `external` / `payment` |
| `confirm` | 有副作用（非 `read`）的动作**必须** `confirm: true` |
| `binding` | 目前只支持 `{ "entry": "app" }`：要求 `runs = local` 且声明了 `main`；宿主把 `{"action":"<id>","input":<校验后的输入>}` 序列化后交给 JS `run(input)`，返回值即动作输出 |

**执行闸门**：任何非只读/需确认动作经统一能力面（`/api/console/capabilities`、MCP `tools/call`、Agent 工具调用）先登记待确认调用，由人工批准后才执行，并写 `capability.*` 审计（不记输入输出正文）；公开只读页只允许 `sideEffect: read`、`confirm: false`、`binding.entry: "app"` 的动作。 Agent 的成员侧对话只会看到成员安全子集（宿主只读 `host__context-search` + 已启用插件的只读动作），具体见 [api.md](api.md) 与 README。

### 2.3 公开只读页 `publicPages[]`

- 每插件最多 8 项；`path` 必须在 `/p/` 命名空间下（小写字母/数字/连字符/下划线分段，≤128 字符）；`title` ≤60 字符；`action` 必须指向同清单里可执行的只读动作。
- 声明公开页必须同时声明 `needs.public-entry`（按映射同时声明 `network` 权限），且必须是声明 `main` 与 `needs.js-runtime` 的本机插件。
- 宿主提供无需登录的 `GET /p/<路径>`：匹配路由 → 校验插件启用/宿主能力/发布者策略/所需权限（`network` + `read-local` + 动作权限）→ 调用只读动作 → 动作返回结构化页面文档（`title`、可选 `description`、最多 50 个区块），由当前主题的 `publicLayout` 统一渲染。未声明、未启用、策略阻断或未授权一律主题化 404（不跳登录）；维护模式 503。停用/卸载/撤销 `network` 后立即 404。

### 2.4 事件 `events[]` 与 `publishEvents[]`

- **订阅** `events[]`（每插件 ≤16 项）：`{ id, event, action, title, purpose }`。`event` 只能是宿主事件白名单 `HOST_EVENT_KINDS` 中的 kind（任务、定时备份、升级/回滚、扩展更新、Agent 运行生命周期、插件自定义事件），`action` 必须是只读、免确认、app 绑定动作。事件总线发布匹配事件时调用该动作并记录投递结果。
- **发布** `publishEvents[]`（每插件 ≤16 项）：`{ id, title, purpose, permission? }`。完整事件 kind 固定为 `plugin.<插件 id>.<事件 id>`，只能由本插件动作经宿主注入点（JS `host.publishEvent`）发布，额外权限若声明必须已授予并始终要求 `read-local`。控制台「系统 → 事件」可查看插件事件目录、发布与最近事件。

### 2.5 自定义块 `blocks[]`

统一块契约允许插件在公开页/正文中使用自己的语义块：

- 每插件最多 8 块；`id` 小写字母/数字/连字符（≤32，不能连续/首尾连字符）；`title` 1–60、`purpose` 1–200；`fields[]` 1–8 个纯文本字段：`name`（首字符为小写字母，其余小写字母/数字/下划线，≤32 字符）、`label`、`required`、`maxChars`（1–2000）、`multiline`。
- 完整类型 key 为 `plugin/<插件 id>/<块 id>`（≤128 字符）。只允许正文/页面文档上下文，不允许子节点，`schemaVersion: 1`。
- 宿主用**固定安全模板**渲染并转义全部字段文本（`<section class="hp-plugin-block" data-block="...">`），不执行插件代码、不输出原始 HTML。插件停用/卸载后，已落库的插件块安全降级为转义纯文本或跳过。
- 作者也可以在正文里用轻量指令书写：`:::plugin/<插件 id>/<块 id>` 起止、`name: value` 字段行（未知块/非法字段/缺必填/未闭合在写入时返回 `400 content.body`）。

### 2.6 后台任务 `backgroundJobs[]` 与其他

- `backgroundJobs[]`：声明式后台任务（每项有公开上限、用户可见可暂停/撤销；仅 `runs = local` 且声明 `needs.background-jobs` 可声明）。宿主通过 `/api/jobs*` 提供查询、授予、暂停、恢复、撤销。
- 控制台只读写桥：内置示例 `user-admin` 通过 `provides: ["console-section"]` 在控制台提供「用户管理」视图，写动作 `users.manage` 走宿主确认对话框与平台审计。

## 3. 主题清单（`theme.json`）

示例见 `packages/server/site-template/themes/hivepost-sample/theme.json`。核心字段（`ThemeManifest`）：

| 字段 | 说明 |
|---|---|
| `schema` / `id` / `name` / `version` / `description` | 清单头；`id` 与目录名一致 |
| `form` | 形态（如 `desktop`） |
| `default` | 是否默认主题 |
| `layout` | 壳布局树（`schema: 1`，根为 `root`，节点类型 `stack` / `heading` / `text` / `page` / `plugin-run` 等；占位符 `{{site.name}}`、`{{theme.name}}`、`{{page.title}}`、`{{settings.<key>}}`）。`stack` 只允许布局节点（1–16 子节点、嵌套深度 ≤6），语义块不能放进 stack |
| `publicLayout` | 可选：公开只读页/公开站点的外壳模板（纯数据树），缺省用宿主内置默认外壳 |
| `settings[]` | 可调设置：`{ key, label, kind, default, options[], help? }`，用户在控制台「外观」保存覆盖值 |
| `tokens` | 样式 token 覆盖表 |

- 主题根：内置通用主题 + 应用目录自带 `themes/` + `HIVEPOST_THEMES_DIR`（每子目录一个 `<id>/theme.json`）。
- 用户选择与设置覆盖持久化到 `<data-dir>/themes/state.json`；控制台「外观」支持服务端生成无脚本 SVG 缩略图（`GET /api/themes/{id}/screenshot`）与候选主题预览（`GET /api/themes/{id}/preview`，不切换当前主题）。
- 公开内容页与统一块契约：正文与页面文档共用 `packages/host/src/blocks.rs` 的注册表/校验/迁移/渲染路径，全部文本 HTML 转义并配严格 CSP。

## 4. 应用清单（`app.json`）

| 字段 | 说明 |
|---|---|
| `schema`（1）/ `id`（≤64，小写字母/数字/连字符）/ `name` / `version` / `description` | 清单头 |
| `icon` | 可选短标记（≤4 字符） |
| `theme` | 默认主题 id（新数据目录首屏；应用启用时切到它） |
| `scene` | 可选场景（bundle）id：应用一键启用时走该场景的知情同意单 |
| `plugins[]` | 应用组合的插件 id 列表（声明与校验用，不代替权限同意） |
| `open` | 可选打开载荷 `{ plugin, payload }`，壳据此预填目标插件运行输入 |

- 应用目录（`<app-dir>`）可含 `app.json`、`themes/`、`plugins/`、`bundles/`；根来自 `packages/host/apps/*`、`HIVEPOST_APPS_DIR`（多个根）、`HIVEPOST_APP_DIR`（单应用目录）。
- 应用清单只认识形状，不签名、不安装、不自动授权：签名/安装/权限同意由插件与场景的既有机制负责。

## 5. 签名、信任根与发布者注册表

- **发布者签名**：插件包带 `listing.json` 与 `publisher.sig.json`（Ed25519，发布者密钥 SPKI base64url）；应用包为签名应用包。宿主按**发布者注册表**（`HIVEPOST_PUBLISHER_REGISTRY` / `--publisher-registry`）判定来源（官方内置 / 市场 / 侧载 / 自建）、验签结果、下架（delist）、安全公告（advisory）、密钥轮换与撤销。
- 注册表可离线提供（`HIVEPOST_REGISTRY_ENVELOPE`）或从远端定期同步（`HIVEPOST_REGISTRY_SYNC_URL` + `HIVEPOST_REGISTRY_SYNC_INTERVAL_MS`）。
- 更新清单验签：`update-manifest` v1 与 `extension-update-manifest` v1 共用官方更新公钥 `HIVEPOST_UPDATE_PUBLIC_KEY`（Ed25519，SPKI base64url，可逗号分隔多把）；签名对象是去掉 `signature` 后的 JCS 规范化 JSON；错签名/缺签名/降级/超范围一律 fail-closed。
- 种子插件（`packages/core/plugins/*`）带签名夹具；改动种子后需用开发用种子私钥重签（仅开发/测试，严禁用于正式发布）。

## 6. 生命周期与本地调试

1. **安装（install）**：校验清单、版本、签名与发布者策略、`requires` 与哈希。
2. **启用（enable）**：检查宿主能力（`needs` / `HostProfile`）与兼容版本；启用不等于授权。
3. **授权（grant / deny / revoke）**：逐项权限经管理员授予，默认不预选任何权限；安装档位可带推荐档位，但写动作始终需要确认。
4. **运行 / 订阅**：JS 动作在受限 QuickJS 沙箱中执行，WASM 引擎由 Wasmtime 执行；每次动作执行先过能力面确认与审计。
5. **更新（update）**：内核 `stage_update_from_path` + `confirm_update`；新增权限或信任重置需要二次确认；`keeps` 数据保留；更新后需显式重新启用。
6. **停用 / 卸载**：撤销所有启用/授权，`keeps` 数据保留供重装；公开页与插件块 fail-closed 降级。

本地调试入口：

```bash
cargo run -p xtask -- verify-template         # 校验示例配置/主题/应用/内置插件清单
cargo test -p hivepost-core -j 1              # 内核清单/插件契约单测
cargo test -p hivepost-host -j 1              # 主题/块/公开页渲染
# 控制台 → 扩展 / 管理 → 工具 / 系统 → 事件，可实机走安装、授权、试运行与事件发布
```

## 7. 模块边界（贡献扩展前先读）

- `packages/{core,host,server}/src`、`packages/host/workbench` 与 `packages/workspace-core/src` **保持零产品域词与产品名**（包括环境变量、schema、备份格式字面量）。
- 产品接入只走扩展点：`hivepost_server::ext::ServerProduct`（品牌/内核扩展/备份域/单用户路由/工作区路由/上下文运行器/一方应用）、`hivepost_host::api::register_capability_resolver`、`register_default_builtin_theme`、`HIVEPOST_*` 环境变量。
- 模块边界：宿主通过 trait 注入扩展（`AppRunExtension`、`BackupDomain`、`StateAudit`、`IdentitySigner`）；未注入时保持 fail-closed（`domain.service-unavailable`）。
- 插件能力词、权限范围、动作副作用枚举等契约变更，必须同时更新 `docs/architecture-baseline.md`、本文件与相关测试。
