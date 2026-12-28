# hivepost-core

HivePost 内核：事件日志、清单、套件（bundle）、布局、WASM/JS 插件运行时、任务、能力面与动作门、保险柜、备份与同步扩展点、发布者与发布验签、状态生命周期。

产品域能力不写进内核，而是由宿主通过 `AppRunExtension`、`BackupDomain`、`StateAudit`、`IdentitySigner` 等注入；未注入时保持 fail-closed（`domain.service-unavailable`）。

## 目录

- `src/`：内核源码。
- `tests/`：集成测试与 golden 夹具（`tests/golden`）。
- `plugins/`：官方示例插件（`notes`、`fact-log`、`layout-editor`、`user-admin`、`s0-agent`、`s0-panel`、`agent-workbench`）。
- `fixtures/`：测试夹具（工作区 v1 golden、种子发布者密钥与注册表）。
- `workbench/`：通用控制台静态资源（`index.html` / `app.js` / `style.css` / `panel-sdk.js`）。
- `wit/`、`wasm/verifier/`：WASM 引擎插件 ABI 与示例校验引擎。
- `app-src/`：示例应用源码（TypeScript 入门口）。

## 种子资产签名

`plugins/*` 带 `listing.json` 与 `publisher.sig.json`。改动种子后需用种子发布者私钥重签（`fixtures/seed-publisher-hivepost.json`，仅开发/测试用，严禁用于正式发布）。

## 测试

```bash
cargo test -p hivepost-core -j 1
```
