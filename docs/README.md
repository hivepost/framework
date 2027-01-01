# HivePost 文档索引

本目录是 HivePost 开源仓（内核 + 宿主壳 + 主题/插件/应用 + 平台底座）的专题文档。
根目录 [README.md](../README.md) 是项目门面与功能总览（中英双语）；本目录按读者角色拆分可查阅的参考手册。

## 文档地图

| 文档 | 读者 | 内容 |
|---|---|---|
| [../README.md](../README.md) | 所有人 | 项目定位、包结构、快速开始、功能总览（中英） |
| [deployment.md](deployment.md) | 部署者 / 运维 | 运行形态、安装向导、进程守护、反向代理与 HTTPS、定时任务、备份恢复、升级回滚、监控与安全清单 |
| [configuration.md](configuration.md) | 部署者 / 开发 | 站点目录布局、`config/hivepost.json` 字段、启动参数、环境变量全表、`data/` 运行时文件、平台 schema 与日志 |
| [extensions.md](extensions.md) | 扩展作者 | 主题 / 插件 / 应用清单契约、能力与权限、动作、公开只读页、事件、自定义块、签名与发布者信任、生命周期 |
| [api.md](api.md) | 集成方 / 前端 / 扩展作者 | 页面路由、认证与 CSRF 约定、错误响应格式、HTTP API 分组总览、MCP 与指标端点 |
| [tenant-hosts.md](tenant-hosts.md) | 部署者 / 贡献者 | 租户子域 `{handle}.<base>` / 通配主机 `*.domain` / 自定义域 `handle` 的数据模型、解析优先级、只读安全边界、规范地址与 DNS/证书要求 |
| [architecture-baseline.md](architecture-baseline.md) | 贡献者 / 架构 | 参考系（WordPress / Halo）、三数据平面与两套身份、14 项架构契约与现状、升级系统、完成判据、不做清单、代码位置速查 |
| [journal.md](journal.md) | 贡献者 | 切片进度账（按时间倒序，最新在最上方） |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | 贡献者 | 提交规范、DCO 签收、本地门禁命令 |
| [../SECURITY.md](../SECURITY.md) | 所有人 | 漏洞报告渠道与披露约定 |
| [../CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) | 所有人 | 社区行为准则 |
| [../TRADEMARK.md](../TRADEMARK.md) | 所有人 | 商标使用边界（代码是 Apache-2.0，商标不随代码授权） |

## 按角色的阅读路径

- **只想跑起来**：`README.md` 的 Quick start → [deployment.md](deployment.md) 的「首次部署」与「备份与恢复」。
- **要把站点放上公网**：[deployment.md](deployment.md) 的「反向代理、HTTPS 与安全清单」→ [configuration.md](configuration.md) 的环境变量。
- **要写插件 / 主题 / 应用**：[extensions.md](extensions.md) → [api.md](api.md) → `packages/core/plugins/*` 与 `packages/server/site-template/` 的示例包。
- **要对接 Agent / MCP / Webhook**：[api.md](api.md) → [architecture-baseline.md](architecture-baseline.md) §3 与 §8 的代码位置。
- **要改内核或宿主**：[architecture-baseline.md](architecture-baseline.md) 全文 → `AGENTS.md` 的模块边界 → [journal.md](journal.md) 了解近期切片。
- **要配置多主机 / 租户子域 / 自定义域**：[configuration.md](configuration.md) §2.1 → [tenant-hosts.md](tenant-hosts.md) → [api.md](api.md) §2.1。

## 文档维护约定

1. **每个切片完成后**在 [journal.md](journal.md) 最上方追加一条（做了什么 / 验证 / 提交 / 下一步，4–5 行），不往其他仓库写进度记录。
2. **长期契约变更**（模块边界、数据平面、扩展契约、升级流程）同步更新 [architecture-baseline.md](architecture-baseline.md)，并更新对应专题文档。
3. **用户可见行为变更**同步更新根目录 [README.md](../README.md) 的中英两半，以及本目录对应专题文档。
4. **示例与限制以代码为准**：本文档里的字段名、上限、错误码来自 `packages/` 源码；如果文档与代码不一致，先修文档，必要时在 journal 记一条。
5. 本仓文档保持**无产品域私有信息**：不出现具体产品名、客户名、真实密钥或内部账号口令；演示与测试用占位值。
