HivePost Server 发行包
======================

这是一个「解压即用」的 HivePost 服务器站点：程序、内置资产与示例都在这个目录里，
站点数据也在同一个目录（WordPress 式站点目录）。

目录说明
--------
  hivepost-server        服务器主程序（Windows 下为 hivepost-server.exe）
  hivepost-server-ops    运维程序（整实例备份 / 校验 / 恢复 / 插件运维）
  VERSION                本次发行包的版本与平台信息（每次升级被覆盖）
  README.txt             本说明（每次升级被覆盖）
  config/
    hivepost.example.json  示例站点配置（字段说明见下；不会被自动加载）
    hivepost.json          安装向导完成后生成的站点配置（升级不会覆盖）
  plugins/               内置官方插件（随发行包覆盖更新）；你自己放的插件目录保留
  themes/                站点主题目录，含示例主题 hivepost-sample/（你新增的主题保留）
  apps/                  站点应用目录，含示例应用 hivepost-sample/（你新增的应用保留）
  data/                  站点数据（内核状态、插件安装文件、密钥等；升级不会覆盖）
  backups/               备份导出目录
  logs/                  日志目录

首次使用
--------
  1. 准备一个空的 PostgreSQL 数据库与一个非超级用户角色（应用库禁止使用超级用户）。
  2. 在本目录运行：
       Linux/macOS:  ./hivepost-server
       Windows:      hivepost-server.exe
     程序会自动把自身所在目录当作站点根（等价于 --site-dir .），默认监听
     127.0.0.1:4318。
  3. 浏览器打开 http://127.0.0.1:4318/ ，按安装向导填写：
       数据库连接串 → 测试连接 → 站点名称 → 用户名 → 电子邮箱 → 密码 → 确认密码
     安装完成后写入 config/hivepost.json，并立即切到已安装站点（无需重启）。
  4. 只有一个登录页 /login：实例管理员登录后进入 /console（站点控制台：总览、内容、媒体、
     外观、扩展、设置、健康、任务、事件、审计、集成、更新；「设置 → 使用模式」可在个人/
     团队/空白三档间切换，带界面预览卡片）；普通成员登录后进入自己的公开个人空间
     /space/{handle}，再进入 /workspace（工作区与 Agent 工作台）、/studio（创作台）或
     /account（账户设置与公开资料）。`/` 是公开站点首页；旧 /admin 与 /app 已移除（404）。

  也可以先复制一份配置再启动（不走安装向导的另一种方式）：
     cp config/hivepost.example.json config/hivepost.json
  然后修改其中的 databaseUrl（必须是 postgres:// 或 postgresql:// 且带 sslmode=disable）、
  listen（host:port）、siteName。注意：数据库必须是空库或由本程序初始化过的库，
  首次登录仍需按提示初始化首个实例管理员。

配置字段（config/hivepost.json）
--------------------------------
  schema        固定 1
  listen        监听地址 host:port（命令行显式 --host/--port 优先）
  databaseUrl   PostgreSQL 连接串，例如
                postgres://hivepost:CHANGE_ME@127.0.0.1:5432/hivepost?sslmode=disable
  siteName      站点名称（1–80 字符）

常用启动参数
------------
  --site-dir <dir>   显式指定站点目录（缺省：当前 exe 所在目录，若其含 config/ 与 plugins/）
  --host / --port    覆盖监听地址（缺省使用 config/hivepost.json 的 listen）
  HIVEPOST_SETUP_TOKEN  非回环地址部署的首次安装/初始化一次性令牌
  HIVEPOST_SITE_ROOT    等价于 --site-dir
  HIVEPOST_ALLOWED_HOSTS  公网域名部署时追加允许的 Host 头（逗号分隔，小写，如 example.com）
  HIVEPOST_COOKIE_SECURE  强制会话 Cookie 附加 Secure（非回环监听时自动附加）
  HIVEPOST_LOG_LEVEL     日志级别（error/warn/info/debug，默认 info）
  HIVEPOST_UPDATE_PUBLIC_KEY / HIVEPOST_UPDATE_FEED_URL  更新验签公钥与官方更新源（控制台更新页使用）
  完整环境变量、部署、备份恢复、升级回滚与安全清单见仓库 docs/ 目录
  （deployment.md / configuration.md / extensions.md / api.md / architecture-baseline.md）。

覆盖升级（自动迁移）
--------------------
  1. 备份站点目录里的 config/hivepost.json、data/、backups/ 以及数据库。
  2. 停掉正在运行的 hivepost-server。
  3. 把新版本 zip 解压并覆盖到本目录（覆盖 hivepost-server*、VERSION、README.txt、
     config/hivepost.example.json、plugins/、themes/hivepost-sample/、apps/hivepost-sample/）。
     config/hivepost.json、data/、backups/、logs/ 以及你新增的主题/插件/应用不受影响。
  4. 重新运行 hivepost-server。启动时自动完成迁移：
       - 站点状态：校验版本不降级、数据 schema 不超前，执行待应用的站点迁移
         （data/site-state.json 记录当前版本与迁移历史）；
       - 数据库：连接 PostgreSQL 时自动应用待执行的 schema 迁移（带校验和与锁，
         已应用的迁移不会被改写）；
       - 内核状态：对齐内核数据状态（旧数据自动补齐新默认项）。
     终端会打印「站点已从 x 升级到 y / 平台数据库已连接并完成迁移」等日志。
  5. 如果启动日志提示「站点上次由更高版本运行」或「schema 高于当前程序」，
     说明程序比站点数据旧（降级启动），程序会拒绝启动；请换回同版本或更新版本的程序。

  内置前端页面、默认主题等资产编译在程序里，随程序一起升级；plugins/ 下的官方插件、
  themes/ 与 apps/ 下的示例文件以文件形式随包覆盖。修改内置插件后再次覆盖升级会被
  发行包里的版本替换（可先另存到自己的目录改名后再用）。

备份与恢复（整站）
------------------
  - 控制台「设置 → 备份」可立即创建加密整站备份到 backups/、下载备份 zip，或导入备份 zip；
    「恢复向导」先校验备份口令，再「安排恢复」（写入 backups/.restore-plan.json 并开启维护模式）。
  - 真正恢复是离线执行的：停掉 hivepost-server 后，用备份口令文件运行
      hivepost-server-ops restore-site backups/<备份名> --site-dir . --password-file <口令文件>
    只替换 data/ 与数据库里的平台/应用 schema；config/、themes/、plugins/、apps/、backups/、
    logs/ 保留。恢复前会自动创建安全备份 backups/pre-restore-<毫秒>，失败自动回滚。
  - 恢复后站点版本/数据库 schema 跟随备份，下次启动按覆盖升级规则自动迁移。
    来自更新版本程序的备份会被拒绝并提示先升级程序；恢复计划超过 24 小时会标记为已过期。
  - 定时备份：控制台「设置 → 备份」保存备份计划（启用、间隔 1–168 小时、保留 1–30 份）并复制
    部署配置（systemd timer / cron / Windows 任务计划）；口令单独放在本机口令文件（建议 600）。
    系统定时器周期运行
      hivepost-server-ops backup-scheduled --site-dir . --password-file <口令文件> --retention 7
    自动备份、校验并更新 data/ops/backup-status.json（控制台备份卡展示计划与最近结果），
    只清理超出保留份数的 scheduled-* 备份。

English quickstart
------------------
Unzip anywhere and run `hivepost-server` (site root defaults to the executable's
directory when it contains `config/` and `plugins/`). Open http://127.0.0.1:4318/ and
follow the install wizard (test PostgreSQL connection -> site name -> username ->
e-mail -> password). Config lives in `config/hivepost.json`; see
`config/hivepost.example.json` for its shape.

To upgrade: stop the server, back up `config/hivepost.json`, `data/`, `backups/` and the
database, extract the new zip over this directory (overwriting the programs, VERSION,
README.txt, `config/hivepost.example.json`, built-in `plugins/` and the sample theme/app),
then start `hivepost-server` again. Site state, database schema and kernel state are
migrated automatically on startup; downgrade starts are refused fail-closed. Files you
added under `themes/`, `plugins/`, `apps/`, plus `config/hivepost.json` and `data/`, are
left untouched by the zip.

Backup & restore: the console Backup settings can create, download or import full-site
backup zips; the restore wizard verifies the backup password and writes
`backups/.restore-plan.json` (and turns maintenance mode on). To restore, stop the server
and run `hivepost-server-ops restore-site backups/<name> --site-dir . --password-file <file>`
(`--database-url` defaults to `config/hivepost.json`). Only `data/` and the platform/app
database schemas are replaced; `config/`, `themes/`, `plugins/`, `apps/`, `backups/` and
`logs/` are kept. A safety backup `backups/pre-restore-<ms>` is created first and used for
automatic rollback on failure. Newer backups (higher platform schema or backup format version) are refused
with an upgrade hint; restore plans older than 24 hours are flagged as expired.

Scheduled backups: Console -> Settings -> Backup saves a plan (enabled, interval 1-168 hours,
retention 1-30) and generates copy-ready deployment snippets (systemd timer, cron, Windows
`schtasks`); keep the backup password in a local password file (chmod 600). The timer runs
`hivepost-server-ops backup-scheduled --site-dir . --password-file <file> --retention 7`, which
creates and verifies a `backups/scheduled-<ms>/` backup, updates `data/ops/backup-status.json`
(shown on the console backup card) and prunes only excess `scheduled-*` backups.
