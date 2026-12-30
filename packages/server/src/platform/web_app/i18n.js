// HivePost 界面双语层（中文源文案 → English）：语言偏好存 localStorage，切换后重载页面。
// 采用精确文案词典 + DOM 遍历（文本节点与 placeholder/title/aria-label 属性）翻译；
// 未收录的文案保持中文回退，不破坏页面结构、不依赖构建步骤。
(function () {
  'use strict';
  var STORAGE_KEY = 'hivepost.lang';
  var EN = {
    /* 通用 */
    '搜索与命令': 'Search & commands',
    '搜索页面与操作…': 'Search pages and actions…',
    '没有匹配的结果': 'No matching results',
    '取消': 'Cancel',
    '确认': 'Confirm',
    '确认操作': 'Confirm action',
    '刷新': 'Refresh',
    '保存设置': 'Save settings',
    '已保存': 'Saved',
    '当前设置已保存': 'Settings saved',
    '有未保存的更改': 'Unsaved changes',
    '修改后点击保存生效': 'Click save to apply changes',
    '加载中…': 'Loading…',
    '正在加载…': 'Loading…',
    '复制命令': 'Copy command',
    '已复制': 'Copied',
    '复制': 'Copy',
    '关闭': 'Close',
    '操作': 'Action',
    '状态': 'Status',
    '时间': 'Time',
    '名称': 'Name',
    '版本': 'Version',
    '角色': 'Role',
    '邮箱': 'Email',
    '暂无数据': 'No data',
    '无': 'None',
    '—': '—',
    /* 登录 / 初始化 */
    '请输入账号与密码。': 'Enter your username and password.',
    '初始化令牌（部署配置了 HIVEPOST_SETUP_TOKEN 时填写）': 'Setup token (required when HIVEPOST_SETUP_TOKEN is configured)',
    '用户名': 'Username',
    '密码': 'Password',
    '确认密码': 'Confirm password',
    '安装档位': 'Install profile',
    '个人': 'Personal',
    '团队': 'Team',
    '空白': 'Blank',
    '单个默认工作区；隐藏邀请与工作区切换。': 'One default workspace; invites and workspace switching are hidden.',
    '默认团队工作区；可创建多个工作区并邀请成员。': 'Default team workspace; create multiple workspaces and invite members.',
    '不创建默认工作区；首次进入后自行创建工作区。': 'No default workspace; create workspaces after first sign-in.',
    '安装并启用「Agent 工作台」插件': 'Install and enable the "Agent Workbench" plugin',
    '仅安装并启用插件，不自动授予任何权限；不调用外部模型/网络；写动作仍需人工确认；可在管理后台重试或卸载。': 'Installs and enables the plugin only, with no permissions granted automatically, no external model/network calls, and manual confirmation for writes. Retry or uninstall it in the console.',
    '默认工作区名称（1–80 字，可选）': 'Default workspace name (1–80 characters, optional)',
    '我的工作区': 'My workspace',
    '团队工作区': 'Team workspace',
    '初始化管理员账号': 'Set up the admin account',
    '首次启动：没有默认账号密码，请创建第一个实例管理员，并选择安装档位与是否安装 Agent 工作台插件。': 'First start: there is no default account. Create the first instance admin, choose an install profile, and decide whether to install the Agent Workbench plugin.',
    '创建管理员并开始': 'Create admin and start',
    '正在初始化…': 'Setting up…',
    '正在登录…': 'Signing in…',
    '登录': 'Sign in',
    '请输入用户名和密码': 'Enter your username and password',
    '两次输入的密码不一致': 'Passwords do not match',
    '正在创建管理员与初始化工作区…': 'Creating admin and initializing workspace…',
    '请求失败': 'Request failed',
    '网络错误': 'Network error',
    '密码校验通过，请输入认证器中的 6 位验证码或一个恢复码。': 'Password verified. Enter the 6-digit code from your authenticator or a recovery code.',
    'TOTP 验证码或恢复码': 'TOTP code or recovery code',
    '验证并登录': 'Verify and sign in',
    '密码校验通过。请输入认证器中的 6 位验证码，或一个一次性恢复码。': 'Password verified. Enter the 6-digit authenticator code or a one-time recovery code.',
    'MFA 挑战已失效，请重新登录': 'The MFA challenge expired. Please sign in again.',
    '请输入 6 位验证码或恢复码': 'Enter the 6-digit code or a recovery code',
    '正在验证…': 'Verifying…',
    '验证通过，正在进入…': 'Verified, signing in…',
    '验证失败': 'Verification failed',
    '忘记密码？': 'Forgot password?',
    '输入账号用户名或绑定的邮箱，我们会向绑定邮箱发送一次性重置链接（30 分钟内有效）。': 'Enter your username or bound email and we will send a one-time reset link (valid for 30 minutes).',
    '用户名或邮箱': 'Username or email',
    '发送重置邮件': 'Send reset email',
    '返回登录': 'Back to sign in',
    '新密码': 'New password',
    '确认新密码': 'Confirm new password',
    '设置新密码': 'Set new password',
    '请通过邮件中的链接设置新密码（至少 12 位，不能包含用户名；设置后其他会话会失效）。': 'Set a new password via the link in your email (at least 12 characters, must not contain your username; existing sessions will be revoked).',
    '通过邮件中的一次性链接设置新登录密码。': 'Set a new sign-in password via the one-time link in your email.',
    '正在发送…': 'Sending…',
    '正在保存新密码…': 'Saving new password…',
    '请输入新密码': 'Enter a new password',
    '两次输入的新密码不一致': 'New passwords do not match',
    '密码已重置，请使用新密码登录。': 'Password reset. Sign in with your new password.',
    '设置失败': 'Failed to set password',
    '口令': 'password',
    /* 安装向导 */
    '站点安装向导': 'Site installation wizard',
    '填好数据库和第一位管理员，剩下的交给我们：连库、迁移、建账号、写配置一次完成。你的数据、主题、插件和备份都会放在站点目录里。': 'Fill in the database and the first admin; we handle the rest. The site directory will hold your data, themes, plugins and backups.',
    '数据库（PostgreSQL）': 'Database (PostgreSQL)',
    '数据库连接串': 'Database connection string',
    '必须显式带 sslmode=disable，应用账号不能是超级用户。先在服务器上建好空库和账号，再把连接串填到这里。': 'Must include sslmode=disable explicitly and the app account must not be a superuser. Create an empty database and account on the server first, then paste the connection string here.',
    '测试数据库连接': 'Test database connection',
    '站点与管理员': 'Site and administrator',
    '站点名称': 'Site name',
    '例如：我的工作台': 'For example: My Workspace',
    '电子邮箱': 'Email',
    '找不到密码时用来找回账号；之后也可以用邮箱登录。': 'Used for password recovery and sign-in by email later.',
    '至少 12 位，建议使用长密码或密码短语，不要用常见词。': 'At least 12 characters; prefer a long password or passphrase, not a common word.',
    '安装并启动站点': 'Install and start site',
    '安装完成后会生成 config/hivepost.json。以后升级只替换程序，这个配置和站点数据目录保持原样。': 'config/hivepost.json will be created after installation. Upgrades only replace the program; this config and the site data directory remain unchanged.',
    /* 控制台外壳 / 导航 */
    '站点控制台': 'Site console',
    '工作台': 'Workspace',
    '管理': 'Manage',
    '系统': 'System',
    '总览': 'Overview',
    '内容': 'Content',
    '外观': 'Appearance',
    '扩展': 'Extensions',
    '设置': 'Settings',
    '任务': 'Tasks',
    '站点健康': 'Site health',
    '审计': 'Audit',
    '工作区': 'Workspace',
    '打开工作区': 'Open workspace',
    '退出登录': 'Sign out',
    '退出': 'Sign out',
    '切换为浅色': 'Switch to light',
    '切换为深色': 'Switch to dark',
    '切换亮/暗': 'Toggle light/dark',
    '正在加载控制台…': 'Loading console…',
    '控制台加载失败': 'Failed to load console',
    /* 总览 */
    '站点概况与常用入口。': 'Site summary and shortcuts.',
    '正在读取站点概况…': 'Loading site overview…',
    '插件': 'Plugins',
    '已启用 / 已安装': 'Enabled / Installed',
    '已启用': 'Enabled',
    '已停用': 'Disabled',
    '未安装': 'Not installed',
    '主题': 'Themes',
    '应用': 'Apps',
    '工作区成员': 'Workspace members',
    '站点状态': 'Site status',
    '当前主题': 'Current theme',
    '当前使用模式': 'Current mode',
    '最近备份': 'Latest backup',
    '选择主题': 'Choose theme',
    '切换站点外观，调整主题选项': 'Change the site look and theme options',
    '插件与应用': 'Plugins & apps',
    '启用、停用插件，查看应用目录': 'Enable/disable plugins and browse apps',
    '站点资料': 'Site profile',
    '修改站点名称，查看账号信息': 'Change site name and view account info',
    '去外观': 'Go to Appearance',
    '去扩展': 'Go to Extensions',
    '去设置': 'Go to Settings',
    /* 内容 / 外观 / 扩展 */
    '工作区的事实记录（只读预览）。业务内容视图由插件向控制台注册。': 'Read-only preview of workspace facts. Plugins register business content views in the console.',
    '正在读取内容…': 'Loading content…',
    '事实记录': 'Facts',
    '工作区还没有记录。': 'No records in this workspace yet.',
    '暂无内容': 'No content',
    '操作者': 'Actor',
    '主题决定前台的布局与样式；选择后立即生效。': 'Themes control the public layout and styles; changes take effect immediately.',
    '正在读取主题…': 'Loading themes…',
    '使用中': 'Active',
    '启用': 'Enable',
    '停用': 'Disable',
    '正在读取插件与状态…': 'Loading plugins and state…',
    '插件向站点注册功能；启用或停用即时生效。': 'Plugins register site features; enable or disable takes effect immediately.',
    '应用按清单组合主题与插件，来自站点 apps/ 目录。': 'Apps compose themes and plugins from manifests in the site apps/ directory.',
    '应用目录为空': 'No apps available',
    '已安装插件': 'Installed plugins',
    '可安装插件': 'Available plugins',
    '还没有安装插件': 'No plugins installed yet',
    '没有可安装的插件': 'No plugins available to install',
    '来自站点 plugins/ 目录与内置来源。': 'From the site plugins/ directory and built-in sources.',
    '安装': 'Install',
    '卸载': 'Uninstall',
    '已启用': 'Enabled',
    '已停用': 'Disabled',
    '已验签': 'Verified',
    '未验签': 'Unverified',
    '官方内置': 'Official',
    '市场': 'Market',
    '侧载': 'Sideload',
    '自建': 'Created',
    '功能受限': 'Limited',
    '权限与授权': 'Permissions & grants',
    '此插件清单未声明任何权限。': 'This manifest declares no permissions.',
    '已授予': 'Granted',
    '已授予（仅一次）': 'Granted (once)',
    '已拒绝': 'Denied',
    '未授予': 'Not granted',
    '授予': 'Grant',
    '拒绝': 'Deny',
    '撤销': 'Revoke',
    '自动更新：允许': 'Auto-update: on',
    '自动更新：关闭': 'Auto-update: off',
    '卸载插件': 'Uninstall plugin',
    '插件已卸载': 'Plugin uninstalled',
    '插件已启用': 'Plugin enabled',
    '插件已停用': 'Plugin disabled',
    '插件已安装': 'Plugin installed',
    'Agent 工作台待完成': 'Agent Workbench pending',
    '重试安装并启用 Agent 工作台': 'Retry install and enable Agent Workbench',
    /* 设置分类与通用字段 */
    '站点资料、账号与运行环境。': 'Site profile, account and runtime environment.',
    '站点与品牌': 'Site & brand',
    '使用模式': 'Usage mode',
    '邮件': 'Mail',
    '维护模式': 'Maintenance',
    '备份': 'Backup',
    '账号与安全': 'Account & security',
    '关于': 'About',
    '站点名称显示在控制台标题与浏览器标签上。': 'The site name appears in console titles and browser tabs.',
    '最多 80 个字符；留空并保存恢复默认': 'Up to 80 characters; leave blank to restore the default',
    '恢复默认': 'Restore default',
    '设置已保存': 'Settings saved',
    /* 使用模式 */
    '使用模式（安装档位）': 'Usage mode (install profile)',
    '安装时默认使用「个人」模式；进入后台后可按需切换。切换只改变可用功能与工作区策略，不会删除或迁移已有数据。': 'Installation defaults to Personal mode; switch anytime in the console. Switching only changes available features and workspace policy, never deletes or migrates data.',
    '当前模式': 'Current mode',
    '默认工作区': 'Default workspace',
    '尚未创建': 'Not created yet',
    '选择使用模式': 'Choose a usage mode',
    '每张卡片上方是界面示意：选好后再保存生效。多工作区切回「个人」前需先把活动工作区处理到 1 个以内。': 'Each card shows a UI preview; choose then save. Before switching back to Personal, reduce active workspaces to at most one.',
    '保存使用模式': 'Save usage mode',
    '个人模式': 'Personal mode',
    '团队模式': 'Team mode',
    '空白模式': 'Blank mode',
    /* 邮件 */
    'SMTP 发件服务': 'SMTP mail service',
    '用于发送测试邮件与系统通知（如定时备份失败提醒）。密码只保存在站点数据目录且不会回显。': 'Sends test emails and system notifications such as scheduled backup failure alerts. The password is stored in the site data directory and never echoed.',
    'SMTP 服务器': 'SMTP server',
    '端口': 'Port',
    '加密方式': 'Encryption',
    'STARTTLS（常用端口 587）': 'STARTTLS (commonly port 587)',
    'SSL/TLS（常用端口 465）': 'SSL/TLS (commonly port 465)',
    '不加密（仅本机 / 内网中继）': 'None (local / internal relay only)',
    '密码 / 授权码': 'Password / app password',
    '清除已保存的密码': 'Clear saved password',
    '发件人地址': 'Sender address',
    '发件人名称（可选）': 'Sender name (optional)',
    '通知接收邮箱（可选）': 'Notification recipient (optional)',
    '保存邮件设置': 'Save mail settings',
    '邮件设置已保存': 'Mail settings saved',
    '发送测试邮件': 'Send test email',
    '收件人邮箱': 'Recipient email',
    '测试邮件已发送': 'Test email sent',
    '最近通知': 'Recent notifications',
    '暂无通知记录。': 'No notifications yet.',
    '已发送': 'Sent',
    '已跳过': 'Skipped',
    '发送失败': 'Failed',
    /* 健康 / 任务 / 审计 */
    '数据库、磁盘、邮件通知、定时备份与对外服务的快速体检。': 'Quick checks for database, disk, mail, scheduled backups and public service.',
    '重新检查': 'Recheck',
    '总体状态': 'Overall status',
    '检查项': 'Checks',
    '一切正常': 'All good',
    '需要留意': 'Needs attention',
    '存在异常': 'Problems found',
    '正常': 'OK',
    '注意': 'Warning',
    '异常': 'Error',
    '宿主计划任务：由外部系统定时器统一触发，进程内不常驻守护线程。': 'Host scheduled tasks triggered by an external system timer; no in-process daemon.',
    '外部定时器入口': 'External timer entry',
    '按到期自动判断': 'Due-aware',
    '内置任务': 'Built-in tasks',
    '最近事件': 'Recent events',
    '暂无事件记录': 'No events yet',
    '刷新任务': 'Refresh',
    '实例与当前工作区的管理操作记录（仅实例管理员可见）。': 'Instance and current-workspace management operations (instance admins only).',
    '筛选': 'Filter',
    '清除': 'Clear',
    '操作记录': 'Audit log',
    '范围': 'Scope',
    '结果': 'Outcome',
    '目标': 'Target',
    '详情': 'Details',
    '实例': 'Instance',
    '成功': 'Success',
    '失败': 'Failure',
    '暂无审计记录': 'No audit records',
    '加载更多': 'Load more',
    '正在加载…': 'Loading…',
    /* 维护模式 / 关于 */
    '开启后，非实例管理员访问站点页面会看到维护提示，调用接口返回 503；实例管理员不受影响，可随时进入控制台关闭。': 'When enabled, non-admin visitors see a maintenance notice and API calls return 503; instance admins are unaffected and can disable it here.',
    '开启维护模式': 'Enable maintenance mode',
    '维护提示文案': 'Maintenance message',
    '维护设置已保存': 'Maintenance settings saved',
    '维护模式已开启': 'Maintenance mode enabled',
    '仅实例管理员可修改维护模式，当前账号只读。': 'Only instance admins can change maintenance mode.',
    '关于': 'About',
    '站点信息与运行环境。': 'Site information and runtime.',
    '站点名称（有效）': 'Effective site name',
    '版本': 'Version',
    /* 备份（主要标题/按钮） */
    '备份计划': 'Backup schedule',
    '定时备份计划': 'Scheduled backup plan',
    '立即生成加密整站备份': 'Create encrypted full-site backup now',
    '已有备份': 'Existing backups',
    '恢复向导': 'Restore wizard',
    '保存备份计划': 'Save backup schedule',
    '备份已创建': 'Backup created',
    /* 工作区外壳（app.js 主要入口） */
    '工作区列表': 'Workspaces',
    '新建工作区': 'New workspace',
    '新建': 'New',
    '搜索': 'Search',
    '正在加载工作区…': 'Loading workspaces…',
    '我的': 'Mine',
    '保险柜': 'Vault',
    '记录': 'Records',
    '设备': 'Devices',
    '成员': 'Members',
    '设置': 'Settings',
    '创建': 'Create',
    '保存': 'Save',
    '删除': 'Delete',
    '重命名': 'Rename',
    '锁定': 'Lock',
    '解锁': 'Unlock',
    '导入': 'Import',
    '导出': 'Export',
    '同步': 'Sync',
    '全部': 'All',
    '返回': 'Back',
    '上一步': 'Previous',
    '下一步': 'Next',
    '完成': 'Done',
    '状态': 'Status',
    '名称': 'Name',
    '类型': 'Type',
    '所有者': 'Owner',
    '管理员': 'Admin',
    '编辑': 'Editor',
    '只读': 'Viewer'
  };

  var lang = 'zh';
  try {
    var saved = localStorage.getItem(STORAGE_KEY);
    if (saved === 'en' || saved === 'zh') lang = saved;
  } catch (_) {}

  function t(key, vars) {
    var raw = lang === 'en' ? (EN[key] || key) : key;
    if (vars) {
      raw = raw.replace(/\{(\w+)\}/g, function (_, name) {
        return vars[name] != null ? vars[name] : '{' + name + '}';
      });
    }
    return raw;
  }

  function loc(text) {
    if (lang !== 'en' || typeof text !== 'string') return text;
    return EN[text] || text;
  }

  var ATTRS = ['placeholder', 'title', 'aria-label'];
  var TITLE_MAP = [
    [' 控制台', ' Console'],
    [' 工作区', ' Workspace'],
    ['登录 · ', 'Sign in · '],
    ['安装 · ', 'Install · ']
  ];

  function translateTitle() {
    if (lang !== 'en') return;
    var title = document.title || '';
    var next = title;
    for (var i = 0; i < TITLE_MAP.length; i += 1) {
      if (next.indexOf(TITLE_MAP[i][0]) !== -1) {
        next = next.replace(TITLE_MAP[i][0], TITLE_MAP[i][1]);
      }
    }
    if (next !== title) document.title = next;
  }

  function translateTextNode(node) {
    if (lang !== 'en' || !node || node.nodeType !== 3) return;
    var raw = node.nodeValue;
    if (!raw) return;
    var trimmed = raw.trim();
    if (!trimmed) return;
    var translated = EN[trimmed];
    if (!translated) return;
    var lead = raw.slice(0, raw.indexOf(trimmed));
    var tail = raw.slice(raw.indexOf(trimmed) + trimmed.length);
    node.nodeValue = lead + translated + tail;
  }

  function translateElementAttrs(el) {
    if (lang !== 'en' || !el || el.nodeType !== 1) return;
    for (var i = 0; i < ATTRS.length; i += 1) {
      var name = ATTRS[i];
      var value = el.getAttribute && el.getAttribute(name);
      if (value && EN[value]) el.setAttribute(name, EN[value]);
    }
  }

  function walk(node) {
    if (!node) return;
    if (node.nodeType === 3) { translateTextNode(node); return; }
    if (node.nodeType !== 1 && node.nodeType !== 9 && node.nodeType !== 11) return;
    if (node.nodeType === 1) translateElementAttrs(node);
    var child = node.firstChild;
    while (child) {
      walk(child);
      child = child.nextSibling;
    }
  }

  function apply(root) {
    if (lang !== 'en') return;
    document.documentElement.lang = 'en';
    walk(root || document.body);
    translateTitle();
  }

  function setLang(next) {
    if (next !== 'en' && next !== 'zh') next = 'zh';
    lang = next;
    try { localStorage.setItem(STORAGE_KEY, lang); } catch (_) {}
    document.documentElement.lang = lang === 'en' ? 'en' : 'zh-CN';
    document.dispatchEvent(new CustomEvent('hp-lang-change', { detail: { lang: lang } }));
  }

  function toggle() {
    setLang(lang === 'en' ? 'zh' : 'en');
    location.reload();
  }

  function currentLabel() {
    return lang === 'en' ? '中文' : 'EN';
  }

  function installObserver() {
    if (typeof MutationObserver === 'undefined' || !document.body) return;
    var observer = new MutationObserver(function (mutations) {
      if (lang !== 'en') return;
      for (var i = 0; i < mutations.length; i += 1) {
        var m = mutations[i];
        if (m.type === 'characterData') {
          translateTextNode(m.target);
        } else if (m.type === 'attributes') {
          translateElementAttrs(m.target);
        } else {
          for (var j = 0; j < m.addedNodes.length; j += 1) walk(m.addedNodes[j]);
        }
      }
      translateTitle();
    });
    observer.observe(document.body, {
      childList: true,
      subtree: true,
      characterData: true,
      attributes: true,
      attributeFilter: ATTRS
    });
  }

  function boot() {
    document.documentElement.lang = lang === 'en' ? 'en' : 'zh-CN';
    var toggles = document.querySelectorAll('#lang-toggle,#lang-button,.lang-toggle');
    for (var i = 0; i < toggles.length; i += 1) toggles[i].textContent = currentLabel();
    apply(document.body);
    installObserver();
  }

  window.HivePostI18n = {
    t: t,
    loc: loc,
    apply: apply,
    setLang: setLang,
    toggle: toggle,
    getLang: function () { return lang; },
    label: currentLabel,
    dict: EN
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
