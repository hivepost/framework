/* 产品壳（ADR 0060）：桌面产品宿主页。
 * 只做四件事：渲染当前产品 Profile 的 desktop 布局数据、打开布局引用的插件面板、
 * 在 Profile 内运行 app/engine、以及在没有任何场景时经用户知情同意启用内置场景。
 * 不出现管理后台；布局文本只经 textContent 写入，面板 HTML 只进沙箱 iframe。 */
(function () {
  'use strict';

  const PERMISSION_LABELS = {
    'read-local': '读本机数据',
    'write-local-file': '写本机文件',
    'write-public-ledger': '写公账',
    'export-external': '导出到外部位置',
    'network': '联网',
    'device-hardware': '调本机硬件'
  };

  const DATA_WHERE_LABELS = {
    'local-vault': '本机柜',
    'local-vault+cloud-cipher': '本机柜（另存云端密文副本）',
    'product-db': '产品数据库',
    'remote-vault': '运营者远程柜',
    'remote-owner': '运营者那边'
  };

  const TRUST_REASON_LABELS = {
    'publisher-changed': '发布者已变更',
    'control-changed': '控制权已变更',
    'key-rotated': '发布者密钥已轮换'
  };

  const FEATURE_REASON_LABELS = {
    'plugin-disabled': '插件未启用',
    'host-capability': '宿主缺必需能力',
    'missing-permissions': '缺少权限',
    'remote-offline': '当前离线'
  };

  const FEATURE_ID_LABELS = {
    panel: '打开面板',
    engine: '运行引擎',
    app: '运行应用插件'
  };

  const STORAGE_KEY = 'hivepost.product.profile';

  // 开发者/测试入口（工作区、云恢复、发布签名）：默认不在普通用户界面暴露，
  // 仅在 URL 带 devtools=1（桌面端开发模式注入）或 localStorage 设置 hivepost.devtools=1 时显示。
  function developerToolsEnabled() {
    try {
      if (new URLSearchParams(window.location.search).get('devtools') === '1') return true;
      return window.localStorage.getItem('hivepost.devtools') === '1';
    } catch (_) {
      return false;
    }
  }

  const app = {
    state: null,
    phase: 'loading',
    error: '',
    selectedProfileId: null,
    busy: false,
    consent: null,
    themesState: null,
    appsState: null,
    pendingAppId: null,
    appliedThemeTokens: [],
    devUi: { status: null, loading: false, busy: false, error: '', notice: '', platform: '' }
  };

  // 通用壳扩展点（产品模块经 window.HivepostShell 注册）
  const requestInterceptors = [];
  const components = {};
  const mountHooks = [];
  const initHooks = [];
  let autoLockLabelProvider = null;
  let shellBrand = { name: 'HivePost', mark: 'HP' };

  function bridge() {
    return window.hivepost && typeof window.hivepost.state === 'function' ? window.hivepost : null;
  }

  async function request(method, path, body) {
    const b = bridge();
    if (b) {
      let m;
      for (const intercept of requestInterceptors) {
        const handled = intercept(method, path, body, b);
        if (handled !== undefined) return handled;
      }
      if (method === 'GET' && path === '/api/state') return b.state();
      if (method === 'GET' && path === '/api/apps') return b.apps();
      if (method === 'GET' && path === '/api/themes') return b.themes();
      if (method === 'POST' && path === '/api/themes/active') {
        return b.setThemeActive((body && body.themeId) || '');
      }
      if (method === 'POST' && path === '/api/themes/settings') {
        return b.setThemeSettings((body && body.themeId) || '', JSON.stringify((body && body.values) || {}));
      }
      if (method === 'POST' && (m = path.match(/^\/api\/bundles\/([^/]+)\/apply$/))) {
        return b.applyBundle(decodeURIComponent(m[1]));
      }
      if (method === 'POST' && (m = path.match(/^\/api\/plugins\/([^/]+)\/enable$/))) {
        return b.enable(decodeURIComponent(m[1]));
      }
      if (method === 'POST' && (m = path.match(/^\/api\/plugins\/([^/]+)\/open$/))) {
        return b.openPanel(decodeURIComponent(m[1]));
      }
      if (method === 'POST' && path === '/api/plugins/update') {
        return b.update((body && body.sourceId) || '');
      }
      if (method === 'POST' && (m = path.match(/^\/api\/plugins\/([^/]+)\/update\/confirm$/))) {
        return b.confirmUpdate(decodeURIComponent(m[1]));
      }
      if (method === 'POST' && (m = path.match(/^\/api\/plugins\/([^/]+)\/update\/discard$/))) {
        return b.discardUpdate(decodeURIComponent(m[1]));
      }
      if (method === 'POST' && (m = path.match(/^\/api\/plugins\/([^/]+)\/permissions\/([^/]+)\/grant$/))) {
        const pluginId = decodeURIComponent(m[1]);
        const permission = decodeURIComponent(m[2]);
        return body && body.tier ? b.grant(pluginId, permission, body.tier) : b.grant(pluginId, permission);
      }
      if (method === 'POST' && (m = path.match(/^\/api\/profiles\/([^/]+)\/plugins\/([^/]+)\/app\/run$/))) {
        return b.runAppInProfile(decodeURIComponent(m[1]), decodeURIComponent(m[2]), (body && body.input) || '');
      }
      if (method === 'POST' && (m = path.match(/^\/api\/profiles\/([^/]+)\/plugins\/([^/]+)\/engine\/run$/))) {
        return b.runEngineInProfile(
          decodeURIComponent(m[1]), decodeURIComponent(m[2]),
          (body && body.label) || 'layout.txt', (body && body.input) || ''
        );
      }
      throw new Error(`宿主桥不支持的操作：${path}`);
    }
    const init = {
      method,
      headers: { 'content-type': 'application/json' },
      credentials: 'same-origin'
    };
    if (method !== 'GET' && method !== 'HEAD') init.body = JSON.stringify(body || {});
    const res = await fetch(path, init);
    let data = {};
    try { data = await res.json(); } catch (_) { data = {}; }
    if (!res.ok) {
      const err = new Error(data.error || `请求失败（HTTP ${res.status}）`);
      if (data.code) err.code = data.code;
      throw err;
    }
    return data;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  const ICON_PATHS = {
    archive: ['M4 4h16v4H4z', 'M4 8v11a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1V8', 'M10 12h4'],
    search: ['M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14z', 'M21 21l-4.3-4.3'],
    plus: ['M12 5v14', 'M5 12h14'],
    upload: ['M12 16V4', 'M7 9l5-5 5 5', 'M4 17v2a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-2'],
    inbox: ['M4 4h16v16H4z', 'M4 13h5l1.5 2h3L15 13h5'],
    lock: ['M6 11h12a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1v-8a1 1 0 0 1 1-1z', 'M8 11V7a4 4 0 0 1 8 0v4'],
    unlock: ['M6 11h12a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1v-8a1 1 0 0 1 1-1z', 'M8 11V7a4 4 0 0 1 7.4-1.5'],
    shield: ['M12 3l8 3.5V12c0 4.6-3.2 7.8-8 9-4.8-1.2-8-4.4-8-9V6.5z', 'M9 12l2.2 2.2L15.5 10'],
    book: ['M5 19.5A2.5 2.5 0 0 1 7.5 17H19', 'M7.5 3H19v18H7.5A2.5 2.5 0 0 1 5 18.5v-13A2.5 2.5 0 0 1 7.5 3z'],
    fileText: ['M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z', 'M14 3v5h5', 'M9 13h6', 'M9 17h4'],
    receipt: ['M6 3h12l2 3v15l-2-1.2L16 21l-2-1.2L12 21l-2-1.2L8 21l-2-1.2L4 21V6z', 'M8 9h8', 'M8 13h8', 'M8 17h5'],
    edit: ['M12 20h9', 'M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z'],
    image: ['M4 4h16a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1z', 'M8.5 9a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3z', 'M21 15l-5-5L5 21'],
    history: ['M3 12a9 9 0 1 0 3-6.7L3 8', 'M3 3v5h5', 'M12 7v5l3 2'],
    rotate: ['M3 12a9 9 0 1 0 3-6.7L3 8', 'M3 3v5h5'],
    x: ['M18 6L6 18', 'M6 6l12 12'],
    check: ['M20 6L9 17l-5-5'],
    copy: ['M9 9h10a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H9a1 1 0 0 1-1-1V10a1 1 0 0 1 1-1z', 'M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1'],
    download: ['M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4', 'M7 10l5 5 5-5', 'M12 15V3'],
    eye: ['M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z', 'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z'],
    eyeOff: ['M17.9 17.9A10.4 10.4 0 0 1 12 19c-6.5 0-10-7-10-7a18.6 18.6 0 0 1 5.1-5.9', 'M9.9 4.2A10.4 10.4 0 0 1 12 5c6.5 0 10 7 10 7a18.6 18.6 0 0 1-2.2 3.2', 'M9.9 9.9a3 3 0 0 0 4.2 4.2', 'M1 1l22 22'],
    command: ['M9 6a3 3 0 1 0-3 3h12a3 3 0 1 0-3-3v12a3 3 0 1 0 3-3H6a3 3 0 1 0 3 3z'],
    sun: ['M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z', 'M12 2v2', 'M12 20v2', 'M4.9 4.9l1.4 1.4', 'M17.7 17.7l1.4 1.4', 'M2 12h2', 'M20 12h2', 'M4.9 19.1l1.4-1.4', 'M17.7 6.3l1.4-1.4'],
    moon: ['M21 12.8A9 9 0 1 1 11.2 3 7 7 0 0 0 21 12.8z'],
    folder: ['M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z'],
    users: ['M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2', 'M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z', 'M22 21v-2a4 4 0 0 0-3-3.9', 'M16 3.1a4 4 0 0 1 0 7.8'],
    external: ['M15 3h6v6', 'M10 14L21 3', 'M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6'],
    alert: ['M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z', 'M12 8v4', 'M12 16h.01'],
    link: ['M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7', 'M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7'],
    clock: ['M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z', 'M12 7v5l3 2'],
    layers: ['M12 2L2 7l10 5 10-5-10-5z', 'M2 17l10 5 10-5', 'M2 12l10 5 10-5'],
    apps: ['M4 4h6v6H4z', 'M14 4h6v6h-6z', 'M4 14h6v6H4z', 'M14 14h6v6h-6z'],
    key: ['M14.5 9.5a4.5 4.5 0 1 0-6.4 6.4 4.5 4.5 0 0 0 6.4-6.4z', 'M13 11l8-8', 'M17 7l2 2', 'M19 5l2 2'],
    more: ['M5 12h.01', 'M12 12h.01', 'M19 12h.01'],
    trash: ['M3 6h18', 'M8 6V4h8v2', 'M19 6l-1 14H6L5 6', 'M10 11v6', 'M14 11v6'],
    settings: [
      'M12 15.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z',
      'M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z'
    ]
  };

  function icon(name, extraClass) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('class', 'ui-icon' + (extraClass ? ` ${extraClass}` : ''));
    for (const d of (ICON_PATHS[name] || [])) {
      const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      path.setAttribute('d', d);
      svg.appendChild(path);
    }
    return svg;
  }

  // 稳定错误码映射覆盖：vault.rewrap、escrow.shares、escrow.unseal、escrow.shape 等。
  function humanizeError(input) {
    const raw = typeof input === 'string' ? input : (input && input.message ? input.message : String(input || ''));
    const code = input && typeof input === 'object' && input.code ? String(input.code) : '';
    const base = raw.replace(/^Error:\s*/, '').trim();
    const cleaned = code && !base.includes(code) ? `${code}: ${base}` : base;
    if (!cleaned) return '操作没有完成，请重试';
    if (/vault\.rewrap|新口令不能为空|读取保险柜失败|写入保险柜失败|派生新口令密钥失败|封装保险柜密钥失败/i.test(cleaned)) return '重设口令失败：新口令不能为空，或保险柜文件读写失败（当前口令未改变）';
    if (/escrow\.unseal|份额或密钥解封失败/i.test(cleaned)) return '恢复材料或口令不正确：请核对恢复码、保管人码与保险柜口令';
    if (/vault\.unseal|口令无法解封/i.test(cleaned)) return '口令不正确，请重试';
    if (/escrow\.not-found/i.test(cleaned)) return '保险柜尚未初始化';
    if (/archive\.locked|内容已锁定/i.test(cleaned)) return '内容已锁定，请先解锁保险柜';
    if (/archive\.asset-too-large/i.test(cleaned)) return '文件超过 4 MiB 上限，请压缩后再导入';
    if (/archive\.asset-conflict/i.test(cleaned)) return '该编号已对应其他内容，无法覆盖';
    if (/archive\.asset-name/i.test(cleaned)) return '文件名含有不支持的路径字符';
    if (/archive\.asset-type/i.test(cleaned)) return '文件类型或媒体类型不受支持';
    if (/archive\.evidence-role/i.test(cleaned)) return '证据角色不受支持';
    if (/archive\.evidence-caption/i.test(cleaned)) return '说明文字过长';
    if (/archive\.evidence-order/i.test(cleaned)) return '顺序重复或超出范围';
    if (/archive\.blob-corrupt|archive\.asset-corrupt/i.test(cleaned)) return '密文数据校验失败，无法读取';
    if (/archive\.blob-missing/i.test(cleaned)) return '密文数据缺失';
    if (/archive\.body-too-large/i.test(cleaned)) return '正文超过 1 MiB 上限';
    if (/archive\.not-found/i.test(cleaned)) return '找不到对应的内容';
    if (/archive\.title/i.test(cleaned)) return '请填写标题（不超过 300 字）';
    if (/archive\.amount/i.test(cleaned)) return '金额格式不正确，请使用普通数字（最多 6 位小数）';
    if (/archive\.event-time/i.test(cleaned)) return '事项日期格式不正确';
    if (/archive\.people/i.test(cleaned)) return '相关人员填写有误';
    if (/archive\.shape/i.test(cleaned)) return '提交的数据不完整或格式不正确';
    if (/recovery\.data-only/i.test(cleaned)) return '当前为仅恢复数据（dataOnly）模式：只可读取、备份与导出，不能写入或执行同步/高风险操作；请先显式确认提升为主设备';
    if (/recovery\.confirm-required/i.test(cleaned)) return '提升为主设备需要显式勾选确认';
    if (/recovery\.not-recovered/i.test(cleaned)) return '请先完成「仅恢复数据（dataOnly）」步骤，再显式提升为主设备';
    if (/escrow\.shares|少于阈值|可用份额/i.test(cleaned)) return '恢复材料不足（阈值 2）：请补充恢复码 + 保管人码或保险柜口令（平台 HSM 份额只算一份）';
    if (/escrow\.not-found/i.test(cleaned)) return '本机没有云托管恢复包（escrow.json）';
    if (/escrow\.policy/i.test(cleaned)) return '托管包策略非法或阈值不受支持';
    if (/escrow\.version/i.test(cleaned)) return '托管包版本不受支持，请升级宿主';
    if (/escrow\.shape|保管人称呼不能为空|托管包或恢复输入/i.test(cleaned)) return '恢复材料或托管包格式不正确（保管人称呼需为 1–80 字，恢复码/保管人码需完整）';
    if (/sync\.promotion-root/i.test(cleaned)) return '缺少柜根身份：需先恢复包含加密通道状态（channel/state.sealed.json）的 HPEXP001 备份';
    if (/sync\.promotion-state/i.test(cleaned)) return '当前同步状态不允许提升（需从主设备备份恢复，且不能重复提升）';
    if (/sync\.promotion/i.test(cleaned)) return '主设备提升通知校验失败或参数非法';
    if (/sync\.outbox\.storage/i.test(cleaned)) return '同步发件箱读写失败，请检查数据目录权限与磁盘空间';
    if (/sync\.outbox/i.test(cleaned)) return '同步发件箱文件损坏、版本不支持或超出上限，请检查或移除本机 sync/outbox.sealed.json 后再试';
    if (/sync\.relay-not-configured/i.test(cleaned)) return '尚未配置同步中继，请先填写中继地址与访问令牌';
    if (/sync\.relay\.rate-limited/i.test(cleaned)) return '同步中继限速，请稍后重试';
    if (/sync\.relay\.mailbox-full/i.test(cleaned)) return '同步中继邮箱已满，请稍后重试';
    if (/sync\.transport/i.test(cleaned)) return '同步网络或中继连接失败，请检查中继服务与网络后重试';
    if (/sync\.relay-config/i.test(cleaned)) return '中继配置无效：地址需为 https 或本机回环 http，令牌至少 16 字符且不含空白';
    if (/sync\.relay\.storage/i.test(cleaned)) return '中继配置或状态读写失败，请检查数据目录权限';
    if (/backup\.shape/i.test(cleaned)) return '备份文件格式不正确或已损坏（需为有效的 HPEXP001 整柜备份）';
    if (/backup\.verify/i.test(cleaned)) return '备份校验失败：口令不匹配或备份文件被改动';
    if (/backup\.unlock-required/i.test(cleaned)) return '恢复备份需要保险柜口令';
    if (/backup\.target-not-empty/i.test(cleaned)) return '恢复目标已有保险柜或柜内数据，不能直接恢复；请先导出备份，并在新机或已清空的数据目录中恢复';
    if (/backup\.too-large/i.test(cleaned)) return '备份超过大小上限（载荷 64 MiB / 约 100 MiB 容器 / 2048 个文件）';
    if (/backup\.closure/i.test(cleaned)) return '备份闭包不完整（缺少必要的设备或密文数据条目）';
    if (/backup\.io/i.test(cleaned)) return '备份文件或目录读写失败，请检查路径、权限与磁盘空间';
    if (/backup\.not-found/i.test(cleaned)) return '找不到指定的备份文件';
    if (/sync\.restore-guard/i.test(cleaned)) return '当前不处于恢复后的旧同步身份保护态，无需放弃旧身份';
    if (/workspace\.recovery-denied/i.test(cleaned)) return base;
    // 渲染层经 preload 拿到的 Error 可能只有说明文本（稳定码已被剥离到 err.code），
    // 因此对工作区稳定码对应的中文说明同时提供匹配，避免退回原始技术文案。
    if (/安全码不匹配|安全码不一致/.test(cleaned)) return '安全码不一致，已拒绝，未写入目录或登记设备';
    if (/尚未连接平台服务器|尚未连接|需要 --server/.test(cleaned)) return '尚未连接平台服务器，请先登录账号';
    if (/撤销本机设备需要 keystore 口令/.test(cleaned)) return '撤销本机设备需要 keystore 口令';
    if (/工作区密钥尚未解锁|本地工作区密钥尚未解锁|需要 --keystore-password-file/.test(cleaned)) return '本地工作区密钥文件不可用或尚未解锁，请检查 keystore 口令与文件';
    if (/轮换 pending|处于轮换 pending|轮换未完成期间禁止/.test(cleaned)) return '工作区正在轮换密钥，完成前只读；请完成轮换后重试';
    if (/历史 epoch 的信封|没有该历史 epoch/.test(cleaned)) return '当前设备未获该历史内容的密钥信封，无法读取旧 epoch 内容';
    if (/当前 epoch 的信封|缺少当前 epoch/.test(cleaned)) return '当前设备缺少该 epoch 的密钥信封，请重新登记或恢复';
    if (/恢复码、保管人码或恢复包不正确|解封恢复包失败|恢复包不正确/.test(cleaned)) return '恢复码、保管人码或恢复包不正确，无法解封';
    if (/恢复请求过于频繁/.test(cleaned)) return '恢复请求过于频繁，请稍后再试';
    if (/工作区已处于轮换 pending|移除成员并强制轮换/.test(cleaned)) return '工作区正在轮换密钥，完成前只读；请完成轮换后重试';
    if (/不能移除或降级最后一个 Owner|last-owner/.test(cleaned)) return '不能移除或降级最后一个 Owner，请先指定其他 Owner';
    if (/设备 (已被撤销|凭证摘要|公钥)|当前设备不在目录|workspace\.device-revoked/.test(cleaned)) return '该设备已被撤销或不在工作区目录中，请重新登记设备或联系管理员';
    if (/本地状态\/keystore 已存在|拒绝覆盖/.test(cleaned)) return '本机已有工作区账号状态或密钥文件，不能覆盖；新设备请使用「登记新设备」，或先在空数据目录中恢复';
    if (/账号根恢复套件/.test(cleaned)) return '账号根恢复套件无效、口令不正确或与服务端登记信息不一致';
    if (/不是工作区 active 成员|需要 Owner\/Admin/.test(cleaned)) return '当前账号角色或设备无权执行该工作区操作';
    if (/目录校验失败|目录链|previousSha256|目录版本/.test(cleaned)) return '工作区目录校验失败或操作不符合目录规则';
    if (/对象容器|对象 keyEpoch|objectKey|对象 epoch/.test(cleaned)) return '对象格式、密钥版本或完整性校验失败，无法读取或写入';
    if (/对象容器超过 16 MiB|超过 16 MiB/.test(cleaned)) return '对象超过 16 MiB 上限，请拆分或缩小后重试';
    if (/metadata 超过 8 KiB/.test(cleaned)) return '工作区配额或元数据大小超过限制';
    if (/服务端地址|登录用户名或口令为空/.test(cleaned)) return '请填写正确的服务器地址（http(s)://host[:port]）、账号与登录口令';
    if (/登录账号与本地状态账号不一致/.test(cleaned)) return '登录账号与本地工作区状态账号不一致，请检查账号或数据目录';
    if (/workspace\.keystore-unseal/i.test(cleaned)) return '本地密钥口令不正确，请重新输入';
    if (/workspace\.keystore/i.test(cleaned)) return '本地工作区密钥文件不可用或尚未解锁，请检查 keystore 口令与文件';
    if (/workspace\.state-exists/i.test(cleaned)) return '本机已有工作区账号状态或密钥文件，不能覆盖；新设备请使用「登记新设备」，或先在空数据目录中恢复';
    if (/workspace\.state/i.test(cleaned)) return '本地工作区状态缺失或损坏，请检查数据目录或重新登记/恢复设备';
    if (/workspace\.approval-denied/i.test(cleaned)) return '安全码不一致，已拒绝，未写入目录或登记设备';
    if (/workspace\.device-revoked/i.test(cleaned)) return '该设备已被撤销或不在工作区目录中，请重新登记设备或联系管理员';
    if (/workspace\.device-credential/i.test(cleaned)) return '设备凭证/目录包无效或与当前账号、设备不匹配';
    if (/workspace\.rotation-pending/i.test(cleaned)) return '工作区正在轮换密钥，完成前只读；请完成轮换后重试';
    if (/workspace\.rotation-incomplete/i.test(cleaned)) return '工作区轮换尚未完成，请重试或按恢复引导处理';
    if (/workspace\.history-denied/i.test(cleaned)) return '当前设备未获该历史内容的密钥信封，无法读取旧 epoch 内容';
    if (/workspace\.key-unavailable/i.test(cleaned)) return '当前设备缺少该 epoch 的密钥信封，请重新登记或恢复';
    if (/workspace\.key-envelope|workspace\.key-epoch/i.test(cleaned)) return '密钥信封或 epoch 校验失败，已拒绝操作';
    if (/workspace\.recovery-rate-limited/i.test(cleaned)) return '恢复请求过于频繁，请稍后再试';
    if (/rotateFromNow=true 需要恢复码输入|rotate-from-now 需要/.test(cleaned)) return 'rotateFromNow=true 需要恢复码输入（填写恢复码 + 保管人码，或留空选择恢复码文件）';
    if (/workspace\.recovery-conflict/i.test(cleaned)) return '当前工作区恢复状态发生冲突，请刷新后重试或按恢复引导续跑';
    if (/workspace\.recovery-claim|workspace\.recovery/i.test(cleaned)) return '恢复流程未完成：请核对恢复码/保管人码与当前工作区状态后重试';
    if (/workspace\.recovery-unseal|workspace\.recovery-shares/i.test(cleaned)) return '恢复码、保管人码或恢复包不正确，无法解封';
    if (/account\.root-recovery/i.test(cleaned)) return '账号根恢复套件无效、口令不正确或与服务端登记信息不一致';
    if (/workspace\.last-owner/i.test(cleaned)) return '不能移除或降级最后一个 Owner，请先指定其他 Owner';
    if (/workspace\.invite-pending/i.test(cleaned)) return '邀请状态已变化，请刷新邀请列表后重试';
    if (/workspace\.quota/i.test(cleaned)) return '工作区配额或元数据大小超过限制';
    if (/workspace\.object-too-large/i.test(cleaned)) return '对象超过 16 MiB 上限，请拆分或缩小后重试';
    if (/workspace\.object-conflict/i.test(cleaned)) return '对象版本冲突，请刷新对象列表后重试';
    if (/workspace\.object/i.test(cleaned)) return '对象格式、密钥版本或完整性校验失败，无法读取或写入';
    if (/workspace\.forbidden/i.test(cleaned)) return '当前账号角色或设备无权执行该工作区操作';
    if (/workspace\.directory/i.test(cleaned)) return '工作区目录校验失败或操作不符合目录规则';
    if (/workspace\.plugin-(not-installed|unavailable|disabled|permission)/i.test(cleaned)) return '插件未安装、未启用或未获授权，无法保存工作区插件作用域配置';
    if (/workspace\.request-replay/i.test(cleaned)) return '设备请求被判定为重放，请重试';
    if (/workspace\.request/i.test(cleaned)) return '设备请求签名校验失败，请检查本机设备凭证与时间';
    if (/workspace\.shape|workspace\.unsupported/i.test(cleaned)) return '提交的数据格式不受支持或字段非法';
    if (/workspace\.http|platform\.unavailable/i.test(cleaned)) return '连接平台服务器失败或服务暂不可用，请检查地址与网络后重试';
    if (/auth\.invalid-credentials/i.test(cleaned)) return '账号或登录口令不正确';
    if (/auth\.required/i.test(cleaned)) return '尚未连接平台服务器，请先登录账号';
    if (/auth\.rate-limited/i.test(cleaned)) return '登录尝试过于频繁，请稍后再试';
    if (/workspace\.io/i.test(cleaned)) return '工作区文件读写失败，请检查路径、权限与磁盘空间';
    if (/workspace\.host/i.test(cleaned)) return '当前宿主不支持工作区 E2EE 面板（需桌面宿主；Web 工作台见 ADR 0107）';
    if (/workspace\.cli/i.test(cleaned)) return base;
    const prefixed = cleaned.match(/^[a-z0-9_.-]+:\s*(.+)$/i);
    return prefixed ? prefixed[1].trim() : cleaned;
  }

  let toastTimer = null;
  function showToast(message, kind) {
    const box = document.getElementById('product-toast');
    if (!box) return;
    box.textContent = message;
    box.className = 'product-toast' + (kind === 'error' ? ' error' : kind === 'success' ? ' success' : '');
    box.hidden = false;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { box.hidden = true; }, kind === 'error' ? 5200 : 3600);
  }

  function rememberProfile(id) {
    try { if (id) localStorage.setItem(STORAGE_KEY, id); } catch (_) { /* 忽略 */ }
  }

  function clearRememberedProfile() {
    try { localStorage.removeItem(STORAGE_KEY); } catch (_) { /* 忽略 */ }
  }

  function rememberedProfile() {
    try { return localStorage.getItem(STORAGE_KEY) || ''; } catch (_) { return ''; }
  }

  function layoutOf(profile) {
    return profile && profile.layouts && profile.layouts.desktop ? profile.layouts.desktop : null;
  }

  function productProfiles() {
    const profiles = (app.state && app.state.profiles) || [];
    // F4/F5：首屏布局归主题；场景（profile）是插件与配置的可选搭配，不再要求自带布局。
    return profiles.filter((p) => p && typeof p.id === 'string' && p.id);
  }

  function availableBundles() {
    const bundles = (app.state && app.state.bundles) || [];
    // 场景是可选搭配（插件 + 配置）；首屏布局归主题，不再要求场景自带布局。
    return bundles.filter((b) => b && !b.error && b.manifest);
  }

  function activeTheme() {
    const ts = app.themesState;
    if (!ts || !Array.isArray(ts.themes) || !ts.themes.length) return null;
    return ts.themes.find((t) => t.id === ts.activeThemeId) || ts.themes[0] || null;
  }

  function themeValues(theme) {
    const out = {};
    for (const setting of ((theme && theme.settings) || [])) out[setting.key] = setting.default;
    const values = (theme && theme.values) || {};
    for (const [key, value] of Object.entries(values)) out[key] = value;
    return out;
  }

  function applyThemeTemplate(text) {
    const theme = activeTheme();
    if (!theme || typeof text !== 'string') return text;
    const values = themeValues(theme);
    return text.replace(/\{\{\s*settings\.([a-zA-Z0-9_-]+)\s*\}\}/g, (_, key) => (
      values[key] === undefined || values[key] === null ? '' : String(values[key])
    ));
  }

  function applyThemeChrome() {
    const html = document.documentElement;
    const theme = activeTheme();
    if (!theme) {
      html.removeAttribute('data-theme-id');
      html.removeAttribute('data-theme-density');
      for (const key of (app.appliedThemeTokens || [])) html.style.removeProperty(key);
      app.appliedThemeTokens = [];
      return;
    }
    html.dataset.themeId = theme.id;
    const values = themeValues(theme);
    if (values.density) html.dataset.themeDensity = String(values.density);
    else html.removeAttribute('data-theme-density');
    const tokens = (theme.tokens && typeof theme.tokens === 'object') ? theme.tokens : {};
    for (const key of (app.appliedThemeTokens || [])) {
      if (!(key in tokens)) html.style.removeProperty(key);
    }
    const applied = [];
    for (const [key, value] of Object.entries(tokens)) {
      if (!/^--[a-z0-9-]+$/i.test(key)) continue;
      html.style.setProperty(key, String(value));
      applied.push(key);
    }
    app.appliedThemeTokens = applied;
  }

  function pluginManifest(sourceId) {
    const source = ((app.state && app.state.available) || []).find((s) => s && s.sourceId === sourceId);
    return source && source.manifest ? source.manifest : null;
  }

  function isRemoteOffline(plugin) {
    return Boolean(
      plugin && plugin.manifest && plugin.manifest.runs === 'remote-entry' &&
      app.state && app.state.host && app.state.host.networkAvailable === false
    );
  }

  function pluginMeta(plugin) {
    const m = plugin.manifest;
    const data = m.data || {};
    const where = DATA_WHERE_LABELS[data.where] || data.where || '未声明';
    const op = data.operator ? ` · 运营者 ${data.operator}` : '';
    if (m.runs === 'remote-entry') {
      const offline = isRemoteOffline(plugin);
      return `远程入口 · 数据在${where}${op} · 联网地址 ${m.remoteEndpoint || '未声明'} · ${offline ? '当前离线不可用' : '在线'}`;
    }
    return `本机插件 · 数据在${where}${op}`;
  }

  async function openConsole() {
    if (window.hivepost && typeof window.hivepost.openConsole === 'function') {
      try {
        await window.hivepost.openConsole();
        return;
      } catch (err) {
        showToast(`打开控制台失败：${err && err.message ? err.message : String(err)}`, 'error');
        return;
      }
    }
    window.open('/', '_blank', 'noopener');
  }

  /* ===== 顶栏 ===== */

  function renderHeader() {
    const header = document.getElementById('product-header');
    if (!header) return;
    header.replaceChildren();

    const brand = el('div', 'product-brand');
    brand.appendChild(el('span', 'product-mark', shellBrand.mark));
    brand.appendChild(el('span', 'product-wordmark', shellBrand.name));
    header.appendChild(brand);

    const state = app.state;
    const offline = Boolean(state && state.host && state.host.networkAvailable === false);
    const current = state
      ? productProfiles().find((p) => p.id === app.selectedProfileId) || null
      : null;
    const theme = activeTheme();
    const activeApp = activeAppItem();
    // 应用主题激活时标题用应用名；否则沿用场景名/主题名（默认主题首屏）。
    const headerName = activeApp ? activeApp.name : (current ? current.name : (theme ? theme.name : ''));
    document.title = headerName ? `${headerName} · ${shellBrand.name}` : shellBrand.name;
    if (headerName) {
      header.appendChild(el('span', 'product-divider'));
      header.appendChild(el('span', 'product-name', headerName));
    }

    const searchBtn = el('button', 'product-search-trigger');
    searchBtn.type = 'button';
    searchBtn.dataset.action = 'command-open';
    searchBtn.setAttribute('aria-label', '搜索记录、附件或运行命令');
    searchBtn.appendChild(icon('search'));
    searchBtn.appendChild(el('span', 'product-search-label', '搜索记录、附件或命令…'));
    const isMac = /Mac|iPhone|iPad/.test(navigator.platform || '');
    searchBtn.appendChild(el('span', 'product-kbd', isMac ? '⌘K' : 'Ctrl K'));
    header.appendChild(searchBtn);

    const right = el('div', 'product-header-right');
    const status = el('span', 'product-status' + (offline ? ' offline' : ''));
    status.setAttribute('role', 'status');
    status.appendChild(el('span', 'product-status-dot'));
    status.appendChild(document.createTextNode(offline ? '本机 · 离线' : '本机 · 正文密文'));
    const lockNote = autoLockLabelProvider ? ` · 无操作 ${autoLockLabelProvider()}后自动锁定` : '';
    status.title = offline ? '本机离线' : `正文与附件密文，标题/金额/人员等元数据随事实日志明文${lockNote}`;
    right.appendChild(status);

    const profiles = state ? productProfiles() : [];
    if (profiles.length > 1) {
      const select = document.createElement('select');
      select.className = 'product-switch';
      select.setAttribute('aria-label', '切换产品');
      for (const p of profiles) {
        const opt = document.createElement('option');
        opt.value = p.id;
        opt.textContent = p.name;
        if (current && p.id === current.id) opt.selected = true;
        select.appendChild(opt);
      }
      select.addEventListener('change', () => {
        app.selectedProfileId = select.value;
        rememberProfile(select.value);
        render();
      });
      right.appendChild(select);
    }

    const appsBtn = el('button', 'product-icon-btn');
    appsBtn.type = 'button';
    appsBtn.dataset.action = 'app-center-open';
    appsBtn.title = '应用中心';
    appsBtn.setAttribute('aria-label', '应用中心');
    appsBtn.appendChild(icon('apps'));
    right.appendChild(appsBtn);

    const themeSceneBtn = el('button', 'product-icon-btn');
    themeSceneBtn.type = 'button';
    themeSceneBtn.dataset.action = 'theme-scene-open';
    themeSceneBtn.title = '主题与场景';
    themeSceneBtn.setAttribute('aria-label', '主题与场景');
    themeSceneBtn.appendChild(icon('layers'));
    right.appendChild(themeSceneBtn);

    const themeBtn = el('button', 'product-icon-btn');
    themeBtn.type = 'button';
    themeBtn.dataset.action = 'theme-toggle';
    themeBtn.title = '切换深浅主题';
    themeBtn.setAttribute('aria-label', '切换深浅主题');
    themeBtn.appendChild(icon(currentTheme() === 'dark' ? 'sun' : 'moon'));
    right.appendChild(themeBtn);

    if (developerToolsEnabled()) {
      const settingsBtn = el('button', 'product-icon-btn');
      settingsBtn.type = 'button';
      settingsBtn.dataset.action = 'dev-settings-open';
      settingsBtn.title = '开发者设置 · 发布签名';
      settingsBtn.setAttribute('aria-label', '开发者设置：发布签名');
      settingsBtn.appendChild(icon('settings'));
      right.appendChild(settingsBtn);
    }

    if (developerToolsEnabled()) {
      const workspaceBtn = el('button', 'product-icon-btn');
      workspaceBtn.type = 'button';
      workspaceBtn.dataset.action = 'workspace-open';
      workspaceBtn.title = '工作区';
      workspaceBtn.setAttribute('aria-label', '工作区');
      workspaceBtn.appendChild(icon('users'));
      right.appendChild(workspaceBtn);
    }

    const syncBtn = el('button', 'product-icon-btn');
    syncBtn.type = 'button';
    syncBtn.dataset.action = 'sync-open';
    syncBtn.title = '同步与设备';
    syncBtn.setAttribute('aria-label', '同步与设备');
    syncBtn.appendChild(icon('rotate'));
    right.appendChild(syncBtn);

    if (developerToolsEnabled()) {
      const recoveryBtn = el('button', 'product-icon-btn');
      recoveryBtn.type = 'button';
      recoveryBtn.dataset.action = 'recovery-open';
      recoveryBtn.title = '云恢复与主设备提升';
      recoveryBtn.setAttribute('aria-label', '云恢复与主设备提升');
      recoveryBtn.appendChild(icon('key'));
      right.appendChild(recoveryBtn);
    }

    const backupBtn = el('button', 'product-icon-btn');
    backupBtn.type = 'button';
    backupBtn.dataset.action = 'backup-open';
    backupBtn.title = '备份与恢复';
    backupBtn.setAttribute('aria-label', '备份与恢复');
    backupBtn.appendChild(icon('download'));
    right.appendChild(backupBtn);

    const consoleBtn = el('button', 'product-console-btn');
    consoleBtn.type = 'button';
    consoleBtn.dataset.action = 'open-console';
    consoleBtn.appendChild(el('span', '', '控制台'));
    consoleBtn.appendChild(icon('external'));
    right.appendChild(consoleBtn);
    header.appendChild(right);
  }

  function currentTheme() {
    try { return document.documentElement.dataset.theme || 'light'; } catch (_) { return 'light'; }
  }

  function toggleTheme() {
    const next = currentTheme() === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('hivepost.product.theme', next); } catch (_) { /* 忽略 */ }
    renderHeader();
  }

  function initTheme() {
    let theme = 'light';
    try {
      const saved = localStorage.getItem('hivepost.product.theme');
      if (saved === 'dark' || saved === 'light') theme = saved;
    } catch (_) { /* 忽略 */ }
    document.documentElement.dataset.theme = theme;
  }

  /* ===== 布局渲染（组件契约同宿主目录：stack/row/heading/text/plugin-panel/plugin-run） ===== */

  function renderNode(node, profile) {
    const type = node && node.type;
    const props = (node && node.props) || {};
    if (type === 'stack' || type === 'row') {
      const box = el('div', `product-node ${type === 'stack' ? 'product-stack' : 'product-row'}${props.gap ? ` gap-${props.gap}` : ''}`);
      for (const child of (node.children || [])) box.appendChild(renderNode(child, profile));
      return box;
    }
    if (type === 'heading') {
      const level = Math.min(3, Math.max(1, Number(props.level || 1)));
      return el(`h${level}`, `product-heading product-h${level} product-node`, applyThemeTemplate(props.text || ''));
    }
    if (type === 'text') {
      return el('p', `product-text product-node${props.tone ? ` tone-${props.tone}` : ''}`, applyThemeTemplate(props.text || ''));
    }
    if (type === 'plugin-panel' || type === 'plugin-run') {
      return renderPluginCard(type, props, profile);
    }
    if (components[type]) return components[type](node, profile);
    const fallback = el('div', 'product-card product-node');
    fallback.appendChild(el('p', 'product-hint', `宿主未提供组件：${type || '未知'}`));
    return fallback;
  }

  function appendConsoleLink(parent, label) {
    const btn = el('button', 'product-inline-link', label);
    btn.type = 'button';
    btn.dataset.action = 'open-console';
    parent.appendChild(btn);
  }

  function permissionListEl(permIds, manifest) {
    const list = el('ul', 'product-missing-perms');
    for (const permId of permIds) {
      const perm = ((manifest && manifest.permissions) || []).find((item) => item.id === permId);
      const label = PERMISSION_LABELS[permId] || permId;
      list.appendChild(el(
        'li',
        '',
        perm && perm.why ? `${label}：${perm.why}` : `${label}：当前版本未声明该权限，依赖它的功能不可用`
      ));
    }
    return list;
  }

  function missingActionsEl(pluginId, count, consoleLabel) {
    const actions = el('div', 'product-card-actions');
    const grantBtn = el('button', 'product-btn primary small', `授权缺的 ${count} 项并启用`);
    grantBtn.type = 'button';
    grantBtn.dataset.action = 'product-grant-missing';
    grantBtn.dataset.plugin = pluginId;
    actions.appendChild(grantBtn);
    const consoleLink = el('button', 'product-inline-link', consoleLabel || '去控制台授权并启用');
    consoleLink.type = 'button';
    consoleLink.dataset.action = 'open-console';
    actions.appendChild(consoleLink);
    return actions;
  }

  function appendDegradedNotice(parent, installed) {
    const missing = Array.isArray(installed.missingPermissions) ? installed.missingPermissions : [];
    if (!missing.length) return;
    const box = el('div', 'product-degraded-banner');
    box.appendChild(el('p', 'product-update-perms-title', `已启用，但有 ${missing.length} 项权限未授予（功能级降级）`));
    box.appendChild(el('p', 'product-degraded-lead', '权限只影响依赖它的功能，插件仍在运行、没有损坏：'));
    box.appendChild(permissionListEl(missing, installed.manifest));
    const blockedFeatures = (Array.isArray(installed.features) ? installed.features : [])
      .filter((feature) => Array.isArray(feature.missing) && feature.missing.length);
    if (blockedFeatures.length) {
      const list = el('ul', 'product-feature-gates');
      for (const feature of blockedFeatures) {
        const label = feature.label || FEATURE_ID_LABELS[feature.id] || feature.id;
        const missingLabels = feature.missing.map((id) => PERMISSION_LABELS[id] || id).join('、');
        list.appendChild(el('li', '', `${label}：缺 ${missingLabels}`));
      }
      box.appendChild(list);
    }
    box.appendChild(missingActionsEl(installed.manifest.id, missing.length, '去控制台处理'));
    parent.appendChild(box);
  }

  // F5/F6：应用清单（`app.open`）声明的打开载荷是目标插件的不透明运行输入；
  // 布局节点显式写了 input 时以布局为准。优先按当前激活主题匹配应用，其次用主题视图附带的 app。
  function activeAppItem() {
    const activeId = app.themesState && app.themesState.activeThemeId;
    return appCatalog().find((item) => item && item.theme === activeId) || null;
  }

  function openPayloadInput(pluginId) {
    const appView = activeAppItem() || (app.themesState && app.themesState.app) || null;
    if (!appView || !appView.open || !appView.open.payload || appView.open.plugin !== pluginId) return '';
    try { return JSON.stringify(appView.open.payload); } catch (_) { return ''; }
  }

  function renderPluginCard(type, props, profile) {
    const isRun = type === 'plugin-run';
    const pluginId = String(props.pluginId || '');
    const installed = (app.state.installed || []).find((p) => p.manifest && p.manifest.id === pluginId);
    const effective = (profile && (profile.effectivePluginIds || profile.pluginIds)) || [];
    const inProfile = effective.includes(pluginId);
    const card = el('article', 'product-card product-node');
    const head = el('div', 'product-card-head');
    const title = props.title || (installed && installed.manifest.name) || pluginId;
    head.appendChild(el('h3', 'product-card-title', title));
    if (installed) {
      const offline = isRemoteOffline(installed);
      head.appendChild(el('p', 'product-card-meta', pluginMeta(installed)));
      if (offline) card.classList.add('is-offline');
    }
    card.appendChild(head);

    const blocked = (message, tone, linkLabel = '到控制台处理') => {
      card.appendChild(el('p', `product-hint${tone ? ` ${tone}` : ''}`, message));
      appendConsoleLink(card, linkLabel);
      return card;
    };

    if (!installed) {
      card.appendChild(el('p', 'product-hint', `插件未安装：${pluginId}。可到「主题与场景」启用包含它的场景，或到控制台安装。`));
      if (availableBundles().length) {
        const sceneBtn = el('button', 'product-inline-link', '打开「主题与场景」');
        sceneBtn.type = 'button';
        sceneBtn.dataset.action = 'theme-scene-open';
        card.appendChild(sceneBtn);
      }
      appendConsoleLink(card, '到控制台安装');
      return card;
    }
    if (!inProfile) return blocked(`插件不在当前配置：${pluginId}`);
    appendPendingUpdateBanner(card, installed);
    if (!installed.enabled) {
      const missing = Array.isArray(installed.missingPermissions) ? installed.missingPermissions : [];
      if (missing.length) {
        const actionLabel = isRun ? '运行' : '打开面板';
        card.appendChild(el(
          'p',
          'product-hint warn',
          `插件「${title}」已停用，还缺 ${missing.length} 项权限——授权并启用后才能${actionLabel}，插件本身没有损坏：`
        ));
        card.appendChild(permissionListEl(missing, installed.manifest));
        card.appendChild(missingActionsEl(pluginId, missing.length));
        return card;
      }
      return blocked(
        isRun ? '插件尚未启用，启用后才能按组合运行。' : '插件尚未启用，启用后才能打开面板。',
        '',
        '去控制台启用'
      );
    }
    const offline = isRemoteOffline(installed);
    const featureId = isRun ? (props.kind === 'engine' ? 'engine' : 'app') : 'panel';
    const feature = (Array.isArray(installed.features) ? installed.features : [])
      .find((item) => item.id === featureId);
    if (feature && feature.unavailableReason === 'missing-permissions') {
      const missing = Array.isArray(installed.missingPermissions) ? installed.missingPermissions : [];
      const need = (Array.isArray(feature.missing) ? feature.missing : [])
        .map((id) => PERMISSION_LABELS[id] || id).join('、');
      const actionLabel = isRun ? '运行' : '打开面板';
      const featureLabel = feature.label || FEATURE_ID_LABELS[featureId] || featureId;
      card.appendChild(el(
        'p',
        'product-hint warn',
        `插件「${title}」已启用，但「${featureLabel}」需要的${need ? ` ${need} ` : '权限'}尚未授予，暂不能${actionLabel}；其余功能照常（功能级降级）：`
      ));
      card.appendChild(permissionListEl(missing, installed.manifest));
      card.appendChild(missingActionsEl(pluginId, missing.length));
      return card;
    }
    if (feature && feature.unavailableReason === 'remote-offline') {
      return blocked('当前离线，远程入口不可用。', 'warn');
    }
    if (installed.degraded || (installed.missingPermissions || []).length) {
      appendDegradedNotice(card, installed);
    }

    if (!isRun) {
      if (!installed.hasPanel) return blocked('该插件没有面板入口。');
      if (offline) return blocked('当前离线，远程入口面板不可用。', 'warn');
      const body = el('div', 'product-panel-body');
      const loading = el('p', 'product-panel-loading', '正在加载面板…');
      const frame = document.createElement('iframe');
      frame.className = 'product-panel-frame';
      frame.hidden = true;
      frame.setAttribute('sandbox', 'allow-scripts');
      frame.setAttribute('referrerpolicy', 'no-referrer');
      frame.title = title;
      body.appendChild(loading);
      body.appendChild(frame);
      card.appendChild(body);
      loadPanel(pluginId, body, frame, loading);
      return card;
    }

    const textarea = (props.hideInput === true) ? null : document.createElement('textarea');
    if (textarea) {
      textarea.className = 'product-run-input';
      textarea.rows = 2;
      textarea.setAttribute('aria-label', `${title} 输入`);
      textarea.value = (typeof props.input === 'string' && props.input.trim()) ? props.input : openPayloadInput(pluginId);
      textarea.disabled = offline;
      card.appendChild(textarea);
    }

    const actions = el('div', 'product-run-actions');
    const runBtn = el('button', 'product-btn primary', props.button || (props.kind === 'engine' ? '运行引擎' : '运行应用'));
    runBtn.type = 'button';
    runBtn.dataset.action = 'run-plugin';
    runBtn.dataset.kind = props.kind === 'engine' ? 'engine' : 'app';
    runBtn.dataset.plugin = pluginId;
    runBtn.dataset.profile = profile.id;
    runBtn.dataset.label = props.label || 'layout.txt';
    runBtn.dataset.defaultLabel = runBtn.textContent;
    if (offline) runBtn.disabled = true;
    actions.appendChild(runBtn);
    actions.appendChild(el(
      'span',
      'product-run-note',
      offline
        ? '当前离线，远程入口不可用'
        : (props.kind === 'engine' ? 'WASM 沙箱 · 按当前配置运行' : 'QuickJS 沙箱 · 按当前配置运行')
    ));
    card.appendChild(actions);

    const result = el('pre', 'product-result');
    result.hidden = true;
    const viewBox = el('div', 'product-view');
    viewBox.hidden = true;
    const error = el('p', 'product-error');
    error.hidden = true;
    error.setAttribute('role', 'alert');
    card.appendChild(result);
    card.appendChild(viewBox);
    card.appendChild(error);
    return card;
  }

  // 壳的通用插件呈现契约：插件输出的 output.view 可声明 card / notice 由壳渲染；
  // 未声明或未知类型回退到原始 JSON（result pre），不针对具体插件写分支。
  function renderPluginViewNode(root, view) {
    if (!view || typeof view !== 'object') return false;
    if (view.type === 'card') {
      const card = el('article', 'product-view-card');
      const head = el('div', 'product-view-card-head');
      if (view.badge) head.appendChild(el('span', 'product-view-badge', String(view.badge)));
      if (view.title) head.appendChild(el('h4', 'product-view-title', String(view.title)));
      if (head.childNodes.length) card.appendChild(head);
      if (view.subtitle) card.appendChild(el('p', 'product-view-subtitle', String(view.subtitle)));
      const lines = Array.isArray(view.lines) ? view.lines : [];
      if (lines.length) {
        const body = el('div', 'product-view-lines');
        for (const line of lines) body.appendChild(el('p', 'product-view-line', String(line)));
        card.appendChild(body);
      }
      if (view.footer) card.appendChild(el('p', 'product-view-footer', String(view.footer)));
      root.appendChild(card);
      return true;
    }
    if (view.type === 'notice') {
      const tone = ['info', 'warn', 'danger'].includes(String(view.tone)) ? String(view.tone) : 'info';
      const box = el('div', `product-view-notice tone-${tone}`);
      if (view.title) box.appendChild(el('p', 'product-view-notice-title', String(view.title)));
      if (view.text) box.appendChild(el('p', 'product-view-notice-text', String(view.text)));
      root.appendChild(box);
      return true;
    }
    return false;
  }

  function renderPluginResult(viewBox, pre, result) {
    const output = result && typeof result === 'object' ? result.output : null;
    const view = output && typeof output === 'object' ? output.view : null;
    viewBox.replaceChildren();
    const rendered = view ? renderPluginViewNode(viewBox, view) : false;
    if (!rendered) {
      viewBox.hidden = true;
      if (pre) {
        pre.hidden = false;
        pre.textContent = JSON.stringify(result, null, 2);
      }
      return;
    }
    if (pre) pre.hidden = true;
    const raw = el('pre', 'product-result-raw', JSON.stringify(result, null, 2));
    const details = el('details', 'product-view-raw');
    details.appendChild(el('summary', '', '查看原始结果'));
    details.appendChild(raw);
    viewBox.appendChild(details);
    viewBox.hidden = false;
  }

  async function loadPanel(pluginId, body, frame, loading) {
    try {
      const res = await request('POST', `/api/plugins/${encodeURIComponent(pluginId)}/open`, {});
      if (!res || typeof res.html !== 'string') throw new Error('宿主没有返回面板内容');
      loading.hidden = true;
      frame.srcdoc = res.html;
      frame.hidden = false;
    } catch (err) {
      loading.hidden = true;
      const box = el('div', 'product-panel-error');
      box.appendChild(el('p', 'product-hint danger', `面板打开失败：${err && err.message ? err.message : String(err)}`));
      appendConsoleLink(box, '到控制台处理');
      body.appendChild(box);
    }
  }

  async function runPlugin(btn) {
    if (btn.disabled) return;
    const card = btn.closest('.product-card');
    if (!card) return;
    const input = card.querySelector('.product-run-input');
    const pre = card.querySelector('.product-result');
    const viewBox = card.querySelector('.product-view');
    const errBox = card.querySelector('.product-error');
    const kind = btn.dataset.kind === 'engine' ? 'engine' : 'app';
    const pluginId = btn.dataset.plugin || '';
    const profileId = btn.dataset.profile || '';
    const label = btn.dataset.label || 'layout.txt';
    const defaultLabel = btn.dataset.defaultLabel || '运行';
    const text = input ? input.value : openPayloadInput(pluginId);
    btn.disabled = true;
    btn.textContent = '运行中…';
    if (errBox) { errBox.hidden = true; errBox.textContent = ''; }
    if (pre) pre.hidden = true;
    if (viewBox) { viewBox.hidden = true; viewBox.replaceChildren(); }
    try {
      const path = kind === 'engine'
        ? `/api/profiles/${encodeURIComponent(profileId)}/plugins/${encodeURIComponent(pluginId)}/engine/run`
        : `/api/profiles/${encodeURIComponent(profileId)}/plugins/${encodeURIComponent(pluginId)}/app/run`;
      const res = await request('POST', path, kind === 'engine' ? { label, input: text } : { input: text });
      if (res && res.state) app.state = res.state;
      const result = res ? res.result : null;
      if (viewBox) renderPluginResult(viewBox, pre, result);
      else if (pre) {
        pre.hidden = false;
        pre.textContent = JSON.stringify(result, null, 2);
      }
    } catch (err) {
      const msg = err && err.message ? err.message : String(err);
      if (errBox) { errBox.hidden = false; errBox.textContent = msg; }
      showToast(`运行失败：${msg}`, 'error');
    } finally {
      btn.disabled = false;
      btn.textContent = defaultLabel;
    }
  }

  function shortFingerprint(fp) {
    const text = String(fp || '');
    return text ? `${text.slice(0, 12)}…` : '未知';
  }

  function appendPendingUpdateBanner(parent, installed) {
    const pu = installed.pendingUpdate;
    if (!pu) return;
    const cur = installed.manifest || {};
    const next = pu.manifest || {};
    const added = Array.isArray(pu.permissionsAdded) ? pu.permissionsAdded : [];
    const removed = Array.isArray(pu.permissionsRemoved) ? pu.permissionsRemoved : [];
    const trust = pu.trust || null;
    const banner = el('div', 'product-update-banner');
    const head = el('div', 'product-update-head');
    head.appendChild(el('span', 'product-update-chip', '待确认更新'));
    head.appendChild(el('strong', 'product-update-version', `v${cur.version || '?'} → v${next.version || '?'}`));
    head.appendChild(el('span', 'product-update-source', `来源 ${pu.source || installed.source || '—'}`));
    banner.appendChild(head);
    banner.appendChild(el(
      'p',
      'product-update-lead',
      `新版本已暂存，当前 v${cur.version || '?'} 继续可用；确认后替换为 v${next.version || '?'} 并停用插件，数据保留。`
    ));
    if (added.length) {
      banner.appendChild(el('p', 'product-update-perms-title', `新增权限（${added.length} 项，需重新同意）`));
      const ul = el('ul', 'product-missing-perms product-update-perms');
      for (const permId of added) {
        const perm = (Array.isArray(next.permissions) ? next.permissions : []).find((item) => item.id === permId);
        const label = PERMISSION_LABELS[permId] || permId;
        ul.appendChild(el('li', '', perm && perm.why ? `${label}：${perm.why}` : `${label}：新版本清单未填写用途`));
      }
      banner.appendChild(ul);
    }
    if (removed.length) {
      banner.appendChild(el('p', 'product-update-perms-title', `移除权限（${removed.length} 项）`));
      const ul = el('ul', 'product-update-moved');
      for (const permId of removed) {
        ul.appendChild(el('li', '', PERMISSION_LABELS[permId] || permId));
      }
      banner.appendChild(ul);
    }
    if (trust) {
      const reset = Boolean(trust.reset);
      const reasonLabel = TRUST_REASON_LABELS[trust.reason] || trust.reason || '信任变更';
      const box = el('div', `product-update-trust${reset ? ' reset' : ''}`);
      box.appendChild(el('strong', '', `${reset ? '信任重置' : '密钥轮换通知'}：${reasonLabel}`));
      let text = '发布者信任信息发生变化。';
      if (trust.reason === 'publisher-changed') {
        text = `发布者从 ${trust.previousPublisherId || '未知'} 变为 ${trust.publisherId || '未知'}。确认后将清空全部授权并停用，需重新同意。`;
      } else if (trust.reason === 'control-changed') {
        text = `控制权代次从 ${trust.previousControlEpoch ?? '?'} 变为 ${trust.publisherControlEpoch ?? '?'}。确认后将清空全部授权并停用，需重新同意。`;
      } else if (trust.reason === 'key-rotated') {
        text = `发布者密钥已轮换（${shortFingerprint(trust.previousKeyFingerprint)} → ${shortFingerprint(trust.keyFingerprint)}），仅通知，不重置已有授权。`;
      }
      box.appendChild(el('p', '', text));
      banner.appendChild(box);
    }
    const reset = Boolean(trust && trust.reset);
    const nextCount = Array.isArray(next.permissions) ? next.permissions.length : 0;
    const follow = reset
      ? (nextCount
        ? `确认后插件停用且缺 ${nextCount} 项权限；用「授权缺的 ${nextCount} 项并启用」恢复（也可仅启用，但相关功能不可用；数据保留）。`
        : '确认后插件停用；该版本未声明权限，在控制台重新启用即可。')
      : (added.length
        ? `确认后新增的 ${added.length} 项权限不会自动授予，插件停用；用「授权缺的 ${added.length} 项并启用」继续。`
        : '确认后插件停用，在控制台重新启用即可。');
    banner.appendChild(el('p', 'product-update-follow', follow));
    const actions = el('div', 'product-update-actions');
    const confirm = el('button', 'product-btn primary small', '确认更新');
    confirm.type = 'button';
    confirm.dataset.action = 'product-update-confirm';
    confirm.dataset.plugin = cur.id;
    const discard = el('button', 'product-btn ghost small', '丢弃');
    discard.type = 'button';
    discard.dataset.action = 'product-update-discard';
    discard.dataset.plugin = cur.id;
    actions.appendChild(confirm);
    actions.appendChild(discard);
    banner.appendChild(actions);
    parent.appendChild(banner);
  }

  async function confirmProductUpdate(pluginId, button) {
    if (!pluginId) return;
    const installed = (app.state.installed || []).find((p) => p.manifest && p.manifest.id === pluginId);
    const pu = installed && installed.pendingUpdate;
    if (!installed || !pu) return;
    const fromVersion = (installed.manifest && installed.manifest.version) || '?';
    const toVersion = (pu.manifest && pu.manifest.version) || '?';
    if (button) { button.disabled = true; button.textContent = '正在应用…'; }
    try {
      const st = await request('POST', `/api/plugins/${encodeURIComponent(pluginId)}/update/confirm`, {});
      if (st && st.installed) app.state = st;
      else app.state = await request('GET', '/api/state');
      render();
      const after = (app.state.installed || []).find((p) => p.manifest && p.manifest.id === pluginId);
      if (after && (after.missingPermissions || []).length) {
        showToast(`已应用 v${toVersion}；插件已停用且缺 ${after.missingPermissions.length} 项权限——点「授权缺的 ${after.missingPermissions.length} 项并启用」恢复`, 'info');
      } else {
        showToast(`已应用更新 v${fromVersion} → v${toVersion}，插件已停用，重新启用即可`, 'success');
      }
    } catch (err) {
      if (button) { button.disabled = false; button.textContent = '确认更新'; }
      showToast(`更新没有完成：${humanizeError(err)}`, 'error');
    }
  }

  async function discardProductUpdate(pluginId, button) {
    if (!pluginId) return;
    if (button) { button.disabled = true; button.textContent = '正在丢弃…'; }
    try {
      const st = await request('POST', `/api/plugins/${encodeURIComponent(pluginId)}/update/discard`, {});
      if (st && st.installed) app.state = st;
      else app.state = await request('GET', '/api/state');
      render();
      showToast('已丢弃暂存更新，当前版本继续使用', 'info');
    } catch (err) {
      if (button) { button.disabled = false; button.textContent = '丢弃'; }
      showToast(`丢弃没有完成：${humanizeError(err)}`, 'error');
    }
  }

  async function grantMissingInProduct(pluginId, button) {
    if (!pluginId) return;
    const installed = (app.state.installed || []).find((p) => p.manifest && p.manifest.id === pluginId);
    if (!installed) return;
    const missing = Array.isArray(installed.missingPermissions) ? installed.missingPermissions : [];
    if (!missing.length) return;
    if (button) { button.disabled = true; button.textContent = '正在授权并启用…'; }
    try {
      const body = installed.manifest && installed.manifest.runs === 'remote-entry' ? { tier: 'once' } : {};
      for (const permId of missing) {
        await request('POST', `/api/plugins/${encodeURIComponent(pluginId)}/permissions/${encodeURIComponent(permId)}/grant`, body);
      }
      await request('POST', `/api/plugins/${encodeURIComponent(pluginId)}/enable`, {});
      app.state = await request('GET', '/api/state');
      render();
      showToast(`已授予 ${missing.length} 项权限并启用插件`, 'success');
    } catch (err) {
      if (button) { button.disabled = false; button.textContent = `授权缺的 ${missing.length} 项并启用`; }
      showToast(`授权没有完成：${humanizeError(err)}`, 'error');
    }
  }

  /* ===== 主区状态 ===== */

  function renderError(root) {
    const card = el('section', 'product-state-card');
    card.appendChild(el('h1', '', '产品暂时打不开'));
    card.appendChild(el('p', '', app.error || '宿主状态读取失败。'));
    const actions = el('div', 'product-state-actions');
    const retry = el('button', 'product-btn primary', '重试');
    retry.type = 'button';
    retry.dataset.action = 'reload-state';
    const consoleBtn = el('button', 'product-btn ghost', '打开框架控制台');
    consoleBtn.type = 'button';
    consoleBtn.dataset.action = 'open-console';
    actions.appendChild(retry);
    actions.appendChild(consoleBtn);
    card.appendChild(actions);
    root.appendChild(card);
  }

  function renderOnboarding(root) {
    const section = el('section', 'product-onboarding');
    section.appendChild(el('div', 'product-onboarding-mark', shellBrand.mark));
    section.appendChild(el('h1', 'product-onboarding-title', '从场景开始'));
    section.appendChild(el(
      'p',
      'product-onboarding-desc',
      '场景 = 插件 + 主题（首屏布局）。启用一个场景后，这里就会按它的主题渲染首屏；启用前会先向你说明每个插件申请的权限。'
    ));
    const bundles = app.state ? availableBundles() : [];
    if (bundles.length) {
      const list = el('div', 'product-bundle-list');
      for (const bundle of bundles) {
        const m = bundle.manifest;
        const row = el('article', 'product-bundle-row');
        const info = el('div', 'product-bundle-info');
        info.appendChild(el('h2', 'product-bundle-name', m.name || bundle.sourceId));
        const plugins = Array.isArray(m.plugins) ? m.plugins.length : 0;
        const profileName = (m.profile && m.profile.name) || '';
        info.appendChild(el(
          'p',
          'product-bundle-meta',
          `v${m.version || '0.1.0'}${profileName ? ` · ${profileName}` : ''} · ${plugins} 个插件 · 带桌面布局`
        ));
        row.appendChild(info);
        const btn = el('button', 'product-btn primary small', '启用这个场景');
        btn.type = 'button';
        btn.dataset.action = 'bundle-choose';
        btn.dataset.bundle = bundle.sourceId;
        row.appendChild(btn);
        list.appendChild(row);
      }
      section.appendChild(list);
    } else {
      section.appendChild(el('p', 'product-hint', '没有找到可用的场景。可以先到控制台安装插件并配置场景。'));
    }
    const foot = el('div', 'product-onboarding-foot');
    foot.appendChild(el('span', 'product-onboarding-note', '之后随时可以在控制台调整场景、插件与权限。'));
    const restoreBtn = el('button', 'product-btn ghost small');
    restoreBtn.type = 'button';
    restoreBtn.dataset.action = 'backup-restore-open';
    restoreBtn.appendChild(icon('download'));
    restoreBtn.appendChild(document.createTextNode('从整柜备份恢复'));
    foot.appendChild(restoreBtn);
    const consoleBtn = el('button', 'product-btn ghost small', '打开框架控制台');
    consoleBtn.type = 'button';
    consoleBtn.dataset.action = 'open-console';
    foot.appendChild(consoleBtn);
    section.appendChild(foot);
    root.appendChild(section);
  }

  function renderProduct(root, profile) {
    const theme = activeTheme();
    const themeLayout = theme && theme.layout && theme.layout.root ? theme.layout : null;
    const profileLayout = profile ? layoutOf(profile) : null;
    const layout = themeLayout || (profileLayout ? profileLayout.layout : null);
    const wrap = el('div', 'product-layout');
    if (layout && layout.root) {
      wrap.appendChild(renderNode(layout.root, profile || {}));
    } else {
      wrap.appendChild(el('p', 'product-hint', '没有可用的主题或布局，请到「主题与场景」检查。'));
    }
    const meta = [];
    if (theme) meta.push(`主题：${theme.name}${theme.version ? ` · v${theme.version}` : ''}`);
    if (profile) meta.push(`场景：${profile.name}`);
    const appView = activeAppItem() || (app.themesState && app.themesState.app);
    if (appView && appView.name) meta.push(`应用：${appView.name}`);
    meta.push('只读渲染');
    wrap.appendChild(el('div', 'product-footer-meta', meta.join(' · ')));
    root.appendChild(wrap);
    for (const hook of mountHooks) {
      try { hook(wrap); } catch (err) { console.error(err); }
    }
  }

  function render() {
    const header = document.getElementById('product-header');
    const root = document.getElementById('product-root');
    if (!header || !root) return;
    header.replaceChildren();
    root.replaceChildren();

    if (app.phase === 'loading' || !app.state) {
      renderHeader();
      root.appendChild(el('div', 'product-loading', '正在打开产品…'));
      return;
    }
    if (app.phase === 'error') {
      renderHeader();
      renderError(root);
      return;
    }

    const profiles = productProfiles();
    let current = profiles.find((p) => p.id === app.selectedProfileId) || null;
    if (!current && profiles.length) {
      let fromQuery = '';
      try { fromQuery = new URLSearchParams(location.search).get('profile') || ''; } catch (_) { fromQuery = ''; }
      current = profiles.find((p) => p.id === fromQuery)
        || profiles.find((p) => p.id === rememberedProfile())
        || null;
    }
    // 应用主题优先用应用场景对应的配置（场景仍是可选项：默认主题没有场景也能独立渲染）。
    if (!current) {
      const activeApp = activeAppItem();
      if (activeApp) {
        const pid = appProfileId(activeApp);
        current = profiles.find((p) => p.id === pid) || null;
      }
    }
    app.selectedProfileId = current ? current.id : null;

    renderHeader();
    const theme = activeTheme();
    if (!current && !theme) {
      renderOnboarding(root);
      return;
    }
    renderProduct(root, current || null);
  }

  /* ===== 主题与场景（可选）：主题独立于插件/场景，首屏默认走当前主题 ===== */

  function themeSettingRow(setting, values) {
    const row = el('div', 'theme-setting-row');
    const label = el('label', 'theme-setting-label', setting.label || setting.key);
    row.appendChild(label);
    let input;
    if (setting.kind === 'select') {
      input = document.createElement('select');
      input.className = 'theme-setting-input';
      for (const opt of (setting.options || [])) {
        const node = document.createElement('option');
        node.value = opt.value;
        node.textContent = opt.label || opt.value;
        if (String(values[setting.key]) === String(opt.value)) node.selected = true;
        input.appendChild(node);
      }
    } else if (setting.kind === 'boolean') {
      input = document.createElement('input');
      input.type = 'checkbox';
      input.checked = Boolean(values[setting.key]);
    } else {
      input = document.createElement('input');
      input.type = 'text';
      input.className = 'theme-setting-input';
      input.maxLength = 200;
      input.value = values[setting.key] === undefined || values[setting.key] === null ? '' : String(values[setting.key]);
    }
    input.dataset.themeSetting = setting.key;
    row.appendChild(input);
    if (setting.help) row.appendChild(el('span', 'theme-setting-help', setting.help));
    return row;
  }

  function renderThemeSceneDialog() {
    const dialog = document.getElementById('product-dialog');
    if (!dialog) return;
    dialog.replaceChildren();
    const body = el('div', 'product-dialog-body');
    const title = el('h2', 'product-dialog-title', '主题与场景');
    title.id = 'product-dialog-title';
    body.appendChild(title);
    body.appendChild(el(
      'p',
      'product-dialog-intro',
      '主题决定首屏布局、样式与可调设置；场景是可选的插件与配置搭配，启用前会先说明每个插件申请的权限。'
    ));

    const theme = activeTheme();
    const themeSection = el('section', 'theme-scene-section');
    themeSection.appendChild(el('h3', 'theme-section-title', `主题${theme ? ` · ${theme.name}` : ''}`));
    if (theme) {
      if (theme.description) themeSection.appendChild(el('p', 'product-hint', theme.description));
      const themes = (app.themesState && Array.isArray(app.themesState.themes)) ? app.themesState.themes : [];
      if (themes.length > 1) {
        const switcher = el('div', 'theme-switch-list');
        for (const item of themes) {
          const btn = el('button', 'product-btn small' + (item.id === theme.id ? ' primary' : ' ghost'), item.id === theme.id ? `${item.name}（当前）` : `使用主题：${item.name}`);
          btn.type = 'button';
          btn.dataset.action = 'theme-activate';
          btn.dataset.theme = item.id;
          btn.disabled = Boolean(app.busy) || item.id === theme.id;
          switcher.appendChild(btn);
        }
        themeSection.appendChild(switcher);
      }
      const values = themeValues(theme);
      const settings = Array.isArray(theme.settings) ? theme.settings : [];
      for (const setting of settings) themeSection.appendChild(themeSettingRow(setting, values));
      if (settings.length) {
        const save = el('button', 'product-btn small primary', app.busy ? '正在保存…' : '保存主题设置');
        save.type = 'button';
        save.dataset.action = 'theme-settings-save';
        save.disabled = Boolean(app.busy);
        themeSection.appendChild(save);
      }
    } else {
      themeSection.appendChild(el('p', 'product-hint', '没有可用主题。'));
    }
    body.appendChild(themeSection);

    const sceneSection = el('section', 'theme-scene-section');
    sceneSection.appendChild(el('h3', 'theme-section-title', '场景（可选）'));
    const bundles = app.state ? availableBundles() : [];
    if (bundles.length) {
      const list = el('div', 'product-bundle-list');
      for (const bundle of bundles) {
        const m = bundle.manifest;
        const row = el('article', 'product-bundle-row');
        const info = el('div', 'product-bundle-info');
        info.appendChild(el('h2', 'product-bundle-name', m.name || bundle.sourceId));
        const plugins = Array.isArray(m.plugins) ? m.plugins.length : 0;
        const profileName = (m.profile && m.profile.name) || '';
        info.appendChild(el(
          'p',
          'product-bundle-meta',
          `v${m.version || '0.1.0'}${profileName ? ` · ${profileName}` : ''} · ${plugins} 个插件`
        ));
        row.appendChild(info);
        const btn = el('button', 'product-btn small', '启用这个场景');
        btn.type = 'button';
        btn.dataset.action = 'bundle-choose';
        btn.dataset.bundle = bundle.sourceId;
        btn.disabled = Boolean(app.busy);
        row.appendChild(btn);
        list.appendChild(row);
      }
      sceneSection.appendChild(list);
    } else {
      sceneSection.appendChild(el('p', 'product-hint', '没有可用场景；默认主题已可直接使用，插件可稍后再装。'));
    }
    body.appendChild(sceneSection);
    dialog.appendChild(body);

    const foot = el('div', 'product-dialog-foot');
    const close = el('button', 'product-btn ghost', '关闭');
    close.type = 'button';
    close.dataset.action = 'theme-scene-close';
    foot.appendChild(close);
    dialog.appendChild(foot);
    if (!dialog.open) dialog.showModal();
  }

  function openThemeSceneDialog() {
    renderThemeSceneDialog();
  }

  async function saveThemeSettingsFromDialog() {
    const theme = activeTheme();
    const dialog = document.getElementById('product-dialog');
    if (!theme || !dialog || app.busy) return;
    const values = {};
    for (const field of dialog.querySelectorAll('[data-theme-setting]')) {
      const key = field.dataset.themeSetting;
      values[key] = field.type === 'checkbox' ? field.checked : field.value;
    }
    app.busy = true;
    try {
      app.themesState = await request('POST', '/api/themes/settings', { themeId: theme.id, values });
      applyThemeChrome();
      render();
      renderThemeSceneDialog();
      showToast('主题设置已保存', 'success');
    } catch (err) {
      showToast(`保存主题设置失败：${humanizeError(err)}`, 'error');
    } finally {
      app.busy = false;
    }
  }

  async function activateThemeFromDialog(themeId) {
    if (!themeId || app.busy) return;
    app.busy = true;
    try {
      app.themesState = await request('POST', '/api/themes/active', { themeId });
      applyThemeChrome();
      render();
      renderThemeSceneDialog();
      showToast('已切换主题', 'success');
    } catch (err) {
      showToast(`切换主题失败：${humanizeError(err)}`, 'error');
    } finally {
      app.busy = false;
    }
  }

  /* ===== 应用中心：应用 = 主题 + 插件 + 清单打开载荷；壳只按清单呈现与启用 ===== */

  function appCatalog() {
    return (app.appsState && Array.isArray(app.appsState.apps)) ? app.appsState.apps : [];
  }

  function installedPluginView(pluginId) {
    return ((app.state && app.state.installed) || [])
      .find((p) => p.manifest && p.manifest.id === pluginId) || null;
  }

  function appThemeView(appItem) {
    const list = (app.themesState && Array.isArray(app.themesState.themes)) ? app.themesState.themes : [];
    return list.find((t) => t.id === appItem.theme) || null;
  }

  function appIsActive(appItem) {
    return Boolean(appItem && app.themesState && app.themesState.activeThemeId === appItem.theme);
  }

  function appProfileId(appItem) {
    const bundles = (app.state && app.state.bundles) || [];
    if (appItem.scene) {
      const bundle = bundles.find((b) => b && b.sourceId === appItem.scene && b.manifest);
      if (bundle && bundle.manifest.profile && bundle.manifest.profile.id) return bundle.manifest.profile.id;
    }
    const ids = Array.isArray(appItem.plugins) ? appItem.plugins : [];
    const profiles = (app.state && app.state.profiles) || [];
    const hit = profiles.find((p) => (
      Array.isArray(p.effectivePluginIds) && ids.every((id) => p.effectivePluginIds.includes(id))
    ));
    return hit ? hit.id : '';
  }

  function appStatus(appItem) {
    const ids = Array.isArray(appItem.plugins) ? appItem.plugins : [];
    let ready = 0;
    let missingInstall = 0;
    let needPermission = 0;
    let disabled = 0;
    for (const id of ids) {
      const inst = installedPluginView(id);
      if (!inst) { missingInstall += 1; continue; }
      const missing = Array.isArray(inst.missingPermissions) ? inst.missingPermissions.length : 0;
      if (!inst.enabled && missing > 0) { needPermission += 1; continue; }
      if (!inst.enabled) { disabled += 1; continue; }
      ready += 1;
    }
    return {
      total: ids.length,
      ready,
      missingInstall,
      needPermission,
      disabled,
      enabled: ids.length > 0 && ready === ids.length
    };
  }

  function appSceneAvailable(appItem) {
    if (!appItem || !appItem.scene) return null;
    const bundles = (app.state && app.state.bundles) || [];
    return bundles.find((b) => b && b.sourceId === appItem.scene && b.manifest && !b.error) || null;
  }

  function appStatusBadge(appItem) {
    if (appIsActive(appItem)) return ['当前使用中', 'active'];
    const st = appStatus(appItem);
    if (st.enabled) return ['已启用', 'ready'];
    if (st.needPermission > 0) return ['待授权', 'warn'];
    return ['未启用', 'idle'];
  }

  function renderAppCenterDialog() {
    const dialog = document.getElementById('product-dialog');
    if (!dialog) return;
    dialog.replaceChildren();
    const body = el('div', 'product-dialog-body');
    const title = el('h2', 'product-dialog-title', '应用中心');
    title.id = 'product-dialog-title';
    body.appendChild(title);
    body.appendChild(el(
      'p',
      'product-dialog-intro',
      '应用 = 主题 + 插件 + 打开方式 的现成组合。启用时会先列出插件申请的权限，由你确认；启用后首屏切到应用自己的主题。'
    ));
    const apps = appCatalog();
    const currentTheme = activeTheme();
    if (currentTheme && !apps.some((item) => appIsActive(item))) {
      body.appendChild(el('p', 'product-app-current', `当前首屏：${currentTheme.name}（默认工作台）`));
    }
    if (!apps.length) {
      body.appendChild(el('p', 'product-hint', '还没有可用的应用。把应用清单目录放到应用目录，或设置 HIVEPOST_APPS_DIR 即可出现在这里。'));
    } else {
      const list = el('div', 'product-app-list');
      for (const appItem of apps) {
        const card = el('article', 'product-app-card' + (appIsActive(appItem) ? ' is-active' : ''));
        const head = el('div', 'product-app-head');
        head.appendChild(el('span', 'product-app-icon', String(appItem.icon || String(appItem.name || '应').slice(0, 1))));
        const info = el('div', 'product-app-info');
        const nameRow = el('div', 'product-app-name-row');
        nameRow.appendChild(el('h3', 'product-app-name', String(appItem.name || appItem.id)));
        if (appItem.version) nameRow.appendChild(el('span', 'product-app-version', `v${appItem.version}`));
        const [statusText, statusTone] = appStatusBadge(appItem);
        nameRow.appendChild(el('span', `product-app-status tone-${statusTone}`, statusText));
        info.appendChild(nameRow);
        if (appItem.description) info.appendChild(el('p', 'product-app-desc', String(appItem.description)));
        const themeView = appThemeView(appItem);
        const sceneView = appSceneAvailable(appItem);
        const metaParts = [];
        if (themeView) metaParts.push(`主题：${themeView.name}`);
        if (sceneView) metaParts.push(`场景：${sceneView.manifest.name || appItem.scene}`);
        metaParts.push(`插件 ${Array.isArray(appItem.plugins) ? appItem.plugins.length : 0} 个`);
        info.appendChild(el('p', 'product-app-meta', metaParts.join(' · ')));
        head.appendChild(info);
        card.appendChild(head);

        const st = appStatus(appItem);
        if (!st.enabled && st.needPermission > 0) {
          card.appendChild(el('p', 'product-hint warn', `还有 ${st.needPermission} 个插件待授权，启用应用时会一并请你确认。`));
        }
        const actions = el('div', 'product-app-actions');
        if (appIsActive(appItem)) {
          const current = el('button', 'product-btn primary small', '当前使用中');
          current.type = 'button';
          current.disabled = true;
          actions.appendChild(current);
        } else if (st.enabled) {
          const open = el('button', 'product-btn primary small', '打开应用');
          open.type = 'button';
          open.dataset.action = 'app-open';
          open.dataset.app = appItem.id;
          actions.appendChild(open);
        } else {
          const enable = el('button', 'product-btn primary small', app.busy ? '正在启用…' : '启用应用');
          enable.type = 'button';
          enable.dataset.action = 'app-enable';
          enable.dataset.app = appItem.id;
          enable.disabled = Boolean(app.busy) || !appItem.scene || !sceneView;
          actions.appendChild(enable);
          if (!appItem.scene || !sceneView) {
            actions.appendChild(el('span', 'product-app-note', '缺少可用的场景配置，暂时不能一键启用'));
          }
        }
        card.appendChild(actions);
        list.appendChild(card);
      }
      body.appendChild(list);
    }

    const foot = el('div', 'product-dialog-foot product-app-foot');
    const defaultTheme = defaultThemeId();
    if (app.themesState && app.themesState.activeThemeId && defaultTheme && app.themesState.activeThemeId !== defaultTheme) {
      const back = el('button', 'product-btn ghost small', '回到默认工作台');
      back.type = 'button';
      back.dataset.action = 'app-default-theme';
      back.disabled = Boolean(app.busy);
      foot.appendChild(back);
    }
    const more = el('button', 'product-btn ghost small', '主题与场景设置');
    more.type = 'button';
    more.dataset.action = 'theme-scene-open';
    foot.appendChild(more);
    const close = el('button', 'product-btn small', '关闭');
    close.type = 'button';
    close.dataset.action = 'app-center-close';
    foot.appendChild(close);
    body.appendChild(foot);
    dialog.appendChild(body);
    if (!dialog.open) dialog.showModal();
  }

  // 默认主题：主题清单里 default=true 的项（无则取首项），由宿主主题视图下发，壳不写死任何主题 id。
  function defaultThemeId() {
    const themes = (app.themesState && Array.isArray(app.themesState.themes)) ? app.themesState.themes : [];
    const found = themes.find((t) => t && t.default) || themes[0];
    return found ? found.id : '';
  }

  function openAppCenter() {
    if (app.phase !== 'ready') return;
    renderAppCenterDialog();
  }

  async function openAppFromCenter(appId) {
    const appItem = appCatalog().find((item) => item.id === appId);
    if (!appItem || app.busy) return;
    app.busy = true;
    try {
      app.themesState = await request('POST', '/api/themes/active', { themeId: appItem.theme });
      const profileId = appProfileId(appItem);
      if (profileId) {
        app.selectedProfileId = profileId;
        rememberProfile(profileId);
      }
      app.busy = false;
      applyThemeChrome();
      const dialog = document.getElementById('product-dialog');
      if (dialog && dialog.open) dialog.close();
      render();
      showToast(`已打开应用「${appItem.name}」`, 'success');
    } catch (err) {
      app.busy = false;
      showToast(`打开应用失败：${humanizeError(err)}`, 'error');
    }
  }

  async function revertDefaultThemeFromAppCenter() {
    if (app.busy) return;
    app.busy = true;
    try {
      app.themesState = await request('POST', '/api/themes/active', { themeId: defaultThemeId() });
      app.selectedProfileId = null;
      clearRememberedProfile();
      app.busy = false;
      applyThemeChrome();
      render();
      renderAppCenterDialog();
      showToast('已回到默认工作台', 'success');
    } catch (err) {
      app.busy = false;
      showToast(`切换失败：${humanizeError(err)}`, 'error');
    }
  }

  async function enableAppFromCenter(appId) {
    const appItem = appCatalog().find((item) => item.id === appId);
    if (!appItem || app.busy) return;
    const scene = appSceneAvailable(appItem);
    if (!appItem.scene || !scene) {
      showToast('这个应用缺少可用的场景配置，暂时不能一键启用', 'error');
      return;
    }
    app.pendingAppId = appItem.id;
    openConsent(appItem.scene, appItem);
  }

  /* ===== 首次启用：权限知情同意 ===== */

  function openConsent(bundleId, appItem) {
    const bundle = ((app.state && app.state.bundles) || [])
      .find((b) => b && b.sourceId === bundleId && b.manifest && !b.error);
    if (!bundle) {
      app.pendingAppId = null;
      showToast('找不到这个场景，数据可能已变化，请重试', 'error');
      return;
    }
    const m = bundle.manifest;
    const pluginIds = Array.isArray(m.plugins) ? m.plugins : [];
    app.consent = {
      bundleId: bundle.sourceId,
      name: m.name || bundle.sourceId,
      profileId: (m.profile && m.profile.id) || '',
      profileName: (m.profile && m.profile.name) || '',
      appId: appItem ? appItem.id : '',
      appName: appItem ? String(appItem.name || appItem.id) : '',
      plugins: pluginIds.map((id) => ({ id, manifest: pluginManifest(id) }))
    };
    renderConsentDialog();
  }

  function renderConsentDialog() {
    const dialog = document.getElementById('product-dialog');
    const c = app.consent;
    if (!dialog || !c) return;
    dialog.replaceChildren();
    const body = el('div', 'product-dialog-body');
    const title = el('h2', 'product-dialog-title', '启用前请确认权限');
    title.id = 'product-dialog-title';
    body.appendChild(title);
    body.appendChild(el(
      'p',
      'product-dialog-intro',
      c.appName
        ? `即将启用应用「${c.appName}」${c.profileName ? `（配置：${c.profileName}）` : ''}。下面是它将用到的插件与权限，逐条说明来自插件清单；启用后首屏会切换到应用的主题。`
        : `即将启用场景「${c.name}」${c.profileName ? `（配置：${c.profileName}）` : ''}。下面是它将安装的插件与申请的权限，逐条说明来自插件清单。`
    ));

    let hasMissing = false;
    for (const item of c.plugins) {
      const block = el('section', 'product-consent-plugin');
      const head = el('div', 'product-consent-plugin-head');
      if (!item.manifest) {
        hasMissing = true;
        head.appendChild(el('span', 'product-consent-plugin-name', item.id));
        head.appendChild(el('span', 'product-consent-plugin-meta', '找不到插件清单'));
        block.appendChild(head);
        block.appendChild(el('p', 'product-hint danger', '这个场景引用的插件不在可用插件目录里，暂时不能从产品壳启用。请到控制台检查。'));
        body.appendChild(block);
        continue;
      }
      const pm = item.manifest;
      const data = pm.data || {};
      const where = DATA_WHERE_LABELS[data.where] || data.where || '未声明';
      const runs = pm.runs === 'remote-entry' ? '远程入口' : '本机插件';
      const op = data.operator ? ` · 运营者 ${data.operator}` : '';
      head.appendChild(el('span', 'product-consent-plugin-name', pm.name || item.id));
      head.appendChild(el('span', 'product-consent-plugin-meta', `v${pm.version || '0.1.0'} · ${runs} · 数据在${where}${op}`));
      block.appendChild(head);
      const perms = Array.isArray(pm.permissions) ? pm.permissions : [];
      if (!perms.length) {
        block.appendChild(el('p', 'product-consent-none', '不需要额外权限。'));
      } else {
        for (const perm of perms) {
          const row = el('div', 'product-consent-perm');
          row.appendChild(el('span', 'product-consent-perm-label', PERMISSION_LABELS[perm.id] || perm.id || '权限'));
          row.appendChild(el('span', 'product-consent-perm-why', perm.why || '清单未填写理由'));
          block.appendChild(row);
        }
      }
      body.appendChild(block);
    }

    body.appendChild(el(
      'p',
      'product-dialog-note',
      '确认后宿主会安装该场景的插件、按内核推荐档位授予上述权限并启用；远程入口插件没有默认档，只能「仅这一次」。之后可在框架控制台随时撤销或停用。'
    ));
    const err = el('p', 'product-dialog-error');
    err.id = 'consent-error';
    err.hidden = true;
    err.setAttribute('role', 'alert');
    body.appendChild(err);
    dialog.appendChild(body);

    const foot = el('div', 'product-dialog-foot');
    const cancel = el('button', 'product-btn ghost', '取消');
    cancel.type = 'button';
    cancel.dataset.action = 'consent-cancel';
    const confirm = el('button', 'product-btn primary', '同意并启用');
    confirm.type = 'button';
    confirm.dataset.action = 'consent-confirm';
    if (hasMissing) confirm.disabled = true;
    foot.appendChild(cancel);
    foot.appendChild(confirm);
    dialog.appendChild(foot);
    if (!dialog.open) dialog.showModal();
  }

  function closeConsentAndRender() {
    const dialog = document.getElementById('product-dialog');
    app.consent = null;
    app.pendingAppId = null;
    if (dialog && dialog.open) dialog.close();
    if (app.state) render();
  }

  async function confirmConsent() {
    const c = app.consent;
    if (!c || app.busy) return;
    const dialog = document.getElementById('product-dialog');
    const confirmBtn = dialog ? dialog.querySelector('[data-action="consent-confirm"]') : null;
    const cancelBtn = dialog ? dialog.querySelector('[data-action="consent-cancel"]') : null;
    const errBox = dialog ? dialog.querySelector('#consent-error') : null;
    const setBusy = (busy) => {
      app.busy = busy;
      if (confirmBtn) {
        confirmBtn.disabled = busy;
        confirmBtn.textContent = busy ? '正在启用…' : '同意并启用';
      }
      if (cancelBtn) cancelBtn.disabled = busy;
    };
    if (errBox) { errBox.hidden = true; errBox.textContent = ''; }
    setBusy(true);
    let profileId = c.profileId;
    try {
      await request('POST', `/api/bundles/${encodeURIComponent(c.bundleId)}/apply`, {});
      let st = await request('GET', '/api/state');
      app.state = st;
      const profile = (st.profiles || []).find((p) => p.id === c.profileId)
        || (st.profiles || []).find((p) => p.name === c.profileName)
        || null;
      if (profile) profileId = profile.id;
      const pluginIds = profile && Array.isArray(profile.pluginIds) && profile.pluginIds.length
        ? profile.pluginIds
        : c.plugins.map((item) => item.id);
      for (const pluginId of pluginIds) {
        const installed = (st.installed || []).find((p) => p.manifest && p.manifest.id === pluginId);
        if (!installed) continue;
        const perms = Array.isArray(installed.manifest.permissions) ? installed.manifest.permissions : [];
        for (const perm of perms) {
          const already = Array.isArray(installed.grantedPermissions) && installed.grantedPermissions.includes(perm.id);
          if (already) continue;
          const body = installed.manifest.runs === 'remote-entry' ? { tier: 'once' } : {};
          await request('POST', `/api/plugins/${encodeURIComponent(pluginId)}/permissions/${encodeURIComponent(perm.id)}/grant`, body);
        }
        if (!installed.enabled) {
          await request('POST', `/api/plugins/${encodeURIComponent(pluginId)}/enable`, {});
        }
      }
      st = await request('GET', '/api/state');
      app.state = st;
      app.selectedProfileId = profileId;
      rememberProfile(profileId);
      // 从应用中心启用：确认授权后一并切到应用自己的主题，实现“一键启用并打开”。
      const pendingApp = c.appId ? appCatalog().find((item) => item.id === c.appId) : null;
      if (pendingApp) {
        try {
          app.themesState = await request('POST', '/api/themes/active', { themeId: pendingApp.theme });
          applyThemeChrome();
        } catch (_) { /* 主题切换失败不撤销已完成的启用，用户可在主题里手动切换 */ }
        app.pendingAppId = null;
      }
      app.busy = false;
      const ready = Boolean((st.profiles || []).some((p) => p.id === profileId));
      if (dialog && dialog.open) dialog.close();
      app.consent = null;
      render();
      const profileNow = (st.profiles || []).find((p) => p.id === profileId);
      showToast(
        pendingApp
          ? `已启用并打开应用「${pendingApp.name}」`
          : (ready
            ? `已启用场景「${(profileNow && profileNow.name) || c.profileName || c.name}」`
            : `场景「${c.name}」已应用，但还没有生成对应配置，请到控制台检查`),
        ready ? 'success' : 'info'
      );
    } catch (err) {
      const msg = err && err.message ? err.message : String(err);
      try {
        app.state = await request('GET', '/api/state');
      } catch (_) { /* 保持旧状态 */ }
      app.busy = false;
      if (errBox) { errBox.hidden = false; errBox.textContent = `启用没有完成：${msg}`; }
      if (confirmBtn) { confirmBtn.disabled = false; confirmBtn.textContent = '重试启用'; }
      if (cancelBtn) cancelBtn.disabled = false;
      if (app.state) {
        if (!productProfiles().some((p) => p.id === app.selectedProfileId)) {
          const fallback = productProfiles().find((p) => p.id === profileId);
          if (fallback) app.selectedProfileId = fallback.id;
        }
        renderHeader();
      }
    }
  }


  async function loadState(initial) {
    if (initial) {
      app.phase = 'loading';
      render();
    }
    try {
      const [state, themes, appsList] = await Promise.all([
        request('GET', '/api/state'),
        request('GET', '/api/themes').catch(() => null),
        request('GET', '/api/apps').catch(() => null)
      ]);
      app.state = state;
      app.themesState = themes;
      app.appsState = appsList;
      applyThemeChrome();
      app.phase = 'ready';
      app.error = '';
      render();
    } catch (err) {
      app.phase = 'error';
      app.error = err && err.message ? err.message : String(err);
      render();
    }
  }

  document.addEventListener('click', async (event) => {
    const target = event.target.closest('[data-action]');
    if (!target) return;
    const action = target.dataset.action;
    try {
      if (action === 'open-console') {
        event.preventDefault();
        await openConsole();
        return;
      }
      if (action === 'app-center-open') {
        event.preventDefault();
        openAppCenter();
        return;
      }
      if (action === 'app-center-close') {
        event.preventDefault();
        const dialog = document.getElementById('product-dialog');
        if (dialog && dialog.open) dialog.close();
        return;
      }
      if (action === 'app-open') {
        event.preventDefault();
        await openAppFromCenter(target.dataset.app || '');
        return;
      }
      if (action === 'app-enable') {
        event.preventDefault();
        await enableAppFromCenter(target.dataset.app || '');
        return;
      }
      if (action === 'app-default-theme') {
        event.preventDefault();
        await revertDefaultThemeFromAppCenter();
        return;
      }
      if (action === 'theme-scene-open') {
        event.preventDefault();
        openThemeSceneDialog();
        return;
      }
      if (action === 'theme-scene-close') {
        const dialog = document.getElementById('product-dialog');
        if (dialog && dialog.open) dialog.close();
        return;
      }
      if (action === 'theme-settings-save') {
        event.preventDefault();
        await saveThemeSettingsFromDialog();
        return;
      }
      if (action === 'theme-activate') {
        event.preventDefault();
        await activateThemeFromDialog(target.dataset.theme || '');
        return;
      }
      if (action === 'reload-state') {
        await loadState(true);
        return;
      }
      if (action === 'bundle-choose') {
        openConsent(target.dataset.bundle || '');
        return;
      }
      if (action === 'consent-cancel') {
        if (app.busy) return;
        closeConsentAndRender();
        return;
      }
      if (action === 'consent-confirm') {
        await confirmConsent();
        return;
      }
      if (action === 'run-plugin') {
        await runPlugin(target);
        return;
      }
      if (action === 'product-update-confirm') {
        await confirmProductUpdate(target.dataset.plugin || '', target);
        return;
      }
      if (action === 'product-update-discard') {
        await discardProductUpdate(target.dataset.plugin || '', target);
        return;
      }
      if (action === 'product-grant-missing') {
        await grantMissingInProduct(target.dataset.plugin || '', target);
        return;
      }
      if (action === 'theme-toggle') {
        toggleTheme();
        return;
      }
    } catch (err) {
      console.error('[product-shell] action failed:', err); (window.__shellErrors = window.__shellErrors || []).push(String((err && err.stack) || err));
      showToast(humanizeError(err), 'error');
    }
  });

  const S = {
    app, el, icon, bridge, request, humanizeError, showToast, render, loadState,
    applyThemeChrome, applyThemeTemplate, themeValues, activeTheme, developerToolsEnabled, initTheme,
    openConsole, openThemeSceneDialog, saveThemeSettingsFromDialog, activateThemeFromDialog,
    openAppCenter, openAppFromCenter, revertDefaultThemeFromAppCenter, enableAppFromCenter,
    openConsent, confirmConsent, closeConsentAndRender, runPlugin, grantMissingInProduct,
    confirmProductUpdate, discardProductUpdate, toggleTheme,
    registerRequestInterceptor: (fn) => { requestInterceptors.push(fn); },
    registerComponent: (type, renderFn) => { components[type] = renderFn; },
    onMounted: (fn) => { mountHooks.push(fn); },
    onInit: (fn) => { initHooks.push(fn); },
    setAutoLockLabelProvider: (fn) => { autoLockLabelProvider = fn; },
    setBrand: (next) => { if (next && typeof next === 'object') shellBrand = Object.assign({}, shellBrand, next); },
  };
  window.HivepostShell = S;

  function boot() {
    initTheme();
    for (const hook of initHooks) {
      try { hook(); } catch (err) { console.log('[hivepost-shell] init hook failed: ' + (err && err.message ? err.message : err)); }
    }
    loadState(true);
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
