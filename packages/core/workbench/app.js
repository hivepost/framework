const PERMISSION_LABELS = {
  'read-local': '读本机数据',
  'write-local-file': '写本机文件',
  'write-public-ledger': '写公账',
  'export-external': '导出到外部位置',
  'network': '联网',
  'device-hardware': '调本机硬件'
};

const PERMISSION_SCOPE_INFO = {
  'read-local': { label: '读本机数据', desc: '读用户的柜、读本机文件' },
  'write-local-file': { label: '写本机文件', desc: '往本机写文件（下载到下载目录、保存到指定位置）' },
  'write-public-ledger': { label: '写公账', desc: '把数据写进跨产品共用的那一份' },
  'export-external': { label: '导出到外部位置', desc: '把数据写到本机以外的位置（剪贴板、外部设备等）' },
  'network': { label: '联网', desc: '把数据发出去' },
  'device-hardware': { label: '调本机硬件', desc: '麦克风、摄像头等' }
};

const PERMISSION_SCOPE_ORDER = [
  'read-local',
  'write-local-file',
  'write-public-ledger',
  'export-external',
  'network',
  'device-hardware'
];

const RECOMMENDED_TIERS = {
  'read-local': 'permanent',
  'write-local-file': 'permanent',
  'write-public-ledger': 'permanent',
  'device-hardware': 'permanent',
  'export-external': 'once',
  'network': 'once'
};

const TIER_LABELS = {
  permanent: '永久',
  once: '仅这一次'
};

const STATUS_LABELS = {
  enabled: '已启用',
  disabled: '已停用',
  blocked_host: '宿主缺能力'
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

const CAPABILITY_REASON_LABELS = {
  'no-binding': '仅声明 · 未绑定入口',
  'remote-entry': '远程入口 · 不在本机执行',
  'host-capability': '宿主缺必需能力',
  'plugin-delisted': '平台已下架',
  'advisory-blocked': '严重安全公告拦截',
  'plugin-disabled': '插件未启用',
  'missing-permissions': '缺少权限'
};

const CAPABILITY_SIDE_EFFECT_LABELS = {
  read: '只读',
  'local-write': '写本机',
  external: '外部 / 联网'
};

const TRUST_REASON_LABELS = {
  'publisher-changed': '发布者已变更',
  'control-changed': '控制权已变更',
  'key-rotated': '发布者密钥已轮换'
};

const SOURCE_TYPE_LABELS = {
  official: '官方内置',
  market: '商城',
  sideload: '侧载（开发者通道）',
  created: '自创'
};

const SIGNATURE_STATUS_LABELS = {
  verified: '已验签（发布者注册表）',
  unverified: '未验证'
};

let state = null;
let selectedId = null;
let selectedProfileId = null;
let activeTab = 'overview';
let panelOpenFor = null;
let engineResults = {};
let appResults = {};
let profileRunResults = {};
let lastVaultSecret = null;
let toastTimer = null;
let permissionView = 'by-app';
let selectedPermissionAppId = null;
let selectedPermissionScope = 'read-local';
let factsSearch = '';
let factsTypeFilter = '';
let pluginSubtab = 'installed';
let pluginStatusFilter = 'all';
let pluginSearch = '';
let availableSearch = '';
let frontMode = false;
let editorMode = false;
let editorProviderId = null;
let editorDraft = null;
let editorDraftFor = null;
let editorValidation = { status: 'idle', error: '' };
let editorPanelKey = null;
let editorValidateTimer = null;
let editorValidateSeq = 0;
let editorSaving = false;
let authInfo = null;
let authSubmitting = false;
let jobList = [];
// 个人上下文层（ADR 0051）：口令仅当前页面内存持有，切走标签页/锁定/刷新即清除。
let contextSecret = null;
let contextRecords = [];
let contextGrants = [];
let contextOpenRecordId = null;
let contextOpenContent = null;
// 代理动作闸（ADR 0053）：状态与动作列表由 GET /api/actions 提供。
let actionList = [];
// 模型无关能力面（ADR 0073）：目录、调用记录与按需加载的输入 / 输出详情。
let capabilityCatalog = null;
let capabilityInvocations = [];
let capabilityDetails = {};
let capabilityBusy = false;
let capabilityCatalogError = '';
let capabilityPollTimer = null;
// 发布者注册表与审核台（ADR 0074）：注册表快照 + 审核提交队列。
let registrySnapshot = null;
let reviewSubmissions = [];
let registrySyncStatus = null;
let registrySyncBusy = false;
let registryAnchorBusy = false;
let publisherError = '';
let reviewBusy = false;
let actionGate = null;
let healthReport = null;
let healthRepair = null;
let healthError = '';
let healthLoading = false;
let healthRepairing = false;
// 侧载开发者通道（SRC-01..08）：预检结果、开发者模式与逐项高风险确认只在当前页面内存持有。
let sideloadPreview = null;
let sideloadError = '';
let sideloadBusy = false;
let sideloadInstalling = false;
let sideloadDevMode = false;
let sideloadConfirmed = {};

const VIEW_CAPS = ['view_console', 'view_plugins', 'view_profiles', 'view_vault', 'view_facts', 'view_users'];
const FALLBACK_ROLES = [
  { id: 'admin', label: '管理员', capabilities: [...VIEW_CAPS, 'run_plugins', 'manage_plugins', 'manage_profiles', 'manage_vault', 'manage_users'] },
  { id: 'operator', label: '运维操作员', capabilities: [...VIEW_CAPS, 'run_plugins', 'manage_plugins', 'manage_profiles'] },
  { id: 'viewer', label: '只读访客', capabilities: [...VIEW_CAPS] }
];

function hasCap(cap) {
  if (!authInfo || !authInfo.authRequired) return true;
  if (!authInfo.authenticated) return false;
  const caps = (authInfo.user && authInfo.user.capabilities) || [];
  return caps.includes(cap);
}

function hasAnyCap(caps) {
  return (caps || []).some((cap) => hasCap(cap));
}

const $ = (id) => document.getElementById(id);

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

// 64 位公钥指纹按 8 位一组展示，便于人工逐组核对；输入时忽略空白并归一为小写 hex。
function formatFingerprintGroups(raw) {
  const text = String(raw || '').trim().toLowerCase();
  if (/^[0-9a-f]{64}$/.test(text)) return text.replace(/(.{8})/g, '$1 ').trim();
  return text;
}

function normalizeFingerprintInput(raw) {
  return String(raw || '').replace(/\s+/g, '').toLowerCase();
}

function showToast(message, ms = 2800, type = 'info') {
  const kind = ['info', 'success', 'warning', 'error'].includes(type) ? type : 'info';
  const persistent = kind === 'error' || ms === 0;
  let page = null;
  if (!frontMode && !editorMode) page = [...document.querySelectorAll('.page')].find((el) => !el.hidden);
  let area = null;
  if (frontMode) {
    area = $('front-mode-notices');
  } else if (editorMode) {
    area = $('editor-mode-notices');
  }
  if (!area && page) {
    area = page.querySelector('.wp-notices');
    if (!area) {
      area = document.createElement('div');
      area.className = 'wp-notices';
      const head = page.querySelector('.page-head');
      if (head && head.parentNode === page) head.insertAdjacentElement('afterend', area);
      else page.prepend(area);
    }
  }
  if (!area) area = $('wp-notices');
  if (!area) {
    const el = $('toast');
    if (!el) return;
    el.textContent = message;
    el.hidden = false;
    if (toastTimer) clearTimeout(toastTimer);
    if (!persistent) toastTimer = setTimeout(() => { el.hidden = true; }, ms);
    return;
  }
  document.querySelectorAll('.wp-notices').forEach((n) => {
    if (n !== area) {
      n.hidden = true;
      n.innerHTML = '';
    }
  });
  area.innerHTML = `<div class="notice notice-${kind}" role="${kind === 'error' ? 'alert' : 'status'}"><p>${esc(message)}</p><button class="notice-dismiss" type="button" data-action="dismiss-notice" aria-label="关闭通知">×</button></div>`;
  area.hidden = false;
  if (toastTimer) clearTimeout(toastTimer);
  if (!persistent) {
    toastTimer = setTimeout(() => {
      area.hidden = true;
      area.innerHTML = '';
    }, ms);
  }
}

function remoteDataLine(manifest) {
  const data = manifest.data || {};
  const operator = data.operator ? ` · 运营者 ${data.operator}` : '';
  return `数据在哪：${data.where || 'unknown'}${operator}`;
}

function permissionUseLine(fact) {
  const p = fact.payload || {};
  return [
    p.pluginId || '?',
    PERMISSION_LABELS[p.permission] || p.permission || '?',
    p.action || '?',
    p.tier ? `档位 ${TIER_LABELS[p.tier] || p.tier}` : '',
    p.target ? `目标 ${p.target}` : '',
    p.file ? `文件 ${p.file}` : ''
  ].filter(Boolean).join(' · ');
}

function latestPermissionUse() {
  const facts = (state && state.facts) || [];
  for (let i = facts.length - 1; i >= 0; i -= 1) {
    if (facts[i].type === 'permission.used') return facts[i];
  }
  return null;
}

// Electron 本地桥的 /api/facts 只读查询：与服务器 GET /api/facts 响应形状一致。
function queryFactsLocally(facts, search, type, page, pageSize) {
  const all = Array.isArray(facts) ? facts : [];
  const query = String(search || '').trim().toLowerCase();
  const kind = String(type || '').trim();
  const types = [...new Set(all.map((f) => f.type))].sort();
  const filtered = all.filter((f) => {
    if (kind && f.type !== kind) return false;
    if (!query) return true;
    const payload = JSON.stringify(f.payload || {});
    const hay = `${f.type} #${f.seq} ${f.actor || ''} ${payload}`.toLowerCase();
    return hay.includes(query);
  });
  const size = Math.min(100, Math.max(1, Math.floor(Number(pageSize) || 25)));
  const filteredTotal = filtered.length;
  const totalPages = filteredTotal === 0 ? 1 : Math.ceil(filteredTotal / size);
  const p = Math.min(totalPages, Math.max(1, Math.floor(Number(page) || 1)));
  const items = [...filtered].reverse().slice((p - 1) * size, (p - 1) * size + size);
  return {
    facts: items,
    total: all.length,
    filtered: filteredTotal,
    page: p,
    pageSize: size,
    totalPages,
    types
  };
}

async function bridgeApi(path, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const body = options.body ? JSON.parse(options.body) : {};
  const b = window.hivepost;
  if (method === 'GET' && path === '/api/state') return b.state();
  if (method === 'GET' && path === '/api/host/state/check') return b.checkState();
  if (method === 'POST' && path === '/api/host/state/repair') return b.repairState(Boolean(body.apply));
  if (method === 'GET' && path.startsWith('/api/facts')) {
    const u = new URL(path, 'http://127.0.0.1');
    const s = await b.state();
    return queryFactsLocally(
      s.facts || [],
      u.searchParams.get('search') || '',
      u.searchParams.get('type') || '',
      u.searchParams.get('page') || 1,
      u.searchParams.get('pageSize') || 25
    );
  }
  if (method === 'POST' && path === '/api/plugins/install') return b.install(body.sourceId);
  if (method === 'POST' && path === '/api/sideload/preview') return b.sideloadPreview(body.path);
  if (method === 'POST' && path === '/api/sideload/install') return b.sideloadInstall(body.path, body.artifactSha256, Boolean(body.developerMode), body.highRiskConfirmed || []);
  if (method === 'POST' && path === '/api/plugins/update') return b.update(body.sourceId);
  if (method === 'POST' && path === '/api/plugins/update-path') return b.updateFromPath(body.path);
  let m;
  if (method === 'GET' && path === '/api/registry') return b.registrySnapshot();
  if (method === 'GET' && path === '/api/registry/sync') return b.registrySyncStatus();
  if (method === 'POST' && path === '/api/registry/sync') return b.syncRegistryNow();
  if (method === 'POST' && path === '/api/registry/anchor') return b.adoptRegistryAnchor(body.publisherId, body.keyFingerprint, body.reason);
  if (method === 'GET' && path === '/api/reviews') return b.listReviews();
  if (method === 'POST' && path === '/api/reviews') return b.submitReview(JSON.stringify(body));
  if (method === 'GET' && path === '/api/capabilities') return b.capabilities();
  if (method === 'POST' && path === '/api/capabilities/request') return b.requestCapability(JSON.stringify(body));
  if (method === 'GET' && path === '/api/capabilities/invocations') return b.listCapabilityInvocations();
  if (method === 'GET' && (m = path.match(/^\/api\/capabilities\/invocations\/([^/]+)$/))) {
    return b.capabilityInvocationDetail(decodeURIComponent(m[1]));
  }
  if (method === 'POST' && (m = path.match(/^\/api\/capabilities\/invocations\/([^/]+)\/(approve|deny|execute)$/))) {
    const capId = decodeURIComponent(m[1]);
    if (m[2] === 'approve') return b.decideCapabilityInvocation(capId, true, body.note ?? null);
    if (m[2] === 'deny') return b.decideCapabilityInvocation(capId, false, body.note ?? null);
    return b.executeCapabilityInvocation(capId);
  }
  if (method === 'POST' && (m = path.match(/^\/api\/reviews\/([^/]+)\/(approve|reject)$/))) {
    const subId = decodeURIComponent(m[1]);
    return b.decideReview(subId, m[2] === 'approve', body.note ?? null);
  }
  if (method === 'POST' && (m = path.match(/^\/api\/plugins\/([^/]+)\/update\/confirm$/))) {
    return b.confirmUpdate(decodeURIComponent(m[1]));
  }
  if (method === 'POST' && (m = path.match(/^\/api\/plugins\/([^/]+)\/update\/discard$/))) {
    return b.discardUpdate(decodeURIComponent(m[1]));
  }
  if (method === 'POST' && (m = path.match(/^\/api\/plugins\/([^/]+)\/enable$/))) {
    return b.enable(decodeURIComponent(m[1]));
  }
  if (method === 'POST' && (m = path.match(/^\/api\/plugins\/([^/]+)\/disable$/))) {
    return b.disable(decodeURIComponent(m[1]));
  }
  if (method === 'POST' && (m = path.match(/^\/api\/plugins\/([^/]+)\/uninstall$/))) {
    return b.uninstall(decodeURIComponent(m[1]));
  }
  if (method === 'POST' && (m = path.match(/^\/api\/plugins\/([^/]+)\/permissions\/([^/]+)\/(grant|revoke|deny)$/))) {
    const id = decodeURIComponent(m[1]);
    const perm = decodeURIComponent(m[2]);
    if (m[3] === 'grant') return b.grant(id, perm, body.tier);
    if (m[3] === 'deny') return b.deny(id, perm);
    return b.revoke(id, perm);
  }
  if (method === 'POST' && (m = path.match(/^\/api\/plugins\/([^/]+)\/permissions\/([^/]+)\/request$/))) {
    return b.requestPermission(decodeURIComponent(m[1]), decodeURIComponent(m[2]), body.initiatedBy || 'plugin');
  }
  if (method === 'POST' && (m = path.match(/^\/api\/plugins\/([^/]+)\/open$/))) {
    return b.openPanel(decodeURIComponent(m[1]));
  }
  if (method === 'POST' && (m = path.match(/^\/api\/plugins\/([^/]+)\/engine\/run$/))) {
    return b.runEngine(decodeURIComponent(m[1]), body.label, body.input);
  }
  if (method === 'POST' && (m = path.match(/^\/api\/plugins\/([^/]+)\/app\/run$/))) {
    const pluginId = decodeURIComponent(m[1]);
    if (body.contextPassword === undefined || body.contextPassword === null) {
      return b.runApp(pluginId, body.input);
    }
    return b.runAppWithContext(pluginId, body.input, String(body.contextPassword));
  }
  if (method === 'POST' && path === '/api/profiles') return b.createProfile(body.name, body.id);
  if (method === 'POST' && (m = path.match(/^\/api\/profiles\/([^/]+)\/plugins\/([^/]+)\/app\/run$/))) {
    const profileId = decodeURIComponent(m[1]);
    const pluginId = decodeURIComponent(m[2]);
    if (body.contextPassword === undefined || body.contextPassword === null) {
      return b.runAppInProfile(profileId, pluginId, body.input);
    }
    return b.runAppInProfileWithContext(profileId, pluginId, body.input, String(body.contextPassword));
  }
  if (method === 'POST' && (m = path.match(/^\/api\/profiles\/([^/]+)\/plugins\/([^/]+)\/engine\/run$/))) {
    return b.runEngineInProfile(decodeURIComponent(m[1]), decodeURIComponent(m[2]), body.label, body.input);
  }
  if (method === 'POST' && (m = path.match(/^\/api\/bundles\/([^/]+)\/apply$/))) {
    return b.applyBundle(decodeURIComponent(m[1]));
  }
  if (method === 'POST' && (m = path.match(/^\/api\/profiles\/([^/]+)\/patches$/))) {
    return b.addPatch(decodeURIComponent(m[1]), body.label || '', JSON.stringify(body.rows || {}));
  }
  if (method === 'POST' && (m = path.match(/^\/api\/profiles\/([^/]+)\/plugins\/([^/]+)\/(add|remove)$/))) {
    const profileId = decodeURIComponent(m[1]);
    const pluginId = decodeURIComponent(m[2]);
    return m[3] === 'add'
      ? b.addPluginToProfile(profileId, pluginId)
      : b.removePluginFromProfile(profileId, pluginId);
  }
  if (method === 'POST' && path === '/api/vault/create') return b.vaultCreate(body.password);
  if (method === 'POST' && path === '/api/vault/unlock') return b.vaultUnlock(body.password);
  if (method === 'POST' && path === '/api/vault/keeper') return b.vaultSetKeeper(body.password, body.name);
  if (method === 'POST' && path === '/api/vault/keeper/confirm') return b.vaultConfirmKeeper();
  if (method === 'POST' && path === '/api/vault/recover') return b.vaultRecover(body);
  if (method === 'GET' && path === '/api/actions') return b.listActions();
  if (method === 'POST' && path === '/api/actions/request') {
    return b.requestAction(JSON.stringify({
      pluginId: body.pluginId,
      kind: body.kind,
      intent: body.intent,
      target: body.target,
      payloadSha256: body.payloadSha256,
      ttlMs: body.ttlMs,
      agentRunId: body.agentRunId
    }));
  }
  if (method === 'POST' && path === '/api/actions/freeze') return b.freezeActions(body.reason ?? null);
  if (method === 'POST' && path === '/api/actions/resume') return b.resumeActions();
  let actionMatch;
  if (method === 'POST' && (actionMatch = path.match(/^\/api\/actions\/([^/]+)\/(approve|deny|complete|execute|reverse)$/))) {
    const actionId = decodeURIComponent(actionMatch[1]);
    if (actionMatch[2] === 'approve') return b.approveAction(actionId, body.note ?? null);
    if (actionMatch[2] === 'deny') return b.denyAction(actionId, body.note ?? null);
    if (actionMatch[2] === 'complete') return b.completeAction(actionId, body.success, body.errorCode ?? null);
    if (actionMatch[2] === 'execute') return b.executeAction(actionId);
    return b.reverseAction(actionId, body.reason || '控制台登记回滚');
  }
  if (method === 'GET' && path === '/api/context/grants') return b.contextGrants();
  if (method === 'POST' && path === '/api/context/list') return b.listContextRecords(body.password);
  if (method === 'POST' && path === '/api/context/read') return b.readContextRecord(body.password, body.recordId);
  if (method === 'POST' && path === '/api/context/record') {
    return b.recordContext(JSON.stringify({
      content: body.content,
      purposes: body.purposes,
      mediaType: body.mediaType,
      origin: body.origin,
      derivedFrom: body.derivedFrom
    }), body.password);
  }
  let ctxMatch;
  if (method === 'POST' && (ctxMatch = path.match(/^\/api\/context\/records\/([^/]+)\/delete$/))) {
    return b.deleteContextRecord(body.password, decodeURIComponent(ctxMatch[1]));
  }
  if (method === 'POST' && path === '/api/context/export') {
    return b.exportContext(body.password, body.passphrase, Array.isArray(body.recordIds) ? JSON.stringify(body.recordIds) : null);
  }
  if (method === 'POST' && path === '/api/context/import') {
    return b.importContext(body.password, body.passphrase, body.packageBase64);
  }
  if (method === 'POST' && (ctxMatch = path.match(/^\/api\/context\/grants\/([^/]+)\/revoke$/))) {
    return b.revokeContextAccess(decodeURIComponent(ctxMatch[1]));
  }
  if (method === 'POST' && (ctxMatch = path.match(/^\/api\/context\/grants\/([^/]+)$/))) {
    return b.grantContextAccess(
      decodeURIComponent(ctxMatch[1]),
      JSON.stringify(body.purposes),
      Array.isArray(body.recordIds) ? JSON.stringify(body.recordIds) : null,
      body.ttlMs === undefined || body.ttlMs === null ? null : Number(body.ttlMs)
    );
  }
  if (method === 'GET' && path === '/api/jobs') return b.listJobs();
  let jobMatch;
  if (method === 'POST' && (jobMatch = path.match(/^\/api\/jobs\/([^/]+)\/([^/]+)\/(grant|revoke|pause|resume)$/))) {
    const pluginId = decodeURIComponent(jobMatch[1]);
    const jobId = decodeURIComponent(jobMatch[2]);
    if (jobMatch[3] === 'grant') return b.grantJob(pluginId, jobId, body.ttlMs ?? null, body.maxRuns ?? null);
    if (jobMatch[3] === 'revoke') return b.revokeJob(pluginId, jobId, body.reason ?? null);
    if (jobMatch[3] === 'pause') return b.pauseJob(pluginId, jobId, body.reason ?? null);
    return b.resumeJob(pluginId, jobId);
  }
  if (method === 'POST' && (m = path.match(/^\/api\/profiles\/([^/]+)\/layout\/validate$/))) {
    return b.validateLayout(decodeURIComponent(m[1]), JSON.stringify(body.layout));
  }
  if (method === 'POST' && (m = path.match(/^\/api\/profiles\/([^/]+)\/layout$/))) {
    return b.commitLayout(decodeURIComponent(m[1]), JSON.stringify(body.layout));
  }
  throw new Error(`Electron bridge 不支持的操作：${path}`);
}

async function api(path, options = {}) {
  if (window.hivepost) return bridgeApi(path, options);
  const method = (options.method || 'GET').toUpperCase();
  const headers = { 'content-type': 'application/json', ...(options.headers || {}) };
  if (authInfo && authInfo.csrfToken && method !== 'GET' && method !== 'HEAD') {
    headers['x-hivepost-csrf'] = authInfo.csrfToken;
  }
  const res = await fetch(path, {
    ...options,
    method,
    headers,
    credentials: 'same-origin'
  });
  let data = {};
  try { data = await res.json(); } catch (_) { data = {}; }
  if (!res.ok) {
    if (res.status === 401 && data.code === 'auth.required') {
      authInfo = { authRequired: true, setupRequired: false, authenticated: false, devAccount: authInfo && authInfo.devAccount };
      renderAuthScreen();
      const err = new Error(data.error || '请先登录');
      err.code = data.code;
      throw err;
    }
    const err = new Error(data.error || `请求失败（HTTP ${res.status}）`);
    if (data.code) err.code = data.code;
    throw err;
  }
  return data;
}

function requiredMissingNeeds(manifest) {
  const caps = new Set(state.host.capabilities);
  return Object.entries(manifest.needs || {})
    .filter(([cap, level]) => level === 'required' && !caps.has(cap))
    .map(([cap]) => cap);
}

function installedIds() {
  return new Set(state.installed.map((p) => p.manifest.id));
}

function renderFrontMode() {
  const root = $('front-mode');
  if (!root) return;
  const prof = (state.profiles || []).find((p) => p.id === selectedProfileId);
  const layoutView = prof && prof.layouts && prof.layouts.desktop;
  const offline = state.host && state.host.networkAvailable === false;
  const last = latestPermissionUse();
  const lastText = last ? `最近敏感操作：${permissionUseLine(last)}` : '暂无敏感操作记录';
  const comps = (state.host && state.host.components) || [];
  root.innerHTML = '';
  const bar = document.createElement('header');
  bar.className = 'front-mode-bar';
  const brand = frontEl('div', 'front-mode-brand', 'TL HivePost · 前台');
  const title = frontEl('div', 'front-mode-title', prof ? prof.name : '没有可用产品组合');
  const meta = frontEl('div', 'front-mode-meta', `${offline ? '离线' : '在线'} · ${lastText}`);
  bar.append(brand, title, meta);
  const notices = document.createElement('div');
  notices.className = 'wp-notices';
  notices.id = 'front-mode-notices';
  notices.hidden = true;
  const content = document.createElement('main');
  content.className = 'front-mode-content';
  if (!comps.length) {
    content.appendChild(frontEl('div', 'empty', '当前宿主没有前台渲染组件（components 为空），不能渲染产品前台。'));
  } else if (!prof) {
    content.appendChild(frontEl('div', 'empty', '还没有可打开的产品组合。'));
  } else if (!layoutView) {
    content.appendChild(frontEl('div', 'empty', `产品组合「${prof.name}」还没有提交 desktop 布局数据。`));
  } else {
    const wrap = document.createElement('div');
    wrap.className = 'front-mode-surface';
    wrap.appendChild(frontEl('div', 'front-mode-sub', `${layoutView.layout.name} · form=${layoutView.layout.form} · 布局数据只读渲染`));
    wrap.appendChild(renderFrontNode(layoutView.layout.root, prof));
    content.appendChild(wrap);
  }
  root.append(bar, notices, content);
  root.hidden = false;
  document.title = prof ? `HivePost 前台 · ${prof.name}` : 'HivePost 前台';
}

function renderAuthScreen() {
  const el = $('auth-screen');
  if (!el) return;
  const setup = Boolean(authInfo && authInfo.setupRequired);
  const dev = authInfo && authInfo.devAccount;
  document.body.classList.remove('front-mode', 'auth-mode');
  const fm = $('front-mode');
  if (fm) fm.hidden = true;
  document.body.classList.add('auth-mode');
  el.hidden = false;
  el.innerHTML = `
    <div class="login-box">
      <div class="login-brand"><span class="adminbar-mark">TL</span><strong>HivePost 服务器</strong></div>
      <h1>${setup ? '初始化管理员账号' : '登录服务器控制台'}</h1>
      <p class="login-sub">${setup ? '首次启动：没有默认账号口令，请创建第一个管理员。' : '请输入服务器账号与口令。'}</p>
      <form id="auth-form" class="login-form" autocomplete="off">
        <label for="auth-username">用户名</label>
        <input id="auth-username" name="username" type="text" maxlength="32" autocomplete="username" required />
        <label for="auth-password">口令</label>
        <input id="auth-password" name="password" type="password" maxlength="128" autocomplete="${setup ? 'new-password' : 'current-password'}" required />
        ${setup ? '<label for="auth-confirm">确认口令</label><input id="auth-confirm" type="password" maxlength="128" autocomplete="new-password" required />' : ''}
        <div class="login-error" id="auth-error" hidden></div>
        <button class="btn login-submit" type="submit">${setup ? '创建管理员并登录' : '登录'}</button>
      </form>
      <p class="login-note">会话 12 小时有效；登录后的写操作会校验 CSRF 令牌。</p>
      ${dev ? `
        <div class="login-dev" id="login-dev">
          <div class="login-dev-title">开发模式 · 快捷登录</div>
          <p>账号 <code>${esc(dev.username)}</code> · 口令 <code>${esc(dev.password)}</code></p>
          <button class="btn login-dev-btn" type="button" data-action="dev-login">一键登录（${esc(dev.username)}）</button>
          <p class="login-dev-note">仅调试构建显示；发布构建没有默认账号。</p>
        </div>
      ` : ''}
    </div>
  `;
}

function renderAdminBarUser() {
  const el = $('adminbar-user');
  if (!el) return;
  if (!authInfo || !authInfo.authRequired || !authInfo.authenticated) {
    el.innerHTML = '';
    return;
  }
  const user = authInfo.user || {};
  el.innerHTML = `<span class="adminbar-user-name">${esc(user.username || '?')} · ${esc(user.roleLabel || user.role || '')}</span><button type="button" data-action="logout">退出登录</button>`;
}

function renderUsers() {
  renderConsoleSection('users');
}

function renderHost() {
  const host = state.host;
  const offline = host.networkAvailable === false;
  const caps = (host.capabilities || []).length;
  $('host-card').innerHTML = `<strong>${esc(host.name)} · v${esc(host.version)}</strong><span class="chip ${offline ? 'miss' : 'ok'}">${offline ? '离线' : '在线'}</span><span class="chip">${caps} 项能力</span>`;
}

const RECOVERY_WARNING_TEXT = {
  'keeper-missing': '未设置保管人：全忘了就真没了',
  'keeper-stale': '保管人超过 12 个月未确认',
  'cloud-recovery-unavailable': '当前宿主不提供云端恢复（没有平台份额）'
};

const FACTOR_LABELS = {
  'vault-password': '口令',
  'recovery-code': '恢复码',
  'keeper-code': '保管人码',
  'platform-hsm': '平台份额'
};

function recoveryWarningHtml(warning) {
  return `<span class="chip miss">${esc(RECOVERY_WARNING_TEXT[warning] || warning)}</span>`;
}

function renderRecoveryBar() {
  const el = $('recovery-bar');
  if (!el) return;
  const v = state.vault || {};
  if (!v.initialized) {
    el.className = 'recovery-bar';
    el.innerHTML = `<strong>恢复健康度</strong><span class="chip">保险柜未初始化</span><span class="recovery-note">内核计算 · 宿主呈现 · 插件关不掉</span>`;
    return;
  }
  const shares = (v.shares || []).map((s) => FACTOR_LABELS[s] || s).join(' / ');
  const warnings = v.warnings || [];
  const keeperText = v.keeperSet
    ? `保管人：${esc(v.keeperName || '已设置')} · 距上次确认 ${esc(v.monthsSinceKeeperConfirmed ?? 0)} 个月${v.keeperStale ? '（已超 12 个月）' : ''}`
    : '保管人：未设置';
  const rescueText = v.fullForgetRecoverable
    ? '全忘可救'
    : `全忘不可救（缺 ${esc((v.missingForFullForget || []).map((f) => FACTOR_LABELS[f] || f).join('、'))}）`;
  el.className = `recovery-bar ${warnings.length ? 'warn' : 'ok'}`;
  el.innerHTML = `
    <strong>恢复健康度</strong>
    <span class="chip">${v.threshold} 份阈值 / 共 ${(v.shares || []).length} 份</span>
    <span class="chip">${esc(shares)}</span>
    <span class="chip ${v.cloudRecovery ? 'ok' : 'miss'}">${v.cloudRecovery ? '云恢复可用' : '无云恢复'}</span>
    <span class="chip">${esc(keeperText)}</span>
    <span class="chip ${v.fullForgetRecoverable ? 'ok' : 'miss'}">${esc(rescueText)}</span>
    ${warnings.map(recoveryWarningHtml).join('')}
    <span class="recovery-note">内核计算 · 宿主呈现 · 插件关不掉</span>
  `;
}

function renderPermissionIndicator() {
  const el = $('permission-indicator');
  if (!el) return;
  const focusId = panelOpenFor || selectedId;
  const plugin = state.installed.find((p) => p.manifest.id === focusId);
  const last = latestPermissionUse();
  const parts = [];
  if (plugin && plugin.manifest.runs === 'remote-entry') {
    const offline = Boolean(state.host && state.host.networkAvailable === false);
    parts.push('<span class="adminbar-chip warn">远程入口</span>');
    parts.push(`<span class="adminbar-chip">${esc(remoteDataLine(plugin.manifest))}</span>`);
    parts.push(`<span class="adminbar-chip">${esc(plugin.manifest.remoteEndpoint || '未声明')}</span>`);
    parts.push(`<span class="adminbar-chip ${offline ? 'miss' : 'ok'}">${offline ? '离线不可用' : '在线'}</span>`);
  }
  const lastText = last
    ? `最近：${permissionUseLine(last)} · ${formatTime(last.timeMs)}`
    : '暂无敏感操作记录';
  el.className = `adminbar-indicator${plugin && plugin.manifest.runs === 'remote-entry' && state.host && state.host.networkAvailable === false ? ' offline' : ''}`;
  el.innerHTML = `
    <span class="indicator-label">宿主指示</span>
    ${parts.join('')}
    <span class="indicator-dot" aria-hidden="true"></span>
    <span class="indicator-text" title="${esc(lastText)}">${esc(lastText)}</span>
  `;
}

function renderPanelIndicator() {
  const el = $('panel-indicator');
  if (!el) return;
  const plugin = state.installed.find((p) => p.manifest.id === panelOpenFor);
  if (!plugin) {
    el.innerHTML = '';
    return;
  }
  const m = plugin.manifest;
  if (m.runs === 'remote-entry') {
    const offline = Boolean(state.host && state.host.networkAvailable === false);
    el.className = `panel-host-indicator${offline ? ' offline' : ''}`;
    el.innerHTML = `
      <strong>宿主指示</strong>
      <span class="chip warn">远程入口</span>
      <span class="chip">${esc(remoteDataLine(m))}</span>
      <span class="chip">联网地址：${esc(m.remoteEndpoint || '未声明')}</span>
      <span class="chip ${offline ? 'miss' : 'ok'}">${offline ? '离线 · 不可用' : '在线'}</span>
    `;
  } else {
    el.className = 'panel-host-indicator';
    el.innerHTML = '<strong>宿主指示</strong><span class="chip">本机插件</span><span class="chip">面板在 iframe 内 · CSP connect-src \'none\'</span>';
  }
}

function renderVaultPanel() {
  const el = $('vault-panel');
  if (!el) return;
  const v = state.vault || {};
  if (!hasCap('manage_vault')) {
    const warnings = (v.warnings || []).map(recoveryWarningHtml).join(' ');
    el.innerHTML = `
      <div class="vault-summary">${v.initialized
        ? `份额 ${esc((v.shares || []).length)} 份 · 阈值 ${esc(v.threshold ?? 2)} · 版本 v${esc(v.escrowVersion ?? 1)} · ${v.fullForgetRecoverable ? '全忘可救' : '全忘不可救'}`
        : '未初始化 · 尚未建立保险柜'}</div>
      ${warnings ? `<div class="vault-warnings">${warnings}</div>` : ''}
      <p class="form-hint">当前账号只有只读查看能力（view_vault），不能建立、解封或导出保险柜；需要管理员或具备 manage_vault 的账号操作。</p>
    `;
    return;
  }
  const secretHtml = lastVaultSecret
    ? `<div class="vault-secret"><small>${esc(lastVaultSecret.label)}</small><code>${esc(lastVaultSecret.code)}</code></div>`
    : '';
  if (!v.initialized) {
    el.innerHTML = `
      <p class="form-hint">建立保险柜：随机 VMK + 口令锚点（Argon2id）+ 2-of-4 阈值恢复份额。</p>
      <div class="vault-row">
        <input id="vault-password" type="password" placeholder="设置保险柜口令" autocomplete="off" />
        <button class="btn small" type="button" data-action="vault-create">建立保险柜</button>
      </div>
      ${secretHtml}
    `;
    return;
  }
  const keeperForm = v.keeperSet
    ? `
      <div class="vault-row">
        <input id="vault-password" type="password" placeholder="保险柜口令" autocomplete="off" />
        <button class="btn small" type="button" data-action="vault-unlock">口令解封</button>
      </div>
      <div class="vault-row">
        <button class="btn small ghost" type="button" data-action="vault-confirm-keeper">我确认保管人还在</button>
      </div>
    `
    : `
      <div class="vault-row">
        <input id="vault-password" type="password" placeholder="保险柜口令" autocomplete="off" />
        <input id="vault-keeper-name" type="text" placeholder="保管人名字" maxlength="80" autocomplete="off" />
      </div>
      <div class="vault-row">
        <button class="btn small" type="button" data-action="vault-set-keeper">设置保管人码（只展示一次）</button>
      </div>
    `;
  const warnings = (v.warnings || []).map(recoveryWarningHtml).join(' ');
  el.innerHTML = `
    <div class="vault-summary">份额 ${esc((v.shares || []).length)} 份 · 阈值 ${esc(v.threshold ?? 2)} · 版本 v${esc(v.escrowVersion ?? 1)}</div>
    ${warnings ? `<div class="vault-warnings">${warnings}</div>` : ''}
    ${keeperForm}
    ${secretHtml}
  `;
}

function applyPluginSubtab() {
  const installed = pluginSubtab !== 'available';
  const ti = $('plugin-tab-installed');
  const ta = $('plugin-tab-available');
  if (ti) ti.classList.toggle('active', installed);
  if (ta) ta.classList.toggle('active', !installed);
  $('installed-panel').hidden = !installed;
  $('available-panel').hidden = installed;
}

function renderAvailable() {
  const list = $('available-list');
  if (!list) return;
  const ids = installedIds();
  $('available-count').textContent = String(state.available.length);
  if (!state.available.length) {
    list.innerHTML = '<div class="empty-mini">插件包目录里没有可用的包。</div>';
    return;
  }
  const query = (availableSearch || '').trim().toLowerCase();
  const filtered = state.available.filter((src) => {
    if (!query) return true;
    const m = src.manifest;
    const hay = `${src.sourceId} ${m ? `${m.id} ${m.name} ${m.version} ${(m.data && m.data.where) || ''}` : (src.error || '')}`.toLowerCase();
    return hay.includes(query);
  });
  const rows = filtered.map((src) => {
    if (!src.manifest) {
      return `<tr><td colspan="5"><strong>${esc(src.sourceId)}</strong> — <span class="err">清单无效：${esc(src.error || '未知错误')}</span></td></tr>`;
    }
    const m = src.manifest;
    const installed = ids.has(m.id);
    const missing = requiredMissingNeeds(m);
    const canInstall = hasCap('manage_plugins');
    const disabled = installed || missing.length > 0 || !canInstall;
    const label = installed ? '已安装' : (missing.length ? '宿主缺能力' : (!canInstall ? '只读' : '安装'));
    const remoteHint = m.runs === 'remote-entry'
      ? `<div class="row-note">${esc(remoteDataLine(m))} · 联网 ${esc(m.remoteEndpoint || '未声明')}</div>`
      : '';
    const providesHint = (m.provides || []).length
      ? `<div class="row-note">provides: ${esc(m.provides.join(', '))}</div>`
      : '';
    return `<tr>
      <td><strong>${esc(m.name)}</strong>${remoteHint}${providesHint}</td>
      <td><code>${esc(m.id)}</code> · v${esc(m.version)}</td>
      <td>${esc(m.runs)}</td>
      <td>${esc(m.data.where)}</td>
      <td>
        <button class="btn small" type="button" data-action="install" data-source="${esc(src.sourceId)}" ${disabled ? 'disabled' : ''}>${label}</button>
        ${missing.length ? `<div class="err">缺必需宿主能力：${esc(missing.join(', '))}</div>` : ''}
      </td>
    </tr>`;
  }).join('');
  list.innerHTML = `
    <table class="wp-list-table striped-table">
      <thead><tr><th>插件包</th><th>ID / 版本</th><th>运行</th><th>数据归属</th><th>操作</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="5" class="empty-mini">没有匹配的插件包。</td></tr>'}</tbody>
    </table>
  `;
}

function renderInstalled() {
  const list = $('installed-list');
  if (!list) return;
  $('installed-count').textContent = String(state.installed.length);
  const installed = state.installed || [];
  const statusKey = (p) => {
    if (p.status === 'blocked_host') return 'blocked_host';
    if (!p.enabled) return 'inactive';
    if (p.degraded || (p.missingPermissions || []).length) return 'degraded';
    return 'enabled';
  };
  const counts = {
    all: installed.length,
    enabled: installed.filter((p) => statusKey(p) === 'enabled').length,
    degraded: installed.filter((p) => statusKey(p) === 'degraded').length,
    inactive: installed.filter((p) => statusKey(p) === 'inactive').length,
    blocked_host: installed.filter((p) => statusKey(p) === 'blocked_host').length
  };
  const filters = [
    ['all', '全部'],
    ['enabled', '已启用'],
    ['degraded', '已启用 · 缺权限'],
    ['inactive', '已停用'],
    ['blocked_host', '宿主缺能力']
  ];
  const links = $('plugin-status-links');
  if (links) {
    links.innerHTML = filters.map(([key, label]) => `
      <li><button type="button" class="subsubsub-link ${pluginStatusFilter === key ? 'current' : ''}" data-action="plugin-filter" data-filter="${key}">${label} <span class="count">(${counts[key]})</span></button></li>
    `).join('<li class="sep">|</li>');
  }
  const summary = $('plugin-summary');
  if (summary) summary.textContent = `${installed.length} 已安装 / ${counts.enabled} 已启用`;
  const query = (pluginSearch || '').trim().toLowerCase();
  const filtered = installed.filter((p) => {
    if (pluginStatusFilter !== 'all' && statusKey(p) !== pluginStatusFilter) return false;
    if (!query) return true;
    const m = p.manifest;
    return `${m.id} ${m.name} ${p.source} ${m.data.where}`.toLowerCase().includes(query);
  });
  if (!installed.length) {
    list.innerHTML = '<div class="empty-mini">还没有安装插件。切换到「可用插件包」安装一个。</div>';
    return;
  }
  const canManage = hasCap('manage_plugins');
  const canRun = hasCap('run_plugins');
  const bulkControls = $('plugin-bulk-controls');
  if (bulkControls) bulkControls.hidden = !canManage;
  const rows = filtered.map((p) => {
    const m = p.manifest;
    const extra = [];
    if (p.sourceType === 'sideload') extra.push('<span class="chip warn">侧载 · 未验证</span>');
    if (p.delisted) extra.push('<span class="chip miss">平台已下架</span>');
    if ((p.advisories || []).length) {
      const critical = p.advisories.some((item) => item.severity === 'critical');
      extra.push(`<span class="chip ${critical ? 'miss' : 'warn'}">安全公告 ${p.advisories.length}</span>`);
    }
    if (p.evaluation) extra.push(`<span class="chip ${p.evaluation.outdated ? 'warn' : 'ok'}">${esc(p.evaluation.conclusion)}${p.evaluation.outdated ? ' · 已过期' : ''}</span>`);
    if (p.pendingUpdate) extra.push(`<span class="chip warn">待确认更新 v${esc(m.version)} → v${esc((p.pendingUpdate.manifest && p.pendingUpdate.manifest.version) || '?')}</span>`);
    if (p.degraded || (p.enabled && (p.missingPermissions || []).length)) {
      extra.push(`<span class="chip miss">缺 ${p.missingPermissions.length} 项权限 · 降级</span>`);
    } else if (!p.enabled && (p.missingPermissions || []).length) {
      extra.push(`<span class="chip">缺 ${p.missingPermissions.length} 项权限</span>`);
    }
    if (p.optionalMissingNeeds.length) extra.push(`<span class="chip miss">降级：缺 ${esc(p.optionalMissingNeeds.join(', '))}</span>`);
    if (m.runs === 'remote-entry') {
      extra.push('<span class="chip warn">远程入口</span>');
      extra.push(`<span class="chip">${esc(remoteDataLine(m))}</span>`);
    }
    if ((p.deniedPermissions || []).length) {
      extra.push(`<span class="chip miss">拒绝过 ${esc(p.deniedPermissions.map((id) => PERMISSION_LABELS[id] || id).join('、'))}</span>`);
    }
    if (p.hasPanel) extra.push('<span class="chip">有面板</span>');
    if (p.hasEngine) extra.push('<span class="chip">WASM 引擎</span>');
    if (p.hasApp) extra.push('<span class="chip">TS 应用</span>');
    if ((m.provides || []).length) extra.push(`<span class="chip ok">provides: ${esc(m.provides.join(', '))}</span>`);
    const actions = [];
    if (canManage && p.enabled) actions.push(`<button class="btn small ghost" type="button" data-action="disable" data-id="${esc(m.id)}">停用</button>`);
    if (canManage && !p.enabled) {
      const canEnable = p.status === 'disabled';
      actions.push(`<button class="btn small" type="button" data-action="enable" data-id="${esc(m.id)}" ${canEnable ? '' : 'disabled'}>启用</button>`);
    }
    if (p.enabled && p.hasPanel && canRun) {
      actions.push(`<button class="btn small" type="button" data-action="open" data-id="${esc(m.id)}">打开面板</button>`);
    }
    actions.push(`<button class="btn small ghost" type="button" data-action="select" data-id="${esc(m.id)}">详情</button>`);
    if (canManage) {
      actions.push(`<button class="btn small danger-ghost" type="button" data-action="uninstall" data-id="${esc(m.id)}">卸载</button>`);
    }
    return `<tr class="inst-card${m.id === selectedId ? ' selected' : ''}" data-id="${esc(m.id)}">
      <td class="check-column">${canManage ? `<input type="checkbox" class="plugin-check" data-plugin-id="${esc(m.id)}" aria-label="选择 ${esc(m.name)}" />` : ''}</td>
      <td>
        <button type="button" class="link-button row-title" data-action="select" data-id="${esc(m.id)}">${esc(m.name)}</button>
        <div class="row-note"><code>${esc(m.id)}</code> · v${esc(m.version)} · 来源 ${p.sourceType === 'sideload' ? '侧载' : esc(p.source)}${p.conclusion ? ` · ${esc(p.conclusion)}` : ''}</div>
        <div class="meta">${extra.join('')}</div>
      </td>
      <td><span class="badge ${esc(p.status)}">${esc(STATUS_LABELS[p.status] || p.status)}</span></td>
      <td><span class="chip">${esc(m.runs)}</span><div class="row-note">${esc(m.data.where)}</div></td>
      <td><div class="row-actions">${actions.join(' ')}</div></td>
    </tr>`;
  }).join('');
  list.innerHTML = `
    <table class="wp-list-table striped-table">
      <thead><tr>
        <th class="check-column"><span class="screen-reader-text">全选</span></th>
        <th>插件</th><th>状态</th><th>运行 / 数据</th><th>操作</th>
      </tr></thead>
      <tbody>${rows || '<tr><td colspan="5" class="empty-mini">没有匹配的插件。</td></tr>'}</tbody>
    </table>
  `;
}

function lastEngineResult(id) {
  if (engineResults[id]) return engineResults[id];
  const facts = state.facts || [];
  for (let i = facts.length - 1; i >= 0; i -= 1) {
    const f = facts[i];
    if (f.type === 'engine.ran' && f.payload && f.payload.pluginId === id) {
      const p = f.payload;
      return {
        pluginId: id,
        label: p.label || 'sample.txt',
        input: 'HivePost 示例输入：2026-12-14 凭证',
        bytes: p.bytes,
        digest: p.digest || '',
        verified: Boolean(p.verified),
        hostLogs: p.hostLogs || []
      };
    }
  }
  return null;
}

function engineSectionHtml(plugin) {
  if (!plugin.hasEngine) return '';
  const id = plugin.manifest.id;
  const last = lastEngineResult(id);
  const label = last ? last.label : 'sample.txt';
  const input = last ? last.input : 'HivePost 示例输入：2026-12-14 凭证';
  const disabled = plugin.enabled ? '' : 'disabled';
  let resultHtml;
  if (last) {
    const logs = (last.hostLogs || []).map((line) => `<code>${esc(line)}</code>`).join('');
    resultHtml = `
      <div class="engine-result ${last.verified ? 'ok' : 'warn'}">
        <div><span>字节数</span><strong>${esc(last.bytes)}</strong></div>
        <div><span>verified</span><strong>${last.verified ? 'true' : 'false'}</strong></div>
        <div class="wide"><span>SHA-256</span><code>${esc(last.digest)}</code></div>
        ${logs ? `<div class="wide logs"><span>宿主能力调用日志</span>${logs}</div>` : ''}
      </div>
    `;
  } else {
    resultHtml = `<p class="form-hint">${plugin.enabled ? '点击「运行引擎」：Wasmtime 会在沙箱内执行 WIT 组件，插件只能调用宿主显式导入的 log / sha256。' : '启用插件后才能运行引擎。'}</p>`;
  }
  return `
    <div class="detail-section">
      <h3>WASM 引擎（WIT · Wasmtime）</h3>
      <div class="engine-box">
        <div class="engine-row">
          <label for="engine-label">标签</label>
          <input id="engine-label" type="text" value="${esc(label)}" maxlength="80" autocomplete="off" ${disabled} />
        </div>
        <textarea id="engine-input" rows="3" placeholder="输入要校验的文本…" ${disabled}>${esc(input)}</textarea>
        <div class="engine-actions">
          <button class="btn" type="button" data-action="run-engine" data-id="${esc(id)}" ${disabled}>运行引擎</button>
          <span class="engine-note">fuel 2,000,000 · 内存 32 MiB · 超时 1.5s</span>
        </div>
        ${resultHtml}
      </div>
    </div>
  `;
}

function lastAppResult(id) {
  if (appResults[id]) return appResults[id];
  const facts = state.facts || [];
  for (let i = facts.length - 1; i >= 0; i -= 1) {
    const f = facts[i];
    if (f.type === 'app.ran' && f.payload && f.payload.pluginId === id) {
      return {
        pluginId: id,
        output: f.payload.output,
        hostLogs: f.payload.hostLogs || [],
        input: 'HivePost 便签示例：今天把待办补齐。'
      };
    }
  }
  return null;
}

function appSectionHtml(plugin) {
  if (!plugin.hasApp) return '';
  const id = plugin.manifest.id;
  const last = lastAppResult(id);
  const input = last ? last.input : 'HivePost 便签示例：今天把待办补齐。';
  const disabled = plugin.enabled ? '' : 'disabled';
  let resultHtml;
  if (last) {
    const outputText = JSON.stringify(last.output, null, 2);
    const logs = (last.hostLogs || []).map((line) => `<code>${esc(line)}</code>`).join('');
    resultHtml = `
      <div class="app-result">
        <div class="wide"><span>输出（JSON）</span><pre>${esc(outputText)}</pre></div>
        ${logs ? `<div class="wide logs"><span>宿主能力调用日志</span>${logs}</div>` : ''}
      </div>
    `;
  } else {
    resultHtml = `<p class="form-hint">${plugin.enabled ? '点击「运行应用插件」：宿主用 QuickJS 沙箱执行编译后的 JS，只注入 host.log / 已声明的 host.sha256。' : '启用插件后才能运行应用插件。'}</p>`;
  }
  return `
    <div class="detail-section">
      <h3>TS 应用插件运行时（QuickJS）</h3>
      <div class="engine-box app-box">
        <textarea id="app-input" rows="3" placeholder="输入要交给应用插件的文本…" ${disabled}>${esc(input)}</textarea>
        <div class="engine-actions">
          <button class="btn" type="button" data-action="run-app" data-id="${esc(id)}" ${disabled}>运行应用插件</button>
          <span class="engine-note">QuickJS · 内存 16 MiB · 栈 512 KiB · 超时 0.8s · 无 Node/文件/网络全局</span>
        </div>
        ${resultHtml}
      </div>
    </div>
  `;
}

function permissionChipHtml(plugin, permId) {
  const granted = plugin.grantedPermissions.includes(permId);
  const tier = (plugin.permissionTiers || {})[permId] || null;
  const denied = (plugin.deniedPermissions || []).includes(permId);
  if (granted) {
    return `<span class="chip perm granted">已授予 · ${esc(TIER_LABELS[tier] || tier || '永久')}</span>`;
  }
  if (denied) return '<span class="chip perm denied">已拒绝</span>';
  return '<span class="chip perm missing">未授予</span>';
}

function permissionNoteHtml(plugin, permId) {
  const isRemote = plugin.manifest.runs === 'remote-entry';
  if (isRemote) return '<span class="chip warn">远程入口 · 无默认档</span>';
  const recommended = RECOMMENDED_TIERS[permId] || null;
  return recommended ? `<span class="chip">推荐：${TIER_LABELS[recommended]}</span>` : '';
}

function permissionButtonsHtml(plugin, perm) {
  if (!hasCap('manage_plugins')) return '';
  const m = plugin.manifest;
  const granted = plugin.grantedPermissions.includes(perm.id);
  const tier = (plugin.permissionTiers || {})[perm.id] || null;
  const denied = (plugin.deniedPermissions || []).includes(perm.id);
  const isRemoteEntry = m.runs === 'remote-entry';
  const recommended = isRemoteEntry ? null : (RECOMMENDED_TIERS[perm.id] || null);
  let buttons = '';
  if (isRemoteEntry) {
    if (!granted || tier !== 'once') {
      buttons += `<button class="btn small" type="button" data-action="grant-tier" data-tier="once" data-id="${esc(m.id)}" data-perm="${esc(perm.id)}">仅这一次（每次确认）</button>`;
    }
  } else {
    buttons += `<button class="btn small ${tier === 'permanent' ? '' : 'ghost'}" type="button" data-action="grant-tier" data-tier="permanent" data-id="${esc(m.id)}" data-perm="${esc(perm.id)}" ${tier === 'permanent' ? 'disabled' : ''}>永久${recommended === 'permanent' ? '（推荐）' : ''}</button>`;
    buttons += `<button class="btn small ${tier === 'once' ? '' : 'ghost'}" type="button" data-action="grant-tier" data-tier="once" data-id="${esc(m.id)}" data-perm="${esc(perm.id)}" ${tier === 'once' ? 'disabled' : ''}>仅这一次${recommended === 'once' ? '（推荐）' : ''}</button>`;
  }
  if (granted) {
    buttons += `<button class="btn small danger-ghost" type="button" data-action="revoke" data-id="${esc(m.id)}" data-perm="${esc(perm.id)}">撤销</button>`;
  }
  if (!denied) {
    buttons += `<button class="btn small ghost" type="button" data-action="deny" data-id="${esc(m.id)}" data-perm="${esc(perm.id)}">拒绝</button>`;
  }
  return buttons;
}

function shortFingerprint(fp) {
  const text = String(fp || '');
  return text ? `${text.slice(0, 12)}…` : '未知';
}

function featureGatesHtml(plugin) {
  const features = Array.isArray(plugin.features) ? plugin.features : [];
  if (!features.length) return '';
  const rows = features.map((feature) => {
    const reason = feature.unavailableReason || '';
    const missing = Array.isArray(feature.missing) ? feature.missing : [];
    const denied = Array.isArray(feature.denied) ? feature.denied : [];
    const chip = reason
      ? `<span class="chip ${reason === 'plugin-disabled' ? '' : 'miss'}">${esc(FEATURE_REASON_LABELS[reason] || reason)}</span>`
      : '<span class="chip ok">可用</span>';
    const need = missing.length
      ? ` · 缺 ${esc(missing.map((id) => PERMISSION_LABELS[id] || id).join('、'))}`
      : '';
    const deniedNote = denied.length ? ' · 用户已拒绝' : '';
    return `<li><strong>${esc(feature.label || FEATURE_ID_LABELS[feature.id] || feature.id)}</strong> ${chip}${need}${deniedNote}</li>`;
  }).join('');
  return `<ul class="feature-gate-list" aria-label="功能级权限状态">${rows}</ul>`;
}

function pendingUpdateSectionHtml(plugin) {
  const pu = plugin.pendingUpdate;
  if (!pu) return '';
  const cur = plugin.manifest;
  const next = pu.manifest || {};
  const added = Array.isArray(pu.permissionsAdded) ? pu.permissionsAdded : [];
  const removed = Array.isArray(pu.permissionsRemoved) ? pu.permissionsRemoved : [];
  const trust = pu.trust || null;
  const canManage = hasCap('manage_plugins');
  const addedRows = added.map((permId) => {
    const perm = (next.permissions || []).find((item) => item.id === permId);
    const label = PERMISSION_LABELS[permId] || permId;
    const why = perm && perm.why ? perm.why : '新版本清单未填写用途';
    return `<li><strong>${esc(label)}</strong>（<code>${esc(permId)}</code>）：${esc(why)}</li>`;
  }).join('');
  const removedRows = removed.map((permId) => {
    const perm = (cur.permissions || []).find((item) => item.id === permId);
    const label = PERMISSION_LABELS[permId] || permId;
    const why = perm && perm.why ? `：${perm.why}` : '';
    return `<li><strong>${esc(label)}</strong>（<code>${esc(permId)}</code>）${esc(why)}</li>`;
  }).join('');
  let trustHtml = '';
  if (trust) {
    const reasonLabel = TRUST_REASON_LABELS[trust.reason] || trust.reason || '信任变更';
    const fpFrom = shortFingerprint(trust.previousKeyFingerprint);
    const fpTo = shortFingerprint(trust.keyFingerprint);
    let detail = '';
    if (trust.reason === 'publisher-changed') {
      detail = `发布者从 ${trust.previousPublisherId || '未知'} 变为 ${trust.publisherId || '未知'}。确认后清空该插件全部授权与拒绝记录并停用；插件 id、保留数据与产品组合引用不动，需要你重新验收并授权。`;
    } else if (trust.reason === 'control-changed') {
      detail = `控制权代次从 ${trust.previousControlEpoch ?? '?'} 变为 ${trust.publisherControlEpoch ?? '?'}。确认后清空该插件全部授权与拒绝记录并停用；插件 id、保留数据与产品组合引用不动，需要你重新验收并授权。`;
    } else if (trust.reason === 'key-rotated') {
      detail = `发布者密钥已轮换（${fpFrom} → ${fpTo}），仅通知，不重置已有授权。`;
    } else {
      detail = `发布者信任发生变化（${String(trust.reason || '未知')}）。`;
    }
    trustHtml = `<div class="update-trust ${trust.reset ? 'reset' : 'notice'}">
      <div class="update-trust-head"><span class="chip ${trust.reset ? 'miss' : 'warn'}">${trust.reset ? '信任重置' : '仅通知'}</span><strong>${esc(reasonLabel)}</strong></div>
      <p>${esc(detail)}</p>
    </div>`;
  }
  const reset = Boolean(trust && trust.reset);
  const nextPermCount = Array.isArray(next.permissions) ? next.permissions.length : 0;
  let followNote = '确认后插件停用，权限授权保留；重新启用即可，数据不动。';
  if (reset) {
    followNote = nextPermCount
      ? `确认后插件停用且缺 ${nextPermCount} 项权限；用「授权缺的 ${nextPermCount} 项权限并启用」恢复（也可仅启用，但依赖这些权限的功能不可用；数据保留）。`
      : '确认后插件停用；该版本未声明权限，直接重新启用即可。';
  } else if (added.length) {
    followNote = `确认后新增的 ${added.length} 项权限不会自动授予，插件停用；用「授权缺的 ${added.length} 项权限并启用」继续（也可仅启用，新增权限相关功能不可用）。`;
  }
  const sig = pu.signature || {};
  const sigChip = sig.conclusion === 'verified'
    ? '<span class="chip ok">已验签</span>'
    : '<span class="chip warn">未验证签名</span>';
  return `<div class="detail-section update-pending" data-update-pending="${esc(cur.id)}">
    <h3>待确认更新 <span class="chip warn">v${esc(cur.version)} → v${esc(next.version || '?')}</span> ${sigChip}</h3>
    <p class="update-lead">新版本 <strong>${esc(next.name || cur.name)} v${esc(next.version || '?')}</strong> 已暂存，当前 v${esc(cur.version)} 继续可用、数据不受影响。${pu.stagedAtMs ? `暂存时间 ${esc(formatTime(pu.stagedAtMs))}。` : ''}</p>
    ${added.length
      ? `<div class="update-perms"><strong>新增权限（${added.length} 项，需重新同意）</strong><ul class="perm-missing-list">${addedRows}</ul></div>`
      : '<p class="hint ok">没有新增权限。</p>'}
    ${removed.length
      ? `<div class="update-perms"><strong>移除权限（${removed.length} 项）</strong><ul class="update-removed-list">${removedRows}</ul></div>`
      : ''}
    ${trustHtml}
    <p class="update-follow">${esc(followNote)}</p>
    <div class="hint-actions">
      ${canManage ? `<button class="btn" type="button" data-action="update-confirm" data-id="${esc(cur.id)}">确认更新</button>` : ''}
      ${canManage ? `<button class="btn ghost" type="button" data-action="update-discard" data-id="${esc(cur.id)}">丢弃</button>` : ''}
      ${canManage ? '' : '<span class="hint-sub">当前会话没有管理插件权限，无法应用或丢弃更新。</span>'}
    </div>
  </div>`;
}

function policyNoticesHtml(plugin) {
  const parts = [];
  if (plugin.delisted) {
    const d = plugin.delisted;
    parts.push(`<div class="policy-notice miss">
      <strong>平台已下架该版本</strong>
      <p>${esc(d.reason)}（${esc(d.at)}；范围 ${d.version ? `版本 ${esc(d.version)}` : '全部版本'}${d.artifactSha256 ? ` · 产物 ${esc(d.artifactSha256.slice(0, 16))}…` : ''}）</p>
      <p class="form-hint">下架只阻止官方 / 商城来源的安装、更新与入口运行；不会自动删除已安装文件或数据，可手动卸载或升级到修复版本。</p>
    </div>`);
  }
  for (const item of plugin.advisories || []) {
    const tone = item.severity === 'critical' ? 'miss' : (item.severity === 'warn' ? 'warn' : 'info');
    parts.push(`<div class="policy-notice ${tone}">
      <strong>安全公告 · ${esc(item.title)} <span class="chip ${tone === 'miss' ? 'miss' : 'warn'}">${esc(item.severity === 'critical' ? '严重' : item.severity === 'warn' ? '警告' : '提示')}</span></strong>
      <p>${esc(item.message)}（${esc(item.at)}${item.version ? ` · 版本 ${esc(item.version)}` : ''}${item.artifactSha256 ? ` · 产物 ${esc(item.artifactSha256.slice(0, 16))}…` : ''}）</p>
      ${item.severity === 'critical' ? '<p class="form-hint">严重公告会阻止打开面板 / 运行引擎 / 运行应用，直到升级到不受影响的版本。</p>' : ''}
      ${item.url ? `<p class="form-hint">详情：${esc(item.url)}</p>` : ''}
    </div>`);
  }
  if (plugin.evaluation) {
    const e = plugin.evaluation;
    parts.push(`<div class="policy-notice ${e.outdated ? 'warn' : 'info'}">
      <strong>评测 / 认证记录 <span class="chip ${e.outdated ? 'warn' : 'ok'}">${esc(e.conclusion)}${e.outdated ? ' · 已过期/标准已变更' : ''}</span></strong>
      <p>结果 ${esc(e.result)} · 标准 ${esc(e.standardVersion)} · 检查器 ${esc(e.checker)} · 评测者 ${esc(e.evaluator)} · 评测于 ${esc(e.evaluatedAt)}${e.expiresAt ? ` · 复检到期 ${esc(e.expiresAt)}` : ''}</p>
      ${e.notes ? `<p class="form-hint">${esc(e.notes)}</p>` : ''}
      <p class="form-hint">评测记录只陈列证据，不改变该插件的接受结论（SRC-04）；过期只标 outdated，不篡改历史记录。</p>
    </div>`);
  }
  return parts.join('');
}

function renderDetail() {
  const empty = $('empty-state');
  const detail = $('plugin-detail');
  const box = $('plugin-detail-box');
  const plugin = state.installed.find((p) => p.manifest.id === selectedId);
  if (!plugin) {
    if (empty) empty.hidden = false;
    detail.hidden = true;
    detail.innerHTML = '';
    if (box) box.hidden = true;
    return;
  }
  const m = plugin.manifest;
  if (empty) empty.hidden = true;
  detail.hidden = false;
  if (box) box.hidden = false;

  const caps = new Set(state.host.capabilities);
  const needs = Object.entries(m.needs || {});
  const needsHtml = needs.length ? needs.map(([cap, level]) => {
    const ok = caps.has(cap);
    const levelText = level === 'required' ? '必需' : '可降级';
    return `
      <div class="need-row">
        <div class="left">
          <code>${esc(cap)}</code>
          <span class="chip">${levelText}</span>
        </div>
        <span class="chip ${ok ? 'ok' : 'miss'}">${ok ? '宿主已提供' : (level === 'required' ? '宿主给不出' : '宿主给不出 · 降级')}</span>
      </div>
    `;
  }).join('') : '<div class="empty-mini">没有声明宿主能力需求。</div>';

  const isRemoteEntry = m.runs === 'remote-entry';
  const permsHtml = m.permissions.length ? m.permissions.map((perm) => `
      <div class="perm-row">
        <div class="left">
          ${permissionChipHtml(plugin, perm.id)}
          <span class="why">${esc(perm.why)}</span>
          <span class="pid">${esc(PERMISSION_LABELS[perm.id] || perm.id)} · ${esc(perm.id)}</span>
          ${permissionNoteHtml(plugin, perm.id)}
        </div>
        <div class="perm-actions">${permissionButtonsHtml(plugin, perm)}</div>
      </div>
    `).join('') : '<div class="empty-mini">这个插件没有声明权限。</div>';

  let actions = '';
  if (hasCap('manage_plugins')) {
    if (plugin.enabled) {
      actions += `<button class="btn warn" type="button" data-action="disable" data-id="${esc(m.id)}">停用</button>`;
    } else {
      const canEnable = plugin.status === 'disabled';
      actions += `<button class="btn" type="button" data-action="enable" data-id="${esc(m.id)}" ${canEnable ? '' : 'disabled'}>启用</button>`;
    }
  }
  if (plugin.hasPanel && hasCap('run_plugins')) {
    const openDisabled = plugin.enabled ? '' : 'disabled title="先启用插件"';
    actions += `<button class="btn ${plugin.enabled ? '' : 'ghost'}" type="button" data-action="open" data-id="${esc(m.id)}" ${openDisabled}>打开面板</button>`;
  }
  if (hasCap('manage_plugins')) {
    actions += `<button class="btn danger-ghost" type="button" data-action="uninstall" data-id="${esc(m.id)}">卸载</button>`;
  }

  let hint = '';
  const missing = plugin.missingPermissions || [];
  if (missing.length) {
    const missingRows = missing.map((permId) => {
      const perm = (m.permissions || []).find((item) => item.id === permId);
      const label = PERMISSION_LABELS[permId] || permId;
      const why = perm ? perm.why : '当前版本未声明该权限，依赖它的功能不可用';
      return `<li><strong>${esc(label)}</strong>：${esc(why)}</li>`;
    }).join('');
    const canGrantAll = hasCap('manage_plugins');
    const title = plugin.enabled
      ? `已启用，但有 ${missing.length} 项权限未授予（功能级降级）——依赖这些权限的功能暂不可用，其余功能照常，插件没有损坏：`
      : `还缺 ${missing.length} 项权限——可先授权再启用，也可先启用（受影响功能在授权前不可用），插件没有损坏：`;
    hint = `<div class="hint blocked-hint">
      <p><strong>${esc(title)}</strong></p>
      <ul class="perm-missing-list">${missingRows}</ul>
      ${plugin.enabled ? featureGatesHtml(plugin) : ''}
      <div class="hint-actions">
        ${canGrantAll
          ? `<button class="btn small" type="button" data-action="grant-missing" data-id="${esc(m.id)}">授权缺的 ${missing.length} 项并启用</button>`
          : '<span class="hint-sub">当前会话没有管理插件权限，无法授权；请用管理员会话或在终端/控制台处理。</span>'}
        <span class="hint-sub">权限只影响依赖它的功能，撤销单项权限不再停用整个插件。${isRemoteEntry ? '远程入口每次操作都需要重新确认（仅这一次）。' : ''}</span>
      </div>
    </div>`;
  } else if (plugin.enabled) {
    if (plugin.hasPanel) {
      hint = '<p class="hint ok">插件已启用。面板运行在沙箱 iframe 中，只能通过 postMessage 向宿主回传消息。</p>';
    } else if (plugin.hasEngine) {
      hint = '<p class="hint ok">插件已启用。引擎在 Wasmtime 沙箱中运行，只能调用宿主显式导入的 log / sha256。</p>';
    } else if (plugin.hasApp) {
      hint = '<p class="hint ok">插件已启用。JS 代码在 QuickJS 沙箱中运行，只注入宿主按权限放行的能力对象，没有 Node/文件/网络全局。</p>';
    } else {
      hint = '<p class="hint ok">插件已启用。</p>';
    }
  } else if (plugin.status === 'blocked_host') {
    hint = '<p class="hint">宿主缺少必需能力，暂时不能启用。</p>';
  } else if (plugin.status === 'disabled') {
    hint = '<p class="hint ok">权限已齐，可以启用。启用与停用都会写入事实日志。</p>';
  }

  const offline = isRemoteEntry && state.host && state.host.networkAvailable === false;
  const remoteBanner = isRemoteEntry
    ? `<div class="remote-banner${offline ? ' offline' : ''}">
        <strong>远程入口硬约束</strong>
        <span>${esc(remoteDataLine(m))}</span>
        <span>联网地址：${esc(m.remoteEndpoint || '未声明')}</span>
        <span class="chip ${offline ? 'miss' : 'ok'}">${offline ? '当前离线 · 如实不可用' : '在线'}</span>
        <span>没有默认档（每次操作需确认）· 不碰本机柜 · 不给申请导出到外部位置</span>
      </div>`
    : '';

  detail.innerHTML = `
    <div class="detail-head">
      <div>
        <h2>${esc(m.name)}</h2>
        <div class="sub">${esc(m.id)} · v${esc(m.version)} · 来源 ${plugin.sourceType === 'sideload' ? '侧载' : esc(plugin.source)} · <span class="badge ${esc(plugin.status)}">${esc(STATUS_LABELS[plugin.status] || plugin.status)}</span>${plugin.degraded ? ` <span class="chip miss">已启用 · 缺 ${plugin.missingPermissions.length} 项权限（降级）</span>` : ''}${plugin.sourceType === 'sideload' ? ' <span class="chip warn">未验证 · 开发者通道</span>' : ''}</div>
      </div>
      <div class="actions">${actions}</div>
    </div>
    ${remoteBanner}
    ${policyNoticesHtml(plugin)}
    ${pendingUpdateSectionHtml(plugin)}

    <div class="detail-section">
      <h3>清单</h3>
      <div class="meta-grid">
        <div class="meta-cell"><small>runs</small><strong>${esc(m.runs)}</strong></div>
        <div class="meta-cell"><small>hostVersion</small><strong>${esc(m.hostVersion)}</strong></div>
        <div class="meta-cell"><small>data.where</small><strong>${esc(m.data.where)}</strong></div>
        <div class="meta-cell"><small>operator</small><strong>${m.data.operator ? esc(m.data.operator) : 'null（无运营者）'}</strong></div>
        <div class="meta-cell"><small>remoteEndpoint</small><strong>${m.remoteEndpoint ? esc(m.remoteEndpoint) : '无（本机插件）'}</strong></div>
        <div class="meta-cell"><small>requires</small><strong>${m.requires.length ? esc(m.requires.join(', ')) : '无'}</strong></div>
        <div class="meta-cell"><small>provides（能力角色）</small><strong>${(m.provides || []).length ? esc(m.provides.join(', ')) : '无'}</strong></div>
        <div class="meta-cell"><small>console（控制台槽位）</small><strong>${m.console ? `${esc(m.console.slot)} · ${esc(m.console.title)}` : '无'}</strong></div>
        <div class="meta-cell"><small>consoleApis（宿主桥只读接口）</small><strong>${(m.consoleApis || []).length ? esc(m.consoleApis.join(', ')) : '无'}</strong></div>
        <div class="meta-cell"><small>keeps（卸载保留）</small><strong>${esc(m.keeps.join(', ') || '无')}</strong></div>
      </div>
    </div>

    <div class="detail-section">
      <h3>来源与验收（SRC-01）</h3>
      <div class="meta-grid">
        <div class="meta-cell"><small>来源类型</small><strong>${esc(SOURCE_TYPE_LABELS[plugin.sourceType] || plugin.sourceType || 'official')}</strong></div>
        <div class="meta-cell"><small>发布者</small><strong>${plugin.publisher ? esc(plugin.publisher) : '无（未验签或未声明）'}</strong></div>
        <div class="meta-cell"><small>签名状态</small><strong>${esc(SIGNATURE_STATUS_LABELS[plugin.signatureStatus] || plugin.signatureStatus || '未验证')}</strong></div>
        <div class="meta-cell"><small>验收标准版本</small><strong>${plugin.standardVersion ? esc(plugin.standardVersion) : '未记录'}</strong></div>
        <div class="meta-cell"><small>接受结论</small><strong>${esc(plugin.conclusion || '未验证')}</strong></div>
        <div class="meta-cell"><small>自动更新</small><strong>${plugin.autoUpdate ? '开启（走显式更新确认）' : '关闭（SRC-03）'}</strong></div>
        <div class="meta-cell"><small>安装来源</small><strong>${plugin.sourceType === 'sideload' ? esc(plugin.source.replace(/^sideload:/, '')) : esc(plugin.source)}</strong></div>
      </div>
      <p class="form-hint">产物 SHA-256：<code>${esc(plugin.artifactSha256 || '未记录')}</code></p>
      ${plugin.sourceType === 'sideload' ? '<p class="form-hint">侧载插件不受平台背书，本地检查通过不升格为已审核；更新由用户显式重新侧载（默认关闭自动更新）。</p>' : ''}
    </div>

    <div class="detail-section">
      <h3>宿主能力 needs</h3>
      <div class="need-list">${needsHtml}</div>
    </div>

    <div class="detail-section">
      <h3>权限 permissions</h3>
      <div class="perm-list">${permsHtml}</div>
      ${hint}
    </div>

    ${hasCap('run_plugins') ? engineSectionHtml(plugin) : ''}
    ${hasCap('run_plugins') ? appSectionHtml(plugin) : ''}
  `;
}

function factSummary(f) {
  const p = f.payload || {};
  switch (f.type) {
    case 'plugin.installed': {
      const m = p.manifest || {};
      const side = p.sourceType === 'sideload' ? ' · 侧载 · 未验证 · 本地检查通过' : '';
      return `安装 ${m.name || p.pluginId || '插件'} v${m.version || '?'}（来源 ${p.source || '?'}${side}）`;
    }
    case 'plugin.enabled': return `启用插件 ${p.pluginId}`;
    case 'plugin.disabled': return `停用插件 ${p.pluginId}${p.reason === 'permission-revoked' ? '（权限被撤销）' : p.reason === 'uninstalled' ? '（卸载）' : p.reason === 'update' ? '（更新）' : '（用户操作）'}`;
    case 'plugin.uninstalled': {
      const keeps = (p.keeps || []).join('、') || '无';
      const dataDir = p.dataDir ? ` · 数据目录 ${p.dataDir}${p.dataRetained ? '（已保留）' : '（不存在，未创建）'}` : ' · 不落本机';
      return `卸载插件 ${p.pluginId} · 保留数据 ${keeps}${dataDir}`;
    }
    case 'plugin.update.staged': {
      const added = (p.permissionsAdded || []).join('、');
      const removed = (p.permissionsRemoved || []).join('、');
      const trust = p.trust
        ? ` · ${TRUST_REASON_LABELS[p.trust.reason] || p.trust.reason}${p.trust.reset ? '（信任重置）' : '（仅通知）'}`
        : '';
      return `暂存更新 ${p.pluginId} v${p.fromVersion} → v${p.toVersion}${added ? ` · 新增权限 ${added}` : ''}${removed ? ` · 移除权限 ${removed}` : ''}${trust}`;
    }
    case 'plugin.updated': {
      const trust = p.trust
        ? ` · ${TRUST_REASON_LABELS[p.trust.reason] || p.trust.reason}`
        : '';
      return `应用更新 ${p.pluginId} v${p.fromVersion} → v${p.toVersion}${p.trustReset ? `（信任重置${trust}，已清空授权需重新同意）` : trust}`;
    }
    case 'plugin.update.discarded': return `丢弃暂存更新 ${p.pluginId}`;
    case 'host.defaults.bootstrapped': {
      const defaults = (p.defaultPlugins || []).join('、') || '无';
      const installed = (p.installed || []).length ? ` · 已装 ${p.installed.join('、')}` : '';
      const enabled = (p.enabled || []).length ? ` · 已启用 ${p.enabled.join('、')}` : '';
      const skipped = (p.skipped || []).length ? ` · 跳过 ${p.skipped.length} 项` : '';
      return `首次启动默认插件引导：${defaults}${installed}${enabled}${skipped}`;
    }
    case 'permission.granted': return `授予 ${p.pluginId} · ${PERMISSION_LABELS[p.permission] || p.permission}（${TIER_LABELS[p.tier] || '永久'}）`;
    case 'permission.revoked': return `撤销 ${p.pluginId} · ${PERMISSION_LABELS[p.permission] || p.permission}${p.reason === 'uninstalled' ? '（卸载）' : ''}`;
    case 'permission.denied': return `拒绝 ${p.pluginId} · ${PERMISSION_LABELS[p.permission] || p.permission}（此后插件不能主动再问）`;
    case 'permission.requested': return `请求权限 ${p.pluginId} · ${PERMISSION_LABELS[p.permission] || p.permission}（${p.initiatedBy === 'user' ? '用户发起' : '插件发起'}）`;
    case 'permission.used': return `权限使用 ${permissionUseLine(f)}`;
    case 'permission.consumed': return `一次性授权已用完 ${p.pluginId} · ${PERMISSION_LABELS[p.permission] || p.permission}（${p.action}）`;
    case 'panel.opened': return `打开面板 ${p.pluginId}${p.runs === 'remote-entry' ? `（远程入口 · 数据 ${p.dataWhere} · 联网 ${p.remoteEndpoint || '未声明'}）` : ''}`;
    case 'engine.ran': return `运行 ${p.pluginId} 引擎 · ${p.bytes} 字节 · ${p.verified ? '校验通过' : '未通过'} · ${(p.digest || '').slice(0, 12)}…`;
    case 'app.ran': {
      const out = p.output || {};
      const label = out.title ? `${out.title} · ${out.preview || ''}` : JSON.stringify(out).slice(0, 36);
      return `运行 ${p.pluginId} 应用插件 · ${label}`;
    }
    case 'profile.created': return `新建组合「${p.name}」(${p.profileId})`;
    case 'profile.plugin.added': return `把 ${p.pluginId} 加入组合 ${p.profileId}`;
    case 'profile.plugin.removed': return `把 ${p.pluginId} 移出组合 ${p.profileId}`;
    case 'bundle.applied': return `应用产品包「${p.name}」v${p.version} → 组合 ${p.profileId}`;
    case 'patch.applied': {
      const count = Object.keys(p.rows || {}).length;
      return `补丁层「${p.label}」(${p.patchId}) → ${p.profileId} · ${count} 行`;
    }
    case 'vault.initialized': return `初始化保险柜 · 阈值 ${p.threshold} · 份额 ${(p.shares || []).join(' / ')}`;
    case 'escrow.keeper-set': {
      const ok = p.result === 'ok';
      return ok
        ? `设置保管人份额 · 托管版本 v${p.version}`
        : `设置保管人失败 · 托管版本 v${p.version} · ${p.errorCode || '未知错误'}`;
    }
    case 'escrow.keeper-confirmed': return `确认保管人仍在 · 距上次 ${p.monthsSincePrevious} 个月`;
    case 'layout.committed': return `提交布局「${p.name}」(${p.layoutId}) · form=${p.form} → 组合 ${p.profileId}`;
    case 'user.created': return `新建用户 ${p.username}（角色 ${p.role}）`;
    case 'user.role-changed': return `修改用户 ${p.username} 的角色为 ${p.role}`;
    case 'user.password-reset': return `重置用户 ${p.username} 的口令（现存会话已失效）`;
    case 'user.disabled': return `禁用用户 ${p.username}`;
    case 'user.enabled': return `重新启用用户 ${p.username}`;
    case 'user.deleted': return `删除用户 ${p.username}（原角色 ${p.role}）`;
    default: return `${f.type} ${JSON.stringify(p)}`;
  }
}

function formatTime(ms) {
  try { return new Date(ms).toLocaleTimeString('zh-CN', { hour12: false }); }
  catch (_) { return String(ms); }
}

function consoleSectionPlugins(slot) {
  return (state.installed || []).filter((p) =>
    ((p.manifest.provides || []).includes('console-section'))
    && p.manifest.console
    && p.manifest.console.slot === slot);
}

const CONSOLE_SECTION_UI = {
  facts: {
    rootId: 'facts-section-root',
    summaryId: 'facts-shown',
    loadingLabel: '正在打开事实日志插件面板…',
    icon: '≡',
    missingTitle: '尚未安装事实日志插件',
    missingText: '事实日志视图由官方插件提供：到「插件 → 可用插件包」安装「官方事实日志」（声明 console-section · facts 槽位与 facts.read 只读桥接口），或任意提供同一槽位的第三方插件。内核仍在继续记录事实。',
    disabledTitle: '事实日志插件已安装但未启用',
    disabledText: (p) => `已安装「${p.manifest.name}」（${p.manifest.id}），但当前处于停用状态；到「插件」页启用后即可查看可搜索、可筛选的证据列表。`,
    iframeTitle: '事实日志插件面板'
  },
  users: {
    rootId: 'users-section-root',
    summaryId: 'users-summary',
    loadingLabel: '正在打开用户管理插件面板…',
    icon: '◍',
    missingTitle: '尚未安装用户管理插件',
    missingText: '用户管理视图由官方插件提供：到「插件 → 可用插件包」安装「官方用户管理」（声明 console-section · users 槽位与 users.read / users.manage 桥接口），或任意提供同一槽位的第三方插件。宿主仍会逐调用校验能力与宿主确认。',
    disabledTitle: '用户管理插件已安装但未启用',
    disabledText: (p) => `已安装「${p.manifest.name}」（${p.manifest.id}），但当前处于停用状态；到「插件」页启用后即可管理服务器账号。`,
    iframeTitle: '用户管理插件面板'
  }
};

function renderConsoleSection(slot) {
  const cfg = CONSOLE_SECTION_UI[slot];
  if (!cfg) return;
  const root = $(cfg.rootId);
  if (!root) return;
  const summary = $(cfg.summaryId);
  if (slot === 'facts') {
    const count = (state.facts || []).length;
    if (summary) summary.textContent = `${count} 条`;
    $('facts-count').textContent = String(count);
  } else if (slot === 'users') {
    const authOn = Boolean(authInfo && authInfo.authRequired);
    if (summary) summary.textContent = authOn ? (hasCap('manage_users') ? '账号管理 · 写操作宿主确认' : '只读查看') : '仅服务器宿主启用账号体系';
    if (!authOn) {
      root.dataset.providerKey = '';
      root.dataset.providerId = '';
      root.innerHTML = `
        <div class="empty console-section-empty">
          <div class="empty-mark" aria-hidden="true">${cfg.icon}</div>
          <h2>本机桌面宿主免登录</h2>
          <p>桌面本地宿主是单操作者免登录模式，没有服务器账号体系；用户管理插件只在服务器宿主生效。</p>
        </div>
      `;
      return;
    }
  }
  if (activeTab !== slot) return;
  const plugins = consoleSectionPlugins(slot).filter((p) => p.hasPanel);
  const provider = plugins.find((p) => p.enabled);
  const disabledProvider = plugins.find((p) => !p.enabled);
  if (!provider) {
    root.dataset.providerKey = '';
    root.dataset.providerId = '';
    const isUsers = slot === 'users';
    root.innerHTML = `
      <div class="empty console-section-empty">
        <div class="empty-mark" aria-hidden="true">${cfg.icon}</div>
        <h2>${esc(disabledProvider ? cfg.disabledTitle : cfg.missingTitle)}</h2>
        <p>${esc(disabledProvider ? cfg.disabledText(disabledProvider) : cfg.missingText)}</p>
        <button class="btn small" type="button" data-action="tab" data-tab="plugins">去插件页</button>
      </div>
    `;
    return;
  }
  const key = `${provider.manifest.id}@${provider.manifest.version}`;
  if (root.dataset.providerKey === key) return;
  root.dataset.providerKey = key;
  root.dataset.providerId = provider.manifest.id;
  const apis = provider.manifest.consoleApis || [];
  root.innerHTML = `
    <div class="console-section-shell">
      <div class="panel-host-indicator console-section-indicator" role="status">
        <strong>宿主指示</strong>
        <span class="chip">本机插件</span>
        <span class="chip">${esc(provider.manifest.name)} · ${esc(provider.manifest.id)}</span>
        <span class="chip">槽位 ${esc(provider.manifest.console.slot)}</span>
        <span class="chip">面板在 iframe 内 · CSP connect-src 'none'</span>
        <span class="chip ${apis.length ? 'ok' : 'miss'}">控制台接口：${esc(apis.length ? apis.join(', ') : '无')}</span>
      </div>
      <div class="console-section-frame-wrap">
        <div class="console-section-loading" data-section="loading">${esc(cfg.loadingLabel)}</div>
        <iframe class="console-section-frame" data-section="frame" data-slot="${esc(slot)}" sandbox="allow-scripts" referrerpolicy="no-referrer" title="${esc(cfg.iframeTitle)}"></iframe>
      </div>
    </div>
  `;
  (async () => {
    try {
      const res = await api(`/api/plugins/${encodeURIComponent(provider.manifest.id)}/open`, { method: 'POST', body: '{}' });
      if (root.dataset.providerKey !== key) return;
      const frame = root.querySelector('[data-section="frame"]');
      const loading = root.querySelector('[data-section="loading"]');
      if (frame) {
        frame.srcdoc = window.TimeloamPanelSdk
          ? window.TimeloamPanelSdk.inject(res.html || '')
          : (res.html || '');
      }
      if (loading) loading.hidden = true;
    } catch (err) {
      if (root.dataset.providerKey !== key) return;
      const loading = root.querySelector('[data-section="loading"]');
      if (loading) {
        loading.hidden = false;
        loading.classList.add('error');
        loading.textContent = `无法打开插件面板：${err.message || err}`;
      }
    }
  })();
}

function renderAudit() {
  renderConsoleSection('facts');
}

function handleUsersRead(respond) {
  if (!authInfo || !authInfo.authRequired) {
    respond({ ok: false, error: '当前宿主未启用服务器账号体系', code: 'users.unavailable' });
    return;
  }
  if (!hasCap('view_users')) {
    respond({ ok: false, error: '当前账号没有 view_users 能力' });
    return;
  }
  api('/api/users')
    .then((res) => respond({
      ok: true,
      data: {
        ...res,
        canManage: hasCap('manage_users'),
        me: (authInfo.user && authInfo.user.username) || null
      }
    }))
    .catch((err) => respond({ ok: false, error: err.message || String(err), code: err.code }));
}

async function handleUsersManage(plugin, params, respond) {
  const fail = (error, code) => respond({ ok: false, error, code });
  if (!authInfo || !authInfo.authRequired) {
    fail('当前宿主未启用服务器账号体系', 'users.unavailable');
    return;
  }
  if (!hasCap('manage_users')) {
    fail('当前账号没有 manage_users 能力');
    return;
  }
  const action = String(params.action || '');
  const username = String(params.username || '').trim();
  const role = String(params.role || '').trim();
  const password = String(params.password || '');
  const lines = [];
  let path = '';
  let body = {};
  let destructive = false;
  if (action === 'create') {
    if (!username || !role) return fail('缺少用户名或角色', 'users.invalid');
    if (!password) return fail('口令不能为空', 'users.invalid');
    lines.push(`新建用户：${username}（角色 ${role}）`);
    lines.push('初始口令由插件提供；宿主确认框与事实审计都不会回显口令');
    path = '/api/users';
    body = { username, password, role };
  } else if (action === 'set-role') {
    if (!username || !role) return fail('缺少用户名或角色', 'users.invalid');
    lines.push(`修改用户 ${username} 的角色为 ${role}`);
    path = `/api/users/${encodeURIComponent(username)}/role`;
    body = { role };
  } else if (action === 'set-password') {
    if (!username) return fail('缺少用户名', 'users.invalid');
    if (!password) return fail('口令不能为空', 'users.invalid');
    lines.push(`重置用户 ${username} 的口令`);
    lines.push('该账号现有会话会立即失效，需要重新登录');
    path = `/api/users/${encodeURIComponent(username)}/password`;
    body = { password };
  } else if (action === 'set-disabled') {
    if (!username) return fail('缺少用户名', 'users.invalid');
    const disabled = Boolean(params.disabled);
    lines.push(`${disabled ? '禁用' : '重新启用'}账号：${username}`);
    if (disabled) lines.push('该账号现有会话会立即失效；当前登录账号与最后一个可用管理员不可禁用');
    path = `/api/users/${encodeURIComponent(username)}/disabled`;
    body = { disabled };
  } else if (action === 'delete') {
    if (!username) return fail('缺少用户名', 'users.invalid');
    destructive = true;
    lines.push(`删除账号：${username}`);
    lines.push('删除不可恢复；当前登录账号与最后一个可用管理员不可删除');
    path = `/api/users/${encodeURIComponent(username)}/delete`;
    body = {};
  } else {
    return fail(`未知用户管理动作：${action || '?'}`, 'users.invalid-action');
  }
  lines.push('宿主已核对当前账号具备 manage_users 能力；确认后才会调用服务端 API。');
  const choice = await showAuthDialog({
    title: `${plugin.manifest.name} · 宿主确认`,
    intro: '插件请求通过宿主受控写桥修改服务器账号；每次写操作都必须由你确认。',
    items: lines,
    buttons: [
      { value: 'deny', label: '取消', className: 'ghost' },
      { value: 'once', label: '确认执行', className: destructive ? 'danger-ghost' : '' }
    ]
  });
  if (choice !== 'once') {
    fail('已取消：未做任何变更', 'user.cancelled');
    return;
  }
  try {
    const res = await api(path, { method: 'POST', body: JSON.stringify(body) });
    respond({
      ok: true,
      data: {
        ...res,
        canManage: hasCap('manage_users'),
        me: (authInfo.user && authInfo.user.username) || null
      }
    });
  } catch (err) {
    fail(err.message || String(err), err.code);
  }
}

function handleConsoleRpc(frame, data) {
  if (!data || data.type !== 'tl-console-rpc') return;
  const root = frame.closest('.console-section-root');
  if (!root) return;
  const plugin = (state.installed || []).find((p) => p.manifest.id === root.dataset.providerId);
  const respond = (payload) => {
    if (frame.contentWindow) {
      frame.contentWindow.postMessage({ type: 'tl-console-rpc-result', id: data.id, ...payload }, '*');
    }
  };
  const apiName = data.api;
  const slot = frame.dataset.slot || '';
  const allowed = Boolean(
    plugin
    && plugin.enabled
    && plugin.manifest.provides && plugin.manifest.provides.includes('console-section')
    && plugin.manifest.console && plugin.manifest.console.slot === slot
    && (plugin.manifest.consoleApis || []).includes(apiName)
  );
  if (!allowed) {
    respond({ ok: false, error: `插件未声明控制台接口：${apiName || '?'}` });
    return;
  }
  if (apiName === 'facts.read') {
    const params = data.params || {};
    const q = new URLSearchParams();
    if (params.search) q.set('search', String(params.search));
    if (params.type) q.set('type', String(params.type));
    q.set('page', String(params.page || 1));
    q.set('pageSize', String(params.pageSize || 25));
    api(`/api/facts?${q.toString()}`)
      .then((res) => respond({ ok: true, data: res }))
      .catch((err) => respond({ ok: false, error: err.message || String(err), code: err.code }));
    return;
  }
  if (apiName === 'users.read') {
    handleUsersRead(respond);
    return;
  }
  if (apiName === 'users.manage') {
    handleUsersManage(plugin, data.params || {}, respond);
    return;
  }
  respond({ ok: false, error: `未知控制台接口：${apiName || '?'}` });
}

const HEALTH_ISSUE_LABELS = {
  'orphan-pending-dir': '无主暂存更新目录',
  'orphan-plugin-dir': '未记录插件目录',
  'installed-files-mismatch': '安装文件与记录摘要不一致',
  'projection-rebuild-failed': '状态投影重建失败'
};

function healthStatusChip(report) {
  if (!report) return '<span class="chip">未检查</span>';
  if (report.status === 'ok') return '<span class="chip ok">状态正常</span>';
  if (report.status === 'needs-align') return '<span class="chip miss">待对齐</span>';
  const n = Array.isArray(report.issues) ? report.issues.length : 0;
  return `<span class="chip miss">发现 ${n} 个问题</span>`;
}

function healthIssueHtml(issue) {
  const code = String(issue.code || '');
  const label = HEALTH_ISSUE_LABELS[code] || code || '未知问题';
  const severity = issue.severity || 'info';
  const tone = severity === 'error' ? ' is-error' : (severity === 'warn' ? ' is-warn' : '');
  return `<div class="health-issue${tone}">
    <div class="health-issue-head">
      <span class="chip ${issue.repairable ? 'warn' : 'miss'}">${issue.repairable ? '可自动修复' : '需人工核对'}</span>
      <strong>${esc(label)}</strong>
      <code>${esc(code)}</code>
      <span class="chip">${esc(severity)}</span>
    </div>
    <p class="health-issue-detail">${esc(issue.detail || '')}</p>
    ${issue.target ? `<p class="health-issue-target">位置：<code>${esc(issue.target)}</code></p>` : ''}
  </div>`;
}

function healthRepairCardHtml(rep) {
  const actions = Array.isArray(rep.actions) ? rep.actions : [];
  const skipped = Array.isArray(rep.skipped) ? rep.skipped : [];
  return `<div class="postbox health-repair-result">
    <h2 class="postbox-header">最近一次修复 <span class="chip ${rep.applied ? 'ok' : ''}">${rep.applied ? '已执行' : '仅预演'}</span></h2>
    <div class="inside">
      ${actions.length
        ? `<div class="health-repair-group"><strong>已执行动作（${actions.length}）</strong><ul>${actions.map((item) => `<li>${esc(item)}</li>`).join('')}</ul></div>`
        : '<p class="form-hint">没有执行任何动作。</p>'}
      ${skipped.length
        ? `<div class="health-repair-group"><strong>未自动处理 / 需人工核对（${skipped.length}）</strong><ul>${skipped.map((item) => `<li>${esc(item)}</li>`).join('')}</ul></div>`
        : ''}
    </div>
  </div>`;
}

function renderHealth() {
  const host = $('health-body');
  const summary = $('health-summary');
  if (!host) return;
  if (summary) summary.innerHTML = healthReport ? healthStatusChip(healthReport) : (healthLoading ? '<span class="chip">检查中…</span>' : '');
  if (healthError && !healthReport) {
    host.innerHTML = `<div class="postbox"><div class="inside">
      <p class="hint">读取状态体检报告失败：${esc(healthError)}</p>
      <div class="health-actions"><button class="btn small" type="button" data-action="health-refresh">重试</button></div>
    </div></div>`;
    return;
  }
  if (!healthReport) {
    host.innerHTML = `<div class="postbox"><div class="inside"><p class="form-hint">${healthLoading ? '正在检查本机状态…' : '尚未检查。点击右上角「重新体检」获取最新报告。'}</p></div></div>`;
    return;
  }
  const r = healthReport;
  const issues = Array.isArray(r.issues) ? r.issues : [];
  const repairable = issues.filter((item) => item.repairable);
  const steps = Array.isArray(r.alignmentSteps) ? r.alignmentSteps : [];
  const hasDataVersion = r.dataVersion !== null && r.dataVersion !== undefined;
  const statusLabel = r.status === 'ok' ? '正常' : (r.status === 'needs-align' ? '待对齐' : '存在问题');
  const canManage = hasCap('manage_plugins');
  host.innerHTML = `
    <div class="postbox-grid">
      <div class="postbox">
        <h2 class="postbox-header">状态版本与对齐</h2>
        <div class="inside">
          <div class="meta-grid">
            <div class="meta-cell"><small>程序支持状态版本</small><strong>v${esc(r.stateVersion)}</strong></div>
            <div class="meta-cell"><small>数据已对齐版本</small><strong>${hasDataVersion ? `v${esc(r.dataVersion)}` : '未对齐'}</strong></div>
            <div class="meta-cell"><small>体检结论</small><strong>${esc(statusLabel)}</strong></div>
          </div>
          <p class="form-hint">${steps.length
            ? `仍有待对齐步骤：${steps.map((step) => `<code>${esc(step)}</code>`).join('、')}（宿主启动时按顺序自动执行）`
            : '没有待执行的对齐步骤。'}</p>
          <p class="form-hint">启动顺序：配置信任根 → 对齐状态 → 引导默认插件。体检只读，不改动数据或插件。</p>
        </div>
      </div>
      <div class="postbox">
        <h2 class="postbox-header">安全修复</h2>
        <div class="inside">
          <p class="health-repair-summary">${issues.length
            ? `当前 ${issues.length} 个问题：${repairable.length} 项可自动修复，${issues.length - repairable.length} 项需人工核对。`
            : '没有需要修复的问题。'}</p>
          <p class="form-hint">自动修复只清理可安全重建的派生项与无主暂存目录；用户数据、未记录的插件目录、被改动的安装文件不会自动改动。</p>
          ${repairable.length && canManage
            ? `<div class="health-actions"><button class="btn" type="button" data-action="health-repair" ${healthRepairing ? 'disabled' : ''}>${healthRepairing ? '正在修复…' : `修复可自动项（${repairable.length} 项）`}</button></div>`
            : ''}
          ${issues.length && !canManage
            ? '<p class="hint">当前会话没有管理插件权限，无法执行修复；请换管理员会话，或在终端运行 <code>hivepost-doctor --repair</code>。</p>'
            : ''}
          ${issues.length && !repairable.length && canManage
            ? '<p class="hint">当前问题都需要人工核对，自动修复不会处理；可在终端运行 <code>hivepost-doctor</code> 查看详情。</p>'
            : ''}
        </div>
      </div>
    </div>
    <div class="postbox">
      <h2 class="postbox-header">问题列表 <span class="count">${issues.length}</span></h2>
      <div class="inside">
        ${issues.length
          ? `<div class="health-issue-list">${issues.map((issue) => healthIssueHtml(issue)).join('')}</div>`
          : '<div class="empty-mini health-clean">状态干净：没有发现无主暂存目录、安装文件不一致或投影重建问题。</div>'}
      </div>
    </div>
    ${healthRepair ? healthRepairCardHtml(healthRepair) : ''}
  `;
}

async function refreshHealth() {
  healthLoading = true;
  healthError = '';
  healthRepair = null;
  if (activeTab === 'health') renderHealth();
  try {
    const res = await api('/api/host/state/check');
    healthReport = res && res.report ? res.report : res;
  } catch (err) {
    healthError = err && err.message ? err.message : String(err);
  } finally {
    healthLoading = false;
    if (state) render();
  }
}

async function repairHealth() {
  if (healthRepairing || !hasCap('manage_plugins')) return;
  healthRepairing = true;
  renderHealth();
  try {
    const dry = await api('/api/host/state/repair', { method: 'POST', body: JSON.stringify({ apply: false }) });
    const preview = (dry && dry.report) || {};
    const actions = Array.isArray(preview.actions) ? preview.actions : [];
    if (!actions.length) {
      healthRepairing = false;
      healthRepair = preview;
      renderHealth();
      showToast('没有可自动执行的修复项');
      return;
    }
    const choice = await showAuthDialog({
      title: '修复可自动项',
      intro: '只清理可安全重建的派生项与无主暂存目录；用户数据、未记录的插件目录、被改动的安装文件不会被自动改动。',
      items: actions.map((item) => `将执行：${item}`),
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: `执行 ${actions.length} 项修复`, value: 'confirm', className: '' }
      ],
      cancelValue: 'cancel'
    });
    if (choice !== 'confirm') {
      healthRepairing = false;
      renderHealth();
      return;
    }
    const res = await api('/api/host/state/repair', { method: 'POST', body: JSON.stringify({ apply: true }) });
    if (res && res.state) state = res.state;
    healthRepair = (res && res.report) || null;
    const check = await api('/api/host/state/check');
    healthReport = check && check.report ? check.report : check;
    healthRepairing = false;
    render();
    const done = healthRepair && Array.isArray(healthRepair.actions) ? healthRepair.actions.length : 0;
    const left = healthRepair && Array.isArray(healthRepair.skipped) ? healthRepair.skipped.length : 0;
    showToast(left ? `已执行 ${done} 项修复；仍有 ${left} 项需人工核对` : `已执行 ${done} 项修复，状态已刷新`, 3600);
  } catch (err) {
    healthRepairing = false;
    renderHealth();
    showToast(`修复没有完成：${err && err.message ? err.message : String(err)}`, 0, 'error');
  }
}

function renderOverview() {
  const el = $('overview-body');
  if (!el) return;
  const installed = state.installed || [];
  const profiles = state.profiles || [];
  const bundles = state.bundles || [];
  const facts = state.facts || [];
  const host = state.host || {};
  const vault = state.vault || {};
  const enabledCount = installed.filter((p) => p.enabled).length;
  const readyProfiles = profiles.filter((p) => p.ready).length;
  const grants = installed.reduce((n, p) => n + p.grantedPermissions.length, 0);
  const deniedCount = installed.reduce((n, p) => n + (p.deniedPermissions || []).length, 0);
  const remoteCount = installed.filter((p) => p.manifest.runs === 'remote-entry').length;
  const offline = host.networkAvailable === false;
  const hostLine = $('overview-host-line');
  if (hostLine) hostLine.textContent = `${host.name || '宿主'} · v${host.version || '?'} · ${offline ? '离线' : '在线'} · ${(host.capabilities || []).length} 项能力`;
  const recent = facts.slice(-6).reverse();
  const recentHtml = recent.length
    ? recent.map((f) => {
        const cls = (f.type.split('.')[1] || '').replace(/[^a-z]/g, '');
        return `<tr class="fact ${cls}"><td class="col-seq">#${esc(f.seq)}</td><td><code>${esc(f.type)}</code><div class="fact-summary">${esc(factSummary(f))}</div></td><td class="col-time">${esc(formatTime(f.timeMs))}</td></tr>`;
      }).join('')
    : '<tr><td colspan="3" class="empty-mini">还没有事实。</td></tr>';
  el.innerHTML = `
    <div class="postbox-grid">
      <div class="postbox">
        <h2 class="postbox-header">站点概览</h2>
        <div class="inside">
          <div class="dash-grid">
            <div class="dash-card">
              <small>已安装插件</small>
              <strong>${installed.length}</strong>
              <span>${enabledCount} 个已启用${remoteCount ? ` · ${remoteCount} 个远程入口` : ''}</span>
              <div class="dash-actions">${hasCap('view_plugins') ? `<button class="btn small" type="button" data-action="tab" data-tab="plugins">${hasCap('manage_plugins') ? '管理插件' : '查看插件'}</button>` : ''}</div>
            </div>
            <div class="dash-card">
              <small>产品组合</small>
              <strong>${profiles.length}</strong>
              <span>${readyProfiles} 个可用产品</span>
              <div class="dash-actions">${hasCap('view_profiles') ? '<button class="btn small" type="button" data-action="tab" data-tab="profiles">查看组合</button>' : ''}</div>
            </div>
            <div class="dash-card">
              <small>产品包</small>
              <strong>${bundles.length}</strong>
              <span>${bundles.filter((b) => b.manifest).length} 个有效 / ${bundles.filter((b) => b.hasLayout).length} 个含主题布局</span>
              <div class="dash-actions">${hasAnyCap(['view_plugins', 'view_profiles']) ? '<button class="btn small" type="button" data-action="tab" data-tab="bundles">查看产品包</button>' : ''}</div>
            </div>
            <div class="dash-card">
              <small>权限授权</small>
              <strong>${grants}</strong>
              <span>${deniedCount} 条已拒绝</span>
              <div class="dash-actions"><button class="btn small" type="button" data-action="tab" data-tab="permissions">权限设置</button></div>
            </div>
            <div class="dash-card">
              <small>保险柜恢复</small>
              <strong>${vault.initialized ? '已初始化' : '未初始化'}</strong>
              <span>${vault.initialized ? `${vault.threshold || 2} 份阈值 · ${vault.fullForgetRecoverable ? '全忘可救' : '全忘不可救'}` : '建立保险柜后显示健康度'}</span>
              <div class="dash-actions">${hasCap('view_vault') ? `<button class="btn small" type="button" data-action="tab" data-tab="vault">${hasCap('manage_vault') ? '保险柜与恢复' : '查看保险柜'}</button>` : ''}</div>
            </div>
            <div class="dash-card">
              <small>事实日志</small>
              <strong>${facts.length}</strong>
              <span>只追加，全部状态由此投影</span>
              <div class="dash-actions">${hasCap('view_facts') ? '<button class="btn small" type="button" data-action="tab" data-tab="facts">查看事实日志</button>' : ''}</div>
            </div>
          </div>
        </div>
      </div>
      <div class="postbox">
        <h2 class="postbox-header">最近活动</h2>
        <div class="inside">
          <table class="wp-list-table striped-table compact-table">
            <thead><tr><th class="col-seq">#</th><th>类型 / 摘要</th><th class="col-time">时间</th></tr></thead>
            <tbody>${recentHtml}</tbody>
          </table>
        </div>
      </div>
    </div>
  `;
}

function renderSettings() {
  const el = $('settings-center');
  if (!el) return;
  const host = state.host || {};
  const caps = (host.capabilities || []).map((cap) => `<code>${esc(cap)}</code>`).join(' ') || '<span class="empty-mini">无</span>';
  const comps = (host.components || []).map((cap) => `<code>${esc(cap)}</code>`).join(' ')
    || '<span class="empty-mini">无（服务器宿主没有前台渲染组件）</span>';
  el.innerHTML = `
    <div class="page-head">
      <h1>设置</h1>
      <div class="page-actions"><span class="chip">HostProfile 注入</span></div>
    </div>
    <div class="postbox">
      <h2 class="postbox-header">宿主信息</h2>
      <div class="inside">
        <table class="form-table">
          <tbody>
            <tr><th scope="row">宿主名称</th><td><strong>${esc(host.name || '?')}</strong></td></tr>
            <tr><th scope="row">宿主版本</th><td>v${esc(host.version || '?')}</td></tr>
            <tr><th scope="row">网络状态</th><td>${host.networkAvailable === false ? '<span class="chip miss">离线（远程入口不可用）</span>' : '<span class="chip ok">在线</span>'}</td></tr>
            <tr><th scope="row">规模</th><td>${(state.installed || []).length} 个已安装插件 / ${(state.profiles || []).length} 个产品组合</td></tr>
            <tr><th scope="row">宿主能力 capabilities</th><td><div class="cap-list">${caps}</div></td></tr>
            <tr><th scope="row">前台渲染组件 components</th><td><div class="cap-list">${comps}</div></td></tr>
          </tbody>
        </table>
        <p class="description">第一版没有外部配置文件与账号体系；桌面宿主通过 Electron 壳与 napi 桥接入内核，服务器宿主通过 HTTP 接入同一内核与同一套控制台。</p>
      </div>
    </div>
  `;
}

function profileSummary(profile, installedMap) {
  const effective = Array.isArray(profile.effectivePluginIds) ? profile.effectivePluginIds : profile.pluginIds;
  const total = effective.length;
  const enabled = effective.filter((id) => {
    const p = installedMap.get(id);
    return Boolean(p && p.enabled);
  }).length;
  return {
    total,
    enabled,
    ready: total > 0 && enabled === total,
    baseTotal: profile.pluginIds.length,
    disabledPatches: (profile.disabledByPatch || []).length,
    patchCount: (profile.patches || []).length
  };
}

function profileBadge(sum) {  if (sum.ready) return '<span class="badge enabled">可用产品</span>';
  if (sum.total === 0) return '<span class="badge disabled">空组合</span>';
  return `<span class="badge blocked_permissions">待启用 ${sum.total - sum.enabled}</span>`;
}

function renderProfiles() {
  const profiles = state.profiles || [];
  const installedMap = new Map(state.installed.map((p) => [p.manifest.id, p]));
  const createBox = $('profile-create-box');
  if (createBox) createBox.hidden = !hasCap('manage_profiles');
  $('profile-count').textContent = String(profiles.length);
  $('profiles-count').textContent = String(profiles.length);
  const profilesSummary = $('profiles-summary');
  if (profilesSummary) profilesSummary.textContent = `${profiles.length} 个组合 / ${profiles.filter((p) => p.ready).length} 个可用`;
  const list = $('profile-list');
  list.innerHTML = '';
  if (!profiles.length) {
    selectedProfileId = null;
    list.innerHTML = '<div class="empty-mini">还没有组合。新建一个，把已安装插件放进去。</div>';
    return;
  }
  for (const prof of profiles) {
    const sum = profileSummary(prof, installedMap);
    const effective = Array.isArray(prof.effectivePluginIds) ? prof.effectivePluginIds : prof.pluginIds;
    const names = effective.map((id) => {
      const p = installedMap.get(id);
      return p ? p.manifest.name : id;
    });
    const card = document.createElement('div');
    card.className = 'inst-card profile-card' + (prof.id === selectedProfileId ? ' selected' : '');
    card.dataset.action = 'select-profile';
    card.dataset.id = prof.id;
    card.innerHTML = `
      <div class="row"><h3>${esc(prof.name)}</h3>${profileBadge(sum)}</div>
      <p>${esc(prof.id)} · ${sum.total} 生效 / ${sum.baseTotal} 基础 · ${sum.enabled} 已启用</p>
      <div class="meta"><span class="chip">${esc(names.length ? names.join(' + ') : '补丁把生效插件全部停用了')}</span>${sum.patchCount ? `<span class="chip">补丁 ${sum.patchCount} 层</span>` : ''}</div>
    `;
    list.appendChild(card);
  }
}

function renderBundles() {
  const bundles = state.bundles || [];
  const countEl = $('bundle-count');
  if (countEl) countEl.textContent = String(bundles.length);
  const menuCount = $('bundles-count');
  if (menuCount) menuCount.textContent = String(bundles.length);
  const summary = $('bundle-summary');
  if (summary) summary.textContent = `${bundles.length} 个产品包 / ${bundles.filter((b) => b.hasLayout).length} 个含主题布局`;
  const list = $('bundle-list');
  if (!list) return;
  list.innerHTML = '';
  if (!bundles.length) {
    list.innerHTML = '<div class="empty-mini">bundles 目录里没有产品包。</div>';
    return;
  }
  for (const b of bundles) {
    const card = document.createElement('div');
    card.className = 'src-card';
    if (!b.manifest) {
      card.innerHTML = `<h3>${esc(b.sourceId)}</h3><p class="err">产品包无效：${esc(b.error || '未知错误')}</p>`;
      list.appendChild(card);
      continue;
    }
    const m = b.manifest;
    const patchCount = Object.keys(m.patch || {}).length;
    const applied = (state.profiles || []).some((p) => p.id === m.profile.id);
    const scopeLabel = b.selfContained ? '自包含' : '引用本地插件';
    const canApply = hasCap('manage_plugins') && hasCap('manage_profiles');
    const themeChip = b.hasLayout
      ? '<span class="chip ok">主题 · 含 desktop 布局</span>'
      : '<span class="chip">仅插件包 · 无布局</span>';
    card.innerHTML = `
      <div class="row">
        <div>
          <h3>${esc(m.name)} ${themeChip}</h3>
          <p>${esc(m.id)} · v${esc(m.version)} · 目标产品组合（Profile）：<code>${esc(m.profile.id)}</code>（${esc(m.profile.name)}）</p>
        </div>
        <button class="btn small" type="button" data-action="apply-bundle" data-source="${esc(b.sourceId)}" ${applied || !canApply ? 'disabled' : ''}>${applied ? '已应用' : (canApply ? '应用产品包' : '只读')}</button>
      </div>
      <div class="meta">
        <span class="chip">${m.plugins.length} 个插件</span>
        ${patchCount ? `<span class="chip">补丁 ${patchCount}</span>` : ''}
        <span class="chip">${esc(scopeLabel)}</span>
        ${applied ? '<span class="chip ok">已创建对应产品组合</span>' : ''}
      </div>
    `;
    list.appendChild(card);
  }
}

function renderProfileDetail() {
  const wrap = $('profile-center');
  const profiles = state.profiles || [];
  const prof = profiles.find((p) => p.id === selectedProfileId);
  if (!prof) {
    wrap.innerHTML = `
      <div class="empty">
        <div class="empty-mark">+</div>
        <h2>还没有产品组合</h2>
        <p>在左侧新建一个组合，或直接应用一个「产品包」；再把已安装插件加进去。产品 = 组合，控制台不是产品。</p>
      </div>
    `;
    return;
  }
  const installedMap = new Map(state.installed.map((p) => [p.manifest.id, p]));
  const canManage = hasCap('manage_profiles');
  const canRun = hasCap('run_plugins');
  const sum = profileSummary(prof, installedMap);
  const disabledByPatch = new Set(prof.disabledByPatch || []);
  const patches = prof.patches || [];
  const included = prof.pluginIds.map((id) => installedMap.get(id)).filter(Boolean);
  const includedHtml = included.length
    ? included.map((p) => {
        const m = p.manifest;
        const patchedOff = disabledByPatch.has(m.id);
        const statusBadge = patchedOff
          ? '<span class="badge disabled">补丁停用</span>'
          : `<span class="badge ${esc(p.status)}">${esc(STATUS_LABELS[p.status] || p.status)}</span>`;
        const patchBtn = canManage
          ? (patchedOff
            ? `<button class="btn small ghost" type="button" data-action="toggle-patch" data-profile-id="${esc(prof.id)}" data-id="${esc(m.id)}" data-disable="false">补丁恢复</button>`
            : `<button class="btn small ghost" type="button" data-action="toggle-patch" data-profile-id="${esc(prof.id)}" data-id="${esc(m.id)}" data-disable="true">补丁停用</button>`)
          : '';
        const runAction = p.hasApp ? 'profile-run-app' : (p.hasEngine ? 'profile-run-engine' : '');
        const runBtn = canRun && runAction && !patchedOff
          ? `<button class="btn small" type="button" data-action="${runAction}" data-profile-id="${esc(prof.id)}" data-id="${esc(m.id)}" ${p.enabled ? '' : 'disabled'} title="${p.enabled ? '用本组合的生效配置运行' : '先启用插件'}">按组合运行</button>`
          : '';
        return `
          <div class="profile-plugin-row">
            <div class="left">
              <span class="dot ${p.enabled && !patchedOff ? 'on' : ''}"></span>
              <div><h4>${esc(m.name)}</h4><p>${esc(m.id)} · v${esc(m.version)} · ${esc(m.data.where)}</p></div>
            </div>
            <div class="right">
              ${statusBadge}
              ${runBtn}
              ${patchBtn}
              ${canManage ? `<button class="btn small danger-ghost" type="button" data-action="profile-remove-plugin" data-profile-id="${esc(prof.id)}" data-id="${esc(m.id)}">移出</button>` : ''}
            </div>
          </div>
        `;
      }).join('')
    : '<div class="profile-empty">这个组合还是空的。从下面把已安装插件加进来，或应用左侧的产品包；全部启用后组合就绪。</div>';

  const candidates = state.installed.filter((p) => !prof.pluginIds.includes(p.manifest.id));
  const addHtml = candidates.length
    ? candidates.map((p) => {
        const m = p.manifest;
        return `
          <div class="profile-plugin-row">
            <div class="left">
              <span class="dot ${p.enabled ? 'on' : ''}"></span>
              <div><h4>${esc(m.name)}</h4><p>${esc(m.id)} · v${esc(m.version)}</p></div>
            </div>
            <div class="right">
              <span class="badge ${esc(p.status)}">${esc(STATUS_LABELS[p.status] || p.status)}</span>
              ${canManage ? `<button class="btn small" type="button" data-action="profile-add-plugin" data-profile-id="${esc(prof.id)}" data-id="${esc(m.id)}">加入组合</button>` : ''}
            </div>
          </div>
        `;
      }).join('')
    : '<div class="empty-mini">所有已安装插件都在这个组合里了。去「插件与能力」页安装更多插件。</div>';

  const patchesHtml = patches.length
    ? patches.map((pt) => {
        const rows = Object.entries(pt.rows || {}).map(([pid, row]) => {
          const parts = [];
          if (row.disabled === true) parts.push('停用');
          if (row.disabled === false) parts.push('恢复');
          if (row.config) parts.push('config ' + JSON.stringify(row.config));
          return `${pid}: ${parts.join(' · ')}`;
        }).join('；');
        return `
          <div class="profile-plugin-row patch-row">
            <div class="left">
              <span class="dot ${pt.source === 'bundle' ? 'on' : ''}"></span>
              <div><h4>${esc(pt.label)}</h4><p>${esc(pt.patchId)} · ${esc(pt.source)} · ${esc(rows)}</p></div>
            </div>
          </div>
        `;
      }).join('')
    : '<div class="empty-mini">还没有补丁层。点插件行的「补丁停用/补丁恢复」加一层用户补丁；应用产品包会自动带默认补丁层。</div>';

  const configEntries = Object.entries(prof.effectiveConfig || {});
  const configHtml = configEntries.length
    ? `<div class="detail-section"><h3>生效配置 effectiveConfig</h3><pre class="config-pre">${esc(JSON.stringify(prof.effectiveConfig, null, 2))}</pre></div>`
    : '';

  const effectiveNames = (prof.effectivePluginIds || prof.pluginIds).map((id) => installedMap.get(id)).filter(Boolean).map((p) => p.manifest.name);
  const runRes = profileRunResults[prof.id];
  const runHtml = runRes
    ? `<div class="detail-section"><h3>最近一次按组合运行（${esc(runRes.pluginId)} · ${esc(runRes.kind)}）</h3><div class="app-result profile-run-result"><span>结果（已注入本组合 effectiveConfig）</span><pre>${esc(JSON.stringify(runRes.result, null, 2))}</pre></div></div>`
    : '';
  const hint = sum.baseTotal === 0
    ? '组合为空：产品还没有任何能力。'
    : (sum.total === 0
      ? '补丁层把生效插件全部停用了：这个 Profile 目前没有可用能力。'
      : (sum.ready
        ? `生效插件全部启用（${sum.enabled}/${sum.total}），这个 Profile 现在就是一个可用产品。`
        : `生效插件 ${sum.enabled}/${sum.total} 已启用；到「插件与能力」页授权并启用后，组合自动变为可用。`));

  wrap.innerHTML = `
    <div class="detail-head">
      <div>
        <h2>${esc(prof.name)}</h2>
        <div class="sub">Profile · ${esc(prof.id)} · ${sum.baseTotal} 个基础插件 · ${sum.total} 个生效 · ${sum.enabled} 个已启用</div>
      </div>
      <div class="actions">${profileBadge(sum)}</div>
    </div>
    <div class="profile-banner ${sum.ready ? 'ready' : ''}">
      <strong>产品 = 这个组合${sum.disabledPatches ? `（补丁停用 ${sum.disabledPatches} 个）` : ''}</strong>
      <span>生效插件：${esc(effectiveNames.length ? effectiveNames.join(' + ') : '无')}。补丁层只改生效结果，不删基础组合；控制台本身不是产品。</span>
    </div>
    <div class="detail-section">
      <h3>组合里的插件（基础组合 ${sum.baseTotal}）</h3>
      ${includedHtml}
    </div>
    <div class="detail-section">
      <h3>添加到这个组合</h3>
      ${addHtml}
    </div>
    <div class="detail-section">
      <h3>补丁层（按顺序叠加，后写覆盖）</h3>
      ${patchesHtml}
    </div>
    ${configHtml}
    ${runHtml}
    <p class="hint ${sum.ready ? 'ok' : ''}">${esc(hint)}</p>
  `;
}

function frontEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
}

function isRemoteOffline(plugin) {
  return Boolean(
    plugin
    && plugin.manifest.runs === 'remote-entry'
    && state.host
    && state.host.networkAvailable === false
  );
}

function hostIndicatorText(plugin) {
  const m = plugin.manifest;
  if (m.runs === 'remote-entry') {
    const offline = isRemoteOffline(plugin);
    return `宿主指示：远程入口 · ${remoteDataLine(m)} · 联网地址：${m.remoteEndpoint || '未声明'} · ${offline ? '当前离线不可用' : '在线'}`;
  }
  return `宿主指示：本机插件 · ${remoteDataLine(m)}`;
}

// 宿主提供的桌面组件目录：布局数据只引用这里的组件类型，渲染过程不使用 innerHTML/脚本。
function renderFrontNode(node, profile) {
  const type = node && node.type;
  const props = (node && node.props) || {};
  if (type === 'stack' || type === 'row') {
    const box = frontEl('div', `front-node ${type === 'stack' ? 'front-stack' : 'front-row'}${props.gap ? ` front-gap-${props.gap}` : ''}`);
    for (const child of (node.children || [])) box.appendChild(renderFrontNode(child, profile));
    return box;
  }
  if (type === 'heading') {
    const level = Math.min(3, Math.max(1, Number(props.level || 1)));
    return frontEl(`h${level + 1}`, 'front-heading front-node', props.text || '');
  }
  if (type === 'text') {
    return frontEl('p', `front-text front-node${props.tone ? ` tone-${props.tone}` : ''}`, props.text || '');
  }
  if (type === 'sample-workbench') {
    const card = frontEl('div', 'front-card front-node');
    card.appendChild(frontEl('h3', '', props.title || '示例工作台'));
    card.appendChild(frontEl('p', 'front-hint', '示例工作台组件：由宿主提供实际内容；这里只做布局预览。'));
    return card;
  }
  if (type === 'plugin-panel' || type === 'plugin-run') {
    const isRun = type === 'plugin-run';
    const card = frontEl('div', 'front-card front-node');
    const installed = state.installed.find((p) => p.manifest.id === props.pluginId);
    const effective = (profile.effectivePluginIds || profile.pluginIds || []);
    const inProfile = effective.includes(props.pluginId);
    const title = props.title || (installed ? installed.manifest.name : props.pluginId);
    card.appendChild(frontEl('h3', '', title));
    if (!installed) {
      card.appendChild(frontEl('p', 'front-hint', `插件未安装：${props.pluginId}`));
      return card;
    }
    if (!inProfile) {
      card.appendChild(frontEl('p', 'front-hint', `插件不在当前组合：${props.pluginId}`));
      return card;
    }
    if (!installed.enabled) {
      card.appendChild(frontEl('p', 'front-hint', isRun ? '插件未启用，启用后可按组合运行。' : '插件未启用，启用后可在前台打开面板。'));
      return card;
    }
    if (!isRun) {
      if (!installed.hasPanel) {
        card.appendChild(frontEl('p', 'front-hint', '该插件没有面板入口。'));
        return card;
      }
      const hostLine = frontEl(
        'div',
        `front-host-indicator${isRemoteOffline(installed) ? ' offline' : ''}`,
        hostIndicatorText(installed)
      );
      hostLine.setAttribute('role', 'status');
      card.appendChild(hostLine);
      const frame = document.createElement('iframe');
      frame.className = 'front-frame';
      frame.setAttribute('sandbox', 'allow-scripts');
      frame.setAttribute('referrerpolicy', 'no-referrer');
      frame.title = title;
      const btn = frontEl('button', 'btn small', '打开面板');
      btn.type = 'button';
      btn.dataset.action = 'front-open-panel';
      btn.dataset.id = props.pluginId;
      card.appendChild(btn);
      card.appendChild(frame);
      return card;
    }
    const hostLine = frontEl(
      'div',
      `front-host-indicator${isRemoteOffline(installed) ? ' offline' : ''}`,
      hostIndicatorText(installed)
    );
    hostLine.setAttribute('role', 'status');
    card.appendChild(hostLine);
    const input = document.createElement('textarea');
    input.rows = 2;
    input.className = 'front-input';
    input.value = props.input || '';
    card.appendChild(input);
    const actions = frontEl('div', 'engine-actions');
    const btn = frontEl('button', 'btn small', props.button || (props.kind === 'engine' ? '运行引擎' : '运行应用插件'));
    btn.type = 'button';
    btn.dataset.action = props.kind === 'engine' ? 'front-run-engine' : 'front-run-app';
    btn.dataset.id = props.pluginId;
    btn.dataset.profileId = profile.id;
    btn.dataset.label = props.label || 'layout.txt';
    actions.appendChild(btn);
    actions.appendChild(frontEl('span', 'engine-note', props.kind === 'engine' ? '按组合配置运行 · WASM 沙箱' : '按组合配置运行 · QuickJS 沙箱'));
    card.appendChild(actions);
    const pre = frontEl('pre', 'front-result');
    pre.hidden = true;
    card.appendChild(pre);
    return card;
  }
  const fallback = frontEl('div', 'front-card front-node');
  fallback.appendChild(frontEl('p', 'front-hint', `宿主未提供组件：${type || '未知'}`));
  return fallback;
}

function renderFrontSidebar() {
  const list = $('front-profile-list');
  if (!list) return;
  const profiles = state.profiles || [];
  $('front-profile-count').textContent = String(profiles.length);
  list.innerHTML = '';
  if (!profiles.length) {
    list.innerHTML = '<div class="empty-mini">还没有组合。去「产品组合」应用一个产品包。</div>';
    return;
  }
  for (const prof of profiles) {
    const card = document.createElement('div');
    card.className = 'inst-card profile-card' + (prof.id === selectedProfileId ? ' selected' : '');
    card.dataset.action = 'select-profile';
    card.dataset.id = prof.id;
    const hasLayout = Boolean(prof.layouts && prof.layouts.desktop);
    const layout = hasLayout ? prof.layouts.desktop.layout : null;
    card.innerHTML = `
      <div class="row"><h3>${esc(prof.name)}</h3><span class="chip ${hasLayout ? 'ok' : 'miss'}">${hasLayout ? 'desktop 布局' : '无布局'}</span></div>
      <p>${esc(prof.id)} · ${hasLayout ? esc(layout.name) : '等待 layout.committed'}</p>
    `;
    list.appendChild(card);
  }
}

function renderFront() {
  const wrap = $('front-center');
  if (!wrap) return;
  const frontSummary = $('front-summary');
  if (frontSummary) frontSummary.textContent = `${(state.host.components || []).length} 个宿主组件 / desktop 单形态`;
  const profiles = state.profiles || [];
  const prof = profiles.find((p) => p.id === selectedProfileId) || profiles[0];
  wrap.innerHTML = '';
  if (!prof) {
    const empty = document.createElement('div');
    empty.className = 'empty';
    const mark = document.createElement('div');
    mark.className = 'empty-mark';
    mark.textContent = '▦';
    const h = document.createElement('h2');
    h.textContent = '还没有可预览的产品组合';
    const p = document.createElement('p');
    p.textContent = '去「产品组合」应用一个产品包，或在「插件与能力」建组合；带 desktop 布局的 Profile 会在前台按布局数据渲染。';
    empty.append(mark, h, p);
    wrap.appendChild(empty);
    return;
  }
  const layoutView = prof.layouts && prof.layouts.desktop;
  const head = document.createElement('div');
  head.className = 'detail-head';
  const info = document.createElement('div');
  const h2 = document.createElement('h2');
  h2.textContent = prof.name;
  info.appendChild(h2);
  const sub = document.createElement('div');
  sub.className = 'sub';
  sub.textContent = layoutView
    ? `桌面单形态前台 · 布局 ${layoutView.layout.name}（${layoutView.layout.id}） · form=${layoutView.layout.form} · sha ${layoutView.sha256.slice(0, 12)}…`
    : `桌面单形态前台 · Profile ${prof.id} · 尚无 desktop 布局`;
  info.appendChild(sub);
  head.appendChild(info);
  const actions = document.createElement('div');
  actions.className = 'actions';
  const components = (state.host.components || []).join(' / ') || '无';
  actions.appendChild(frontEl('span', 'chip', `宿主组件：${components}`));
  head.appendChild(actions);
  wrap.appendChild(head);
  if (!layoutView) {
    const empty = document.createElement('div');
    empty.className = 'empty';
    const mark = document.createElement('div');
    mark.className = 'empty-mark';
    mark.textContent = '⌗';
    const h = document.createElement('h2');
    h.textContent = '这个组合还没有提交布局数据';
    const p = document.createElement('p');
    p.textContent = '布局是数据不是代码：给 Bundle 附带 layout.json（form=desktop），或调用 POST /api/profiles/{id}/layout 提交符合 schema 的布局数据。';
    empty.append(mark, h, p);
    wrap.appendChild(empty);
    return;
  }
  wrap.appendChild(renderFrontNode(layoutView.layout.root, prof));
}

/* ===== 宿主编辑器工作区（通用：加载任意 provides=["layout-editor"] 的插件面板 + 只读预览 + commit_layout 保存） ===== */
const LAYOUT_EDITOR_ROLE = 'layout-editor';

function layoutProviders() {
  return (state.installed || []).filter((p) => p.hasPanel && ((p.manifest.provides || []).includes(LAYOUT_EDITOR_ROLE)));
}

function enabledLayoutProviders() {
  return layoutProviders().filter((p) => p.enabled);
}

function currentEditorRoot() {
  if (editorMode) return $('editor-mode');
  if (activeTab === 'editor') return $('editor-console-root');
  return null;
}

function currentEditorProfile() {
  const profiles = (state && state.profiles) || [];
  return profiles.find((p) => p.id === selectedProfileId) || profiles[0] || null;
}

function starterEditorLayout(prof) {
  const profileName = prof && prof.name ? prof.name : '桌面';
  const safeName = profileName.slice(0, 68);
  return {
    schema: 1,
    id: 'desktop-draft',
    name: `${safeName} · 桌面布局`,
    form: 'desktop',
    root: {
      type: 'stack',
      props: { gap: 'md' },
      children: [
        { type: 'heading', props: { text: profileName, level: 1 } },
        {
          type: 'text',
          props: {
            text: '这是布局草稿。左侧布局器插件面板修改并发送草稿，右侧由宿主 renderFrontNode 实时预览；保存前由内核严格校验。',
            tone: 'muted'
          }
        }
      ]
    }
  };
}

function editorInitialLayout(prof) {
  if (editorDraftFor === prof.id && editorDraft) return editorDraft;
  const view = prof.layouts && prof.layouts.desktop;
  if (view && view.layout) return view.layout;
  return starterEditorLayout(prof);
}

function renderEditorPreview(root, prof, layout) {
  const preview = root.querySelector('[data-editor="preview"]');
  if (!preview) return;
  preview.innerHTML = '';
  if (!layout || typeof layout !== 'object') {
    preview.appendChild(frontEl('div', 'empty-mini', '等待布局器插件发送草稿…'));
    return;
  }
  if (!layout.root || typeof layout.root !== 'object' || Array.isArray(layout.root)) {
    preview.appendChild(frontEl('div', 'empty-mini', '草稿缺少合法的 root 节点，无法预览。'));
    return;
  }
  const isDraft = editorDraftFor === prof.id && editorDraft;
  const sub = frontEl(
    'div',
    'front-mode-sub',
    `${isDraft ? '草稿（未保存）' : '当前布局'}「${layout.name || '未命名'}」(${layout.id || '?'}) · form=${layout.form || '?'} · 只读预览`
  );
  preview.appendChild(sub);
  const surface = frontEl('div', 'front-mode-surface');
  surface.appendChild(renderFrontNode(layout.root, prof));
  preview.appendChild(surface);
}

function syncEditorWorkspace(root, prof) {
  if (!root || !prof) return;
  const provider = enabledLayoutProviders().find((p) => p.manifest.id === editorProviderId);
  if (!provider) return;
  const layout = editorInitialLayout(prof);
  const barTitle = root.querySelector('[data-editor="bar-title"]');
  if (barTitle) barTitle.textContent = `${prof.name} · 编辑器`;
  const barMeta = root.querySelector('[data-editor="bar-meta"]');
  if (barMeta) {
    barMeta.textContent = `桌面单形态 · 布局器 ${provider.manifest.name}（${provider.manifest.id}）· 草稿实时预览`;
  }
  const indicator = root.querySelector('[data-editor="indicator"]');
  if (indicator) {
    indicator.textContent = `宿主指示：本机插件 · 布局器 provider ${provider.manifest.id} · 沙箱 iframe（仅 postMessage 草稿，无网络 / 文件 / 宿主 DOM 权限）`;
  }
  const providerChip = root.querySelector('[data-editor="provider-chip"]');
  if (providerChip) providerChip.textContent = `provides: ${LAYOUT_EDITOR_ROLE} · ${provider.manifest.id}`;
  const draftMeta = root.querySelector('[data-editor="draft-meta"]');
  if (draftMeta) {
    const isDraft = editorDraftFor === prof.id && editorDraft;
    const view = prof.layouts && prof.layouts.desktop;
    draftMeta.textContent = isDraft
      ? `草稿（未保存）· ${layout.name || layout.id || '未命名'}`
      : (view ? `已提交布局 · ${view.layout.name}` : '起始草稿（尚未保存）');
  }
  renderEditorPreview(root, prof, layout);

  const validateEl = root.querySelector('[data-editor="validate"]');
  const noticeEl = root.querySelector('[data-editor="notice"]');
  const status = editorValidation.status;
  if (validateEl && noticeEl) {
    if (status === 'validating') {
      validateEl.className = 'chip';
      validateEl.textContent = '内核校验中…';
      noticeEl.className = 'editor-notice-line';
      noticeEl.textContent = '草稿已经 postMessage 交给宿主，正在调用内核 validate（只校验，不落事实）…';
    } else if (status === 'valid') {
      validateEl.className = 'chip ok';
      validateEl.textContent = '内核校验通过';
      noticeEl.className = 'editor-notice-line ok';
      noticeEl.textContent = '草稿通过内核严格校验（只校验不落事实）；点击「保存布局」会再走 commit_layout 并写 layout.committed 事实。';
    } else if (status === 'saved') {
      validateEl.className = 'chip ok';
      validateEl.textContent = '已保存';
      const view = prof.layouts && prof.layouts.desktop;
      noticeEl.className = 'editor-notice-line ok';
      noticeEl.textContent = view
        ? `已保存布局「${view.layout.name}」到组合 ${prof.id}（layout.committed · sha256 ${view.sha256.slice(0, 12)}…）。`
        : `已保存布局到组合 ${prof.id}。`;
    } else if (status === 'invalid' || status === 'error') {
      validateEl.className = 'chip miss';
      validateEl.textContent = '内核校验未通过';
      noticeEl.className = 'editor-notice-line miss';
      noticeEl.textContent = editorValidation.error || '布局校验未通过';
    } else {
      validateEl.className = 'chip';
      validateEl.textContent = '等待草稿';
      noticeEl.className = 'editor-notice-line';
      noticeEl.textContent = '在左侧布局器插件面板修改布局并发送草稿；右侧实时预览草稿，保存前由内核校验。';
    }
  }
  const saveBtn = root.querySelector('[data-editor="save"]');
  if (saveBtn) {
    const hasDraft = Boolean(editorDraft && editorDraftFor === prof.id);
    saveBtn.disabled = !hasCap('manage_profiles') || editorSaving || !hasDraft || status !== 'valid';
  }
}

async function loadEditorProviderPanel(root, prof, provider, key) {
  if (root.dataset.panelRequestKey === key) return;
  root.dataset.panelRequestKey = key;
  const frame = root.querySelector('[data-editor="frame"]');
  if (!frame) return;
  const loading = root.querySelector('[data-editor="frame-loading"]');
  if (loading) {
    loading.hidden = false;
    loading.classList.remove('err');
    loading.textContent = '正在载入布局器插件面板…';
  }
  try {
    const res = await api(`/api/plugins/${encodeURIComponent(provider.manifest.id)}/open`, { method: 'POST', body: '{}' });
    if (root.dataset.editorKey !== key) return;
    if (loading) loading.hidden = true;
    frame.srcdoc = res.html || '';
    root.dataset.panelLoadedKey = key;
  } catch (err) {
    if (root.dataset.editorKey !== key) return;
    if (loading) {
      loading.hidden = false;
      loading.classList.add('err');
      loading.textContent = `无法打开布局器插件面板：${err.message || err}`;
    }
    editorValidation = { status: 'error', error: `无法打开布局器插件面板：${err.message || err}` };
    const currentRoot = currentEditorRoot();
    const profNow = currentEditorProfile();
    if (currentRoot && profNow) syncEditorWorkspace(currentRoot, profNow);
  }
}

function buildEditorWorkspace(root, { standalone, prof, providers, installedProviders, key }) {
  root.dataset.editorKey = key;
  delete root.dataset.panelRequestKey;
  delete root.dataset.panelLoadedKey;
  const profileOptions = (state.profiles || []).map((p) =>
    `<option value="${esc(p.id)}" ${p.id === prof.id ? 'selected' : ''}>${esc(p.name)} (${esc(p.id)})</option>`
  ).join('');
  const providerOptions = providers.map((p) =>
    `<option value="${esc(p.manifest.id)}" ${p.manifest.id === editorProviderId ? 'selected' : ''}>${esc(p.manifest.name)} (${esc(p.manifest.id)})</option>`
  ).join('');
  const provider = providers.find((p) => p.manifest.id === editorProviderId) || providers[0] || null;
  const disabledProviders = installedProviders.filter((p) => !p.enabled);
  const disabledNote = disabledProviders.length
    ? `<span class="chip miss">另有 ${disabledProviders.length} 个已安装未启用：${esc(disabledProviders.map((p) => p.manifest.id).join('、'))}</span>`
    : '';

  let bodyHtml;
  if (!provider) {
    const installedNames = installedProviders.map((p) => `${p.manifest.name}（${p.manifest.id}）`).join('、');
    const title = installedProviders.length ? '布局器插件已安装但未启用' : '尚未安装布局器插件';
    const desc = installedProviders.length
      ? `已安装的布局器 provider：${esc(installedNames)}。请先到「插件」页启用它，再回到编辑器。`
      : `编辑器工作区不内置布局编辑能力：它只加载声明了 <code>provides: [&quot;${LAYOUT_EDITOR_ROLE}&quot;]</code> 的已安装启用插件面板。可到「插件」→「可用插件包」安装官方布局器（layout-editor），任何声明同角色的第三方布局器插件都可以直接替换它。`;
    bodyHtml = `
      <div class="editor-toolbar">
        <div class="editor-toolbar-left">
          <strong class="editor-title">宿主编辑器</strong>
          <label class="editor-field">产品组合
            <select data-editor="profile">${profileOptions}</select>
          </label>
        </div>
        <div class="editor-toolbar-right">
          <span class="chip miss">未启用布局器 provider</span>
        </div>
      </div>
      <div class="editor-empty" data-editor="empty">
        <div class="empty-mark">▧</div>
        <h2>${esc(title)}</h2>
        <p>${desc}</p>
        <button class="btn small" type="button" data-action="editor-goto-plugins">${installedProviders.length ? '去插件页启用' : '去插件页安装'}</button>
      </div>
    `;
  } else {
    bodyHtml = `
      <div class="editor-toolbar">
        <div class="editor-toolbar-left">
          <strong class="editor-title">宿主编辑器</strong>
          <label class="editor-field">产品组合
            <select data-editor="profile">${profileOptions}</select>
          </label>
          <label class="editor-field">布局器插件
            <select data-editor="provider">${providerOptions}</select>
          </label>
        </div>
        <div class="editor-toolbar-right">
          ${disabledNote}
          <span class="chip" data-editor="validate">等待草稿</span>
          <button class="btn small" type="button" data-action="editor-save" data-editor="save" disabled>保存布局</button>
        </div>
      </div>
      <div class="editor-notice-line" data-editor="notice">在左侧布局器插件面板修改布局并发送草稿；右侧实时预览草稿，保存前由内核校验。</div>
      <div class="editor-grid">
        <section class="editor-pane editor-plugin-pane">
          <div class="editor-pane-head">
            <strong>布局器插件面板</strong>
            <span class="chip sandbox">沙箱 iframe · postMessage 草稿</span>
            <span class="chip" data-editor="provider-chip"></span>
          </div>
          <div class="panel-host-indicator" data-editor="indicator" role="status"></div>
          <div class="editor-frame-wrap">
            <div class="editor-frame-loading" data-editor="frame-loading">正在载入布局器插件面板…</div>
            <iframe class="editor-frame" data-editor="frame" sandbox="allow-scripts" referrerpolicy="no-referrer" title="布局器插件面板"></iframe>
          </div>
        </section>
        <section class="editor-pane editor-preview-pane">
          <div class="editor-pane-head">
            <strong>实时预览 · renderFrontNode</strong>
            <span class="chip" data-editor="draft-meta">等待草稿…</span>
          </div>
          <div class="editor-preview" data-editor="preview"></div>
          <p class="editor-preview-note">只读预览当前桌面形态（stack / row / heading / text / plugin-panel / plugin-run）；保存走内核 commit_layout 写 layout.committed。</p>
        </section>
      </div>
    `;
  }

  if (standalone) {
    root.innerHTML = `
      <header class="front-mode-bar editor-mode-bar">
        <div class="front-mode-brand">TL HivePost · 编辑器</div>
        <div class="front-mode-title" data-editor="bar-title">${esc(prof.name)} · 编辑器</div>
        <div class="front-mode-meta" data-editor="bar-meta">桌面单形态 · 草稿实时预览</div>
      </header>
      <div id="editor-mode-notices" class="wp-notices" hidden></div>
      <main class="front-mode-content editor-mode-content">${bodyHtml}</main>
    `;
  } else {
    root.innerHTML = bodyHtml;
  }

  const profileSelect = root.querySelector('[data-editor="profile"]');
  if (profileSelect) {
    profileSelect.addEventListener('change', () => {
      selectedProfileId = profileSelect.value;
      editorDraft = null;
      editorDraftFor = null;
      editorValidation = { status: 'idle', error: '' };
      if (editorMode) history.replaceState(null, '', `${location.pathname}?mode=editor&profile=${encodeURIComponent(selectedProfileId)}`);
      render();
    });
  }
  const providerSelect = root.querySelector('[data-editor="provider"]');
  if (providerSelect) {
    providerSelect.addEventListener('change', () => {
      editorProviderId = providerSelect.value;
      editorDraft = null;
      editorDraftFor = null;
      editorValidation = { status: 'idle', error: '' };
      render();
    });
  }
  if (provider) {
    syncEditorWorkspace(root, prof);
    loadEditorProviderPanel(root, prof, provider, key);
  }
}

function renderEditorInto(root, standalone) {
  if (!frontAvailable()) {
    if (root.dataset.editorKey !== 'unavailable') {
      root.dataset.editorKey = 'unavailable';
      root.innerHTML = `<div class="editor-empty"><div class="empty-mark">▧</div><h2>当前宿主没有前台渲染组件</h2><p>布局编辑器只做桌面单形态：宿主 components 为空时不能预览布局，编辑器不可用。</p></div>`;
    }
    return;
  }
  const profiles = state.profiles || [];
  if (!profiles.length) {
    if (root.dataset.editorKey !== 'no-profiles') {
      root.dataset.editorKey = 'no-profiles';
      root.innerHTML = `<div class="editor-empty"><div class="empty-mark">▤</div><h2>还没有产品组合</h2><p>先到「产品组合」新建一个组合或应用一个产品包，再回来编辑它的 desktop 布局。</p><button class="btn small" type="button" data-action="editor-goto-profiles">去产品组合</button></div>`;
    }
    return;
  }
  if (!selectedProfileId || !profiles.some((p) => p.id === selectedProfileId)) {
    const withLayout = profiles.find((p) => p.layouts && p.layouts.desktop);
    selectedProfileId = withLayout ? withLayout.id : profiles[0].id;
  }
  const prof = profiles.find((p) => p.id === selectedProfileId) || profiles[0];
  const providers = enabledLayoutProviders();
  const installedProviders = layoutProviders();
  if (editorProviderId && !providers.some((p) => p.manifest.id === editorProviderId)) editorProviderId = null;
  if (!editorProviderId && providers.length) editorProviderId = providers[0].manifest.id;
  const key = `${prof.id}::${editorProviderId || 'none'}::${installedProviders.length}::${providers.length}`;
  if (root.dataset.editorKey !== key) {
    buildEditorWorkspace(root, { standalone, prof, providers, installedProviders, key });
  } else if (editorProviderId) {
    syncEditorWorkspace(root, prof);
  }
}

function renderEditor() {
  if (!editorMode && activeTab !== 'editor') return;
  const root = editorMode ? $('editor-mode') : $('editor-console-root');
  if (!root) return;
  renderEditorInto(root, editorMode);
  if (!editorMode) {
    const summary = $('editor-summary');
    if (summary) {
      const providers = enabledLayoutProviders();
      summary.textContent = `${providers.length} 个布局器 provider / desktop 单形态 · 宿主不内置编辑器`;
    }
  }
}

function renderEditorMode() {
  const root = $('editor-mode');
  if (!root) return;
  renderEditorInto(root, true);
  root.hidden = false;
  const prof = currentEditorProfile();
  document.title = prof ? `HivePost 编辑器 · ${prof.name}` : 'HivePost 编辑器';
}

function queueEditorValidation(root, prof, layout) {
  const seq = ++editorValidateSeq;
  if (editorValidateTimer) clearTimeout(editorValidateTimer);
  editorValidateTimer = setTimeout(async () => {
    let result;
    try {
      result = await api(`/api/profiles/${encodeURIComponent(prof.id)}/layout/validate`, {
        method: 'POST',
        body: JSON.stringify({ layout })
      });
    } catch (err) {
      result = { valid: false, error: err.message || String(err) };
    }
    if (seq !== editorValidateSeq) return;
    const profNow = currentEditorProfile();
    if (!profNow || profNow.id !== prof.id) return;
    if (!editorDraft || editorDraft !== layout) return;
    editorValidation = result.valid
      ? { status: 'valid', error: '' }
      : { status: 'invalid', error: result.error || '内核校验未通过' };
    const currentRoot = currentEditorRoot();
    if (currentRoot) syncEditorWorkspace(currentRoot, profNow);
    const frame = currentRoot ? currentRoot.querySelector('[data-editor="frame"]') : null;
    if (frame && frame.contentWindow) {
      frame.contentWindow.postMessage({
        type: 'tl-editor-status',
        valid: Boolean(result.valid),
        error: result.error || ''
      }, '*');
    }
  }, 220);
}

function handleEditorMessage(data) {
  if (!data || typeof data !== 'object') return;
  const root = currentEditorRoot();
  const prof = currentEditorProfile();
  if (!root || !prof) return;
  if (data.type === 'tl-editor-ready') {
    const frame = root.querySelector('[data-editor="frame"]');
    const layout = editorInitialLayout(prof);
    if (frame && frame.contentWindow) {
      frame.contentWindow.postMessage({ type: 'tl-editor-layout', profileId: prof.id, layout }, '*');
    }
    return;
  }
  if (data.type === 'tl-layout-draft') {
    const layout = data.layout;
    if (!layout || typeof layout !== 'object' || Array.isArray(layout)) return;
    editorDraft = layout;
    editorDraftFor = prof.id;
    editorValidation = { status: 'validating', error: '' };
    syncEditorWorkspace(root, prof);
    queueEditorValidation(root, prof, layout);
  }
}

function permissionAppEntries() {
  const profiles = state.profiles || [];
  const entries = profiles.map((prof) => ({
    id: prof.id,
    name: prof.name,
    kind: 'profile',
    pluginIds: [...(prof.pluginIds || [])],
    disabledByPatch: new Set(prof.disabledByPatch || []),
    description: `产品组合 ${prof.id}`
  }));
  const inProfiles = new Set();
  for (const prof of profiles) {
    for (const id of (prof.pluginIds || [])) inProfiles.add(id);
  }
  const standalone = state.installed
    .map((p) => p.manifest.id)
    .filter((id) => !inProfiles.has(id));
  if (standalone.length) {
    entries.push({
      id: '__standalone__',
      name: '未归入产品组合的插件',
      kind: 'standalone',
      pluginIds: standalone,
      disabledByPatch: new Set(),
      description: '直接安装、尚未加入任何组合的插件'
    });
  }
  return entries;
}

function ensurePermissionSelection() {
  const entries = permissionAppEntries();
  if (!selectedPermissionAppId || !entries.some((e) => e.id === selectedPermissionAppId)) {
    const preferred = entries.find((e) => e.pluginIds.length > 0) || entries[0];
    selectedPermissionAppId = preferred ? preferred.id : null;
  }
  if (!PERMISSION_SCOPE_ORDER.includes(selectedPermissionScope)) {
    selectedPermissionScope = PERMISSION_SCOPE_ORDER[0];
  }
}

function renderPermissionSidebar() {
  const byApp = permissionView !== 'by-scope';
  const byAppBtn = $('perm-view-by-app');
  const byScopeBtn = $('perm-view-by-scope');
  if (byAppBtn) {
    byAppBtn.classList.toggle('active', byApp);
    byAppBtn.classList.toggle('ghost', !byApp);
    byAppBtn.setAttribute('aria-pressed', byApp ? 'true' : 'false');
  }
  if (byScopeBtn) {
    byScopeBtn.classList.toggle('active', !byApp);
    byScopeBtn.classList.toggle('ghost', byApp);
    byScopeBtn.setAttribute('aria-pressed', byApp ? 'false' : 'true');
  }
  $('perm-view-hint').textContent = byApp
    ? '按应用看：选中一个应用 → 它的插件 → 每个插件的每条权限 → 档位。应用 = 产品组合；直接安装未入组合的插件归在独立一项。'
    : '按权限看：选中一类权限 → 哪些插件有权 → 档位。查「谁在碰我的文件」。';
  $('permission-app-block').hidden = !byApp;
  $('permission-scope-block').hidden = byApp;
  if (byApp) {
    const entries = permissionAppEntries();
    $('permission-app-count').textContent = String(entries.length);
    const list = $('permission-app-list');
    list.innerHTML = '';
    if (!entries.length) {
      list.innerHTML = '<div class="empty-mini">还没有应用或已安装插件。先在「插件与能力」安装插件，或应用一个产品包。</div>';
      return;
    }
    for (const entry of entries) {
      const grantedCount = entry.pluginIds.reduce((n, pid) => {
        const p = state.installed.find((x) => x.manifest.id === pid);
        return n + (p ? p.grantedPermissions.length : 0);
      }, 0);
      const card = document.createElement('div');
      card.className = 'inst-card profile-card perm-app-card' + (entry.id === selectedPermissionAppId ? ' selected' : '');
      card.dataset.action = 'select-permission-app';
      card.dataset.id = entry.id;
      card.innerHTML = `
        <div class="row"><h3>${esc(entry.name)}</h3><span class="chip">${entry.pluginIds.length} 插件</span></div>
        <p>${esc(entry.kind === 'standalone' ? '未归入产品组合' : '产品组合 ' + entry.id)} · 已授予 ${grantedCount} 条</p>
      `;
      list.appendChild(card);
    }
  } else {
    $('permission-scope-count').textContent = String(PERMISSION_SCOPE_ORDER.length);
    const list = $('permission-scope-list');
    list.innerHTML = '';
    for (const scope of PERMISSION_SCOPE_ORDER) {
      const info = PERMISSION_SCOPE_INFO[scope];
      const grantedPlugins = state.installed.filter((p) => p.grantedPermissions.includes(scope));
      const declaredPlugins = state.installed.filter((p) => (p.manifest.permissions || []).some((perm) => perm.id === scope));
      const card = document.createElement('div');
      card.className = 'inst-card scope-card' + (scope === selectedPermissionScope ? ' selected' : '');
      card.dataset.action = 'select-permission-scope';
      card.dataset.id = scope;
      card.innerHTML = `
        <div class="row"><h3>${esc(info.label)}</h3><span class="chip ${grantedPlugins.length ? 'ok' : ''}">${grantedPlugins.length} 有权</span></div>
        <p>${esc(scope)} · 声明 ${declaredPlugins.length} 个插件</p>
      `;
      list.appendChild(card);
    }
  }
}

function renderPermissionByApp(center) {
  const entries = permissionAppEntries();
  const entry = entries.find((e) => e.id === selectedPermissionAppId);
  if (!entry) {
    center.innerHTML = '<div class="empty"><div class="empty-mark">⌗</div><h2>还没有可查看的应用</h2><p>先在「插件与能力」安装插件，或到「产品组合」应用一个产品包。</p></div>';
    return;
  }
  const installedMap = new Map(state.installed.map((p) => [p.manifest.id, p]));
  const plugins = entry.pluginIds.map((id) => installedMap.get(id)).filter(Boolean);
  const rowsHtml = plugins.length ? plugins.map((plugin) => {
    const m = plugin.manifest;
    const patchedOff = entry.disabledByPatch && entry.disabledByPatch.has(m.id);
    const statusBadge = patchedOff
      ? '<span class="badge disabled">补丁停用</span>'
      : `<span class="badge ${esc(plugin.status)}">${esc(STATUS_LABELS[plugin.status] || plugin.status)}</span>`;
    const runsBadge = m.runs === 'remote-entry'
      ? '<span class="chip warn">远程入口</span>'
      : '<span class="chip">本机插件</span>';
    const permRows = (m.permissions || []).length
      ? m.permissions.map((perm) => `
        <div class="perm-row">
          <div class="left">
            ${permissionChipHtml(plugin, perm.id)}
            <span class="why">${esc(perm.why)}</span>
            <span class="pid">${esc(PERMISSION_LABELS[perm.id] || perm.id)} · ${esc(perm.id)}</span>
            ${permissionNoteHtml(plugin, perm.id)}
          </div>
          <div class="perm-actions">${permissionButtonsHtml(plugin, perm)}</div>
        </div>`).join('')
      : '<div class="empty-mini">这个插件没有声明权限。</div>';
    const operator = m.data.operator ? ` · 运营者 ${esc(m.data.operator)}` : '';
    return `
      <div class="perm-plugin-block">
        <div class="perm-plugin-head">
          <div>
            <h3>${esc(m.name)}</h3>
            <p>${esc(m.id)} · v${esc(m.version)} · ${esc(m.data.where)}${operator}</p>
          </div>
          <div class="meta">${runsBadge}${statusBadge}</div>
        </div>
        <div class="perm-list">${permRows}</div>
      </div>
    `;
  }).join('') : '<div class="empty-mini">这个应用还没有插件。到「产品组合」把插件加进来，或应用一个产品包。</div>';
  const grantCount = plugins.reduce((n, p) => n + p.grantedPermissions.length, 0);
  center.innerHTML = `
    <div class="detail-head">
      <div>
        <h2>${esc(entry.name)}</h2>
        <div class="sub">按应用看 · ${esc(entry.description)} · ${plugins.length} 个插件 · 已授予 ${grantCount} 条权限</div>
      </div>
      <div class="actions"><span class="chip">${esc(entry.kind === 'profile' ? '应用 = 产品组合' : '独立插件')}</span></div>
    </div>
    <div class="profile-banner ${plugins.length ? 'ready' : ''}">
      <strong>这个应用里的插件与权限</strong>
      <span>每条权限显示当前档位（永久 / 仅这一次 / 未授予 / 已拒绝）；改档位、撤销或拒绝都会写入事实日志并立即生效。</span>
    </div>
    <div class="detail-section">
      <h3>插件与逐条权限</h3>
      <div class="perm-app-plugins">${rowsHtml}</div>
    </div>
    <p class="hint">撤销单项权限只影响依赖它的功能（功能级降级），不会停用整个插件；远程入口没有默认档，每次操作都要重新确认（仅这一次）。</p>
  `;
}

function renderPermissionByScope(center) {
  const scope = selectedPermissionScope;
  const info = PERMISSION_SCOPE_INFO[scope] || { label: scope, desc: '' };
  const granted = [];
  const declaredNotGranted = [];
  for (const plugin of state.installed) {
    const perm = (plugin.manifest.permissions || []).find((p) => p.id === scope);
    if (!perm) continue;
    if (plugin.grantedPermissions.includes(scope)) granted.push({ plugin, perm });
    else declaredNotGranted.push({ plugin, perm });
  }
  const grantedHtml = granted.length ? granted.map(({ plugin, perm }) => `
    <div class="perm-row scope-perm-row">
      <div class="left">
        <span class="chip">${esc(plugin.manifest.name)}</span>
        ${permissionChipHtml(plugin, scope)}
        <span class="why">${esc(perm.why)}</span>
        <span class="pid">${esc(plugin.manifest.id)} · ${esc(STATUS_LABELS[plugin.status] || plugin.status)}</span>
      </div>
      <div class="perm-actions">${permissionButtonsHtml(plugin, perm)}</div>
    </div>`).join('') : `<div class="empty-mini">目前没有插件获得「${esc(info.label)}」权限。</div>`;
  const otherHtml = declaredNotGranted.length ? `
    <div class="detail-section">
      <h3>已声明但当前无权（未授予 / 已拒绝）</h3>
      <div class="perm-list">
        ${declaredNotGranted.map(({ plugin, perm }) => `
          <div class="perm-row">
            <div class="left">
              <span class="chip">${esc(plugin.manifest.name)}</span>
              ${permissionChipHtml(plugin, scope)}
              <span class="why">${esc(perm.why)}</span>
              <span class="pid">${esc(plugin.manifest.id)} · ${esc(STATUS_LABELS[plugin.status] || plugin.status)}</span>
              ${permissionNoteHtml(plugin, scope)}
            </div>
            <div class="perm-actions">${permissionButtonsHtml(plugin, perm)}</div>
          </div>`).join('')}
      </div>
    </div>` : '';
  center.innerHTML = `
    <div class="detail-head">
      <div>
        <h2>${esc(info.label)} <span class="pid">· ${esc(scope)}</span></h2>
        <div class="sub">按权限看 · 管什么：${esc(info.desc)} · ${granted.length} 个插件有权</div>
      </div>
      <div class="actions"><span class="chip ${granted.length ? 'ok' : ''}">${granted.length} 有权 / ${granted.length + declaredNotGranted.length} 声明</span></div>
    </div>
    <div class="profile-banner ${granted.length ? 'ready' : ''}">
      <strong>谁在碰「${esc(info.label)}」</strong>
      <span>下面列出当前获得该权限的插件与档位；改档位或撤销即时生效并写事实日志。六条权限范围每条都要有授权、指示、记录。</span>
    </div>
    <div class="detail-section">
      <h3>当前有权的插件</h3>
      <div class="perm-list">${grantedHtml}</div>
    </div>
    ${otherHtml}
  `;
}

function renderPermissionSettings() {
  const center = $('permission-center');
  if (!center) return;
  ensurePermissionSelection();
  renderPermissionSidebar();
  const totalGrants = state.installed.reduce((n, p) => n + p.grantedPermissions.length, 0);
  $('permissions-count').textContent = String(totalGrants);
  const permSummary = $('permissions-summary');
  if (permSummary) {
    const deniedTotal = state.installed.reduce((n, p) => n + (p.deniedPermissions || []).length, 0);
    permSummary.textContent = `${totalGrants} 条授权 / ${deniedTotal} 条拒绝`;
  }
  if (!state.installed.length) {
    center.innerHTML = '<div class="empty"><div class="empty-mark">⚿</div><h2>还没有可查看的权限</h2><p>先在「插件与能力」安装插件并授权；两个总览视图都由事实日志投影，档位随事实持久化。</p></div>';
    return;
  }
  if (permissionView === 'by-scope') renderPermissionByScope(center);
  else renderPermissionByApp(center);
}

function frontAvailable() {
  return Boolean(state && state.host && (state.host.components || []).length > 0);
}

function sideloadInstallBlockReason(p) {
  const blockers = Array.isArray(p.blockers) ? p.blockers : [];
  const highRisk = Array.isArray(p.highRisk) ? p.highRisk : [];
  const pendingRisk = highRisk.filter((risk) => !sideloadConfirmed[risk.id]).length;
  if (!hasCap('manage_plugins')) return '当前会话没有管理插件权限，不能安装（仍可预检查看；请换管理员会话或在终端处理）。';
  if (blockers.length) return '存在阻断项，修正后重新预检。';
  if (p.alreadyInstalled) return '已安装同 id 插件；如需重新侧载请先卸载（卸载保留 keeps 数据）。';
  if (highRisk.length && !sideloadDevMode) return '插件声明了高风险能力：先勾选「开发者模式」，再逐项确认高风险能力。';
  if (highRisk.length && pendingRisk > 0) return `还有 ${pendingRisk} 项高风险能力未逐项确认。`;
  return '';
}

function updateSideloadActions() {
  const p = sideloadPreview;
  if (!p) return;
  const btn = document.querySelector('#sideload-result [data-action="sideload-install"]');
  if (!btn) return;
  const reason = sideloadInstallBlockReason(p);
  const canInstall = !reason && p.eligible && !sideloadInstalling;
  btn.disabled = !canInstall;
  btn.textContent = sideloadInstalling ? '正在侧载安装…' : '确认侧载安装（未验证）';
  const holder = btn.parentElement;
  const note = holder ? holder.querySelector('.sideload-block-reason, .sideload-actions .form-hint') : null;
  if (note) {
    note.className = reason ? 'hint sideload-block-reason' : 'form-hint';
    note.textContent = reason || '安装后仍需逐个授予权限并显式启用（安装 ≠ 启用）。';
  }
}

function renderSideload() {
  const host = $('sideload-result');
  if (!host) return;
  if (sideloadBusy) {
    host.innerHTML = '<div class="postbox"><div class="inside"><p class="form-hint">正在预检目录（只读：不安装、不写事实）…</p></div></div>';
    return;
  }
  if (sideloadError) {
    host.innerHTML = `<div class="postbox"><div class="inside"><p class="hint">侧载预检/安装失败：${esc(sideloadError)}</p></div></div>`;
    return;
  }
  if (!sideloadPreview) {
    host.innerHTML = '';
    return;
  }
  const p = sideloadPreview;
  const blockers = Array.isArray(p.blockers) ? p.blockers : [];
  const perms = Array.isArray(p.permissions) ? p.permissions : [];
  const highRisk = Array.isArray(p.highRisk) ? p.highRisk : [];
  const blockedReason = sideloadInstallBlockReason(p);
  const canInstall = !blockedReason && p.eligible && !sideloadInstalling;
  const sigTone = p.signatureStatus === 'verified' ? 'ok' : (p.signatureStatus === 'invalid' ? 'miss' : 'warn');
  const sigLabel = p.signatureStatus === 'verified'
    ? '已验签（发布者注册表）'
    : (p.signatureStatus === 'invalid' ? '验签失败' : '未验证（未配置信任根或未签名）');
  const permRows = perms.length
    ? perms.map((perm) => `<li><strong>${esc(PERMISSION_LABELS[perm.id] || perm.id)}</strong> <code>${esc(perm.id)}</code>${perm.highRisk ? ' <span class="chip miss">高风险</span>' : ''}<br /><span class="why">${esc(perm.why)}</span></li>`).join('')
    : '<li>该插件没有声明权限。</li>';
  const blockerHtml = blockers.length
    ? `<div class="sideload-blockers"><strong>阻断项（${blockers.length}）——不可侧载</strong><ul>${blockers.map((b) => `<li><code>${esc(b.code)}</code> ${esc(b.message)}</li>`).join('')}</ul></div>`
    : '';
  const advisories = Array.isArray(p.advisories) ? p.advisories : [];
  const advisoryHtml = advisories.length
    ? `<div class="policy-advisories">${advisories.map((item) => `<div class="policy-notice ${item.severity === 'critical' ? 'miss' : (item.severity === 'warn' ? 'warn' : 'info')}">
        <strong>安全公告 · ${esc(item.title)} <span class="chip ${item.severity === 'critical' ? 'miss' : 'warn'}">${esc(item.severity === 'critical' ? '严重' : item.severity === 'warn' ? '警告' : '提示')}</span></strong>
        <p>${esc(item.message)}（${esc(item.at)}${item.version ? ` · 版本 ${esc(item.version)}` : ''}${item.artifactSha256 ? ` · 产物 ${esc(item.artifactSha256.slice(0, 16))}…` : ''}）</p>
      </div>`).join('')}</div>`
    : '';
  const installedHtml = p.alreadyInstalled
    ? `<p class="hint sideload-installed-note">该 id 已安装${p.sameAsInstalled ? '（与当前目录内容相同）' : '（当前目录内容与已安装版本不同）'}；如需重新侧载请先卸载（卸载保留 keeps 数据）。</p>`
    : '';
  const riskHtml = highRisk.length
    ? `<div class="sideload-risk-box">
        <h3>高风险能力（${highRisk.length} 项 · 须开发者模式逐项确认）</h3>
        <p class="form-hint">联网、导出、后台任务、控制台槽位等高风险能力不会默认放行；不确认则不能安装。</p>
        <label class="sideload-check"><input type="checkbox" data-sideload-dev ${sideloadDevMode ? 'checked' : ''} /> 我已知晓并进入开发者模式，安装此未验证插件</label>
        <ul class="sideload-risk-list">${highRisk.map((risk) => `<li><label class="sideload-check"><input type="checkbox" data-sideload-risk="${esc(risk.id)}" ${sideloadConfirmed[risk.id] ? 'checked' : ''} /> <strong>${esc(risk.label)}</strong> <code>${esc(risk.id)}</code> — ${esc(risk.why)}</label></li>`).join('')}</ul>
      </div>`
    : '';
  host.innerHTML = `
    <div class="postbox sideload-preview-card">
      <h2 class="postbox-header">${esc(p.name)} <span class="count">${esc(p.id)} · v${esc(p.version)}</span></h2>
      <div class="inside">
        <div class="sideload-banner ${p.localCheckPassed ? 'warn' : 'miss'}">
          <strong>接受结论：${esc(p.conclusion)}</strong>
          <span>来源类型：侧载（开发者通道）· 不受平台背书，不会升格为已审核（SRC-04）· 本机目录 <code>${esc(p.path)}</code></span>
        </div>
        <div class="meta-grid">
          <div class="meta-cell"><small>runs</small><strong>${esc(p.runs)}</strong></div>
          <div class="meta-cell"><small>hostVersion</small><strong>${esc(p.hostVersion)}</strong></div>
          <div class="meta-cell"><small>文件数</small><strong>${esc(p.files)}</strong></div>
          <div class="meta-cell"><small>发布者</small><strong>${p.publisher ? esc(p.publisher) : '无（未验签）'}</strong></div>
          <div class="meta-cell"><small>签名状态</small><strong><span class="chip ${sigTone}">${esc(sigLabel)}</span></strong></div>
          <div class="meta-cell"><small>自动更新</small><strong>默认关闭（SRC-03）</strong></div>
        </div>
        <p class="form-hint">产物 SHA-256（确认页哈希）：<code class="sideload-hash">${esc(p.artifactSha256)}</code></p>
        ${p.remoteEndpoint ? `<p class="form-hint">远程地址：<code>${esc(p.remoteEndpoint)}</code></p>` : ''}
        ${blockerHtml}
        ${advisoryHtml}
        ${installedHtml}
      </div>
    </div>
    <div class="postbox">
      <h2 class="postbox-header">权限清单 <span class="count">${perms.length}</span></h2>
      <div class="inside"><ul class="sideload-perm-list">${permRows}</ul></div>
    </div>
    ${riskHtml}
    <div class="sideload-actions">
      <button class="btn" type="button" data-action="sideload-install" ${canInstall ? '' : 'disabled'}>${sideloadInstalling ? '正在侧载安装…' : '确认侧载安装（未验证）'}</button>
      ${blockedReason ? `<span class="hint sideload-block-reason">${esc(blockedReason)}</span>` : '<span class="form-hint">安装后仍需逐个授予权限并显式启用（安装 ≠ 启用）。</span>'}
    </div>
  `;
}

async function previewSideload() {
  const input = $('sideload-path');
  const path = input ? input.value.trim() : '';
  if (!path) {
    showToast('请输入或选择插件目录', 2600);
    return;
  }
  sideloadBusy = true;
  sideloadError = '';
  sideloadPreview = null;
  sideloadDevMode = false;
  sideloadConfirmed = {};
  renderSideload();
  try {
    const res = await api('/api/sideload/preview', { method: 'POST', body: JSON.stringify({ path }) });
    sideloadPreview = res && res.preview ? res.preview : null;
  } catch (err) {
    sideloadError = err && err.message ? err.message : String(err);
  } finally {
    sideloadBusy = false;
    renderSideload();
  }
}

async function installSideload() {
  const p = sideloadPreview;
  if (!p || sideloadInstalling || !hasCap('manage_plugins')) return;
  const blockers = Array.isArray(p.blockers) ? p.blockers : [];
  if (!p.eligible || blockers.length) return;
  const highRisk = Array.isArray(p.highRisk) ? p.highRisk : [];
  if (highRisk.length) {
    if (!sideloadDevMode) {
      showToast('高风险插件须先勾选开发者模式', 3200);
      return;
    }
    const missing = highRisk.filter((risk) => !sideloadConfirmed[risk.id]);
    if (missing.length) {
      showToast(`还有 ${missing.length} 项高风险能力未逐项确认`, 3200);
      return;
    }
  }
  const permLines = (p.permissions || []).map((perm) => `${PERMISSION_LABELS[perm.id] || perm.id}${perm.highRisk ? '（高风险）' : ''}：${perm.why}`);
  const riskLines = highRisk.map((risk) => `高风险 · ${risk.label}：${risk.why}`);
  const advisoryLines = (p.advisories || []).map((item) => `安全公告（${item.severity}）· ${item.title}：${item.message}`);
  const choice = await showAuthDialog({
    title: '确认侧载安装（未验证）',
    intro: `将安装「${p.name}」v${p.version}（${p.id}），来源为侧载开发者通道，接受结论为「${p.conclusion}」，不会升格为已审核，默认关闭自动更新。产物 SHA-256：${p.artifactSha256}`,
    items: [...permLines, ...riskLines, ...advisoryLines],
    buttons: [
      { label: '取消', value: 'cancel', className: 'ghost' },
      { label: '确认侧载安装', value: 'confirm', className: '' }
    ],
    cancelValue: 'cancel'
  });
  if (choice !== 'confirm') return;
  sideloadInstalling = true;
  renderSideload();
  try {
    const res = await api('/api/sideload/install', {
      method: 'POST',
      body: JSON.stringify({
        path: p.path,
        artifactSha256: p.artifactSha256,
        developerMode: sideloadDevMode,
        highRiskConfirmed: highRisk.filter((risk) => sideloadConfirmed[risk.id]).map((risk) => risk.id)
      })
    });
    if (res && res.host) state = res;
    sideloadPreview = null;
    sideloadDevMode = false;
    sideloadConfirmed = {};
    render();
    showToast(`已侧载安装 ${p.name} v${p.version}（未验证 · 本地检查通过）；权限仍需逐个授予并显式启用`, 4200);
  } catch (err) {
    showToast(`侧载未完成：${err && err.message ? err.message : String(err)}`, 0, 'error');
  } finally {
    sideloadInstalling = false;
    renderSideload();
  }
}

function capabilityAvailabilityChip(action) {
  if (action.available) return '<span class="chip ok">可用</span>';
  const label = CAPABILITY_REASON_LABELS[action.unavailableReason] || action.unavailableReason || '不可用';
  return `<span class="chip miss">${esc(label)}</span>`;
}

function capabilityInvocationStatusLabel(status) {
  return {
    pending_confirmation: '待确认',
    approved: '已批准 · 待执行',
    denied: '已拒绝',
    executed: '已执行',
    failed: '失败'
  }[status] || status || '未知';
}

function capabilityInvocationStatusClass(status) {
  if (status === 'executed') return 'ok';
  if (status === 'denied' || status === 'failed') return 'miss';
  if (status === 'pending_confirmation' || status === 'approved') return 'warn';
  return '';
}

function renderCapabilities() {
  const root = $('capabilities-root');
  if (!root) return;
  const canManage = hasCap('manage_plugins');
  const canRun = hasCap('run_plugins');
  const invocations = Array.isArray(capabilityInvocations) ? capabilityInvocations : [];
  const catalogActions = (capabilityCatalog && Array.isArray(capabilityCatalog.actions)) ? capabilityCatalog.actions : [];
  const sortedInvocations = [...invocations].sort((a, b) => (b.requestedAtMs || 0) - (a.requestedAtMs || 0) || String(b.invocationId).localeCompare(String(a.invocationId)));
  const pendingCount = invocations.filter((item) => item.status === 'pending_confirmation').length;
  const approvedCount = invocations.filter((item) => item.status === 'approved').length;
  const availableCount = catalogActions.filter((item) => item.available).length;
  const countEl = $('capabilities-count');
  if (countEl) countEl.textContent = String(pendingCount + approvedCount);
  const summary = $('capabilities-summary');
  if (summary) summary.textContent = `待确认 ${pendingCount} · 待执行 ${approvedCount} · 可用动作 ${availableCount}/${catalogActions.length}`;

  const invocationCards = sortedInvocations.length ? sortedInvocations.map((inv) => {
    const detail = capabilityDetails[inv.invocationId] || {};
    const inputHtml = detail.input !== undefined
      ? `<pre class="capability-json">${esc(JSON.stringify(detail.input, null, 2))}</pre>`
      : '';
    const outputHtml = detail.output !== undefined
      ? `<pre class="capability-json">${esc(JSON.stringify(detail.output, null, 2))}</pre>`
      : '';
    const buttons = [];
    if (inv.status === 'pending_confirmation' && canManage) {
      buttons.push(`<button class="btn small" type="button" data-action="capability-approve" data-id="${esc(inv.invocationId)}">批准…</button>`);
      buttons.push(`<button class="btn small ghost" type="button" data-action="capability-deny" data-id="${esc(inv.invocationId)}">拒绝…</button>`);
    }
    if (inv.status === 'approved' && canManage) {
      buttons.push(`<button class="btn small" type="button" data-action="capability-execute" data-id="${esc(inv.invocationId)}">执行并返回结果…</button>`);
    }
    const decidedLine = inv.decidedBy
      ? `<div class="perm-row"><div class="left"><span class="chip">决定</span><span class="why">${esc(inv.decidedBy)} · ${esc(automationTime(inv.decidedAtMs))}${inv.decisionReason ? ' · ' + esc(inv.decisionReason) : ''}</span></div></div>`
      : '';
    const failureLine = inv.failure
      ? `<div class="perm-row"><div class="left"><span class="chip miss">失败</span><span class="why">${esc(inv.failure)}</span></div></div>`
      : '';
    const outputLine = (inv.outputSha256 || inv.outputBytes != null)
      ? `<div class="perm-row"><div class="left"><span class="chip ok">输出摘要</span><span class="why">${esc(String(inv.outputSha256 || '').slice(0, 16))}… · ${esc(inv.outputBytes != null ? inv.outputBytes : '?')} 字节（事实只记摘要，不记正文）</span></div></div>`
      : '';
    return `
      <div class="perm-plugin-block capability-card" data-invocation-id="${esc(inv.invocationId)}">
        <div class="perm-plugin-head">
          <div>
            <h3>${esc(inv.title)}</h3>
            <p class="pid">${esc(inv.invocationId)} · 插件 ${esc(inv.pluginId)} · 动作 ${esc(inv.actionId)}</p>
            <p class="pid">请求 ${esc(automationTime(inv.requestedAtMs))} · 到期 ${esc(automationTime(inv.expiresAtMs))}${inv.executedAtMs ? ' · 执行 ' + esc(automationTime(inv.executedAtMs)) : ''}</p>
          </div>
          <div class="meta"><span class="chip ${capabilityInvocationStatusClass(inv.status)}">${esc(capabilityInvocationStatusLabel(inv.status))}</span></div>
        </div>
        <p class="capability-purpose">${esc(inv.purpose || '')}</p>
        <div class="detail-meta">
          <span class="chip">${esc(CAPABILITY_SIDE_EFFECT_LABELS[inv.sideEffect] || inv.sideEffect)}</span>
          ${inv.permission ? `<span class="chip">权限 ${esc(PERMISSION_LABELS[inv.permission] || inv.permission)}</span>` : '<span class="chip">未声明额外权限</span>'}
          ${inv.sourceUntrusted ? '<span class="chip warn">来源不可信（模型/插件/网页）</span>' : '<span class="chip">用户来源</span>'}
          <span class="chip">调用者 ${esc(inv.caller ? `${inv.caller.client} · ${inv.caller.userId}` : '—')}</span>
          <span class="chip">输入 ${esc(inv.inputBytes != null ? inv.inputBytes : '?')} 字节 · 摘要 ${esc(String(inv.inputSha256 || '').slice(0, 16))}…</span>
        </div>
        ${inv.reason ? `<p class="capability-purpose">调用说明：${esc(inv.reason)}</p>` : ''}
        <div class="perm-list">
          ${decidedLine}
          ${failureLine}
          ${outputLine}
        </div>
        ${inputHtml ? `<div class="capability-block"><strong>输入（本地暂存，未写入事实）</strong>${inputHtml}</div>` : ''}
        ${outputHtml ? `<div class="capability-block"><strong>输出（本地结果文件，未写入事实正文）</strong>${outputHtml}</div>` : ''}
        ${buttons.length ? `<div class="job-controls capability-actions">${buttons.join('')}</div>` : ''}
      </div>`;
  }).join('') : '<div class="empty-mini">暂无能力调用：外部 MCP / Agent 或控制台试运行提交后，会先以待确认状态出现在这里，批准后才会执行。</div>';

  const catalogCards = capabilityCatalogError
    ? `<div class="postbox"><div class="inside"><p class="hint">读取能力目录失败：${esc(capabilityCatalogError)}</p></div></div>`
    : (catalogActions.length ? catalogActions.map((action) => {
      const key = `${action.pluginId}/${action.actionId}`;
      const inputSchema = JSON.stringify(action.input, null, 2);
      const outputSchema = JSON.stringify(action.output, null, 2);
      const perms = (action.requiresPermissions || []).map((perm) => PERMISSION_LABELS[perm] || perm);
      const missing = (action.missingPermissions || []).map((perm) => PERMISSION_LABELS[perm] || perm);
      const invokeBlock = action.available && canRun
        ? `<details class="capability-invoke">
            <summary>试运行（提交后仍需确认）</summary>
            <textarea class="capability-input" data-capability-input="${esc(key)}" spellcheck="false" rows="3">{}</textarea>
            <div class="health-actions"><button class="btn small" type="button" data-action="capability-invoke" data-plugin="${esc(action.pluginId)}" data-action-id="${esc(action.actionId)}">提交能力调用（需确认）</button></div>
          </details>`
        : (action.available && !canRun ? '<p class="form-hint">当前会话没有 run_plugins 权限，不能提交能力调用。</p>' : '');
      return `
        <div class="perm-plugin-block capability-card" data-capability-key="${esc(key)}">
          <div class="perm-plugin-head">
            <div>
              <h3>${esc(action.title)}</h3>
              <p class="pid">${esc(action.pluginName)}（${esc(action.pluginId)}）v${esc(action.pluginVersion)} · 动作 ${esc(action.actionId)}</p>
            </div>
            <div class="meta">${capabilityAvailabilityChip(action)}</div>
          </div>
          <p class="capability-purpose">${esc(action.purpose)}</p>
          <div class="detail-meta">
            <span class="chip">${esc(CAPABILITY_SIDE_EFFECT_LABELS[action.sideEffect] || action.sideEffect)}</span>
            ${action.permission ? `<span class="chip">权限 ${esc(PERMISSION_LABELS[action.permission] || action.permission)}</span>` : ''}
            <span class="chip">${action.bindingEntry ? `绑定入口 ${esc(action.bindingEntry)}` : '仅声明 · 未绑定'}</span>
            ${action.bindingEntry ? '<span class="chip warn">每次调用需宿主确认</span>' : ''}
            ${perms.length ? `<span class="chip">运行所需 ${esc(perms.join('、'))}</span>` : ''}
            ${missing.length ? `<span class="chip miss">缺 ${esc(missing.join('、'))}</span>` : ''}
            ${action.publisher ? `<span class="chip">发布者 ${esc(action.publisher)}</span>` : ''}
            <span class="chip">${esc(action.conclusion || '未验证')}</span>
          </div>
          <details class="capability-schema"><summary>输入 / 输出 schema</summary><pre class="capability-json">${esc(inputSchema)}</pre><pre class="capability-json">${esc(outputSchema)}</pre></details>
          ${invokeBlock}
        </div>`;
    }).join('') : '<div class="empty-mini">没有插件声明 actions[]：能力面只暴露插件清单里声明的动作；旧清单仍兼容，只是不提供可调用能力。</div>');

  root.innerHTML = `
    <div class="notice-bar" role="status">
      <strong>边界说明：</strong>能力面与模型无关，只暴露已安装插件清单里声明的 <code>actions[]</code>；只有声明了 <code>binding.entry=app</code> 且当前可用（插件启用、权限齐备、未下架、无严重安全公告）的动作能调用。每次调用（含控制台试运行与 MCP）都先登记为待确认，由宿主机用户批准后才可执行；输入 / 输出正文只保存在本机载荷 / 结果文件，事实日志只记摘要与字节数。
    </div>
    <div class="postbox">
      <h2 class="postbox-header">能力调用 <span class="count">${invocations.length}</span></h2>
      <div class="inside">${invocationCards}</div>
    </div>
    <div class="postbox">
      <h2 class="postbox-header">已声明动作 <span class="count">${catalogActions.length}</span></h2>
      <div class="inside">${catalogCards}</div>
    </div>
  `;
}

async function refreshCapabilities() {
  capabilityCatalogError = '';
  try {
    const [catalog, res] = await Promise.all([
      api('/api/capabilities'),
      api('/api/capabilities/invocations')
    ]);
    capabilityCatalog = catalog || { standardVersion: '', actions: [] };
    capabilityInvocations = Array.isArray(res && res.invocations) ? res.invocations : [];
    const nextDetails = {};
    const canManage = hasCap('manage_plugins');
    for (const inv of capabilityInvocations) {
      if (canManage && (inv.status === 'pending_confirmation' || inv.status === 'approved' || inv.status === 'executed')) {
        try {
          nextDetails[inv.invocationId] = await api(`/api/capabilities/invocations/${encodeURIComponent(inv.invocationId)}`);
        } catch (_) {}
      } else if (capabilityDetails[inv.invocationId]) {
        nextDetails[inv.invocationId] = capabilityDetails[inv.invocationId];
      }
    }
    capabilityDetails = nextDetails;
  } catch (err) {
    capabilityCatalogError = err && err.message ? err.message : String(err);
  }
  if (state) renderCapabilities();
}

function registryKeyStatusChip(status) {
  if (status === 'active') return '<span class="chip ok">active</span>';
  if (status === 'revoked') return '<span class="chip miss">revoked</span>';
  return `<span class="chip">${esc(status)}</span>`;
}

function reviewStatusLabel(status) {
  return { pending: '待审核', approved: '已通过', rejected: '已拒绝' }[status] || status || '未知';
}

function reviewStatusClass(status) {
  if (status === 'approved') return 'ok';
  if (status === 'rejected') return 'miss';
  if (status === 'pending') return 'warn';
  return '';
}

function formatSyncInterval(ms) {
  const n = Number(ms || 0);
  if (!n || n <= 0) return '—';
  if (n >= 3600000) return `${(n / 3600000).toFixed(n % 3600000 === 0 ? 0 : 1)} 小时`;
  if (n >= 60000) return `${(n / 60000).toFixed(n % 60000 === 0 ? 0 : 1)} 分钟`;
  if (n >= 1000) return `${(n / 1000).toFixed(n % 1000 === 0 ? 0 : 1)} 秒`;
  return `${n} 毫秒`;
}

function renderPublishers() {
  const root = $('publishers-root');
  if (!root) return;
  const canManage = hasCap('manage_plugins');
  const submissions = Array.isArray(reviewSubmissions) ? reviewSubmissions : [];
  const pendingCount = submissions.filter((item) => item.status === 'pending').length;
  const countEl = $('publishers-count');
  if (countEl) countEl.textContent = String(pendingCount);
  const snap = registrySnapshot;
  const publishers = snap && snap.registry && snap.registry.publishers ? Object.values(snap.registry.publishers) : [];
  const summary = $('publishers-summary');
  if (summary) summary.textContent = `待审核 ${pendingCount} · 发布者 ${publishers.length} · ${snap && snap.configured ? '注册表已加载' : '未配置注册表'}`;

  const sync = registrySyncStatus;
  const syncUrl = sync && sync.url ? String(sync.url) : '';
  const syncOutcome = sync && sync.lastOutcome ? sync.lastOutcome : null;
  const syncChips = [];
  if (!sync) {
    syncChips.push('<span class="chip warn">同步状态不可用</span>');
  } else {
    syncChips.push(`<span class="chip ${sync.configured ? 'ok' : 'miss'}">本地信任根${sync.configured ? '已配置' : '未配置'}</span>`);
    syncChips.push(`<span class="chip ${sync.autoSync ? 'ok' : ''}">自动同步${sync.autoSync ? '已启用' : '未启用'}</span>`);
    if (sync.autoSync && sync.intervalMs) syncChips.push(`<span class="chip">间隔 ${esc(formatSyncInterval(sync.intervalMs))}</span>`);
  }
  const syncLines = [];
  if (syncUrl) {
    syncLines.push(`<div class="perm-row"><div class="left"><span class="chip">同步地址</span><span class="why"><code>${esc(syncUrl)}</code></span></div></div>`);
  } else {
    syncLines.push('<div class="perm-row"><div class="left"><span class="chip">同步地址</span><span class="why">未配置：宿主启动时设置 <code>--registry-sync-url</code> / <code>HIVEPOST_REGISTRY_SYNC_URL</code>（间隔 <code>--registry-sync-interval-ms</code> / <code>HIVEPOST_REGISTRY_SYNC_INTERVAL_MS</code>）；一次性同步用 <code>hivepost-publish sync</code>（签名信封 + <code>--require-envelope</code>）。</span></div></div>');
  }
  if (sync && sync.lastAttemptAtMs) {
    syncLines.push(`<div class="perm-row"><div class="left"><span class="chip">最近尝试</span><span class="why">${esc(automationTime(sync.lastAttemptAtMs))}${sync.lastSuccessAtMs ? ` · 最近成功 ${esc(automationTime(sync.lastSuccessAtMs))}` : ''}</span></div></div>`);
  }
  if (sync && sync.lastError) {
    syncLines.push(`<div class="perm-row"><div class="left"><span class="chip miss">最近失败</span><span class="why registry-sync-error">${sync.lastErrorCode ? `<code>${esc(sync.lastErrorCode)}</code> · ` : ''}${esc(sync.lastError)}</span></div></div>`);
  }
  if (syncOutcome) {
    const migrationNote = syncOutcome.anchorMigrated
      ? ` · 信任锚已链式迁移（旧钥 ${esc(String(syncOutcome.previousKeyFingerprint || '').slice(0, 16))}… → 新钥 ${esc(String(syncOutcome.keyFingerprint || '').slice(0, 16))}…）`
      : '';
    syncLines.push(`<div class="perm-row"><div class="left"><span class="chip ${syncOutcome.changed ? 'ok' : ''}">最近结果</span><span class="why">${syncOutcome.changed ? '已更新本地注册表' : '已是最新（无需写入）'} · 摘要 <code>${esc(syncOutcome.sha256)}</code> · 签名者 ${esc(syncOutcome.publisherId)} / <code>${esc(String(syncOutcome.keyFingerprint || '').slice(0, 16))}…</code> · 签发 ${esc(syncOutcome.issuedAt)}${migrationNote}</span></div></div>`);
  } else if (sync && sync.lastSyncedSha256) {
    syncLines.push(`<div class="perm-row"><div class="left"><span class="chip">最近落盘</span><span class="why">摘要 <code>${esc(sync.lastSyncedSha256)}</code></span></div></div>`);
  }
  const syncDisabledReason = !canManage
    ? '当前会话没有 manage_plugins 权限，不能触发同步'
    : (!syncUrl ? '未配置同步地址，无法触发同步' : '');
  const syncButton = `<button class="btn small" type="button" data-action="registry-sync-now" ${(!canManage || !syncUrl || registrySyncBusy) ? 'disabled' : ''}>${registrySyncBusy ? '同步中…' : '立即同步（验签信封）'}</button>`;
  const currentSignerId = snap && snap.registry && snap.registry.registrySigner ? String(snap.registry.registrySigner) : '';
  const currentSignerRecord = currentSignerId && snap && snap.registry && snap.registry.publishers
    ? snap.registry.publishers[currentSignerId]
    : null;
  const currentAnchorFingerprint = currentSignerRecord && Array.isArray(currentSignerRecord.keys)
    ? String((currentSignerRecord.keys.find((key) => key.status === 'active') || {}).fingerprint || '')
    : '';
  const anchorDisabledReason = !canManage
    ? '当前会话没有 manage_plugins 权限，不能换锚'
    : (!syncUrl ? '未配置同步地址，无法拉取新锚信封' : '');
  const anchorHtml = `
    <details class="registry-anchor-box">
      <summary>受控换锚（信任重置：控制权变更 / 丢失旧私钥）</summary>
      <p class="form-hint">密钥轮换（<code>rotate-key</code>）且信封附旧锚私钥签出的迁移证明时，同步会自动链式迁移，无需换锚；控制权变更（<code>controlEpoch+1</code>）或旧钥丢失必须在此人工确认新发布者与公钥指纹，替换本地信任根并写 <code>registry.anchor.adopted</code> 事实，不改动插件文件、授权与数据。</p>
      <div class="registry-anchor-fields">
        <div class="registry-anchor-current" data-anchor-current>
          <span class="chip">当前活动公钥指纹（旧锚）</span>
          <code id="anchor-current-fingerprint">${esc(formatFingerprintGroups(currentAnchorFingerprint) || '—')}</code>
        </div>
        <label for="anchor-publisher">新锚发布者<input id="anchor-publisher" type="text" spellcheck="false" autocomplete="off" value="${esc(currentSignerId)}" placeholder="例如 hivepost" /></label>
        <label for="anchor-fingerprint">新锚公钥指纹（64 位小写十六进制，可 8 位分组输入）<input id="anchor-fingerprint" type="text" spellcheck="false" autocomplete="off" placeholder="xxxx xxxx xxxx xxxx xxxx xxxx xxxx xxxx" /></label>
        <label for="anchor-fingerprint-confirm">再次输入新锚公钥指纹（逐组核对，必须与上一栏一致）<input id="anchor-fingerprint-confirm" type="text" spellcheck="false" autocomplete="off" placeholder="再次输入同一 64 位指纹" /></label>
        <label for="anchor-reason">换锚原因（必填，写入事实）<input id="anchor-reason" type="text" spellcheck="false" autocomplete="off" placeholder="例如 控制权变更 / 找回根密钥 / 确认新发布者" /></label>
        <button class="btn small" type="button" data-action="registry-adopt-anchor" ${(!canManage || !syncUrl || registryAnchorBusy) ? 'disabled' : ''}>${registryAnchorBusy ? '换锚中…' : '受控换锚并替换信任根…'}</button>
      </div>
      ${anchorDisabledReason ? `<p class="form-hint">${esc(anchorDisabledReason)}</p>` : ''}
    </details>`;
  const syncHtml = `
    <div class="postbox registry-sync-card">
      <h2 class="postbox-header">注册表签名信封与自动同步 <span class="count">${sync && sync.autoSync ? '定时 + 手动' : '手动 / CLI'}</span></h2>
      <div class="inside">
        <p class="form-hint">自动 / 手动同步只接受由本地信任根 <code>registrySigner</code> 活动公钥直接签名的信封，或由旧锚活动私钥签出迁移证明（<code>rotate-key</code> 密钥轮换）链式迁移的新锚信封（Ed25519 覆盖规范摘要与签发时间），并检查事件数不回滚；验签通过才原子替换本地注册表并写 <code>registry.synced</code> 事实，任何失败不改动信任根、不写事实。控制权变更 / 丢钥须用下方受控换锚。</p>
        <div class="registry-sync-meta">${syncChips.join('')}</div>
        <div class="perm-list">${syncLines.join('')}</div>
        <div class="registry-sync-actions">${syncButton}${syncDisabledReason ? `<span class="form-hint">${esc(syncDisabledReason)}</span>` : ''}</div>
        ${anchorHtml}
      </div>
    </div>`;

  let registryHtml = '';
  if (publisherError) {
    registryHtml = `<div class="postbox"><div class="inside"><p class="hint">读取发布者注册表 / 审核队列失败：${esc(publisherError)}</p></div></div>`;
  } else if (!snap || !snap.configured) {
    registryHtml = `<div class="postbox"><div class="inside"><p class="form-hint">未配置发布者注册表（信任根）：安装 / 更新 / 套件按未验证规则处理，审核预检不做签名判定（PLG-15 保持待办）。用 <code>--publisher-registry</code> 或 <code>HIVEPOST_PUBLISHER_REGISTRY</code> 指向注册表文件；密钥登记 / 轮换 / 撤销 / 控制权变更与下架 / 公告 / 评测用 <code>hivepost-publish</code> CLI。</p></div></div>`;
  } else {
    const reg = snap.registry || {};
    const events = Array.isArray(reg.events) ? [...reg.events].reverse().slice(0, 20) : [];
    const delistings = Array.isArray(reg.delistings) ? reg.delistings : [];
    const advisories = Array.isArray(reg.advisories) ? reg.advisories : [];
    const evaluations = Array.isArray(reg.evaluations) ? reg.evaluations : [];
    const publisherCards = publishers.length ? publishers.map((record) => {
      const keys = Array.isArray(record.keys) ? record.keys : [];
      const keyRows = keys.map((key) => `
        <div class="registry-key-row">
          <code class="registry-fp">${esc(key.fingerprint)}</code>
          ${registryKeyStatusChip(key.status)}
          <span class="form-hint">added ${esc(key.addedAt || '-')}${key.retiredAt ? ` · retired ${esc(key.retiredAt)}` : ''}${key.revokedAt ? ` · revoked ${esc(key.revokedAt)}` : ''}${key.note ? ` · ${esc(key.note)}` : ''}</span>
        </div>`).join('');
      return `<div class="perm-plugin-block publisher-card">
        <div class="perm-plugin-head">
          <div><h3>${esc(record.name)}</h3><p class="pid">${esc(record.id)} · 命名空间 ${esc(record.namespace)} · 控制权代次 ${esc(record.controlEpoch)}${record.controlChangedAt ? ` · 变更于 ${esc(record.controlChangedAt)}` : ''}</p></div>
          <div class="meta"><span class="chip ${record.status === 'active' ? 'ok' : 'miss'}">${esc(record.status)}</span></div>
        </div>
        <div class="registry-keys">${keyRows || '<span class="form-hint">没有公钥记录</span>'}</div>
      </div>`;
    }).join('') : '<div class="empty-mini">注册表暂无发布者：用 <code>hivepost-publish register</code> 登记组织与公钥。</div>';
    const eventRows = events.length ? events.map((event) => `<li><code>#${esc(event.seq)}</code> ${esc(event.kind)} · ${esc(event.publisherId || 'platform')} · ${esc(event.at)} · <span class="form-hint">${esc(JSON.stringify(event.detail || {}))}</span></li>`).join('') : '<li>暂无事件</li>';
    const policyRows = [
      ...delistings.map((item) => `<li><span class="chip miss">下架</span> ${esc(item.id)}${item.version ? ` v${esc(item.version)}` : ''} · ${esc(item.reason)} · ${esc(item.at)}</li>`),
      ...advisories.map((item) => `<li><span class="chip ${item.severity === 'critical' ? 'miss' : 'warn'}">${esc(item.severity === 'critical' ? '严重公告' : item.severity === 'warn' ? '警告公告' : '提示公告')}</span> ${esc(item.id)}${item.version ? ` v${esc(item.version)}` : ''} · ${esc(item.title)} · ${esc(item.at)}</li>`),
      ...evaluations.map((item) => `<li><span class="chip ok">评测</span> ${esc(item.id)} v${esc(item.version)} · ${esc(item.conclusion)} · ${esc(item.evaluator)} · ${esc(item.evaluatedAt)} <span class="form-hint">${esc(String(item.artifactSha256 || '').slice(0, 16))}…</span></li>`)
    ];
    registryHtml = `
      <div class="postbox">
        <h2 class="postbox-header">注册表快照 <span class="count">${publishers.length} 个发布者</span></h2>
        <div class="inside">
          <p class="form-hint">规范 JSON SHA-256：<code>${esc(snap.sha256 || '—')}</code>（与 <code>hivepost-publish sync</code> 校验口径一致；文件型信任根每次操作热刷新，无需重启宿主）</p>
          ${publisherCards}
          <details class="capability-schema"><summary>注册表事件（最近 ${events.length} 条）</summary><ul class="registry-event-list">${eventRows}</ul></details>
          <details class="capability-schema"><summary>治理记录：下架 ${delistings.length} · 安全公告 ${advisories.length} · 评测 ${evaluations.length}</summary><ul class="registry-event-list">${policyRows.length ? policyRows.join('') : '<li>暂无下架 / 公告 / 评测记录</li>'}</ul></details>
        </div>
      </div>`;
  }

  const reviewCards = submissions.length ? [...submissions].sort((a, b) => (b.submittedAtMs || 0) - (a.submittedAtMs || 0)).map((item) => {
    const checks = item.checks || {};
    const failures = Array.isArray(checks.failures) ? checks.failures : [];
    const buttons = [];
    if (item.status === 'pending' && canManage) {
      if (item.eligible) {
        buttons.push(`<button class="btn small" type="button" data-action="review-approve" data-id="${esc(item.submissionId)}">通过并写入注册表…</button>`);
      }
      buttons.push(`<button class="btn small ghost" type="button" data-action="review-reject" data-id="${esc(item.submissionId)}">拒绝…</button>`);
    }
    const evalLine = item.evaluation
      ? `<div class="perm-row"><div class="left"><span class="chip ok">评测记录</span><span class="why">${esc(item.evaluation.conclusion || '')} · 标准 ${esc(item.evaluation.standardVersion || '')} · ${esc(item.evaluation.checker || '')} · 评测者 ${esc(item.evaluation.evaluator || '')} · ${esc(item.evaluation.evaluatedAt || '')}${item.evaluationRecorded ? ' · 已写入注册表 evaluations[]' : ' · 未配置注册表：仅本机记录'}</span></div></div>`
      : '';
    const decidedLine = item.decidedBy
      ? `<div class="perm-row"><div class="left"><span class="chip">决定</span><span class="why">${esc(item.decidedBy)} · ${esc(automationTime(item.decidedAtMs))}${item.decisionReason ? ' · ' + esc(item.decisionReason) : ''}</span></div></div>`
      : '';
    return `
      <div class="perm-plugin-block review-card" data-submission-id="${esc(item.submissionId)}">
        <div class="perm-plugin-head">
          <div>
            <h3>${esc(item.pluginName)}（${esc(item.pluginId)}）v${esc(item.version)}</h3>
            <p class="pid">${esc(item.submissionId)} · 产物 ${esc(String(item.artifactSha256 || '').slice(0, 16))}… · 提交人 ${esc(item.submittedBy)} · ${esc(automationTime(item.submittedAtMs))}</p>
          </div>
          <div class="meta"><span class="chip ${reviewStatusClass(item.status)}">${esc(reviewStatusLabel(item.status))}</span></div>
        </div>
        <p class="capability-purpose">目录：<code>${esc(item.path)}</code>${item.note ? ` · 说明：${esc(item.note)}` : ''}</p>
        <div class="detail-meta">
          <span class="chip ${item.eligible ? 'ok' : 'miss'}">${item.eligible ? '预检可进入审核' : '预检有阻断项'}</span>
          ${checks.risk ? `<span class="chip">风险 ${esc(checks.risk)}</span>` : ''}
          <span class="chip">通过 ${esc(checks.pass != null ? checks.pass : '?')}</span>
          <span class="chip ${checks.fail ? 'miss' : ''}">阻断 ${esc(checks.fail != null ? checks.fail : '?')}</span>
          <span class="chip">警告 ${esc(checks.warn != null ? checks.warn : '?')}</span>
          <span class="chip">人工 ${esc(checks.manual != null ? checks.manual : '?')}</span>
          <span class="chip">待办 ${esc(checks.pending != null ? checks.pending : '?')}</span>
          <span class="chip">标准 ${esc(checks.standardVersion || '?')}</span>
        </div>
        ${failures.length ? `<div class="review-failures"><strong>阻断项（${failures.length}）</strong><ul>${failures.map((failure) => `<li><code>${esc(failure.rule)}</code> ${esc(failure.message)}</li>`).join('')}</ul></div>` : ''}
        <div class="perm-list">${decidedLine}${evalLine}</div>
        ${!item.eligible && item.status === 'pending' ? '<p class="form-hint">预检有阻断项：不能通过审核；可拒绝并让提交方修正签名 / 分发元数据后重新提交（产物变化会产生新哈希）。</p>' : ''}
        ${buttons.length ? `<div class="job-controls capability-actions">${buttons.join('')}</div>` : ''}
      </div>`;
  }).join('') : '<div class="empty-mini">暂无审核提交：在下方提交本机插件包目录，先跑 L0 静态预检（不改包、不安装），再人工审核。</div>';

  root.innerHTML = `
    <div class="notice-bar" role="status">
      <strong>边界说明：</strong>发布者注册表是信任根（本页只读展示）；密钥登记 / 轮换 / 撤销 / 控制权变更与下架 / 公告 / 评测用 <code>hivepost-publish</code> CLI。审核提交只接受宿主可见的插件包目录（本期不含压缩上传 / 套件 / 依赖解析），按 <code>artifactSha256</code> 去重与留存；预检有阻断项不得通过；通过时把评测记录写入注册表 <code>evaluations[]</code>（结论「已审核」，按产物哈希绑定，不改写安装接受结论；<code>SRC-04</code>）。<code>GET /api/registry</code> 为公开只读快照，<code>GET /api/registry/envelope</code> 为公开只读签名信封（需宿主配置 <code>--registry-envelope</code>）；<code>hivepost-publish sync</code> 验签信封（或旧式摘要）后写入本地注册表，宿主热刷新生效。
    </div>
    ${syncHtml}
    ${registryHtml}
    <div class="postbox">
      <h2 class="postbox-header">审核提交 <span class="count">${submissions.length}</span></h2>
      <div class="inside">
        ${canManage ? `<div class="review-submit-row">
          <label for="review-path">插件包目录（含 plugin.json 与 listing.json）</label>
          <input id="review-path" type="text" spellcheck="false" autocomplete="off" placeholder="例如 D:////packages////my-plugin" />
          <input id="review-note" type="text" spellcheck="false" autocomplete="off" placeholder="提交说明（可选）" />
          <button class="btn small" type="button" data-action="review-submit">提交审核（只读预检）</button>
        </div>` : '<p class="form-hint">当前会话没有 manage_plugins 权限，不能提交或决定审核。</p>'}
        ${reviewCards}
      </div>
    </div>
  `;
}

async function refreshPublishers() {
  publisherError = '';
  try {
    const [snapshot, reviews, syncStatus] = await Promise.all([
      api('/api/registry'),
      api('/api/reviews'),
      api('/api/registry/sync').catch(() => null)
    ]);
    registrySnapshot = snapshot || { configured: false };
    reviewSubmissions = Array.isArray(reviews && reviews.submissions) ? reviews.submissions : [];
    registrySyncStatus = syncStatus || null;
  } catch (err) {
    publisherError = err && err.message ? err.message : String(err);
  }
  if (state) renderPublishers();
}

function applyTabVisibility() {
  const frontOk = frontAvailable();
  const tabCaps = {
    overview: ['view_console'],
    health: ['view_console'],
    capabilities: ['view_console'],
    publishers: ['view_console'],
    plugins: ['view_plugins'],
    sideload: ['view_plugins'],
    bundles: ['view_plugins', 'view_profiles'],
    profiles: ['view_profiles'],
    front: ['view_profiles'],
    editor: ['manage_profiles'],
    permissions: ['view_console'],
    automation: ['view_console'],
    actions: ['view_console'],
    context: ['view_console'],
    vault: ['view_vault'],
    facts: ['view_facts'],
    settings: ['view_console'],
    users: ['view_users']
  };
  const allowed = new Set();
  document.querySelectorAll('.menu-item').forEach((el) => {
    const tab = el.dataset.tab;
    const caps = tabCaps[tab] || [];
    let ok = caps.some((cap) => hasCap(cap));
    if ((tab === 'front' || tab === 'editor') && !frontOk) ok = false;
    if (tab === 'users' && !(authInfo && authInfo.authRequired)) ok = false;
    el.hidden = !ok;
    if (ok) allowed.add(tab);
  });
  const editorBtn = document.querySelector('#profiles-page [data-action="open-editor-mode"]');
  if (editorBtn) editorBtn.hidden = !hasCap('manage_profiles');
  if (!allowed.has(activeTab)) {
    activeTab = allowed.has('overview') ? 'overview' : (allowed.values().next().value || 'overview');
    if (location.hash && !frontMode) history.replaceState(null, '', '#' + activeTab);
  }
  document.querySelectorAll('.menu-item').forEach((el) => {
    const on = el.dataset.tab === activeTab && !el.hidden;
    el.classList.toggle('active', on);
    if (on) el.setAttribute('aria-current', 'page');
    else el.removeAttribute('aria-current');
  });
  const pages = {
    overview: 'overview-center',
    health: 'health-page',
    capabilities: 'capabilities-page',
    publishers: 'publishers-page',
    plugins: 'plugins-page',
    sideload: 'sideload-page',
    bundles: 'bundles-page',
    profiles: 'profiles-page',
    front: 'front-page',
    editor: 'editor-page',
    permissions: 'permissions-page',
    automation: 'automation-page',
    actions: 'actions-page',
    context: 'context-page',
    vault: 'vault-center',
    facts: 'facts-center',
    settings: 'settings-center',
    users: 'users-page'
  };
  for (const [key, id] of Object.entries(pages)) {
    const el = $(id);
    if (el) el.hidden = activeTab !== key;
  }
  $('profile-center').hidden = activeTab !== 'profiles';
  $('front-sidebar').hidden = activeTab !== 'front';
  $('front-center').hidden = activeTab !== 'front';
  $('permission-sidebar').hidden = activeTab !== 'permissions';
  $('permission-center').hidden = activeTab !== 'permissions';
}

function switchTab(tab) {
  const allowed = ['overview', 'health', 'capabilities', 'publishers', 'plugins', 'sideload', 'bundles', 'profiles', 'front', 'editor', 'permissions', 'automation', 'actions', 'context', 'vault', 'facts', 'settings', 'users'];
  if (!allowed.includes(tab)) return;
  if (activeTab === 'context' && tab !== 'context') lockContextMemory();
  if ((tab === 'front' || tab === 'editor') && state && !frontAvailable()) {
    showToast('当前宿主没有前台渲染组件，已回到概览');
    tab = 'overview';
  }
  activeTab = tab;
  if ((activeTab === 'profiles' || activeTab === 'front' || activeTab === 'editor') && state && !selectedProfileId && (state.profiles || []).length) {
    selectedProfileId = state.profiles[0].id;
  }
  if (location.hash !== '#' + activeTab) history.replaceState(null, '', '#' + activeTab);
  applyTabVisibility();
  if (activeTab === 'automation') {
    refreshAutomationData()
      .then(() => render())
      .catch((err) => showToast(err.message || String(err), 0, 'error'));
  }
  if (activeTab === 'context') {
    refreshContextGrants()
      .then(() => render())
      .catch((err) => showToast(err.message || String(err), 0, 'error'));
  }
  if (activeTab === 'actions') {
    refreshActionsData()
      .then(() => render())
      .catch((err) => showToast(err.message || String(err), 0, 'error'));
  }
  if (activeTab === 'health') {
    refreshHealth();
  }
  if (activeTab === 'capabilities') {
    refreshCapabilities().catch(() => {});
  }
  if (activeTab === 'publishers') {
    refreshPublishers().catch(() => {});
  }
  render();
}

function syncPanel() {
  const wrap = $('panel-wrap');
  const frame = $('plugin-frame');
  const plugin = state.installed.find((p) => p.manifest.id === selectedId);
  const shouldShow = Boolean(panelOpenFor && plugin && plugin.enabled && plugin.hasPanel && selectedId === panelOpenFor);
  if (!shouldShow) {
    if (panelOpenFor && (!plugin || !plugin.enabled || selectedId !== panelOpenFor)) {
      panelOpenFor = null;
      frame.srcdoc = '';
    }
    wrap.hidden = true;
  } else {
    wrap.hidden = false;
  }
  renderPanelIndicator();
}

function hostHasCap(cap) {
  return Boolean(state && state.host && (state.host.capabilities || []).includes(cap));
}

async function refreshAutomationData() {
  const jobsRes = await api('/api/jobs');
  jobList = Array.isArray(jobsRes && jobsRes.jobs) ? jobsRes.jobs : [];
}

async function applyAutomationResult(res) {
  if (res && res.state) state = res.state;
  try {
    await refreshAutomationData();
  } catch (_) {
    // 列表刷新失败不吞掉已完成的写操作结果；下一次进入页面会重试。
  }
  render();
}

function automationTime(ms) {
  if (!ms) return '—';
  try {
    return new Date(ms).toLocaleString('zh-CN', { hour12: false });
  } catch (_) {
    return String(ms);
  }
}

function jobAuthorizationLabel(auth) {
  if (!auth) return '未授权';
  if (auth.revokedAtMs) return '已撤销';
  if (auth.runsUsed >= auth.maxRuns) return '次数已用完';
  if (!auth.active) return '已过期';
  return '授权有效';
}

function renderAutomation() {
  const root = $('automation-root');
  if (!root) return;
  const canManage = hasCap('manage_plugins');
  const jobsEnabled = hostHasCap('background-jobs');
  const jobs = Array.isArray(jobList) ? jobList : [];
  const countEl = $('automation-count');
  if (countEl) countEl.textContent = String(jobs.length);
  const summary = $('automation-summary');
  if (summary) summary.textContent = `${jobs.length} 个后台任务`;

  const jobsNotice = jobsEnabled ? '' : `
    <div class="notice-bar" role="status"><strong>后台任务能力未开启：</strong>当前宿主未声明 <code>background-jobs</code> 能力，任务授权与暂停不可用。调试构建可显式设置 <code>HIVEPOST_ENABLE_BACKGROUND_JOBS=1</code> 后重启（参考宿主默认不声明，发布构建无此开关）。</div>`;

  const jobCards = jobs.length ? jobs.map((job) => {
    const auth = job.authorization || null;
    const permLabel = PERMISSION_LABELS[job.permission] || job.permission;
    const last = job.lastRun;
    const lastText = last
      ? `${last.runId} · ${last.status}${last.error ? ' · ' + last.error : ''}${last.finishedAtMs ? ' · ' + automationTime(last.finishedAtMs) : ''}`
      : '尚无运行记录';
    const authRow = auth ? `
      <div class="perm-row">
        <div class="left">
          <span class="chip ${auth.active ? 'ok' : 'miss'}">${esc(jobAuthorizationLabel(auth))}</span>
          <span class="why">${esc(auth.grantedBy)} 授权 · ${auth.runsUsed}/${auth.maxRuns} 次 · 到期 ${esc(automationTime(auth.expiresAtMs))}</span>
          ${auth.revokedReason ? `<span class="pid">撤销原因：${esc(auth.revokedReason)}</span>` : ''}
        </div>
      </div>` : '<div class="empty-mini">尚未授权：后台任务需先获得逐任务、有时限、有次数上限的显式授权。</div>';
    let controls = '';
    if (canManage && jobsEnabled) {
      controls = `
        <div class="job-controls">
          <label>有效期
            <select class="job-ttl" aria-label="授权有效期">
              <option value="1800000">30 分钟</option>
              <option value="21600000">6 小时</option>
              <option value="86400000" selected>24 小时</option>
              <option value="604800000">7 天</option>
            </select>
          </label>
          <label>最多次数
            <input class="job-runs" type="number" min="1" max="100" value="10" aria-label="授权运行次数上限" />
          </label>
          <button class="btn small" type="button" data-action="job-grant" data-id="${esc(job.pluginId)}" data-job="${esc(job.jobId)}">${auth ? '重新授权' : '授权任务'}</button>
          <button class="btn small ghost" type="button" data-action="${job.paused ? 'job-resume' : 'job-pause'}" data-id="${esc(job.pluginId)}" data-job="${esc(job.jobId)}">${job.paused ? '恢复任务' : '暂停任务'}</button>
          ${auth && !auth.revokedAtMs ? `<button class="btn small danger-ghost" type="button" data-action="job-revoke" data-id="${esc(job.pluginId)}" data-job="${esc(job.jobId)}">撤销授权</button>` : ''}
        </div>`;
    } else if (canManage) {
      controls = '<p class="form-hint">宿主未声明 background-jobs 能力，授权/暂停/撤销不可用。</p>';
    } else {
      controls = '<p class="form-hint">当前账号只读：需要 manage_plugins 才能授权、暂停或撤销。</p>';
    }
    return `
      <div class="perm-plugin-block job-card" data-plugin-id="${esc(job.pluginId)}" data-job-id="${esc(job.jobId)}">
        <div class="perm-plugin-head">
          <div>
            <h3>${esc(job.title)}</h3>
            <p>${esc(job.purpose)}</p>
            <p class="pid">${esc(job.pluginId)} · ${esc(job.jobId)} · 权限 ${esc(permLabel)}（${esc(job.permission)}）</p>
          </div>
          <div class="meta"><span class="chip ${job.paused ? 'warn' : 'ok'}">${job.paused ? '已暂停' : '可运行'}</span></div>
        </div>
        <div class="perm-list">
          <div class="perm-row">
            <div class="left"><span class="why">上限：单次 ${job.maxRuntimeMs} ms · 每小时 ${job.maxRunsPerHour} 次 · 输出 ${job.maxOutputBytes} 字节</span></div>
          </div>
          ${authRow}
          <div class="perm-row">
            <div class="left"><span class="chip">最近运行</span><span class="why">${esc(lastText)}</span></div>
          </div>
        </div>
        ${controls}
      </div>`;
  }).join('') : '<div class="empty-mini">还没有插件声明 backgroundJobs。到「插件与能力」安装带后台任务声明的插件；参考宿主默认不声明后台任务能力。</div>';

  root.innerHTML = `
    <div class="notice-bar" role="status">
      <strong>边界说明：</strong>后台任务只管理逐任务授权与暂停（不含调度器/执行器）；参考宿主默认不声明后台任务能力。
    </div>
    <div class="automation-grid">
      <div class="postbox">
        <h2 class="postbox-header">后台任务授权 <span class="count">${jobs.length}</span></h2>
        <div class="inside">${jobsNotice}${jobCards}</div>
      </div>
    </div>
  `;
}

// ───────────── 个人上下文层（ADR 0051）─────────────

async function refreshContextGrants() {
  const res = await api('/api/context/grants');
  contextGrants = Array.isArray(res && res.grants) ? res.grants : [];
}

async function refreshContextRecords() {
  if (!contextSecret) {
    contextRecords = [];
    return;
  }
  const res = await api('/api/context/list', {
    method: 'POST',
    body: JSON.stringify({ password: contextSecret })
  });
  contextRecords = Array.isArray(res && res.records) ? res.records : [];
}

function lockContextMemory() {
  contextSecret = null;
  contextRecords = [];
  contextOpenRecordId = null;
  contextOpenContent = null;
}

function contextPurposeList(raw) {
  return String(raw || '')
    .split(/[,，]/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function contextGrantActive(grant) {
  if (!grant) return false;
  if (!grant.expiresAtMs) return true;
  return grant.expiresAtMs > Date.now();
}

function contextBytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function contextBase64ToBytes(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function downloadBase64File(filename, base64) {
  const bytes = contextBase64ToBytes(base64);
  const blob = new Blob([bytes], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function renderContext() {
  const root = $('context-root');
  if (!root) return;
  const canVault = hasCap('manage_vault');
  const canPlugins = hasCap('manage_plugins');
  const vaultReady = Boolean(state.vault && state.vault.initialized);
  const unlocked = Boolean(contextSecret);
  const records = Array.isArray(contextRecords) ? contextRecords : [];
  const grants = Array.isArray(contextGrants) ? contextGrants : [];
  const countEl = $('context-count');
  if (countEl) countEl.textContent = String(unlocked ? records.length : 0);
  const summary = $('context-summary');
  if (summary) {
    summary.textContent = unlocked
      ? `${records.length} 条记忆 · ${grants.length} 个读授权`
      : `未解锁 · ${grants.length} 个读授权`;
  }

  let unlockBar = '';
  if (!vaultReady) {
    unlockBar = `<div class="notice-bar" role="status"><strong>保险柜尚未建立：</strong>个人记忆存于柜内加密可删存储。请先到「保险柜与恢复」建立保险柜，再回到本页解锁。</div>`;
  } else if (!canVault) {
    unlockBar = `<div class="notice-bar" role="status"><strong>当前账号没有 manage_vault 能力：</strong>不能解锁、录入、查看正文、删除或导出/导入个人记忆；只能查看读授权元信息。需要管理员账号操作。</div>`;
  } else if (!unlocked) {
    unlockBar = `
      <div class="postbox context-unlock-card">
        <h2 class="postbox-header">解锁个人记忆</h2>
        <div class="inside">
          <p class="form-hint">口令只通过 POST 请求体发送，服务端每次现用现解封、不缓存；本页只把口令保留在当前页面 JS 内存中，不写入任何浏览器存储或 URL，切走页面、点击「锁定」或刷新即清除。</p>
          <div class="context-unlock-bar">
            <input id="context-password-input" type="password" placeholder="保险柜口令" autocomplete="off" />
            <button class="btn small" type="button" data-action="context-unlock">解锁并加载</button>
          </div>
        </div>
      </div>`;
  } else {
    unlockBar = `
      <div class="context-unlock-bar">
        <span class="chip ok">已解锁 · 口令仅存本页内存</span>
        <button class="btn small ghost" type="button" data-action="context-refresh">刷新列表</button>
        <button class="btn small ghost" type="button" data-action="context-lock">锁定并清除口令</button>
      </div>`;
  }

  const grantCards = grants.length ? grants.map((grant) => {
    const active = contextGrantActive(grant);
    const scopeText = grant.scope === 'selected' ? `选定 ${(grant.recordIds || []).length} 条` : '全部记录';
    return `
      <div class="perm-plugin-block job-card context-grant" data-plugin-id="${esc(grant.pluginId)}">
        <div class="perm-plugin-head">
          <div>
            <h3>${esc(grant.pluginId)}</h3>
            <p class="pid">用途 ${esc((grant.purposes || []).join(', '))} · 范围 ${esc(scopeText)}</p>
            <p class="pid">${esc(grant.grantedBy)} 授予 · ${esc(automationTime(grant.grantedAtMs))} · 到期 ${grant.expiresAtMs ? esc(automationTime(grant.expiresAtMs)) : '未设置'}</p>
          </div>
          <div class="meta"><span class="chip ${active ? 'ok' : 'miss'}">${active ? '有效' : '已过期'}</span></div>
        </div>
        ${canPlugins ? `<div class="job-controls"><button class="btn small danger-ghost" type="button" data-action="context-grant-revoke" data-id="${esc(grant.pluginId)}">撤销授权</button></div>` : ''}
      </div>`;
  }).join('') : '<div class="empty-mini">还没有插件获得读上下文授权。授权必须按用途、范围与有限有效期显式授予。</div>';

  const grantablePlugins = (state.installed || []).filter((plugin) =>
    plugin.manifest && (plugin.manifest.permissions || []).some((perm) => perm.id === 'read-local')
  );
  const pluginOptions = grantablePlugins.map((plugin) => {
    const m = plugin.manifest;
    return `<option value="${esc(m.id)}">${esc(m.id)}${m.name ? ' · ' + esc(m.name) : ''}${plugin.enabled ? '' : '（未启用）'}</option>`;
  }).join('');
  const grantForm = canPlugins
    ? (grantablePlugins.length ? `
      <div class="context-form-col">
        <div class="context-form-row">
          <label>插件<select id="context-grant-plugin">${pluginOptions}</select></label>
          <label>用途标签（逗号分隔）<input id="context-grant-purposes" type="text" placeholder="assistant" autocomplete="off" /></label>
          <label>范围<select id="context-grant-scope"><option value="all">全部记录</option><option value="selected">仅勾选的记录</option></select></label>
          <label>有效期<select id="context-grant-ttl"><option value="3600000">1 小时</option><option value="86400000" selected>24 小时</option><option value="604800000">7 天</option></select></label>
        </div>
        <div class="job-controls"><button class="btn small" type="button" data-action="context-grant">授予读授权</button></div>
      </div>` : '<p class="form-hint">没有已安装并声明 read-local 权限的插件可授权。</p>')
    : '<p class="form-hint">当前账号只读：需要 manage_plugins 才能授予或撤销读授权。</p>';

  const recordCards = records.length ? [...records].sort((a, b) => (b.createdAtMs || 0) - (a.createdAtMs || 0)).map((record) => {
    const isOpen = contextOpenRecordId === record.recordId;
    const purposes = (record.purposes || []).map((p) => `<span class="chip">${esc(p)}</span>`).join(' ');
    const derived = record.derivedFrom && record.derivedFrom.length
      ? ` · 派生自 ${esc(record.derivedFrom.join(', '))}`
      : '';
    return `
      <div class="perm-plugin-block job-card context-record" data-record-id="${esc(record.recordId)}">
        <div class="perm-plugin-head">
          <div>
            <h3>${esc(record.recordId)}</h3>
            <p class="pid">${esc(record.source.kind)} · ${esc(record.source.origin)}${record.source.pluginId ? ' · 插件 ' + esc(record.source.pluginId) : ''} · ${esc(record.mediaType)} · ${esc(record.contentBytes)} 字节 · ${esc(automationTime(record.createdAtMs))}</p>
            <p class="pid">同意人 ${esc(record.consent.grantedBy)} · ${esc(automationTime(record.consent.grantedAtMs))}${derived}</p>
          </div>
          <div class="meta"><label class="pid"><input type="checkbox" class="context-record-check" value="${esc(record.recordId)}" /> 选择</label></div>
        </div>
        <div class="perm-list"><div class="perm-row"><div class="left">${purposes}</div></div></div>
        ${isOpen ? `<pre class="context-record-body">${esc(contextOpenContent === null ? '（内容不是 UTF-8 文本，无法以文本展示）' : contextOpenContent)}</pre>` : ''}
        <div class="job-controls">
          <button class="btn small ghost" type="button" data-action="context-read" data-id="${esc(record.recordId)}">${isOpen ? '收起正文' : '查看正文'}</button>
          <button class="btn small danger-ghost" type="button" data-action="context-delete" data-id="${esc(record.recordId)}">删除记忆</button>
        </div>
      </div>`;
  }).join('') : '<div class="empty-mini">还没有个人记忆。可以在上方写入第一条，或从加密记忆包导入。</div>';

  const recordsHtml = !canVault
    ? '<div class="empty-mini">当前账号没有 manage_vault 能力，不能查看或管理个人记忆。</div>'
    : !vaultReady
      ? '<div class="empty-mini">保险柜尚未建立，暂不能存取个人记忆。</div>'
      : !unlocked
        ? '<div class="empty-mini">输入保险柜口令并解锁后，可查看、录入或删除个人记忆。</div>'
        : `<p class="form-hint">正文与元数据只存于柜内加密可删存储，事实日志只记元信息；查看正文会写 <code>context.viewed</code>。删除先销毁本机受控密钥文件并写 tombstone；已导出的记忆包、备份或外部副本不受源柜删除控制，删除不级联。</p>
           <div class="context-form-col" id="context-create-form">
             <div class="context-form-row">
               <label>用途标签（逗号分隔）<input id="context-new-purposes" type="text" placeholder="assistant, notes" autocomplete="off" /></label>
               <label>媒体类型<select id="context-new-media"><option value="text/plain">text/plain</option><option value="text/markdown">text/markdown</option><option value="application/json">application/json</option></select></label>
               <label>来源说明（可选）<input id="context-new-origin" type="text" maxlength="120" placeholder="控制台手动录入" autocomplete="off" /></label>
             </div>
             <label>正文<textarea id="context-new-content" placeholder="写入一条只属于你的记忆…"></textarea></label>
             <div class="job-controls"><button class="btn small" type="button" data-action="context-create">保存到保险柜</button></div>
           </div>
           ${recordCards}`;

  const packagesHtml = !canVault
    ? '<div class="empty-mini">当前账号没有 manage_vault 能力，不能导出或导入记忆包。</div>'
    : !vaultReady
      ? '<div class="empty-mini">保险柜尚未建立，暂不能导出或导入记忆包。</div>'
      : !unlocked
        ? '<div class="empty-mini">解锁后可导出或导入加密记忆包。</div>'
        : `<p class="form-hint">导出默认包含全部存活记忆；若勾选了记录则只导出选中项。记忆包是 HPEXP001 帧加密包，用独立导出口令加密、不含明文，控制台单次上限 16 MiB。导入会先验包、验 MAC、查重，再以当前柜密钥重新加密写入；已导出包不受源柜删除控制。</p>
           <div class="context-form-col">
             <div class="context-form-row">
               <label>导出口令（独立于保险柜口令）<input id="context-export-passphrase" type="password" autocomplete="off" placeholder="设置记忆包口令" /></label>
               <button class="btn small" type="button" data-action="context-export">导出加密记忆包</button>
             </div>
             <div class="context-form-row">
               <label>选择记忆包文件<input id="context-import-file" type="file" accept=".tlpkg,application/octet-stream" /></label>
               <label>导入口令<input id="context-import-passphrase" type="password" autocomplete="off" placeholder="记忆包口令" /></label>
               <button class="btn small ghost" type="button" data-action="context-import">导入记忆包</button>
             </div>
           </div>`;

  root.innerHTML = `
    <div class="notice-bar" role="status">
      <strong>边界说明：</strong>个人记忆归你所有：正文不进事实日志，按用途/范围授权插件读取（每次成功读取记 <code>context.accessed</code>），删除只保证本机受控密钥销毁。控制台不内置向量索引/检索；插件读入口仍由宿主 SDK 调用。
    </div>
    ${unlockBar}
    <div class="context-grid" style="margin-top:16px">
      <div class="postbox">
        <h2 class="postbox-header">我的记忆 <span class="count">${unlocked ? records.length : 0}</span></h2>
        <div class="inside">${recordsHtml}</div>
      </div>
      <div class="context-grid-side">
        <div class="postbox">
          <h2 class="postbox-header">插件读授权 <span class="count">${grants.length}</span></h2>
          <div class="inside">
            <p class="form-hint">读授权按插件、用途标签、记录范围与有效期授予（上限 7 天）；每次成功读取记 <code>context.accessed</code>，被拒请求不落事实。</p>
            ${grantCards}
            ${grantForm}
          </div>
        </div>
        <div class="postbox">
          <h2 class="postbox-header">加密记忆包</h2>
          <div class="inside">${packagesHtml}</div>
        </div>
      </div>
    </div>
  `;
}

// ───────────── 代理动作闸（ADR 0053）─────────────

async function refreshActionsData() {
  const res = await api('/api/actions');
  actionGate = res && res.status ? res.status : null;
  actionList = Array.isArray(res && res.actions) ? res.actions : [];
}

function actionStatusLabel(status) {
  return {
    pending_confirmation: '待确认',
    approved: '已批准',
    denied: '已拒绝',
    executed: '已执行',
    failed: '失败',
    reversed: '已回滚'
  }[status] || status || '未知';
}

function actionStatusClass(status) {
  if (status === 'executed') return 'ok';
  if (status === 'denied' || status === 'failed') return 'miss';
  if (status === 'pending_confirmation' || status === 'approved') return 'warn';
  return '';
}

function renderActions() {
  const root = $('actions-root');
  if (!root) return;
  const all = Array.isArray(actionList) ? actionList : [];
  const gate = actionGate || {
    frozen: false,
    pending_confirmation: 0,
    approved: 0,
    executed: 0,
    denied: 0,
    failed: 0,
    reversed: 0,
    total: all.length
  };
  const frozen = Boolean(gate.frozen);
  const canManage = hasCap('manage_plugins');
  const countEl = $('actions-count');
  if (countEl) countEl.textContent = String(all.length);
  const summary = $('actions-summary');
  if (summary) {
    summary.textContent = `${frozen ? '已冻结' : '运行中'} · 待确认 ${gate.pendingConfirmation || 0} · 已批准 ${gate.approved || 0} · 共 ${gate.total || 0}`;
  }

  const cards = all.length ? [...all].sort((a, b) => {
    const ta = a.requestedAtMs || 0;
    const tb = b.requestedAtMs || 0;
    if (tb !== ta) return tb - ta;
    return String(b.actionId).localeCompare(String(a.actionId));
  }).map((action) => {
    const status = action.status;
    const kindLabel = PERMISSION_LABELS[action.kind] || action.kind;
    const chain = (action.actor && action.actor.delegationChain || []).join(' → ');
    const tierLabel = action.tier === 'once' ? '仅这一次（执行成功后消耗）' : '永久档';
    const buttons = [];
    if (status === 'pending_confirmation' && canManage && !frozen) {
      buttons.push(`<button class="btn small" type="button" data-action="action-confirm-open" data-id="${esc(action.actionId)}">确认动作…</button>`);
    }
    if (status === 'approved' && canManage && !frozen) {
      if (action.kind === 'write-local-file') {
        buttons.push(`<button class="btn small" type="button" data-action="action-execute-open" data-id="${esc(action.actionId)}">用参考执行器执行…</button>`);
      }
      buttons.push(`<button class="btn small ghost" type="button" data-action="action-complete-open" data-id="${esc(action.actionId)}">登记执行结果…</button>`);
    }
    if (status === 'executed' && canManage) {
      buttons.push(`<button class="btn small ghost" type="button" data-action="action-reverse-open" data-id="${esc(action.actionId)}">登记回滚…</button>`);
    }
    const reasonRows = [];
    if (action.decidedBy) {
      reasonRows.push(`<div class="perm-row"><div class="left"><span class="chip">决定人</span><span class="why">${esc(action.decidedBy)} · ${esc(automationTime(action.decidedAtMs))}${action.decisionReason ? ' · ' + esc(action.decisionReason) : ''}</span></div></div>`);
    }
    if (action.failure) {
      reasonRows.push(`<div class="perm-row"><div class="left"><span class="chip miss">失败</span><span class="why">${esc(action.failure)}</span></div></div>`);
    }
    if (action.receipt) {
      reasonRows.push(`<div class="perm-row"><div class="left"><span class="chip ok">执行回执</span><span class="why">${esc(action.receipt.path)} · ${esc(action.receipt.bytes)} 字节 · 摘要 ${esc(String(action.receipt.sha256 || '').slice(0, 16))}…</span></div></div>`);
    }
    if (action.reversedAtMs) {
      reasonRows.push(`<div class="perm-row"><div class="left"><span class="chip">回滚</span><span class="why">${esc(automationTime(action.reversedAtMs))}${action.reversalReason ? ' · ' + esc(action.reversalReason) : ''}</span></div></div>`);
    }
    return `
      <div class="perm-plugin-block job-card action-card" data-action-id="${esc(action.actionId)}">
        <div class="perm-plugin-head">
          <div>
            <h3>${esc(action.intent)}</h3>
            <p class="pid">${esc(action.actionId)} · 插件 ${esc(action.pluginId)} · ${esc(kindLabel)}（${esc(action.kind)}）</p>
            <p class="pid">请求 ${esc(automationTime(action.requestedAtMs))} · 到期 ${esc(automationTime(action.expiresAtMs))}${action.completedAtMs ? ' · 完成 ' + esc(automationTime(action.completedAtMs)) : ''}</p>
          </div>
          <div class="meta"><span class="chip ${actionStatusClass(status)}">${esc(actionStatusLabel(status))}</span></div>
        </div>
        <div class="detail-consequence">${esc(action.consequence)}</div>
        <div class="detail-meta">
          ${action.sourceUntrusted ? '<span class="chip warn">来源不可信（模型/插件/网页）</span>' : '<span class="chip">用户来源</span>'}
          <span class="chip">${esc(tierLabel)}</span>
          <span class="chip">目标 ${esc(action.target)}</span>
          ${action.payloadSha256 ? `<span class="chip">载荷摘要 ${esc(action.payloadSha256.slice(0, 16))}…</span>` : ''}
          ${action.payloadBytes != null ? `<span class="chip">载荷 ${esc(action.payloadBytes)} 字节</span>` : ''}
        </div>
        <div class="perm-list">
          <div class="perm-row"><div class="left"><span class="chip">Actor 链</span><span class="why">${esc(chain || '—')} · source ${esc(action.actor && action.actor.source || '—')}</span></div></div>
          ${reasonRows.join('')}
        </div>
        ${buttons.length ? `<div class="job-controls">${buttons.join('')}</div>` : ''}
      </div>`;
  }).join('') : '<div class="empty-mini">暂无动作请求：宿主集成/插件运行可向 <code>/api/actions/request</code> 提交结构化动作请求。动作闸不执行动作，也不内置模型循环。</div>';

  const freezeBtn = frozen
    ? (canManage
      ? '<button class="btn small" type="button" data-action="actions-resume">恢复闸门…</button>'
      : '<span class="why">闸门已冻结；恢复需要 manage_plugins</span>')
    : '<button class="btn small danger-ghost" type="button" data-action="actions-freeze">急停</button>';

  root.innerHTML = `
    <div class="notice-bar" role="status">
      <strong>边界说明：</strong>动作闸本身不自动执行、不接模型循环；模型/网页/插件输出按不可信输入处理；批准单次且过期作废。已批准的 <code>write-local-file</code> 可由用户显式触发宿主参考执行器，经摘要校验后真实写入 <code>host-outbox/{pluginId}/…</code> 并落回执（路径/字节数/摘要，不含正文）、销毁待执行载荷；其它类型仍只登记回执。急停对任何已登录会话开放，恢复、批准、拒绝、执行、登记与回滚需要 <code>manage_plugins</code>。
    </div>
    <div class="actions-gate-bar">
      <span class="chip ${frozen ? 'miss' : 'ok'}">${frozen ? '闸门已冻结' : '闸门运行中'}</span>
      <span class="chip">待确认 ${esc(gate.pendingConfirmation || 0)}</span>
      <span class="chip">已批准 ${esc(gate.approved || 0)}</span>
      <span class="chip">已执行 ${esc(gate.executed || 0)}</span>
      <span class="chip">已拒绝 ${esc(gate.denied || 0)}</span>
      <span class="chip">失败 ${esc(gate.failed || 0)}</span>
      <span class="chip">已回滚 ${esc(gate.reversed || 0)}</span>
      ${freezeBtn}
    </div>
    ${frozen ? '<div class="notice-bar" role="alert"><strong>闸门已冻结：</strong>待确认与已批准动作已按 <code>gate-frozen</code> 作废，冻结期间拒绝新请求/批准/执行登记；恢复后旧动作不会复活。</div>' : ''}
    ${!canManage ? '<div class="notice-bar" role="status">当前账号只读：可以查看动作并一键急停；批准、拒绝、登记回执、回滚与恢复闸门需要 <code>manage_plugins</code>。</div>' : ''}
    <div class="postbox">
      <h2 class="postbox-header">动作请求 <span class="count">${all.length}</span></h2>
      <div class="inside">${cards}</div>
    </div>
  `;
}

function render() {
  if (!state) return;
  if (!state.profiles) state.profiles = [];
  if (frontMode) {
    if (selectedProfileId && !state.profiles.some((p) => p.id === selectedProfileId)) selectedProfileId = null;
    if (!selectedProfileId) {
      const withLayout = state.profiles.find((p) => p.layouts && p.layouts.desktop);
      selectedProfileId = withLayout ? withLayout.id : (state.profiles[0] ? state.profiles[0].id : null);
    }
    renderFrontMode();
    return;
  }
  if (editorMode) {
    if (selectedProfileId && !state.profiles.some((p) => p.id === selectedProfileId)) selectedProfileId = null;
    if (!selectedProfileId) {
      const withLayout = state.profiles.find((p) => p.layouts && p.layouts.desktop);
      selectedProfileId = withLayout ? withLayout.id : (state.profiles[0] ? state.profiles[0].id : null);
    }
    renderEditorMode();
    return;
  }
  if (selectedId && !state.installed.some((p) => p.manifest.id === selectedId)) selectedId = null;
  if (selectedProfileId && !state.profiles.some((p) => p.id === selectedProfileId)) selectedProfileId = null;
  if (!selectedProfileId && state.profiles.length) selectedProfileId = state.profiles[0].id;
  renderHost();
  renderAdminBarUser();
  renderRecoveryBar();
  renderPermissionIndicator();
  renderOverview();
  renderHealth();
  renderVaultPanel();
  renderAvailable();
  renderInstalled();
  renderSideload();
  applyPluginSubtab();
  renderDetail();
  renderAudit();
  renderProfiles();
  renderBundles();
  renderProfileDetail();
  renderFrontSidebar();
  renderFront();
  renderEditor();
  renderPermissionSettings();
  renderAutomation();
  renderActions();
  renderCapabilities();
  renderPublishers();
  renderContext();
  renderSettings();
  renderUsers();
  applyTabVisibility();
  syncPanel();
}

async function refreshState() {
  const next = await api('/api/state');
  state = next;
  if (selectedId && !state.installed.some((p) => p.manifest.id === selectedId)) selectedId = null;
  render();
}

function showAuthDialog({ title, intro, items, buttons, cancelValue = 'deny' }) {
  return new Promise((resolve) => {
    const dialog = $('auth-dialog');
    if (!dialog || typeof dialog.showModal !== 'function') {
      resolve(cancelValue);
      return;
    }
    dialog.innerHTML = `
      <form method="dialog" class="auth-form">
        <h2 id="auth-dialog-title">${esc(title)}</h2>
        <p class="auth-intro">${esc(intro)}</p>
        <ul class="auth-list">${items.map((item) => `<li>${esc(item)}</li>`).join('')}</ul>
        <div class="auth-actions">
          ${buttons.map((b) => `<button class="btn ${esc(b.className || '')}" type="button" data-choice="${esc(b.value)}">${esc(b.label)}</button>`).join('')}
        </div>
      </form>
    `;
    let settled = false;
    const finish = (choice) => {
      if (settled) return;
      settled = true;
      dialog.oncancel = null;
      if (dialog.open) dialog.close();
      resolve(choice);
    };
    dialog.querySelectorAll('[data-choice]').forEach((btn) => {
      btn.addEventListener('click', () => finish(btn.dataset.choice));
    });
    dialog.oncancel = (event) => {
      event.preventDefault();
      finish(cancelValue);
    };
    dialog.showModal();
  });
}

async function grantBatch(pluginId, permissions, tier) {
  let next = state;
  for (const perm of permissions) {
    next = await api(`/api/plugins/${encodeURIComponent(pluginId)}/permissions/${encodeURIComponent(perm.id)}/grant`, {
      method: 'POST',
      body: JSON.stringify({ tier })
    });
  }
  if (next) {
    state = next;
    if (!frontMode) render();
  }
}

async function denyBatch(pluginId, permissions) {
  let next = state;
  for (const perm of permissions) {
    next = await api(`/api/plugins/${encodeURIComponent(pluginId)}/permissions/${encodeURIComponent(perm.id)}/deny`, {
      method: 'POST',
      body: '{}'
    });
  }
  if (next) {
    state = next;
    if (!frontMode) render();
  }
}

async function ensureOperationAuthorized(pluginId, actionLabel) {
  const plugin = state.installed.find((p) => p.manifest.id === pluginId);
  if (!plugin) return true;
  const m = plugin.manifest;
  const isRemote = m.runs === 'remote-entry';
  if (isRemote && state.host && state.host.networkAvailable === false) {
    showToast('当前离线：远程入口如实不可用', 4200);
    return false;
  }
  const perms = m.permissions || [];
  if (isRemote) {
    const lines = [
      remoteDataLine(m),
      `联网地址：${m.remoteEndpoint || '未声明'}`,
      ...perms.map((p) => `${PERMISSION_LABELS[p.id] || p.id} · ${p.why}`)
    ];
    const choice = await showAuthDialog({
      title: `${m.name} · ${actionLabel}`,
      intro: '远程入口没有默认档：每次操作都要你确认一次（仅这一次）。',
      items: lines,
      buttons: [
        { value: 'deny', label: '拒绝', className: 'danger-ghost' },
        { value: 'once', label: '仅这一次允许', className: '' }
      ]
    });
    if (choice !== 'once') {
      await denyBatch(pluginId, perms);
      showToast('已拒绝；插件不能主动再问', 3600);
      return false;
    }
    await grantBatch(pluginId, perms, 'once');
    return true;
  }
  const missing = perms.filter((p) => !plugin.grantedPermissions.includes(p.id));
  if (!missing.length) return true;
  const choice = await showAuthDialog({
    title: `${m.name} · ${actionLabel}`,
    intro: '这次操作需要以下权限。选择档位后生效；拒绝后插件不能主动再问。',
    items: missing.map((p) => `${PERMISSION_LABELS[p.id] || p.id} · ${p.why}`),
    buttons: [
      { value: 'deny', label: '拒绝', className: 'danger-ghost' },
      { value: 'once', label: '仅这一次', className: 'ghost' },
      { value: 'permanent', label: '永久', className: '' }
    ]
  });
  if (!choice || choice === 'deny' || choice === 'cancel') {
    await denyBatch(pluginId, missing);
    showToast('已拒绝；插件不能主动再问', 3600);
    return false;
  }
  await grantBatch(pluginId, missing, choice);
  return true;
}

async function handleAction(actionEl) {
  const action = actionEl.dataset.action;
  const id = actionEl.dataset.id;
  const perm = actionEl.dataset.perm;
  const profileId = actionEl.dataset.profileId;

  if (action === 'dev-login') {
    const dev = authInfo && authInfo.devAccount;
    const form = $('auth-form');
    if (!dev || !form) return;
    const usernameEl = $('auth-username');
    const passwordEl = $('auth-password');
    const confirmEl = $('auth-confirm');
    if (usernameEl) usernameEl.value = dev.username;
    if (passwordEl) passwordEl.value = dev.password;
    if (confirmEl) confirmEl.value = dev.password;
    actionEl.disabled = true;
    await submitAuthForm(form);
    actionEl.disabled = false;
    return;
  }

  if (action === 'tab') {
    switchTab(actionEl.dataset.tab);
    return;
  }

  if (action === 'sideload-pick') {
    const b = window.hivepost;
    if (b && typeof b.pickDirectory === 'function') {
      const chosen = await b.pickDirectory();
      if (chosen) {
        const input = $('sideload-path');
        if (input) input.value = chosen;
        await previewSideload();
      }
    } else {
      showToast('当前宿主不支持目录选择，请手动填写插件目录路径', 3200);
    }
    return;
  }

  if (action === 'sideload-preview') {
    await previewSideload();
    return;
  }

  if (action === 'sideload-install') {
    await installSideload();
    return;
  }

  if (action === 'health-refresh') {
    await refreshHealth();
    return;
  }

  if (action === 'health-repair') {
    await repairHealth();
    return;
  }

  if (action === 'capabilities-refresh') {
    await refreshCapabilities();
    return;
  }

  if (action === 'publishers-refresh') {
    await refreshPublishers();
    return;
  }

  if (action === 'registry-sync-now') {
    if (!hasCap('manage_plugins')) {
      showToast('当前会话没有 manage_plugins 权限，不能触发注册表同步', 0, 'error');
      return;
    }
    const st = registrySyncStatus || {};
    if (!st.url) {
      showToast('未配置同步地址：请用 --registry-sync-url / HIVEPOST_REGISTRY_SYNC_URL 启动宿主', 4200);
      return;
    }
    const choice = await showAuthDialog({
      title: '立即同步发布者注册表',
      intro: '将从配置的地址拉取注册表签名信封，用本地信任根的 registrySigner 活动公钥验签并检查不回滚；通过后原子替换本地注册表并热刷新生效，失败不改动信任根、不写事实。',
      items: [
        `同步地址：${st.url}`,
        `当前本地注册表摘要：${registrySnapshot && registrySnapshot.sha256 ? registrySnapshot.sha256 : '—'}`,
        '不改写插件授权、不安装插件；同步成功且内容有变化时写 registry.synced 事实'
      ],
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '拉取并验签同步', value: 'confirm', className: '' }
      ],
      cancelValue: 'cancel'
    });
    if (choice !== 'confirm') return;
    registrySyncBusy = true;
    try {
      const res = await api('/api/registry/sync', { method: 'POST', body: JSON.stringify({}) });
      await refreshPublishers();
      const outcome = res && res.outcome;
      if (outcome && outcome.changed) {
        showToast(`注册表已同步更新：${String(outcome.sha256 || '').slice(0, 12)}…（签名者 ${outcome.publisherId}，已写 registry.synced 事实）`, 4200);
      } else {
        showToast('注册表已是最新：签名信封校验通过，无需写入', 3600);
      }
    } catch (err) {
      await refreshPublishers().catch(() => {});
      showToast(err.message || String(err), 0, 'error');
    } finally {
      registrySyncBusy = false;
      if (state) renderPublishers();
    }
    return;
  }

  if (action === 'registry-adopt-anchor') {
    if (!hasCap('manage_plugins')) {
      showToast('当前会话没有 manage_plugins 权限，不能执行受控换锚', 0, 'error');
      return;
    }
    const st = registrySyncStatus || {};
    if (!st.url) {
      showToast('未配置同步地址：请用 --registry-sync-url / HIVEPOST_REGISTRY_SYNC_URL 启动宿主', 4200);
      return;
    }
    const pubEl = $('anchor-publisher');
    const fpEl = $('anchor-fingerprint');
    const fpConfirmEl = $('anchor-fingerprint-confirm');
    const reasonEl = $('anchor-reason');
    const publisherId = pubEl ? pubEl.value.trim() : '';
    const keyFingerprint = normalizeFingerprintInput(fpEl ? fpEl.value : '');
    const confirmFingerprint = normalizeFingerprintInput(fpConfirmEl ? fpConfirmEl.value : '');
    const reason = reasonEl ? reasonEl.value.trim() : '';
    if (!publisherId) {
      showToast('请输入新锚发布者 id', 3200);
      return;
    }
    if (!/^[0-9a-f]{64}$/.test(keyFingerprint)) {
      showToast('新锚公钥指纹必须是 64 位小写十六进制（可 8 位分组输入）', 3600);
      return;
    }
    if (!/^[0-9a-f]{64}$/.test(confirmFingerprint)) {
      showToast('请再次输入完整的新锚公钥指纹以核对', 3600);
      return;
    }
    if (confirmFingerprint !== keyFingerprint) {
      showToast('两次输入的新锚公钥指纹不一致，已取消换锚', 3800);
      return;
    }
    if (!reason) {
      showToast('请填写换锚原因（将写入 registry.anchor.adopted 事实）', 3600);
      return;
    }
    const snapNow = registrySnapshot || {};
    const currentSigner = snapNow.registry && snapNow.registry.registrySigner ? String(snapNow.registry.registrySigner) : '—';
    const currentSignerRec = snapNow.registry && snapNow.registry.publishers ? snapNow.registry.publishers[currentSigner] : null;
    const oldFingerprint = currentSignerRec && Array.isArray(currentSignerRec.keys)
      ? String((currentSignerRec.keys.find((key) => key.status === 'active') || {}).fingerprint || '')
      : '';
    const choice = await showAuthDialog({
      title: '受控换锚（信任重置）',
      intro: '将拉取配置地址的签名信封，按你人工确认的新锚发布者与公钥指纹验签；通过后原子替换本地注册表（信任根）并写 registry.anchor.adopted 事实。换锚不可自动撤回，之后可用同一流程再次换锚。',
      items: [
        `同步地址：${st.url}`,
        `当前 registrySigner：${currentSigner} · 当前注册表摘要：${snapNow.sha256 || '—'}`,
        `旧锚公钥指纹：${formatFingerprintGroups(oldFingerprint) || '—'}`,
        `新锚公钥指纹：${formatFingerprintGroups(keyFingerprint)}`,
        `旧 → 新：${formatFingerprintGroups(oldFingerprint) || '—'} → ${formatFingerprintGroups(keyFingerprint)}`,
        `新锚发布者：${publisherId}`,
        `换锚原因：${reason}（两次指纹输入一致）`,
        '不改写插件文件、授权与数据；链式密钥轮换无需换锚，直接同步即可'
      ],
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '确认换锚并替换信任根', value: 'confirm', className: '' }
      ],
      cancelValue: 'cancel'
    });
    if (choice !== 'confirm') return;
    registryAnchorBusy = true;
    try {
      const res = await api('/api/registry/anchor', { method: 'POST', body: JSON.stringify({ publisherId, keyFingerprint, reason }) });
      await refreshPublishers();
      const outcome = res && res.outcome;
      showToast(`已完成受控换锚：新锚 ${outcome ? outcome.publisherId : publisherId} / ${String(outcome ? outcome.keyFingerprint : keyFingerprint).slice(0, 16)}…（已写 registry.anchor.adopted 事实）`, 4600);
    } catch (err) {
      await refreshPublishers().catch(() => {});
      showToast(err.message || String(err), 0, 'error');
    } finally {
      registryAnchorBusy = false;
      if (state) renderPublishers();
    }
    return;
  }

  if (action === 'review-submit') {
    if (!hasCap('manage_plugins')) {
      showToast('当前会话没有 manage_plugins 权限，不能提交审核', 0, 'error');
      return;
    }
    const pathInput = $('review-path');
    const noteInput = $('review-note');
    const path = pathInput ? pathInput.value.trim() : '';
    const note = noteInput ? noteInput.value.trim() : '';
    if (!path) {
      showToast('请输入插件包目录路径', 2600);
      return;
    }
    reviewBusy = true;
    try {
      const res = await api('/api/reviews', { method: 'POST', body: JSON.stringify({ path, note: note || undefined }) });
      await refreshPublishers();
      const sub = res && res.submission;
      if (sub && sub.eligible) {
        showToast(`已提交 ${sub.submissionId}（${sub.pluginId} v${sub.version}）：预检无阻断项，待审核`, 3800);
      } else if (sub) {
        showToast(`已提交 ${sub.submissionId}：预检有 ${sub.checks && sub.checks.fail != null ? sub.checks.fail : '?'} 项阻断项，不能通过；可拒绝后修正重提`, 4800);
      }
      if (pathInput) pathInput.value = '';
      if (noteInput) noteInput.value = '';
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    } finally {
      reviewBusy = false;
    }
    return;
  }

  if (action === 'review-approve') {
    const target = reviewSubmissions.find((item) => item.submissionId === id);
    if (!target) {
      showToast('审核提交不存在或列表已过期，请刷新后重试', 0, 'error');
      return;
    }
    if (!target.eligible) {
      showToast('预检有阻断项，不能通过审核', 0, 'error');
      return;
    }
    const checks = target.checks || {};
    const failures = Array.isArray(checks.failures) ? checks.failures : [];
    const choice = await showAuthDialog({
      title: '通过审核并写入注册表',
      intro: '通过后会把一条「已审核」评测记录写入发布者注册表 evaluations[]（绑定产物哈希，不改写安装接受结论）；该决定写入事实日志且不可撤回。',
      items: [
        `提交：${target.submissionId} · 插件 ${target.pluginName}（${target.pluginId}）v${target.version}`,
        `产物 SHA-256：${target.artifactSha256}`,
        `目录：${target.path}`,
        `预检：通过 ${checks.pass != null ? checks.pass : '?'} · 阻断 ${checks.fail != null ? checks.fail : 0} · 警告 ${checks.warn != null ? checks.warn : 0} · 人工 ${checks.manual != null ? checks.manual : 0} · 待办 ${checks.pending != null ? checks.pending : 0} · 风险 ${checks.risk || '—'}`,
        `提交说明：${target.note || '（无）'}`,
        ...failures.map((failure) => `阻断项 ${failure.rule}：${failure.message}`)
      ],
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '通过并写入评测记录', value: 'confirm', className: '' }
      ],
      cancelValue: 'cancel'
    });
    if (choice !== 'confirm') return;
    reviewBusy = true;
    try {
      const res = await api(`/api/reviews/${encodeURIComponent(id)}/approve`, { method: 'POST', body: JSON.stringify({ note: '审核台通过' }) });
      await refreshPublishers();
      const sub = res && res.submission;
      showToast(`已通过 ${id}：${sub && sub.evaluationRecorded ? '评测记录已写入注册表（已审核）' : '未配置注册表，仅记录本机事实'}`, 4200);
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    } finally {
      reviewBusy = false;
    }
    return;
  }

  if (action === 'review-reject') {
    const target = reviewSubmissions.find((item) => item.submissionId === id);
    if (!target) {
      showToast('审核提交不存在或列表已过期，请刷新后重试', 0, 'error');
      return;
    }
    const choice = await showAuthDialog({
      title: '拒绝审核提交',
      intro: '拒绝后该提交不可再通过或重新决定；提交方修改包后会产生新的产物哈希，可重新提交。',
      items: [
        `提交：${target.submissionId} · ${target.pluginName}（${target.pluginId}）v${target.version}`,
        `产物 SHA-256：${target.artifactSha256}`,
        `预检：阻断 ${target.checks && target.checks.fail != null ? target.checks.fail : 0} 项${target.checks && target.checks.failures && target.checks.failures.length ? '（' + target.checks.failures.map((f) => f.rule).join('、') + '）' : ''}`
      ],
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '拒绝该提交', value: 'reject', className: 'danger-ghost' }
      ],
      cancelValue: 'cancel'
    });
    if (choice !== 'reject') return;
    reviewBusy = true;
    try {
      await api(`/api/reviews/${encodeURIComponent(id)}/reject`, { method: 'POST', body: JSON.stringify({ note: '审核台拒绝' }) });
      await refreshPublishers();
      showToast(`已拒绝 ${id}`, 3200);
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    } finally {
      reviewBusy = false;
    }
    return;
  }

  if (action === 'capability-invoke') {
    const pluginId = actionEl.dataset.plugin;
    const targetActionId = actionEl.dataset.actionId;
    const key = `${pluginId}/${targetActionId}`;
    const inputEl = Array.from(document.querySelectorAll('[data-capability-input]')).find((el) => el.dataset.capabilityInput === key);
    let input = {};
    if (inputEl && inputEl.value.trim()) {
      try {
        input = JSON.parse(inputEl.value);
      } catch (err) {
        showToast(`输入不是合法 JSON：${err.message}`, 0, 'error');
        return;
      }
    }
    if (!hasCap('run_plugins')) {
      showToast('当前会话没有运行插件权限，不能提交能力调用', 0, 'error');
      return;
    }
    capabilityBusy = true;
    try {
      const res = await api('/api/capabilities/request', {
        method: 'POST',
        body: JSON.stringify({ pluginId, actionId: targetActionId, input, source: 'user', client: 'console', reason: '控制台试运行' })
      });
      await refreshCapabilities();
      const inv = res && res.invocation;
      showToast(`已登记能力调用 ${inv ? inv.invocationId : ''}：需在下方批准后才会执行`, 3600);
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    } finally {
      capabilityBusy = false;
    }
    return;
  }

  if (action === 'capability-approve') {
    const target = capabilityInvocations.find((item) => item.invocationId === id);
    if (!target) {
      showToast('能力调用不存在或列表已过期，请刷新后重试', 0, 'error');
      return;
    }
    const detail = capabilityDetails[id] || {};
    const inputText = detail.input !== undefined ? JSON.stringify(detail.input) : '（输入预览不可用：需 manage_plugins 权限或已清理）';
    const choice = await showAuthDialog({
      title: '确认能力调用',
      intro: '外部 Agent / 控制台的每次能力调用都需要宿主用户单独确认；批准后才会由宿主执行插件动作，事实只记录输入 / 输出摘要与字节数。',
      items: [
        `动作：${target.title}（${target.pluginId} / ${target.actionId}）`,
        `副作用：${CAPABILITY_SIDE_EFFECT_LABELS[target.sideEffect] || target.sideEffect}${target.permission ? ` · 权限 ${PERMISSION_LABELS[target.permission] || target.permission}` : ''}`,
        `调用者：${target.caller ? `${target.caller.client} · ${target.caller.userId} · 来源 ${target.caller.source}` : '未知'}`,
        `调用说明：${target.reason || '（未填写）'}`,
        `输入：${inputText.slice(0, 300)}${inputText.length > 300 ? '…' : ''}`,
        `请求 ${target.invocationId} · 到期 ${automationTime(target.expiresAtMs)}`
      ],
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '拒绝', value: 'deny', className: 'danger-ghost' },
        { label: '批准这一次', value: 'approve', className: '' }
      ],
      cancelValue: 'cancel'
    });
    if (choice === 'cancel') return;
    capabilityBusy = true;
    try {
      if (choice === 'deny') {
        await api(`/api/capabilities/invocations/${encodeURIComponent(id)}/deny`, { method: 'POST', body: JSON.stringify({ note: '控制台拒绝' }) });
        await refreshCapabilities();
        showToast('已拒绝该能力调用');
      } else {
        await api(`/api/capabilities/invocations/${encodeURIComponent(id)}/approve`, { method: 'POST', body: JSON.stringify({ note: '控制台确认' }) });
        await refreshCapabilities();
        showToast('已批准这一次能力调用（仍需执行）');
      }
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    } finally {
      capabilityBusy = false;
    }
    return;
  }

  if (action === 'capability-deny') {
    const target = capabilityInvocations.find((item) => item.invocationId === id);
    if (!target) {
      showToast('能力调用不存在或列表已过期，请刷新后重试', 0, 'error');
      return;
    }
    const choice = await showAuthDialog({
      title: '拒绝能力调用',
      intro: '拒绝后该调用作废并清理本地输入载荷；插件与其它功能不受影响。',
      items: [`动作：${target.title}（${target.pluginId} / ${target.actionId}）`, `调用者：${target.caller ? `${target.caller.client} · ${target.caller.userId}` : '未知'}`, `请求：${target.invocationId}`],
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '拒绝该调用', value: 'deny', className: 'danger-ghost' }
      ],
      cancelValue: 'cancel'
    });
    if (choice !== 'deny') return;
    capabilityBusy = true;
    try {
      await api(`/api/capabilities/invocations/${encodeURIComponent(id)}/deny`, { method: 'POST', body: JSON.stringify({ note: '控制台拒绝' }) });
      await refreshCapabilities();
      showToast('已拒绝该能力调用');
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    } finally {
      capabilityBusy = false;
    }
    return;
  }

  if (action === 'capability-execute') {
    const target = capabilityInvocations.find((item) => item.invocationId === id);
    if (!target) {
      showToast('能力调用不存在或列表已过期，请刷新后重试', 0, 'error');
      return;
    }
    const choice = await showAuthDialog({
      title: '执行能力动作',
      intro: '宿主将调用插件 JS 应用执行该动作；输出保存到本地结果文件，事实只记录输出摘要与字节数。',
      items: [
        `动作：${target.title}（${target.pluginId} / ${target.actionId}）`,
        `副作用：${CAPABILITY_SIDE_EFFECT_LABELS[target.sideEffect] || target.sideEffect}`,
        `调用者：${target.caller ? `${target.caller.client} · ${target.caller.userId} · 来源 ${target.caller.source}` : '未知'}`,
        `请求：${target.invocationId}`
      ],
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '执行并返回结果', value: 'confirm', className: '' }
      ],
      cancelValue: 'cancel'
    });
    if (choice !== 'confirm') return;
    capabilityBusy = true;
    try {
      const res = await api(`/api/capabilities/invocations/${encodeURIComponent(id)}/execute`, { method: 'POST', body: JSON.stringify({}) });
      await refreshCapabilities();
      const bytes = res && res.outputBytes != null ? res.outputBytes : '?';
      showToast(`已执行 ${target.actionId}：输出已返回并保存摘要（${bytes} 字节）`, 4200);
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    } finally {
      capabilityBusy = false;
    }
    return;
  }

  if (action === 'select-profile') {
    selectedProfileId = id;
    render();
    return;
  }

  if (action === 'apply-bundle') {
    const sourceId = actionEl.dataset.source;
    const next = await api(`/api/bundles/${encodeURIComponent(sourceId)}/apply`, { method: 'POST' });
    state = next;
    if (!state.profiles) state.profiles = [];
    const applied = (state.bundles || []).find((b) => b.sourceId === sourceId && b.manifest);
    if (applied) selectedProfileId = applied.manifest.profile.id;
    activeTab = 'profiles';
    if (location.hash !== '#profiles') history.replaceState(null, '', '#profiles');
    render();
    let message = '已应用产品包';
    if (applied) {
      const m = applied.manifest;
      const profile = (state.profiles || []).find((p) => p.id === m.profile.id);
      const layoutCommitted = profile && profile.layouts && profile.layouts.desktop;
      const hasComponents = (state.host && state.host.components || []).length > 0;
      let layoutText = '';
      if (applied.hasLayout) {
        layoutText = layoutCommitted
          ? '，已提交 desktop 布局'
          : (hasComponents ? '，布局未提交' : '，当前宿主无前台渲染组件，未提交布局');
      }
      message = `已应用产品包「${m.name}」→ 产品组合（Profile）${m.profile.id}${layoutText}`;
    }
    showToast(message, 3600);
    return;
  }

  if (action === 'open-front-mode') {
    const profileId = actionEl.dataset.profileId
      || selectedProfileId
      || (((state.profiles || []).find((p) => p.layouts && p.layouts.desktop)) || {}).id
      || '';
    // 前台入口改为独立产品壳（ADR 0060）；控制台里的「前台」页签保留作管理预览。
    const url = `/product${profileId ? `?profile=${encodeURIComponent(profileId)}` : ''}`;
    if (window.hivepost && typeof window.hivepost.openFront === 'function') {
      await window.hivepost.openFront(profileId);
      showToast('已在新窗口打开产品前台');
    } else {
      window.open(url, '_blank', 'noopener');
    }
    return;
  }

  if (action === 'open-editor-mode') {
    const profileId = actionEl.dataset.profileId
      || selectedProfileId
      || (((state.profiles || []).find((p) => p.layouts && p.layouts.desktop)) || {}).id
      || '';
    const url = `${location.pathname}?mode=editor${profileId ? `&profile=${encodeURIComponent(profileId)}` : ''}`;
    if (window.hivepost && typeof window.hivepost.openEditor === 'function') {
      await window.hivepost.openEditor(profileId);
      showToast('已在新窗口打开宿主编辑器');
    } else {
      window.open(url, '_blank', 'noopener');
    }
    return;
  }

  if (action === 'editor-goto-plugins') {
    if (editorMode) {
      window.location.href = `${location.pathname}#plugins`;
    } else {
      switchTab('plugins');
    }
    return;
  }

  if (action === 'editor-goto-profiles') {
    if (editorMode) {
      window.location.href = `${location.pathname}#profiles`;
    } else {
      switchTab('profiles');
    }
    return;
  }

  if (action === 'editor-save') {
    const root = currentEditorRoot();
    const prof = currentEditorProfile();
    if (!root || !prof) return;
    if (!editorDraft || editorDraftFor !== prof.id) {
      showToast('还没有可保存的布局草稿：先在左侧布局器面板发送草稿');
      return;
    }
    if (!hasCap('manage_profiles')) {
      showToast('当前账号没有 manage_profiles 能力', 0, 'warning');
      return;
    }
    editorSaving = true;
    syncEditorWorkspace(root, prof);
    const layoutToSave = editorDraft;
    try {
      const next = await api(`/api/profiles/${encodeURIComponent(prof.id)}/layout`, {
        method: 'POST',
        body: JSON.stringify({ layout: layoutToSave })
      });
      state = next;
      if (!state.profiles) state.profiles = [];
      editorSaving = false;
      editorDraft = null;
      editorDraftFor = null;
      editorValidation = { status: 'saved', error: '' };
      render();
      const frame = document.querySelector('#editor-page [data-editor="frame"], #editor-mode [data-editor="frame"]');
      if (frame && frame.contentWindow) {
        frame.contentWindow.postMessage({ type: 'tl-editor-status', saved: true, valid: true }, '*');
      }
      const savedProf = (state.profiles || []).find((p) => p.id === prof.id) || prof;
      const view = savedProf.layouts && savedProf.layouts.desktop;
      showToast(
        `已保存布局「${layoutToSave.name || layoutToSave.id}」到组合 ${prof.id}${view ? ` · sha256 ${view.sha256.slice(0, 12)}…` : ''}`,
        3600
      );
    } catch (err) {
      editorSaving = false;
      editorValidation = { status: 'invalid', error: err.message || String(err) };
      const currentRoot = currentEditorRoot();
      const profNow = currentEditorProfile();
      if (currentRoot && profNow) syncEditorWorkspace(currentRoot, profNow);
      showToast(`保存布局失败：${err.message || err}`, 0, 'error');
    }
    return;
  }

  if (action === 'profile-run-app' || action === 'profile-run-engine') {
    const isApp = action === 'profile-run-app';
    if (!(await ensureOperationAuthorized(id, isApp ? '按组合运行应用插件' : '按组合运行引擎'))) return;
    const url = isApp
      ? `/api/profiles/${encodeURIComponent(profileId)}/plugins/${encodeURIComponent(id)}/app/run`
      : `/api/profiles/${encodeURIComponent(profileId)}/plugins/${encodeURIComponent(id)}/engine/run`;
    const body = isApp
      ? { input: 'HivePost 便签：按组合配置运行。' }
      : { label: 'combo.txt', input: 'HivePost 组合配置校验' };
    const res = await api(url, { method: 'POST', body: JSON.stringify(body) });
    state = res.state;
    profileRunResults[profileId] = {
      pluginId: id,
      kind: isApp ? 'app' : 'engine',
      result: res.result
    };
    selectedProfileId = profileId;
    render();
    const tag = isApp && res.result.output ? ` · tag=${res.result.output.tag || ''}` : '';
    showToast(`已按组合运行 ${id}${tag}`);
    return;
  }

  if (action === 'toggle-patch') {
    const disable = actionEl.dataset.disable === 'true';
    const rows = { [id]: { disabled: disable } };
    const label = `${disable ? '补丁停用' : '补丁恢复'} · ${id}`;
    const next = await api(`/api/profiles/${encodeURIComponent(profileId)}/patches`, {
      method: 'POST',
      body: JSON.stringify({ label, rows })
    });
    state = next;
    selectedProfileId = profileId;
    render();
    showToast(disable ? `已加补丁：停用 ${id}` : `已加补丁：恢复 ${id}`);
    return;
  }

  if (action === 'profile-add-plugin' || action === 'profile-remove-plugin') {
    const verb = action === 'profile-add-plugin' ? 'add' : 'remove';
    const next = await api(`/api/profiles/${encodeURIComponent(profileId)}/plugins/${encodeURIComponent(id)}/${verb}`, { method: 'POST' });
    state = next;
    selectedProfileId = profileId;
    render();
    showToast(action === 'profile-add-plugin' ? '已加入组合' : '已移出组合');
    return;
  }

  if (action === 'install') {
    const sourceId = actionEl.dataset.source;
    const next = await api('/api/plugins/install', {
      method: 'POST',
      body: JSON.stringify({ sourceId })
    });
    state = next;
    const added = state.installed.find((p) => p.source === sourceId);
    if (added) selectedId = added.manifest.id;
    panelOpenFor = null;
    $('plugin-frame').srcdoc = '';
    render();
    showToast(added ? `已安装 ${added.manifest.name}，请逐条授予权限` : '已安装插件');
    return;
  }

  if (action === 'uninstall') {
    const plugin = state.installed.find((p) => p.manifest.id === id);
    if (!plugin) return;
    const m = plugin.manifest;
    const keeps = (m.keeps || []).join('、') || '无';
    const choice = await showAuthDialog({
      title: `卸载 ${m.name}`,
      intro: '卸载是通用插件生命周期：会停用插件、撤销已授予权限、从所有产品组合移出，并删除数据目录里的插件副本。插件业务数据目录按 keeps 保留（数据归用户），之后可在「可用插件包」普通重新安装。',
      items: [
        `插件：${m.id} · v${m.version}`,
        `卸载保留数据（keeps）：${keeps}`,
        `插件数据目录：${plugin.dataDir || '不落本机（remote-owner）'}`
      ],
      buttons: [
        { value: 'cancel', label: '取消', className: 'ghost' },
        { value: 'uninstall', label: '卸载插件', className: 'danger-ghost' }
      ]
    });
    if (choice !== 'uninstall') return;
    const next = await api(`/api/plugins/${encodeURIComponent(id)}/uninstall`, { method: 'POST', body: '{}' });
    state = next;
    if (selectedId === id) selectedId = null;
    if (panelOpenFor === id) {
      panelOpenFor = null;
      const frame = $('plugin-frame');
      if (frame) frame.srcdoc = '';
    }
    if (editorProviderId === id) editorProviderId = null;
    render();
    showToast(`已卸载 ${m.name}；插件数据目录按 keeps 保留，可在「可用插件包」重新安装`, 3600);
    return;
  }

  if (action === 'select') {
    if (selectedId !== id) {
      selectedId = id;
      panelOpenFor = null;
      $('plugin-frame').srcdoc = '';
    }
    render();
    return;
  }

  if (action === 'permission-view') {
    permissionView = actionEl.dataset.view === 'by-scope' ? 'by-scope' : 'by-app';
    render();
    return;
  }

  if (action === 'dismiss-notice') {
    for (const area of [$('wp-notices'), $('front-mode-notices')]) {
      if (area) {
        area.hidden = true;
        area.innerHTML = '';
      }
    }
    return;
  }

  if (action === 'logout') {
    try {
      await api('/api/auth/logout', { method: 'POST', body: '{}' });
    } catch (_) {
      // 即使会话已失效也回到登录页。
    }
    authInfo = { authRequired: true, setupRequired: false, authenticated: false, devAccount: authInfo && authInfo.devAccount };
    state = null;
    renderAuthScreen();
    return;
  }

  if (action === 'plugin-subtab') {
    pluginSubtab = actionEl.dataset.subtab === 'available' ? 'available' : 'installed';
    render();
    return;
  }

  if (action === 'plugin-filter') {
    pluginStatusFilter = actionEl.dataset.filter || 'all';
    renderInstalled();
    return;
  }

  if (action === 'plugin-bulk-apply') {
    const select = $('plugin-bulk-action');
    const bulk = select ? select.value : '';
    const ids = [...document.querySelectorAll('.plugin-check:checked')].map((el) => el.dataset.pluginId);
    if (!bulk) {
      showToast('先选择批量操作');
      return;
    }
    if (!ids.length) {
      showToast('没有选中插件');
      return;
    }
    let next = state;
    let failed = 0;
    for (const pid of ids) {
      try {
        next = await api(`/api/plugins/${encodeURIComponent(pid)}/${bulk === 'enable' ? 'enable' : 'disable'}`, {
          method: 'POST',
          body: '{}'
        });
      } catch (_) {
        failed += 1;
      }
    }
    state = next;
    render();
    if (failed) showToast(`批量操作完成，${failed} 个失败`, 0, 'error');
    else showToast(`已批量${bulk === 'enable' ? '启用' : '停用'} ${ids.length} 个插件`, 2800, 'success');
    return;
  }

  if (action === 'select-permission-app') {
    selectedPermissionAppId = id;
    render();
    return;
  }

  if (action === 'select-permission-scope') {
    selectedPermissionScope = id;
    render();
    return;
  }

  if (action === 'grant' || action === 'revoke') {
    const next = await api(`/api/plugins/${encodeURIComponent(id)}/permissions/${encodeURIComponent(perm)}/${action}`, {
      method: 'POST',
      body: '{}'
    });
    state = next;
    render();
    showToast(action === 'grant'
      ? `已授予 ${PERMISSION_LABELS[perm] || perm}`
      : `已撤销 ${PERMISSION_LABELS[perm] || perm}（依赖它的功能已降级，插件保持启用状态）`);
    return;
  }

  if (action === 'grant-tier') {
    const tier = actionEl.dataset.tier;
    const next = await api(`/api/plugins/${encodeURIComponent(id)}/permissions/${encodeURIComponent(perm)}/grant`, {
      method: 'POST',
      body: JSON.stringify({ tier })
    });
    state = next;
    render();
    showToast(`已授予 ${PERMISSION_LABELS[perm] || perm}（${TIER_LABELS[tier] || tier}）`);
    return;
  }

  if (action === 'deny') {
    const next = await api(`/api/plugins/${encodeURIComponent(id)}/permissions/${encodeURIComponent(perm)}/deny`, {
      method: 'POST',
      body: '{}'
    });
    state = next;
    render();
    showToast(`已拒绝 ${PERMISSION_LABELS[perm] || perm}；插件不能主动再问`);
    return;
  }

  if (action === 'job-grant') {
    const jobId = actionEl.dataset.job;
    const card = actionEl.closest('.job-card');
    const ttlEl = card ? card.querySelector('.job-ttl') : null;
    const runsEl = card ? card.querySelector('.job-runs') : null;
    const ttlMs = Number(ttlEl ? ttlEl.value : 86400000);
    const maxRuns = Number(runsEl ? runsEl.value : 10);
    if (!jobId || !Number.isFinite(ttlMs) || !Number.isFinite(maxRuns) || maxRuns < 1 || maxRuns > 100 || Math.floor(maxRuns) !== maxRuns) {
      showToast('授权参数非法：次数需为 1–100 的整数', 0, 'error');
      return;
    }
    const res = await api(`/api/jobs/${encodeURIComponent(id)}/${encodeURIComponent(jobId)}/grant`, {
      method: 'POST',
      body: JSON.stringify({ ttlMs, maxRuns })
    });
    await applyAutomationResult(res);
    showToast('已授予逐任务、有时限授权');
    return;
  }

  if (action === 'job-pause' || action === 'job-resume') {
    const jobId = actionEl.dataset.job;
    if (!jobId) return;
    const res = await api(`/api/jobs/${encodeURIComponent(id)}/${encodeURIComponent(jobId)}/${action === 'job-pause' ? 'pause' : 'resume'}`, {
      method: 'POST',
      body: '{}'
    });
    await applyAutomationResult(res);
    showToast(action === 'job-pause' ? '任务已暂停：后续启动被拒，进行中运行记为失败' : '任务已恢复');
    return;
  }

  if (action === 'job-revoke') {
    const jobId = actionEl.dataset.job;
    const job = jobList.find((item) => item.pluginId === id && item.jobId === jobId);
    const choice = await showAuthDialog({
      title: '撤销后台任务授权',
      intro: '撤销后该任务不能启动，进行中的运行会被记为 authorization-revoked；重新运行需要再次授权。',
      items: [
        `任务：${job ? job.title : jobId}`,
        `插件：${id} · 任务 ${jobId}`,
        '权限与运行记录仍保留在事实日志中，不会删除历史事实。'
      ],
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '撤销授权', value: 'revoke', className: 'danger-ghost' }
      ],
      cancelValue: 'cancel'
    });
    if (choice !== 'revoke') return;
    const res = await api(`/api/jobs/${encodeURIComponent(id)}/${encodeURIComponent(jobId)}/revoke`, {
      method: 'POST',
      body: JSON.stringify({ reason: '用户撤销' })
    });
    await applyAutomationResult(res);
    showToast('任务授权已撤销');
    return;
  }

  if (action === 'actions-freeze') {
    try {
      await api('/api/actions/freeze', {
        method: 'POST',
        body: JSON.stringify({ reason: '控制台急停' })
      });
      await refreshActionsData();
      render();
      showToast('已急停：闸门冻结，待确认/已批准动作已作废', 3600, 'warning');
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    }
    return;
  }

  if (action === 'actions-resume') {
    const choice = await showAuthDialog({
      title: '恢复动作闸',
      intro: '恢复后闸门重新接收新的动作请求；急停期间已作废的动作不会复活。',
      items: [
        '当前状态：已冻结',
        '恢复、批准/拒绝动作与登记执行回执都需要 manage_plugins。'
      ],
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '恢复闸门', value: 'resume', className: '' }
      ],
      cancelValue: 'cancel'
    });
    if (choice !== 'resume') return;
    try {
      await api('/api/actions/resume', { method: 'POST', body: '{}' });
      await refreshActionsData();
      render();
      showToast('已恢复闸门：旧动作不复活，新请求可重新提交');
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    }
    return;
  }

  if (action === 'action-confirm-open') {
    const target = actionList.find((item) => item.actionId === id);
    if (!target) {
      showToast('动作不存在或列表已过期，请刷新后重试', 0, 'error');
      return;
    }
    const choice = await showAuthDialog({
      title: '确认动作',
      intro: '每次动作都需要用户单独确认；批准只对这一次且绑定有效期，过期作废。动作闸不执行动作，执行由宿主完成并回填回执。',
      items: [
        `意图：${target.intent}`,
        `动作类型：${PERMISSION_LABELS[target.kind] || target.kind}（${target.kind}）· 插件 ${target.pluginId}`,
        `目标：${target.target}`,
        `可读后果：${target.consequence}`,
        `来源：${target.sourceUntrusted ? '不可信输入（模型/插件/网页）' : '用户'} · 档位 ${target.tier === 'once' ? '仅这一次（执行成功后消耗）' : '永久档'}`,
        `Actor 链：${((target.actor && target.actor.delegationChain) || []).join(' → ')}`,
        `请求：${target.actionId} · 到期 ${automationTime(target.expiresAtMs)}`
      ],
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '拒绝', value: 'deny', className: 'danger-ghost' },
        { label: '批准这一次', value: 'approve', className: '' }
      ],
      cancelValue: 'cancel'
    });
    if (choice === 'deny') {
      try {
        await api(`/api/actions/${encodeURIComponent(id)}/deny`, {
          method: 'POST',
          body: JSON.stringify({ note: '控制台拒绝' })
        });
        await refreshActionsData();
        render();
        showToast('已拒绝该动作');
      } catch (err) {
        showToast(err.message || String(err), 0, 'error');
      }
      return;
    }
    if (choice === 'approve') {
      try {
        await api(`/api/actions/${encodeURIComponent(id)}/approve`, {
          method: 'POST',
          body: JSON.stringify({ note: '控制台确认' })
        });
        await refreshActionsData();
        render();
        showToast('已批准这一次（单次、绑定有效期）');
      } catch (err) {
        showToast(err.message || String(err), 0, 'error');
      }
    }
    return;
  }

  if (action === 'action-execute-open') {
    const target = actionList.find((item) => item.actionId === id);
    if (!target) {
      showToast('动作不存在或列表已过期，请刷新后重试', 0, 'error');
      return;
    }
    const choice = await showAuthDialog({
      title: '用参考执行器执行动作',
      intro: '宿主参考执行器只处理已批准的 write-local-file 动作：执行前校验托管载荷摘要，真实写入 host-outbox/{pluginId}/…，成功后落 action.executed 回执（路径/字节数/摘要，不含正文）并销毁待执行载荷；其它动作类型仍只登记回执。',
      items: [
        `动作：${target.actionId} · 插件 ${target.pluginId}`,
        `意图：${target.intent}`,
        `目标：${target.target}`,
        `载荷字节数：${target.payloadBytes != null ? target.payloadBytes : '未托管'}`,
        `载荷摘要：${target.payloadSha256 || '—'}`,
        `可读后果：${target.consequence}`
      ],
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '用参考执行器执行', value: 'execute', className: '' }
      ],
      cancelValue: 'cancel'
    });
    if (choice !== 'execute') return;
    try {
      const res = await api(`/api/actions/${encodeURIComponent(id)}/execute`, {
        method: 'POST',
        body: '{}'
      });
      await refreshActionsData();
      render();
      const action = res && res.action;
      const receipt = action && action.receipt;
      showToast(
        receipt
          ? `参考执行器已写入 ${receipt.path}（${receipt.bytes} 字节 · 摘要 ${String(receipt.sha256 || '').slice(0, 16)}…）；载荷已销毁`
          : '参考执行器已执行',
        4800,
        'success'
      );
    } catch (err) {
      await refreshActionsData();
      render();
      showToast(err.message || String(err), 0, 'error');
    }
    return;
  }

  if (action === 'action-complete-open') {
    const target = actionList.find((item) => item.actionId === id);
    if (!target) {
      showToast('动作不存在或列表已过期，请刷新后重试', 0, 'error');
      return;
    }
    const choice = await showAuthDialog({
      title: '登记动作执行结果',
      intro: '动作闸不执行任何动作；此处只登记宿主执行回执（action.executed / action.failed），不实际改动外部系统。',
      items: [
        `动作：${target.actionId} · 插件 ${target.pluginId}`,
        `意图：${target.intent}`,
        `目标：${target.target}`,
        `可读后果：${target.consequence}`
      ],
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '登记失败', value: 'fail', className: 'danger-ghost' },
        { label: '登记成功', value: 'success', className: '' }
      ],
      cancelValue: 'cancel'
    });
    if (choice === 'success' || choice === 'fail') {
      const success = choice === 'success';
      try {
        await api(`/api/actions/${encodeURIComponent(id)}/complete`, {
          method: 'POST',
          body: JSON.stringify(success ? { success: true } : { success: false, errorCode: 'host-reported-failure' })
        });
        await refreshActionsData();
        render();
        showToast(success ? '已登记执行成功（仅回执事实，未执行副作用）' : '已登记执行失败（仅回执事实）');
      } catch (err) {
        showToast(err.message || String(err), 0, 'error');
      }
    }
    return;
  }

  if (action === 'action-reverse-open') {
    const target = actionList.find((item) => item.actionId === id);
    if (!target) {
      showToast('动作不存在或列表已过期，请刷新后重试', 0, 'error');
      return;
    }
    const choice = await showAuthDialog({
      title: '登记回滚',
      intro: '内核只记事实，不自动回滚外部副作用；请确认宿主已完成补偿后再登记。',
      items: [
        `动作：${target.actionId} · 插件 ${target.pluginId}`,
        `意图：${target.intent}`,
        `目标：${target.target}`
      ],
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '登记回滚', value: 'reverse', className: 'danger-ghost' }
      ],
      cancelValue: 'cancel'
    });
    if (choice !== 'reverse') return;
    try {
      await api(`/api/actions/${encodeURIComponent(id)}/reverse`, {
        method: 'POST',
        body: JSON.stringify({ reason: '控制台登记回滚' })
      });
      await refreshActionsData();
      render();
      showToast('已登记回滚（内核只记事实，不自动回滚外部副作用）');
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    }
    return;
  }

  if (action === 'context-unlock') {
    const input = $('context-password-input');
    const password = input ? input.value : '';
    if (!password) {
      showToast('请输入保险柜口令', 0, 'error');
      return;
    }
    try {
      const res = await api('/api/context/list', {
        method: 'POST',
        body: JSON.stringify({ password })
      });
      contextSecret = password;
      if (input) input.value = '';
      contextRecords = Array.isArray(res.records) ? res.records : [];
      contextOpenRecordId = null;
      contextOpenContent = null;
      try { await refreshContextGrants(); } catch (_) { /* 读授权刷新失败不影响已加载的记忆列表 */ }
      render();
      showToast(`已解锁并加载 ${contextRecords.length} 条记忆（口令仅保留在本页内存）`);
    } catch (err) {
      if (input) input.value = '';
      showToast(err.message || String(err), 0, 'error');
    }
    return;
  }

  if (action === 'context-lock') {
    lockContextMemory();
    render();
    showToast('已清除本页内存中的口令');
    return;
  }

  if (action === 'context-refresh') {
    if (!contextSecret) {
      showToast('请先输入保险柜口令解锁', 0, 'error');
      return;
    }
    try {
      await Promise.all([refreshContextRecords(), refreshContextGrants()]);
      render();
      showToast('已刷新记忆与读授权');
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    }
    return;
  }

  if (action === 'context-create') {
    if (!contextSecret) {
      showToast('请先输入保险柜口令解锁', 0, 'error');
      return;
    }
    const contentEl = $('context-new-content');
    const purposesEl = $('context-new-purposes');
    const mediaEl = $('context-new-media');
    const originEl = $('context-new-origin');
    const content = contentEl ? contentEl.value : '';
    const purposes = contextPurposeList(purposesEl ? purposesEl.value : '');
    if (!content.trim()) {
      showToast('正文不能为空', 0, 'error');
      return;
    }
    if (!purposes.length) {
      showToast('至少填写 1 个用途标签', 0, 'error');
      return;
    }
    const payload = {
      password: contextSecret,
      content,
      purposes,
      mediaType: mediaEl ? mediaEl.value : 'text/plain'
    };
    if (originEl && originEl.value.trim()) payload.origin = originEl.value.trim();
    try {
      const res = await api('/api/context/record', {
        method: 'POST',
        body: JSON.stringify(payload)
      });
      if (contentEl) contentEl.value = '';
      if (purposesEl) purposesEl.value = '';
      if (originEl) originEl.value = '';
      await refreshContextRecords();
      render();
      showToast(`已写入记忆 ${res.record && res.record.recordId ? res.record.recordId : ''}（正文只存加密存储，事实只记元信息）`, 3200);
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    }
    return;
  }

  if (action === 'context-read') {
    if (!contextSecret) {
      showToast('请先输入保险柜口令解锁', 0, 'error');
      return;
    }
    const recordId = actionEl.dataset.id;
    if (!recordId) return;
    if (contextOpenRecordId === recordId) {
      contextOpenRecordId = null;
      contextOpenContent = null;
      render();
      return;
    }
    try {
      const res = await api('/api/context/read', {
        method: 'POST',
        body: JSON.stringify({ password: contextSecret, recordId })
      });
      contextOpenRecordId = recordId;
      contextOpenContent = typeof res.content === 'string' ? res.content : null;
      render();
      showToast('已读取正文，并记入 context.viewed');
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    }
    return;
  }

  if (action === 'context-delete') {
    if (!contextSecret) {
      showToast('请先输入保险柜口令解锁', 0, 'error');
      return;
    }
    const recordId = actionEl.dataset.id;
    const record = contextRecords.find((item) => item.recordId === recordId);
    if (!recordId || !record) {
      showToast('记录不存在或列表已过期，请刷新后重试', 0, 'error');
      return;
    }
    const choice = await showAuthDialog({
      title: '删除这条记忆',
      intro: '删除会先销毁本机受控密钥文件，再移除记录与内容密文，并写入 context.deleted tombstone。',
      items: [
        `记录：${record.recordId}`,
        `用途：${(record.purposes || []).join(', ')}`,
        `来源：${record.source.kind} · ${record.source.origin}`,
        '只保证本机受控密钥销毁：已导出的记忆包、备份、截图或外部副本不受源柜删除控制。',
        '删除不级联：派生子记录仍保留，并在 derivedFrom 中保留父引用。'
      ],
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '删除记忆', value: 'delete', className: 'danger-ghost' }
      ],
      cancelValue: 'cancel'
    });
    if (choice !== 'delete') return;
    try {
      await api(`/api/context/records/${encodeURIComponent(recordId)}/delete`, {
        method: 'POST',
        body: JSON.stringify({ password: contextSecret })
      });
      if (contextOpenRecordId === recordId) {
        contextOpenRecordId = null;
        contextOpenContent = null;
      }
      await refreshContextRecords();
      render();
      showToast('已删除并写入 tombstone（仅保证本机受控密钥销毁）');
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    }
    return;
  }

  if (action === 'context-grant') {
    const pluginEl = $('context-grant-plugin');
    const purposesEl = $('context-grant-purposes');
    const scopeEl = $('context-grant-scope');
    const ttlEl = $('context-grant-ttl');
    const pluginId = pluginEl ? pluginEl.value : '';
    const purposes = contextPurposeList(purposesEl ? purposesEl.value : '');
    const scope = scopeEl ? scopeEl.value : 'all';
    if (!pluginId) {
      showToast('没有可授权的插件', 0, 'error');
      return;
    }
    if (!purposes.length) {
      showToast('至少填写 1 个用途标签', 0, 'error');
      return;
    }
    const payload = { purposes, ttlMs: Number(ttlEl ? ttlEl.value : 86400000) };
    if (scope === 'selected') {
      const ids = Array.from(document.querySelectorAll('.context-record-check:checked')).map((el) => el.value);
      if (!ids.length) {
        showToast('范围为「仅勾选的记录」时，请先勾选至少 1 条记忆', 0, 'error');
        return;
      }
      payload.recordIds = ids;
    }
    try {
      const res = await api(`/api/context/grants/${encodeURIComponent(pluginId)}`, {
        method: 'POST',
        body: JSON.stringify(payload)
      });
      if (purposesEl) purposesEl.value = '';
      await refreshContextGrants();
      render();
      const grant = res && res.grant;
      showToast(`已授予 ${pluginId} 读授权（${grant ? grant.purposes.join(', ') : purposes.join(', ')}）`);
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    }
    return;
  }

  if (action === 'context-grant-revoke') {
    const pluginId = actionEl.dataset.id;
    if (!pluginId) return;
    const choice = await showAuthDialog({
      title: '撤销上下文读授权',
      intro: '撤销后该插件不能再通过宿主读取你的个人记忆；已发生的 context.accessed 事实保留。',
      items: [
        `插件：${pluginId}`,
        '重新读取需要重新授予用途/范围授权。'
      ],
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '撤销授权', value: 'revoke', className: 'danger-ghost' }
      ],
      cancelValue: 'cancel'
    });
    if (choice !== 'revoke') return;
    try {
      await api(`/api/context/grants/${encodeURIComponent(pluginId)}/revoke`, {
        method: 'POST',
        body: '{}'
      });
      await refreshContextGrants();
      render();
      showToast('已撤销读授权');
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    }
    return;
  }

  if (action === 'context-export') {
    if (!contextSecret) {
      showToast('请先输入保险柜口令解锁', 0, 'error');
      return;
    }
    const passEl = $('context-export-passphrase');
    const passphrase = passEl ? passEl.value : '';
    if (!passphrase) {
      showToast('请填写导出口令（独立于保险柜口令）', 0, 'error');
      return;
    }
    const payload = { password: contextSecret, passphrase };
    const ids = Array.from(document.querySelectorAll('.context-record-check:checked')).map((el) => el.value);
    if (ids.length) payload.recordIds = ids;
    try {
      const res = await api('/api/context/export', {
        method: 'POST',
        body: JSON.stringify(payload)
      });
      if (passEl) passEl.value = '';
      const filename = `context-${res.packageId || 'package'}.tlpkg`;
      downloadBase64File(filename, res.bytesBase64);
      render();
      showToast(`已导出 ${res.recordCount} 条记录：${filename}（用导出口令加密）`, 3600);
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    }
    return;
  }

  if (action === 'context-import') {
    if (!contextSecret) {
      showToast('请先输入保险柜口令解锁', 0, 'error');
      return;
    }
    const fileEl = $('context-import-file');
    const passEl = $('context-import-passphrase');
    const file = fileEl && fileEl.files && fileEl.files[0];
    const passphrase = passEl ? passEl.value : '';
    if (!file) {
      showToast('请选择 .tlpkg 记忆包文件', 0, 'error');
      return;
    }
    if (!passphrase) {
      showToast('请填写记忆包口令', 0, 'error');
      return;
    }
    if (file.size > 16 * 1024 * 1024) {
      showToast('记忆包超过控制台单次 16 MiB 上限', 0, 'error');
      return;
    }
    try {
      const buf = await file.arrayBuffer();
      const packageBase64 = contextBytesToBase64(new Uint8Array(buf));
      const res = await api('/api/context/import', {
        method: 'POST',
        body: JSON.stringify({ password: contextSecret, passphrase, packageBase64 })
      });
      if (fileEl) fileEl.value = '';
      if (passEl) passEl.value = '';
      await refreshContextRecords();
      render();
      showToast(`已导入 ${res.recordCount} 条记录（包 ${res.packageId}）`, 3600);
    } catch (err) {
      showToast(err.message || String(err), 0, 'error');
    }
    return;
  }

  if (action === 'grant-missing') {
    const plugin = state.installed.find((p) => p.manifest.id === id);
    if (!plugin) return;
    const missing = Array.isArray(plugin.missingPermissions) ? plugin.missingPermissions : [];
    if (!missing.length) return;
    const tierBody = plugin.manifest.runs === 'remote-entry' ? JSON.stringify({ tier: 'once' }) : '{}';
    for (const perm of missing) {
      state = await api(`/api/plugins/${encodeURIComponent(id)}/permissions/${encodeURIComponent(perm)}/grant`, {
        method: 'POST',
        body: tierBody
      });
    }
    state = await api(`/api/plugins/${encodeURIComponent(id)}/enable`, { method: 'POST' });
    render();
    showToast(`已授予 ${missing.length} 项权限并启用插件`);
    return;
  }

  if (action === 'update-confirm') {
    const plugin = state.installed.find((p) => p.manifest.id === id);
    const pu = plugin && plugin.pendingUpdate;
    if (!plugin || !pu) return;
    const next = pu.manifest || {};
    const trust = pu.trust || null;
    const added = Array.isArray(pu.permissionsAdded) ? pu.permissionsAdded : [];
    const items = [
      `版本：v${plugin.manifest.version} → v${next.version || '?'}（来源 ${pu.source || plugin.source}）`,
      added.length
        ? `新增权限：${added.map((permId) => PERMISSION_LABELS[permId] || permId).join('、')}（不会自动授予）`
        : '没有新增权限',
    ];
    if (trust && trust.reset) {
      items.push(`信任重置（${TRUST_REASON_LABELS[trust.reason] || trust.reason}）：清空全部授权与拒绝记录并停用，需要重新授权（数据保留）`);
    } else if (trust) {
      items.push(`${TRUST_REASON_LABELS[trust.reason] || trust.reason}：仅通知，不重置已有授权`);
    }
    const choice = await showAuthDialog({
      title: '确认应用更新',
      intro: `当前 v${plugin.manifest.version} 在确认前继续可用；确认后替换为 v${next.version || '?'} 并停用该插件。`,
      items,
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '确认更新', value: 'confirm', className: '' }
      ],
      cancelValue: 'cancel'
    });
    if (choice !== 'confirm') return;
    state = await api(`/api/plugins/${encodeURIComponent(id)}/update/confirm`, { method: 'POST', body: '{}' });
    render();
    const after = state.installed.find((p) => p.manifest.id === id);
    if (after && (after.missingPermissions || []).length) {
      showToast(`已应用 v${next.version || '?'}；插件已停用且缺 ${after.missingPermissions.length} 项权限——点「授权缺的 ${after.missingPermissions.length} 项并启用」恢复`, 4200);
    } else {
      showToast(`已应用更新 v${plugin.manifest.version} → v${next.version || '?'}，插件已停用，可重新启用`);
    }
    return;
  }

  if (action === 'update-discard') {
    const plugin = state.installed.find((p) => p.manifest.id === id);
    const pu = plugin && plugin.pendingUpdate;
    if (!plugin || !pu) return;
    const choice = await showAuthDialog({
      title: '丢弃暂存更新',
      intro: `丢弃 v${plugin.manifest.version} → v${(pu.manifest && pu.manifest.version) || '?'} 的暂存更新，当前版本继续使用。`,
      items: ['暂存的新版本文件会被删除；当前版本、已有授权与数据不受影响。'],
      buttons: [
        { label: '取消', value: 'cancel', className: 'ghost' },
        { label: '丢弃更新', value: 'discard', className: 'danger-ghost' }
      ],
      cancelValue: 'cancel'
    });
    if (choice !== 'discard') return;
    state = await api(`/api/plugins/${encodeURIComponent(id)}/update/discard`, { method: 'POST', body: '{}' });
    render();
    showToast('已丢弃暂存更新');
    return;
  }

  if (action === 'enable' || action === 'disable') {
    const next = await api(`/api/plugins/${encodeURIComponent(id)}/${action}`, { method: 'POST' });
    state = next;
    if (action === 'disable' && panelOpenFor === id) {
      panelOpenFor = null;
      $('plugin-frame').srcdoc = '';
    }
    render();
    showToast(action === 'enable' ? '插件已启用' : '插件已停用');
    return;
  }

  if (action === 'open') {
    const plugin = state.installed.find((p) => p.manifest.id === id);
    if (plugin && plugin.manifest.runs === 'remote-entry') {
      if (!(await ensureOperationAuthorized(id, '打开面板'))) return;
    }
    const res = await api(`/api/plugins/${encodeURIComponent(id)}/open`, { method: 'POST', body: '{}' });
    const frame = $('plugin-frame');
    frame.srcdoc = res.html || '';
    panelOpenFor = id;
    await refreshState();
    showToast('面板已在沙箱 iframe 中打开');
    return;
  }

  if (action === 'run-engine') {
    if (!(await ensureOperationAuthorized(id, '运行引擎'))) return;
    const labelEl = $('engine-label');
    const inputEl = $('engine-input');
    const label = (labelEl && labelEl.value ? labelEl.value : 'sample.txt').trim() || 'sample.txt';
    const input = inputEl ? inputEl.value : '';
    const res = await api(`/api/plugins/${encodeURIComponent(id)}/engine/run`, {
      method: 'POST',
      body: JSON.stringify({ label, input })
    });
    state = res.state;
    engineResults[id] = { ...res.result, input, label };
    render();
    showToast(res.result.verified
      ? `引擎运行通过 · ${res.result.bytes} 字节 · ${res.result.digest.slice(0, 12)}…`
      : `引擎运行完成 · 未通过校验`);
    return;
  }

  if (action === 'run-app') {
    if (!(await ensureOperationAuthorized(id, '运行应用插件'))) return;
    const inputEl = $('app-input');
    const input = inputEl ? inputEl.value : '';
    const res = await api(`/api/plugins/${encodeURIComponent(id)}/app/run`, {
      method: 'POST',
      body: JSON.stringify({ input })
    });
    state = res.state;
    appResults[id] = { ...res.result, input };
    render();
    showToast(`应用插件已运行 · ${(res.result.hostLogs || []).length} 条宿主日志`);
    return;
  }

  if (action === 'close-panel') {
    panelOpenFor = null;
    $('plugin-frame').srcdoc = '';
    syncPanel();
    return;
  }

  if (action === 'vault-create') {
    const passwordEl = $('vault-password');
    const password = passwordEl ? passwordEl.value : '';
    if (!password) { showToast('先输入保险柜口令'); return; }
    const res = await api('/api/vault/create', {
      method: 'POST',
      body: JSON.stringify({ password })
    });
    state = res.state;
    lastVaultSecret = { label: '恢复码 recovery-code（只展示一次，请抄下保存）', code: res.result.recoveryCode };
    render();
    showToast('保险柜已建立 · 记下恢复码');
    return;
  }

  if (action === 'vault-unlock') {
    const passwordEl = $('vault-password');
    const password = passwordEl ? passwordEl.value : '';
    const res = await api('/api/vault/unlock', {
      method: 'POST',
      body: JSON.stringify({ password })
    });
    state = res.state;
    render();
    showToast(`口令解封成功（${(res.result.via || []).join(', ')}）`);
    return;
  }

  if (action === 'vault-set-keeper') {
    const passwordEl = $('vault-password');
    const nameEl = $('vault-keeper-name');
    const password = passwordEl ? passwordEl.value : '';
    const name = nameEl ? nameEl.value.trim() : '';
    if (!password || !name) { showToast('需要保险柜口令和保管人名字'); return; }
    const res = await api('/api/vault/keeper', {
      method: 'POST',
      body: JSON.stringify({ password, name })
    });
    state = res.state;
    lastVaultSecret = { label: '保管人码 keeper-code（只展示一次，交给保管人）', code: res.result.keeperCode };
    render();
    showToast('保管人码已生成 · 只展示这一次');
    return;
  }

  if (action === 'vault-confirm-keeper') {
    const res = await api('/api/vault/keeper/confirm', { method: 'POST' });
    state = res.state;
    render();
    showToast(`已确认保管人 · 距上次 ${res.result.monthsSincePrevious} 个月`);
    return;
  }

  if (action === 'front-open-panel') {
    const plugin = state.installed.find((p) => p.manifest.id === id);
    if (plugin && plugin.manifest.runs === 'remote-entry') {
      if (!(await ensureOperationAuthorized(id, '打开面板'))) return;
    }
    const card = actionEl.closest('.front-card');
    const frame = card ? card.querySelector('.front-frame') : null;
    const res = await api(`/api/plugins/${encodeURIComponent(id)}/open`, { method: 'POST', body: '{}' });
    if (frame) frame.srcdoc = res.html || '';
    return;
  }

  if (action === 'front-run-app' || action === 'front-run-engine') {
    const isEngine = action === 'front-run-engine';
    if (!(await ensureOperationAuthorized(id, isEngine ? '运行引擎' : '运行应用插件'))) return;
    const card = actionEl.closest('.front-card');
    const inputEl = card ? card.querySelector('.front-input') : null;
    const pre = card ? card.querySelector('.front-result') : null;
    const input = inputEl ? inputEl.value : '';
    const url = isEngine
      ? `/api/profiles/${encodeURIComponent(profileId)}/plugins/${encodeURIComponent(id)}/engine/run`
      : `/api/profiles/${encodeURIComponent(profileId)}/plugins/${encodeURIComponent(id)}/app/run`;
    const body = isEngine
      ? { label: actionEl.dataset.label || 'layout.txt', input }
      : { input };
    actionEl.disabled = true;
    try {
      const res = await api(url, { method: 'POST', body: JSON.stringify(body) });
      state = res.state;
      if (pre) {
        pre.hidden = false;
        pre.textContent = JSON.stringify(res.result, null, 2);
      }
      renderPermissionIndicator();
      renderAudit();
      showToast(`前台已运行 ${id}`);
    } finally {
      actionEl.disabled = false;
    }
    return;
  }
}

document.addEventListener('click', async (event) => {
  const actionEl = event.target.closest('[data-action]');
  if (!actionEl) return;
  const isCard = actionEl.classList.contains('inst-card');
  if (isCard && event.target.closest('button')) return;
  try {
    await handleAction(actionEl);
  } catch (err) {
    showToast(err.message || String(err), 0, 'error');
  }
});

async function submitAuthForm(form) {
  const username = (form.querySelector('#auth-username')?.value || '').trim();
  const password = form.querySelector('#auth-password')?.value || '';
  const confirmEl = form.querySelector('#auth-confirm');
  const errorEl = $('auth-error');
  if (errorEl) {
    errorEl.hidden = true;
    errorEl.textContent = '';
  }
  const fail = (msg) => {
    if (errorEl) {
      errorEl.textContent = msg;
      errorEl.hidden = false;
    } else {
      showToast(msg, 4000);
    }
  };
  if (!username || !password) {
    fail('请输入用户名和口令');
    return;
  }
  if (confirmEl && password !== confirmEl.value) {
    fail('两次输入的口令不一致');
    return;
  }
  const setup = Boolean(authInfo && authInfo.setupRequired);
  const endpoint = setup ? '/api/auth/setup' : '/api/auth/login';
  if (authSubmitting) return;
  authSubmitting = true;
  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({ username, password })
    });
    let data = {};
    try { data = await res.json(); } catch (_) { data = {}; }
    if (!res.ok) {
      fail(data.error || `请求失败（HTTP ${res.status}）`);
      return;
    }
    authInfo = { ...data, authRequired: true, setupRequired: false, authenticated: true, devAccount: authInfo && authInfo.devAccount };
    document.body.classList.remove('auth-mode');
    const screen = $('auth-screen');
    if (screen) {
      screen.hidden = true;
      screen.innerHTML = '';
    }
    await loadConsole();
  } catch (err) {
    fail(err.message || String(err));
  } finally {
    authSubmitting = false;
  }
}

document.addEventListener('submit', async (event) => {
  const form = event.target;
  if (form.id === 'auth-form') {
    event.preventDefault();
    await submitAuthForm(form);
    return;
  }
  if (form.id !== 'profile-form') return;
  event.preventDefault();
  const input = $('profile-name');
  const name = (input.value || '').trim();
  if (!name) {
    showToast('先给组合起个名字');
    return;
  }
  try {
    const prevIds = new Set((state.profiles || []).map((p) => p.id));
    const next = await api('/api/profiles', {
      method: 'POST',
      body: JSON.stringify({ name })
    });
    state = next;
    if (!state.profiles) state.profiles = [];
    const created = state.profiles.find((p) => !prevIds.has(p.id));
    if (created) selectedProfileId = created.id;
    input.value = '';
    switchTab('profiles');
    render();
    showToast(created ? `已创建组合「${created.name}」` : '已创建组合');
  } catch (err) {
    showToast(err.message || String(err), 0, 'error');
  }
});

window.addEventListener('message', (event) => {
  const frame = $('plugin-frame');
  if (frame && event.source === frame.contentWindow) {
    const data = event.data || {};
    if (data.type === 'tl-panel-event') {
      showToast(`面板 → 宿主：${data.text || data.pluginId || '收到事件'}`);
    }
    return;
  }
  const sectionFrames = document.querySelectorAll('.console-section-root [data-section="frame"]');
  for (const sectionFrame of sectionFrames) {
    if (event.source !== sectionFrame.contentWindow) continue;
    handleConsoleRpc(sectionFrame, event.data || {});
    return;
  }
  const editorFrame = document.querySelector('#editor-page [data-editor="frame"], #editor-mode [data-editor="frame"]');
  if (!editorFrame || event.source !== editorFrame.contentWindow) return;
  handleEditorMessage(event.data || {});
});

(function bindFactFilters() {
  const pluginSearchInput = $('plugin-search');
  if (pluginSearchInput) {
    pluginSearchInput.addEventListener('input', () => {
      pluginSearch = pluginSearchInput.value;
      renderInstalled();
    });
  }
  const availableSearchInput = $('available-search');
  if (availableSearchInput) {
    availableSearchInput.addEventListener('input', () => {
      availableSearch = availableSearchInput.value;
      renderAvailable();
    });
  }
  document.addEventListener('change', (event) => {
    const target = event.target;
    if (!target || typeof target.matches !== 'function') return;
    if (target.matches('[data-sideload-dev]')) {
      sideloadDevMode = target.checked;
      updateSideloadActions();
      return;
    }
    if (target.matches('[data-sideload-risk]')) {
      const id = target.dataset.sideloadRisk;
      if (target.checked) sideloadConfirmed[id] = true;
      else delete sideloadConfirmed[id];
      updateSideloadActions();
    }
  });
})();

async function loadConsole() {
  const hashTabs = ['#overview', '#health', '#capabilities', '#publishers', '#plugins', '#sideload', '#bundles', '#profiles', '#front', '#editor', '#permissions', '#automation', '#actions', '#context', '#vault', '#facts', '#settings', '#users'];
  const hasExplicitHash = hashTabs.includes(location.hash);
  if (hasExplicitHash) activeTab = location.hash.slice(1);
  const params = new URLSearchParams(location.search);
  const mode = params.get('mode');
  frontMode = mode === 'front';
  editorMode = mode === 'editor';
  state = await api('/api/state');
  if (!state.profiles) state.profiles = [];
  if (!state.bundles) state.bundles = [];
  if (frontMode) {
    document.body.classList.remove('auth-mode');
    document.body.classList.add('front-mode');
    const wantedProfile = params.get('profile');
    if (wantedProfile && state.profiles.some((p) => p.id === wantedProfile)) {
      selectedProfileId = wantedProfile;
    }
    const fm = $('front-mode');
    if (fm) fm.hidden = false;
    render();
    return;
  }
  if (editorMode) {
    document.body.classList.remove('auth-mode');
    document.body.classList.add('editor-mode');
    const wantedProfile = params.get('profile');
    if (wantedProfile && state.profiles.some((p) => p.id === wantedProfile)) {
      selectedProfileId = wantedProfile;
    } else if (state.profiles.length) {
      const withLayout = state.profiles.find((p) => p.layouts && p.layouts.desktop);
      selectedProfileId = withLayout ? withLayout.id : state.profiles[0].id;
    }
    const em = $('editor-mode');
    if (em) em.hidden = false;
    render();
    return;
  }
  document.body.classList.remove('auth-mode');
  const wantedPlugin = params.get('plugin');
  if (wantedPlugin && state.installed.some((p) => p.manifest.id === wantedPlugin)) {
    selectedId = wantedPlugin;
    if (!hasExplicitHash) activeTab = 'plugins';
  } else if (state.installed.length) {
    selectedId = state.installed[0].manifest.id;
  }
  const wantedProfile = params.get('profile');
  if (wantedProfile && state.profiles.some((p) => p.id === wantedProfile)) {
    selectedProfileId = wantedProfile;
    activeTab = 'profiles';
    if (location.hash !== '#profiles') history.replaceState(null, '', location.pathname + location.search + '#profiles');
  } else if (state.profiles.length) {
    selectedProfileId = state.profiles[0].id;
  }
  if (activeTab === 'automation') {
    try {
      await refreshAutomationData();
    } catch (_) {
      jobList = [];
    }
  }
  if (activeTab === 'context') {
    try {
      await refreshContextGrants();
    } catch (_) {
      contextGrants = [];
    }
  }
  if (activeTab === 'actions') {
    try {
      await refreshActionsData();
    } catch (_) {
      actionList = [];
      actionGate = null;
    }
  }
  if (activeTab === 'health') {
    await refreshHealth();
  }
  if (activeTab === 'capabilities') {
    try {
      await refreshCapabilities();
    } catch (_) {
      capabilityCatalogError = '加载能力面失败';
    }
  }
  if (activeTab === 'publishers') {
    try {
      await refreshPublishers();
    } catch (_) {
      publisherError = '加载发布者注册表 / 审核队列失败';
    }
  }
  render();
}

(async function init() {
  try {
    if (window.hivepost) {
      authInfo = {
        authRequired: false,
        setupRequired: false,
        authenticated: true,
        user: {
          username: 'local',
          role: 'admin',
          roleLabel: '本机操作者',
          capabilities: [...VIEW_CAPS, 'run_plugins', 'manage_plugins', 'manage_profiles', 'manage_vault', 'manage_users']
        },
        csrfToken: null
      };
    } else {
      const res = await fetch('/api/auth/me', { credentials: 'same-origin' });
      authInfo = await res.json();
    }
    if (authInfo && authInfo.authRequired && !authInfo.authenticated) {
      renderAuthScreen();
      return;
    }
    await loadConsole();
    if (!capabilityPollTimer) {
      capabilityPollTimer = setInterval(() => {
        if (!state || document.hidden || capabilityBusy || reviewBusy || registrySyncBusy || registryAnchorBusy) return;
        const dialog = $('auth-dialog');
        if (dialog && dialog.open) return;
        const active = document.activeElement;
        if (active && active.closest && active.closest('#capabilities-page, #publishers-page') && (active.tagName === 'TEXTAREA' || active.tagName === 'INPUT')) return;
        if (activeTab === 'capabilities') refreshCapabilities().catch(() => {});
        if (activeTab === 'publishers') refreshPublishers().catch(() => {});
      }, 2500);
    }
  } catch (err) {
    showToast(`加载失败：${err.message || err}`, 0, 'error');
  }
})();
