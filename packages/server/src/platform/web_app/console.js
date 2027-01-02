/* 站点控制台（后台）前端：原生 JS，无构建步骤；严格 CSP（无内联脚本/内联样式）。 */
(function () {
  'use strict';

  var root = document.getElementById('console-root');
  var paletteEl = document.getElementById('console-palette');
  var toastEl = document.getElementById('console-toast');
  if (!root || !paletteEl || !toastEl) return;

  var BRAND = document.documentElement.getAttribute('data-brand') || 'HivePost';
  var SCHEME_KEY = 'hivepost.console.scheme';

  var VIEWS = {
    overview: { title: '总览', section: '工作台' },
    agent: { title: 'Agent', section: '工作台' },
    content: { title: '内容', section: '管理' },
    media: { title: '媒体', section: '管理' },
    appearance: { title: '外观', section: '管理' },
    extensions: { title: '扩展', section: '管理' },
    tools: { title: '工具', section: '管理' },
    settings: { title: '设置', section: '系统' },
    routing: { title: '路由与域名', section: '系统' },
    tasks: { title: '任务', section: '系统' },
    events: { title: '事件', section: '系统' },
    health: { title: '站点健康', section: '系统' },
    updates: { title: '更新', section: '系统' },
    integrations: { title: '集成', section: '系统' },
    audit: { title: '审计', section: '系统' }
  };
  var NAV = [
    { label: '工作台', items: ['overview'] },
    { label: '管理', items: ['content', 'media', 'appearance', 'extensions'] },
    { label: '系统', items: ['settings'] }
  ];

  var ICONS = {
    overview: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>',
    content: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M6 3h9l4 4v14H6z"/><path d="M15 3v4h4"/><path d="M9 12h7M9 16h5"/></svg>',
    media: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="8.5" cy="10" r="1.5"/><path d="m21 16-5.2-5.2L7 19"/></svg>',
    appearance: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a9 9 0 1 0 0 18h1.2a2.2 2.2 0 0 0 0-4.4H12a1.6 1.6 0 0 1 0-3.2h3.5A5.5 5.5 0 0 0 21 8 5 5 0 0 0 12 3z"/><circle cx="7.6" cy="10.2" r="1"/><circle cx="10.2" cy="7.2" r="1"/><circle cx="14" cy="6.8" r="1"/></svg>',
    extensions: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M9 3v4H5a2 2 0 0 0-2 2v4h4a2 2 0 1 1 0 4H3v2a2 2 0 0 0 2 2h4v-4a2 2 0 1 1 4 0v4h4a2 2 0 0 0 2-2v-4h-4a2 2 0 1 1 0-4h4V9a2 2 0 0 0-2-2h-4V3z"/></svg>',
    settings: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .34 1.87l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.7 1.7 0 0 0-1.87-.34 1.7 1.7 0 0 0-1 1.55V21a2 2 0 1 1-4 0v-.09a1.7 1.7 0 0 0-1.1-1.55 1.7 1.7 0 0 0-1.87.34l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.7 1.7 0 0 0 .34-1.87 1.7 1.7 0 0 0-1.55-1H3a2 2 0 1 1 0-4h.09a1.7 1.7 0 0 0 1.55-1.1 1.7 1.7 0 0 0-.34-1.87l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.7 1.7 0 0 0 1.87.34h.08a1.7 1.7 0 0 0 .95-1.55V3a2 2 0 1 1 4 0v.09a1.7 1.7 0 0 0 1 1.55 1.7 1.7 0 0 0 1.87-.34l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.7 1.7 0 0 0-.34 1.87v.08a1.7 1.7 0 0 0 1.55.95H21a2 2 0 1 1 0 4h-.09a1.7 1.7 0 0 0-1.51 1z"/></svg>',
    search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.2-3.2"/></svg>',
    audit: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 5 6v5c0 4.2 2.8 7.2 7 9 4.2-1.8 7-4.8 7-9V6z"/><path d="M9 12h6M9 9h6M9 15h4"/></svg>',
    health: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12h4l2-6 4 12 2-6h6"/></svg>',
    tasks: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
    updates: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v11"/><path d="m7.5 10.5 4.5 4.5 4.5-4.5"/><path d="M4 19h16"/></svg>',
    events: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M4 11a8 8 0 0 1 16 0"/><path d="M7.5 11a4.5 4.5 0 0 1 9 0"/><circle cx="12" cy="11" r="1.4"/><path d="M12 13v7"/></svg>',
    integrations: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/></svg>',
    routing: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="18" r="2.5"/><path d="M8.5 6H14a2 2 0 0 1 2 2v2"/><path d="M18 15.5V11a2 2 0 0 0-2-2h-2"/><path d="M6 8.5V14a2 2 0 0 0 2 2h7.5"/></svg>',
    tools: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L4 17l3 3 5.3-5.3a4 4 0 0 0 5.4-5.4l-2.6 2.6-2.4-.6-.6-2.4z"/></svg>',
    agent: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="7" width="16" height="12" rx="3"/><path d="M12 3v4"/><circle cx="12" cy="3" r="1"/><path d="M9 12.5h.01M15 12.5h.01"/><path d="M9.5 16h5"/></svg>',
    sun: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
    moon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z"/></svg>',
    external: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M14 4h6v6"/><path d="M20 4 10 14"/><path d="M19 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1h5"/></svg>',
    logout: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M10 4H5a1 1 0 0 0-1 1v14a1 1 0 0 0 1 1h5"/><path d="M15 8l4 4-4 4"/><path d="M19 12H9"/></svg>',
    users: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><circle cx="9" cy="8" r="3.2"/><path d="M3.5 19a5.5 5.5 0 0 1 11 0"/><path d="M16 5.6a3 3 0 0 1 0 5.6"/><path d="M17.5 14.2A5.2 5.2 0 0 1 20.5 19"/></svg>',
    command: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M9 6a3 3 0 1 0-3 3h12a3 3 0 1 0-3-3v12a3 3 0 1 0 3-3H6a3 3 0 1 0 3 3z"/></svg>'
  };

  var state = {
    csrf: '',
    route: 'overview',
    sectionId: null,
    routeError: '',
    overview: null,
    sections: null,
    themes: null,
    apps: null,
    kernel: null,
    content: null,
    contentError: '',
    contentFilters: { type: '', status: '', q: '' },
    contentSelected: {},
    media: null,
    mediaError: '',
    mediaBusy: false,
    mediaSelected: {},
    backupSelected: {},
    batchBusy: false,
    settings: null,
    settingsCat: 'site',
    settingsQuery: '',
    profile: null,
    profileChoice: '',
    backup: null,
    backups: [],
    backupError: '',
    restorePlan: null,
    restoreBackupName: '',
    restorePassword: '',
    restoreReport: null,
    restoreError: null,
    backupSchedule: null,
    backupRetention: null,
    retentionDraft: null,
    retentionPreview: null,
    retentionPreviewError: '',
    smtp: null,
    health: null,
    healthError: '',
    tasks: null,
    tasksError: '',
    updates: null,
    updatesError: '',
    updatesResultError: '',
    updatesBusy: false,
    updatesManifestText: '',
    rollbackBusy: false,
    rollbackNote: '',
    rollbackReport: null,
    upgradesBusy: false,
    extensionsBusy: false,
    extensionsManifestText: '',
    updatesLastManifestRaw: null,
    updateBadge: null,
    switchWatchTimer: null,
    events: null,
    eventsError: '',
    integrations: null,
    integrationsError: '',
    integrationTokenForm: { name: '', scopes: ['events.read'], expiresInSecs: 86400 },
    integrationWebhookForm: null,
    integrationReveal: null,
    routing: null,
    routingError: '',
    routingDomainRequests: null,
    routingDomainRequestsError: '',
    routingDraft: null,
    routingPreviewHost: '',
    routingPreviewMethod: 'GET',
    routingPreviewPath: '/',
    routingPreview: null,
    routingPreviewError: '',
    audit: null,
    auditAction: '',
    auditError: '',
    auditLoadingMore: false,
    tools: null,
    toolsError: '',
    toolDetails: {},
    toolDetail: null,
    toolForm: null,
    agent: null,
    agentError: '',
    agentConvId: '',
    agentConv: null,
    agentGatewayForm: null,
    agentDraft: '',
    agentBusy: false,
    agentStreaming: null,
    agentTestResult: null,
    agentPolicyChoice: 'manual',
    agentContextForm: null,
    agentSchedForm: null,
    agentBridge: null,
    agentBridgeForm: { name: '' },
    agentBridgeToken: '',
    agentDetails: {},
    agentSearch: '',
    agentStatusFilter: 'all',
    agentRenaming: false,
    agentRenameDraft: '',
    agentRunFocus: '',
    palette: { open: false, query: '', index: 0 }
  };
  var toastTimer = null;

  /* -------------------- 基础工具 -------------------- */

  function svgIcon(name) {
    var span = document.createElement('span');
    span.className = 'icon';
    span.innerHTML = ICONS[name] || ICONS.overview;
    return span;
  }

  function h(tag, attrs) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var val = attrs[key];
        if (val === null || val === undefined || val === false) return;
        if (key === 'class') node.className = val;
        else if (key === 'text') node.textContent = val;
        else if (key === 'for') node.setAttribute('for', val);
        else if (key.indexOf('on') === 0 && typeof val === 'function') node.addEventListener(key.slice(2), val);
        else if (val === true) node.setAttribute(key, '');
        else node.setAttribute(key, String(val));
      });
    }
    for (var i = 2; i < arguments.length; i++) {
      var child = arguments[i];
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) {
        child.forEach(function (c) {
          if (c === null || c === undefined || c === false) return;
          node.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
        });
      } else {
        node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
      }
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
    return node;
  }

  function toast(message, kind) {
    toastEl.textContent = message;
    toastEl.className = 'toast' + (kind ? ' ' + kind : '');
    toastEl.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { toastEl.hidden = true; }, 2600);
  }

  async function api(method, path, body) {
    var opts = { method: method, credentials: 'same-origin', headers: {} };
    if (method !== 'GET') {
      opts.headers['Content-Type'] = 'application/json';
      opts.headers['X-Hivepost-CSRF'] = state.csrf;
      opts.body = JSON.stringify(body || {});
    }
    var res = await fetch(path, opts);
    var data = null;
    try { data = await res.json(); } catch (_) { data = null; }
    if (res.status === 401) {
      location.replace('/login?next=' + encodeURIComponent('/console'));
      throw new Error('未登录');
    }
    if (!res.ok) {
      var err = new Error((data && (data.error || data.message)) || ('请求失败（' + res.status + '）'));
      if (data && data.code) err.code = data.code;
      if (data && data.reason) err.reason = data.reason;
      if (data) err.data = data;
      throw err;
    }
    return data;
  }

  async function apiNdjson(path, body, onEvent) {
    var res = await fetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-Hivepost-CSRF': state.csrf
      },
      body: JSON.stringify(body || {})
    });
    if (res.status === 401) {
      location.replace('/login?next=' + encodeURIComponent('/console'));
      throw new Error('未登录');
    }
    if (!res.ok) {
      var data = null;
      try { data = await res.json(); } catch (_) { data = null; }
      var err = new Error((data && (data.error || data.message)) || ('请求失败（' + res.status + '）'));
      if (data && data.code) err.code = data.code;
      throw err;
    }
    var reader = res.body && res.body.getReader ? res.body.getReader() : null;
    function consume(line) {
      var trimmed = String(line || '').trim();
      if (!trimmed) return;
      var event = null;
      try { event = JSON.parse(trimmed); } catch (_) { return; }
      if (event) onEvent(event);
    }
    if (!reader) {
      var whole = await res.text();
      whole.split('\n').forEach(consume);
      return;
    }
    var decoder = new TextDecoder('utf-8');
    var buffer = '';
    try {
      while (true) {
        var chunk = await reader.read();
        if (chunk.done) break;
        buffer += decoder.decode(chunk.value, { stream: true });
        var idx;
        while ((idx = buffer.indexOf('\n')) >= 0) {
          var line = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 1);
          consume(line);
        }
      }
      buffer += decoder.decode();
      if (buffer.trim()) consume(buffer);
    } catch (err) {
      try { reader.cancel(); } catch (_) {}
      throw err;
    }
  }

  /* -------------------- 亮/暗 -------------------- */

  function currentScheme() {
    return document.documentElement.getAttribute('data-color-scheme') || 'light';
  }

  function applyScheme(scheme) {
    document.documentElement.setAttribute('data-color-scheme', scheme);
    try { localStorage.setItem(SCHEME_KEY, scheme); } catch (_) {}
  }

  function initScheme() {
    var saved = '';
    try { saved = localStorage.getItem(SCHEME_KEY) || ''; } catch (_) {}
    if (saved !== 'light' && saved !== 'dark') {
      saved = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    }
    applyScheme(saved);
  }

  function toggleScheme() {
    applyScheme(currentScheme() === 'dark' ? 'light' : 'dark');
    render();
  }

  /* -------------------- 路由与数据 -------------------- */

  function parseHash() {
    var raw = (location.hash || '').replace(/^#\/?/, '').split('?')[0];
    var match = raw.match(/^section\/(.+)$/);
    if (match) return { route: 'section', sectionId: decodeURIComponent(match[1]) };
    return { route: VIEWS[raw] ? raw : 'overview', sectionId: null };
  }

  function activeSection() {
    var list = (state.sections && state.sections.sections) || [];
    for (var i = 0; i < list.length; i++) {
      if (list[i].pluginId === state.sectionId) return list[i];
    }
    return null;
  }

  async function loadOverview() {
    var data = await api('GET', '/api/console/overview');
    state.overview = data;
    if (data && data.updateBadge) state.updateBadge = data.updateBadge;
  }
  function isInstanceAdmin() {
    return !!(state.overview && state.overview.account && state.overview.account.instanceAdmin);
  }
  async function refreshUpdateBadge() {
    if (!isInstanceAdmin()) { state.updateBadge = null; return; }
    try { state.updateBadge = await api('GET', '/api/console/updates/badge'); } catch (_) {}
  }
  async function loadThemes() { state.themes = await api('GET', '/api/themes'); }
  async function loadApps() { state.apps = await api('GET', '/api/apps'); }
  async function loadKernel() { state.kernel = await api('GET', '/api/state'); }
  async function loadSettings() { state.settings = await api('GET', '/api/console/settings'); }
  async function loadSmtp() { state.smtp = await api('GET', '/api/console/smtp'); }
  async function loadProfile() {
    var data = await api('GET', '/api/platform/admin/instance/profile');
    state.profile = data;
    state.profileChoice = data.installProfile || 'personal';
  }
  async function loadBackup() {
    var results = await Promise.all([
      api('GET', '/api/platform/admin/ops/backup-status'),
      api('GET', '/api/console/backups'),
      api('GET', '/api/console/restore/plan'),
      api('GET', '/api/console/backup-schedule'),
      api('GET', '/api/console/backup-retention')
    ]);
    state.backup = results[0];
    state.backups = (results[1] && results[1].backups) || [];
    state.restorePlan = (results[2] && results[2].plan) || null;
    state.backupSchedule = results[3] || null;
    state.backupRetention = results[4] || null;
    state.retentionPreview = null;
    state.retentionPreviewError = '';
    if (state.backupRetention && state.backupRetention.policy) {
      var rp = state.backupRetention.policy;
      state.retentionDraft = {
        enabled: !!rp.enabled,
        mode: rp.mode === 'days' ? 'days' : 'count',
        keepCount: typeof rp.keepCount === 'number' ? rp.keepCount : 7,
        keepDays: typeof rp.keepDays === 'number' ? rp.keepDays : 30
      };
    }
    state.backupError = '';
  }
  async function loadSections() { state.sections = await api('GET', '/api/console/sections'); }
  async function loadTools() {
    var data = await api('GET', '/api/console/capabilities');
    var details = {};
    var list = (data && data.invocations) || [];
    for (var i = 0; i < list.length; i++) {
      if (list[i].status !== 'pending_confirmation') continue;
      try {
        details[list[i].invocationId] = await api('GET', '/api/console/capabilities/invocations/' + encodeURIComponent(list[i].invocationId));
      } catch (_) {}
    }
    state.toolDetails = details;
    state.tools = data;
    if (state.toolDetail && state.toolDetail.invocation) {
      try {
        state.toolDetail = await api('GET', '/api/console/capabilities/invocations/' + encodeURIComponent(state.toolDetail.invocation.invocationId));
      } catch (_) {
        state.toolDetail = null;
      }
    }
  }
  function agentGatewayFormFrom(gateway) {
    var cfg = (gateway && gateway.config) || {};
    var defaults = (gateway && gateway.defaults) || {};
    return {
      baseUrl: cfg.baseUrl || '',
      model: cfg.model || '',
      apiKey: '',
      clearApiKey: false,
      timeoutMs: String(cfg.timeoutMs || defaults.timeoutMs || 30000)
    };
  }
  function agentContextFormFrom(context) {
    var sources = (context && context.sources) || [];
    return {
      sources: sources.slice(),
      maxChars: String((context && context.maxChars) || 4000)
    };
  }
  async function loadAgent() {
    var results = await Promise.all([
      api('GET', '/api/console/agent'),
      api('GET', '/api/console/agent/bridge')
    ]);
    var data = results[0];
    state.agent = data;
    state.agentBridge = results[1];
    state.agentPolicyChoice = (data.toolPolicy && data.toolPolicy.mode) || 'manual';
    if (!state.agentGatewayForm) state.agentGatewayForm = agentGatewayFormFrom(data.gateway);
    if (!state.agentContextForm) state.agentContextForm = agentContextFormFrom(data.context);
    if (!state.agentSchedForm) state.agentSchedForm = { title: '', prompt: '', intervalHours: '24', enabled: true };
    var list = (data && data.conversations) || [];
    if (!state.agentConvId && list.length) state.agentConvId = list[0].id;
    var exists = list.some(function (item) { return item.id === state.agentConvId; });
    if (state.agentConvId && !exists) {
      state.agentConvId = list.length ? list[0].id : '';
      state.agentConv = null;
      state.agentDetails = {};
    }
  }
  async function loadAgentConversation(id) {
    var data = await api('GET', '/api/console/agent/conversations/' + encodeURIComponent(id));
    state.agentConv = data.conversation;
    var details = {};
    var runs = (data.conversation && data.conversation.runs) || [];
    if (state.agentRunFocus && !runs.some(function (run) { return run.runId === state.agentRunFocus; })) {
      state.agentRunFocus = '';
    }
    var last = runs.length ? runs[runs.length - 1] : null;
    var pending = (last && last.pending) || [];
    for (var i = 0; i < pending.length; i++) {
      var invId = pending[i].invocationId || '';
      try {
        if (invId.indexOf('bridge-') === 0) {
          details[invId] = await api('GET', '/api/console/agent/bridge/jobs/' + encodeURIComponent(invId));
        } else {
          details[invId] = await api('GET', '/api/console/capabilities/invocations/' + encodeURIComponent(invId));
        }
      } catch (_) {}
    }
    state.agentDetails = details;
  }
  async function loadHealth() { state.health = await api('GET', '/api/console/health'); }
  async function loadTasks() { state.tasks = await api('GET', '/api/console/tasks'); }
  async function loadUpdates() {
    state.updates = await api('GET', '/api/console/updates');
    await refreshUpdateBadge();
  }
  async function loadEvents() { state.events = await api('GET', '/api/console/events'); }
  async function loadIntegrations() {
    var results = await Promise.all([
      api('GET', '/api/console/integrations/tokens'),
      api('GET', '/api/console/integrations/webhooks')
    ]);
    state.integrations = { tokens: results[0], webhooks: results[1] };
  }
  async function loadRouting() {
    var results = await Promise.all([
      api('GET', '/api/console/routing'),
      api('GET', '/api/console/routing/domain-requests')
    ]);
    state.routing = results[0];
    state.routingDomainRequests = (results[1] && results[1].requests) || [];
    state.routingDomainRequestsError = '';
  }
  async function loadAudit(reset) {
    var params = new URLSearchParams();
    params.set('limit', '50');
    if (state.auditAction) params.set('action', state.auditAction);
    if (!reset && state.audit && state.audit.nextBeforeId) params.set('beforeId', String(state.audit.nextBeforeId));
    var res = await api('GET', '/api/console/audit?' + params.toString());
    var items = (res && res.events) || [];
    if (reset || !state.audit) {
      state.audit = { events: items, hasMore: !!(res && res.hasMore), nextBeforeId: (res && res.nextBeforeId) || null };
    } else {
      state.audit = { events: state.audit.events.concat(items), hasMore: !!(res && res.hasMore), nextBeforeId: (res && res.nextBeforeId) || null };
    }
  }

  async function ensureRouteData(route) {
    state.routeError = '';
    try {
      if (route === 'overview') { await Promise.all([state.overview ? null : loadOverview(), loadThemes().catch(function () {})]); }
      else if (route === 'appearance') { await loadThemes(); }
      else if (route === 'extensions') {
        await Promise.all([loadKernel(), loadApps(), state.overview ? null : loadOverview()]);
        var extAccount = state.overview && state.overview.account;
        if (extAccount && extAccount.instanceAdmin) {
          try { await loadProfile(); } catch (_) {}
        }
      }
      else if (route === 'content') { state.contentError = ''; await loadContent(); }
      else if (route === 'media') { state.mediaError = ''; await loadMedia(); }
      else if (route === 'settings') {
        await Promise.all([loadSettings(), state.overview ? null : loadOverview()]);
        var settingsAccount = state.overview && state.overview.account;
        if (settingsAccount && settingsAccount.instanceAdmin) {
          try { await loadBackup(); state.backupError = ''; }
          catch (backupErr) { state.backupError = backupErr && backupErr.message ? backupErr.message : String(backupErr); }
          try { await loadSmtp(); } catch (_) { state.smtp = null; }
          try { await loadProfile(); } catch (_) { state.profile = null; }
        }
      }
      else if (route === 'section') { await loadSections(); }
      else if (route === 'agent') {
        state.agentError = '';
        state.agentGatewayForm = null;
        state.agentContextForm = null;
        state.agentSchedForm = null;
        state.agentBridgeForm = { name: '' };
        state.agentBridgeToken = '';
        state.agentTestResult = null;
        state.agentSearch = '';
        state.agentStatusFilter = 'all';
        state.agentRenaming = false;
        state.agentRenameDraft = '';
        state.agentRunFocus = '';
        await loadAgent();
        if (state.agentConvId) {
          try { await loadAgentConversation(state.agentConvId); }
          catch (convErr) { state.agentConv = null; state.agentDetails = {}; }
        } else {
          state.agentConv = null;
          state.agentDetails = {};
        }
      }
      else if (route === 'tools') {
        state.toolsError = '';
        state.toolDetail = null;
        state.toolForm = null;
        await loadTools();
      }
      else if (route === 'health') {
        state.healthError = '';
        await loadHealth();
      }
      else if (route === 'health') {
        state.healthError = '';
        await loadHealth();
      }
      else if (route === 'updates') {
        state.updatesError = '';
        state.updatesResultError = '';
        state.rollbackNote = '';
        state.rollbackReport = null;
        state.updatesLastManifestRaw = null;
        await loadUpdates();
      }
      else if (route === 'tasks') {
        state.tasksError = '';
        await loadTasks();
      }
      else if (route === 'events') {
        state.eventsError = '';
        await loadEvents();
      }
      else if (route === 'integrations') {
        state.integrationsError = '';
        state.integrationReveal = null;
        state.integrationTokenForm = { name: '', scopes: ['events.read'], expiresInSecs: 86400 };
        state.integrationWebhookForm = { webhookId: '', name: '', url: '', eventKinds: [], enabled: true };
        await loadIntegrations();
      }
      else if (route === 'routing') {
        state.routingError = '';
        state.routingPreview = null;
        state.routingPreviewError = '';
        await loadRouting();
        state.routingDraft = routingDraftFrom(state.routing);
        var firstBinding = ((state.routing && state.routing.table && state.routing.table.bindings) || [])[0] || null;
        state.routingPreviewHost = (firstBinding && firstBinding.host && firstBinding.host !== '*') ? firstBinding.host : (location.host || 'localhost');
        state.routingPreviewMethod = 'GET';
        state.routingPreviewPath = '/';
      }
      else if (route === 'audit') {
        state.auditError = '';
        await loadAudit(true);
      }
    } catch (err) {
      state.routeError = err && err.message ? err.message : String(err);
    }
  }

  function navigate(route, sectionId) {
    if (route === 'section') {
      if (!sectionId) route = 'overview';
    } else if (!VIEWS[route]) {
      route = 'overview';
    }
    if (state.palette.open) closePalette();
    var nextHash = route === 'section' ? '#/section/' + encodeURIComponent(sectionId) : '#/' + route;
    if (location.hash !== nextHash) history.replaceState(null, '', nextHash);
    state.route = route;
    state.sectionId = route === 'section' ? sectionId : null;
    state.routeError = '';
    render();
    var expectedRoute = state.route;
    var expectedSection = state.sectionId;
    ensureRouteData(route).then(function () {
      if (state.route === expectedRoute && state.sectionId === expectedSection) render();
    });
  }

  /* -------------------- 渲染：外壳 -------------------- */

  function render() {
    clear(root);
    root.appendChild(renderSide());
    var main = h('div', { class: 'main' }, renderTopbar(), h('div', { class: 'content' }, updateBanner(), renderView()));
    root.appendChild(main);
  }

  function updateBanner() {
    if (!isInstanceAdmin()) return null;
    var badge = state.updateBadge || {};
    if (!badge.pendingSwitch && !badge.pendingRestart) return null;
    var version = badge.transactionToVersion || '';
    var title;
    var desc;
    if (badge.pendingRestart || badge.transactionStage === 'switched') {
      title = version ? '发布已切换，等待重启完成（v' + version + '）' : '发布已切换，等待重启完成';
      desc = '服务正在重启或等待新进程启动收尾，完成后待切换提示会自动消失。';
    } else {
      title = version ? '新版本 v' + version + ' 已应用，等待切换到新发布并重启' : '新版本已应用，等待切换到新发布并重启';
      desc = badge.switchRequested
        ? '已请求切换重启，服务端即将自动切换发布并重启；页面会自动刷新，也可前往更新页查看进度。'
        : '请前往更新页确认切换到新发布并重启服务。';
    }
    return h('div', { class: 'update-banner', role: 'status' },
      h('div', { class: 'update-banner-body' },
        h('strong', { text: title }),
        h('span', { text: desc })
      ),
      h('button', {
        class: 'btn btn-sm primary', type: 'button', text: '前往更新页',
        onclick: function () { navigate('updates'); }
      })
    );
  }

  function navGroups() {
    var sections = (state.sections && state.sections.sections) || [];
    var facts = [];
    var users = [];
    var others = [];
    sections.forEach(function (sec) {
      var item = { kind: 'section', section: sec };
      if (sec.slot === 'facts') facts.push(item);
      else if (sec.slot === 'users') users.push(item);
      else others.push(item);
    });
    var groups = [
      { label: '工作台', items: [{ kind: 'view', id: 'overview' }, { kind: 'view', id: 'agent' }] },
      {
        label: '管理',
        items: [{ kind: 'view', id: 'content' }, { kind: 'view', id: 'media' }, { kind: 'view', id: 'appearance' }, { kind: 'view', id: 'extensions' }, { kind: 'view', id: 'tools' }].concat(facts)
      },
      { label: '系统', items: [{ kind: 'view', id: 'settings' }, { kind: 'view', id: 'routing' }, { kind: 'view', id: 'integrations' }, { kind: 'view', id: 'updates' }, { kind: 'view', id: 'tasks' }, { kind: 'view', id: 'events' }, { kind: 'view', id: 'health' }, { kind: 'view', id: 'audit' }].concat(users) }
    ];
    if (others.length) groups.push({ label: '插件', items: others });
    return groups;
  }

  function renderSide() {
    var brandName = (state.overview && state.overview.siteName) || BRAND;
    var side = h('aside', { class: 'side' },
      h('div', { class: 'side-brand' },
        h('div', { class: 'brand-mark', text: (brandName || 'H').trim().charAt(0).toUpperCase() }),
        h('div', { class: 'brand-text' }, h('strong', { text: brandName }), h('span', { text: '站点控制台' }))
      )
    );
    var scroll = h('div', { class: 'nav-scroll' });
    navGroups().forEach(function (group) {
      scroll.appendChild(h('div', { class: 'nav-label', text: group.label }));
      group.items.forEach(function (item) {
        if (item.kind === 'section') {
          var sec = item.section;
          scroll.appendChild(h('button', {
            class: 'nav-item' + (state.route === 'section' && state.sectionId === sec.pluginId ? ' is-active' : ''),
            type: 'button',
            title: '插件视图 · ' + sec.pluginId,
            onclick: function () { navigate('section', sec.pluginId); }
          }, svgIcon(sec.slot === 'users' ? 'users' : 'content'), h('span', { text: sec.title })));
          return;
        }
        var navChildren = [svgIcon(item.id), h('span', { text: VIEWS[item.id].title })];
        if (item.id === 'updates') {
          var badge = state.updateBadge || {};
          var badgeCount = typeof badge.count === 'number' ? badge.count : 0;
          if (isInstanceAdmin() && badgeCount > 0) {
            navChildren.push(h('span', {
              class: 'nav-badge ' + (badge.tone === 'warn' ? 'warn' : 'danger'),
              text: String(badgeCount),
              title: '有待处理的更新'
            }));
          }
        }
        scroll.appendChild(h('button', {
          class: 'nav-item' + (state.route === item.id ? ' is-active' : ''),
          type: 'button',
          onclick: function () { navigate(item.id); }
        }, navChildren));
      });
    });
    side.appendChild(scroll);

    var account = state.overview && state.overview.account;
    var ws = state.overview && state.overview.workspace;
    var userName = (account && account.username) || root.getAttribute('data-user') || '';
    var foot = h('div', { class: 'side-foot' },
      h('a', { class: 'side-link', href: '/workspace' }, svgIcon('external'), h('span', { text: '打开工作区' })),
      h('a', { class: 'side-link', href: '/studio' }, svgIcon('external'), h('span', { text: '创作台' })),
      h('a', { class: 'side-link', href: '/account' }, svgIcon('external'), h('span', { text: '账户设置' })),
      h('div', { class: 'account' },
        h('div', { class: 'avatar', text: (userName || '?').charAt(0).toUpperCase() }),
        h('div', { class: 'account-text' },
          h('strong', { text: (account && (account.displayName || account.username)) || userName }),
          h('span', { text: (ws && ws.name) || root.getAttribute('data-workspace') || '' })
        ),
        h('button', {
          class: 'icon-btn', type: 'button', title: '退出登录', 'aria-label': '退出登录',
          onclick: logout
        }, svgIcon('logout'))
      )
    );
    side.appendChild(foot);
    return side;
  }

  function viewMeta() {
    if (state.route === 'section') {
      var sec = activeSection();
      return { section: '插件视图', title: sec ? sec.title : '插件视图' };
    }
    return VIEWS[state.route];
  }

  function renderTopbar() {
    var meta = viewMeta();
    return h('header', { class: 'topbar' },
      h('div', { class: 'crumbs' }, h('span', { text: meta.section }), h('span', { text: '/' }), h('strong', { text: meta.title })),
      h('div', { class: 'topbar-spacer' }),
      h('button', { class: 'search-trigger', type: 'button', 'aria-label': '搜索与命令', onclick: openPalette },
        svgIcon('search'), h('span', { class: 'search-label', text: '搜索与命令' }), h('kbd', { text: 'Ctrl K' })),
      h('button', {
        class: 'top-btn', type: 'button', title: '切换界面语言（中 / EN）', 'aria-label': '切换界面语言',
        text: (window.HivePostI18n ? window.HivePostI18n.label() : 'EN'),
        onclick: function () { if (window.HivePostI18n) window.HivePostI18n.toggle(); }
      }),
      h('button', {
        class: 'top-btn', type: 'button', title: currentScheme() === 'dark' ? '切换为浅色' : '切换为深色',
        'aria-label': '切换亮/暗', onclick: toggleScheme
      }, svgIcon(currentScheme() === 'dark' ? 'sun' : 'moon')),
      h('a', { class: 'top-btn top-link', href: '/workspace' }, svgIcon('external'), h('span', { text: '工作区' }))
    );
  }

  function pageHead(section, title, sub) {
    return h('div', { class: 'page-head' },
      h('p', { class: 'eyebrow', text: section }),
      h('h1', { text: title }),
      sub ? h('p', { class: 'page-sub', text: sub }) : null
    );
  }

  function renderView() {
    if (state.route === 'section') return viewSection();
    if (state.route === 'content') return viewContent();
    if (state.route === 'media') return viewMedia();
    if (state.route === 'appearance') return viewAppearance();
    if (state.route === 'extensions') return viewExtensions();
    if (state.route === 'tools') return viewTools();
    if (state.route === 'agent') return viewAgent();
    if (state.route === 'settings') return viewSettings();
    if (state.route === 'routing') return viewRouting();
    if (state.route === 'tasks') return viewTasks();
    if (state.route === 'events') return viewEvents();
    if (state.route === 'integrations') return viewIntegrations();
    if (state.route === 'health') return viewHealth();
    if (state.route === 'updates') return viewUpdates();
    if (state.route === 'audit') return viewAudit();
    return viewOverview();
  }

  /* -------------------- 加载态：统一骨架屏 / 错误态 -------------------- */

  function retryCurrentRoute() {
    var route = state.route;
    state.routeError = '';
    render();
    ensureRouteData(route).then(function () {
      if (state.route === route) render();
    });
  }

  function skeletonLine(width) {
    return h('span', { class: 'skeleton skeleton-line' + (width ? ' ' + width : ''), 'aria-hidden': 'true' });
  }

  function skeletonRow() {
    return h('div', { class: 'skeleton-row' },
      skeletonLine('skeleton-row-label'), skeletonLine('is-long')
    );
  }

  function skeletonKind(kind) {
    var wrap;
    var i;
    if (kind === 'overview') {
      var stats = h('div', { class: 'skeleton-stats' });
      for (i = 0; i < 4; i += 1) {
        stats.appendChild(h('div', { class: 'card skeleton-stat' },
          skeletonLine('is-short'), skeletonLine('is-title'), skeletonLine('is-mid')
        ));
      }
      var panels = h('div', { class: 'grid two-col' });
      [4, 3].forEach(function (rows) {
        var panel = h('div', { class: 'card skeleton-panel' }, skeletonLine('is-title'), skeletonLine('is-short'));
        for (var j = 0; j < rows; j += 1) panel.appendChild(skeletonRow());
        panels.appendChild(panel);
      });
      return h('div', { class: 'skeleton-wrap' }, stats, panels);
    }
    if (kind === 'table' || kind === 'table-inline') {
      var tableBody = h('div', { class: 'skeleton-card-stack' },
        skeletonLine('is-title'), skeletonLine('is-short'),
        h('div', { class: 'skeleton-table-head' }, skeletonLine('is-short'), skeletonLine(), skeletonLine())
      );
      for (i = 0; i < 5; i += 1) {
        tableBody.appendChild(h('div', { class: 'skeleton-table-row' },
          skeletonLine('is-mid'), skeletonLine('is-short'), skeletonLine('is-short')
        ));
      }
      if (kind === 'table-inline') return tableBody;
      return h('div', { class: 'skeleton-wrap' }, h('div', { class: 'card skeleton-card' }, tableBody));
    }
    if (kind === 'grid') {
      var grid = h('div', { class: 'skeleton-grid' });
      for (i = 0; i < 6; i += 1) {
        grid.appendChild(h('div', { class: 'skeleton-media-card' },
          h('span', { class: 'skeleton skeleton-media-thumb', 'aria-hidden': 'true' }),
          h('div', { class: 'skeleton-media-body' },
            skeletonLine('is-mid'), skeletonLine('is-short'), skeletonLine('is-long')
          )
        ));
      }
      return h('div', { class: 'skeleton-wrap' }, grid);
    }
    if (kind === 'form') {
      wrap = h('div', { class: 'skeleton-wrap' });
      for (i = 0; i < 2; i += 1) {
        wrap.appendChild(h('div', { class: 'card skeleton-panel' },
          skeletonLine('is-title'), skeletonLine('is-short'), skeletonRow(), skeletonRow()
        ));
      }
      return wrap;
    }
    if (kind === 'list') {
      var list = h('div', { class: 'card skeleton-card skeleton-card-stack' },
        skeletonLine('is-title'), skeletonLine('is-short')
      );
      for (i = 0; i < 4; i += 1) {
        list.appendChild(h('div', { class: 'skeleton-list-item' },
          h('span', { class: 'skeleton skeleton-avatar', 'aria-hidden': 'true' }),
          h('div', { class: 'skeleton-list-body' }, skeletonLine('is-mid'), skeletonLine('is-short'))
        ));
      }
      return h('div', { class: 'skeleton-wrap' }, list);
    }
    wrap = h('div', { class: 'skeleton-wrap' });
    for (i = 0; i < 3; i += 1) {
      wrap.appendChild(h('div', { class: 'card skeleton-panel' },
        skeletonLine('is-title'), skeletonLine('is-short'), skeletonRow(), skeletonRow()
      ));
    }
    return wrap;
  }

  function skeletonInline(message) {
    return h('div', { class: 'skeleton-inline', role: 'status', 'aria-busy': 'true', 'aria-live': 'polite' },
      skeletonLine('is-short'), skeletonLine('is-long'), skeletonLine('is-mid'),
      h('p', { class: 'skeleton-caption', text: message || '加载中…' })
    );
  }

  function skeletonView(kind, message) {
    return h('div', { class: 'skeleton-view', role: 'status', 'aria-busy': 'true', 'aria-live': 'polite' },
      skeletonKind(kind || 'cards'),
      h('p', { class: 'skeleton-caption', text: message || '加载中…' })
    );
  }

  function errorStateCard(message, asCard) {
    return h('div', { class: (asCard ? 'card ' : '') + 'state-card error-state', role: 'alert' },
      h('h2', { class: 'state-card-title', text: '加载失败' }),
      h('p', { class: 'state-card-desc', text: message || '请求失败' }),
      h('div', { class: 'state-card-actions' },
        h('button', { class: 'btn btn-sm', type: 'button', text: '重试', onclick: retryCurrentRoute })
      )
    );
  }

  function loadingCard(message, kind) {
    if (state.routeError) return errorStateCard(state.routeError, true);
    return skeletonView(kind || 'cards', message);
  }

  /* -------------------- 批量操作框架 -------------------- */

  function batchSelectionIds(map) {
    var list = [];
    Object.keys(map || {}).forEach(function (key) {
      if (map[key]) list.push(key);
    });
    return list;
  }

  function batchSelectionPrune(map, valid) {
    var keep = {};
    Object.keys(map || {}).forEach(function (key) {
      if (map[key] && valid[key]) keep[key] = true;
    });
    return keep;
  }

  function createBatchBar(options) {
    var selectAll = options.showSelectAll === false ? null : h('input', {
      class: 'batch-check', type: 'checkbox',
      'aria-label': options.selectAllLabel || '全选当前列表'
    });
    var countLabel = h('span', { class: 'batch-count' });
    var actionsWrap = h('div', { class: 'batch-actions' });
    (options.actions || []).forEach(function (action) {
      actionsWrap.appendChild(h('button', {
        class: 'btn btn-sm' + (action.danger ? ' danger' : ''),
        type: 'button', text: action.label,
        onclick: action.run
      }));
    });
    if (selectAll) {
      selectAll.addEventListener('change', function () { options.onToggleAll(selectAll.checked); });
    }
    var el = h('div', {
      class: 'batch-bar', role: 'region', 'aria-label': options.label || '批量操作'
    });
    if (selectAll) {
      el.appendChild(h('label', { class: 'check batch-all' },
        selectAll, h('span', { text: options.selectAllLabel || '全选当前列表' })));
    }
    el.appendChild(countLabel);
    el.appendChild(h('span', { class: 'spacer' }));
    el.appendChild(actionsWrap);
    function update(selectedCount, total, busy) {
      var en = settingsUiLang() === 'en';
      countLabel.textContent = (en ? 'Selected ' : '已选 ') + selectedCount + ' / ' + total;
      if (selectAll) {
        selectAll.checked = total > 0 && selectedCount === total;
        selectAll.indeterminate = selectedCount > 0 && selectedCount < total;
        selectAll.disabled = total === 0 || !!busy;
      }
      Array.prototype.forEach.call(actionsWrap.children, function (btn) {
        btn.disabled = selectedCount === 0 || !!busy;
      });
    }
    return { el: el, update: update };
  }

  async function runBatchItems(items, worker, labelFn) {
    var result = { succeeded: [], failures: [] };
    for (var i = 0; i < items.length; i += 1) {
      var item = items[i];
      var label = labelFn ? labelFn(item) : String(i + 1);
      try {
        await worker(item);
        result.succeeded.push(label);
      } catch (err) {
        result.failures.push({ label: label, message: (err && err.message) || String(err) });
      }
    }
    return result;
  }

  function showBatchResultDialog(options) {
    var failures = options.failures || [];
    var rows = failures.slice(0, 20).map(function (item) {
      return [item.label || '—', item.message || '失败'];
    });
    if (failures.length > 20) rows.push(['其余', '还有 ' + (failures.length - 20) + ' 项失败']);
    return showConfirmDialog({
      title: options.title || '批量操作部分失败',
      desc: options.desc,
      rows: rows,
      confirmText: '知道了',
      confirmOnly: true
    });
  }

  async function reportBatchOutcome(actionZh, result, unitZh, actionEn, unitEn) {
    var en = settingsUiLang() === 'en';
    var total = result.succeeded.length + result.failures.length;
    if (!result.failures.length) {
      toast(en ? (actionEn + ' ' + total + ' ' + unitEn) : ('已' + actionZh + ' ' + total + ' ' + unitZh), 'success');
      return;
    }
    var desc = en
      ? (actionEn + ': ' + result.succeeded.length + ' succeeded, ' + result.failures.length + ' failed.')
      : ('批量' + actionZh + '：成功 ' + result.succeeded.length + ' ' + unitZh + '，失败 ' + result.failures.length + ' ' + unitZh + '。');
    toast(desc, 'error');
    await showBatchResultDialog({ desc: desc, failures: result.failures });
  }

  /* -------------------- 视图：总览 -------------------- */

  function statCard(label, value, note) {
    return h('div', { class: 'card stat' },
      h('div', { class: 'stat-label', text: label }),
      h('div', { class: 'stat-value', text: value }),
      h('div', { class: 'stat-note', text: note || '' })
    );
  }

  function kvRow(label, value, badge) {
    var dd = h('dd', null, h('span', { text: value || '—' }));
    if (badge) {
      dd.appendChild(document.createTextNode(' '));
      dd.appendChild(h('span', { class: 'badge muted', text: badge }));
    }
    return h('div', { class: 'row' }, h('dt', { text: label }), dd);
  }

  function actionRow(title, desc, label, onclick) {
    return h('div', { class: 'item' },
      h('div', { class: 'item-body' }, h('div', { class: 'item-title-row' }, h('h3', { class: 'item-title', text: title })), h('p', { class: 'item-desc', text: desc })),
      h('div', { class: 'item-actions' }, h('button', { class: 'btn ghost btn-sm', type: 'button', text: label, onclick: onclick }))
    );
  }

  function roleLabel(role) {
    return { workspace_owner: '所有者', workspace_admin: '管理员', workspace_editor: '编辑', workspace_viewer: '只读' }[role] || role || '';
  }

  function activeThemeObj() {
    var data = state.themes;
    if (!data || !Array.isArray(data.themes)) return null;
    return data.themes.find(function (t) { return t.id === data.activeThemeId; }) || data.themes[0] || null;
  }

  function viewOverview() {
    var wrap = h('div', null, pageHead('工作台', '总览', '站点概况与常用入口。'));
    var o = state.overview;
    if (!o) {
      wrap.appendChild(loadingCard('正在读取站点概况…', 'overview'));
      return wrap;
    }
    var active = activeThemeObj();
    wrap.appendChild(h('div', { class: 'grid stats' },
      statCard('插件', o.stats.pluginsEnabled + ' / ' + o.stats.pluginsInstalled, '已启用 / 已安装'),
      statCard('主题', String(o.stats.themes), active ? active.name : '—'),
      statCard('应用', String(o.stats.apps), '应用目录'),
      statCard('版本', o.version || '—', o.brand + ' 服务器')
    ));

    var dl = h('dl', { class: 'rows' },
      kvRow('站点名称', o.siteName),
      kvRow('产品', o.brand),
      kvRow('工作区', (o.workspace && o.workspace.name) || '—', roleLabel(o.workspace && o.workspace.role)),
      kvRow('账号', (o.account && o.account.username) || '—', o.account && o.account.instanceAdmin ? '实例管理员' : '成员')
    );
    var siteCard = h('section', { class: 'card' }, h('h2', { class: 'card-title', text: '站点' }), h('p', { class: 'card-desc', text: '当前站点与工作区信息。' }), dl);

    var actions = h('div', { class: 'item-list' },
      actionRow('选择主题', '切换站点外观，调整主题选项', '去外观', function () { navigate('appearance'); }),
      actionRow('插件与应用', '启用、停用插件，查看应用目录', '去扩展', function () { navigate('extensions'); }),
      actionRow('站点资料', '修改站点名称，查看账号信息', '去设置', function () { navigate('settings'); })
    );
    var quickCard = h('section', { class: 'card' }, h('h2', { class: 'card-title', text: '快捷操作' }), h('p', { class: 'card-desc', text: '常用入口，一步直达。' }), actions);

    wrap.appendChild(h('div', { class: 'grid two-col' }, siteCard, quickCard));
    return wrap;
  }

  /* -------------------- 视图：插件面板（console-section） -------------------- */

  function viewSection() {
    var sec = activeSection();
    var wrap = h('div', null, pageHead(
      '插件视图',
      sec ? sec.title : '插件视图',
      sec ? ('由「' + (sec.pluginName || sec.pluginId) + '」提供 · 槽位 ' + sec.slot + ' · 在沙箱内运行，只能通过宿主桥读取数据。') : ''
    ));
    if (!state.sections) {
      wrap.appendChild(loadingCard('正在读取插件视图…', 'cards'));
      return wrap;
    }
    if (!sec) {
      wrap.appendChild(h('section', { class: 'card' },
        h('h2', { class: 'card-title', text: '视图不可用' }),
        h('p', { class: 'card-desc', text: '这个视图来自插件声明，可能插件已停用或卸载。' }),
        h('div', { class: 'card-foot' }, h('span', { class: 'spacer' }),
          h('button', { class: 'btn btn-sm', type: 'button', text: '去扩展查看插件', onclick: function () { navigate('extensions'); } }))
      ));
      return wrap;
    }
    var baseSrc = '/console/plugin/' + encodeURIComponent(sec.pluginId);
    var frame = h('iframe', {
      class: 'plugin-frame',
      title: sec.title,
      sandbox: 'allow-scripts',
      referrerpolicy: 'no-referrer',
      src: baseSrc,
      'data-plugin': sec.pluginId
    });
    var meta = h('div', { class: 'plugin-frame-meta' },
      h('span', { class: 'badge accent', text: (sec.pluginName || sec.pluginId) + ' · v' + (sec.version || '0') }),
      h('span', { class: 'badge', text: '槽位 ' + sec.slot }),
      h('span', { class: 'item-meta', text: '只读沙箱桥：' + (((sec.apis || []).join('、')) || '无接口') }),
      h('span', { class: 'spacer' }),
      h('button', {
        class: 'btn btn-sm', type: 'button', text: '刷新',
        onclick: function () { frame.src = baseSrc + '?t=' + Date.now(); }
      })
    );
    wrap.appendChild(h('section', { class: 'card plugin-card' }, meta, h('div', { class: 'plugin-frame-wrap' }, frame)));
    return wrap;
  }

  function showConfirmDialog(options) {
    return new Promise(function (resolve) {
      var backdrop = h('div', { class: 'modal-backdrop', role: 'presentation' });
      var dialog = h('div', {
        class: 'modal', role: 'dialog', 'aria-modal': 'true',
        'aria-label': options.title || '确认操作'
      });
      dialog.appendChild(h('h2', { class: 'modal-title', text: options.title || '确认操作' }));
      if (options.desc) dialog.appendChild(h('p', { class: 'modal-desc', text: options.desc }));
      if (options.rows && options.rows.length) {
        var dl = h('dl', { class: 'rows modal-rows' });
        options.rows.forEach(function (row) { dl.appendChild(kvRow(row[0], row[1])); });
        dialog.appendChild(dl);
      }
      if (options.warning) dialog.appendChild(h('p', { class: 'modal-warning', text: options.warning }));
      var cancelBtn = h('button', { class: 'btn ghost', type: 'button', text: '取消' });
      var confirmBtn = h('button', {
        class: 'btn ' + (options.danger ? 'danger' : 'primary'),
        type: 'button', text: options.confirmText || '确认'
      });
      var foot = h('div', { class: 'card-foot modal-foot' }, h('span', { class: 'spacer' }));
      if (!options.confirmOnly) foot.appendChild(cancelBtn);
      foot.appendChild(confirmBtn);
      dialog.appendChild(foot);
      backdrop.appendChild(dialog);

      function finish(result) {
        document.removeEventListener('keydown', onKey);
        if (backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
        resolve(result);
      }
      function onKey(event) {
        if (event.key === 'Escape') { event.preventDefault(); finish(false); }
      }
      cancelBtn.addEventListener('click', function () { finish(false); });
      confirmBtn.addEventListener('click', function () { finish(true); });
      backdrop.addEventListener('mousedown', function (event) {
        if (event.target === backdrop) finish(false);
      });
      document.addEventListener('keydown', onKey);
      document.body.appendChild(backdrop);
      confirmBtn.focus();
    });
  }

  function usersManageSummary(params) {
    var action = String(params.action || '');
    var username = String(params.username || '').trim();
    var roleLabelOf = function (role) {
      if (role === 'instance_admin') return '实例管理员';
      if (role === 'user') return '普通用户';
      return String(role || '—');
    };
    if (action === 'create') {
      if (!username || !params.password || !params.role) return null;
      var createRows = [['用户名', username], ['角色', roleLabelOf(params.role)], ['初始密码', '••••••••（已隐藏）']];
      if (params.email) createRows.push(['邀请邮箱', String(params.email)]);
      return {
        title: '创建账号',
        desc: params.email ? '将在本站创建新账号，并向填写的邮箱发送一次性邀请/设置口令链接。' : '将在本站创建新账号；创建后该账号可立即用所设密码登录。',
        rows: createRows,
        confirmText: '创建账号'
      };
    }
    if (action === 'set-role') {
      if (!username || !params.role) return null;
      return {
        title: '修改账号角色',
        rows: [['用户名', username], ['新角色', roleLabelOf(params.role)]],
        confirmText: '保存角色'
      };
    }
    if (action === 'set-password') {
      if (!username || !params.password) return null;
      return {
        title: '重置账号密码',
        desc: '重置后该账号的现有会话将失效，需要使用新密码重新登录。',
        rows: [['用户名', username], ['新密码', '••••••••（已隐藏）']],
        confirmText: '重置密码'
      };
    }
    if (action === 'set-disabled') {
      if (!username || typeof params.disabled !== 'boolean') return null;
      return {
        title: params.disabled ? '禁用账号' : '启用账号',
        rows: [['用户名', username], ['操作', params.disabled ? '禁用（其会话立即失效）' : '重新启用']],
        confirmText: params.disabled ? '禁用账号' : '启用账号',
        danger: !!params.disabled
      };
    }
    if (action === 'delete') {
      if (!username) return null;
      return {
        title: '删除账号',
        rows: [['用户名', username]],
        confirmText: '删除账号',
        danger: true,
        warning: '删除后不可恢复；不能删除当前登录账号或最后一个实例管理员。'
      };
    }
    return null;
  }

  function respondRpc(source, payload) {
    if (!source) return;
    try {
      var message = { type: 'tl-console-rpc-result', id: payload.id, ok: Boolean(payload.ok) };
      if (payload.ok) message.data = payload.data;
      else { message.error = payload.error || '宿主拒绝调用'; if (payload.code) message.code = payload.code; }
      source.postMessage(message, '*');
    } catch (_) { /* 忽略失效 iframe */ }
  }

  function handleSectionRpc(frame, data) {
    var source = frame.contentWindow;
    if (!source) return;
    var pluginId = frame.getAttribute('data-plugin') || '';
    var sec = null;
    var list = (state.sections && state.sections.sections) || [];
    for (var i = 0; i < list.length; i++) {
      if (list[i].pluginId === pluginId) { sec = list[i]; break; }
    }
    var apiName = String(data.api || '');
    if (!sec || (sec.apis || []).indexOf(apiName) === -1) {
      respondRpc(source, { id: data.id, ok: false, error: '插件未声明控制台接口：' + (apiName || '?'), code: 'console.rpc.denied' });
      return;
    }
    if (apiName === 'facts.read') {
      var params = data.params || {};
      var query = new URLSearchParams();
      if (params.search) query.set('search', String(params.search));
      if (params.type) query.set('type', String(params.type));
      query.set('page', String(params.page || 1));
      query.set('pageSize', String(params.pageSize || 25));
      api('GET', '/api/facts?' + query.toString()).then(function (res) {
        respondRpc(source, { id: data.id, ok: true, data: res });
      }).catch(function (err) {
        respondRpc(source, { id: data.id, ok: false, error: err.message || String(err) });
      });
      return;
    }
    if (apiName === 'users.read') {
      var account = state.overview && state.overview.account;
      if (!account || !account.instanceAdmin) {
        respondRpc(source, { id: data.id, ok: false, error: '仅实例管理员可查看账号列表', code: 'console.rpc.forbidden' });
        return;
      }
      api('GET', '/api/platform/admin/accounts').then(function (res) {
        var accounts = (res && res.accounts) || [];
        var users = accounts.map(function (item) {
          var copy = {};
          Object.keys(item).forEach(function (key) { copy[key] = item[key]; });
          if (!copy.capabilities) copy.capabilities = [];
          return copy;
        });
        respondRpc(source, {
          id: data.id, ok: true,
          data: {
            users: users,
            roles: [{ id: 'instance_admin', label: '实例管理员' }, { id: 'user', label: '普通用户' }],
            canManage: true,
            me: account.username
          }
        });
      }).catch(function (err) {
        respondRpc(source, { id: data.id, ok: false, error: err.message || String(err) });
      });
      return;
    }
    if (apiName === 'users.manage') {
      var manageAccount = state.overview && state.overview.account;
      if (!manageAccount || !manageAccount.instanceAdmin) {
        respondRpc(source, { id: data.id, ok: false, error: '仅实例管理员可管理账号', code: 'console.rpc.forbidden' });
        return;
      }
      var manageParams = data.params || {};
      if (!usersManageSummary(manageParams)) {
        respondRpc(source, { id: data.id, ok: false, error: '不支持的账号操作', code: 'console.users' });
        return;
      }
      showConfirmDialog(usersManageSummary(manageParams)).then(function (confirmed) {
        if (!confirmed) {
          respondRpc(source, { id: data.id, ok: false, error: '用户已取消', code: 'user.cancelled' });
          return;
        }
        api('POST', '/api/console/users/manage', manageParams).then(function (res) {
          respondRpc(source, { id: data.id, ok: true, data: res });
        }).catch(function (err) {
          respondRpc(source, { id: data.id, ok: false, error: err.message || String(err), code: err.code });
        });
      });
      return;
    }
    respondRpc(source, {
      id: data.id, ok: false,
      error: '控制台桥暂不支持该接口（' + apiName + '）',
      code: 'console.rpc.readonly'
    });
  }

  window.addEventListener('message', function (event) {
    var data = event.data || {};
    if (data.type !== 'tl-console-rpc') return;
    var frames = document.querySelectorAll('iframe.plugin-frame');
    for (var i = 0; i < frames.length; i++) {
      if (frames[i].contentWindow === event.source) {
        handleSectionRpc(frames[i], data);
        return;
      }
    }
  });

  /* -------------------- 视图：媒体库 -------------------- */

  function formatBytes(bytes) {
    var value = Number(bytes || 0);
    if (value < 1024) return value + ' B';
    if (value < 1024 * 1024) return (value / 1024).toFixed(1) + ' KB';
    return (value / 1024 / 1024).toFixed(2) + ' MiB';
  }

  async function reloadMedia() {
    state.mediaError = '';
    try { await loadMedia(); } catch (err) { state.mediaError = (err && err.message) || String(err); }
    render();
  }

  async function uploadMediaFile(file, alt) {
    var params = new URLSearchParams();
    params.set('filename', file.name || 'upload');
    if (alt) params.set('alt', alt);
    var buffer = await file.arrayBuffer();
    var res = await fetch('/api/console/content/media/upload?' + params.toString(), {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-Hivepost-CSRF': state.csrf
      },
      body: buffer
    });
    var data = null;
    try { data = await res.json(); } catch (_) { data = null; }
    if (res.status === 401) {
      location.replace('/login?next=' + encodeURIComponent('/console'));
      throw new Error('未登录');
    }
    if (!res.ok) throw new Error((data && data.error) || ('上传失败（' + res.status + '）'));
    return data;
  }

  async function saveMediaAlt(asset, alt) {
    try {
      await api('POST', '/api/console/content/media/' + encodeURIComponent(asset.id), { alt: alt });
      toast('媒体信息已保存', 'success');
      await reloadMedia();
    } catch (err) {
      toast((err && err.message) || String(err), 'error');
    }
  }

  async function deleteMediaAsset(asset) {
    var confirmed = await showConfirmDialog({
      title: '删除媒体',
      desc: '删除后不可恢复；仍被内容引用的媒体不能删除（请先在条目中解除引用或使用清理功能）。',
      rows: [['文件', asset.filename], ['摘要', asset.sha256.slice(0, 16) + '…']],
      confirmText: '删除媒体',
      danger: true
    });
    if (!confirmed) return;
    try {
      await api('DELETE', '/api/console/content/media/' + encodeURIComponent(asset.id));
      toast('媒体已删除', 'success');
      await reloadMedia();
    } catch (err) {
      toast((err && err.message) || String(err), 'error');
    }
  }

  async function cleanupUnusedMedia() {
    var confirmed = await showConfirmDialog({
      title: '清理未使用媒体',
      desc: '删除所有未被任何内容引用（封面或正文图片块）的媒体资产与对象文件；已引用媒体保持不变。',
      confirmText: '清理未使用媒体',
      danger: true
    });
    if (!confirmed) return;
    try {
      var result = await api('POST', '/api/console/content/media/cleanup', {});
      toast('已清理 ' + result.removed + ' 个未使用媒体', 'success');
      await reloadMedia();
    } catch (err) {
      toast((err && err.message) || String(err), 'error');
    }
  }

  function currentMediaAssets() {
    return (state.media && state.media.assets) || [];
  }

  async function runMediaBatchDelete() {
    if (state.batchBusy) return;
    var assets = currentMediaAssets().filter(function (asset) {
      return !!state.mediaSelected[asset.id] && !(asset.usedBy > 0);
    });
    if (!assets.length) return;
    var rows = assets.slice(0, 8).map(function (asset) {
      return ['文件', asset.filename + (asset.sha256 ? ' · ' + asset.sha256.slice(0, 12) + '…' : '')];
    });
    if (assets.length > 8) rows.push(['其余', '还有 ' + (assets.length - 8) + ' 个媒体']);
    var confirmed = await showConfirmDialog({
      title: '批量删除媒体',
      desc: '将永久删除选中的 ' + assets.length + ' 个媒体资产及对象文件；仍被内容引用的媒体不能删除。',
      rows: rows,
      confirmText: '删除 ' + assets.length + ' 个媒体',
      danger: true,
      warning: '删除后不可恢复；仅未被任何内容引用的媒体可删除。'
    });
    if (!confirmed) return;
    state.batchBusy = true;
    var result = await runBatchItems(assets, function (asset) {
      return api('DELETE', '/api/console/content/media/' + encodeURIComponent(asset.id));
    }, function (asset) { return asset.filename || asset.id; });
    state.batchBusy = false;
    state.mediaSelected = {};
    await reloadMedia();
    await reportBatchOutcome('删除', result, '项', 'Deleted', 'items');
  }

  function viewMedia() {
    var wrap = h('div', null, pageHead('管理', '媒体', '内容寻址的图片与附件库：上传后生成尺寸变体，内容按 /media/<sha256> 引用。'));
    if (state.mediaError) wrap.appendChild(h('div', { class: 'notice error', text: state.mediaError }));
    var data = state.media;
    if (!data) {
      wrap.appendChild(loadingCard(state.routeError || '正在读取媒体库…', 'grid'));
      return wrap;
    }
    var assets = data.assets || [];
    var usage = data.usage || {};
    var fileInput = h('input', { class: 'input', type: 'file', id: 'media-file', accept: 'image/png,image/jpeg,image/webp,image/gif,application/pdf,text/plain,text/markdown' });
    var altInput = h('input', { class: 'input', id: 'media-alt', maxlength: 300, placeholder: 'alt 文本（可选，用于无障碍与图片回退）' });
    var uploadBtn = h('button', { class: 'btn primary btn-sm', type: 'button', text: '上传媒体' });
    uploadBtn.addEventListener('click', async function () {
      var file = fileInput.files && fileInput.files[0];
      if (!file) { toast('请选择要上传的文件', 'error'); return; }
      if (state.mediaBusy) return;
      state.mediaBusy = true;
      uploadBtn.disabled = true;
      uploadBtn.textContent = '正在上传…';
      try {
        var result = await uploadMediaFile(file, altInput.value.trim());
        toast(result && result.duplicate ? '相同内容已存在，已复用已有媒体' : '媒体已上传', 'success');
        state.mediaBusy = false;
        await reloadMedia();
      } catch (err) {
        state.mediaBusy = false;
        uploadBtn.disabled = false;
        uploadBtn.textContent = '上传媒体';
        toast((err && err.message) || String(err), 'error');
      }
    });
    var cleanupBtn = h('button', { class: 'btn btn-sm', type: 'button', text: '清理未使用媒体', onclick: cleanupUnusedMedia });
    var usageCard = h('section', { class: 'card media-upload-card' },
      h('div', { class: 'card-head' },
        h('div', null,
          h('h2', { class: 'card-title', text: '上传与配额' }),
          h('p', { class: 'card-desc', text: '支持 PNG / JPEG / WebP / GIF 图片（自动生成 480w / 960w 变体）、PDF 与纯文本 / Markdown；单文件最多 8 MiB，拒绝 SVG / HTML 等活动内容。' })),
        h('span', { class: 'badge muted', text: (usage.count || 0) + ' / ' + (usage.maxAssets || 0) + ' · ' + formatBytes(usage.diskBytes || 0) + ' / ' + formatBytes(usage.quotaBytes || 0) })),
      h('div', { class: 'media-upload-row' }, fileInput, altInput, uploadBtn),
      h('div', { class: 'card-foot' },
        h('span', { class: 'saved-note', text: '对象按内容寻址去重存储于站点 data/media/objects/，并随整站备份与回滚点一起保护。' }),
        h('span', { class: 'spacer' }),
        cleanupBtn)
    );
    wrap.appendChild(usageCard);

    var selectableAssets = assets.filter(function (asset) { return !(asset.usedBy > 0); });
    var selectableMap = {};
    selectableAssets.forEach(function (asset) { selectableMap[asset.id] = true; });
    state.mediaSelected = batchSelectionPrune(state.mediaSelected, selectableMap);
    var mediaChecks = {};
    var mediaBatchBar = createBatchBar({
      label: '批量操作媒体',
      selectAllLabel: '全选可删除项',
      actions: [{ label: '批量删除', danger: true, run: runMediaBatchDelete }],
      onToggleAll: function (checked) {
        selectableAssets.forEach(function (asset) {
          if (checked) state.mediaSelected[asset.id] = true;
          else delete state.mediaSelected[asset.id];
        });
        syncMediaBatch();
      }
    });
    function syncMediaBatch() {
      var count = batchSelectionIds(state.mediaSelected).length;
      mediaBatchBar.update(count, selectableAssets.length, state.batchBusy);
      Object.keys(mediaChecks).forEach(function (id) { mediaChecks[id].checked = !!state.mediaSelected[id]; });
    }

    var listCard = h('section', { class: 'card' },
      h('div', { class: 'card-head' },
        h('div', null,
          h('h2', { class: 'card-title', text: '媒体资产' }),
          h('p', { class: 'card-desc', text: assets.length ? ('共 ' + assets.length + ' 个媒体资产') : '媒体库还是空的，先上传一个文件吧。' })))
    );
    if (!assets.length) {
      listCard.appendChild(h('div', { class: 'empty', text: '暂无媒体' }));
    } else {
      listCard.appendChild(mediaBatchBar.el);
      var grid = h('div', { class: 'media-grid' });
      assets.forEach(function (asset) {
        var selectableAsset = !(asset.usedBy > 0);
        var assetCheck = h('input', {
          class: 'batch-check', type: 'checkbox', 'aria-label': '选择媒体',
          disabled: selectableAsset ? null : true,
          title: selectableAsset ? null : '仍被内容引用，无法删除'
        });
        assetCheck.checked = !!state.mediaSelected[asset.id];
        if (selectableAsset) mediaChecks[asset.id] = assetCheck;
        var isImage = (asset.mime || '').indexOf('image/') === 0;
        var thumbChildren = [];
        if (isImage) {
          thumbChildren.push(h('img', { src: asset.url, alt: asset.alt || asset.filename, loading: 'lazy' }));
        } else {
          thumbChildren.push(h('span', { class: 'media-file-kind', text: asset.mime === 'application/pdf' ? 'PDF' : 'TEXT' }));
        }
        var metaBadges = h('div', { class: 'item-title-row' },
          h('span', { class: 'badge accent', text: asset.mime }),
          asset.width && asset.height ? h('span', { class: 'badge muted', text: asset.width + ' × ' + asset.height }) : null,
          h('span', { class: 'badge muted', text: formatBytes(asset.sizeBytes) }),
          h('span', { class: 'badge ' + (asset.usedBy > 0 ? 'ok' : 'muted'), text: asset.usedBy > 0 ? ('已引用 ' + asset.usedBy + ' 处') : '未使用' })
        );
        var altEdit = h('input', { class: 'input', maxlength: 300, value: asset.alt || '', placeholder: 'alt 文本' });
        var copyBtn = h('button', { class: 'btn ghost btn-sm', type: 'button', text: '复制地址' });
        copyBtn.addEventListener('click', function () { copyText(asset.url, copyBtn); });
        var deleteBtn = h('button', {
          class: 'btn ghost btn-sm danger', type: 'button', text: '删除',
          disabled: asset.usedBy > 0 ? true : null,
          title: asset.usedBy > 0 ? '仍被内容引用，无法删除' : null,
          onclick: function () { deleteMediaAsset(asset); }
        });
        var variants = (asset.variants || []).map(function (v) { return v.name + ' ' + v.width + 'w'; }).join(' · ');
        var cardNode = h('article', { class: 'media-card' + (state.mediaSelected[asset.id] ? ' is-selected' : '') },
          h('div', { class: 'media-thumb' }, thumbChildren),
          h('div', { class: 'media-body' },
            h('label', { class: 'media-select-row' }, assetCheck,
              h('span', { text: selectableAsset ? '选择' : '已引用不可删除' })),
            h('div', { class: 'media-title', text: asset.title || asset.filename, title: asset.filename }),
            h('div', { class: 'item-meta mono', text: asset.sha256.slice(0, 16) + '…' }),
            metaBadges,
            variants ? h('div', { class: 'item-meta', text: '变体：' + variants }) : null,
            h('div', { class: 'media-alt-row' }, altEdit,
              h('button', { class: 'btn btn-sm', type: 'button', text: '保存 alt', onclick: function () { saveMediaAlt(asset, altEdit.value); } })),
            h('div', { class: 'media-actions' },
              copyBtn,
              h('a', { class: 'btn ghost btn-sm', href: asset.url, target: '_blank', rel: 'noopener', text: '打开' }),
              deleteBtn)
          )
        );
        assetCheck.addEventListener('change', function () {
          if (assetCheck.checked) state.mediaSelected[asset.id] = true;
          else delete state.mediaSelected[asset.id];
          cardNode.classList.toggle('is-selected', assetCheck.checked);
          syncMediaBatch();
        });
        grid.appendChild(cardNode);
      });
      listCard.appendChild(grid);
      syncMediaBatch();
    }
    wrap.appendChild(listCard);
    return wrap;
  }

  /* -------------------- 视图：内容（类型化内容管理） -------------------- */

  function contentStatusLabel(status) {
    if (status === 'published') return '已发布';
    if (status === 'archived') return '已归档';
    return '草稿';
  }

  function contentStatusClass(status) {
    if (status === 'published') return 'ok';
    if (status === 'archived') return 'warn';
    return 'muted';
  }

  function contentTypeByKey(types, key) {
    var list = types || [];
    for (var i = 0; i < list.length; i++) {
      if (list[i].key === key) return list[i];
    }
    return null;
  }

  function slugifyContent(text) {
    var slug = String(text || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
    if (!slug) slug = 'untitled-' + Date.now().toString(36);
    slug = slug.slice(0, 80).replace(/-+$/g, '');
    return slug || ('untitled-' + Date.now().toString(36));
  }

  async function loadMedia() {
    state.media = await api('GET', '/api/console/content/media');
  }

  async function loadContent() {
    var params = new URLSearchParams();
    var f = state.contentFilters;
    if (f.type) params.set('type', f.type);
    if (f.status) params.set('status', f.status);
    if (f.q) params.set('q', f.q);
    var qs = params.toString();
    state.content = await api('GET', '/api/console/content' + (qs ? '?' + qs : ''));
  }

  async function reloadContent() {
    state.contentError = '';
    try { await loadContent(); } catch (err) { state.contentError = (err && err.message) || String(err); }
    render();
  }

  async function setContentStatus(item, status) {
    try {
      await api('POST', '/api/console/content/entries/' + encodeURIComponent(item.id) + '/status', { status: status });
      toast(status === 'published' ? '内容已发布' : '内容已改为草稿', 'success');
      await reloadContent();
    } catch (err) {
      toast((err && err.message) || String(err), 'error');
    }
  }

  async function deleteContentEntry(item) {
    var confirmed = await showConfirmDialog({
      title: '删除内容',
      desc: '删除后不可恢复；若已发布，公开页面会立即返回 404。',
      rows: [['标题', item.title], ['路径', '/' + item.typeKey + '/' + item.slug]],
      confirmText: '删除内容',
      danger: true
    });
    if (!confirmed) return;
    try {
      await api('DELETE', '/api/console/content/entries/' + encodeURIComponent(item.id));
      toast('内容已删除', 'success');
      await reloadContent();
    } catch (err) {
      toast((err && err.message) || String(err), 'error');
    }
  }

  function currentContentItems() {
    var data = state.content;
    return (data && data.entries && data.entries.items) || [];
  }

  async function runContentBatchStatus(status, actionZh, actionEn) {
    if (state.batchBusy) return;
    var items = currentContentItems().filter(function (item) { return !!state.contentSelected[item.id]; });
    if (!items.length) return;
    state.batchBusy = true;
    var result = await runBatchItems(items, function (item) {
      return api('POST', '/api/console/content/entries/' + encodeURIComponent(item.id) + '/status', { status: status });
    }, function (item) { return item.title || item.id; });
    state.batchBusy = false;
    state.contentSelected = {};
    await reloadContent();
    await reportBatchOutcome(actionZh, result, '项', actionEn, 'items');
  }

  async function runContentBatchDelete() {
    if (state.batchBusy) return;
    var items = currentContentItems().filter(function (item) { return !!state.contentSelected[item.id]; });
    if (!items.length) return;
    var rows = items.slice(0, 8).map(function (item) { return ['标题', item.title || item.id]; });
    if (items.length > 8) rows.push(['其余', '还有 ' + (items.length - 8) + ' 条内容']);
    var confirmed = await showConfirmDialog({
      title: '批量删除内容',
      desc: '将永久删除选中的 ' + items.length + ' 条内容，删除后不可恢复；已发布内容的公开页面会立即返回 404。',
      rows: rows,
      confirmText: '删除 ' + items.length + ' 条内容',
      danger: true,
      warning: '删除后不可恢复；请确认已备份或不再需要这些内容。'
    });
    if (!confirmed) return;
    state.batchBusy = true;
    var result = await runBatchItems(items, function (item) {
      return api('DELETE', '/api/console/content/entries/' + encodeURIComponent(item.id));
    }, function (item) { return item.title || item.id; });
    state.batchBusy = false;
    state.contentSelected = {};
    await reloadContent();
    await reportBatchOutcome('删除', result, '项', 'Deleted', 'items');
  }

  async function deleteContentType(type) {
    var confirmed = await showConfirmDialog({
      title: '删除内容类型',
      desc: '仅未被任何内容使用的自定义类型可删除；字段契约会一并移除。',
      rows: [['类型', type.label + '（' + type.key + '）']],
      confirmText: '删除类型',
      danger: true
    });
    if (!confirmed) return;
    try {
      await api('DELETE', '/api/console/content/types/' + encodeURIComponent(type.key));
      toast('内容类型已删除', 'success');
      await reloadContent();
    } catch (err) {
      toast((err && err.message) || String(err), 'error');
    }
  }

  async function deleteContentTerm(term) {
    var confirmed = await showConfirmDialog({
      title: '删除分类/标签',
      desc: '删除后会从所有内容的分类/标签中移除，但不会删除内容本身。',
      rows: [['名称', term.name], ['标识', term.slug]],
      confirmText: '删除分类/标签',
      danger: true
    });
    if (!confirmed) return;
    try {
      await api('DELETE', '/api/console/content/terms/' + encodeURIComponent(term.id));
      toast('分类/标签已删除', 'success');
      await reloadContent();
    } catch (err) {
      toast((err && err.message) || String(err), 'error');
    }
  }

  function viewContent() {
    var wrap = h('div', null, pageHead('管理', '内容', '类型化内容：文章与页面。草稿仅控制台可见，发布后出现在公开站点。'));
    if (state.contentError) wrap.appendChild(h('div', { class: 'notice error', text: state.contentError }));
    var data = state.content;
    if (!data) {
      wrap.appendChild(loadingCard(state.routeError || '正在读取内容…', 'table'));
      return wrap;
    }
    var types = data.types || [];
    var terms = data.terms || [];
    var items = (data.entries && data.entries.items) || [];
    var f = state.contentFilters;

    var typeFilter = h('select', { class: 'select', 'aria-label': '按类型筛选' },
      h('option', { value: '', selected: f.type ? null : true, text: '全部类型' }),
      types.map(function (t) {
        return h('option', { value: t.key, selected: f.type === t.key ? true : null, text: t.label + '（' + t.key + '）' });
      })
    );
    typeFilter.addEventListener('change', function () { state.contentFilters.type = typeFilter.value; reloadContent(); });
    var statusFilter = h('select', { class: 'select', 'aria-label': '按状态筛选' },
      h('option', { value: '', selected: f.status ? null : true, text: '全部状态' }),
      h('option', { value: 'draft', selected: f.status === 'draft' ? true : null, text: '草稿' }),
      h('option', { value: 'published', selected: f.status === 'published' ? true : null, text: '已发布' }),
      h('option', { value: 'archived', selected: f.status === 'archived' ? true : null, text: '已归档' })
    );
    statusFilter.addEventListener('change', function () { state.contentFilters.status = statusFilter.value; reloadContent(); });
    var searchInput = h('input', { class: 'input', type: 'search', placeholder: '搜索标题或 slug', maxlength: 120, value: f.q || '' });
    function applySearch() { state.contentFilters.q = searchInput.value.trim(); reloadContent(); }
    searchInput.addEventListener('keydown', function (event) { if (event.key === 'Enter') { event.preventDefault(); applySearch(); } });
    var toolbar = h('section', { class: 'card content-toolbar' },
      h('div', { class: 'content-filters' },
        typeFilter, statusFilter, searchInput,
        h('button', { class: 'btn btn-sm', type: 'button', text: '搜索', onclick: applySearch })),
      h('span', { class: 'spacer' }),
      h('button', { class: 'btn primary btn-sm', type: 'button', text: '新建内容', onclick: function () { openContentEditor(null); } })
    );
    wrap.appendChild(toolbar);

    var validIds = {};
    items.forEach(function (item) { validIds[item.id] = true; });
    state.contentSelected = batchSelectionPrune(state.contentSelected, validIds);
    var rowChecks = {};
    var selectAllBox = null;
    var contentBatchBar = createBatchBar({
      label: '批量操作内容',
      showSelectAll: false,
      actions: [
        { label: '批量发布', run: function () { runContentBatchStatus('published', '发布', 'Published'); } },
        { label: '批量撤回', run: function () { runContentBatchStatus('draft', '撤回', 'Unpublished'); } },
        { label: '批量归档', run: function () { runContentBatchStatus('archived', '归档', 'Archived'); } },
        { label: '批量删除', danger: true, run: runContentBatchDelete }
      ]
    });
    function syncContentBatch() {
      var count = batchSelectionIds(state.contentSelected).length;
      contentBatchBar.update(count, items.length, state.batchBusy);
      Object.keys(rowChecks).forEach(function (id) { rowChecks[id].checked = !!state.contentSelected[id]; });
      if (selectAllBox) {
        selectAllBox.checked = items.length > 0 && count === items.length;
        selectAllBox.indeterminate = count > 0 && count < items.length;
        selectAllBox.disabled = !items.length || state.batchBusy;
      }
    }

    var listCard = h('section', { class: 'card' },
      h('div', { class: 'card-head' },
        h('div', null,
          h('h2', { class: 'card-title', text: '内容列表' }),
          h('p', { class: 'card-desc', text: items.length ? ('共 ' + items.length + ' 条内容') : (f.type || f.status || f.q ? '没有符合筛选条件的内容' : '还没有内容，点击「新建内容」开始。') }))
      )
    );
    if (!items.length) {
      listCard.appendChild(h('div', { class: 'empty', text: f.type || f.status || f.q ? '没有符合筛选条件的内容' : '暂无内容' }));
    } else {
      listCard.appendChild(contentBatchBar.el);
      var tbody = h('tbody');
      items.forEach(function (item) {
        var rowCheck = h('input', {
          class: 'batch-check', type: 'checkbox', 'aria-label': '选择内容'
        });
        rowCheck.checked = !!state.contentSelected[item.id];
        rowCheck.addEventListener('change', function () {
          if (rowCheck.checked) state.contentSelected[item.id] = true;
          else delete state.contentSelected[item.id];
          syncContentBatch();
        });
        rowChecks[item.id] = rowCheck;
        var chips = h('span', { class: 'content-chips' });
        (item.terms || []).forEach(function (term) {
          chips.appendChild(h('span', { class: 'badge muted', text: (term.taxonomy === 'category' ? '分类：' : '标签：') + term.name }));
        });
        if (!(item.terms || []).length) chips.appendChild(h('span', { class: 'item-meta', text: '—' }));
        var actions = [h('button', { class: 'btn btn-sm', type: 'button', text: '编辑', onclick: function () { openContentEditor(item.id); } })];
        if (item.status === 'published') {
          actions.push(h('a', { class: 'btn ghost btn-sm', href: item.publicPath || '#', target: '_blank', rel: 'noopener', text: '查看' }));
          actions.push(h('button', { class: 'btn ghost btn-sm', type: 'button', text: '撤回', onclick: function () { setContentStatus(item, 'draft'); } }));
        } else if (item.status === 'draft') {
          actions.push(h('button', { class: 'btn ghost btn-sm', type: 'button', text: '发布', onclick: function () { setContentStatus(item, 'published'); } }));
        } else {
          actions.push(h('button', { class: 'btn ghost btn-sm', type: 'button', text: '恢复草稿', onclick: function () { setContentStatus(item, 'draft'); } }));
        }
        actions.push(h('button', { class: 'btn ghost btn-sm danger', type: 'button', text: '删除', onclick: function () { deleteContentEntry(item); } }));
        tbody.appendChild(h('tr', null,
          h('td', { class: 'batch-check-cell' }, rowCheck),
          h('td', null,
            h('div', { class: 'content-title', text: item.title }),
            h('div', { class: 'item-meta mono', text: '/' + item.typeKey + '/' + item.slug })),
          h('td', null, h('span', { class: 'badge', text: item.typeLabel || item.typeKey })),
          h('td', null, h('span', { class: 'badge ' + contentStatusClass(item.status), text: contentStatusLabel(item.status) })),
          h('td', null, chips),
          h('td', { class: 'content-time', text: formatTimestamp(item.updatedAtMs) }),
          h('td', null, h('div', { class: 'content-actions' }, actions))
        ));
      });
      selectAllBox = h('input', { class: 'batch-check', type: 'checkbox', 'aria-label': '全选当前列表' });
      selectAllBox.addEventListener('change', function () {
        items.forEach(function (item) {
          if (selectAllBox.checked) state.contentSelected[item.id] = true;
          else delete state.contentSelected[item.id];
        });
        syncContentBatch();
      });
      listCard.appendChild(h('div', { class: 'table-wrap' },
        h('table', { class: 'facts content-table' },
          h('thead', null, h('tr', null,
            h('th', { class: 'batch-check-cell' }, selectAllBox),
            h('th', { text: '标题' }), h('th', { text: '类型' }), h('th', { text: '状态' }),
            h('th', { text: '分类与标签' }), h('th', { text: '更新时间' }), h('th', { text: '操作' }))),
          tbody)));
      syncContentBatch();
    }
    wrap.appendChild(listCard);

    var typeList = h('div', { class: 'item-list' });
    types.forEach(function (t) {
      var rowActions = [h('button', { class: 'btn ghost btn-sm', type: 'button', text: '编辑字段', onclick: function () { openContentTypeDialog(t); } })];
      if (!t.builtin) {
        rowActions.push(h('button', { class: 'btn ghost btn-sm danger', type: 'button', text: '删除', onclick: function () { deleteContentType(t); } }));
      }
      typeList.appendChild(h('div', { class: 'item' },
        h('div', { class: 'item-body' },
          h('div', { class: 'item-title-row' },
            h('h3', { class: 'item-title', text: t.label + '（' + t.key + '）' }),
            h('span', { class: 'badge ' + (t.builtin ? 'accent' : 'muted'), text: t.builtin ? '内置' : '自定义' }),
            h('span', { class: 'item-meta', text: (t.fields || []).length + ' 个字段' })
          ),
          h('p', { class: 'item-desc', text: t.description || '（无说明）' })
        ),
        h('div', { class: 'item-actions' }, rowActions)
      ));
    });
    var typesCard = h('section', { class: 'card' },
      h('div', { class: 'card-head' },
        h('div', null,
          h('h2', { class: 'card-title', text: '内容类型' }),
          h('p', { class: 'card-desc', text: '每种类型定义独立字段契约；条目字段按契约校验后以 JSONB 存储。' })),
        h('button', { class: 'btn btn-sm', type: 'button', text: '新建类型', onclick: function () { openContentTypeDialog(null); } })
      ),
      typeList
    );

    var termList = h('div', { class: 'item-list' });
    terms.forEach(function (term) {
      termList.appendChild(h('div', { class: 'item' },
        h('div', { class: 'item-body' },
          h('div', { class: 'item-title-row' },
            h('h3', { class: 'item-title', text: term.name }),
            h('span', { class: 'badge muted', text: term.taxonomy === 'category' ? '分类' : '标签' }),
            h('span', { class: 'item-meta mono', text: term.slug })
          ),
          h('p', { class: 'item-desc', text: term.description || '（无说明）' }),
          term.entryCount ? h('span', { class: 'item-meta', text: '已用于 ' + term.entryCount + ' 条内容' }) : null
        ),
        h('div', { class: 'item-actions' },
          h('button', { class: 'btn ghost btn-sm danger', type: 'button', text: '删除', onclick: function () { deleteContentTerm(term); } }))
      ));
    });
    if (!terms.length) termList.appendChild(h('div', { class: 'empty', text: '还没有分类或标签' }));
    var termTax = h('select', { class: 'select', 'aria-label': '分类法' },
      h('option', { value: 'category', text: '分类' }),
      h('option', { value: 'tag', text: '标签' }));
    var termSlug = h('input', { class: 'input', placeholder: 'slug（小写字母/数字/连字符）', maxlength: 80 });
    var termName = h('input', { class: 'input', placeholder: '名称', maxlength: 60 });
    var termForm = h('div', { class: 'content-term-form' },
      termTax, termSlug, termName,
      h('button', {
        class: 'btn btn-sm', type: 'button', text: '添加分类/标签',
        onclick: function () {
          var payload = { taxonomy: termTax.value, slug: termSlug.value.trim(), name: termName.value.trim(), description: '' };
          if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(payload.slug) || payload.slug.length > 80) {
            toast('slug 只能包含小写字母、数字与单连字符（1–80 字符）', 'error');
            return;
          }
          if (!payload.name) { toast('请输入名称', 'error'); return; }
          api('POST', '/api/console/content/terms', payload).then(function () {
            toast('已保存分类/标签', 'success');
            return reloadContent();
          }).catch(function (err) { toast((err && err.message) || String(err), 'error'); });
        }
      })
    );
    var termsCard = h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '分类与标签' }),
      h('p', { class: 'card-desc', text: '分类（category）与标签（tag）用于组织内容并在公开条目页展示。' }),
      termList,
      termForm
    );
    wrap.appendChild(h('div', { class: 'grid two-col content-manage-grid' }, typesCard, termsCard));
    return wrap;
  }

  function cloneContentBlocks(raw) {
    if (!Array.isArray(raw)) return [];
    try { return JSON.parse(JSON.stringify(raw)); } catch (_) { return []; }
  }

  function openContentEditor(entryId) {
    var data = state.content;
    if (!data) return;
    var types = data.types || [];
    var terms = data.terms || [];
    if (!types.length) { toast('请先新建内容类型', 'error'); return; }
    var mediaImages = data.mediaImages || [];
    var loading = !!entryId;
    function mount(entry) {
      var draft = entry ? {
        typeKey: entry.typeKey,
        title: entry.title || '',
        slug: entry.slug || '',
        excerpt: entry.excerpt || '',
        blocks: cloneContentBlocks(entry.blocks),
        fields: entry.fields || {},
        termIds: entry.termIds || [],
        featuredMediaId: entry.featuredMediaId || '',
        status: entry.status || 'draft'
      } : {
        typeKey: (state.contentFilters.type && contentTypeByKey(types, state.contentFilters.type)) ? state.contentFilters.type : types[0].key,
        title: '', slug: '', excerpt: '', blocks: [], fields: {}, termIds: [], featuredMediaId: '', status: 'draft'
      };
      var slugTouched = !!entry;
      var backdrop = h('div', { class: 'modal-backdrop', role: 'presentation' });
      var dialog = h('div', { class: 'modal modal-content-editor', role: 'dialog', 'aria-modal': 'true', 'aria-label': entry ? '编辑内容' : '新建内容' });
      backdrop.appendChild(dialog);
      function close() {
        document.removeEventListener('keydown', onKey);
        if (backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
      }
      function onKey(event) { if (event.key === 'Escape') { event.preventDefault(); close(); } }
      document.addEventListener('keydown', onKey);
      backdrop.addEventListener('mousedown', function (event) { if (event.target === backdrop) close(); });

      var typeSel = h('select', { class: 'select', id: 'content-type' }, types.map(function (t) {
        return h('option', { value: t.key, selected: draft.typeKey === t.key ? true : null, text: t.label + '（' + t.key + '）' });
      }));
      typeSel.value = draft.typeKey;
      var statusSel = h('select', { class: 'select', id: 'content-status' },
        h('option', { value: 'draft', text: '草稿' }),
        h('option', { value: 'published', text: '已发布' }),
        h('option', { value: 'archived', text: '已归档' }));
      statusSel.value = draft.status;
      var titleInput = h('input', { class: 'input', id: 'content-title', maxlength: 120, value: draft.title, placeholder: '最多 120 字符' });
      var slugInput = h('input', { class: 'input', id: 'content-slug', maxlength: 80, value: draft.slug, placeholder: '例如 hello-world' });
      slugInput.addEventListener('input', function () { slugTouched = true; });
      titleInput.addEventListener('input', function () {
        if (!slugTouched) slugInput.value = titleInput.value.trim() ? slugifyContent(titleInput.value) : '';
      });
      var excerptInput = h('textarea', { class: 'input textarea content-excerpt-input', id: 'content-excerpt', maxlength: 300, placeholder: '显示在列表卡片与页面描述中（最多 300 字符）' });
      excerptInput.value = draft.excerpt;
      var fieldsBox = h('div', { class: 'content-fields-box' });
      var fieldInputs = [];

      function syncFieldValues() {
        for (var i = 0; i < fieldInputs.length; i++) {
          var def = fieldInputs[i].def;
          var el = fieldInputs[i].el;
          if (def.kind === 'boolean') draft.fields[def.key] = !!el.checked;
          else draft.fields[def.key] = el.value;
        }
      }

      function renderDynamicFields() {
        clear(fieldsBox);
        fieldInputs = [];
        var typeDef = contentTypeByKey(types, draft.typeKey);
        var defs = (typeDef && typeDef.fields) || [];
        if (!defs.length) {
          fieldsBox.appendChild(h('p', { class: 'help', text: '该内容类型没有自定义字段。' }));
          return;
        }
        defs.forEach(function (def) {
          var inputId = 'content-field-' + def.key;
          var value = draft.fields[def.key];
          var input;
          if (def.kind === 'textarea') {
            input = h('textarea', { class: 'input textarea content-field-textarea', id: inputId, maxlength: def.maxChars || 2000 });
            input.value = value == null ? '' : String(value);
          } else if (def.kind === 'boolean') {
            input = h('input', { type: 'checkbox', id: inputId });
            input.checked = !!value;
          } else if (def.kind === 'select') {
            input = h('select', { class: 'select', id: inputId }, (def.options || []).map(function (opt) {
              return h('option', { value: opt, text: opt });
            }));
            if (value != null) input.value = String(value);
            else if ((def.options || []).length) input.value = def.options[0];
          } else {
            var inputType = def.kind === 'number' ? 'number' : (def.kind === 'url' ? 'url' : 'text');
            input = h('input', { class: 'input', type: inputType, id: inputId, placeholder: def.kind === 'url' ? 'https://…' : '' });
            if (def.kind === 'number') input.setAttribute('step', 'any');
            else if (def.maxChars) input.setAttribute('maxlength', String(def.maxChars));
            input.value = value == null ? '' : String(value);
          }
          fieldInputs.push({ def: def, el: input });
          if (def.kind === 'boolean') {
            fieldsBox.appendChild(h('div', { class: 'field content-check-field' },
              h('label', { class: 'field-inline', for: inputId }, input, document.createTextNode((def.label || def.key) + (def.required ? ' *' : ''))),
              h('span', { class: 'help', text: '字段键：' + def.key + ' · 类型：boolean' })));
          } else {
            fieldsBox.appendChild(h('div', { class: 'field' },
              h('label', { for: inputId }, (def.label || def.key) + (def.required ? ' *' : '')),
              input,
              h('span', { class: 'help', text: '字段键：' + def.key + ' · 类型：' + def.kind })));
          }
        });
      }

      typeSel.addEventListener('change', function () {
        syncFieldValues();
        draft.typeKey = typeSel.value;
        renderDynamicFields();
      });

      var termBox = h('div', { class: 'content-term-checks' });
      if (!terms.length) {
        termBox.appendChild(h('span', { class: 'help', text: '还没有分类或标签，可在内容页下方创建。' }));
      } else {
        terms.forEach(function (term) {
          var cb = h('input', { type: 'checkbox' });
          cb.checked = draft.termIds.indexOf(term.id) !== -1;
          cb.setAttribute('data-term-id', term.id);
          termBox.appendChild(h('label', { class: 'field-inline content-term-check' }, cb,
            document.createTextNode((term.taxonomy === 'category' ? '分类：' : '标签：') + term.name)));
        });
      }

      var pluginBlocks = data.pluginBlocks || [];
      var draftBlocks = draft.blocks;
      var coreBlockDefs = [
        { type: 'paragraph', label: '段落' },
        { type: 'heading', label: '标题' },
        { type: 'list', label: '列表' },
        { type: 'quote', label: '引用' },
        { type: 'code', label: '代码块' },
        { type: 'image', label: '图片' },
        { type: 'note', label: '提示框' }
      ];
      function findPluginBlockDef(type) {
        for (var p = 0; p < pluginBlocks.length; p++) {
          if (pluginBlocks[p].key === type) return pluginBlocks[p];
        }
        return null;
      }
      function contentBlockLabel(type) {
        for (var c = 0; c < coreBlockDefs.length; c++) {
          if (coreBlockDefs[c].type === type) return coreBlockDefs[c].label;
        }
        var pluginDef = findPluginBlockDef(type);
        if (pluginDef) return pluginDef.title + '（' + pluginDef.key + '）';
        return type || '未知区块';
      }
      function createContentBlock(type) {
        if (type === 'heading') return { type: 'heading', level: 2, text: '' };
        if (type === 'list') return { type: 'list', ordered: false, items: [] };
        if (type === 'quote') return { type: 'quote', text: '' };
        if (type === 'code') return { type: 'code', language: '', text: '' };
        if (type === 'note') return { type: 'note', text: '' };
        if (type === 'image') return { type: 'image', sha256: mediaImages[0] ? mediaImages[0].sha256 : '', alt: '' };
        if (type.indexOf('plugin/') === 0) return { type: type, schemaVersion: 1 };
        return { type: 'paragraph', text: '' };
      }
      var blocksBox = h('div', { class: 'content-blocks', id: 'content-blocks' });
      var previewIssues = h('div', { class: 'content-preview-issues' });
      var previewDoc = h('div', { class: 'content-preview-doc' });
      var previewStatus = h('p', { class: 'help content-preview-status', text: '尚未预览。点击「预览 / 校验」由服务端按块注册表校验并渲染。' });
      var addBlockType = h('select', { class: 'select', id: 'content-add-block', 'aria-label': '选择要添加的区块类型' });
      var coreGroup = h('optgroup', { label: '核心区块' });
      coreBlockDefs.forEach(function (item) {
        coreGroup.appendChild(h('option', { value: item.type, text: item.label }));
      });
      addBlockType.appendChild(coreGroup);
      if (pluginBlocks.length) {
        var pluginGroup = h('optgroup', { label: '插件自定义块' });
        pluginBlocks.forEach(function (def) {
          pluginGroup.appendChild(h('option', { value: def.key, text: def.title + '（' + def.key + '）' }));
        });
        addBlockType.appendChild(pluginGroup);
      }
      function blockFieldRow(labelText, el, helpText) {
        return h('div', { class: 'field content-block-field' },
          h('label', null, labelText),
          el,
          helpText ? h('span', { class: 'help', text: helpText }) : null);
      }
      function renderContentBlockCard(block, index) {
        var type = block.type || '';
        var card = h('div', { class: 'content-block', 'data-block-index': String(index), 'data-block-type': type });
        function moveBy(delta) {
          var target = index + delta;
          if (target < 0 || target >= draftBlocks.length) return;
          var tmp = draftBlocks[target];
          draftBlocks[target] = draftBlocks[index];
          draftBlocks[index] = tmp;
          renderContentBlocks();
        }
        card.appendChild(h('div', { class: 'content-block-head' },
          h('span', { class: 'content-block-title', text: '区块 ' + (index + 1) + ' · ' + contentBlockLabel(type) }),
          h('div', { class: 'content-block-actions' },
            h('button', { class: 'btn ghost btn-sm', type: 'button', text: '上移', disabled: index === 0 ? true : null, onclick: function () { moveBy(-1); } }),
            h('button', { class: 'btn ghost btn-sm', type: 'button', text: '下移', disabled: index === draftBlocks.length - 1 ? true : null, onclick: function () { moveBy(1); } }),
            h('button', { class: 'btn ghost btn-sm', type: 'button', text: '删除', onclick: function () { draftBlocks.splice(index, 1); renderContentBlocks(); } }))));
        var fields = h('div', { class: 'content-block-fields' });
        if (type === 'heading') {
          var levelSel = h('select', { class: 'select' },
            h('option', { value: '2', text: '二级标题（##）' }),
            h('option', { value: '3', text: '三级标题（###）' }));
          levelSel.value = block.level === 3 ? '3' : '2';
          levelSel.addEventListener('change', function () { block.level = Number(levelSel.value) || 2; });
          var headingInput = h('input', { class: 'input', maxlength: 160, placeholder: '最多 160 字符' });
          headingInput.value = block.text || '';
          headingInput.addEventListener('input', function () { block.text = headingInput.value; });
          fields.appendChild(h('div', { class: 'content-block-row' },
            blockFieldRow('级别', levelSel),
            blockFieldRow('标题文本', headingInput)));
        } else if (type === 'paragraph' || type === 'quote' || type === 'note') {
          var limits = type === 'paragraph' ? 2000 : (type === 'quote' ? 1000 : 500);
          var textArea = h('textarea', { class: 'input textarea content-block-textarea', rows: '4', maxlength: limits, placeholder: '最多 ' + limits + ' 字符' });
          textArea.value = block.text || '';
          textArea.addEventListener('input', function () { block.text = textArea.value; });
          fields.appendChild(blockFieldRow(type === 'quote' ? '引用内容' : (type === 'note' ? '提示内容' : '段落内容'), textArea));
        } else if (type === 'list') {
          var orderCheck = h('input', { type: 'checkbox' });
          orderCheck.checked = !!block.ordered;
          orderCheck.addEventListener('change', function () { block.ordered = orderCheck.checked; });
          var itemsArea = h('textarea', { class: 'input textarea content-block-textarea', rows: '4', placeholder: '每行一个列表项（最多 50 项，每项最多 300 字符）' });
          itemsArea.value = (block.items || []).join('\n');
          itemsArea.addEventListener('input', function () {
            block.items = itemsArea.value.split('\n').map(function (line) { return line.trim(); }).filter(function (line) { return line.length > 0; });
          });
          fields.appendChild(h('label', { class: 'field-inline content-block-check' }, orderCheck, document.createTextNode('有序列表')));
          fields.appendChild(blockFieldRow('列表项', itemsArea, '每行一个列表项；空行会被忽略。'));
        } else if (type === 'code') {
          var langInput = h('input', { class: 'input', maxlength: 20, placeholder: '可选，如 rust / js' });
          langInput.value = block.language || '';
          langInput.addEventListener('input', function () {
            var trimmed = langInput.value.trim();
            if (trimmed) block.language = trimmed; else delete block.language;
          });
          var codeArea = h('textarea', { class: 'input textarea content-block-textarea content-block-code', rows: '7', maxlength: 8000, placeholder: '最多 8000 字符' });
          codeArea.value = block.text || '';
          codeArea.addEventListener('input', function () { block.text = codeArea.value; });
          fields.appendChild(blockFieldRow('语言标记', langInput));
          fields.appendChild(blockFieldRow('代码内容', codeArea));
        } else if (type === 'image') {
          var imageSel = h('select', { class: 'select' });
          if (!mediaImages.length) imageSel.appendChild(h('option', { value: '', text: '暂无图片，请先到媒体页上传' }));
          mediaImages.forEach(function (m) {
            imageSel.appendChild(h('option', { value: m.sha256, text: m.filename + '（' + m.sha256.slice(0, 8) + '…）' }));
          });
          if (block.sha256 && !mediaImages.some(function (m) { return m.sha256 === block.sha256; })) {
            imageSel.appendChild(h('option', { value: block.sha256, text: '当前图片（' + block.sha256.slice(0, 8) + '…）' }));
          }
          imageSel.value = block.sha256 || (mediaImages[0] ? mediaImages[0].sha256 : '');
          if (!block.sha256 && imageSel.value) block.sha256 = imageSel.value;
          imageSel.addEventListener('change', function () { block.sha256 = imageSel.value; });
          var altInput = h('input', { class: 'input', maxlength: 120, placeholder: '图片 alt（最多 120 字符）' });
          altInput.value = block.alt || '';
          altInput.addEventListener('input', function () { block.alt = altInput.value; });
          if (typeof block.alt !== 'string') block.alt = '';
          fields.appendChild(blockFieldRow('图片', imageSel));
          fields.appendChild(blockFieldRow('Alt 文本', altInput));
        } else if (type.indexOf('plugin/') === 0) {
          var pluginDef = findPluginBlockDef(type);
          if (pluginDef) {
            fields.appendChild(h('p', { class: 'help', text: pluginDef.title + ' — ' + pluginDef.purpose }));
            (pluginDef.fields || []).forEach(function (field) {
              var maxChars = field.maxChars || 2000;
              var ctrl;
              if (field.multiline) {
                ctrl = h('textarea', { class: 'input textarea content-block-textarea', rows: '3', maxlength: maxChars, placeholder: '最多 ' + maxChars + ' 字符' });
              } else {
                ctrl = h('input', { class: 'input', maxlength: maxChars, placeholder: '最多 ' + maxChars + ' 字符' });
              }
              ctrl.value = block[field.name] == null ? '' : String(block[field.name]);
              ctrl.addEventListener('input', function () {
                if (ctrl.value === '') delete block[field.name];
                else block[field.name] = ctrl.value;
              });
              fields.appendChild(blockFieldRow((field.label || field.name) + (field.required ? ' *' : ''), ctrl, '字段键：' + field.name + (field.required ? ' · 必填' : '')));
            });
          } else {
            fields.appendChild(h('p', { class: 'help content-block-unknown', text: '未知或未启用插件的区块类型：' + type + '。保存前请删除该区块或重新启用对应插件。' }));
          }
        } else {
          fields.appendChild(h('p', { class: 'help content-block-unknown', text: '不支持的区块类型：' + (type || '（空）') + '。保存前请删除该区块。' }));
        }
        card.appendChild(fields);
        return card;
      }
      function renderContentBlocks() {
        clear(blocksBox);
        if (!draftBlocks.length) {
          blocksBox.appendChild(h('p', { class: 'help content-blocks-empty', text: '还没有正文区块，从下方选择类型并添加。' }));
          return;
        }
        draftBlocks.forEach(function (block, index) {
          blocksBox.appendChild(renderContentBlockCard(block, index));
        });
      }
      renderContentBlocks();
      blocksBox.addEventListener('input', function () {
        previewStatus.textContent = '内容已修改，请重新预览 / 校验。';
      });
      blocksBox.addEventListener('change', function () {
        previewStatus.textContent = '内容已修改，请重新预览 / 校验。';
      });
      var addBlockBtn = h('button', {
        class: 'btn btn-sm', type: 'button', text: '添加区块',
        onclick: function () {
          draftBlocks.push(createContentBlock(addBlockType.value));
          renderContentBlocks();
          previewStatus.textContent = '内容已修改，请重新预览 / 校验。';
        }
      });
      var previewBtn = h('button', {
        class: 'btn btn-sm', type: 'button', text: '预览 / 校验',
        onclick: function () {
          previewBtn.disabled = true;
          previewBtn.textContent = '正在校验…';
          previewStatus.textContent = '正在由服务端校验并渲染预览…';
          clear(previewIssues);
          clear(previewDoc);
          function finishPreview() {
            previewBtn.disabled = false;
            previewBtn.textContent = '预览 / 校验';
          }
          api('POST', '/api/console/content/preview', {
            title: titleInput.value.trim() || '内容预览',
            description: excerptInput.value.trim(),
            blocks: draftBlocks
          }).then(function (res) {
            clear(previewIssues);
            if (res.valid) {
              previewStatus.textContent = '校验通过，共 ' + ((res.blocks || []).length) + ' 个区块';
              previewDoc.innerHTML = res.html || '';
            } else {
              previewStatus.textContent = '校验未通过，共 ' + ((res.issues || []).length) + ' 个问题';
              clear(previewDoc);
              (res.issues || []).forEach(function (issue) {
                previewIssues.appendChild(h('p', { class: 'content-preview-issue', text: '区块 ' + (Number(issue.index) + 1) + '：' + (issue.message || issue.code) }));
              });
            }
            finishPreview();
          }).catch(function (err) {
            previewStatus.textContent = '预览失败：' + ((err && err.message) || String(err));
            finishPreview();
          });
        }
      });

      var errorLine = h('p', { class: 'modal-error', role: 'alert' });
      var saveBtn = h('button', { class: 'btn primary', type: 'button', text: entry ? '保存修改' : '保存内容' });

      dialog.appendChild(h('div', { class: 'card-head' },
        h('div', null,
          h('h2', { class: 'modal-title', text: entry ? '编辑内容' : '新建内容' }),
          h('p', { class: 'modal-desc', text: '标题、正文与字段在保存时严格校验；发布后可在公开站点访问。' })),
        h('button', { class: 'btn ghost btn-sm', type: 'button', text: '关闭', onclick: close })));
      dialog.appendChild(h('div', { class: 'field-grid' },
        h('div', { class: 'field' }, h('label', { for: 'content-type' }, '内容类型'), typeSel),
        h('div', { class: 'field' }, h('label', { for: 'content-status' }, '状态'), statusSel)));
      dialog.appendChild(h('div', { class: 'field' },
        h('label', { for: 'content-title' }, '标题'),
        titleInput));
      dialog.appendChild(h('div', { class: 'field' },
        h('label', { for: 'content-slug' }, 'Slug（公开路径 /c/{type}/{slug}）'),
        h('div', { class: 'content-slug-row' }, slugInput,
          h('button', {
            class: 'btn btn-sm', type: 'button', text: '根据标题生成',
            onclick: function () { slugInput.value = slugifyContent(titleInput.value); slugTouched = true; }
          }))));
      dialog.appendChild(h('div', { class: 'field' },
        h('label', { for: 'content-excerpt' }, '摘要'),
        excerptInput));
      dialog.appendChild(h('div', { class: 'content-editor-section' },
        h('h3', { class: 'content-editor-subtitle', text: '正文区块' }),
        h('p', { class: 'help', text: '正文由结构化区块组成：段落、标题、列表、引用、代码块、图片、提示框与插件自定义块表单；可先预览 / 校验，保存时由服务端严格校验并按块注册表渲染。' }),
        blocksBox,
        h('div', { class: 'content-block-add' }, addBlockType, addBlockBtn),
        h('div', { class: 'content-preview-head' }, previewBtn, previewStatus),
        previewIssues,
        previewDoc));
      var featuredSel = h('select', { class: 'select', id: 'content-featured' },
        h('option', { value: '', text: '无封面图' }),
        mediaImages.map(function (m) {
          return h('option', { value: m.id, selected: draft.featuredMediaId === m.id ? true : null, text: m.filename + '（' + m.sha256.slice(0, 8) + '…）' });
        }));
      if (draft.featuredMediaId && !mediaImages.some(function (m) { return m.id === draft.featuredMediaId; })) {
        featuredSel.appendChild(h('option', { value: draft.featuredMediaId, selected: true, text: draft.featuredMediaId }));
      }
      featuredSel.value = draft.featuredMediaId || '';
      dialog.appendChild(h('div', { class: 'field' },
        h('label', { for: 'content-featured' }, '封面图（可选，用于详情页顶部与 og:image）'),
        featuredSel));
      dialog.appendChild(h('div', { class: 'content-editor-section' },
        h('h3', { class: 'content-editor-subtitle', text: '自定义字段' }), fieldsBox));
      dialog.appendChild(h('div', { class: 'content-editor-section' },
        h('h3', { class: 'content-editor-subtitle', text: '分类与标签' }), termBox));
      dialog.appendChild(errorLine);
      dialog.appendChild(h('div', { class: 'card-foot modal-foot' },
        h('span', { class: 'spacer' }),
        h('button', { class: 'btn ghost', type: 'button', text: '取消', onclick: close }),
        saveBtn));

      saveBtn.addEventListener('click', function () {
        var payload = {
          typeKey: typeSel.value,
          title: titleInput.value.trim(),
          slug: slugInput.value.trim(),
          excerpt: excerptInput.value.trim(),
          blocks: draftBlocks,
          fields: {},
          termIds: [],
          featuredMediaId: featuredSel.value || null,
          status: statusSel.value
        };
        if (!payload.title) { errorLine.textContent = '请输入标题'; return; }
        if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(payload.slug) || payload.slug.length > 80) {
          errorLine.textContent = 'slug 只能包含小写字母、数字与单连字符（1–80 字符）';
          return;
        }
        for (var i = 0; i < fieldInputs.length; i++) {
          var def = fieldInputs[i].def;
          var el = fieldInputs[i].el;
          if (def.kind === 'boolean') { payload.fields[def.key] = !!el.checked; continue; }
          var raw = String(el.value == null ? '' : el.value).trim();
          if (!raw) {
            if (def.required) { errorLine.textContent = '请填写必填字段：' + (def.label || def.key); return; }
            continue;
          }
          if (def.kind === 'number') {
            var num = Number(raw);
            if (!isFinite(num)) { errorLine.textContent = '字段「' + (def.label || def.key) + '」必须是数字'; return; }
            payload.fields[def.key] = num;
          } else {
            payload.fields[def.key] = raw;
          }
        }
        var checked = termBox.querySelectorAll('input[data-term-id]:checked');
        for (var j = 0; j < checked.length; j++) payload.termIds.push(checked[j].getAttribute('data-term-id'));
        errorLine.textContent = '';
        saveBtn.disabled = true;
        saveBtn.textContent = '正在保存…';
        var request = entry
          ? api('POST', '/api/console/content/entries/' + encodeURIComponent(entry.id), payload)
          : api('POST', '/api/console/content/entries', payload);
        request.then(function () {
          close();
          toast(entry ? '内容已保存' : '内容已创建', 'success');
          return reloadContent();
        }).catch(function (err) {
          saveBtn.disabled = false;
          saveBtn.textContent = entry ? '保存修改' : '保存内容';
          errorLine.textContent = (err && err.message) || String(err);
        });
      });

      document.body.appendChild(backdrop);
      renderDynamicFields();
      titleInput.focus();
    }
    if (loading) {
      api('GET', '/api/console/content/entries/' + encodeURIComponent(entryId)).then(function (res) {
        mount(res.entry);
      }).catch(function (err) { toast((err && err.message) || String(err), 'error'); });
    } else {
      mount(null);
    }
  }

  function openContentTypeDialog(existing) {
    var backdrop = h('div', { class: 'modal-backdrop', role: 'presentation' });
    var dialog = h('div', { class: 'modal modal-content-editor', role: 'dialog', 'aria-modal': 'true', 'aria-label': existing ? '编辑内容类型' : '新建内容类型' });
    backdrop.appendChild(dialog);
    function close() {
      document.removeEventListener('keydown', onKey);
      if (backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
    }
    function onKey(event) { if (event.key === 'Escape') { event.preventDefault(); close(); } }
    document.addEventListener('keydown', onKey);
    backdrop.addEventListener('mousedown', function (event) { if (event.target === backdrop) close(); });

    var keyInput = h('input', { class: 'input', id: 'content-type-key', maxlength: 32, value: existing ? existing.key : '', placeholder: '小写字母开头，如 note' });
    if (existing) keyInput.disabled = true;
    var labelInput = h('input', { class: 'input', id: 'content-type-label', maxlength: 60, value: existing ? existing.label : '' });
    var descInput = h('textarea', { class: 'input textarea content-excerpt-input', id: 'content-type-desc', maxlength: 300 });
    descInput.value = existing ? (existing.description || '') : '';
    var rowsBox = h('div', { class: 'content-field-rows' });

    function addFieldRow(def) {
      def = def || { key: '', label: '', kind: 'text', required: false, maxChars: null, options: [] };
      var keyEl = h('input', { class: 'input cf-key', placeholder: '字段 key', maxlength: 32 });
      keyEl.value = def.key || '';
      var labelEl = h('input', { class: 'input cf-label', placeholder: '显示名称', maxlength: 60 });
      labelEl.value = def.label || '';
      var kindEl = h('select', { class: 'select cf-kind' }, ['text', 'textarea', 'number', 'boolean', 'url', 'select'].map(function (kind) {
        return h('option', { value: kind, text: kind });
      }));
      kindEl.value = def.kind || 'text';
      var maxEl = h('input', { class: 'input cf-max', type: 'number', min: 1, placeholder: 'maxChars' });
      if (def.maxChars != null) maxEl.value = String(def.maxChars);
      var optionsEl = h('input', { class: 'input cf-options', placeholder: '下拉选项，以逗号分隔（仅 select）' });
      if ((def.options || []).length) optionsEl.value = def.options.join(', ');
      var reqWrap = h('label', { class: 'field-inline content-required-check' }, h('input', { type: 'checkbox', class: 'cf-required' }), document.createTextNode('必填'));
      reqWrap.querySelector('.cf-required').checked = !!def.required;
      var row = h('div', { class: 'content-field-row' },
        h('div', { class: 'content-field-row-main' }, keyEl, labelEl, kindEl, maxEl, reqWrap),
        h('div', { class: 'content-field-row-sub' }, optionsEl,
          h('button', {
            class: 'btn ghost btn-sm danger', type: 'button', text: '移除',
            onclick: function () { if (row.parentNode) row.parentNode.removeChild(row); }
          }))
      );
      rowsBox.appendChild(row);
    }
    var initialFields = (existing && existing.fields) || [];
    if (!initialFields.length) addFieldRow();
    else initialFields.forEach(addFieldRow);

    var errorLine = h('p', { class: 'modal-error', role: 'alert' });
    var saveBtn = h('button', { class: 'btn primary', type: 'button', text: existing ? '保存类型' : '创建类型' });
    saveBtn.addEventListener('click', function () {
      var key = keyInput.value.trim();
      if (!/^[a-z][a-z0-9-]{1,31}$/.test(key)) {
        errorLine.textContent = '类型 key 需为 2–32 位小写字母开头，仅小写字母、数字、连字符';
        return;
      }
      var label = labelInput.value.trim();
      if (!label) { errorLine.textContent = '请输入类型名称'; return; }
      var fields = [];
      var rows = rowsBox.querySelectorAll('.content-field-row');
      for (var i = 0; i < rows.length; i++) {
        var row = rows[i];
        var fKey = row.querySelector('.cf-key').value.trim();
        if (!fKey) { errorLine.textContent = '字段 key 不能为空'; return; }
        var kind = row.querySelector('.cf-kind').value;
        var field = {
          key: fKey,
          label: row.querySelector('.cf-label').value.trim() || fKey,
          kind: kind,
          required: row.querySelector('.cf-required').checked
        };
        if (kind === 'text' || kind === 'textarea' || kind === 'url') {
          var maxRaw = row.querySelector('.cf-max').value.trim();
          if (maxRaw) field.maxChars = Number(maxRaw);
        }
        if (kind === 'select') {
          field.options = row.querySelector('.cf-options').value.split(/[,，\n]/).map(function (item) { return item.trim(); }).filter(function (item) { return !!item; });
        }
        fields.push(field);
      }
      errorLine.textContent = '';
      saveBtn.disabled = true;
      saveBtn.textContent = '正在保存…';
      api('POST', '/api/console/content/types', { key: key, label: label, description: descInput.value.trim(), fields: fields }).then(function () {
        close();
        toast('内容类型已保存', 'success');
        return reloadContent();
      }).catch(function (err) {
        saveBtn.disabled = false;
        saveBtn.textContent = existing ? '保存类型' : '创建类型';
        errorLine.textContent = (err && err.message) || String(err);
      });
    });

    dialog.appendChild(h('div', { class: 'card-head' },
      h('div', null,
        h('h2', { class: 'modal-title', text: existing ? '编辑内容类型' : '新建内容类型' }),
        h('p', { class: 'modal-desc', text: '字段契约：text / textarea / number / boolean / url / select；条目字段按契约校验。' })),
      h('button', { class: 'btn ghost btn-sm', type: 'button', text: '关闭', onclick: close })));
    dialog.appendChild(h('div', { class: 'field-grid' },
      h('div', { class: 'field' }, h('label', { for: 'content-type-key' }, '类型 key'), keyInput),
      h('div', { class: 'field' }, h('label', { for: 'content-type-label' }, '类型名称'), labelInput)));
    dialog.appendChild(h('div', { class: 'field' }, h('label', { for: 'content-type-desc' }, '说明'), descInput));
    dialog.appendChild(h('div', { class: 'content-editor-section' },
      h('div', { class: 'card-head' },
        h('h3', { class: 'content-editor-subtitle', text: '字段定义' }),
        h('button', { class: 'btn btn-sm', type: 'button', text: '添加字段', onclick: function () { addFieldRow(); } })),
      rowsBox));
    dialog.appendChild(errorLine);
    dialog.appendChild(h('div', { class: 'card-foot modal-foot' },
      h('span', { class: 'spacer' }),
      h('button', { class: 'btn ghost', type: 'button', text: '取消', onclick: close }),
      saveBtn));
    document.body.appendChild(backdrop);
    (existing ? labelInput : keyInput).focus();
  }

  /* -------------------- 视图：任务 -------------------- */

  async function refreshTasks() {
    state.tasksError = '';
    try {
      await loadTasks();
    } catch (err) {
      state.tasks = null;
      state.tasksError = err && err.message ? err.message : String(err);
    }
    render();
  }

  function viewTasks() {
    var wrap = h('div', null, pageHead('系统', '任务', '宿主计划任务：由外部系统定时器统一触发，进程内不常驻守护线程。'));
    if (state.tasksError) {
      wrap.appendChild(h('div', { class: 'notice error', text: state.tasksError }));
    }
    var data = state.tasks;
    if (!data) {
      wrap.appendChild(loadingCard('正在读取计划任务…', 'list'));
      return wrap;
    }
    var deploy = data.deploy || {};
    var cmd = deploy.dueCommand || '';
    var copyBtn = h('button', { class: 'btn btn-sm', type: 'button', text: '复制命令' });
    copyBtn.addEventListener('click', function () { copyText(cmd, copyBtn); });
    var deployCard = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '外部定时器入口' }),
        h('span', { class: 'badge accent', text: '按到期自动判断' })
      ),
      h('p', { class: 'card-desc', text: '用 systemd timer / cron / Windows 任务计划周期调用下面的命令即可；宿主会按各任务间隔与最近运行记录只执行到期任务，修改备份间隔后无需改定时器。' }),
      h('code', { class: 'restore-cmd', text: cmd }),
      h('div', { class: 'card-foot' },
        h('span', { class: 'saved-note', text: '口令文件只保存在服务器本机（建议 600 权限）' }),
        h('span', { class: 'spacer' }),
        copyBtn
      )
    );
    if ((deploy.notes || []).length) {
      var notes = h('div', { class: 'notice' });
      (deploy.notes || []).forEach(function (note) { notes.appendChild(h('div', { text: note })); });
      deployCard.appendChild(notes);
    }
    wrap.appendChild(deployCard);

    var tasks = data.tasks || [];
    var list = h('div', { class: 'item-list' });
    tasks.forEach(function (task) {
      var last = task.lastRun || null;
      var badges = h('span', { class: 'item-title-row' });
      badges.appendChild(h('span', { class: 'badge ' + (task.enabled ? 'ok' : 'muted'), text: task.enabled ? '已启用' : '未启用' }));
      if (task.enabled) {
        badges.appendChild(h('span', { class: 'badge ' + (task.due ? 'warn' : 'muted'), text: task.due ? '已到期' : '等待下次' }));
      }
      if (task.needsPassword) badges.appendChild(h('span', { class: 'badge muted', text: '需口令文件' }));
      var meta = [];
      if (task.intervalHours) meta.push('每 ' + task.intervalHours + ' 小时');
      if (task.retention) meta.push('保留 ' + task.retention + ' 份');
      if (task.enabled && task.nextDueAtMs) meta.push('下次预计 ' + formatTimestamp(task.nextDueAtMs));
      var lastText = '尚未运行';
      if (last) {
        lastText = (last.lastOutcome === 'success' ? '上次成功' : '上次失败') + ' · ' + formatTimestamp(last.lastAttemptAtMs);
        if (last.lastDurationMs != null) lastText += ' · ' + last.lastDurationMs + ' ms';
        if (last.lastErrorCode) lastText += ' · ' + last.lastErrorCode;
      }
      var body = h('div', { class: 'item-body' },
        h('div', { class: 'item-title-row' },
          h('h3', { class: 'item-title', text: task.title || task.id }),
          h('span', { class: 'item-meta', text: task.id }),
          badges
        ),
        h('p', { class: 'item-desc', text: task.description || '' }),
        h('div', { class: 'item-meta', text: meta.join(' · ') }),
        h('div', { class: 'item-meta', text: lastText + (last && last.lastSummary ? ' · ' + last.lastSummary : '') })
      );
      list.appendChild(h('div', { class: 'item' }, body));
    });
    wrap.appendChild(h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '内置任务' }),
        h('span', { class: 'badge muted', text: tasks.length + ' 项' })
      ),
      h('p', { class: 'card-desc', text: '每次运行都会写入 data/ops/task-runs.json 并发布 task.succeeded / task.failed 事件；备份失败事件会触发失败通知。' }),
      list,
      h('div', { class: 'card-foot' },
        h('span', { class: 'saved-note', text: '运行记录与事件日志仅保留最近若干条' }),
        h('span', { class: 'spacer' }),
        h('button', { class: 'btn btn-sm', type: 'button', text: '刷新', onclick: refreshTasks })
      )
    ));

    var events = data.recentEvents || [];
    var eventCard = h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '最近事件' }),
      h('p', { class: 'card-desc', text: '宿主事件总线最近 10 条记录（倒序）。' })
    );
    if (!events.length) {
      eventCard.appendChild(h('div', { class: 'empty', text: '暂无事件记录' }));
    } else {
      var evList = h('div', { class: 'item-list' });
      events.forEach(function (ev) {
        var status = ev.kind === 'backup.scheduled.failed' || ev.kind === 'task.failed' ? 'warn' : (ev.kind === 'task.succeeded' || ev.kind === 'backup.scheduled.succeeded' ? 'ok' : 'muted');
        evList.appendChild(h('div', { class: 'item' },
          h('div', { class: 'item-body' },
            h('div', { class: 'item-title-row' },
              h('h3', { class: 'item-title mono', text: ev.kind || '—' }),
              h('span', { class: 'badge ' + status, text: formatTimestamp(ev.atMs) })
            ),
            h('div', { class: 'item-meta mono', text: shortJson(ev.payload) })
          )
        ));
      });
      eventCard.appendChild(evList);
    }
    wrap.appendChild(eventCard);
    return wrap;
  }

  /* -------------------- 视图：事件 -------------------- */

  async function refreshEvents() {
    state.eventsError = '';
    try {
      await loadEvents();
    } catch (err) {
      state.events = null;
      state.eventsError = err && err.message ? err.message : String(err);
    }
    render();
  }

  function eventStatusInfo(status) {
    if (status === 'ok') return ['成功', 'ok'];
    if (status === 'failed') return ['失败', 'err'];
    return [status || '—', 'muted'];
  }

  function eventPayloadPreview(payload) {
    var text = '';
    try { text = JSON.stringify(payload); } catch (_) { text = String(payload); }
    if (!text) text = '{}';
    return text.length > 160 ? text.slice(0, 157) + '…' : text;
  }

  function viewEvents() {
    var wrap = h('div', null, pageHead('系统', '事件', '宿主事件总线、插件事件订阅与自定义事件发布：事件发布后由宿主调用已授权的只读动作并记录投递结果。'));
    if (state.eventsError) wrap.appendChild(h('div', { class: 'notice error', text: state.eventsError }));
    var data = state.events;
    if (!data) {
      wrap.appendChild(loadingCard('正在读取事件…', 'cards'));
      return wrap;
    }
    var hostEvents = data.hostEvents || [];
    var pluginEvents = data.pluginEvents || [];
    var subscriptions = data.subscriptions || [];
    var deliveries = data.deliveries || [];
    var recentEvents = data.recentEvents || [];

    var hostCard = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '宿主事件' }),
        h('span', { class: 'badge muted', text: hostEvents.length + ' 种' })
      ),
      h('p', { class: 'card-desc', text: '宿主事件总线可被插件订阅的系统事件白名单（清单 events[] 还可订阅插件自定义事件 plugin.<插件 id>.<事件 id>）。' })
    );
    var hostList = h('div', { class: 'item-list' });
    hostEvents.forEach(function (ev) {
      hostList.appendChild(h('div', { class: 'item' },
        h('div', { class: 'item-body' },
          h('div', { class: 'item-title-row' },
            h('h3', { class: 'item-title mono', text: ev.kind }),
            h('span', { class: 'item-meta', text: ev.title || '' })
          ),
          ev.purpose ? h('p', { class: 'item-desc', text: ev.purpose }) : null
        )
      ));
    });
    hostCard.appendChild(hostList);
    wrap.appendChild(hostCard);

    var pluginCard = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '插件自定义事件' }),
        h('span', { class: 'badge muted', text: pluginEvents.length + ' 项' })
      ),
      h('p', { class: 'card-desc', text: '来自已安装插件清单的 publishEvents[]：完整事件名为 plugin.<插件 id>.<事件 id>；仅声明插件可发布，发布前校验启用状态、策略与权限。' })
    );
    if (!pluginEvents.length) {
      pluginCard.appendChild(h('div', { class: 'empty', text: '已安装插件尚未声明任何自定义事件（publishEvents[]）。' }));
    } else {
      pluginEvents.forEach(function (ev) {
        var available = Boolean(ev.available);
        pluginCard.appendChild(h('div', { class: 'item' },
          h('div', { class: 'item-icon', text: (ev.title || ev.eventId || '?').charAt(0) }),
          h('div', { class: 'item-body' },
            h('div', { class: 'item-title-row' },
              h('h3', { class: 'item-title', text: ev.title || ev.eventId }),
              h('span', { class: 'item-meta', text: ev.pluginName + ' v' + ev.pluginVersion + ' · ' + ev.pluginId }),
              h('span', { class: 'badge mono', text: ev.event }),
              available
                ? h('span', { class: 'badge ok', text: '可用' })
                : h('span', { class: 'badge muted', text: '不可用：' + toolUnavailableLabel(ev.unavailableReason) })
            ),
            ev.purpose ? h('p', { class: 'item-desc', text: ev.purpose }) : null,
            h('p', { class: 'help', text: '事件 id：' + ev.eventId }),
            (ev.requiresPermissions && ev.requiresPermissions.length)
              ? h('p', { class: 'help', text: '需要权限 ' + ev.requiresPermissions.join('、') })
              : null,
            (ev.missingPermissions && ev.missingPermissions.length)
              ? h('p', { class: 'item-desc', text: '缺少已授予权限：' + ev.missingPermissions.join('、') })
              : null
          )
        ));
      });
    }
    wrap.appendChild(pluginCard);

    var publishCard = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '发布插件事件' }),
        h('span', { class: 'badge muted', text: '宿主代发布' })
      ),
      h('p', { class: 'card-desc', text: '由实例管理员发布已声明的插件自定义事件：经内核校验后写入事件总线并按只读订阅投递，同时记录审计 system.event.publish。' })
    );
    if (!pluginEvents.length) {
      publishCard.appendChild(h('div', { class: 'empty', text: '安装并声明 publishEvents[] 的插件后可在此发布测试事件。' }));
    } else {
      var firstAvailable = null;
      for (var pIdx = 0; pIdx < pluginEvents.length; pIdx += 1) {
        if (pluginEvents[pIdx].available) { firstAvailable = pluginEvents[pIdx]; break; }
      }
      var publishSelect = h('select', { class: 'select', id: 'event-publish-target', 'aria-label': '选择插件事件' });
      pluginEvents.forEach(function (ev) {
        var opt = h('option', { value: ev.pluginId + '::' + ev.eventId, text: ev.event + ' · ' + (ev.title || ev.eventId) + (ev.available ? '' : '（不可用）') });
        opt.disabled = !ev.available;
        publishSelect.appendChild(opt);
      });
      if (firstAvailable) publishSelect.value = firstAvailable.pluginId + '::' + firstAvailable.eventId;
      var payloadInput = h('textarea', { class: 'input textarea mono', id: 'event-publish-payload', rows: '4', placeholder: '事件载荷 JSON 对象（≤8 KiB，勿含口令或令牌）' });
      payloadInput.value = '{}';
      var publishBtn = h('button', { class: 'btn btn-primary', type: 'submit', text: '发布事件', disabled: !firstAvailable });
      var publishForm = h('form', {
        class: 'tool-form',
        onsubmit: async function (event) {
          event.preventDefault();
          var selected = publishSelect.value;
          if (!selected) { toast('没有可发布的插件事件', 'error'); return; }
          var parts = selected.split('::');
          var target = null;
          for (var i = 0; i < pluginEvents.length; i += 1) {
            if (pluginEvents[i].pluginId === parts[0] && pluginEvents[i].eventId === parts[1]) { target = pluginEvents[i]; break; }
          }
          if (!target) { toast('请选择插件事件', 'error'); return; }
          var payload;
          try { payload = JSON.parse(payloadInput.value.trim() || '{}'); } catch (_) { toast('载荷不是合法 JSON', 'error'); return; }
          if (!payload || typeof payload !== 'object' || Array.isArray(payload)) { toast('载荷必须是 JSON 对象', 'error'); return; }
          publishBtn.disabled = true;
          try {
            var res = await api('POST', '/api/console/events/publish', { pluginId: target.pluginId, eventId: target.eventId, payload: payload });
            toast('事件已发布：' + (res && res.event ? res.event.kind : target.event), 'success');
            await refreshEvents();
          } catch (err) {
            toast((err && err.message) || String(err), 'error');
            publishBtn.disabled = false;
          }
        }
      },
        h('div', { class: 'field' },
          h('label', { for: 'event-publish-target', text: '事件' }),
          publishSelect
        ),
        h('div', { class: 'field' },
          h('label', { for: 'event-publish-payload', text: '载荷 JSON' }),
          payloadInput
        ),
        h('div', { class: 'card-foot' },
          h('span', { class: 'saved-note', text: '发布前校验发布插件启用/策略/权限与事件声明；载荷须为 JSON 对象且不超过 8 KiB' }),
          h('span', { class: 'spacer' }),
          publishBtn
        )
      );
      publishCard.appendChild(publishForm);
    }
    wrap.appendChild(publishCard);

    var subCard = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '插件事件订阅' }),
        h('span', { class: 'badge muted', text: subscriptions.length + ' 项' })
      ),
      h('p', { class: 'card-desc', text: '来自已安装插件清单的 events[]：事件发布时宿主以 {"kind","atMs","payload"} 调用声明的只读动作；插件需已启用并授予对应权限。' })
    );
    if (!subscriptions.length) {
      subCard.appendChild(h('div', { class: 'empty', text: '已安装插件尚未声明任何事件订阅（events[]）。' }));
    } else {
      subscriptions.forEach(function (sub) {
        var available = Boolean(sub.available);
        subCard.appendChild(h('div', { class: 'item' },
          h('div', { class: 'item-icon', text: (sub.title || sub.subscriptionId || '?').charAt(0) }),
          h('div', { class: 'item-body' },
            h('div', { class: 'item-title-row' },
              h('h3', { class: 'item-title', text: sub.title || sub.subscriptionId }),
              h('span', { class: 'item-meta', text: sub.pluginName + ' v' + sub.pluginVersion + ' · ' + sub.subscriptionId }),
              h('span', { class: 'badge mono', text: sub.event }),
              sub.eventSource === 'plugin'
                ? h('span', { class: 'badge muted', text: '插件事件' + (sub.publisherPluginId ? ' · ' + sub.publisherPluginId : '') })
                : null,
              available
                ? h('span', { class: 'badge ok', text: '可用' })
                : h('span', { class: 'badge muted', text: '不可用：' + toolUnavailableLabel(sub.unavailableReason) })
            ),
            sub.purpose ? h('p', { class: 'item-desc', text: sub.purpose }) : null,
            (sub.requiresPermissions && sub.requiresPermissions.length)
              ? h('p', { class: 'help', text: '处理动作：' + sub.actionId + ' · 需要权限 ' + sub.requiresPermissions.join('、') })
              : h('p', { class: 'help', text: '处理动作：' + sub.actionId }),
            (sub.missingPermissions && sub.missingPermissions.length)
              ? h('p', { class: 'item-desc', text: '缺少已授予权限：' + sub.missingPermissions.join('、') })
              : null
          )
        ));
      });
    }
    wrap.appendChild(subCard);

    var recentCard = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '最近事件' }),
        h('span', { class: 'badge muted', text: recentEvents.length + ' 条' })
      ),
      h('p', { class: 'card-desc', text: '事件总线最近 50 条记录（倒序）；包含宿主事件与插件自定义事件。' })
    );
    if (!recentEvents.length) {
      recentCard.appendChild(h('div', { class: 'empty', text: '事件总线暂无记录。' }));
    } else {
      var recentBody = h('tbody');
      recentEvents.forEach(function (item) {
        recentBody.appendChild(h('tr', null,
          h('td', { class: 'mono', text: formatTimestamp(item.atMs) }),
          h('td', { class: 'mono', text: item.kind || '—' }),
          h('td', { class: 'mono', text: eventPayloadPreview(item.payload) })
        ));
      });
      recentCard.appendChild(h('div', { class: 'table-wrap' },
        h('table', { class: 'facts' },
          h('thead', null, h('tr', null,
            h('th', { text: '时间' }), h('th', { text: '事件' }), h('th', { text: '载荷摘要' })
          )),
          recentBody
        )
      ));
    }
    wrap.appendChild(recentCard);

    var deliveryCard = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '最近投递' }),
        h('span', { class: 'badge muted', text: deliveries.length + ' 条' })
      ),
      h('p', { class: 'card-desc', text: '最近 50 条事件投递记录（最新在前）；只记元信息与输出摘要，不保存输出正文。' })
    );
    if (!deliveries.length) {
      deliveryCard.appendChild(h('div', { class: 'empty', text: '暂无事件投递记录。' }));
    } else {
      var tbody = h('tbody');
      deliveries.forEach(function (item) {
        var info = eventStatusInfo(item.status);
        var resultText = item.status === 'ok'
          ? ((item.outputBytes != null ? item.outputBytes + ' B' : '—') + (item.outputSha256 ? ' · ' + item.outputSha256.slice(0, 12) : ''))
          : (item.errorCode || '—');
        tbody.appendChild(h('tr', null,
          h('td', { class: 'mono', text: formatTimestamp(item.atMs) }),
          h('td', { class: 'mono', text: item.eventKind || '—' }),
          h('td', null,
            h('div', { text: item.pluginId || '—' }),
            h('div', { class: 'mono', text: item.subscriptionId || '—' })
          ),
          h('td', { class: 'mono', text: item.actionId || '—' }),
          h('td', null, h('span', { class: 'badge ' + info[1], text: info[0] })),
          h('td', { class: 'mono', text: resultText })
        ));
      });
      deliveryCard.appendChild(h('div', { class: 'table-wrap' },
        h('table', { class: 'facts' },
          h('thead', null, h('tr', null,
            h('th', { text: '时间' }), h('th', { text: '事件' }), h('th', { text: '插件 / 订阅' }),
            h('th', { text: '动作' }), h('th', { text: '状态' }), h('th', { text: '结果' })
          )),
          tbody
        )
      ));
    }
    deliveryCard.appendChild(h('div', { class: 'card-foot' },
      h('span', { class: 'saved-note', text: '投递由事件发布方进程以只读投影执行，不写入内核事实日志' }),
      h('span', { class: 'spacer' }),
      h('button', { class: 'btn btn-sm', type: 'button', text: '刷新事件', onclick: refreshEvents })
    ));
    wrap.appendChild(deliveryCard);
    return wrap;
  }

  /* -------------------- 视图：路由与域名（绑定表编辑 + 解析预览 + 审计） -------------------- */

  var ROUTING_SURFACES = ['public-site', 'space', 'studio', 'account', 'workspace', 'console'];
  var ROUTING_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];

  function routingDraftFrom(data) {
    var table = (data && data.table) || {};
    var bindings = (table.bindings || []).map(function (b) {
      return {
        id: b.id || '',
        host: b.host || '*',
        pathPrefix: b.pathPrefix || '/',
        surface: b.surface || 'public-site',
        canonical: b.canonical !== false,
        sessionScope: b.sessionScope === 'shared-parent' ? 'shared-parent' : 'host-only',
        handle: b.handle || ''
      };
    });
    return {
      primaryHost: table.primaryHost || '',
      aliasRedirect: table.aliasRedirect === 'permanent' ? 'permanent' : 'temporary',
      bindings: bindings
    };
  }

  function routingSourceLabel(data) {
    if (!data) return '—';
    if (data.source === 'routes-file') return 'config/routes.json';
    if (data.source === 'base-domain-env') return '环境变量 ' + (data.envVariable || 'HIVEPOST_BASE_DOMAIN');
    return '内置默认（纯路径模型）';
  }

  function routingDangerLabel(kind) {
    if (kind === 'canonical-removed') return '删除或更换 canonical 绑定（该业务面规范入口会改变）';
    if (kind === 'primary-host') return '修改规范主域名 primaryHost（会影响跳转与对外链接生成）';
    if (kind === 'shared-parent') return '开启 sessionScope=shared-parent（会话 Cookie 将共享到父域）';
    if (kind === 'tenant-domain') return '新增、变更或删除租户通配主机 / 自定义域映射（会改变租户空间入口与规范地址）';
    return String(kind || '');
  }

  function nextRoutingBindingId(draft) {
    var used = {};
    (draft.bindings || []).forEach(function (b) { used[b.id] = true; });
    var n = (draft.bindings || []).length + 1;
    while (used['binding-' + n]) n += 1;
    return 'binding-' + n;
  }

  async function refreshRouting(resetDraft) {
    state.routingError = '';
    try {
      await loadRouting();
      if (resetDraft) state.routingDraft = routingDraftFrom(state.routing);
    } catch (err) {
      state.routingError = err && err.message ? err.message : String(err);
    }
    render();
  }

  async function saveRoutingDraft(confirmDangerous, button) {
    var draft = state.routingDraft;
    if (!draft) return;
    if (button) button.disabled = true;
    var payload = {
      schema: 1,
      primaryHost: String(draft.primaryHost || '').trim() || null,
      aliasRedirect: draft.aliasRedirect === 'permanent' ? 'permanent' : 'temporary',
      bindings: (draft.bindings || []).map(function (b) {
        var binding = {
          id: String(b.id || '').trim(),
          host: String(b.host || '').trim(),
          pathPrefix: String(b.pathPrefix || '/').trim(),
          surface: b.surface,
          canonical: !!b.canonical,
          sessionScope: b.sessionScope === 'shared-parent' ? 'shared-parent' : 'host-only'
        };
        if (String(b.handle || '').trim()) binding.handle = String(b.handle || '').trim().toLowerCase();
        return binding;
      }),
      confirmDangerous: !!confirmDangerous
    };
    try {
      var result = await api('POST', '/api/console/routing', payload);
      state.routing = result;
      state.routingDraft = routingDraftFrom(result);
      state.routingError = '';
      state.routingPreview = null;
      toast('路由绑定已保存并热加载生效', 'success');
      render();
    } catch (err) {
      if (err && err.code === 'routing.confirm-required' && !confirmDangerous) {
        var dangers = (err.data && err.data.dangers) || [];
        var rows = dangers.map(function (kind) { return ['危险变更', routingDangerLabel(kind)]; });
        var confirmed = await showConfirmDialog({
          title: '确认危险的路由变更',
          desc: '保存后会立即热加载生效，可能改变对外入口、跳转目标或会话 Cookie 作用域。',
          rows: rows,
          confirmText: '确认并保存',
          danger: true
        });
        if (button) button.disabled = false;
        if (confirmed) await saveRoutingDraft(true, button);
        return;
      }
      if (button) button.disabled = false;
      state.routingError = (err && err.message) || String(err);
      toast(state.routingError, 'error');
      render();
    }
  }

  async function resetRoutingDefaults() {
    var table = (state.routing && state.routing.table) || {};
    var confirmed = await showConfirmDialog({
      title: '恢复内置默认路由',
      desc: '将删除 config/routes.json 并立即回退内置默认绑定（纯路径模型：任意允许主机上 /、/space、/studio、/account、/workspace、/console 原生直通；Cookie 主机绑定）。',
      rows: [['当前绑定数', String((table.bindings || []).length)], ['规范主域名', table.primaryHost || '未设置']],
      confirmText: '删除并恢复默认',
      danger: true
    });
    if (!confirmed) return;
    try {
      var result = await api('DELETE', '/api/console/routing');
      state.routing = result;
      state.routingDraft = routingDraftFrom(result);
      state.routingError = '';
      state.routingPreview = null;
      toast('已恢复内置默认路由并热加载生效', 'success');
    } catch (err) {
      state.routingError = (err && err.message) || String(err);
      toast(state.routingError, 'error');
    }
    render();
  }

  async function runRoutingPreview() {
    var host = String(state.routingPreviewHost || '').trim();
    var method = state.routingPreviewMethod || 'GET';
    var path = String(state.routingPreviewPath || '').trim();
    state.routingPreviewError = '';
    if (!host) { state.routingPreviewError = '请输入 Host'; render(); return; }
    if (!path) { state.routingPreviewError = '请输入路径（以 / 开头）'; render(); return; }
    try {
      state.routingPreview = await api('POST', '/api/console/routing/preview', { host: host, method: method, path: path });
    } catch (err) {
      state.routingPreview = null;
      state.routingPreviewError = (err && err.message) || String(err);
    }
    render();
  }

  function routingDomainStatusLabel(status) {
    if (status === 'pending') return '待验证';
    if (status === 'verified') return '已验证待审批';
    if (status === 'approved') return '已批准';
    if (status === 'rejected') return '已拒绝';
    return String(status || '—');
  }

  function routingDomainStatusTone(status) {
    if (status === 'pending') return 'warn';
    if (status === 'verified') return 'accent';
    if (status === 'approved') return 'ok';
    if (status === 'rejected') return 'err';
    return 'muted';
  }

  async function approveRoutingDomainRequest(req, button) {
    var confirmed = await showConfirmDialog({
      title: '批准自定义域申请',
      desc: '批准后将把精确绑定写入 config/routes.json 并立即热加载生效，影响该域名的规范地址与对外入口；请确认已为该域名配置 DNS 与 TLS 证书。',
      rows: [
        ['域名', req.host || '—'],
        ['租户 handle', req.handle || '—'],
        ['申请账号', (req.username || '') + (req.accountId ? ' · ' + req.accountId : '')]
      ],
      confirmText: '批准并写入路由',
      danger: true
    });
    if (!confirmed) return;
    if (button) button.disabled = true;
    try {
      await api('POST', '/api/console/routing/domain-requests/' + encodeURIComponent(req.id) + '/approve', {});
      state.routingError = '';
      state.routingPreview = null;
      await loadRouting();
      state.routingDraft = routingDraftFrom(state.routing);
      toast('已批准自定义域申请并热加载生效', 'success');
    } catch (err) {
      state.routingError = (err && err.message) || String(err);
      toast(state.routingError, 'error');
    }
    render();
  }

  async function rejectRoutingDomainRequest(req, button) {
    var raw = window.prompt('拒绝原因（可选，最多 500 个字符）', '');
    if (raw === null) return;
    var reason = String(raw || '').replace(/[\u0000-\u001f\u007f]/g, '').trim();
    if (reason.length > 500) {
      toast('拒绝原因不能超过 500 个字符', 'error');
      return;
    }
    var confirmed = await showConfirmDialog({
      title: '拒绝自定义域申请',
      rows: [
        ['域名', req.host || '—'],
        ['申请账号', (req.username || '') + (req.accountId ? ' · ' + req.accountId : '')],
        ['拒绝原因', reason || '（不填）']
      ],
      confirmText: '确认拒绝',
      danger: true
    });
    if (!confirmed) return;
    if (button) button.disabled = true;
    try {
      var payload = reason ? { reason: reason } : {};
      await api('POST', '/api/console/routing/domain-requests/' + encodeURIComponent(req.id) + '/reject', payload);
      state.routingError = '';
      await loadRouting();
      toast('已拒绝自定义域申请', 'success');
    } catch (err) {
      state.routingError = (err && err.message) || String(err);
      toast(state.routingError, 'error');
    }
    render();
  }

  function viewRoutingDomainRequests() {
    var requests = state.routingDomainRequests || [];
    var card = h('section', { class: 'card', id: 'routing-domain-requests-card' },
      h('h2', { class: 'card-title', text: '自定义域申请' }),
      h('p', { class: 'card-desc', text: '成员提交的自定义域申请：DNS TXT 验证通过后由管理员批准，才会写入 config/routes.json 并热加载生效；已验证不等于自动生效。' })
    );
    if (state.routingDomainRequestsError) {
      card.appendChild(h('div', { class: 'notice error', role: 'alert', text: state.routingDomainRequestsError }));
      return card;
    }
    if (!requests.length) {
      card.appendChild(h('div', { class: 'empty', text: '暂无自定义域申请。' }));
      return card;
    }
    var tbody = h('tbody');
    requests.forEach(function (req) {
      var actions = h('div', { class: 'row-actions' });
      if (req.status === 'verified') {
        var approveBtn = h('button', {
          class: 'btn primary btn-sm',
          type: 'button',
          text: '批准',
          onclick: function () { approveRoutingDomainRequest(req, approveBtn); }
        });
        actions.appendChild(approveBtn);
      } else if (req.status === 'pending') {
        actions.appendChild(h('button', {
          class: 'btn btn-sm',
          type: 'button',
          text: '批准',
          disabled: true,
          title: '需先完成 DNS TXT 验证'
        }));
        actions.appendChild(h('span', { class: 'item-meta', text: '先完成 DNS 验证' }));
      }
      if (req.status === 'pending' || req.status === 'verified') {
        var rejectBtn = h('button', {
          class: 'btn ghost btn-sm danger',
          type: 'button',
          text: '拒绝',
          onclick: function () { rejectRoutingDomainRequest(req, rejectBtn); }
        });
        actions.appendChild(rejectBtn);
      }
      if (!actions.firstChild) actions.appendChild(h('span', { class: 'item-meta', text: '—' }));
      tbody.appendChild(h('tr', null,
        h('td', null, h('span', { class: 'mono', text: req.host })),
        h('td', null, h('span', { class: 'mono', text: req.handle })),
        h('td', null, h('span', { text: (req.username || '—') + (req.accountId ? ' · ' + req.accountId : '') })),
        h('td', null, h('span', { class: 'badge ' + routingDomainStatusTone(req.status), text: routingDomainStatusLabel(req.status) })),
        h('td', null, h('span', { class: 'mono', text: formatTimestamp(req.createdAtMs) })),
        h('td', null, actions)
      ));
    });
    card.appendChild(h('div', { class: 'table-wrap' },
      h('table', { class: 'facts routing-table' },
        h('thead', null, h('tr', null,
          h('th', { text: '域名' }),
          h('th', { text: '租户 handle' }),
          h('th', { text: '账号' }),
          h('th', { text: '状态' }),
          h('th', { text: '申请时间' }),
          h('th', { text: '操作' })
        )),
        tbody
      )
    ));
    return card;
  }

  function routingBindingRow(binding, index, draft, editable) {
    var idInput = h('input', { class: 'input', type: 'text', maxlength: 64, placeholder: '例如 site', autocomplete: 'off', disabled: editable ? null : true });
    idInput.value = binding.id || '';
    idInput.addEventListener('input', function () { binding.id = idInput.value; });
    var hostInput = h('input', { class: 'input', type: 'text', maxlength: 300, placeholder: '例如 example.com 或 *', autocomplete: 'off', disabled: editable ? null : true });
    hostInput.value = binding.host || '';
    hostInput.addEventListener('input', function () { binding.host = hostInput.value; });
    var prefixInput = h('input', { class: 'input', type: 'text', maxlength: 64, placeholder: '/ 或 /admin', autocomplete: 'off', disabled: editable ? null : true });
    prefixInput.value = binding.pathPrefix || '';
    prefixInput.addEventListener('input', function () { binding.pathPrefix = prefixInput.value; });
    var surfaceSelect = h('select', { class: 'select', disabled: editable ? null : true });
    ROUTING_SURFACES.forEach(function (surface) {
      var option = h('option', { value: surface, text: surface });
      if (surface === binding.surface) option.selected = true;
      surfaceSelect.appendChild(option);
    });
    surfaceSelect.addEventListener('change', function () { binding.surface = surfaceSelect.value; });
    var scopeSelect = h('select', { class: 'select', disabled: editable ? null : true });
    [['host-only', 'host-only'], ['shared-parent', 'shared-parent']].forEach(function (item) {
      var option = h('option', { value: item[0], text: item[1] });
      if (item[0] === (binding.sessionScope || 'host-only')) option.selected = true;
      scopeSelect.appendChild(option);
    });
    scopeSelect.addEventListener('change', function () { binding.sessionScope = scopeSelect.value; });
    var handleInput = h('input', { class: 'input', type: 'text', maxlength: 32, placeholder: '自定义域填 handle（留空=普通/通配绑定）', autocomplete: 'off', disabled: editable ? null : true });
    handleInput.value = binding.handle || '';
    handleInput.addEventListener('input', function () { binding.handle = handleInput.value; });
    var canonicalInput = h('input', { type: 'checkbox', disabled: editable ? null : true });
    canonicalInput.checked = binding.canonical !== false;
    canonicalInput.addEventListener('change', function () { binding.canonical = canonicalInput.checked; });
    var removeBtn = h('button', {
      class: 'btn ghost btn-sm danger', type: 'button', text: '移除',
      disabled: editable ? null : true,
      onclick: function () {
        draft.bindings.splice(index, 1);
        render();
      }
    });
    return h('div', { class: 'routing-binding-row' },
      h('div', { class: 'field' }, h('label', { text: 'ID' }), idInput),
      h('div', { class: 'field' }, h('label', { text: '主机' }), hostInput),
      h('div', { class: 'field' }, h('label', { text: '路径前缀' }), prefixInput),
      h('div', { class: 'field' }, h('label', { text: '业务面' }), surfaceSelect),
      h('div', { class: 'field' }, h('label', { text: '会话作用域' }), scopeSelect),
      h('div', { class: 'field' }, h('label', { text: '租户 handle' }), handleInput),
      h('div', { class: 'routing-binding-actions' },
        h('label', { class: 'check' }, canonicalInput, h('span', { text: '规范入口' })),
        removeBtn
      )
    );
  }

  function viewRouting() {
    var wrap = h('div', null, pageHead('系统', '路由与域名', '编辑路由绑定表并预览 Host + method + path 的解析结果；控制台只做表的编辑器，分发规则不变。'));
    if (state.routingError) {
      wrap.appendChild(h('div', { class: 'notice error', role: 'alert', text: state.routingError }));
    }
    var data = state.routing;
    if (!data) {
      if (state.routeError) wrap.appendChild(errorStateCard(state.routeError, true));
      else wrap.appendChild(loadingCard('正在读取路由绑定…', 'cards'));
      return wrap;
    }
    var table = data.table || {};
    var activeBindings = table.bindings || [];
    var draft = state.routingDraft || routingDraftFrom(data);
    var editable = !!data.canEdit;
    var sourceTone = data.source === 'routes-file' ? 'ok' : (data.source === 'base-domain-env' ? 'warn' : 'muted');

    var overviewCard = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '路由与域名' }),
        h('span', { class: 'badge ' + sourceTone, text: routingSourceLabel(data) })
      ),
      h('p', { class: 'card-desc', text: '一台后端、多个主机/路径入口绑定不同业务面；配置保存在站点 config/routes.json（热加载，无需重启），或由 HIVEPOST_BASE_DOMAIN 一次性展开内置绑定。' }),
      data.envLocked ? h('div', { class: 'notice warn', text: '当前由环境变量 HIVEPOST_BASE_DOMAIN 展开，绑定表只读；如需在控制台编辑，请移除该环境变量并重启（与 config/routes.json 互斥）。' }) : null,
      data.lastError ? h('div', { class: 'notice error', text: '最近热加载失败（已保留上一份有效表）：' + data.lastError }) : null,
      h('dl', { class: 'rows' },
        kvRow('来源', routingSourceLabel(data)),
        kvRow('规范主域名', table.primaryHost || '未设置'),
        kvRow('别名跳转', table.aliasRedirect === 'permanent' ? '301 永久' : '302 临时（no-store）'),
        kvRow('绑定数量', String(activeBindings.length)),
        kvRow('当前外壳协议', data.scheme === 'https' ? 'https' : 'http')
      ),
      h('div', { class: 'card-foot' },
        h('span', { class: 'saved-note', text: '解析预览与真实请求使用同一绑定表；保存写入前先校验，热加载立即生效。' }),
        h('span', { class: 'spacer' }),
        h('button', { class: 'btn btn-sm', type: 'button', text: '刷新', onclick: function () { refreshRouting(true); } }),
        data.source === 'routes-file' && editable
          ? h('button', { class: 'btn btn-sm danger', type: 'button', text: '恢复内置默认', onclick: resetRoutingDefaults })
          : null
      )
    );
    wrap.appendChild(overviewCard);

    var readBody = h('tbody');
    activeBindings.forEach(function (binding) {
      readBody.appendChild(h('tr', null,
        h('td', null, h('span', { class: 'mono', text: binding.id })),
        h('td', null, h('span', { class: 'mono', text: binding.host })),
        h('td', null, h('span', { class: 'mono', text: binding.pathPrefix })),
        h('td', null, h('span', { class: 'badge accent', text: binding.surface })),
        h('td', null, h('span', { class: 'badge ' + (binding.canonical ? 'ok' : 'muted'), text: binding.canonical ? '规范入口' : '别名' })),
        h('td', null, h('span', { class: 'badge ' + (binding.sessionScope === 'shared-parent' ? 'warn' : 'muted'), text: binding.sessionScope }))
      ));
    });
    wrap.appendChild(h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '当前生效绑定（只读）' }),
      h('p', { class: 'card-desc', text: '来自当前生效绑定表（热加载后立即更新）；每业务面恰好一个 canonical 绑定。' }),
      activeBindings.length
        ? h('div', { class: 'table-wrap' },
          h('table', { class: 'facts routing-table' },
            h('thead', null, h('tr', null,
              h('th', { text: 'ID' }), h('th', { text: '主机' }), h('th', { text: '路径前缀' }),
              h('th', { text: '业务面' }), h('th', { text: '规范' }), h('th', { text: '会话作用域' })
            )),
            readBody
          ))
        : h('div', { class: 'empty', text: '暂无绑定。' })
    ));

    if (!editable) {
      wrap.appendChild(h('section', { class: 'card' },
        h('div', { class: 'notice warn', text: '当前绑定表由环境变量展开，只读不可编辑；解析预览仍可使用。' })
      ));
    } else {
      var primaryInput = h('input', { class: 'input', id: 'routing-primary-host', type: 'text', maxlength: 253, placeholder: '例如 example.com（可带端口）', autocomplete: 'off' });
      primaryInput.value = draft.primaryHost || '';
      primaryInput.addEventListener('input', function () { draft.primaryHost = primaryInput.value; });
      var aliasSelect = h('select', { class: 'select', id: 'routing-alias-redirect' });
      [['temporary', '302 临时（no-store，默认）'], ['permanent', '301 永久']].forEach(function (item) {
        var option = h('option', { value: item[0], text: item[1] });
        if (item[0] === (draft.aliasRedirect || 'temporary')) option.selected = true;
        aliasSelect.appendChild(option);
      });
      aliasSelect.addEventListener('change', function () { draft.aliasRedirect = aliasSelect.value; });

      var rowsBox = h('div', { class: 'routing-binding-list' });
      (draft.bindings || []).forEach(function (binding, index) {
        rowsBox.appendChild(routingBindingRow(binding, index, draft, true));
      });
      if (!(draft.bindings || []).length) {
        rowsBox.appendChild(h('div', { class: 'empty', text: '暂无绑定；点击「新增绑定」添加至少六个业务面的 canonical 绑定。' }));
      }
      var saveBtn = h('button', { class: 'btn primary', type: 'submit', text: '保存并热加载' });
      var editorForm = h('form', {
        class: 'routing-editor-form',
        onsubmit: function (event) {
          event.preventDefault();
          saveRoutingDraft(false, saveBtn);
        }
      },
        h('div', { class: 'field-grid' },
          h('div', { class: 'field' },
            h('label', { for: 'routing-primary-host', text: '规范主域名 primaryHost' }),
            primaryInput,
            h('span', { class: 'help', text: '主机名（可带端口），不能包含协议/路径/IP；存在精确主机绑定时必须可确定。' })
          ),
          h('div', { class: 'field' },
            h('label', { for: 'routing-alias-redirect', text: '别名跳转策略' }),
            aliasSelect,
            h('span', { class: 'help', text: '用于非 canonical 绑定跳转与精确主机未归属路径回主域名。' })
          )
        ),
        h('div', { class: 'card-head routing-bindings-head' },
          h('div', null,
            h('h2', { class: 'card-title', text: '绑定列表' }),
            h('p', { class: 'card-desc', text: '每条绑定把 (host, pathPrefix) 映射到业务面；每业务面恰好一个站点级 canonical；host 为 *、精确主机或通配 *.domain（仅 surface=space 租户只读空间）；自定义域用精确主机 + handle。' })
          ),
          h('button', {
            class: 'btn btn-sm', type: 'button', text: '新增绑定',
            onclick: function () {
              draft.bindings.push({
                id: nextRoutingBindingId(draft),
                host: '',
                pathPrefix: '/new',
                surface: 'public-site',
                canonical: false,
                sessionScope: 'host-only',
                handle: ''
              });
              render();
            }
          })
        ),
        rowsBox,
        h('div', { class: 'card-foot' },
          h('span', { class: 'saved-note', text: '保存前按 RoutingTable::from_json 校验；原子写回 config/routes.json（0600），热加载立即生效；危险变更会二次确认。' }),
          h('span', { class: 'spacer' }),
          h('button', {
            class: 'btn ghost', type: 'button', text: '放弃更改',
            onclick: function () {
              state.routingDraft = routingDraftFrom(state.routing);
              state.routingError = '';
              render();
            }
          }),
          saveBtn
        )
      );
      wrap.appendChild(h('section', { class: 'card' },
        h('h2', { class: 'card-title', text: '编辑绑定表' }),
        h('p', { class: 'card-desc', text: '编辑并保存写回 config/routes.json；保存失败不会改动正在生效的绑定表。' }),
        editorForm
      ));
    }

    wrap.appendChild(viewRoutingDomainRequests());

    var hostInput = h('input', { class: 'input', id: 'routing-preview-host', type: 'text', maxlength: 300, placeholder: '例如 space.example.com 或 127.0.0.1:4318', autocomplete: 'off' });
    hostInput.value = state.routingPreviewHost || '';
    hostInput.addEventListener('input', function () { state.routingPreviewHost = hostInput.value; });
    var methodSelect = h('select', { class: 'select', id: 'routing-preview-method' });
    ROUTING_METHODS.forEach(function (method) {
      var option = h('option', { value: method, text: method });
      if (method === (state.routingPreviewMethod || 'GET')) option.selected = true;
      methodSelect.appendChild(option);
    });
    methodSelect.addEventListener('change', function () { state.routingPreviewMethod = methodSelect.value; });
    var pathInput = h('input', { class: 'input', id: 'routing-preview-path', type: 'text', maxlength: 2048, placeholder: '/space/alice 或 /studio?x=1', autocomplete: 'off' });
    pathInput.value = state.routingPreviewPath || '';
    pathInput.addEventListener('input', function () { state.routingPreviewPath = pathInput.value; });
    var previewBtn = h('button', { class: 'btn primary', type: 'submit', text: '预览解析' });
    var previewForm = h('form', {
      class: 'routing-preview-form',
      onsubmit: function (event) {
        event.preventDefault();
        runRoutingPreview();
      }
    },
      h('div', { class: 'routing-preview-grid' },
        h('div', { class: 'field' }, h('label', { for: 'routing-preview-host', text: 'Host' }), hostInput),
        h('div', { class: 'field' }, h('label', { for: 'routing-preview-method', text: '方法' }), methodSelect),
        h('div', { class: 'field' }, h('label', { for: 'routing-preview-path', text: '路径' }), pathInput)
      ),
      h('div', { class: 'card-foot' },
        h('span', { class: 'saved-note', text: '先校验 Host 守卫（403 auth.host），再按当前生效绑定表解析；显示改写、跳转或拒绝结果。' }),
        h('span', { class: 'spacer' }),
        previewBtn
      )
    );
    var previewCard = h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '解析预览' }),
      h('p', { class: 'card-desc', text: '输入 Host、方法与路径，预览当前生效绑定表的实际分发结果（不会发起真实请求）。' }),
      previewForm
    );
    if (state.routingPreviewError) {
      previewCard.appendChild(h('div', { class: 'notice error', role: 'alert', text: state.routingPreviewError }));
    }
    var preview = state.routingPreview;
    if (preview) {
      var actionLabel = preview.action === 'redirect' ? '跳转'
        : (preview.action === 'reject' ? '拒绝访问'
          : (preview.rewrittenPath ? '内部改写' : '直通'));
      var actionTone = preview.action === 'continue' ? 'ok' : (preview.action === 'redirect' ? 'accent' : 'err');
      previewCard.appendChild(h('div', { class: 'routing-preview-result' },
        h('div', { class: 'item-title-row' },
          h('span', { class: 'mono', text: (preview.method || 'GET') + ' ' + (preview.host || '') + (preview.path || '') }),
          h('span', { class: 'badge ' + actionTone, text: actionLabel }),
          h('span', { class: 'badge muted', text: String(preview.status || '') })
        ),
        h('dl', { class: 'rows' },
          kvRow('解析结果', actionLabel),
          kvRow('状态码', String(preview.status || '—')),
          kvRow('内部改写路径', preview.rewrittenPath || '—'),
          kvRow('跳转地址', preview.location || '—'),
          kvRow('Cache-Control', preview.cacheControl || '—'),
          kvRow('错误码', preview.code || '—'),
          kvRow('说明', preview.message || '—')
        )
      ));
    }
    wrap.appendChild(previewCard);
    return wrap;
  }

  /* -------------------- 视图：集成（API Token 与 Webhook） -------------------- */

  async function refreshIntegrations() {
    state.integrationsError = '';
    try {
      await loadIntegrations();
    } catch (err) {
      state.integrationsError = err && err.message ? err.message : String(err);
    }
    render();
  }

  function integrationTokenStatus(status) {
    if (status === 'active') return ['活跃', 'ok'];
    if (status === 'expired') return ['已过期', 'warn'];
    if (status === 'revoked') return ['已撤销', 'muted'];
    return [status || '—', 'muted'];
  }

  function integrationDeliveryStatus(status) {
    if (status === 'pending') return ['待投递', 'warn'];
    if (status === 'delivered') return ['已送达', 'ok'];
    if (status === 'failed') return ['失败', 'err'];
    if (status === 'testing') return ['测试中', 'accent'];
    return [status || '—', 'muted'];
  }

  function integrationScopeLabel(scope) {
    var labels = { 'events.read': '读取事件', 'webhooks.read': '读取 Webhook', 'tokens.read': '读取令牌信息' };
    return labels[scope] || scope;
  }

  async function createApiToken(nameInput, scopeInputs, ttlSelect, button) {
    var name = nameInput.value.trim();
    var scopes = [];
    scopeInputs.forEach(function (input) { if (input.checked) scopes.push(input.value); });
    var ttl = parseInt(ttlSelect.value, 10);
    if (!name) { toast('请输入令牌名称', 'error'); return; }
    if (!scopes.length) { toast('至少选择一个作用域', 'error'); return; }
    if (!ttl) { toast('请选择有效期', 'error'); return; }
    button.disabled = true;
    try {
      var result = await api('POST', '/api/console/integrations/tokens', { name: name, scopes: scopes, expiresInSecs: ttl });
      state.integrationReveal = {
        kind: 'token',
        title: '新 API Token（仅显示一次）',
        value: result.token,
        notice: result.tokenNotice || '令牌只显示这一次，请立即保存到安全位置；服务端只保存哈希。'
      };
      state.integrationTokenForm = { name: '', scopes: ['events.read'], expiresInSecs: 86400 };
      toast('API Token 已创建', 'success');
      await refreshIntegrations();
    } catch (err) {
      toast((err && err.message) || String(err), 'error');
      button.disabled = false;
    }
  }

  async function revokeApiToken(token) {
    var confirmed = await showConfirmDialog({
      title: '撤销 API Token',
      desc: '撤销后使用该令牌的集成请求会立即失败，且不可恢复。',
      rows: [['名称', token.name], ['提示', 'hpat_…' + (token.tokenHint || '')]],
      confirmText: '撤销令牌',
      danger: true
    });
    if (!confirmed) return;
    try {
      await api('DELETE', '/api/console/integrations/tokens/' + encodeURIComponent(token.tokenId));
      toast('API Token 已撤销', 'success');
      await refreshIntegrations();
    } catch (err) {
      toast((err && err.message) || String(err), 'error');
    }
  }

  function integrationFormState() {
    if (!state.integrationWebhookForm) {
      state.integrationWebhookForm = { webhookId: '', name: '', url: '', eventKinds: [], enabled: true };
    }
    return state.integrationWebhookForm;
  }

  async function submitWebhookForm(formState, nameInput, urlInput, kindInputs, enabledInput, button) {
    var name = nameInput.value.trim();
    var url = urlInput.value.trim();
    var kinds = [];
    kindInputs.forEach(function (input) { if (input.checked) kinds.push(input.value); });
    if (!name) { toast('请输入 Webhook 名称', 'error'); return; }
    if (!url) { toast('请输入 Webhook 地址', 'error'); return; }
    if (!kinds.length) { toast('至少选择一个事件类型', 'error'); return; }
    button.disabled = true;
    try {
      var editing = !!formState.webhookId;
      var body = { name: name, url: url, eventKinds: kinds, enabled: !!enabledInput.checked };
      var result;
      if (editing) {
        result = await api('POST', '/api/console/integrations/webhooks/' + encodeURIComponent(formState.webhookId), body);
      } else {
        result = await api('POST', '/api/console/integrations/webhooks', body);
      }
      if (!editing && result && result.secret) {
        state.integrationReveal = {
          kind: 'webhook',
          title: '新 Webhook 签名密钥（仅显示一次）',
          value: result.secret,
          notice: result.secretNotice || '签名密钥只显示这一次，请立即保存；服务端仅保存密文与提示后缀。'
        };
      }
      state.integrationWebhookForm = { webhookId: '', name: '', url: '', eventKinds: [], enabled: true };
      toast(editing ? 'Webhook 已更新' : 'Webhook 已创建', 'success');
      await refreshIntegrations();
    } catch (err) {
      toast((err && err.message) || String(err), 'error');
      button.disabled = false;
    }
  }

  async function toggleWebhook(webhook) {
    try {
      await api('POST', '/api/console/integrations/webhooks/' + encodeURIComponent(webhook.webhookId), { enabled: !webhook.enabled });
      toast(webhook.enabled ? 'Webhook 已停用' : 'Webhook 已启用', 'success');
      await refreshIntegrations();
    } catch (err) {
      toast((err && err.message) || String(err), 'error');
    }
  }

  async function rotateWebhookSecret(webhook) {
    var confirmed = await showConfirmDialog({
      title: '轮换签名密钥',
      desc: '生成新的签名密钥后，旧密钥立即失效；接收端需要更新为新密钥才能校验后续投递。',
      rows: [['Webhook', webhook.name], ['当前密钥版本', 'v' + (webhook.secretVersion || 1)]],
      confirmText: '轮换密钥',
      danger: true
    });
    if (!confirmed) return;
    try {
      var result = await api('POST', '/api/console/integrations/webhooks/' + encodeURIComponent(webhook.webhookId) + '/rotate-secret', {});
      state.integrationReveal = {
        kind: 'webhook',
        title: '新的 Webhook 签名密钥（仅显示一次）',
        value: result.secret,
        notice: result.secretNotice || '新签名密钥只显示这一次，旧密钥立即失效。'
      };
      toast('签名密钥已轮换', 'success');
      await refreshIntegrations();
    } catch (err) {
      toast((err && err.message) || String(err), 'error');
    }
  }

  async function testWebhookDelivery(webhook, button) {
    if (button) button.disabled = true;
    try {
      var result = await api('POST', '/api/console/integrations/webhooks/' + encodeURIComponent(webhook.webhookId) + '/test', {});
      if (result && result.ok) {
        toast('测试投递成功（HTTP ' + (result.httpStatus || '200') + '）', 'success');
      } else {
        toast('测试投递失败：' + ((result && result.errorCode) || '未知错误'), 'error');
      }
      await refreshIntegrations();
    } catch (err) {
      toast((err && err.message) || String(err), 'error');
      if (button) button.disabled = false;
    }
  }

  async function deleteWebhook(webhook) {
    var confirmed = await showConfirmDialog({
      title: '删除 Webhook',
      desc: '删除后不再向该地址投递事件；未完成的待投递记录会标记失败。',
      rows: [['名称', webhook.name], ['地址', webhook.url]],
      confirmText: '删除 Webhook',
      danger: true
    });
    if (!confirmed) return;
    try {
      await api('DELETE', '/api/console/integrations/webhooks/' + encodeURIComponent(webhook.webhookId));
      if (state.integrationWebhookForm && state.integrationWebhookForm.webhookId === webhook.webhookId) {
        state.integrationWebhookForm = { webhookId: '', name: '', url: '', eventKinds: [], enabled: true };
      }
      toast('Webhook 已删除', 'success');
      await refreshIntegrations();
    } catch (err) {
      toast((err && err.message) || String(err), 'error');
    }
  }

  function viewIntegrations() {
    var wrap = h('div', null, pageHead('系统', '集成', '作用域 API Token 与 Webhook：Token 只保存哈希并按作用域授权集成接口；Webhook 复用宿主与插件自定义事件并签名投递。'));
    if (state.integrationsError) wrap.appendChild(h('div', { class: 'notice error', text: state.integrationsError }));
    var data = state.integrations;
    if (!data) {
      if (state.routeError) wrap.appendChild(errorStateCard(state.routeError, true));
      else wrap.appendChild(loadingCard('正在读取集成配置…', 'cards'));
      return wrap;
    }
    var tokenData = data.tokens || {};
    var webhookData = data.webhooks || {};
    var scopes = tokenData.scopes || [];
    var tokens = tokenData.tokens || [];
    var webhooks = webhookData.webhooks || [];
    var deliveries = webhookData.deliveries || [];
    var eventKinds = webhookData.eventKinds || [];
    var limits = tokenData.limits || {};
    var webhookLimits = webhookData.limits || {};

    if (state.integrationReveal) {
      var reveal = state.integrationReveal;
      wrap.appendChild(h('section', { class: 'card integration-reveal' },
        h('div', { class: 'item-title-row' },
          h('h2', { class: 'card-title', text: reveal.title }),
          h('span', { class: 'badge warn', text: '仅显示一次' })
        ),
        h('p', { class: 'card-desc', text: reveal.notice || '' }),
        snippetBlock(reveal.kind === 'token' ? 'API Token' : 'Webhook 签名密钥', reveal.value),
        h('div', { class: 'card-foot' },
          h('span', { class: 'saved-note', text: '关闭后无法再次查看，只能重新创建或轮换。' }),
          h('span', { class: 'spacer' }),
          h('button', { class: 'btn btn-sm', type: 'button', text: '我已保存，关闭提示', onclick: function () { state.integrationReveal = null; render(); } })
        )
      ));
    }

    // Token 创建表单
    var tokenForm = state.integrationTokenForm || { name: '', scopes: ['events.read'], expiresInSecs: 86400 };
    var tokenNameInput = h('input', { class: 'input', id: 'integration-token-name', type: 'text', maxlength: 60, placeholder: '例如：CI 部署 / 监控同步', autocomplete: 'off' });
    tokenNameInput.value = tokenForm.name || '';
    var tokenScopeInputs = [];
    var scopeBox = h('div', { class: 'integration-scopes' });
    scopes.forEach(function (scope) {
      var input = h('input', { type: 'checkbox', value: scope.id });
      input.checked = (tokenForm.scopes || []).indexOf(scope.id) !== -1;
      tokenScopeInputs.push(input);
      scopeBox.appendChild(h('label', { class: 'check' },
        input,
        h('span', null, h('strong', { class: 'mono', text: scope.id }), ' · ' + (scope.description || integrationScopeLabel(scope.id)))
      ));
    });
    var ttlSelect = h('select', { class: 'select', id: 'integration-token-ttl' });
    [
      ['3600', '1 小时'],
      ['86400', '24 小时'],
      ['2592000', '30 天'],
      ['7776000', '90 天'],
      ['31536000', '365 天']
    ].forEach(function (item) {
      var option = h('option', { value: item[0], text: item[1] });
      if (String(tokenForm.expiresInSecs || 86400) === item[0]) option.selected = true;
      ttlSelect.appendChild(option);
    });
    var tokenSubmit = h('button', { class: 'btn primary', type: 'submit', text: '创建 API Token' });
    var tokenCreateForm = h('form', {
      class: 'tool-form',
      onsubmit: function (event) {
        event.preventDefault();
        createApiToken(tokenNameInput, tokenScopeInputs, ttlSelect, tokenSubmit);
      }
    },
      h('div', { class: 'field-grid' },
        h('div', { class: 'field' },
          h('label', { for: 'integration-token-name', text: '令牌名称' }),
          tokenNameInput
        ),
        h('div', { class: 'field' },
          h('label', { for: 'integration-token-ttl', text: '有效期' }),
          ttlSelect
        )
      ),
      h('div', { class: 'field' },
        h('label', { text: '作用域（最小授权）' }),
        scopeBox,
        h('span', { class: 'help', text: '固定白名单，不支持通配符；令牌无法访问控制台管理接口，也不能替代登录会话或 MCP 令牌。' })
      ),
      h('div', { class: 'card-foot' },
        h('span', { class: 'saved-note', text: '最多 ' + (limits.maxTokens || 32) + ' 个活跃令牌；明文只显示一次，服务端仅保存哈希。' }),
        h('span', { class: 'spacer' }),
        tokenSubmit
      )
    );

    var tokenCard = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: 'API Token' }),
        h('span', { class: 'badge muted', text: tokens.length + ' 个' })
      ),
      h('p', { class: 'card-desc', text: '用于服务端集成接口 Bearer 鉴权（Authorization: Bearer hpat_…）；按作用域授权 events.read / webhooks.read / tokens.read，可设过期时间并即时撤销。' }),
      tokenCreateForm
    );
    if (!tokens.length) {
      tokenCard.appendChild(h('div', { class: 'empty', text: '尚未创建 API Token。' }));
    } else {
      var tokenBody = h('tbody');
      tokens.forEach(function (token) {
        var info = integrationTokenStatus(token.status);
        var actions = h('td', null);
        if (token.status === 'active') {
          actions.appendChild(h('button', { class: 'btn btn-sm danger', type: 'button', text: '撤销', onclick: function () { revokeApiToken(token); } }));
        } else {
          actions.appendChild(h('span', { class: 'item-meta', text: '—' }));
        }
        tokenBody.appendChild(h('tr', null,
          h('td', null,
            h('div', { text: token.name || '—' }),
            h('div', { class: 'item-meta mono', text: 'hpat_…' + (token.tokenHint || '') })
          ),
          h('td', null, (token.scopes || []).map(function (scope) {
            return h('span', { class: 'badge mono', text: scope });
          })),
          h('td', null, h('span', { class: 'badge ' + info[1], text: info[0] })),
          h('td', { class: 'mono', text: formatTimestamp(token.createdAtMs) }),
          h('td', { class: 'mono', text: formatTimestamp(token.expiresAtMs) }),
          h('td', { class: 'mono', text: token.lastUsedAtMs ? formatTimestamp(token.lastUsedAtMs) : '从未使用' }),
          actions
        ));
      });
      tokenCard.appendChild(h('div', { class: 'table-wrap' },
        h('table', { class: 'facts' },
          h('thead', null, h('tr', null,
            h('th', { text: '名称 / 提示' }), h('th', { text: '作用域' }), h('th', { text: '状态' }),
            h('th', { text: '创建时间' }), h('th', { text: '到期时间' }), h('th', { text: '最近使用' }), h('th', { text: '操作' })
          )),
          tokenBody
        )
      ));
    }
    wrap.appendChild(tokenCard);

    // Webhook 创建 / 编辑表单
    var formState = integrationFormState();
    var editing = !!formState.webhookId;
    var whNameInput = h('input', { class: 'input', id: 'integration-webhook-name', type: 'text', maxlength: 60, placeholder: '例如：发布流水线通知', autocomplete: 'off' });
    whNameInput.value = formState.name || '';
    var whUrlInput = h('input', { class: 'input', id: 'integration-webhook-url', type: 'url', maxlength: 300, placeholder: 'https://hooks.example.com/hivepost 或 http://127.0.0.1:…', autocomplete: 'off', spellcheck: 'false' });
    whUrlInput.value = formState.url || '';
    var whKindInputs = [];
    var whKindsBox = h('div', { class: 'integration-scopes' });
    eventKinds.forEach(function (item) {
      var input = h('input', { type: 'checkbox', value: item.kind });
      input.checked = (formState.eventKinds || []).indexOf(item.kind) !== -1;
      input.disabled = item.available === false;
      whKindInputs.push(input);
      var sourceText = item.source === 'plugin' ? '插件 · ' + (item.pluginName || item.pluginId || '') : '宿主';
      whKindsBox.appendChild(h('label', { class: 'check' + (item.available === false ? ' is-disabled' : '') },
        input,
        h('span', null,
          h('strong', { class: 'mono', text: item.kind }),
          ' · ' + (item.title || '') + ' ',
          h('span', { class: 'badge ' + (item.source === 'plugin' ? 'accent' : 'muted'), text: sourceText })
        )
      ));
    });
    var whEnabledInput = h('input', { type: 'checkbox' });
    whEnabledInput.checked = formState.enabled !== false;
    var whSubmit = h('button', { class: 'btn primary', type: 'submit', text: editing ? '保存 Webhook' : '创建 Webhook' });
    var whFormFoot = h('div', { class: 'card-foot' },
      h('span', { class: 'saved-note', text: '最多 ' + (webhookLimits.maxWebhooks || 16) + ' 个订阅；每条订阅最多 ' + (webhookLimits.maxEventKinds || 16) + ' 个事件类型；失败最多重试 ' + (webhookLimits.maxAttempts || 3) + ' 次。' }),
      h('span', { class: 'spacer' })
    );
    if (editing) {
      whFormFoot.appendChild(h('button', {
        class: 'btn ghost btn-sm', type: 'button', text: '取消编辑',
        onclick: function () {
          state.integrationWebhookForm = { webhookId: '', name: '', url: '', eventKinds: [], enabled: true };
          render();
        }
      }));
    }
    whFormFoot.appendChild(whSubmit);
    var whForm = h('form', {
      class: 'tool-form',
      onsubmit: function (event) {
        event.preventDefault();
        submitWebhookForm(formState, whNameInput, whUrlInput, whKindInputs, whEnabledInput, whSubmit);
      }
    },
      h('div', { class: 'field-grid' },
        h('div', { class: 'field' },
          h('label', { for: 'integration-webhook-name', text: '名称' }),
          whNameInput
        ),
        h('div', { class: 'field' },
          h('label', { for: 'integration-webhook-url', text: '投递地址' }),
          whUrlInput
        )
      ),
      h('div', { class: 'field' },
        h('label', { text: '订阅事件类型' }),
        whKindsBox,
        h('span', { class: 'help', text: '仅支持 https，或本机回环 http 地址；事件源复用宿主事件白名单与已安装插件的 publishEvents[] 声明。' })
      ),
      h('div', { class: 'field' },
        h('label', { class: 'check' }, whEnabledInput, h('span', { text: '启用订阅' }))
      ),
      whFormFoot
    );

    var webhookCard = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: editing ? '编辑 Webhook' : 'Webhook' }),
        h('span', { class: 'badge muted', text: webhooks.length + ' 个订阅 · ' + (webhookData.supportedCount || eventKinds.length) + ' 种事件' })
      ),
      h('p', { class: 'card-desc', text: '事件发布后由宿主队列扇出到匹配订阅，请求签名 X-HivePost-Signature = sha256=HMAC_SHA256(secret, "<timestamp>.<body>")，并附带 X-HivePost-Timestamp。' }),
      whForm
    );
    if (!webhooks.length) {
      webhookCard.appendChild(h('div', { class: 'empty', text: '尚未配置 Webhook 订阅。' }));
    } else {
      var whList = h('div', { class: 'item-list' });
      webhooks.forEach(function (wh) {
        var lastInfo = wh.lastStatus ? integrationDeliveryStatus(wh.lastStatus) : null;
        var actions = h('div', { class: 'item-actions' });
        actions.appendChild(h('button', {
          class: 'btn btn-sm', type: 'button', text: wh.enabled ? '停用' : '启用',
          onclick: function () { toggleWebhook(wh); }
        }));
        actions.appendChild(h('button', {
          class: 'btn btn-sm', type: 'button', text: '编辑',
          onclick: function () {
            state.integrationWebhookForm = {
              webhookId: wh.webhookId,
              name: wh.name || '',
              url: wh.url || '',
              eventKinds: (wh.eventKinds || []).slice(),
              enabled: !!wh.enabled
            };
            render();
          }
        }));
        actions.appendChild(h('button', {
          class: 'btn btn-sm', type: 'button', text: '轮换密钥',
          onclick: function () { rotateWebhookSecret(wh); }
        }));
        var testBtn = h('button', {
          class: 'btn btn-sm', type: 'button', text: '测试投递',
          onclick: function () { testWebhookDelivery(wh, testBtn); }
        });
        actions.appendChild(testBtn);
        actions.appendChild(h('button', {
          class: 'btn btn-sm danger', type: 'button', text: '删除',
          onclick: function () { deleteWebhook(wh); }
        }));
        whList.appendChild(h('div', { class: 'item' },
          h('div', { class: 'item-icon', text: (wh.name || 'W').charAt(0) }),
          h('div', { class: 'item-body' },
            h('div', { class: 'item-title-row' },
              h('h3', { class: 'item-title', text: wh.name || wh.webhookId }),
              h('span', { class: 'badge ' + (wh.enabled ? 'ok' : 'muted'), text: wh.enabled ? '已启用' : '已停用' }),
              h('span', { class: 'badge muted mono', text: 'whsec_…' + (wh.secretHint || '') + ' · v' + (wh.secretVersion || 1) }),
              lastInfo ? h('span', { class: 'badge ' + lastInfo[1], text: '最近：' + lastInfo[0] }) : null,
              wh.lastHttpStatus ? h('span', { class: 'badge muted mono', text: 'HTTP ' + wh.lastHttpStatus }) : null
            ),
            h('p', { class: 'item-desc mono integration-url', text: wh.url || '' }),
            h('div', { class: 'item-meta' },
              (wh.eventKinds || []).map(function (kind) {
                return h('span', { class: 'badge mono', text: kind });
              })
            ),
            h('p', { class: 'help', text: '待投递 ' + (wh.pendingCount || 0) + ' · 失败 ' + (wh.failureCount || 0) + (wh.lastErrorCode ? ' · 最近错误 ' + wh.lastErrorCode : '') + (wh.lastAttemptAtMs ? ' · 最近尝试 ' + formatTimestamp(wh.lastAttemptAtMs) : '') })
          ),
          actions
        ));
      });
      webhookCard.appendChild(whList);
    }
    webhookCard.appendChild(h('div', { class: 'card-foot' },
      h('span', { class: 'saved-note', text: '投递记录只保存元信息、状态码、错误码与载荷摘要，不保存载荷与响应正文。' }),
      h('span', { class: 'spacer' }),
      h('button', { class: 'btn btn-sm', type: 'button', text: '刷新集成', onclick: refreshIntegrations })
    ));
    wrap.appendChild(webhookCard);

    // 最近投递
    var deliveryCard = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: 'Webhook 最近投递' }),
        h('span', { class: 'badge muted', text: deliveries.length + ' 条' })
      ),
      h('p', { class: 'card-desc', text: '最新在前，最多 50 条；失败按指数退避最多重试 ' + (webhookLimits.maxAttempts || 3) + ' 次，每订阅 60 秒滑动窗口最多 ' + (webhookLimits.rateLimitMaxAttempts || 20) + ' 次尝试（超出后排队退避）。' })
    );
    if (!deliveries.length) {
      deliveryCard.appendChild(h('div', { class: 'empty', text: '暂无 Webhook 投递记录。' }));
    } else {
      var whNames = {};
      webhooks.forEach(function (wh) { whNames[wh.webhookId] = wh.name || wh.webhookId; });
      var deliveryBody = h('tbody');
      deliveries.forEach(function (item) {
        var info = integrationDeliveryStatus(item.status);
        var lastAttempt = item.attempts && item.attempts.length ? item.attempts[item.attempts.length - 1] : null;
        var attemptText = (item.attempt || 0) + ' 次' + (lastAttempt ? ' · ' + lastAttempt.status : '');
        deliveryBody.appendChild(h('tr', null,
          h('td', { class: 'mono', text: formatTimestamp(item.createdAtMs) }),
          h('td', { text: whNames[item.webhookId] || item.webhookId || '—' }),
          h('td', { class: 'mono', text: item.eventKind || '—' }),
          h('td', null, h('span', { class: 'badge ' + info[1], text: info[0] })),
          h('td', { class: 'mono', text: attemptText }),
          h('td', { class: 'mono', text: item.lastHttpStatus != null ? String(item.lastHttpStatus) : '—' }),
          h('td', { class: 'mono', text: item.lastErrorCode || '—' }),
          h('td', { class: 'mono', text: (item.payloadSha256 || '').slice(0, 12) + (item.payloadSha256 ? '… · ' + item.payloadBytes + ' B' : '—') })
        ));
      });
      deliveryCard.appendChild(h('div', { class: 'table-wrap' },
        h('table', { class: 'facts' },
          h('thead', null, h('tr', null,
            h('th', { text: '时间' }), h('th', { text: 'Webhook' }), h('th', { text: '事件' }),
            h('th', { text: '状态' }), h('th', { text: '尝试' }), h('th', { text: 'HTTP' }),
            h('th', { text: '错误' }), h('th', { text: '载荷摘要' })
          )),
          deliveryBody
        )
      ));
    }
    wrap.appendChild(deliveryCard);

    // 事件源目录
    var kindsCard = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '可用事件源' }),
        h('span', { class: 'badge muted', text: eventKinds.length + ' 种' })
      ),
      h('p', { class: 'card-desc', text: '宿主事件白名单与已安装插件声明的自定义事件（plugin.<插件 id>.<事件 id>）；不可用事件不会出现在可订阅白名单中。' })
    );
    if (!eventKinds.length) {
      kindsCard.appendChild(h('div', { class: 'empty', text: '暂无可用事件类型。' }));
    } else {
      var kindsList = h('div', { class: 'item-list' });
      eventKinds.forEach(function (item) {
        kindsList.appendChild(h('div', { class: 'item' },
          h('div', { class: 'item-body' },
            h('div', { class: 'item-title-row' },
              h('h3', { class: 'item-title mono', text: item.kind }),
              h('span', { class: 'badge ' + (item.source === 'plugin' ? 'accent' : 'muted'), text: item.source === 'plugin' ? '插件 · ' + (item.pluginName || item.pluginId || '') : '宿主' }),
              item.source === 'plugin'
                ? h('span', { class: 'badge ' + (item.available === false ? 'muted' : 'ok'), text: item.available === false ? '不可用' : '可用' })
                : null
            ),
            item.title || item.purpose ? h('p', { class: 'item-desc', text: (item.title || '') + (item.purpose ? ' · ' + item.purpose : '') }) : null
          )
        ));
      });
      kindsCard.appendChild(kindsList);
    }
    wrap.appendChild(kindsCard);

    // 集成接口说明
    wrap.appendChild(h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '集成接口（Bearer Token）' }),
      h('p', { class: 'card-desc', text: '仅接受 Authorization: Bearer hpat_…，不使用 Cookie 会话、不要求 CSRF；响应带 Cache-Control: no-store，与登录会话、MCP 令牌完全隔离。' }),
      snippetBlock('示例请求', 'curl -H "Authorization: Bearer hpat_..." https://<你的站点>/api/integrations/v1/events'),
      h('div', { class: 'item-list' },
        h('div', { class: 'item' }, h('div', { class: 'item-body' },
          h('div', { class: 'item-title-row' }, h('h3', { class: 'item-title mono', text: 'GET /api/integrations/v1/events' }), h('span', { class: 'badge mono', text: 'events.read' })),
          h('p', { class: 'item-desc', text: '读取事件总线最近 50 条记录与事件源目录。' })
        )),
        h('div', { class: 'item' }, h('div', { class: 'item-body' },
          h('div', { class: 'item-title-row' }, h('h3', { class: 'item-title mono', text: 'GET /api/integrations/v1/webhooks' }), h('span', { class: 'badge mono', text: 'webhooks.read' })),
          h('p', { class: 'item-desc', text: '读取 Webhook 订阅配置与事件源目录（不返回密钥）。' })
        )),
        h('div', { class: 'item' }, h('div', { class: 'item-body' },
          h('div', { class: 'item-title-row' }, h('h3', { class: 'item-title mono', text: 'GET /api/integrations/v1/webhooks/deliveries' }), h('span', { class: 'badge mono', text: 'webhooks.read' })),
          h('p', { class: 'item-desc', text: '读取最近 50 条 Webhook 投递记录（仅元信息与载荷摘要）。' })
        )),
        h('div', { class: 'item' }, h('div', { class: 'item-body' },
          h('div', { class: 'item-title-row' }, h('h3', { class: 'item-title mono', text: 'GET /api/integrations/v1/tokens' }), h('span', { class: 'badge mono', text: 'tokens.read' })),
          h('p', { class: 'item-desc', text: '读取当前 Bearer 令牌的元信息（状态、作用域、到期与最近使用时间）。' })
        ))
      )
    ));

    return wrap;
  }

  /* -------------------- 视图：站点健康 -------------------- */

  async function refreshHealth() {
    state.healthError = '';
    try {
      await loadHealth();
    } catch (err) {
      state.health = null;
      state.healthError = err && err.message ? err.message : String(err);
    }
    render();
  }

  function viewHealth() {
    var wrap = h('div', null, pageHead('系统', '站点健康', '数据库、磁盘、邮件通知、定时备份、对外服务与路由租户域绑定的快速体检。'));
    if (state.healthError) {
      wrap.appendChild(h('div', { class: 'notice error', text: state.healthError }));
    }
    var data = state.health;
    if (!data) {
      wrap.appendChild(loadingCard('正在检查站点健康…', 'cards'));
      return wrap;
    }
    var overall = data.status || 'warning';
    var labels = { ok: '一切正常', warning: '需要留意', error: '存在异常' };
    var classes = { ok: 'ok', warning: 'warn', error: 'err' };
    var refreshBtn = h('button', {
      class: 'btn btn-sm', type: 'button', text: '重新检查',
      onclick: function () { state.health = null; render(); refreshHealth(); }
    });
    wrap.appendChild(h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '总体状态' }),
        h('span', { class: 'badge ' + (classes[overall] || 'muted'), text: labels[overall] || overall })
      ),
      h('p', { class: 'card-desc', text: '最近检查：' + formatTimestamp(data.checkedAtMs) + ' · 版本 v' + (data.version || '—') + '。检查不会修改数据，只做连通性与可写性探测。' }),
      h('div', { class: 'card-foot' },
        h('span', { class: 'saved-note', text: '发现异常时请先处理后刷新本页确认' }),
        h('span', { class: 'spacer' }),
        refreshBtn
      )
    ));
    var checks = data.checks || [];
    var list = h('div', { class: 'item-list' });
    checks.forEach(function (check) {
      var st = check.status || 'warning';
      var badge = h('span', {
        class: 'badge ' + (classes[st] || 'muted'),
        text: { ok: '正常', warning: '注意', error: '异常' }[st] || st
      });
      var body = h('div', { class: 'item-body' },
        h('div', { class: 'item-title-row' },
          h('h3', { class: 'item-title', text: check.label || check.id || '检查项' }),
          badge
        ),
        h('p', { class: 'item-desc', text: check.summary || '' })
      );
      if (check.detail) body.appendChild(h('div', { class: 'item-meta', text: check.detail }));
      if (check.id === 'routing' && Array.isArray(check.staleBindings) && check.staleBindings.length) {
        var staleList = h('div', { class: 'item-list', id: 'health-stale-tenant-bindings' });
        check.staleBindings.forEach(function (item) {
          var staleBody = h('div', { class: 'item-body' },
            h('div', { class: 'item-title-row' },
              h('h4', { class: 'item-title mono', text: item.host || '—' }),
              h('span', { class: 'badge warn', text: item.kind === 'wildcard' ? '通配子域' : '自定义域' })
            ),
            h('p', { class: 'item-desc', text: 'handle「' + (item.handle || '—') + '」已不是启用账号的当前公开 handle' })
          );
          if (item.syncHandle) {
            staleBody.appendChild(h('div', { class: 'card-foot' },
              h('button', {
                class: 'btn btn-sm', type: 'button',
                text: '同步 handle 为「' + item.syncHandle + '」',
                onclick: function () { syncTenantBindingHandle(item, this); }
              })
            ));
          }
          staleList.appendChild(h('div', { class: 'item' }, staleBody));
        });
        body.appendChild(staleList);
      }
      if (check.id === 'routing' && (st === 'warning' || st === 'error')) {
        body.appendChild(h('div', { class: 'card-foot' },
          h('button', { class: 'btn btn-sm', type: 'button', text: '前往路由与域名', onclick: function () { navigate('routing'); } })
        ));
      }
      list.appendChild(h('div', { class: 'item' }, body));
    });
    wrap.appendChild(h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '检查项' }),
      h('p', { class: 'card-desc', text: '共 ' + checks.length + ' 项；警告项不阻断服务，异常项建议立即处理。' }),
      list
    ));
    return wrap;
  }

  async function syncTenantBindingHandle(item, button) {
    if (!item || !item.syncHandle) return;
    var confirmed = await showConfirmDialog({
      title: '同步租户绑定 handle',
      desc: '将把 config/routes.json 中该自定义域绑定的旧 handle 改写为账号改名后的当前公开 handle，并立即热加载生效；此变更属于危险变更（租户域映射），会改变该自定义域的规范入口与对外内容。',
      rows: [
        ['主机', item.host || '—'],
        ['原 handle', item.handle || '—'],
        ['同步为', item.syncHandle]
      ],
      confirmText: '确认同步',
      danger: true
    });
    if (!confirmed) return;
    if (button) button.disabled = true;
    try {
      await api('POST', '/api/console/routing/tenant-bindings/sync-handle', {
        bindingId: item.bindingId,
        confirmDangerous: true
      });
      toast('已同步租户绑定 handle 并热加载生效', 'success');
      await refreshHealth();
    } catch (err) {
      if (button) button.disabled = false;
      toast((err && err.message) || String(err), 'error');
    }
  }

  /* -------------------- 视图：更新 -------------------- */

  async function runUpdateCheck(manifest) {
    if (state.updatesBusy) return;
    state.updatesBusy = true;
    state.updatesResultError = '';
    render();
    try {
      var body = {};
      var channelSelect = document.getElementById('updates-channel');
      if (channelSelect && channelSelect.value) body.channel = channelSelect.value;
      if (manifest) body.manifest = manifest;
      state.updates = await api('POST', '/api/console/updates/check', body);
      state.updatesLastManifestRaw = manifest || null;
      if (manifest) state.updatesManifestText = '';
    } catch (err) {
      var message = err && err.message ? err.message : String(err);
      if (err && err.code) message += '（' + err.code + '）';
      state.updatesResultError = message;
      try { await loadUpdates(); } catch (_) {}
    }
    await refreshUpdateBadge();
    state.updatesBusy = false;
    render();
  }

  function checkOfflineManifest() {
    var raw = (state.updatesManifestText || '').trim();
    if (!raw) {
      state.updatesResultError = '请先粘贴离线更新清单 JSON。';
      render();
      return;
    }
    var parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (_) {
      state.updatesResultError = '离线更新清单不是合法 JSON。';
      render();
      return;
    }
    runUpdateCheck(parsed);
  }

  function updateStatusInfo(status) {
    if (status === 'available') return ['可更新', 'ok'];
    if (status === 'blocked') return ['被阻断', 'warn'];
    if (status === 'up-to-date') return ['已是最新', 'ok'];
    return [status || '—', 'muted'];
  }

  function blockerLabel(blocker) {
    var kind = blocker.kind === 'app' ? '应用' : '插件';
    return kind + ' ' + (blocker.id || '—') + ' v' + (blocker.version || '?') + ' 要求 ' + (blocker.requirement || '—');
  }

  function rollbackErrorText(err) {
    var message = err && err.message ? err.message : String(err);
    if (err && err.code) message += '（' + err.code + '）';
    return message;
  }

  async function refreshUpdatesAfterRollback(message) {
    try { await loadUpdates(); } catch (_) {}
    state.rollbackBusy = false;
    render();
    if (message) toast(message);
  }

  async function createRollbackPoint() {
    if (state.rollbackBusy) return;
    if (!window.confirm('创建回滚点将导出当前数据库与站点文件快照并加密保存到本机，可能耗时数秒。继续？')) return;
    state.rollbackBusy = true;
    state.updatesResultError = '';
    state.rollbackNote = '';
    render();
    try {
      await api('POST', '/api/console/updates/rollback-points', {});
      await refreshUpdatesAfterRollback('已创建回滚点');
    } catch (err) {
      state.updatesResultError = rollbackErrorText(err);
      await refreshUpdatesAfterRollback('');
    }
  }

  async function verifyRollbackPoint(id) {
    if (state.rollbackBusy) return;
    state.rollbackBusy = true;
    state.updatesResultError = '';
    state.rollbackNote = '';
    render();
    try {
      await api('POST', '/api/console/updates/rollback-points/' + encodeURIComponent(id) + '/verify', {});
      state.rollbackNote = '回滚点 ' + id + ' 校验通过（清单 MAC、快照摘要与结构一致）。';
    } catch (err) {
      state.updatesResultError = rollbackErrorText(err);
    }
    await refreshUpdatesAfterRollback('');
  }

  async function restoreRollbackPoint(id) {
    if (state.rollbackBusy) return;
    var point = null;
    var points = (state.updates && state.updates.rollback && state.updates.rollback.points) || [];
    points.forEach(function (entry) { if (entry.pointId === id) point = entry; });
    var confirmed = await showConfirmDialog({
      title: '恢复回滚点',
      desc: '将用回滚点 ' + id + ' 恢复站点：数据库逻辑快照与站点文件会被覆盖还原，并按恢复出的 VERSION 重新对齐 current 发布指针（备份、日志与更新暂存目录保持不变）；同时清理当前升级事务与待切换请求。恢复完成后建议重启服务。',
      rows: [
        ['回滚点', id],
        ['触发来源', point && point.trigger === 'upgrade' ? '升级自动创建' : '手动创建'],
        ['来源版本', 'v' + ((point && point.fromVersion) || '—')],
        ['恢复内容', '数据库 + 站点文件 + 发布指针对齐']
      ],
      warning: '恢复期间站点会短暂进入维护模式；确认继续恢复？',
      confirmText: '确认恢复',
      danger: true
    });
    if (!confirmed) return;
    state.rollbackBusy = true;
    state.updatesResultError = '';
    state.rollbackNote = '';
    state.rollbackReport = null;
    render();
    try {
      var res = await api('POST', '/api/console/updates/rollback-points/' + encodeURIComponent(id) + '/restore', {});
      state.rollbackReport = (res && res.restored) || null;
      state.rollbackNote = '已从回滚点恢复' + (state.rollbackReport && state.rollbackReport.restartRecommended ? '，建议重启服务' : '');
      await refreshUpdatesAfterRollback('已从回滚点恢复，建议重启服务');
    } catch (err) {
      state.updatesResultError = rollbackErrorText(err);
      await refreshUpdatesAfterRollback('');
    }
  }

  async function deleteRollbackPoint(id) {
    if (state.rollbackBusy) return;
    if (!window.confirm('删除回滚点 ' + id + '？删除后无法再用它恢复。')) return;
    state.rollbackBusy = true;
    state.updatesResultError = '';
    state.rollbackNote = '';
    render();
    try {
      await api('DELETE', '/api/console/updates/rollback-points/' + encodeURIComponent(id), {});
      await refreshUpdatesAfterRollback('已删除回滚点');
    } catch (err) {
      state.updatesResultError = rollbackErrorText(err);
      await refreshUpdatesAfterRollback('');
    }
  }

  async function prepareUpgrade() {
    if (state.upgradesBusy) return;
    if (!window.confirm('开始升级准备会重新校验更新清单，自动开启维护模式并创建升级回滚点；可随时取消升级准备并恢复维护状态。继续？')) return;
    state.upgradesBusy = true;
    state.updatesResultError = '';
    render();
    try {
      var body = {};
      var last = state.updates && state.updates.lastCheck;
      if (last && last.source === 'offline') {
        if (!state.updatesLastManifestRaw) throw new Error('离线清单需重新粘贴并校验后才能开始升级准备');
        body.manifest = state.updatesLastManifestRaw;
      }
      state.updates = await api('POST', '/api/console/updates/upgrade/prepare', body);
      toast('已创建升级回滚点并进入升级准备');
    } catch (err) {
      state.updatesResultError = rollbackErrorText(err);
      try { await loadUpdates(); } catch (_) {}
    }
    await refreshUpdateBadge();
    state.upgradesBusy = false;
    render();
  }

  async function abortUpgrade() {
    if (state.upgradesBusy) return;
    if (!window.confirm('取消升级准备会恢复准备前的维护状态并清除升级事务（已创建的升级回滚点保留）。继续？')) return;
    state.upgradesBusy = true;
    state.updatesResultError = '';
    render();
    try {
      state.updates = await api('POST', '/api/console/updates/upgrade/abort', {});
      toast('已取消升级准备并恢复维护状态');
    } catch (err) {
      state.updatesResultError = rollbackErrorText(err);
      try { await loadUpdates(); } catch (_) {}
    }
    await refreshUpdateBadge();
    state.upgradesBusy = false;
    render();
  }

  async function stageUpgradePackage() {
    if (state.upgradesBusy) return;
    state.upgradesBusy = true;
    state.updatesResultError = '';
    render();
    try {
      state.updates = await api('POST', '/api/console/updates/upgrade/stage', {});
      toast('更新包已暂存并校验通过');
    } catch (err) {
      state.updatesResultError = rollbackErrorText(err);
      try { await loadUpdates(); } catch (_) {}
    }
    await refreshUpdateBadge();
    state.upgradesBusy = false;
    render();
  }

  async function uploadUpgradePackage(file, input) {
    if (!file) return;
    if (state.upgradesBusy) { if (input) input.value = ''; return; }
    state.upgradesBusy = true;
    state.updatesResultError = '';
    render();
    try {
      var res = await fetch('/api/console/updates/upgrade/stage/upload', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/zip', 'X-Hivepost-CSRF': state.csrf },
        body: file
      });
      var data = null;
      try { data = await res.json(); } catch (_) { data = null; }
      if (res.status === 401) { location.replace('/login?next=' + encodeURIComponent('/console')); throw new Error('未登录'); }
      if (!res.ok) {
        var err = new Error((data && (data.error || data.message)) || ('上传失败（' + res.status + '）'));
        if (data && data.code) err.code = data.code;
        throw err;
      }
      state.updates = data;
      toast('离线更新包已暂存并校验通过');
    } catch (err) {
      state.updatesResultError = rollbackErrorText(err);
      try { await loadUpdates(); } catch (_) {}
    }
    if (input) input.value = '';
    await refreshUpdateBadge();
    state.upgradesBusy = false;
    render();
  }

  async function unpackUpgradePackage() {
    if (state.upgradesBusy) return;
    state.upgradesBusy = true;
    state.updatesResultError = '';
    render();
    try {
      state.updates = await api('POST', '/api/console/updates/upgrade/unpack', {});
      toast('更新包已解包并校验通过');
    } catch (err) {
      state.updatesResultError = rollbackErrorText(err);
      try { await loadUpdates(); } catch (_) {}
    }
    await refreshUpdateBadge();
    state.upgradesBusy = false;
    render();
  }

  async function applyUpgradePackage() {
    if (state.upgradesBusy) return;
    if (!window.confirm('应用更新包会用暂存版本覆盖站点程序与内置资产（配置、数据、备份、日志与更新目录保持不动）、安装 releases/ 发布目录，随后做健康检查；失败会自动回滚到升级回滚点。继续应用？')) return;
    state.upgradesBusy = true;
    state.updatesResultError = '';
    render();
    try {
      state.updates = await api('POST', '/api/console/updates/upgrade/apply', {});
      toast('更新包已应用并通过健康检查');
    } catch (err) {
      state.updatesResultError = rollbackErrorText(err);
      try { await loadUpdates(); } catch (_) {}
    }
    await refreshUpdateBadge();
    state.upgradesBusy = false;
    render();
  }

  async function switchUpgradeRelease() {
    if (state.upgradesBusy) return;
    if (!window.confirm('切换发布会把站点 current 指向 releases/ 下的新版本并自动重启服务：Unix 直接拉起新程序（原子符号链接切换），Windows 由 updater helper 等待旧进程退出后切换目录联接并拉起；容器与 systemd 形态不会原地改文件。升级回滚点仍保留可用于恢复。继续？')) return;
    state.upgradesBusy = true;
    state.updatesResultError = '';
    render();
    try {
      state.updates = await api('POST', '/api/console/updates/upgrade/switch', {});
      var tx = (state.updates && state.updates.upgrade && state.updates.upgrade.transaction) || {};
      var mode = (tx.restart && tx.restart.mode) || '';
      toast('已切换发布，正在重启服务（' + (mode === 'helper' ? 'Windows updater helper' : 'Unix 自重启') + '）');
      setTimeout(function () { refreshAfterRestart(); }, 2500);
      return;
    } catch (err) {
      // 服务可能已在响应写出后开始重启：网络中断按“重启中”处理并稍后刷新。
      if (err && !err.code) {
        toast('已切换发布，服务正在重启…');
        setTimeout(function () { refreshAfterRestart(); }, 3000);
        return;
      }
      state.updatesResultError = rollbackErrorText(err);
      try { await loadUpdates(); } catch (_) {}
    }
    state.upgradesBusy = false;
    render();
  }

  async function refreshAfterRestart() {
    try {
      await loadUpdates();
      state.upgradesBusy = false;
      state.updatesResultError = '';
      render();
    } catch (_) {
      setTimeout(function () { refreshAfterRestart(); }, 2000);
    }
  }

  function kindLabel(kind) {
    return { plugin: '插件', theme: '主题', app: '应用' }[kind] || kind || '扩展';
  }

  function extensionStatusInfo(status) {
    if (status === 'available') return ['可更新', 'ok'];
    if (status === 'up-to-date') return ['已是最新', 'ok'];
    if (status === 'downgrade') return ['拒绝降级', 'warn'];
    if (status === 'requires-host') return ['宿主版本不满足', 'warn'];
    if (status === 'source-too-old') return ['来源版本过低', 'warn'];
    if (status === 'not-installed') return ['未安装', 'muted'];
    return [status || '不兼容', 'muted'];
  }

  async function checkExtensions() {
    if (state.extensionsBusy) return;
    var raw = (state.extensionsManifestText || '').trim();
    var body = {};
    if (raw) {
      try {
        body.manifest = JSON.parse(raw);
      } catch (_) {
        state.updatesResultError = '离线扩展更新清单不是合法 JSON。';
        render();
        return;
      }
    }
    state.extensionsBusy = true;
    state.updatesResultError = '';
    render();
    try {
      await api('POST', '/api/console/updates/extensions/check', body);
      state.extensionsManifestText = '';
      await loadUpdates();
      toast('扩展更新检查完成');
    } catch (err) {
      state.updatesResultError = rollbackErrorText(err);
      try { await loadUpdates(); } catch (_) {}
    }
    state.extensionsBusy = false;
    render();
  }

  async function stageExtension(kind, id, version) {
    if (state.extensionsBusy) return;
    state.extensionsBusy = true;
    state.updatesResultError = '';
    render();
    try {
      await api('POST', '/api/console/updates/extensions/stage', { kind: kind, id: id, version: version });
      await loadUpdates();
      toast('扩展更新包已暂存并校验通过');
    } catch (err) {
      state.updatesResultError = rollbackErrorText(err);
      try { await loadUpdates(); } catch (_) {}
    }
    state.extensionsBusy = false;
    render();
  }

  async function uploadExtension(kind, id, version, file, input) {
    if (!file) return;
    if (state.extensionsBusy) { if (input) input.value = ''; return; }
    state.extensionsBusy = true;
    state.updatesResultError = '';
    render();
    try {
      var query = '?kind=' + encodeURIComponent(kind) + '&id=' + encodeURIComponent(id) + '&version=' + encodeURIComponent(version);
      var res = await fetch('/api/console/updates/extensions/upload' + query, {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/zip', 'X-Hivepost-CSRF': state.csrf },
        body: file
      });
      var data = null;
      try { data = await res.json(); } catch (_) { data = null; }
      if (res.status === 401) { location.replace('/login?next=' + encodeURIComponent('/console')); throw new Error('未登录'); }
      if (!res.ok) {
        var err = new Error((data && (data.error || data.message)) || ('上传失败（' + res.status + '）'));
        if (data && data.code) err.code = data.code;
        throw err;
      }
      await loadUpdates();
      toast('离线扩展包已暂存并校验通过');
    } catch (err) {
      state.updatesResultError = rollbackErrorText(err);
      try { await loadUpdates(); } catch (_) {}
    }
    if (input) input.value = '';
    state.extensionsBusy = false;
    render();
  }

  async function applyExtensionItem(kind, id, version, confirmPermissions, confirmDestructive) {
    if (state.extensionsBusy) return;
    state.extensionsBusy = true;
    state.updatesResultError = '';
    render();
    try {
      var res;
      try {
        res = await api('POST', '/api/console/updates/extensions/apply', {
          items: [{ kind: kind, id: id, version: version, confirmPermissions: !!confirmPermissions, confirmDestructive: !!confirmDestructive }]
        });
      } catch (err) {
        if (err && err.code === 'extension.permissions-unconfirmed' && !confirmPermissions) {
          if (!window.confirm(err.message + ' 确认新增权限/信任变更并继续应用？')) {
            state.extensionsBusy = false;
            render();
            return;
          }
          res = await api('POST', '/api/console/updates/extensions/apply', {
            items: [{ kind: kind, id: id, version: version, confirmPermissions: true, confirmDestructive: !!confirmDestructive }]
          });
        } else if (err && err.code === 'extension.destructive-confirm' && !confirmDestructive) {
          if (!window.confirm(err.message + ' 确认继续应用破坏性迁移？（如仍提示需要升级前备份，请改用运维 CLI app-upgrade）')) {
            state.extensionsBusy = false;
            render();
            return;
          }
          res = await api('POST', '/api/console/updates/extensions/apply', {
            items: [{ kind: kind, id: id, version: version, confirmPermissions: !!confirmPermissions, confirmDestructive: true }]
          });
        } else {
          throw err;
        }
      }
      var note = '扩展更新已应用（' + kindLabel(kind) + ' ' + id + ' v' + version + '）';
      if (res && res.needsEnable) note += '；插件已停用，请重新启用并授予新增权限';
      toast(note);
      await loadUpdates();
    } catch (err) {
      state.updatesResultError = rollbackErrorText(err);
      try { await loadUpdates(); } catch (_) {}
    }
    state.extensionsBusy = false;
    render();
  }

  async function applyAllStagedExtensions(staged) {
    if (state.extensionsBusy || !staged || !staged.length) return;
    if (!window.confirm('将批量应用 ' + staged.length + ' 个已暂存扩展更新（逐项执行并返回结果；确认即视为同意其中的新增权限/信任变更）；继续？')) return;
    state.extensionsBusy = true;
    state.updatesResultError = '';
    render();
    try {
      var items = staged.map(function (entry) {
        return { kind: entry.kind, id: entry.id, version: entry.version, confirmPermissions: true };
      });
      var res = await api('POST', '/api/console/updates/extensions/apply', { items: items });
      toast('批量扩展更新完成：成功 ' + (res.applied || 0) + ' 个，失败 ' + (res.failed || 0) + ' 个');
      await loadUpdates();
    } catch (err) {
      state.updatesResultError = rollbackErrorText(err);
      try { await loadUpdates(); } catch (_) {}
    }
    state.extensionsBusy = false;
    render();
  }

  function noticeKindLabel(kind) {
    var labels = {
      'system.upgrade.available': '可用更新',
      'system.upgrade.succeeded': '升级成功',
      'system.upgrade.failed': '升级失败',
      'system.upgrade.rollback': '升级回滚',
      'extension.update.succeeded': '扩展更新成功',
      'extension.update.failed': '扩展更新失败'
    };
    return labels[kind] || kind || '系统提醒';
  }

  async function markNoticeRead(id) {
    try {
      await api('POST', '/api/console/notices/' + encodeURIComponent(id) + '/read', {});
      if (state.route === 'updates') await loadUpdates();
      else if (state.route === 'agent') await loadAgent();
      await refreshUpdateBadge();
      toast('提醒已标记为已读', 'success');
      render();
    } catch (err) {
      toast((err && err.message) || '操作失败', 'error');
    }
  }

  async function markAllNoticesRead() {
    try {
      await api('POST', '/api/console/notices/read-all', {});
      if (state.route === 'updates') await loadUpdates();
      else if (state.route === 'agent') await loadAgent();
      await refreshUpdateBadge();
      toast('全部提醒已标记为已读', 'success');
      render();
    } catch (err) {
      toast((err && err.message) || '操作失败', 'error');
    }
  }

  function noticesList(notices) {
    var list = h('div', { class: 'item-list' });
    notices.forEach(function (notice) {
      var read = notice.read === true;
      var actions = read ? null : h('div', { class: 'item-actions' },
        h('button', {
          class: 'btn btn-sm ghost', type: 'button', text: '标记已读',
          onclick: function () { markNoticeRead(notice.id); }
        })
      );
      list.appendChild(h('div', { class: 'item' },
        h('div', { class: 'item-body' },
          h('div', { class: 'item-title-row' },
            h('h3', { class: 'item-title', text: notice.title || noticeKindLabel(notice.kind) }),
            h('span', { class: 'badge ' + (read ? 'muted' : 'accent'), text: read ? '已读' : '未读' }),
            h('span', { class: 'item-meta', text: noticeKindLabel(notice.kind) + ' · ' + formatTimestamp(notice.atMs) })
          ),
          notice.detail ? h('p', { class: 'item-desc', text: notice.detail }) : null
        ),
        actions
      ));
    });
    return list;
  }

  function updatesNotificationsCard(data) {
    var noteBox = data.notices || { unread: 0, notices: [] };
    var notices = noteBox.notices || [];
    var logs = data.notifications || [];
    var card = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '更新通知' }),
        h('span', { class: 'badge ' + (noteBox.unread > 0 ? 'accent' : 'muted'), text: (noteBox.unread || 0) + ' 条未读提醒' })
      ),
      h('p', { class: 'card-desc', text: '可用更新、升级成功/失败/回滚与扩展更新会写入站内提醒并接入事件总线（配置 SMTP 与通知接收邮箱后同时发信）；提醒同时显示在「工作台 → Agent」的系统提醒中。' })
    );
    if (notices.length) {
      card.appendChild(h('div', { class: 'item-title-row' },
        h('h3', { class: 'item-title', text: '站内提醒' }),
        noteBox.unread > 0 ? h('button', { class: 'btn btn-sm ghost', type: 'button', text: '全部标记已读', onclick: markAllNoticesRead }) : null
      ));
      card.appendChild(noticesList(notices));
    } else {
      card.appendChild(h('p', { class: 'help', text: '暂无更新站内提醒。' }));
    }
    if (logs.length) {
      card.appendChild(h('h3', { class: 'item-title', text: '最近发信记录' }));
      var statusLabels = { sent: '已发送', skipped: '已跳过', failed: '发送失败' };
      var logList = h('div', { class: 'item-list' });
      logs.forEach(function (item) {
        var status = item.status || '';
        var meta = [formatTimestamp(item.atMs), noticeKindLabel(item.kind)];
        if (item.recipient) meta.push(item.recipient);
        if (item.reason) meta.push(item.reason);
        logList.appendChild(h('div', { class: 'item' },
          h('div', { class: 'item-body' },
            h('div', { class: 'item-title-row' },
              h('h3', { class: 'item-title', text: item.subject || item.kind || '通知' }),
              h('span', { class: 'badge ' + (status === 'sent' ? 'ok' : (status === 'failed' ? 'warn' : 'muted')), text: statusLabels[status] || status || '—' })
            ),
            h('div', { class: 'item-meta', text: meta.join(' · ') }),
            item.detail ? h('p', { class: 'item-desc', text: item.detail }) : null
          )
        ));
      });
      card.appendChild(logList);
    }
    return card;
  }

  function extensionUpdatesCard(data) {
    var ext = data.extensionUpdates || {};
    var last = ext.lastCheck || null;
    var staged = ext.staged || [];
    var items = last ? (last.items || []) : [];
    var stagedMap = {};
    staged.forEach(function (entry) { stagedMap[entry.kind + '/' + entry.id] = entry; });
    var card = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '扩展更新' }),
        h('span', { class: 'badge ' + (last && last.availableCount > 0 ? 'ok' : 'muted'), text: last ? ((last.availableCount || 0) + ' 个可更新') : '未检查' })
      ),
      h('p', { class: 'card-desc', text: '插件 / 主题 / 应用复用同一签名扩展更新清单：验签 → 兼容门控 → 暂存校验 → 应用并重载；插件新增权限或信任变更需二次确认。' })
    );
    card.appendChild(h('dl', { class: 'rows' },
      kvRow('扩展更新源', ext.feed && ext.feed.configured ? '已配置' : '未配置', (ext.feed && ext.feed.env) || ''),
      kvRow('最近检查', last ? formatTimestamp(last.checkedAtMs) : '尚未检查', last ? ((last.source === 'offline' ? '离线清单' : '官方源') + ' · ' + last.channel) : ''),
      kvRow('已暂存', String(staged.length) + ' 个', '')
    ));
    if (ext.lastError) {
      card.appendChild(h('div', { class: 'notice error', text: ext.lastError.message || String(ext.lastError.code || '扩展更新检查失败') }));
    }
    if (last && items.length) {
      var list = h('div', { class: 'item-list' });
      items.forEach(function (item) {
        var st = extensionStatusInfo(item.status);
        var stg = stagedMap[item.kind + '/' + item.id];
        if (stg && stg.version !== item.version) stg = null;
        var body = h('div', { class: 'item-body' },
          h('div', { class: 'item-title', text: kindLabel(item.kind) + ' ' + item.id + '  v' + (item.installedVersion || '—') + ' → v' + item.version }),
          h('div', { class: 'item-meta', text: [
            item.requiresHost ? '宿主 ' + item.requiresHost : '',
            item.minFromVersion ? '最低来源 v' + item.minFromVersion : '',
            item.releaseNotes || ''
          ].filter(Boolean).join(' · ') })
        );
        var actions = h('div', { class: 'item-actions' });
        if (item.status === 'available') {
          if (stg) {
            actions.appendChild(h('span', { class: 'badge accent', text: '已暂存（' + (stg.source === 'offline' ? '离线包' : '官方源') + '）' }));
            var applyBtn = h('button', {
              class: 'btn btn-sm', type: 'button', text: state.extensionsBusy ? '正在处理…' : '应用更新',
              onclick: function () { applyExtensionItem(item.kind, item.id, item.version); }
            });
            applyBtn.disabled = !!state.extensionsBusy;
            actions.appendChild(applyBtn);
          } else {
            if (item.package && item.package.url) {
              var stageBtn = h('button', {
                class: 'btn btn-sm', type: 'button', text: state.extensionsBusy ? '正在处理…' : '下载并暂存',
                onclick: function () { stageExtension(item.kind, item.id, item.version); }
              });
              stageBtn.disabled = !!state.extensionsBusy;
              actions.appendChild(stageBtn);
            }
            var uploadInput = h('input', {
              class: 'input', type: 'file', accept: '.zip,application/zip',
              onchange: function (ev) { uploadExtension(item.kind, item.id, item.version, ev.target.files && ev.target.files[0], ev.target); }
            });
            uploadInput.disabled = !!state.extensionsBusy;
            actions.appendChild(uploadInput);
          }
        }
        list.appendChild(h('div', { class: 'item' },
          h('span', { class: 'badge ' + st[1], text: st[0] }),
          body,
          actions
        ));
      });
      card.appendChild(list);
    }
    if (staged.length > 1) {
      var batchBtn = h('button', {
        class: 'btn btn-sm', type: 'button', text: state.extensionsBusy ? '正在处理…' : '批量应用已暂存（' + staged.length + '）',
        onclick: function () { applyAllStagedExtensions(staged); }
      });
      batchBtn.disabled = !!state.extensionsBusy;
      card.appendChild(h('div', { class: 'card-foot' },
        h('span', { class: 'saved-note', text: '批量应用逐项执行并返回逐项结果，确认即同意新增权限/信任变更' }),
        h('span', { class: 'spacer' }),
        batchBtn
      ));
    }
    var extArea = h('textarea', {
      class: 'input textarea mono', id: 'extensions-manifest', rows: '3',
      placeholder: '粘贴离线扩展更新清单 JSON（含 signature 字段）',
      spellcheck: 'false',
      oninput: function (ev) { state.extensionsManifestText = ev.target.value; }
    });
    extArea.value = state.extensionsManifestText || '';
    var extBtn = h('button', {
      class: 'btn btn-sm', type: 'button', text: state.extensionsBusy ? '正在检查…' : '检查扩展更新',
      onclick: checkExtensions
    });
    extBtn.disabled = !!state.extensionsBusy;
    card.appendChild(extArea);
    card.appendChild(h('div', { class: 'card-foot' },
      h('span', { class: 'saved-note', text: '离线清单同样强制验签；未提供清单时从 HIVEPOST_EXTENSION_FEED_URL 拉取' }),
      h('span', { class: 'spacer' }),
      extBtn
    ));
    return card;
  }

  function deploymentCard(data) {
    var dep = data.deployment || {};
    var formText = { site: '站点目录', systemd: 'systemd 服务', container: '容器镜像' }[dep.form] || dep.form || '—';
    var rows = h('dl', { class: 'rows' },
      kvRow('部署形态', formText, dep.inPlaceUpgrade ? '支持原地替换、发布切换与重启协议' : '不原地改文件'),
      kvRow('当前发布', dep.currentRelease ? 'releases/' + dep.currentRelease : '尚未切换发布', (dep.releases || []).length ? '已安装 ' + (dep.releases || []).length + ' 个发布' : ''),
      kvRow('重启方式', { self: 'Unix 自重启', helper: 'Windows updater helper', manual: '人工重建/重启' }[dep.restartMode] || dep.restartMode || '—', '')
    );
    if ((dep.releases || []).length) {
      rows.appendChild(h('div', { class: 'row' },
        h('dt', { text: '发布目录' }),
        h('dd', null, h('code', { class: 'mono', text: (dep.releases || []).map(function (v) { return 'releases/' + v; }).join('  ') }))
      ));
    }
    var lastRestart = (data.upgrade && data.upgrade.lastRestart) || null;
    if (lastRestart) {
      var ok = lastRestart.ok === true;
      var detail = ok
        ? (lastRestart.mode === 'helper' ? 'Windows updater helper' : 'Unix 自重启') + ' · PID ' + (lastRestart.launchedPid || '—')
        : (lastRestart.error || '重启失败');
      rows.appendChild(h('div', { class: 'row' },
        h('dt', { text: '最近重启' }),
        h('dd', null,
          h('span', { class: 'badge ' + (ok ? 'ok' : 'err'), text: ok ? '成功' : '失败' }),
          ' ' + detail + (lastRestart.finishedAtMs ? ' · ' + formatTimestamp(lastRestart.finishedAtMs) : '')
        )
      ));
    }
    var card = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '部署形态' }),
        h('span', { class: 'badge ' + (dep.inPlaceUpgrade ? 'ok' : 'warn'), text: dep.inPlaceUpgrade ? '可原地升级' : '需要重新部署' })
      ),
      rows
    );
    if (dep.guidance) card.appendChild(h('div', { class: 'notice warn', text: dep.guidance }));
    return card;
  }

  function upgradeCard(data) {
    var up = data.upgrade || {};
    if (!up.inProgress) return null;
    var tx = up.transaction || {};
    var stageText = { 'rollback-point-ready': '回滚点已就绪', 'package-staged': '更新包已暂存', 'package-unpacked': '已解包校验', 'applied': '已应用（待切换）', 'switched': '已切换发布（待重启）' }[tx.stage] || '准备中…';
    var triggerLabel = tx.trigger === 'auto' ? '自动安全更新 · ' : '';
    var abortBtn = h('button', {
      class: 'btn btn-sm', type: 'button', text: state.upgradesBusy ? '正在处理…' : '取消升级准备',
      onclick: abortUpgrade
    });
    abortBtn.disabled = !!state.upgradesBusy;
    var card = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '升级准备' }),
        h('span', { class: 'badge accent', text: triggerLabel + stageText })
      ),
      h('p', { class: 'card-desc', text: '升级准备已重新校验更新清单；期间站点处于维护模式、已自动创建升级回滚点。可随时取消升级准备并恢复准备前的维护状态。' })
    );
    if (tx.trigger === 'auto') {
      card.appendChild(h('div', { class: 'notice', text: '本次升级由「自动安全更新」任务在维护窗口内自动完成门控、回滚点与应用到站点（仅 security 通道）；切换到新发布并重启由服务端在收到切换请求后自动执行，也可由管理员手动确认。' }));
    }
    var pendingSwitchRequest = data.upgrade && data.upgrade.switchRequest && data.upgrade.switchRequest.pending === true;
    if (pendingSwitchRequest) {
      card.appendChild(h('div', { class: 'notice', text: '已请求切换重启：服务端即将自动切换发布并重启（新进程启动后自动收尾）；页面会自动刷新，也可点击下方按钮立即切换。' }));
    }
    var upgradeLinkedPoint = null;
    var rollbackPointList = (data.rollback && data.rollback.points) || [];
    rollbackPointList.forEach(function (entry) {
      if (tx.rollbackPointId && entry.pointId === tx.rollbackPointId) upgradeLinkedPoint = entry;
    });
    if (up.error) {
      card.appendChild(h('div', { class: 'notice error', text: up.error }));
    } else if (tx.toVersion) {
      card.appendChild(h('dl', { class: 'rows' },
        kvRow('目标版本', 'v' + tx.toVersion, '当前 v' + (tx.fromVersion || '—')),
        kvRow('升级回滚点', tx.rollbackPointId || '—', upgradeLinkedPoint ? ('关联回滚点 · ' + (upgradeLinkedPoint.trigger === 'upgrade' ? '升级自动创建' : '手动创建') + ' · ' + formatTimestamp(upgradeLinkedPoint.createdAtMs)) : (tx.channel || '')),
        kvRow('开始时间', formatTimestamp(tx.startedAtMs))
      ));
      if (tx.stage === 'applied' || tx.stage === 'switched') {
        card.appendChild(h('div', { class: 'notice warn', text: '如切换或重启失败，可在下方「回滚点」卡对关联的升级回滚点执行一键恢复（会同时清理当前升级事务与待切换请求，恢复后建议重启）。' }));
      }
    }
    if (tx.staged) {
      var staged = tx.staged;
      card.appendChild(h('dl', { class: 'rows' },
        kvRow('暂存更新包', formatBytes(staged.bytes), staged.source === 'offline' ? '离线包' : '官方源'),
        kvRow('校验摘要', staged.sha256 || '—', String(staged.entries || 0) + ' 个条目'),
        kvRow('暂存时间', formatTimestamp(staged.stagedAtMs))
      ));
      card.appendChild(h('div', { class: 'notice', text: '更新包已暂存并校验通过；解包、应用、切换发布与重启在后续步骤完成。' }));
    } else if (tx.stage === 'rollback-point-ready') {
      var stageBtn = h('button', {
        class: 'btn btn-sm', type: 'button', text: state.upgradesBusy ? '正在处理…' : '下载并暂存更新包',
        onclick: stageUpgradePackage
      });
      stageBtn.disabled = !!state.upgradesBusy;
      var uploadInput = h('input', {
        class: 'input', id: 'upgrade-package-upload', type: 'file', accept: '.zip,application/zip',
        onchange: function (event) { uploadUpgradePackage(event.target.files && event.target.files[0], event.target); }
      });
      uploadInput.disabled = !!state.upgradesBusy;
      card.appendChild(h('div', { class: 'card-foot' },
        h('label', { class: 'field-inline', for: 'upgrade-package-upload' }, h('span', { text: '离线更新包' }), uploadInput),
        h('span', { class: 'spacer' }),
        stageBtn
      ));
    }
    if (tx.stage === 'package-staged') {
      var unpackBtn = h('button', {
        class: 'btn btn-sm', type: 'button', text: state.upgradesBusy ? '正在处理…' : '解包并校验',
        onclick: unpackUpgradePackage
      });
      unpackBtn.disabled = !!state.upgradesBusy;
      card.appendChild(h('div', { class: 'card-foot' },
        h('span', { class: 'saved-note', text: '解包会校验 VERSION、内置插件清单、示例配置与主题 JSON' }),
        h('span', { class: 'spacer' }),
        unpackBtn
      ));
    } else if (tx.stage === 'package-unpacked') {
      if (tx.unpacked) {
        card.appendChild(h('dl', { class: 'rows' },
          kvRow('解包文件', String(tx.unpacked.entries || 0) + ' 个', formatBytes(tx.unpacked.bytes)),
          kvRow('解包时间', formatTimestamp(tx.unpacked.unpackedAtMs))
        ));
      }
      var dep = data.deployment || {};
      if (dep.inPlaceUpgrade === false) {
        card.appendChild(h('div', { class: 'notice warn', text: dep.guidance || '当前部署形态不支持原地应用更新，请重新部署新版本。' }));
      } else {
        var applyBtn = h('button', {
          class: 'btn btn-sm', type: 'button', text: state.upgradesBusy ? '正在处理…' : '应用到站点',
          onclick: applyUpgradePackage
        });
        applyBtn.disabled = !!state.upgradesBusy;
        card.appendChild(h('div', { class: 'card-foot' },
          h('span', { class: 'saved-note', text: '应用会覆盖程序与内置资产、安装发布目录并做健康检查，失败自动回滚到升级回滚点' }),
          h('span', { class: 'spacer' }),
          applyBtn
        ));
      }
    } else if (tx.stage === 'applied') {
      if (tx.release) {
        card.appendChild(h('dl', { class: 'rows' },
          kvRow('发布目录', tx.release.dir || '—', (tx.release.files || 0) + ' 个文件 · ' + formatBytes(tx.release.bytes || 0)),
          kvRow('安装时间', formatTimestamp(tx.release.installedAtMs))
        ));
      }
      var depApplied = data.deployment || {};
      if (depApplied.inPlaceUpgrade === false) {
        card.appendChild(h('div', { class: 'notice warn', text: depApplied.guidance || '当前部署形态不支持原地切换发布，请重新部署新版本。' }));
      } else {
        var switchBtn = h('button', {
          class: 'btn btn-sm', type: 'button', text: state.upgradesBusy ? '正在处理…' : '切换到新发布',
          onclick: switchUpgradeRelease
        });
        switchBtn.disabled = !!state.upgradesBusy;
        card.appendChild(h('div', { class: 'card-foot' },
          h('span', { class: 'saved-note', text: pendingSwitchRequest ? '已请求切换重启：服务端 watcher 会自动切换发布并重启服务' : '切换会把 current 指向 releases/' + (tx.toVersion || '') + ' 并自动重启服务' }),
          h('span', { class: 'spacer' }),
          switchBtn
        ));
      }
    } else if (tx.stage === 'switched') {
      if (tx.restart) {
        var restartModeText = tx.restart.mode === 'helper' ? 'Windows updater helper（等待旧进程退出后切换 current 并拉起）' : 'Unix 自重启（原子切换 current 后拉起新进程）';
        var restartRows = h('dl', { class: 'rows' },
          kvRow('重启方式', restartModeText, formatTimestamp(tx.restart.scheduledAtMs))
        );
        if (tx.restart.launchedPid) restartRows.appendChild(kvRow('新进程 PID', String(tx.restart.launchedPid), ''));
        if (tx.restart.helperPid) restartRows.appendChild(kvRow('Helper PID', String(tx.restart.helperPid), tx.restart.planFile || ''));
        card.appendChild(restartRows);
      }
      card.appendChild(h('div', { class: 'notice', text: '已将 current 指向 releases/' + (tx.toVersion || '?') + '（' + formatTimestamp(tx.switchedAtMs) + '），服务正在重启；新进程启动后自动完成升级事务并写入重启结果；升级回滚点仍保留可用于恢复。' }));
    }
    if (tx.stage !== 'applied' && tx.stage !== 'switched') {
      card.appendChild(h('div', { class: 'card-foot' },
        h('span', { class: 'saved-note', text: '取消升级准备不会删除已创建的升级回滚点' }),
        h('span', { class: 'spacer' }),
        abortBtn
      ));
    }
    return card;
  }

  function rollbackCard(data) {
    var rb = data.rollback || {};
    var points = rb.points || [];
    var currentTx = (data.upgrade && data.upgrade.transaction) || null;
    var statusText = '仅站点目录模式可用';
    var statusClass = 'muted';
    if (rb.capable) {
      statusText = rb.keyReady ? '宿主密钥已就绪' : '首次创建时生成宿主密钥';
      statusClass = rb.keyReady ? 'ok' : 'accent';
    }
    var list = h('div', { class: 'item-list' });
    if (!points.length) {
      list.appendChild(h('p', { class: 'card-desc', text: '暂无回滚点。' }));
    } else {
      points.forEach(function (point) {
        var db = point.database || {};
        var files = point.files || {};
        var linked = !!(currentTx && currentTx.rollbackPointId && currentTx.rollbackPointId === point.pointId);
        var isUpgrade = point.trigger === 'upgrade';
        var badges = [h('span', { class: 'badge muted', text: isUpgrade ? '升级自动' : '手动' })];
        if (linked) badges.push(h('span', { class: 'badge accent', text: '当前升级事务回滚点' }));
        list.appendChild(h('div', { class: 'item' },
          h('div', { class: 'item-body' },
            h('div', { class: 'item-title-row' },
              h('h3', { class: 'item-title mono', text: point.pointId || '—' }),
              badges
            ),
            h('div', { class: 'item-meta', text: '创建于 ' + formatTimestamp(point.createdAtMs) + ' · 来源版本 v' + (point.fromVersion || '—') + ' · 数据库 ' + (db.rows || 0) + ' 行 / ' + (db.tableCount || 0) + ' 表 · 文件 ' + (files.count || 0) + ' 个 / ' + formatBytes(files.bytes) + ' · 占用 ' + formatBytes(point.sizeBytes) })
          ),
          h('div', { class: 'item-actions' },
            h('button', { class: 'btn ghost btn-sm', type: 'button', text: '校验', onclick: function () { verifyRollbackPoint(point.pointId); } }),
            h('button', {
              class: 'btn ' + (isUpgrade || linked ? 'primary ' : 'ghost ') + 'btn-sm', type: 'button',
              text: isUpgrade ? '一键恢复升级前状态' : '恢复',
              onclick: function () { restoreRollbackPoint(point.pointId); }
            }),
            h('button', { class: 'btn ghost btn-sm', type: 'button', text: '删除', onclick: function () { deleteRollbackPoint(point.pointId); } })
          )
        ));
      });
    }
    var createBtn = h('button', {
      class: 'btn btn-sm', type: 'button', text: state.rollbackBusy ? '正在处理…' : '创建回滚点',
      onclick: createRollbackPoint
    });
    createBtn.disabled = !rb.capable || !!state.rollbackBusy;
    var card = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '回滚点' }),
        h('span', { class: 'badge ' + statusClass, text: statusText })
      ),
      h('p', { class: 'card-desc', text: '回滚点 = 数据库逻辑快照 + 站点文件快照，由宿主本机临时密钥加密保护，不依赖备份口令、仅宿主可读；恢复会短暂进入维护模式，清理当前升级事务与待切换请求，并按恢复出的 VERSION 对齐 current 发布指针，完成后建议重启服务。最多保留 ' + (rb.maxPoints || 5) + ' 个，超出自动淘汰最旧。' })
    );
    if (state.rollbackNote) {
      card.appendChild(h('div', { class: 'notice', text: state.rollbackNote }));
    }
    var report = state.rollbackReport;
    if (report) {
      var health = report.health || {};
      var healthStatus = health.status || 'warning';
      var healthLabel = { ok: '正常', warning: '需要留意', error: '存在异常' }[healthStatus] || healthStatus;
      var healthCls = healthStatus === 'ok' ? 'ok' : (healthStatus === 'error' ? 'err' : 'warn');
      var cleared = report.upgradeCleared || {};
      var reportBox = h('div', { class: 'rollback-report' },
        h('div', { class: 'item-title-row' },
          h('strong', { text: '恢复结果' }),
          h('span', { class: 'badge ' + healthCls, text: '恢复后健康：' + healthLabel }),
          h('span', { class: 'badge ' + (report.restartRecommended ? 'warn' : 'muted'), text: report.restartRecommended ? '建议重启服务' : '无需重启' })
        ),
        h('dl', { class: 'rows' },
          kvRow('回滚点', report.pointId || '—', ''),
          kvRow('恢复文件', String(report.filesRestored || 0) + ' 个', '移除快照外 ' + String(report.filesRemoved || 0) + ' 个'),
          kvRow('数据库', String((report.database && report.database.rows) || 0) + ' 行', String((report.database && report.database.tableCount) || 0) + ' 表 · schema v' + ((report.database && report.database.schemaVersion) || '—')),
          kvRow('升级事务与切换请求', (cleared.transactionRemoved ? '升级事务已清理' : '无升级事务') + ' / ' + (cleared.switchRequestRemoved ? '切换请求已清理' : '无切换请求'), '')
        )
      );
      var checks = health.checks || [];
      if (checks.length) {
        var checkList = h('div', { class: 'item-list' });
        checks.forEach(function (check) {
          var st = check.status || 'warning';
          var stCls = st === 'ok' ? 'ok' : (st === 'error' ? 'err' : 'warn');
          var stText = { ok: '正常', warning: '需要留意', error: '异常' }[st] || st;
          checkList.appendChild(h('div', { class: 'item' },
            h('div', { class: 'item-body' },
              h('div', { class: 'item-title-row' },
                h('h3', { class: 'item-title', text: check.label || check.id || '检查项' }),
                h('span', { class: 'badge ' + stCls, text: stText })
              ),
              h('p', { class: 'item-desc', text: check.summary || '' })
            )
          ));
        });
        reportBox.appendChild(checkList);
      }
      reportBox.appendChild(h('p', { class: 'help', text: '下一步：建议重启服务后确认站点可访问；如健康检查有警告或异常项，可到「站点健康」查看处理建议；必要时可再次校验回滚点或从其他回滚点恢复。' }));
      reportBox.appendChild(h('div', { class: 'card-foot' },
        h('span', { class: 'spacer' }),
        h('button', { class: 'btn btn-sm', type: 'button', text: '查看站点健康', onclick: function () { navigate('health'); } })
      ));
      card.appendChild(reportBox);
    }
    card.appendChild(list);
    card.appendChild(h('div', { class: 'card-foot' },
      h('span', { class: 'saved-note', text: '宿主临时密钥与快照均不进入用户备份 zip' }),
      h('span', { class: 'spacer' }),
      createBtn
    ));
    return card;
  }

  var UPDATE_WEEKDAY_LABELS = ['周一', '周二', '周三', '周四', '周五', '周六', '周日'];

  function updateStartTimeText(minute) {
    var total = typeof minute === 'number' && minute >= 0 ? minute : 0;
    var hh = Math.floor(total / 60) % 24;
    var mm = total % 60;
    return (hh < 10 ? '0' : '') + hh + ':' + (mm < 10 ? '0' : '') + mm;
  }

  function parseUpdateStartTime(text) {
    var m = /^(\d{1,2}):(\d{2})$/.exec(String(text || '').trim());
    if (!m) return NaN;
    var hh = parseInt(m[1], 10);
    var mm = parseInt(m[2], 10);
    if (hh < 0 || hh > 23 || mm < 0 || mm > 59) return NaN;
    return hh * 60 + mm;
  }

  function updateLocalOffsetMinutes() {
    var offset = -new Date().getTimezoneOffset();
    return isFinite(offset) ? offset : 0;
  }

  function updateOffsetLabel(offset) {
    if (!offset) return 'UTC';
    var sign = offset > 0 ? '+' : '-';
    var abs = Math.abs(offset);
    var hh = Math.floor(abs / 60);
    var mm = abs % 60;
    return 'UTC' + sign + (hh < 10 ? '0' : '') + hh + ':' + (mm < 10 ? '0' : '') + mm;
  }

  function updateLocalTimeZoneLabel() {
    var offsetLabel = updateOffsetLabel(updateLocalOffsetMinutes());
    try {
      var zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
      if (zone) return zone + '（' + offsetLabel + '）';
    } catch (_) {}
    return '本地时间（' + offsetLabel + '）';
  }

  function updateModulo7(value) {
    return ((value % 7) + 7) % 7;
  }

  function updateFloorDiv(value, divisor) {
    return Math.floor(value / divisor);
  }

  // UTC 周计划（ISO 星期 1..7 + 当天分钟数）→ 浏览器本地时区的等价周计划。
  function updateUtcToLocalSchedule(win, offset) {
    var start = typeof win.startMinute === 'number' && win.startMinute >= 0 ? Math.floor(win.startMinute) : 0;
    var shift = updateFloorDiv(start + offset, 1440);
    var localMinute = ((start + offset) % 1440 + 1440) % 1440;
    var days = [];
    (win.weekdays || []).forEach(function (day) {
      if (typeof day === 'number' && day >= 1 && day <= 7) {
        var localDay = updateModulo7(day - 1 + shift) + 1;
        if (days.indexOf(localDay) < 0) days.push(localDay);
      }
    });
    days.sort(function (a, b) { return a - b; });
    return { weekdays: days, startMinute: localMinute, offsetMinutes: offset };
  }

  // 浏览器本地时区的周计划 → 存储/后端计算使用的 UTC 周计划（ISO 星期 1..7 + 当天分钟数）。
  function updateLocalToUtcSchedule(weekdays, localStartMinute, offset) {
    var shift = updateFloorDiv(localStartMinute - offset, 1440);
    var utcMinute = ((localStartMinute - offset) % 1440 + 1440) % 1440;
    var days = [];
    (weekdays || []).forEach(function (day) {
      if (typeof day === 'number' && day >= 1 && day <= 7) {
        var utcDay = updateModulo7(day - 1 + shift) + 1;
        if (days.indexOf(utcDay) < 0) days.push(utcDay);
      }
    });
    days.sort(function (a, b) { return a - b; });
    return { weekdays: days, startMinute: utcMinute };
  }

  function updateWeekdayListText(days) {
    var sorted = (days || []).slice().sort(function (a, b) { return a - b; });
    if (!sorted.length) return '—';
    return sorted.map(function (day) { return UPDATE_WEEKDAY_LABELS[day - 1] || ('周' + day); }).join('、');
  }

  function formatUtcTimestamp(ms) {
    if (typeof ms !== 'number' || ms <= 0) return '—';
    try { return new Date(ms).toISOString().slice(0, 16).replace('T', ' ') + ' UTC'; } catch (_) { return String(ms); }
  }

  function updateWindowSummary(data) {
    var w = (data && data.window) || {};
    if (!w.enabled) {
      return { text: '未启用（不限制时间）', localText: '未启用（不限制时间）', utcText: '', cls: 'muted' };
    }
    if (w.inWindow) {
      var localEnd = formatTimestamp(w.windowEndsAtMs);
      var utcEnd = formatUtcTimestamp(w.windowEndsAtMs);
      return {
        text: '窗口开放中' + (w.windowEndsAtMs ? ' · 至 ' + localEnd + '（' + utcEnd + '）' : ''),
        localText: '窗口开放中' + (w.windowEndsAtMs ? ' · 至 ' + localEnd : ''),
        utcText: w.windowEndsAtMs ? utcEnd : '',
        cls: 'ok'
      };
    }
    var localNext = formatTimestamp(w.nextStartAtMs);
    var utcNext = formatUtcTimestamp(w.nextStartAtMs);
    return {
      text: '未在窗口内' + (w.nextStartAtMs ? ' · 下次 ' + localNext + '（' + utcNext + '）' : ''),
      localText: '未在窗口内' + (w.nextStartAtMs ? ' · 下次 ' + localNext : ''),
      utcText: w.nextStartAtMs ? utcNext : '',
      cls: 'muted'
    };
  }

  async function saveUpdateSettings(form) {
    if (state.updatesBusy) return;
    var data = state.updates || {};
    var settings = data.settings || {};
    var wasAuto = settings.autoSecurityEnabled === true;
    var autoEnabled = !!form.autoInput.checked;
    var weekdays = [];
    form.weekdayInputs.forEach(function (input) {
      if (input.checked) weekdays.push(parseInt(input.value, 10));
    });
    var startMinute = parseUpdateStartTime(form.startInput.value);
    var duration = parseInt(form.durationInput.value, 10);
    if (!weekdays.length) {
      toast('请至少选择一天作为维护窗口', 'error');
      return;
    }
    if (!(startMinute >= 0 && startMinute < 1440)) {
      toast('维护窗口开始时间格式应为 HH:MM', 'error');
      return;
    }
    if (!(duration >= 15 && duration <= 720)) {
      toast('维护窗口持续时长需为 15–720 分钟', 'error');
      return;
    }
    if (autoEnabled && !wasAuto) {
      var ok = window.confirm('开启后仅在维护窗口内自动安装 security 通道的安全更新：仍强制验签、平台/版本/schema/扩展兼容门控，并在应用前自动创建升级回滚点；失败会自动回滚。确定显式开启自动安全更新？');
      if (!ok) return;
    }
    var offset = updateLocalOffsetMinutes();
    var utcSchedule = updateLocalToUtcSchedule(weekdays, startMinute, offset);
    state.updatesBusy = true;
    state.updatesResultError = '';
    render();
    try {
      state.updates = await api('POST', '/api/console/updates/settings', {
        channel: settings.channel || data.channel || 'stable',
        autoSecurityEnabled: autoEnabled,
        maintenanceWindow: {
          enabled: !!form.windowInput.checked,
          weekdays: utcSchedule.weekdays,
          startMinute: utcSchedule.startMinute,
          durationMinutes: duration
        }
      });
      toast('更新设置已保存', 'success');
    } catch (err) {
      state.updatesResultError = rollbackErrorText(err);
    }
    await refreshUpdateBadge();
    state.updatesBusy = false;
    render();
  }

  function updateSettingsCard(data) {
    var settings = data.settings || {};
    var win = settings.maintenanceWindow || { enabled: false, weekdays: [6, 7], startMinute: 1080, durationMinutes: 120 };
    var summary = updateWindowSummary(data);
    var offset = updateLocalOffsetMinutes();
    var localWin = updateUtcToLocalSchedule(win, offset);
    var zoneLabel = updateLocalTimeZoneLabel();
    var autoInput = h('input', { type: 'checkbox', id: 'updates-auto-security' });
    autoInput.checked = settings.autoSecurityEnabled === true;
    autoInput.disabled = !!state.updatesBusy;
    var windowInput = h('input', { type: 'checkbox', id: 'updates-window-enabled' });
    windowInput.checked = win.enabled === true;
    windowInput.disabled = !!state.updatesBusy;
    var selectedDays = {};
    (localWin.weekdays || []).forEach(function (day) { selectedDays[day] = true; });
    var weekdayInputs = UPDATE_WEEKDAY_LABELS.map(function (label, index) {
      var box = h('input', { type: 'checkbox', id: 'updates-weekday-' + (index + 1), value: String(index + 1), 'aria-label': label });
      box.checked = !!selectedDays[index + 1];
      box.disabled = !!state.updatesBusy;
      return box;
    });
    var startInput = h('input', { class: 'input', id: 'updates-window-start', type: 'time', step: '60' });
    startInput.value = updateStartTimeText(localWin.startMinute);
    startInput.disabled = !!state.updatesBusy;
    var durationInput = h('input', { class: 'input', id: 'updates-window-duration', type: 'number', min: '15', max: '720', step: '5' });
    durationInput.value = String(win.durationMinutes || 120);
    durationInput.disabled = !!state.updatesBusy;
    var saveBtn = h('button', {
      class: 'btn btn-sm', type: 'button', text: state.updatesBusy ? '正在保存…' : '保存更新设置',
      onclick: function () {
        saveUpdateSettings({
          autoInput: autoInput,
          windowInput: windowInput,
          weekdayInputs: weekdayInputs,
          startInput: startInput,
          durationInput: durationInput
        });
      }
    });
    saveBtn.disabled = !!state.updatesBusy;
    var localWinText = win.enabled
      ? (updateWeekdayListText(localWin.weekdays) + ' · ' + updateStartTimeText(localWin.startMinute) + ' 开始 · 持续 ' + (win.durationMinutes || 120) + ' 分钟')
      : '未启用';
    var utcWinText = win.enabled
      ? (updateWeekdayListText(win.weekdays) + ' · ' + updateStartTimeText(win.startMinute) + ' UTC · 持续 ' + (win.durationMinutes || 120) + ' 分钟')
      : '未启用（不限制时间）';
    var settingsRows = h('dl', { class: 'rows' },
      kvRow('自动安全更新', settings.autoSecurityEnabled ? '已开启（仅 security 通道）' : '已关闭（默认）', '需前端手动确认 stable 更新'),
      kvRow('维护窗口（本地时间）', localWinText, zoneLabel),
      kvRow('UTC 等价计划', utcWinText, '存储与后端计算保持 UTC'),
      kvRow('窗口状态', win.enabled ? summary.text : '未启用（不限制时间）', summary.cls === 'ok' ? '窗口开放中' : '')
    );
    var lastAuto = (data.autoUpdate && data.autoUpdate.lastAttempt) || null;
    if (lastAuto) {
      var autoOk = lastAuto.outcome === 'applied';
      settingsRows.appendChild(h('div', { class: 'row' },
        h('dt', { text: '最近自动安全更新' }),
        h('dd', null,
          h('span', { class: 'badge ' + (autoOk ? 'ok' : 'warn'), text: autoOk ? '已应用（待切换）' : '失败' }),
          ' v' + (lastAuto.version || '—') + (lastAuto.code ? ' · ' + lastAuto.code : '') + ' · ' + formatTimestamp(lastAuto.atMs)
        )
      ));
    }
    var card = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '自动安全更新与维护窗口' }),
        h('span', { class: 'badge ' + (settings.autoSecurityEnabled ? 'warn' : 'muted'), text: settings.autoSecurityEnabled ? '自动安全更新已开启' : '默认关闭' }),
        h('span', { class: 'badge ' + summary.cls, text: summary.localText })
      ),
      h('p', { class: 'card-desc', text: '自动安全更新默认关闭，只有实例管理员可以显式开启；开启后永远只自动安装 security 通道的安全更新，且仍执行完整前置门控（验签/平台/降级/最低来源版本/schema/扩展兼容）、升级锁、维护模式与升级前自动回滚点；功能与 stable 更新永远手动确认。' }),
      settingsRows,
      h('div', { class: 'field' },
        h('label', { class: 'check', for: 'updates-auto-security' }, autoInput,
          h('span', { text: '显式开启「安全更新自动安装」（仅 security 通道）' })),
        h('span', { class: 'help', text: '关闭时不会自动下载或安装任何更新；外部定时器运行 hivepost-server-ops task-run 时才会执行自动安全更新任务。' })
      ),
      h('div', { class: 'field' },
        h('label', { class: 'check', for: 'updates-window-enabled' }, windowInput,
          h('span', { text: '仅在维护窗口内允许自动安全更新' })),
        h('span', { class: 'help', text: '维护窗口按 UTC 周计划存储与计算（可跨午夜）；表单按浏览器本地时区填写并自动换算为 UTC，只约束自动安全更新；手动升级与本地操作仍可随时执行。' })
      ),
      h('div', { class: 'field-grid' },
        h('div', { class: 'field' },
          h('label', { text: '星期（本地时间）' }),
          h('div', { class: 'agent-tool-calls' }, UPDATE_WEEKDAY_LABELS.map(function (label, index) {
            return h('label', { class: 'check', for: 'updates-weekday-' + (index + 1) },
              weekdayInputs[index],
              h('span', { text: label }));
          }))
        ),
        h('div', { class: 'field' },
          h('label', { for: 'updates-window-start', text: '开始时间（本地时间）' }),
          startInput,
          h('span', { class: 'help', text: '按浏览器本地时区（' + zoneLabel + '）填写，保存时自动换算为 UTC 周计划。' })
        ),
        h('div', { class: 'field' },
          h('label', { for: 'updates-window-duration', text: '持续时长（分钟）' }),
          durationInput,
          h('span', { class: 'help', text: '15–720 分钟；可跨午夜。' })
        )
      ),
      h('div', { class: 'card-foot' },
        h('span', { class: 'saved-note', text: '保存会写入 system.update.settings 审计；关闭开关或窗口立即生效；外部定时器运行 task-run 时才会执行自动安全更新任务' }),
        h('span', { class: 'spacer' }),
        saveBtn
      )
    );
    return card;
  }

  function viewUpdates() {
    var wrap = h('div', null, pageHead('系统', '更新', '检查可用更新、校验更新清单签名与兼容性，准备回滚点、暂存解包、应用并切换发布；容器与 systemd 部署只提示重新部署，不原地改文件。'));
    if (state.updatesError) wrap.appendChild(h('div', { class: 'notice error', text: state.updatesError }));
    if (state.updatesResultError) wrap.appendChild(h('div', { class: 'notice error', text: state.updatesResultError }));
    var data = state.updates;
    if (!data) {
      wrap.appendChild(loadingCard('正在读取更新状态…', 'cards'));
      return wrap;
    }
    if (data.upgrade && data.upgrade.switchRequest && data.upgrade.switchRequest.pending === true && !state.switchWatchTimer) {
      state.switchWatchTimer = setTimeout(function () {
        state.switchWatchTimer = null;
        refreshAfterRestart();
      }, 3000);
    }
    var trust = data.trustRoot || {};
    var feed = data.feed || {};
    var channelSelect = h('select', { class: 'select', id: 'updates-channel' },
      (data.channels || []).map(function (id) {
        var option = h('option', { value: id, text: id === 'security' ? '安全更新（security）' : '稳定版（stable）' });
        if (id === data.channel) option.selected = true;
        return option;
      }));
    var checkBtn = h('button', {
      class: 'btn btn-sm', type: 'button', text: state.updatesBusy ? '正在检查…' : '检查更新',
      onclick: function () { if (!state.updatesBusy) runUpdateCheck(null); }
    });
    checkBtn.disabled = !!state.updatesBusy;

    var updateSettings = data.settings || {};
    var windowInfo = updateWindowSummary(data);
    var dl = h('dl', { class: 'rows' },
      kvRow('当前版本', 'v' + (data.currentVersion || '—'), data.platform || ''),
      kvRow('站点数据 schema', 'v' + (data.siteSchema || '—'), '程序支持 v' + (data.supportedSiteSchema || '—')),
      kvRow('更新通道', data.channel || 'stable', data.channel === 'security' ? '安全更新' : '稳定版'),
      kvRow('更新签名信任根', trust.configured ? '已配置（' + (trust.keyCount || 0) + ' 把公钥）' : '未配置', trust.env || ''),
      kvRow('官方更新源', feed.configured ? '已配置' : '未配置', feed.configured ? '' : '可导入离线清单'),
      kvRow('自动更新', updateSettings.autoSecurityEnabled ? '安全更新自动安装已开启' : '默认关闭', '仅 security 通道 · 全量门控 · 升级前回滚点'),
      kvRow('维护窗口', windowInfo.text, (updateSettings.maintenanceWindow && updateSettings.maintenanceWindow.timezone) || 'UTC 周计划')
    );
    if ((trust.fingerprints || []).length) {
      dl.appendChild(h('div', { class: 'row' },
        h('dt', { text: '密钥指纹' }),
        h('dd', null, h('code', { class: 'mono', text: trust.fingerprints.join(' ') }))
      ));
    }
    wrap.appendChild(h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '当前站点' }),
        h('span', { class: 'badge ' + (trust.configured ? 'ok' : 'warn'), text: trust.configured ? '验签已就绪' : '缺少信任根' })
      ),
      h('p', { class: 'card-desc', text: '更新源只认官方签名源与手动离线清单：更新清单必须由受信任的官方更新公钥签名，验签失败一律拒绝。' }),
      dl,
      h('div', { class: 'card-foot' },
        h('label', { class: 'field-inline', for: 'updates-channel' }, h('span', { text: '通道' }), channelSelect),
        h('span', { class: 'spacer' }),
        checkBtn
      )
    ));

    wrap.appendChild(updateSettingsCard(data));
    wrap.appendChild(deploymentCard(data));
    var upgradeSection = upgradeCard(data);
    if (upgradeSection) wrap.appendChild(upgradeSection);
    wrap.appendChild(extensionUpdatesCard(data));

    var offlineArea = h('textarea', {
      class: 'input textarea mono', id: 'updates-manifest', rows: '5',
      placeholder: '在此粘贴离线更新清单 JSON（含 signature 字段）',
      spellcheck: 'false',
      oninput: function (ev) { state.updatesManifestText = ev.target.value; }
    });
    offlineArea.value = state.updatesManifestText || '';
    var offlineBtn = h('button', { class: 'btn btn-sm', type: 'button', text: '校验离线清单', onclick: checkOfflineManifest });
    offlineBtn.disabled = !!state.updatesBusy;
    wrap.appendChild(h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '离线更新清单' }),
      h('p', { class: 'card-desc', text: '内网或无外网环境可粘贴官方签发的更新清单；同样强制验签、降级/最低来源版本、schema 与扩展兼容门控。' }),
      offlineArea,
      h('div', { class: 'card-foot' },
        h('span', { class: 'saved-note', text: '不会执行未签名或验签失败的清单' }),
        h('span', { class: 'spacer' }),
        offlineBtn
      )
    ));

    var last = data.lastCheck || null;
    if (!last) {
      wrap.appendChild(h('section', { class: 'card' },
        h('h2', { class: 'card-title', text: '最近检查' }),
        h('p', { class: 'card-desc', text: '尚未检查更新。配置官方源后点击「检查更新」，或在下方粘贴离线清单。' })
      ));
    } else {
      var info = updateStatusInfo(last.status);
      var m = last.manifest || {};
      var pkg = m.package || {};
      var resultDl = h('dl', { class: 'rows' },
        kvRow('检查结果', info[0], (last.source === 'offline' ? '离线清单' : '官方源') + ' · 通道 ' + (last.channel || '—')),
        kvRow('检查时间', formatTimestamp(last.checkedAtMs)),
        kvRow('当前版本 → 目标版本', 'v' + (last.currentVersion || '—') + ' → v' + (m.version || '—')),
        kvRow('更新包大小', formatBytes(pkg.sizeBytes)),
        kvRow('发布时间', m.publishedAt || '—'),
        kvRow('签名密钥指纹', last.keyFingerprint || '—')
      );
      if (pkg.sha256) {
        resultDl.appendChild(h('div', { class: 'row' },
          h('dt', { text: '更新包 SHA-256' }),
          h('dd', null, h('code', { class: 'mono', text: pkg.sha256 }))
        ));
      }
      var resultCard = h('section', { class: 'card' },
        h('div', { class: 'item-title-row' },
          h('h2', { class: 'card-title', text: '最近检查' }),
          h('span', { class: 'badge ' + info[1], text: info[0] })
        ),
        resultDl
      );
      if (last.status === 'available') {
        resultCard.appendChild(h('div', { class: 'notice', text: '该版本可更新且已通过签名与兼容性校验；可继续暂存、解包、应用并切换发布。' }));
        var prepareBtn = h('button', {
          class: 'btn btn-sm', type: 'button', text: state.upgradesBusy ? '正在准备…' : '开始升级准备（自动创建回滚点）',
          onclick: prepareUpgrade
        });
        prepareBtn.disabled = !!state.upgradesBusy || !!(data.upgrade && data.upgrade.inProgress);
        resultCard.appendChild(h('div', { class: 'card-foot' },
          h('span', { class: 'saved-note', text: '将重新校验清单、进入维护模式并自动创建升级回滚点；可随时取消升级准备。' }),
          h('span', { class: 'spacer' }),
          prepareBtn
        ));
      } else if (last.status === 'blocked') {
        resultCard.appendChild(h('div', { class: 'notice warn', text: '存在与目标版本不兼容的已安装扩展，升级已被阻断；请先处理下方阻断项。' }));
      }
      if (m.releaseNotes) {
        resultCard.appendChild(h('h3', { class: 'item-title', text: '更新日志' }));
        resultCard.appendChild(h('p', { class: 'update-notes', text: m.releaseNotes }));
      }
      var checks = last.checks || [];
      if (checks.length) {
        var checkList = h('div', { class: 'item-list' });
        checks.forEach(function (check) {
          checkList.appendChild(h('div', { class: 'item' },
            h('div', { class: 'item-body' },
              h('div', { class: 'item-title-row' },
                h('h3', { class: 'item-title', text: check.label || check.id || '检查项' }),
                h('span', { class: 'badge ' + (check.ok ? 'ok' : 'err'), text: check.ok ? '通过' : '未通过' })
              ),
              h('p', { class: 'item-desc', text: check.detail || '' })
            )
          ));
        });
        resultCard.appendChild(h('h3', { class: 'item-title', text: '兼容性检查' }));
        resultCard.appendChild(checkList);
      }
      var blockers = last.blockers || [];
      if (blockers.length) {
        var blockerList = h('div', { class: 'item-list' });
        blockers.forEach(function (blocker) {
          blockerList.appendChild(h('div', { class: 'item' },
            h('div', { class: 'item-body' },
              h('div', { class: 'item-title-row' },
                h('h3', { class: 'item-title', text: blockerLabel(blocker) }),
                h('span', { class: 'badge err', text: '不兼容' })
              )
            )
          ));
        });
        resultCard.appendChild(h('h3', { class: 'item-title', text: '阻断项' }));
        resultCard.appendChild(blockerList);
      }
      wrap.appendChild(resultCard);
    }

    wrap.appendChild(updatesNotificationsCard(data));
    wrap.appendChild(rollbackCard(data));

    var lastError = data.lastError || null;
    if (lastError) {
      wrap.appendChild(h('section', { class: 'card' },
        h('div', { class: 'item-title-row' },
          h('h2', { class: 'card-title', text: '最近一次失败' }),
          h('span', { class: 'badge err', text: lastError.code || '错误' })
        ),
        h('p', { class: 'card-desc', text: (lastError.message || '') + ' · ' + formatTimestamp(lastError.atMs) })
      ));
    }
    return wrap;
  }

  /* -------------------- 视图：审计 -------------------- */

  async function applyAuditFilter(value) {
    state.auditAction = value.trim();
    state.auditError = '';
    state.auditLoadingMore = false;
    try {
      await loadAudit(true);
    } catch (err) {
      state.audit = null;
      state.auditError = err && err.message ? err.message : String(err);
    }
    render();
  }

  async function loadMoreAudit() {
    if (state.auditLoadingMore || !state.audit || !state.audit.hasMore) return;
    state.auditLoadingMore = true;
    state.auditError = '';
    render();
    try {
      await loadAudit(false);
    } catch (err) {
      state.auditError = err && err.message ? err.message : String(err);
    }
    state.auditLoadingMore = false;
    render();
  }

  /* -------------------- 视图：工具（能力面 / MCP） -------------------- */

  function toolSideEffectLabel(side) {
    return { read: '只读操作', 'local-write': '本地写', external: '外部', payment: '支付' }[side] || side || '—';
  }

  function toolStatusInfo(status) {
    var map = {
      pending_confirmation: ['待确认', 'warn'],
      approved: ['已批准待执行', 'accent'],
      denied: ['已拒绝', 'muted'],
      executed: ['已执行', 'ok'],
      failed: ['失败', 'err']
    };
    return map[status] || [status || '—', 'muted'];
  }

  function toolUnavailableLabel(reason) {
    var map = {
      'no-binding': '未绑定执行入口',
      'remote-entry': '仅本机应用可执行',
      'host-capability': '宿主缺少必需能力',
      'plugin-delisted': '插件已下架',
      'advisory-blocked': '安全公告已阻止',
      'plugin-disabled': '插件已停用',
      'missing-permissions': '缺少插件权限授权',
      'no-action': '缺少处理动作',
      'not-readonly': '处理动作须只读且免确认'
    };
    return map[reason] || reason || '不可用';
  }

  function toolSourceLabel(caller) {
    var sourceMap = { model: '模型', user: '用户', web: '网页', plugin: '插件' };
    var source = (caller && caller.source) || '';
    return (sourceMap[source] || source || '未知') + ' · ' + ((caller && caller.client) || '—') + ' · ' + ((caller && caller.userId) || '—');
  }

  function toolJsonBlock(title, value) {
    var text = '';
    try { text = JSON.stringify(value, null, 2); } catch (_) { text = String(value); }
    if (text === undefined) text = 'null';
    return h('div', { class: 'code-block' },
      h('div', { class: 'code-head' }, h('span', { text: title })),
      h('pre', { class: 'code-text', text: text })
    );
  }

  async function refreshTools() {
    try {
      await loadTools();
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function requestToolInvocation(pluginId, actionId, rawInput, reason) {
    var input = {};
    var text = String(rawInput || '').trim();
    if (text) {
      try { input = JSON.parse(text); } catch (_) { toast('工具输入不是合法 JSON', 'error'); return false; }
    }
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      toast('工具输入必须是 JSON 对象', 'error');
      return false;
    }
    try {
      var res = await api('POST', '/api/console/capabilities/request', {
        pluginId: pluginId, actionId: actionId, input: input, reason: reason || ''
      });
      toast('已登记待确认调用 ' + ((res && res.invocation && res.invocation.invocationId) || ''), 'success');
      await loadTools();
      return true;
    } catch (err) {
      toast(err.message, 'error');
      return false;
    }
  }

  async function approveToolInvocation(id, execute) {
    var base = '/api/console/capabilities/invocations/' + encodeURIComponent(id);
    try {
      await api('POST', base + '/approve', {});
      var executedOk = false;
      var executedFailed = false;
      if (execute) {
        try {
          state.toolDetail = await api('POST', base + '/execute', {});
          executedOk = true;
        } catch (execErr) {
          try {
            var detail = await api('GET', base);
            if (detail && detail.invocation && detail.invocation.status === 'executed') {
              state.toolDetail = detail;
              executedOk = true;
            } else if (detail && detail.invocation && detail.invocation.status === 'failed') {
              state.toolDetail = detail;
              executedFailed = true;
            } else {
              throw execErr;
            }
          } catch (reloadErr) {
            throw reloadErr === execErr ? execErr : reloadErr;
          }
        }
      }
      if (executedOk) toast('已批准并执行', 'success');
      else if (executedFailed) toast('已批准，但工具执行失败', 'error');
      else toast('已批准', 'success');
      await loadTools();
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function denyToolInvocation(id) {
    try {
      await api('POST', '/api/console/capabilities/invocations/' + encodeURIComponent(id) + '/deny', {});
      toast('已拒绝该调用', 'success');
      await loadTools();
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function openToolInvocation(id) {
    try {
      state.toolDetail = await api('GET', '/api/console/capabilities/invocations/' + encodeURIComponent(id));
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function renderToolForm(action) {
    var form = state.toolForm;
    var textarea = h('textarea', { class: 'input textarea', rows: '4', spellcheck: 'false', 'aria-label': '工具输入 JSON' });
    textarea.value = form.input;
    textarea.addEventListener('input', function () { if (state.toolForm) state.toolForm.input = textarea.value; });
    var reasonInput = h('input', { class: 'input', type: 'text', placeholder: '调用说明（可选）', autocomplete: 'off' });
    reasonInput.value = form.reason || '';
    reasonInput.addEventListener('input', function () { if (state.toolForm) state.toolForm.reason = reasonInput.value; });
    return h('div', { class: 'tool-form' },
      h('div', { class: 'field' },
        h('label', { for: 'tool-input-json', text: '输入 JSON（需符合动作 input schema）' }),
        textarea,
        h('span', { class: 'help', text: '提交后只登记待确认调用；在「待确认调用」中批准才会执行。' })
      ),
      h('div', { class: 'field' },
        h('label', { for: 'tool-input-reason', text: '调用说明（可选）' }),
        reasonInput
      ),
      h('div', { class: 'card-foot' },
        h('span', { class: 'spacer' }),
        h('button', {
          class: 'btn primary btn-sm', type: 'button', text: '请求调用',
          onclick: function () {
            var current = state.toolForm;
            if (!current) return;
            requestToolInvocation(action.pluginId, action.actionId, current.input, current.reason).then(function (ok) {
              if (ok) { state.toolForm = null; render(); }
            });
          }
        })
      )
    );
  }

  function viewTools() {
    var wrap = h('div', null, pageHead('管理', '工具', '插件清单声明的能力动作（模型无关工具面）：可由控制台或兼容 MCP 的客户端调用，每次调用都需人工确认后才执行。'));
    if (state.toolsError) wrap.appendChild(h('div', { class: 'notice error', text: state.toolsError }));
    var data = state.tools;
    if (!data) {
      wrap.appendChild(loadingCard('正在读取工具目录…', 'cards'));
      return wrap;
    }
    var actions = data.actions || [];
    var invocations = data.invocations || [];
    var pending = invocations.filter(function (item) { return item.status === 'pending_confirmation'; }).reverse();
    var recent = invocations.slice().reverse();
    var endpoint = data.mcpEndpoint || '/mcp';

    wrap.appendChild(h('section', { class: 'card' },
      h('div', { class: 'card-head' },
        h('h2', { class: 'card-title', text: 'MCP 端点' }),
        h('span', { class: 'badge ' + (data.mcpEnabled ? 'ok' : 'muted'), text: data.mcpEnabled ? '已启用' : '未启用' })
      ),
      h('p', {
        class: 'card-desc',
        text: data.mcpEnabled
          ? '外部 MCP 客户端可通过 POST ' + endpoint + ' 使用 Bearer 令牌（HIVEPOST_MCP_TOKEN）发现并调用下方工具；tools/call 只登记待确认调用，在本页批准后才执行。'
          : '设置环境变量 HIVEPOST_MCP_TOKEN 并重启服务后，外部 MCP 客户端可通过 POST ' + endpoint + ' 发现并调用下方工具；控制台也可以直接「试运行」登记调用。'
      }),
      h('div', { class: 'card-foot' },
        h('span', { class: 'saved-note', text: '工具 ' + actions.length + ' 个 · 待确认 ' + pending.length + ' 个 · 调用记录 ' + invocations.length + ' 条' }),
        h('span', { class: 'spacer' }),
        h('button', { class: 'btn btn-sm', type: 'button', text: '刷新', onclick: refreshTools })
      )
    ));

    var pendingCard = h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '待确认调用' }),
      h('p', { class: 'card-desc', text: '每次工具调用（控制台试运行或 MCP tools/call）都先登记在这里；批准后才会执行，拒绝或过期会清理输入载荷。' })
    );
    if (!pending.length) {
      pendingCard.appendChild(h('div', { class: 'empty', text: '暂无待确认调用。' }));
    } else {
      pending.forEach(function (item) {
        var detail = state.toolDetails && state.toolDetails[item.invocationId];
        var input = detail && detail.input !== undefined ? detail.input : null;
        pendingCard.appendChild(h('div', { class: 'item' },
          h('div', { class: 'item-icon', text: (item.title || item.actionId || '?').charAt(0) }),
          h('div', { class: 'item-body' },
            h('div', { class: 'item-title-row' },
              h('h3', { class: 'item-title', text: item.title || item.actionId }),
              h('span', { class: 'item-meta', text: item.pluginId + '__' + item.actionId }),
              h('span', { class: 'badge ' + (item.sideEffect === 'read' ? 'muted' : 'warn'), text: toolSideEffectLabel(item.sideEffect) }),
              h('span', { class: 'badge accent', text: '待确认' })
            ),
            h('p', { class: 'item-desc', text: '调用方：' + toolSourceLabel(item.caller) + ' · 登记 ' + formatTimestamp(item.requestedAtMs) + ' · 过期 ' + formatTimestamp(item.expiresAtMs) }),
            item.reason ? h('p', { class: 'item-desc', text: '说明：' + item.reason }) : null,
            input !== null ? toolJsonBlock('输入（' + item.invocationId + '）', input) : h('p', { class: 'help', text: '输入载荷不可用或已清理。' })
          ),
          h('div', { class: 'item-actions' },
            h('button', { class: 'btn primary btn-sm', type: 'button', text: '批准并执行', onclick: function () { approveToolInvocation(item.invocationId, true); } }),
            h('button', { class: 'btn btn-sm ghost', type: 'button', text: '拒绝', onclick: function () { denyToolInvocation(item.invocationId); } })
          )
        ));
      });
    }
    wrap.appendChild(pendingCard);

    var catalogCard = h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '工具目录' }),
      h('p', { class: 'card-desc', text: '来自已安装插件清单的 actions[]；只有绑定本机应用入口、插件已启用且权限已授予的动作才可执行，MCP 只暴露可用动作。' })
    );
    if (!actions.length) {
      catalogCard.appendChild(h('div', { class: 'empty', text: '已安装插件尚未声明任何可调用动作（actions[]）。' }));
    }
    actions.forEach(function (action) {
      var available = Boolean(action.available);
      var formOpen = state.toolForm && state.toolForm.pluginId === action.pluginId && state.toolForm.actionId === action.actionId;
      catalogCard.appendChild(h('div', { class: 'item' },
        h('div', { class: 'item-icon', text: (action.title || action.actionId || '?').charAt(0) }),
        h('div', { class: 'item-body' },
          h('div', { class: 'item-title-row' },
            h('h3', { class: 'item-title', text: action.title || action.actionId }),
            h('span', { class: 'item-meta', text: action.pluginName + ' v' + action.pluginVersion + ' · ' + action.pluginId + '__' + action.actionId }),
            h('span', { class: 'badge ' + (action.sideEffect === 'read' ? 'muted' : 'warn'), text: toolSideEffectLabel(action.sideEffect) }),
            available
              ? h('span', { class: 'badge ok', text: '可用' })
              : h('span', { class: 'badge muted', text: '不可用：' + toolUnavailableLabel(action.unavailableReason) }),
            action.permission ? h('span', { class: 'badge', text: '权限 ' + action.permission }) : null
          ),
          action.purpose ? h('p', { class: 'item-desc', text: action.purpose }) : null,
          (action.missingPermissions && action.missingPermissions.length)
            ? h('p', { class: 'item-desc', text: '缺少已授予权限：' + action.missingPermissions.join('、') })
            : null,
          action.confirm ? h('p', { class: 'help', text: '每次调用都需要宿主用户确认后才执行。' }) : null,
          formOpen ? renderToolForm(action) : null
        ),
        h('div', { class: 'item-actions' },
          available ? h('button', {
            class: 'btn btn-sm', type: 'button', text: formOpen ? '收起试运行' : '试运行',
            onclick: function () {
              if (formOpen) { state.toolForm = null; render(); return; }
              state.toolForm = { pluginId: action.pluginId, actionId: action.actionId, input: '{}', reason: '' };
              render();
            }
          }) : null
        )
      ));
    });
    wrap.appendChild(catalogCard);

    var recentCard = h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '调用记录' }),
      h('p', { class: 'card-desc', text: '最近 50 条能力调用（最新在前）；平台审计只记元信息与摘要，输入/输出正文保存在本机数据目录。' })
    );
    if (!recent.length) {
      recentCard.appendChild(h('div', { class: 'empty', text: '暂无调用记录。' }));
    } else {
      var tbody = h('tbody');
      recent.slice(0, 50).forEach(function (item) {
        var info = toolStatusInfo(item.status);
        tbody.appendChild(h('tr', null,
          h('td', { class: 'mono', text: formatTimestamp(item.requestedAtMs) }),
          h('td', null,
            h('div', { text: item.title || item.actionId }),
            h('div', { class: 'mono', text: item.pluginId + '__' + item.actionId })
          ),
          h('td', { text: toolSourceLabel(item.caller) }),
          h('td', null, h('span', { class: 'badge ' + (item.sideEffect === 'read' ? 'muted' : 'warn'), text: toolSideEffectLabel(item.sideEffect) })),
          h('td', null, h('span', { class: 'badge ' + info[1], text: info[0] })),
          h('td', null, h('button', { class: 'btn btn-sm ghost', type: 'button', text: '详情', onclick: function () { openToolInvocation(item.invocationId); } }))
        ));
      });
      recentCard.appendChild(h('div', { class: 'table-wrap' },
        h('table', { class: 'facts' },
          h('thead', null, h('tr', null,
            h('th', { text: '时间' }), h('th', { text: '动作' }), h('th', { text: '调用方' }),
            h('th', { text: '副作用' }), h('th', { text: '状态' }), h('th', { text: '操作' })
          )),
          tbody
        )
      ));
    }
    wrap.appendChild(recentCard);

    if (state.toolDetail && state.toolDetail.invocation) {
      var inv = state.toolDetail.invocation;
      var detailInfo = toolStatusInfo(inv.status);
      wrap.appendChild(h('section', { class: 'card' },
        h('h2', { class: 'card-title', text: '调用详情 · ' + inv.invocationId }),
        h('p', { class: 'card-desc', text: (inv.title || inv.actionId) + ' · ' + inv.pluginId + '__' + inv.actionId + ' · ' + toolSourceLabel(inv.caller) }),
        h('dl', { class: 'rows' },
          kvRow('状态', detailInfo[0]),
          kvRow('副作用', toolSideEffectLabel(inv.sideEffect)),
          kvRow('需要确认', inv.requiresConfirmation ? '是' : '否'),
          kvRow('登记时间', formatTimestamp(inv.requestedAtMs)),
          kvRow('过期时间', formatTimestamp(inv.expiresAtMs)),
          kvRow('决定时间', inv.decidedAtMs ? formatTimestamp(inv.decidedAtMs) : '—'),
          kvRow('决定者', inv.decidedBy || '—'),
          kvRow('执行时间', inv.executedAtMs ? formatTimestamp(inv.executedAtMs) : '—'),
          kvRow('失败原因', inv.failure || '—'),
          kvRow('输入摘要', inv.inputSha256 || '—'),
          kvRow('输出摘要', inv.outputSha256 || '—')
        ),
        state.toolDetail.input !== undefined ? toolJsonBlock('输入', state.toolDetail.input) : null,
        state.toolDetail.output !== undefined ? toolJsonBlock('输出', state.toolDetail.output) : null,
        h('div', { class: 'card-foot' },
          h('span', { class: 'spacer' }),
          h('button', { class: 'btn btn-sm ghost', type: 'button', text: '关闭详情', onclick: function () { state.toolDetail = null; render(); } })
        )
      ));
    }
    return wrap;
  }

  /* -------------------- 视图：Agent（模型网关 + 工具调用闭环） -------------------- */

  function agentRunStatusInfo(status) {
    var map = {
      running: ['运行中', 'accent'],
      waiting_approval: ['等待工具审批', 'warn'],
      completed: ['已完成', 'ok'],
      failed: ['失败', 'err'],
      cancelled: ['已取消', 'muted'],
      idle: ['空闲', 'muted']
    };
    return map[status] || [status || '—', 'muted'];
  }

  async function saveAgentGateway() {
    var form = state.agentGatewayForm;
    if (!form) return;
    var payload = {
      baseUrl: String(form.baseUrl || '').trim(),
      model: String(form.model || '').trim(),
      clearApiKey: Boolean(form.clearApiKey)
    };
    if (form.apiKey) payload.apiKey = form.apiKey;
    var timeout = parseInt(String(form.timeoutMs || '').trim(), 10);
    if (!isNaN(timeout)) payload.timeoutMs = timeout;
    try {
      var view = await api('POST', '/api/console/agent/gateway', payload);
      state.agentTestResult = null;
      await loadAgent();
      state.agentGatewayForm = agentGatewayFormFrom(view);
      toast('模型网关设置已保存', 'success');
      render();
    } catch (err) {
      toast(err && err.message ? err.message : String(err), 'error');
    }
  }

  async function testAgentGateway() {
    if (state.agentBusy) return;
    state.agentBusy = true;
    render();
    try {
      var res = await api('POST', '/api/console/agent/gateway/test', {});
      state.agentTestResult = {
        ok: true,
        text: '连接成功：模型 ' + (res.model || '—') + ' · ' + res.latencyMs + ' ms' + (res.preview ? ' · 返回「' + res.preview + '」' : '')
      };
      toast('模型网关测试成功', 'success');
    } catch (err) {
      state.agentTestResult = { ok: false, text: '测试失败：' + ((err && err.message) || '未知错误') };
      toast((err && err.message) || '测试失败', 'error');
    }
    state.agentBusy = false;
    render();
  }

  async function newAgentConversation() {
    if (state.agentBusy) return;
    try {
      var res = await api('POST', '/api/console/agent/conversations', {});
      state.agentConvId = res.conversation.id;
      state.agentConv = res.conversation;
      state.agentError = '';
      state.agentDetails = {};
      state.agentRunFocus = '';
      state.agentRenaming = false;
      state.agentRenameDraft = '';
      await loadAgent();
      await loadAgentConversation(state.agentConvId);
      render();
    } catch (err) {
      toast((err && err.message) || '新建对话失败', 'error');
    }
  }

  async function selectAgentConversation(id) {
    if (state.agentBusy || state.agentConvId === id) return;
    state.agentConvId = id;
    state.agentConv = null;
    state.agentDetails = {};
    state.agentRunFocus = '';
    state.agentRenaming = false;
    state.agentRenameDraft = '';
    render();
    try {
      await loadAgentConversation(id);
    } catch (err) {
      toast((err && err.message) || '读取对话失败', 'error');
    }
    render();
  }

  async function deleteAgentConversation(id) {
    if (state.agentBusy) return;
    if (!window.confirm('删除这个对话及其全部消息记录？')) return;
    try {
      await api('DELETE', '/api/console/agent/conversations/' + encodeURIComponent(id));
      if (state.agentConvId === id) {
        state.agentConvId = '';
        state.agentConv = null;
        state.agentDetails = {};
        state.agentRunFocus = '';
        state.agentRenaming = false;
        state.agentRenameDraft = '';
      }
      await loadAgent();
      if (state.agentConvId) await loadAgentConversation(state.agentConvId);
      render();
    } catch (err) {
      toast((err && err.message) || '删除对话失败', 'error');
    }
  }

  function filterAgentConversations(list, query, status) {
    var q = String(query || '').trim().toLowerCase();
    var filter = status || 'all';
    return (list || []).filter(function (item) {
      if (filter !== 'all' && (item.status || 'idle') !== filter) return false;
      if (!q) return true;
      var title = String(item.title || '').toLowerCase();
      var id = String(item.id || '').toLowerCase();
      return title.indexOf(q) >= 0 || id.indexOf(q) >= 0;
    });
  }

  function startAgentRename() {
    var conv = state.agentConv;
    if (!conv || state.agentBusy) return;
    state.agentRenaming = true;
    state.agentRenameDraft = conv.title || '';
    render();
    setTimeout(function () {
      var input = document.getElementById('agent-rename-input');
      if (input) {
        input.focus();
        if (input.select) input.select();
      }
    }, 0);
  }

  function cancelAgentRename() {
    state.agentRenaming = false;
    state.agentRenameDraft = '';
    render();
  }

  async function renameAgentConversation() {
    var conv = state.agentConv;
    if (!conv || state.agentBusy) return;
    var title = String(state.agentRenameDraft || '').trim();
    if (!title) {
      toast('请输入对话标题', 'error');
      return;
    }
    try {
      var res = await api('POST', '/api/console/agent/conversations/' + encodeURIComponent(conv.id) + '/rename', { title: title });
      state.agentConv = res.conversation;
      state.agentRenaming = false;
      state.agentRenameDraft = '';
      await loadAgent();
      toast('对话已重命名', 'success');
      render();
    } catch (err) {
      toast((err && err.message) || '重命名失败', 'error');
    }
  }

  var agentStreamRenderTimer = null;
  function queueAgentStreamRender() {
    if (agentStreamRenderTimer) return;
    agentStreamRenderTimer = setTimeout(function () {
      agentStreamRenderTimer = null;
      render();
    }, 80);
  }
  function agentStreamEventHandler(conversationId) {
    return function (event) {
      if (!event || !event.type) return;
      if (event.type === 'start') {
        state.agentStreaming = { conversationId: conversationId, runId: event.runId || '', text: '', cancelled: false };
        queueAgentStreamRender();
        return;
      }
      if (event.type === 'delta') {
        if (!state.agentStreaming) {
          state.agentStreaming = { conversationId: conversationId, runId: event.runId || '', text: '', cancelled: false };
        }
        if (event.runId) state.agentStreaming.runId = event.runId;
        state.agentStreaming.text += event.text || '';
        queueAgentStreamRender();
        return;
      }
      if (event.type === 'done') {
        if (event.conversation) state.agentConv = event.conversation;
        state.agentStreaming = null;
        queueAgentStreamRender();
        return;
      }
      if (event.type === 'error') {
        state.agentStreaming = null;
        throw new Error(event.message || '流式响应失败');
      }
    };
  }

  async function sendAgentMessage() {
    if (state.agentBusy) return;
    var conv = state.agentConv;
    if (!conv) return;
    var text = String(state.agentDraft || '').trim();
    if (!text) { toast('请输入消息内容', 'error'); return; }
    state.agentBusy = true;
    state.agentError = '';
    state.agentRunFocus = '';
    state.agentStreaming = { conversationId: conv.id, runId: '', text: '', cancelled: false };
    render();
    try {
      await apiNdjson(
        '/api/console/agent/conversations/' + encodeURIComponent(conv.id) + '/messages?stream=1',
        { text: text },
        agentStreamEventHandler(conv.id)
      );
      state.agentDraft = '';
      state.agentStreaming = null;
      await loadAgent();
      await loadAgentConversation(conv.id);
    } catch (err) {
      state.agentStreaming = null;
      state.agentError = (err && err.message) || '发送失败';
      toast(state.agentError, 'error');
      try { await loadAgentConversation(conv.id); } catch (_) {}
    }
    state.agentBusy = false;
    render();
  }

  async function continueAgentRun() {
    var conv = state.agentConv;
    if (!conv) { state.agentBusy = false; render(); return; }
    var runs = conv.runs || [];
    var last = runs.length ? runs[runs.length - 1] : null;
    if (!last) { state.agentBusy = false; render(); return; }
    state.agentRunFocus = '';
    state.agentStreaming = { conversationId: conv.id, runId: last.runId, text: '', cancelled: false };
    render();
    try {
      await apiNdjson(
        '/api/console/agent/conversations/' + encodeURIComponent(conv.id) + '/runs/' + encodeURIComponent(last.runId) + '/continue?stream=1',
        {},
        agentStreamEventHandler(conv.id)
      );
      state.agentStreaming = null;
      await loadAgent();
      await loadAgentConversation(conv.id);
    } catch (err) {
      state.agentStreaming = null;
      toast((err && err.message) || '继续运行失败', 'error');
      try { await loadAgentConversation(conv.id); } catch (_) {}
    }
    state.agentBusy = false;
    render();
  }

  async function approveAgentInvocation(id) {
    if (state.agentBusy) return;
    state.agentBusy = true;
    render();
    var base = '/api/console/capabilities/invocations/' + encodeURIComponent(id);
    try {
      await api('POST', base + '/approve', {});
      try {
        await api('POST', base + '/execute', {});
        toast('已批准并执行', 'success');
      } catch (_) {
        toast('已批准，但工具执行失败', 'error');
      }
      await continueAgentRun();
    } catch (err) {
      toast((err && err.message) || '审批失败', 'error');
      state.agentBusy = false;
      render();
    }
  }

  async function denyAgentInvocation(id) {
    if (state.agentBusy) return;
    state.agentBusy = true;
    render();
    try {
      await api('POST', '/api/console/capabilities/invocations/' + encodeURIComponent(id) + '/deny', {});
      toast('已拒绝该调用', 'success');
      await continueAgentRun();
    } catch (err) {
      toast((err && err.message) || '拒绝失败', 'error');
      state.agentBusy = false;
      render();
    }
  }

  async function cancelAgentRun(runId) {
    var streaming = Boolean(state.agentStreaming && state.agentStreaming.runId === runId);
    if (!streaming && state.agentBusy) return;
    if (!state.agentConv) return;
    if (!streaming) {
      state.agentBusy = true;
      render();
    }
    try {
      var res = await api('POST', '/api/console/agent/conversations/' + encodeURIComponent(state.agentConv.id) + '/runs/' + encodeURIComponent(runId) + '/cancel', {});
      state.agentConv = res.conversation;
      toast('运行已取消', 'success');
      await loadAgent();
      if (streaming) {
        if (state.agentStreaming) {
          state.agentStreaming.cancelled = true;
          queueAgentStreamRender();
        }
      } else {
        await loadAgentConversation(state.agentConv.id);
      }
    } catch (err) {
      toast((err && err.message) || '取消运行失败', 'error');
    }
    if (!streaming) {
      state.agentBusy = false;
      render();
    }
  }

  async function retryAgentRun(runId) {
    if (state.agentBusy || !state.agentConv) return;
    state.agentBusy = true;
    render();
    var convId = state.agentConv.id;
    state.agentRunFocus = '';
    state.agentStreaming = { conversationId: convId, runId: '', text: '', cancelled: false };
    try {
      await apiNdjson(
        '/api/console/agent/conversations/' + encodeURIComponent(convId) + '/runs/' + encodeURIComponent(runId) + '/retry?stream=1',
        {},
        agentStreamEventHandler(convId)
      );
      state.agentStreaming = null;
      toast('已重新运行', 'success');
      await loadAgent();
      await loadAgentConversation(convId);
    } catch (err) {
      state.agentStreaming = null;
      toast((err && err.message) || '重试失败', 'error');
      try { await loadAgentConversation(convId); } catch (_) {}
    }
    state.agentBusy = false;
    render();
  }

  async function createAgentScheduled() {
    if (state.agentBusy) return;
    var form = state.agentSchedForm || {};
    var interval = parseInt(String(form.intervalHours || '').trim(), 10);
    try {
      await api('POST', '/api/console/agent/scheduled', {
        title: String(form.title || '').trim(),
        prompt: String(form.prompt || '').trim(),
        intervalHours: isNaN(interval) ? 0 : interval,
        enabled: form.enabled !== false
      });
      state.agentSchedForm = { title: '', prompt: '', intervalHours: '24', enabled: true };
      await loadAgent();
      toast('定时任务已创建', 'success');
      render();
    } catch (err) {
      toast((err && err.message) || '创建定时任务失败', 'error');
    }
  }

  async function toggleAgentScheduled(task) {
    if (state.agentBusy) return;
    try {
      await api('POST', '/api/console/agent/scheduled/' + encodeURIComponent(task.id), {
        title: task.title,
        prompt: task.prompt,
        intervalHours: task.intervalHours,
        enabled: !task.enabled
      });
      await loadAgent();
      toast(task.enabled ? '定时任务已停用' : '定时任务已启用', 'success');
      render();
    } catch (err) {
      toast((err && err.message) || '更新定时任务失败', 'error');
    }
  }

  async function deleteAgentScheduled(id) {
    if (state.agentBusy) return;
    if (!window.confirm('删除这个 Agent 定时任务？（专属对话与历史保留）')) return;
    try {
      await api('DELETE', '/api/console/agent/scheduled/' + encodeURIComponent(id));
      await loadAgent();
      toast('定时任务已删除', 'success');
      render();
    } catch (err) {
      toast((err && err.message) || '删除定时任务失败', 'error');
    }
  }

  async function runAgentScheduled(id) {
    if (state.agentBusy) return;
    state.agentBusy = true;
    render();
    try {
      var res = await api('POST', '/api/console/agent/scheduled/' + encodeURIComponent(id) + '/run', {});
      state.agentConv = res.conversation;
      state.agentConvId = res.conversation.id;
      state.agentRunFocus = '';
      state.agentRenaming = false;
      state.agentRenameDraft = '';
      await loadAgent();
      await loadAgentConversation(state.agentConvId);
      toast('定时任务已执行', 'success');
    } catch (err) {
      toast((err && err.message) || '执行定时任务失败', 'error');
    }
    state.agentBusy = false;
    render();
  }

  function startAgentContinue() {
    if (state.agentBusy) return;
    state.agentBusy = true;
    render();
    continueAgentRun();
  }

  async function refreshAgentConversation() {
    if (state.agentBusy || !state.agentConv) return;
    state.agentBusy = true;
    render();
    try {
      await loadAgent();
      await loadAgentConversation(state.agentConv.id);
    } catch (err) {
      toast((err && err.message) || '刷新失败', 'error');
    }
    state.agentBusy = false;
    render();
  }

  async function bridgeApproveJob(jobId) {
    if (state.agentBusy) return;
    state.agentBusy = true;
    render();
    try {
      await api('POST', '/api/console/agent/bridge/jobs/' + encodeURIComponent(jobId) + '/approve', {});
      toast('已批准，等待桌面节点领取执行', 'success');
      await loadAgent();
      if (state.agentConv && state.agentConv.id) await loadAgentConversation(state.agentConv.id);
    } catch (err) {
      toast((err && err.message) || '批准失败', 'error');
    }
    state.agentBusy = false;
    render();
  }

  async function bridgeDenyJob(jobId) {
    if (state.agentBusy) return;
    state.agentBusy = true;
    render();
    try {
      await api('POST', '/api/console/agent/bridge/jobs/' + encodeURIComponent(jobId) + '/deny', {});
      toast('已拒绝该桌面能力调用', 'success');
      await loadAgent();
      if (state.agentConv && state.agentConv.id) await loadAgentConversation(state.agentConv.id);
    } catch (err) {
      toast((err && err.message) || '拒绝失败', 'error');
    }
    state.agentBusy = false;
    render();
  }

  async function createAgentBridgeNode() {
    if (state.agentBusy) return;
    var form = state.agentBridgeForm || { name: '' };
    try {
      var res = await api('POST', '/api/console/agent/bridge/nodes', { name: String(form.name || '').trim() });
      state.agentBridgeToken = res.token || '';
      state.agentBridgeForm = { name: '' };
      await loadAgent();
      toast('桌面节点已创建，请保存只显示一次的节点令牌', 'success');
      render();
    } catch (err) {
      toast((err && err.message) || '创建桌面节点失败', 'error');
    }
  }

  async function deleteAgentBridgeNode(nodeId) {
    if (state.agentBusy) return;
    if (!window.confirm('撤销这个桌面节点？待处理与排队中的桥任务会失败，节点令牌立即失效。')) return;
    try {
      await api('DELETE', '/api/console/agent/bridge/nodes/' + encodeURIComponent(nodeId));
      state.agentBridgeToken = '';
      await loadAgent();
      if (state.agentConv && state.agentConv.id) await loadAgentConversation(state.agentConv.id);
      toast('桌面节点已撤销', 'success');
      render();
    } catch (err) {
      toast((err && err.message) || '撤销桌面节点失败', 'error');
    }
  }

  async function saveAgentPolicy(mode) {
    if (state.agentBusy) return;
    try {
      await api('POST', '/api/console/agent/policy', { mode: mode });
      await loadAgent();
      toast('工具策略已保存', 'success');
      render();
    } catch (err) {
      toast((err && err.message) || '保存策略失败', 'error');
    }
  }

  async function saveAgentContext() {
    if (state.agentBusy) return;
    var form = state.agentContextForm || { sources: [], maxChars: '4000' };
    var maxChars = parseInt(form.maxChars, 10);
    if (!isFinite(maxChars)) maxChars = 4000;
    state.agentBusy = true;
    render();
    try {
      var view = await api('POST', '/api/console/agent/context', {
        sources: form.sources.slice(),
        maxChars: maxChars
      });
      if (state.agent) state.agent.context = view;
      state.agentContextForm = agentContextFormFrom(view);
      toast('上下文配置已保存', 'success');
    } catch (err) {
      toast((err && err.message) || '保存上下文配置失败', 'error');
    }
    state.agentBusy = false;
    render();
  }

  function renderAgentContextCard() {
    var data = state.agent || {};
    var context = data.context || { sources: [], catalog: [], limits: {} };
    var form = state.agentContextForm || agentContextFormFrom(context);
    var catalog = context.catalog || [];
    var limits = context.limits || {};
    var card = h('section', { class: 'card agent-context-card' },
      h('div', { class: 'card-head' },
        h('div', null,
          h('h2', { class: 'card-title', text: '站点上下文' }),
          h('p', { class: 'card-desc', text: '为 Agent 运行装配可控、只读、脱敏的站点上下文：只检索勾选的来源，结果带来源引用并受字符上限约束；片段只发给模型，不写入对话、运行记录或审计（只保存来源、引用与摘要）。' })
        ),
        h('span', { class: 'badge ' + (form.sources.length ? 'ok' : 'muted'), text: form.sources.length ? ('已选 ' + form.sources.length + ' 个来源') : '未启用' })
      )
    );
    var grid = h('div', { class: 'agent-context-sources' });
    catalog.forEach(function (source) {
      var inputId = 'agent-context-source-' + source.id;
      var box = h('input', { type: 'checkbox', id: inputId });
      box.checked = form.sources.indexOf(source.id) >= 0;
      box.addEventListener('change', function () {
        var idx = form.sources.indexOf(source.id);
        if (box.checked && idx < 0) form.sources.push(source.id);
        if (!box.checked && idx >= 0) form.sources.splice(idx, 1);
        render();
      });
      grid.appendChild(h('label', { class: 'agent-context-source', for: inputId },
        box,
        h('span', { class: 'agent-context-source-body' },
          h('strong', { text: source.title }),
          h('span', { class: 'help', text: source.purpose }),
          h('span', { class: 'help mono', text: source.citationPrefix })
        )
      ));
    });
    var maxInput = h('input', { class: 'input', id: 'agent-context-max-chars', type: 'number', min: String(limits.minMaxChars || 500), max: String(limits.maxMaxChars || 8000), step: '100' });
    maxInput.value = form.maxChars || '';
    maxInput.addEventListener('input', function () { form.maxChars = maxInput.value; });
    card.appendChild(grid);
    card.appendChild(h('div', { class: 'field-grid' },
      h('div', { class: 'field' },
        h('label', { for: 'agent-context-max-chars', text: '上下文长度上限（字符）' }),
        maxInput,
        h('span', { class: 'help', text: '范围 500–8000 字符，默认 4000；每次运行最多引用 8 条，单条片段最多 240 字符；超出按来源顺序截断并标记。' })
      )
    ));
    card.appendChild(h('div', { class: 'card-foot' },
      h('span', { class: 'saved-note', text: '模型也可调用宿主只读工具 host__context-search 按已启用来源检索（走统一能力面审批与审计）。' }),
      h('span', { class: 'spacer' }),
      h('button', { class: 'btn primary btn-sm', type: 'button', id: 'agent-context-save', text: '保存上下文配置', disabled: state.agentBusy, onclick: saveAgentContext })
    ));
    return card;
  }

  function contextSourceLabel(id) {
    var map = { content: '已发布内容', media: '媒体元数据', notices: '系统提醒' };
    return map[id] || id;
  }

  function formatRunDuration(startMs, endMs) {
    if (typeof startMs !== 'number' || typeof endMs !== 'number' || endMs < startMs) return '';
    var ms = endMs - startMs;
    if (ms < 1000) return ms + ' ms';
    return (ms / 1000).toFixed(1) + ' s';
  }

  function resolveAgentFocusedRun(conv, lastRun) {
    var runs = (conv && conv.runs) || [];
    if (state.agentRunFocus) {
      for (var i = 0; i < runs.length; i++) {
        if (runs[i].runId === state.agentRunFocus) return runs[i];
      }
    }
    return lastRun || null;
  }

  function renderAgentContextMeta(run) {
    if (!run) return null;
    var ctx = run.context;
    if (!ctx) {
      return h('div', { class: 'agent-context-meta is-empty' },
        h('div', { class: 'item-title-row' }, h('strong', { text: '上下文引用' })),
        h('p', { class: 'help', text: '本次运行未装配站点上下文引用。' })
      );
    }
    var items = ctx.items || [];
    var headerLeft = h('div', { class: 'item-title-row' },
      h('strong', { text: '上下文引用' }),
      h('span', { class: 'badge ' + (ctx.truncated ? 'warn' : 'muted'), text: items.length + ' 条 · ' + (ctx.chars || 0) + ' 字符' + (ctx.truncated ? ' · 已截断' : '') }),
      h('span', { class: 'item-meta' }, h('span', { text: '来源：' }), h('span', { text: (ctx.sources || []).join('、') || '—' }))
    );
    var box = h('div', { class: 'agent-context-meta' });
    if (items.length) {
      var copyBtn = h('button', { class: 'btn btn-sm ghost', type: 'button', text: '复制引用' });
      copyBtn.addEventListener('click', function () {
        var lines = items.map(function (item) {
          return item.ref + ' · ' + item.title + ' · 片段 ' + item.snippetChars + ' 字符';
        });
        copyText(lines.join('\n'), copyBtn);
      });
      box.appendChild(h('div', { class: 'agent-context-head' }, headerLeft, copyBtn));
      var list = h('div', { class: 'agent-context-list' });
      items.forEach(function (item) {
        list.appendChild(h('div', { class: 'agent-context-item' },
          h('div', { class: 'agent-context-item-head' },
            h('span', { class: 'badge muted', text: contextSourceLabel(item.source) }),
            h('code', { class: 'mono agent-citation', text: item.ref }),
            h('span', { class: 'agent-context-title', text: item.title })
          ),
          h('div', { class: 'item-meta agent-context-item-meta' },
            h('span', { text: '片段 ' + item.snippetChars + ' 字符' }),
            h('span', { class: 'mono', title: item.snippetSha256 || '', text: 'sha256 ' + String(item.snippetSha256 || '').slice(0, 12) + '…' }),
            h('span', { class: 'mono', title: item.ref, text: item.source })
          )
        ));
      });
      box.appendChild(list);
    } else {
      box.appendChild(headerLeft);
      box.appendChild(h('p', { class: 'help', text: '本次运行未检索到匹配的上下文片段。' }));
    }
    if (items.length || ctx.sources && ctx.sources.length) {
      box.appendChild(h('div', { class: 'item-meta agent-context-meta-foot' },
        h('span', { class: 'mono', title: ctx.digest || '', text: 'digest ' + String(ctx.digest || '').slice(0, 12) + '…' }),
        h('span', { text: '装配于 ' + formatTimestamp(ctx.assembledAtMs) })
      ));
    }
    return box;
  }

  function renderAgentPolicyCard() {
    var data = state.agent;
    var policy = (data && data.toolPolicy) || { mode: 'manual', modes: [], autoApprovedTools: [] };
    var modes = policy.modes || [];
    var current = null;
    for (var i = 0; i < modes.length; i++) {
      if (modes[i].id === policy.mode) current = modes[i];
    }
    var select = h('select', { class: 'select', id: 'agent-policy-mode', 'aria-label': '工具审批策略' });
    modes.forEach(function (mode) {
      var option = h('option', { value: mode.id, text: mode.title || mode.id });
      if (mode.id === state.agentPolicyChoice) option.selected = true;
      select.appendChild(option);
    });
    select.addEventListener('change', function () {
      state.agentPolicyChoice = select.value;
      render();
    });
    var choice = null;
    for (var j = 0; j < modes.length; j++) {
      if (modes[j].id === state.agentPolicyChoice) choice = modes[j];
    }
    if (!choice) choice = current || { id: 'manual', title: '全部人工批准', purpose: '' };
    var autoTools = policy.autoApprovedTools || [];
    return h('section', { class: 'card' },
      h('div', { class: 'card-head' },
        h('div', null,
          h('h2', { class: 'card-title', text: '工具审批策略' }),
          h('p', { class: 'card-desc', text: '默认全部人工批准；开启自动批准后仅宿主内置只读工具会登记后自动批准并立即执行，插件动作与非只读工具永不自动批准。' })
        ),
        h('span', { class: 'badge ' + (policy.mode === 'auto-read-host' ? 'warn' : 'muted'), text: (current && current.title) || policy.mode })
      ),
      h('div', { class: 'field-grid' },
        h('div', { class: 'field' },
          h('label', { for: 'agent-policy-mode', text: '策略' }),
          select,
          h('span', { class: 'help', text: choice.purpose || '' })
        ),
        h('div', { class: 'field' },
          h('label', { text: '自动批准的宿主只读工具' }),
          h('div', { class: 'agent-tool-calls' }, autoTools.map(function (name) {
            return h('span', { class: 'agent-tool-tag', text: name });
          })),
          h('span', { class: 'help', text: '只在策略为「自动批准宿主内置只读工具」时生效；每次自动批准仍写入调用记录与审计 agent.tool.auto_approved。' })
        )
      ),
      h('div', { class: 'card-foot' },
        h('span', { class: 'saved-note', text: '当前策略：' + ((current && current.title) || policy.mode) }),
        h('span', { class: 'spacer' }),
        h('button', {
          class: 'btn primary btn-sm', type: 'button', text: '保存策略',
          disabled: state.agentBusy || state.agentPolicyChoice === policy.mode,
          onclick: function () { saveAgentPolicy(state.agentPolicyChoice); }
        })
      )
    );
  }

  function renderAgentScheduledCard() {
    var data = state.agent || {};
    var tasks = data.scheduledTasks || [];
    var limits = data.limits || {};
    var form = state.agentSchedForm || { title: '', prompt: '', intervalHours: '24', enabled: true };
    var card = h('section', { class: 'card' },
      h('div', { class: 'card-head' },
        h('div', null,
          h('h2', { class: 'card-title', text: '定时任务' }),
          h('p', { class: 'card-desc', text: '定时任务定义保存在本机 Agent 状态；外部定时器运行 hivepost-server-ops task-run --due-only（或 --task agent.scheduled）时按各自间隔在专属对话中执行；工具调用受上方工具审批策略约束（等待审批的运行会让该任务在下次检查时跳过）。提示词只保存在本机并发送给模型，不写审计。' })
        ),
        h('span', { class: 'badge muted', text: tasks.length + ' / ' + (limits.maxScheduledTasks || 8) })
      )
    );
    if (tasks.length) {
      var list = h('div', { class: 'item-list' });
      tasks.forEach(function (task) {
        var st = agentRunStatusInfo(task.lastStatus || 'idle');
        list.appendChild(h('div', { class: 'item' },
          h('div', { class: 'item-body' },
            h('div', { class: 'item-title-row' },
              h('h3', { class: 'item-title', text: task.title }),
              h('span', { class: 'badge ' + (task.enabled ? 'ok' : 'muted'), text: task.enabled ? '已启用' : '已停用' }),
              h('span', { class: 'item-meta', text: '每 ' + task.intervalHours + ' 小时 · ' + (task.due ? '已到期' : '未到期') }),
              task.lastRunAtMs ? h('span', { class: 'badge ' + st[1], text: '最近：' + st[0] }) : null
            ),
            h('p', { class: 'item-desc', text: task.prompt }),
            h('p', { class: 'item-meta', text: task.id + (task.conversationId ? ' · 对话 ' + task.conversationId : '') + (task.lastRunAtMs ? ' · 上次运行 ' + formatTimestamp(task.lastRunAtMs) : ' · 尚未运行') })
          ),
          h('div', { class: 'item-actions' },
            h('button', { class: 'btn btn-sm', type: 'button', text: state.agentBusy ? '处理中…' : '立即执行', disabled: state.agentBusy, onclick: function () { runAgentScheduled(task.id); } }),
            h('button', { class: 'btn btn-sm ghost', type: 'button', text: task.enabled ? '停用' : '启用', disabled: state.agentBusy, onclick: function () { toggleAgentScheduled(task); } }),
            h('button', { class: 'btn btn-sm ghost danger', type: 'button', text: '删除', disabled: state.agentBusy, onclick: function () { deleteAgentScheduled(task.id); } })
          )
        ));
      });
      card.appendChild(list);
    } else {
      card.appendChild(h('div', { class: 'empty', text: '暂无定时任务。' }));
    }
    var titleInput = h('input', { class: 'input', id: 'agent-sched-title', type: 'text', maxlength: '60', placeholder: '例如：每日站点健康播报', autocomplete: 'off' });
    titleInput.value = form.title || '';
    titleInput.addEventListener('input', function () { if (state.agentSchedForm) state.agentSchedForm.title = titleInput.value; });
    var intervalInput = h('input', { class: 'input', id: 'agent-sched-interval', type: 'number', min: String(limits.minScheduledIntervalHours || 1), max: String(limits.maxScheduledIntervalHours || 168) });
    intervalInput.value = form.intervalHours || '24';
    intervalInput.addEventListener('input', function () { if (state.agentSchedForm) state.agentSchedForm.intervalHours = intervalInput.value; });
    var enabledBox = h('input', { type: 'checkbox', id: 'agent-sched-enabled' });
    enabledBox.checked = form.enabled !== false;
    enabledBox.addEventListener('change', function () { if (state.agentSchedForm) state.agentSchedForm.enabled = enabledBox.checked; });
    var promptArea = h('textarea', { class: 'input textarea agent-textarea', id: 'agent-sched-prompt', rows: '3', maxlength: '2000', placeholder: '例如：检查站点健康并总结存在的问题与建议' });
    promptArea.value = form.prompt || '';
    promptArea.addEventListener('input', function () { if (state.agentSchedForm) state.agentSchedForm.prompt = promptArea.value; });
    card.appendChild(h('div', { class: 'agent-sched-form' },
      h('div', { class: 'field-grid' },
        h('div', { class: 'field' },
          h('label', { for: 'agent-sched-title', text: '标题' }),
          titleInput,
          h('span', { class: 'help', text: '作为专属对话标题，便于在对话列表识别。' })
        ),
        h('div', { class: 'field' },
          h('label', { for: 'agent-sched-interval', text: '间隔（小时）' }),
          intervalInput,
          h('span', { class: 'help', text: '1–168 小时，按上次运行时间判断到期。' })
        )
      ),
      h('div', { class: 'field' },
        h('label', { for: 'agent-sched-prompt', text: '提示词' }),
        promptArea
      ),
      h('label', { class: 'agent-check', for: 'agent-sched-enabled' }, enabledBox, h('span', { text: '启用（外部定时器按到期执行）' })),
      h('div', { class: 'card-foot' },
        h('span', { class: 'spacer' }),
        h('button', { class: 'btn primary btn-sm', type: 'button', text: '新增定时任务', disabled: state.agentBusy, onclick: createAgentScheduled })
      )
    ));
    return card;
  }

  function renderAgentRunDetail(run, lastRun) {
    if (!run) return null;
    var info = agentRunStatusInfo(run.status);
    var isLatest = Boolean(lastRun && run.runId === lastRun.runId);
    var metaRow = h('div', { class: 'item-meta agent-run-meta' },
      h('span', { text: '开始时间' + ' ' + formatTimestamp(run.startedAtMs) }),
      run.finishedAtMs ? h('span', { text: '完成时间' + ' ' + formatTimestamp(run.finishedAtMs) }) : null,
      run.finishedAtMs ? h('span', { text: '耗时 ' + formatRunDuration(run.startedAtMs, run.finishedAtMs) }) : null,
      h('span', { text: '模型调用 ' + (run.turns || 0) + ' 次' })
    );
    var usage = run.usage || {};
    var tokenRow = (usage.totalTokens || usage.promptTokens || usage.completionTokens)
      ? h('div', { class: 'item-meta agent-run-meta' },
          h('span', { text: '输入 ' + (usage.promptTokens || 0) + ' · 输出 ' + (usage.completionTokens || 0) + ' · 总计 ' + (usage.totalTokens || 0) + ' Token' })
        )
      : null;
    var detail = h('div', { class: 'agent-run-detail' },
      h('div', { class: 'item-title-row' },
        h('strong', { text: '运行详情' }),
        h('span', { class: 'mono', text: run.runId }),
        h('span', { class: 'badge ' + info[1], text: info[0] }),
        isLatest ? h('span', { class: 'badge muted', text: '最近运行' }) : h('span', { class: 'badge accent', text: '历史运行' }),
        run.retriedFrom ? h('span', { class: 'item-meta', text: '重试自 ' + run.retriedFrom }) : null
      ),
      metaRow,
      tokenRow
    );
    if (run.error) {
      detail.appendChild(h('div', { class: 'notice error', text: '运行失败 · ' + run.error + (run.errorMessage ? '：' + run.errorMessage : '') }));
    }
    return detail;
  }

  function renderAgentRunHistory(conv, lastRun, focusedRun) {
    var runs = (conv.runs || []).slice().reverse();
    if (!runs.length) return null;
    var box = h('div', { class: 'agent-run-history' },
      h('div', { class: 'item-title-row' },
        h('strong', { text: '运行历史' }),
        h('span', { class: 'item-meta', text: '最近 ' + runs.length + ' 次' })
      )
    );
    var list = h('div', { class: 'item-list' });
    runs.forEach(function (run) {
      var info = agentRunStatusInfo(run.status);
      var isLatest = Boolean(lastRun && run.runId === lastRun.runId);
      var isViewing = Boolean(focusedRun && run.runId === focusedRun.runId);
      var actions = [];
      if (!isViewing) {
        actions.push(h('button', { class: 'btn btn-sm ghost', type: 'button', text: '查看详情', onclick: function () { state.agentRunFocus = run.runId; render(); } }));
      }
      if (isLatest && !state.agentBusy && (run.status === 'waiting_approval' || run.status === 'running')) {
        actions.push(h('button', { class: 'btn btn-sm ghost', type: 'button', text: '取消运行', onclick: function () { cancelAgentRun(run.runId); } }));
      }
      if (isLatest && !state.agentBusy && (run.status === 'failed' || run.status === 'cancelled')) {
        actions.push(h('button', { class: 'btn btn-sm', type: 'button', text: '重试', onclick: function () { retryAgentRun(run.runId); } }));
      }
      var meta = [];
      if (run.turns) meta.push(run.turns + ' 次模型调用');
      if (run.usage && run.usage.totalTokens) meta.push('Token ' + run.usage.totalTokens);
      if (run.finishedAtMs) {
        var duration = formatRunDuration(run.startedAtMs, run.finishedAtMs);
        if (duration) meta.push('耗时 ' + duration);
      }
      if (run.retriedFrom) meta.push('重试自 ' + run.retriedFrom);
      if (run.context) meta.push('上下文 ' + ((run.context.items || []).length) + ' 条引用 · ' + (run.context.chars || 0) + ' 字符' + (run.context.truncated ? ' · 已截断' : ''));
      if (run.error) meta.push(run.error + (run.errorMessage ? '：' + run.errorMessage : ''));
      list.appendChild(h('div', { class: 'item agent-run-item' + (isViewing ? ' is-selected' : '') },
        h('div', { class: 'item-body' },
          h('div', { class: 'item-title-row' },
            h('span', { class: 'mono', text: run.runId }),
            h('span', { class: 'badge ' + info[1], text: info[0] }),
            isViewing ? h('span', { class: 'badge accent', text: '查看中' }) : null,
            h('span', { class: 'item-meta', text: formatTimestamp(run.startedAtMs) })
          ),
          meta.length ? h('p', { class: 'item-desc', text: meta.join(' · ') }) : null
        ),
        actions.length ? h('div', { class: 'item-actions' }, actions) : null
      ));
    });
    box.appendChild(list);
    return box;
  }

  function renderAgentGatewayCard() {
    var data = state.agent;
    var gateway = (data && data.gateway) || {};
    var form = state.agentGatewayForm || agentGatewayFormFrom(gateway);
    var configured = Boolean(gateway.configured);
    var card = h('section', { class: 'card' },
      h('div', { class: 'card-head' },
        h('div', null,
          h('h2', { class: 'card-title', text: '模型网关' }),
          h('p', { class: 'card-desc', text: 'OpenAI 兼容 /chat/completions 接口（云端厂商或本地推理服务均可）。API Key 只写不回显；模型调用由宿主发起，错误不包含密钥。' })
        ),
        h('span', { class: 'badge ' + (configured ? 'ok' : 'muted'), text: configured ? '已配置' : '未配置' })
      )
    );
    var baseInput = h('input', { class: 'input', id: 'agent-base-url', type: 'text', placeholder: 'https://api.example.com/v1', autocomplete: 'off', spellcheck: 'false' });
    baseInput.value = form.baseUrl || '';
    baseInput.addEventListener('input', function () { if (state.agentGatewayForm) state.agentGatewayForm.baseUrl = baseInput.value; });
    var modelInput = h('input', { class: 'input', id: 'agent-model', type: 'text', placeholder: '例如 gpt-4o-mini / qwen2.5-7b-instruct', autocomplete: 'off', spellcheck: 'false' });
    modelInput.value = form.model || '';
    modelInput.addEventListener('input', function () { if (state.agentGatewayForm) state.agentGatewayForm.model = modelInput.value; });
    var keyInput = h('input', { class: 'input', id: 'agent-api-key', type: 'password', autocomplete: 'new-password', placeholder: (gateway.config && gateway.config.apiKeySet) ? '已设置（留空保持原值）' : '未设置（本地服务可留空）' });
    keyInput.value = form.apiKey || '';
    keyInput.addEventListener('input', function () { if (state.agentGatewayForm) state.agentGatewayForm.apiKey = keyInput.value; });
    var timeoutInput = h('input', { class: 'input', id: 'agent-timeout', type: 'number', min: '1000', max: '120000', step: '500' });
    timeoutInput.value = form.timeoutMs || '';
    timeoutInput.addEventListener('input', function () { if (state.agentGatewayForm) state.agentGatewayForm.timeoutMs = timeoutInput.value; });
    var clearRow = null;
    if (gateway.config && gateway.config.apiKeySet) {
      var clearBox = h('input', { type: 'checkbox', id: 'agent-clear-key' });
      clearBox.checked = Boolean(form.clearApiKey);
      clearBox.addEventListener('change', function () { if (state.agentGatewayForm) state.agentGatewayForm.clearApiKey = clearBox.checked; });
      clearRow = h('label', { class: 'agent-check', for: 'agent-clear-key' }, clearBox, h('span', { text: '清除已保存的 API Key' }));
    }
    card.appendChild(h('div', { class: 'field-grid' },
      h('div', { class: 'field' },
        h('label', { for: 'agent-base-url', text: 'Base URL' }),
        baseInput,
        h('span', { class: 'help', text: '填到 /v1 路径即可，宿主自动追加 /chat/completions；仅支持 http:// 或 https://。' })
      ),
      h('div', { class: 'field' },
        h('label', { for: 'agent-model', text: '模型名称' }),
        modelInput,
        h('span', { class: 'help', text: '传给模型服务的 model 字段。' })
      ),
      h('div', { class: 'field' },
        h('label', { for: 'agent-api-key', text: 'API Key' }),
        keyInput,
        h('span', { class: 'help', text: '只写不回显；留空保存时保持原值。' }),
        clearRow
      ),
      h('div', { class: 'field' },
        h('label', { for: 'agent-timeout', text: '超时（毫秒）' }),
        timeoutInput,
        h('span', { class: 'help', text: '1000–120000 毫秒，默认 30000。' })
      )
    ));
    var testNote = null;
    if (state.agentTestResult) {
      testNote = h('div', { class: 'notice ' + (state.agentTestResult.ok ? '' : 'error'), text: state.agentTestResult.text });
    }
    if (testNote) card.appendChild(testNote);
    card.appendChild(h('div', { class: 'card-foot' },
      h('span', { class: 'saved-note', text: configured ? ('当前模型：' + ((gateway.config && gateway.config.model) || '—')) : '尚未配置模型网关' }),
      h('span', { class: 'spacer' }),
      h('button', { class: 'btn btn-sm', type: 'button', text: state.agentBusy ? '测试中…' : '测试连接', disabled: state.agentBusy, onclick: testAgentGateway }),
      h('button', { class: 'btn primary btn-sm', type: 'button', text: '保存设置', onclick: saveAgentGateway })
    ));
    return card;
  }

  function agentMessageHead(roleText, content) {
    var head = h('div', { class: 'agent-msg-head' },
      h('div', { class: 'agent-msg-role', text: roleText })
    );
    if (content) {
      var copyBtn = h('button', { class: 'btn btn-sm ghost agent-msg-copy', type: 'button', title: '复制消息', text: '复制' });
      copyBtn.addEventListener('click', function () { copyText(content, copyBtn); });
      head.appendChild(copyBtn);
    }
    return head;
  }

  function renderAgentMessages(conv) {
    var box = h('div', { class: 'agent-messages' });
    var messages = (conv && conv.messages) || [];
    if (!messages.length) {
      box.appendChild(h('div', { class: 'empty', text: '还没有消息。输入任务后，模型会通过工具调用闭环完成：登记待确认调用 → 控制台人工批准并执行 → 结果回填给模型继续生成回复。' }));
      return box;
    }
    messages.forEach(function (msg) {
      if (msg.role === 'user') {
        box.appendChild(h('div', { class: 'agent-msg user' },
          agentMessageHead('你 · ' + formatTimestamp(msg.atMs), msg.content || ''),
          h('div', { class: 'agent-msg-text', text: msg.content || '' })
        ));
      } else if (msg.role === 'assistant') {
        var body = h('div', { class: 'agent-msg assistant' },
          agentMessageHead('Agent · ' + formatTimestamp(msg.atMs), msg.content || '')
        );
        if (msg.content) body.appendChild(h('div', { class: 'agent-msg-text', text: msg.content }));
        if (msg.toolCalls && msg.toolCalls.length) {
          var calls = h('div', { class: 'agent-tool-calls' });
          msg.toolCalls.forEach(function (call) {
            calls.appendChild(h('span', { class: 'agent-tool-tag', text: '调用工具 ' + call.name }));
          });
          body.appendChild(calls);
        }
        box.appendChild(body);
      } else if (msg.role === 'tool') {
        var fullText = msg.content || '';
        var text = fullText;
        if (text.length > 1200) text = text.slice(0, 1200) + '\n…（已截断显示，完整结果保存在本机状态文件）';
        box.appendChild(h('div', { class: 'agent-msg tool' },
          agentMessageHead('工具结果 · ' + (msg.toolName || 'tool'), fullText),
          h('pre', { class: 'agent-tool-result', text: text })
        ));
      }
    });
    return box;
  }

  function bridgeJobStatusInfo(status) {
    var map = {
      pending_confirmation: ['待确认', 'accent'],
      queued: ['已批准，等待节点领取', 'warn'],
      claimed: ['桌面节点执行中', 'warn'],
      completed: ['节点已完成', 'ok'],
      failed: ['节点执行失败', 'err'],
      denied: ['已拒绝', 'muted'],
      expired: ['已过期', 'muted']
    };
    return map[status] || ['等待节点', 'warn'];
  }

  function renderAgentRunState(conv) {
    var runs = (conv && conv.runs) || [];
    var run = runs.length ? runs[runs.length - 1] : null;
    if (!run) return null;
    if (run.status === 'waiting_approval') {
      var pendingList = run.pending || [];
      var bridgeOnly = pendingList.length > 0 && pendingList.every(function (item) { return (item.invocationId || '').indexOf('bridge-') === 0; });
      var box = h('div', { class: 'agent-approval' },
        h('div', { class: 'item-title-row' },
          h('strong', { text: bridgeOnly ? '等待桌面节点' : '等待工具审批' }),
          h('span', { class: 'badge warn', text: pendingList.length + ' 个待处理调用' })
        ),
        h('p', { class: 'help', text: bridgeOnly
          ? '模型请求调用桌面节点本地能力（保险柜能力由桌面节点本地解密执行并只回传脱敏摘要）。批准后任务进入节点队列，节点领取并提交结果后点击「继续运行」把结果回填给模型。'
          : '模型请求调用以下工具；批准后宿主执行工具，并把结果回填给模型继续生成回复。拒绝会告知模型调用被拒。' })
      );
      pendingList.forEach(function (item) {
        var detail = state.agentDetails && state.agentDetails[item.invocationId];
        var isBridge = (item.invocationId || '').indexOf('bridge-') === 0;
        var job = isBridge && detail ? detail.job : null;
        var jobStatus = job ? job.status : 'pending_confirmation';
        var info = bridgeJobStatusInfo(jobStatus);
        var itemBox = h('div', { class: 'agent-approval-item' },
          h('div', { class: 'agent-approval-head' },
            h('strong', { text: item.toolName }),
            h('span', { class: 'item-meta', text: item.invocationId }),
            job && job.vault ? h('span', { class: 'badge warn', text: '保险柜' }) : null,
            h('span', { class: 'badge ' + (isBridge ? info[1] : 'accent'), text: isBridge ? info[0] : '待确认' })
          )
        );
        if (isBridge && job && job.failureMessage) {
          itemBox.appendChild(h('p', { class: 'help', text: '节点说明：' + job.failureMessage }));
        }
        if (!isBridge || jobStatus === 'pending_confirmation') {
          if (detail && detail.input !== undefined) {
            itemBox.appendChild(toolJsonBlock('工具输入', detail.input));
          } else {
            itemBox.appendChild(h('p', { class: 'help', text: '工具输入载荷不可用或已清理。' }));
          }
        }
        var actions = [];
        if (isBridge) {
          if (jobStatus === 'pending_confirmation') {
            actions.push(h('button', { class: 'btn primary btn-sm', type: 'button', text: state.agentBusy ? '处理中…' : '批准', disabled: state.agentBusy, onclick: function () { bridgeApproveJob(item.invocationId); } }));
            actions.push(h('button', { class: 'btn btn-sm ghost', type: 'button', text: '拒绝', disabled: state.agentBusy, onclick: function () { bridgeDenyJob(item.invocationId); } }));
          } else if (jobStatus === 'completed' || jobStatus === 'failed' || jobStatus === 'denied' || jobStatus === 'expired') {
            actions.push(h('button', { class: 'btn primary btn-sm', type: 'button', text: state.agentBusy ? '处理中…' : '继续运行', disabled: state.agentBusy, onclick: startAgentContinue }));
          } else {
            actions.push(h('button', { class: 'btn btn-sm', type: 'button', text: '刷新状态', disabled: state.agentBusy, onclick: refreshAgentConversation }));
          }
        } else {
          actions.push(h('button', { class: 'btn primary btn-sm', type: 'button', text: state.agentBusy ? '处理中…' : '批准并执行', disabled: state.agentBusy, onclick: function () { approveAgentInvocation(item.invocationId); } }));
          actions.push(h('button', { class: 'btn btn-sm ghost', type: 'button', text: '拒绝', disabled: state.agentBusy, onclick: function () { denyAgentInvocation(item.invocationId); } }));
        }
        itemBox.appendChild(h('div', { class: 'card-foot' },
          h('span', { class: 'spacer' }),
          actions
        ));
        box.appendChild(itemBox);
      });
      return box;
    }
    if (run.status === 'failed') {
      var detailText = (run.error || 'agent.failed') + (run.errorMessage ? '：' + run.errorMessage : '');
      return h('div', { class: 'notice error', text: '运行失败 · ' + detailText });
    }
    return null;
  }

  function renderAgentBridgeCard() {
    var data = state.agentBridge || { nodes: [], jobs: [], endpoints: {}, limits: {} };
    var nodes = data.nodes || [];
    var jobs = data.jobs || [];
    var form = state.agentBridgeForm || { name: '' };
    var card = h('section', { class: 'card' },
      h('div', { class: 'card-head' },
        h('div', null,
          h('h2', { class: 'card-title', text: '桌面桥' }),
          h('p', { class: 'card-desc', text: '桌面节点配对后以 Bearer 节点令牌轮询本地能力任务（/api/agent-bridge/v1/register、poll、jobs/{jobId}/result）；Agent 可把本地能力与保险柜解密动作路由给节点执行。保险柜能力只回传脱敏摘要对象，明文留在桌面；状态与审计只记元信息与哈希/字节数，不记输入与结果正文。' })
        ),
        h('span', { class: 'badge muted', text: nodes.length + ' 个节点 · ' + jobs.length + ' 条任务' })
      )
    );
    if (state.agentBridgeToken) {
      card.appendChild(h('div', { class: 'notice' },
        h('div', { class: 'item-title-row' }, h('strong', { text: '新节点令牌（只显示这一次，请立即保存到桌面节点）' })),
        h('pre', { class: 'agent-tool-result bridge-token', text: state.agentBridgeToken })
      ));
    }
    if (nodes.length) {
      var nodeList = h('div', { class: 'item-list' });
      nodes.forEach(function (node) {
        var caps = node.capabilities || [];
        var capsBox = h('div', { class: 'agent-tool-calls' });
        caps.forEach(function (cap) {
          capsBox.appendChild(h('span', { class: 'agent-tool-tag', text: cap.title + (cap.vault ? ' · 保险柜' : '') + ' · ' + cap.sideEffect }));
        });
        nodeList.appendChild(h('div', { class: 'item' },
          h('div', { class: 'item-body' },
            h('div', { class: 'item-title-row' },
              h('h3', { class: 'item-title', text: node.name }),
              h('span', { class: 'item-meta', text: node.nodeId }),
              h('span', { class: 'badge ' + (node.registered ? 'ok' : 'muted'), text: node.registered ? '已注册' : '未注册' }),
              node.lastSeenAtMs ? h('span', { class: 'item-meta', text: '最近活跃 ' + formatTimestamp(node.lastSeenAtMs) }) : null
            ),
            caps.length ? capsBox : h('p', { class: 'help', text: '节点尚未调用 register 声明本地能力。' })
          ),
          h('div', { class: 'item-actions' },
            h('button', { class: 'btn btn-sm ghost danger', type: 'button', text: '撤销', disabled: state.agentBusy, onclick: function () { deleteAgentBridgeNode(node.nodeId); } })
          )
        ));
      });
      card.appendChild(nodeList);
    } else {
      card.appendChild(h('div', { class: 'empty', text: '尚未配对桌面节点。生成节点令牌并在桌面节点配置后，节点即可注册本地能力。' }));
    }
    var nameInput = h('input', { class: 'input', id: 'agent-bridge-name', type: 'text', maxlength: '60', placeholder: '节点名称，例如：设计师的 MacBook', autocomplete: 'off' });
    nameInput.value = form.name || '';
    nameInput.addEventListener('input', function () { if (state.agentBridgeForm) state.agentBridgeForm.name = nameInput.value; });
    card.appendChild(h('div', { class: 'field-grid' },
      h('div', { class: 'field' },
        h('label', { for: 'agent-bridge-name', text: '节点名称' }),
        nameInput,
        h('span', { class: 'help', text: '最多 8 个节点；每个节点最多 16 个本地能力。' })
      )
    ));
    card.appendChild(h('div', { class: 'card-foot' },
      h('span', { class: 'spacer' }),
      h('button', { class: 'btn btn-sm', type: 'button', text: '生成节点令牌', disabled: state.agentBusy, onclick: createAgentBridgeNode })
    ));
    if (jobs.length) {
      var jobList = h('div', { class: 'item-list' });
      jobs.slice(0, 10).forEach(function (job) {
        var info = bridgeJobStatusInfo(job.status);
        var actions = [];
        if (job.status === 'pending_confirmation') {
          actions.push(h('button', { class: 'btn btn-sm', type: 'button', text: '批准', disabled: state.agentBusy, onclick: function () { bridgeApproveJob(job.jobId); } }));
          actions.push(h('button', { class: 'btn btn-sm ghost', type: 'button', text: '拒绝', disabled: state.agentBusy, onclick: function () { bridgeDenyJob(job.jobId); } }));
        }
        jobList.appendChild(h('div', { class: 'item' },
          h('div', { class: 'item-body' },
            h('div', { class: 'item-title-row' },
              h('span', { class: 'mono', text: job.jobId }),
              h('span', { class: 'item-meta', text: job.toolName }),
              job.vault ? h('span', { class: 'badge warn', text: '保险柜' }) : null,
              h('span', { class: 'badge ' + info[1], text: info[0] }),
              h('span', { class: 'item-meta', text: formatTimestamp(job.createdAtMs) })
            ),
            h('p', { class: 'item-desc', text: '节点 ' + job.nodeId + ' · 输入 ' + job.inputBytes + ' 字节' + (job.resultBytes ? ' · 结果 ' + job.resultBytes + ' 字节' : '') + (job.failure ? ' · 失败 ' + job.failure : '') })
          ),
          actions.length ? h('div', { class: 'item-actions' }, actions) : null
        ));
      });
      card.appendChild(jobList);
    }
    return card;
  }

  function renderAgentNoticesCard() {
    var data = state.agent || {};
    var box = data.notices || { unread: 0, notices: [] };
    var notices = box.notices || [];
    if (!notices.length) return null;
    var card = h('section', { class: 'card' },
      h('div', { class: 'item-title-row' },
        h('h2', { class: 'card-title', text: '系统提醒' }),
        h('span', { class: 'badge ' + (box.unread > 0 ? 'accent' : 'muted'), text: (box.unread || 0) + ' 条未读' }),
        box.unread > 0 ? h('button', { class: 'btn btn-sm ghost', type: 'button', text: '全部标记已读', onclick: markAllNoticesRead }) : null
      ),
      h('p', { class: 'card-desc', text: '更新可用、升级结果、回滚与扩展更新等宿主事件会写入站内提醒，方便 Agent 与管理员跟进；配置 SMTP 后同一事件也会发往通知接收邮箱。' }),
      noticesList(notices.slice(0, 8))
    );
    return card;
  }

  function viewAgent() {
    var wrap = h('div', null, pageHead('工作台', 'Agent', '第一方系统应用：模型网关 + 工具调用闭环。模型经宿主能力面调用工具（宿主内置只读工具与已授权的插件动作），每次工具调用都先登记待确认，由控制台人工批准执行后回填结果。'));
    if (state.agentError) wrap.appendChild(h('div', { class: 'notice error', text: state.agentError }));
    var data = state.agent;
    if (!data) {
      wrap.appendChild(loadingCard('正在读取 Agent 状态…', 'cards'));
      return wrap;
    }
    var noticesCard = renderAgentNoticesCard();
    if (noticesCard) wrap.appendChild(noticesCard);
    wrap.appendChild(renderAgentGatewayCard());
    wrap.appendChild(renderAgentPolicyCard());
    wrap.appendChild(renderAgentContextCard());
    wrap.appendChild(renderAgentScheduledCard());
    wrap.appendChild(renderAgentBridgeCard());

    var conversations = data.conversations || [];
    var tools = data.tools || [];
    var side = h('section', { class: 'card agent-side' },
      h('div', { class: 'card-head' },
        h('h2', { class: 'card-title', text: '对话' }),
        h('button', { class: 'btn btn-sm', type: 'button', text: '新建对话', disabled: state.agentBusy, onclick: newAgentConversation })
      ),
      h('p', { class: 'card-desc', text: '最多 ' + ((data.limits && data.limits.maxConversations) || 20) + ' 个对话；消息只保存在本机数据目录，不写审计正文。' })
    );
    var searchInput = h('input', { class: 'input agent-conv-search', id: 'agent-conv-search', type: 'search', placeholder: '搜索对话标题或 ID…', 'aria-label': '搜索对话标题或 ID…', autocomplete: 'off', spellcheck: 'false' });
    searchInput.value = state.agentSearch || '';
    var statusSelect = h('select', { class: 'select agent-conv-status', id: 'agent-conv-status', 'aria-label': '按状态筛选' });
    [
      ['all', '全部状态'], ['running', '运行中'], ['waiting_approval', '等待工具审批'],
      ['completed', '已完成'], ['failed', '失败'], ['cancelled', '已取消'], ['idle', '空闲']
    ].forEach(function (entry) {
      var opt = h('option', { value: entry[0], text: entry[1] });
      if (entry[0] === (state.agentStatusFilter || 'all')) opt.selected = true;
      statusSelect.appendChild(opt);
    });
    var convSummary = h('p', { class: 'agent-conv-summary' });
    var convList = h('div', { class: 'agent-conv-list' });
    function drawAgentConvList() {
      clear(convList);
      var filtered = filterAgentConversations(conversations, state.agentSearch, state.agentStatusFilter);
      convSummary.textContent = '显示 ' + filtered.length + ' / ' + conversations.length + ' 个对话';
      if (!filtered.length) {
        var empty = h('div', { class: 'empty agent-conv-empty', text: conversations.length ? '没有匹配的对话，试试其他关键词或清除筛选。' : '暂无对话，点击「新建对话」开始。' });
        if (conversations.length) {
          empty.appendChild(h('div', { class: 'agent-conv-empty-actions' },
            h('button', { class: 'btn btn-sm', type: 'button', text: '清除筛选', onclick: clearAgentConvFilters })
          ));
        }
        convList.appendChild(empty);
        return;
      }
      filtered.forEach(function (item) {
        var info = agentRunStatusInfo(item.status);
        var active = item.id === state.agentConvId;
        convList.appendChild(h('div', { class: 'agent-conv' + (active ? ' is-active' : '') },
          h('button', {
            class: 'agent-conv-body', type: 'button',
            onclick: function () { selectAgentConversation(item.id); }
          },
            h('span', { class: 'agent-conv-title', text: item.title || item.id }),
            h('span', { class: 'agent-conv-meta', text: item.messageCount + ' 条消息 · ' + info[0] })
          ),
          h('button', {
            class: 'icon-btn', type: 'button', title: '删除对话', 'aria-label': '删除对话', text: '×',
            onclick: function () { deleteAgentConversation(item.id); }
          })
        ));
      });
    }
    function clearAgentConvFilters() {
      state.agentSearch = '';
      state.agentStatusFilter = 'all';
      searchInput.value = '';
      statusSelect.value = 'all';
      drawAgentConvList();
      searchInput.focus();
    }
    searchInput.addEventListener('input', function () { state.agentSearch = searchInput.value; drawAgentConvList(); });
    statusSelect.addEventListener('change', function () { state.agentStatusFilter = statusSelect.value || 'all'; drawAgentConvList(); });
    side.appendChild(h('div', { class: 'agent-conv-toolbar' }, searchInput, statusSelect));
    side.appendChild(convSummary);
    drawAgentConvList();
    side.appendChild(convList);
    side.appendChild(h('div', { class: 'card-foot' },
      h('span', { class: 'saved-note', text: '可用工具 ' + tools.length + ' 个' }),
      h('span', { class: 'spacer' }),
      h('button', { class: 'btn btn-sm ghost', type: 'button', text: '刷新', disabled: state.agentBusy, onclick: function () { ensureRouteData('agent').then(render); } })
    ));
    side.appendChild(h('div', { class: 'agent-tool-list' },
      tools.map(function (tool) {
        return h('div', { class: 'agent-tool-row' },
          h('span', { class: 'mono', text: tool.name }),
          h('span', { class: 'badge muted', text: tool.host ? '宿主内置' : (tool.sourceType || '插件') })
        );
      })
    ));

    var conv = state.agentConv;
    var main = h('section', { class: 'card agent-main' });
    if (!conv) {
      main.appendChild(h('div', { class: 'empty', text: '新建或选择一个对话后即可与 Agent 对话。' }));
    } else {
      var runs = conv.runs || [];
      var lastRun = runs.length ? runs[runs.length - 1] : null;
      var focusedRun = resolveAgentFocusedRun(conv, lastRun);
      var info2 = agentRunStatusInfo(lastRun ? lastRun.status : 'idle');
      var headLeft = null;
      if (state.agentRenaming) {
        var renameInput = h('input', {
          class: 'input agent-rename-input', id: 'agent-rename-input', type: 'text', maxlength: '40',
          placeholder: '输入对话标题', autocomplete: 'off', 'aria-label': '重命名'
        });
        renameInput.value = state.agentRenameDraft || '';
        renameInput.addEventListener('input', function () { state.agentRenameDraft = renameInput.value; });
        renameInput.addEventListener('keydown', function (event) {
          if (event.key === 'Escape') {
            event.preventDefault();
            cancelAgentRename();
          }
        });
        headLeft = h('div', null,
          h('form', {
            class: 'agent-rename-form',
            onsubmit: function (event) { event.preventDefault(); renameAgentConversation(); }
          },
            renameInput,
            h('button', { class: 'btn primary btn-sm', type: 'submit', text: '保存', disabled: state.agentBusy }),
            h('button', { class: 'btn btn-sm ghost', type: 'button', text: '取消', disabled: state.agentBusy, onclick: cancelAgentRename })
          ),
          h('p', { class: 'card-desc', text: conv.id + ' · ' + formatTimestamp(conv.updatedAtMs) })
        );
      } else {
        headLeft = h('div', null,
          h('h2', { class: 'card-title', text: conv.title || conv.id }),
          h('p', { class: 'card-desc', text: conv.id + ' · ' + formatTimestamp(conv.updatedAtMs) + ' · ' + ((conv.messages || []).length) + ' 条消息' })
        );
      }
      main.appendChild(h('div', { class: 'card-head' },
        headLeft,
        h('div', { class: 'agent-main-actions' },
          h('span', { class: 'badge ' + info2[1], text: info2[0] }),
          state.agentRenaming ? null : h('button', {
            class: 'btn btn-sm ghost', type: 'button', text: '重命名',
            disabled: state.agentBusy || !conv, onclick: startAgentRename
          })
        )
      ));
      if (focusedRun) main.appendChild(renderAgentRunDetail(focusedRun, lastRun));
      main.appendChild(renderAgentContextMeta(focusedRun));
      main.appendChild(renderAgentMessages(conv));
      var streaming = (state.agentStreaming && state.agentStreaming.conversationId === conv.id) ? state.agentStreaming : null;
      if (streaming) {
        var streamBox = h('div', { class: 'agent-streaming' },
          h('div', { class: 'agent-msg assistant is-streaming' },
            h('div', { class: 'agent-msg-role', text: streaming.cancelled ? 'Agent · 正在取消…' : 'Agent · 正在生成…' }),
            h('div', { class: 'agent-msg-text', text: streaming.text || (streaming.cancelled ? '' : '等待模型响应…') })
          )
        );
        if (streaming.runId && !streaming.cancelled) {
          streamBox.appendChild(h('div', { class: 'agent-stream-foot' },
            h('button', { class: 'btn btn-sm ghost danger', type: 'button', text: '取消生成', onclick: function () { cancelAgentRun(streaming.runId); } })
          ));
        }
        main.appendChild(streamBox);
      }
      var runState = renderAgentRunState(conv);
      if (runState) main.appendChild(runState);
      var runHistory = renderAgentRunHistory(conv, lastRun, focusedRun);
      if (runHistory) main.appendChild(runHistory);
      if (lastRun && lastRun.status === 'running') {
        main.appendChild(h('div', { class: 'notice', text: '模型响应中…' }));
      }
      var composer = h('div', { class: 'agent-composer' });
      var textarea = h('textarea', { class: 'input textarea agent-textarea', rows: '3', maxlength: '4000', placeholder: '输入任务，例如：检查站点健康并总结存在的问题…', 'aria-label': 'Agent 消息' });
      textarea.value = state.agentDraft || '';
      textarea.disabled = state.agentBusy;
      textarea.addEventListener('input', function () { state.agentDraft = textarea.value; });
      composer.appendChild(textarea);
      var gatewayReady = Boolean(data.gateway && data.gateway.configured);
      var waiting = Boolean(lastRun && lastRun.status === 'waiting_approval');
      var sendDisabled = state.agentBusy || waiting || !gatewayReady;
      var hint = state.agentStreaming ? '正在流式生成回复…可点击上方「取消生成」中止。' : (!gatewayReady ? '请先配置并保存模型网关。' : (waiting ? '请先处理上方待审批的工具调用。' : '发送后模型可能请求工具调用；每次调用都会暂停等待你在上方批准。'));
      composer.appendChild(h('div', { class: 'agent-composer-foot' },
        h('span', { class: 'help', text: hint }),
        h('span', { class: 'spacer' }),
        h('button', { class: 'btn primary', type: 'button', text: state.agentBusy ? '处理中…' : '发送', disabled: sendDisabled, onclick: sendAgentMessage })
      ));
      main.appendChild(composer);
    }

    wrap.appendChild(h('div', { class: 'agent-layout' }, side, main));
    return wrap;
  }

  function viewAudit() {
    var wrap = h('div', null, pageHead('系统', '审计', '实例与当前工作区的管理操作记录（仅实例管理员可见）。'));
    var actionInput = h('input', {
      class: 'input', id: 'audit-action', type: 'text', maxlength: 64,
      placeholder: '按动作前缀筛选，例如 console. 或 account.created', autocomplete: 'off', spellcheck: 'false'
    });
    actionInput.value = state.auditAction || '';
    wrap.appendChild(h('form', {
      class: 'card',
      onsubmit: function (event) { event.preventDefault(); applyAuditFilter(actionInput.value); }
    },
      h('h2', { class: 'card-title', text: '筛选' }),
      h('p', { class: 'card-desc', text: '最新在前，每页最多 50 条；可按动作前缀缩小范围（字母、数字与 . _ -）。' }),
      h('div', { class: 'filter-row' },
        actionInput,
        h('button', { class: 'btn primary', type: 'submit', text: '筛选' }),
        h('button', { class: 'btn ghost', type: 'button', text: '清除', onclick: function () { actionInput.value = ''; applyAuditFilter(''); } })
      )
    ));

    var card = h('section', { class: 'card' }, h('h2', { class: 'card-title', text: '操作记录' }));
    if (state.auditError) card.appendChild(h('div', { class: 'notice error', text: state.auditError }));
    var data = state.audit;
    if (!data) {
      if (state.routeError) card.appendChild(errorStateCard(state.routeError, false));
      else card.appendChild(skeletonView('table-inline', '正在读取审计日志…'));
      wrap.appendChild(card);
      return wrap;
    }
    if (!data.events.length) {
      card.appendChild(h('div', {
        class: 'empty',
        text: state.auditAction ? '没有匹配动作前缀「' + state.auditAction + '」的记录' : '暂无审计记录'
      }));
      wrap.appendChild(card);
      return wrap;
    }
    var tbody = h('tbody');
    data.events.forEach(function (e) {
      var outcomeText = { success: '成功', denied: '拒绝', failure: '失败' }[e.outcome] || e.outcome || '—';
      var outcomeClass = e.outcome === 'success' ? 'ok' : 'warn';
      var target = [];
      if (e.targetType) target.push(e.targetType);
      if (e.targetId) target.push(e.targetId);
      var actor = e.actorType === 'account'
        ? (e.actor || '—')
        : (e.actor && e.actor !== e.actorType ? e.actorType + ':' + e.actor : (e.actorType || 'system'));
      tbody.appendChild(h('tr', null,
        h('td', { class: 'mono', text: formatTimestamp(e.atMs) }),
        h('td', null, h('span', { class: 'badge muted', text: e.scope === 'workspace' ? '工作区' : '实例' })),
        h('td', { text: actor }),
        h('td', { class: 'mono', text: e.action || '—' }),
        h('td', null, h('span', { class: 'badge ' + outcomeClass, text: outcomeText })),
        h('td', { class: 'mono', text: target.join(' : ') || '—' }),
        h('td', { class: 'mono', text: shortJson(e.detail) })
      ));
    });
    card.appendChild(h('div', { class: 'table-wrap' },
      h('table', { class: 'facts' },
        h('thead', null, h('tr', null,
          h('th', { text: '时间' }), h('th', { text: '范围' }), h('th', { text: '操作者' }),
          h('th', { text: '动作' }), h('th', { text: '结果' }), h('th', { text: '目标' }), h('th', { text: '详情' })
        )),
        tbody
      )
    ));
    if (data.hasMore) {
      card.appendChild(h('div', { class: 'card-foot' },
        h('span', { class: 'saved-note', text: '已显示 ' + data.events.length + ' 条' }),
        h('span', { class: 'spacer' }),
        h('button', {
          class: 'btn btn-sm', type: 'button', text: state.auditLoadingMore ? '正在加载…' : '加载更多',
          disabled: state.auditLoadingMore, onclick: loadMoreAudit
        })
      ));
    }
    wrap.appendChild(card);
    return wrap;
  }

  /* -------------------- 视图：外观 -------------------- */

  function viewAppearance() {
    var wrap = h('div', null, pageHead('管理', '外观', '主题决定前台的布局与样式；选择后立即生效。'));
    var data = state.themes;
    if (!data) {
      wrap.appendChild(loadingCard('正在读取主题…', 'list'));
      return wrap;
    }
    var list = h('div', { class: 'item-list' });
    (data.themes || []).forEach(function (theme) {
      var active = theme.id === data.activeThemeId;
      var previewHref = '/api/themes/' + encodeURIComponent(theme.id) + '/preview';
      var shotSrc = '/api/themes/' + encodeURIComponent(theme.id) + '/screenshot';
      var actions = [
        h('a', {
          class: 'btn btn-sm', href: previewHref, target: '_blank', rel: 'noopener',
          text: '预览'
        })
      ];
      if (active) actions.push(h('span', { class: 'badge ok', text: '当前主题' }));
      else actions.push(h('button', { class: 'btn btn-sm primary', type: 'button', text: '启用', onclick: function () { activateTheme(theme.id); } }));
      list.appendChild(h('div', { class: 'item theme-item' },
        h('div', { class: 'theme-shot-wrap' },
          h('img', {
            class: 'theme-shot', src: shotSrc, width: 144, height: 81, loading: 'lazy',
            alt: settingsUiLang() === 'en' ? 'Theme preview image' : '主题预览图'
          })
        ),
        h('div', { class: 'item-body' },
          h('div', { class: 'item-title-row' },
            h('h3', { class: 'item-title', text: theme.name || theme.id }),
            h('span', { class: 'item-meta', text: 'v' + (theme.version || '0') }),
            theme.default ? h('span', { class: 'badge', text: '默认' }) : null,
            active ? h('span', { class: 'badge accent', text: '使用中' }) : null
          ),
          theme.description ? h('p', { class: 'item-desc', text: theme.description }) : null
        ),
        h('div', { class: 'item-actions' }, actions)
      ));
    });
    wrap.appendChild(h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '主题' }),
      h('p', { class: 'card-desc', text: '共 ' + (data.themes || []).length + ' 个主题，来自内置与站点 themes/ 目录。' }),
      list
    ));

    var activeTheme = activeThemeObj();
    if (activeTheme) {
      var settings = activeTheme.settings || [];
      var form = h('form', { class: 'card', onsubmit: function (event) { event.preventDefault(); saveThemeSettings(activeTheme, form); } });
      form.appendChild(h('h2', { class: 'card-title', text: '「' + (activeTheme.name || activeTheme.id) + '」设置' }));
      form.appendChild(h('p', { class: 'card-desc', text: '选项随站点保存，切换主题不会丢失。' }));
      if (!settings.length) {
        form.appendChild(h('div', { class: 'notice', text: '这个主题没有可调选项。' }));
      }
      settings.forEach(function (item) {
        form.appendChild(themeField(item, (activeTheme.values || {})[item.key]));
      });
      if (settings.length) {
        form.appendChild(h('div', { class: 'card-foot' },
          h('span', { class: 'saved-note', text: '修改后点击保存生效' }),
          h('span', { class: 'spacer' }),
          h('button', { class: 'btn primary', type: 'submit', text: '保存设置' })
        ));
      }
      wrap.appendChild(form);
    }
    return wrap;
  }

  function themeField(item, value) {
    var field = h('div', { class: 'field' });
    var inputId = 'theme-' + item.key;
    field.appendChild(h('label', { for: inputId, text: item.label || item.key }));
    if (item.kind === 'select') {
      var sel = h('select', { class: 'select', id: inputId, name: item.key });
      (item.options || []).forEach(function (opt) {
        var option = h('option', { value: opt.value, text: opt.label || opt.value });
        if (String(value) === String(opt.value)) option.selected = true;
        sel.appendChild(option);
      });
      field.appendChild(sel);
    } else if (item.kind === 'boolean') {
      var cb = h('input', { type: 'checkbox', id: inputId, name: item.key });
      cb.checked = Boolean(value);
      field.appendChild(h('label', { class: 'check', for: inputId }, cb, h('span', { text: '启用' })));
    } else {
      var input = h('input', { class: 'input', type: 'text', id: inputId, name: item.key, maxlength: 200 });
      input.value = value == null ? '' : String(value);
      field.appendChild(input);
    }
    if (item.help) field.appendChild(h('span', { class: 'help', text: item.help }));
    return field;
  }

  function collectThemeValues(theme, form) {
    var values = {};
    (theme.settings || []).forEach(function (item) {
      var input = form.querySelector('[name="' + item.key + '"]');
      if (!input) return;
      values[item.key] = item.kind === 'boolean' ? Boolean(input.checked) : input.value;
    });
    return values;
  }

  async function saveThemeSettings(theme, form) {
    try {
      state.themes = await api('POST', '/api/themes/settings', { themeId: theme.id, values: collectThemeValues(theme, form) });
      if (state.overview) state.overview.stats.activeThemeId = state.themes.activeThemeId;
      toast('主题设置已保存', 'success');
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function activateTheme(id) {
    try {
      state.themes = await api('POST', '/api/themes/active', { themeId: id });
      if (state.overview) state.overview.stats.activeThemeId = state.themes.activeThemeId;
      toast('已启用主题', 'success');
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  /* -------------------- 视图：扩展 -------------------- */

  function pluginSourceLabel(plugin) {
    var labels = { official: '官方内置', market: '市场', sideload: '侧载', created: '自建' };
    var sourceType = plugin.sourceType || 'sideload';
    return labels[sourceType] || sourceType;
  }

  function pluginBlocksBox(plugin) {
    var manifest = plugin.manifest || {};
    var blocks = manifest.blocks || [];
    if (!blocks.length) return null;
    var box = h('details', { class: 'perm-box' },
      h('summary', { text: '自定义块' }),
      h('div', { class: 'perm-list' }, blocks.map(function (block) {
        var fieldsBox = h('div', { class: 'agent-tool-calls' });
        (block.fields || []).forEach(function (field) {
          fieldsBox.appendChild(h('span', { class: 'agent-tool-tag' },
            h('span', { text: field.label || field.name }),
            ' ',
            h('code', { class: 'mono', text: field.name }),
            field.required ? h('span', { class: 'badge warn', text: '必填' }) : null
          ));
        });
        return h('div', { class: 'perm-row' },
          h('div', { class: 'perm-main' },
            h('div', { class: 'item-title-row' },
              h('code', { class: 'mono', text: 'plugin/' + (manifest.id || '') + '/' + block.id }),
              h('strong', { text: block.title })
            ),
            h('div', { class: 'help', text: block.purpose }),
            fieldsBox
          )
        );
      }))
    );
    return box;
  }

  function pluginPermissionsBox(plugin) {
    var manifest = plugin.manifest || {};
    var permissions = manifest.permissions || [];
    var granted = plugin.grantedPermissions || [];
    var denied = plugin.deniedPermissions || [];
    var tiers = plugin.permissionTiers || {};
    var grantedCount = permissions.filter(function (perm) { return granted.indexOf(perm.id) !== -1; }).length;
    var box = h('details', { class: 'perm-box' });
    box.appendChild(h('summary', { text: '权限与授权（已授予 ' + grantedCount + ' / 共 ' + permissions.length + ' 项）' }));
    if (!permissions.length) {
      box.appendChild(h('p', { class: 'help', text: '此插件清单未声明任何权限。' }));
      return box;
    }
    var list = h('div', { class: 'perm-list' });
    permissions.forEach(function (perm) {
      var isGranted = granted.indexOf(perm.id) !== -1;
      var isDenied = denied.indexOf(perm.id) !== -1;
      var badge = isGranted
        ? h('span', { class: 'badge ok', text: tiers[perm.id] === 'once' ? '已授予（仅一次）' : '已授予' })
        : (isDenied ? h('span', { class: 'badge warn', text: '已拒绝' }) : h('span', { class: 'badge muted', text: '未授予' }));
      var actions = h('div', { class: 'perm-actions' });
      if (!isGranted) {
        actions.appendChild(h('button', {
          class: 'btn btn-sm', type: 'button',
          title: '按插件推荐档位授予权限（敏感权限通常为仅一次）',
          text: '授予',
          onclick: function () { pluginPermissionAction(plugin, perm.id, 'grant'); }
        }));
      }
      if (!isDenied) {
        actions.appendChild(h('button', {
          class: 'btn btn-sm ghost', type: 'button',
          title: '拒绝该权限；依赖它的功能将不可用，但插件仍可降级运行',
          text: '拒绝',
          onclick: function () { pluginPermissionAction(plugin, perm.id, 'deny'); }
        }));
      }
      if (isGranted) {
        actions.appendChild(h('button', {
          class: 'btn btn-sm ghost', type: 'button',
          title: '撤销已授予的权限（依赖该权限的功能随之不可用）',
          text: '撤销',
          onclick: function () { pluginPermissionAction(plugin, perm.id, 'revoke'); }
        }));
      }
      list.appendChild(h('div', { class: 'perm-row' },
        h('div', { class: 'perm-main' },
          h('div', { class: 'item-title-row' },
            h('code', { class: 'mono', text: perm.id }),
            badge
          ),
          perm.why ? h('div', { class: 'help', text: perm.why }) : null
        ),
        actions
      ));
    });
    box.appendChild(list);
    return box;
  }

  function pluginRow(plugin, installed) {
    var manifest = plugin.manifest || {};
    var id = manifest.id || plugin.sourceId || '';
    var enabled = Boolean(plugin.enabled);
    var badge = installed
      ? (enabled ? h('span', { class: 'badge ok', text: '已启用' }) : h('span', { class: 'badge muted', text: '已停用' }))
      : null;
    var sourceBadge = installed
      ? h('span', { class: 'badge muted', text: pluginSourceLabel(plugin) })
      : null;
    var signatureBadge = installed
      ? h('span', {
          class: 'badge ' + (plugin.signatureStatus === 'verified' ? 'ok' : 'warn'),
          text: plugin.signatureStatus === 'verified' ? '已验签' : '未验签'
        })
      : null;
    var actions = h('div', { class: 'item-actions' });
    if (!installed) {
      if (manifest) {
        actions.appendChild(h('button', { class: 'btn btn-sm', type: 'button', text: '安装', onclick: function () { installPlugin(plugin.sourceId); } }));
      }
    } else {
      if (enabled) {
        actions.appendChild(h('button', { class: 'btn btn-sm ghost', type: 'button', text: '停用', onclick: function () { pluginAction(id, 'disable'); } }));
      } else {
        actions.appendChild(h('button', { class: 'btn btn-sm', type: 'button', text: '启用', onclick: function () { pluginAction(id, 'enable'); } }));
      }
      actions.appendChild(h('button', { class: 'btn btn-sm danger', type: 'button', text: '卸载', onclick: function () { uninstallPlugin(plugin); } }));
    }
    var body = h('div', { class: 'item-body' },
      h('div', { class: 'item-title-row' },
        h('h3', { class: 'item-title', text: manifest.name || id || '（清单不可用）' }),
        h('span', { class: 'item-meta', text: (id || '') + (manifest.version ? ' · v' + manifest.version : '') }),
        badge, sourceBadge, signatureBadge,
        installed && plugin.degraded ? h('span', { class: 'badge warn', text: '功能受限' }) : null
      ),
      manifest.description ? h('p', { class: 'item-desc', text: manifest.description }) : null,
      installed
        ? h('div', { class: 'item-meta source-line' }, [
            '来源：' + pluginSourceLabel(plugin),
            plugin.publisher ? '发布者：' + plugin.publisher : null,
            plugin.conclusion ? '判定：' + plugin.conclusion : null,
            plugin.artifactSha256 ? 'SHA-256：' + String(plugin.artifactSha256).slice(0, 12) + '…' : null
          ].filter(Boolean).join(' · '))
        : null,
      installed && plugin.autoUpdate !== undefined
        ? h('div', { class: 'item-meta', text: '自动更新：' + (plugin.autoUpdate ? '允许' : '关闭') })
        : null,
      installed && plugin.delisted
        ? h('div', { class: 'notice warn', text: '平台已下架：' + (plugin.delisted.reason || '—') })
        : null,
      (installed && (plugin.advisories || []).length)
        ? h('div', { class: 'notice warn', text: '安全公告：' + (plugin.advisories || []).map(function (item) { return (item.title || item.id) + '（' + (item.severity || 'info') + '）'; }).join('；') })
        : null,
      plugin.error ? h('p', { class: 'item-desc', text: '清单读取失败：' + plugin.error }) : null,
      installed ? pluginPermissionsBox(plugin) : null,
      installed ? pluginBlocksBox(plugin) : null
    );
    return h('div', { class: 'item' }, h('div', { class: 'item-icon', text: (manifest.name || id || '?').charAt(0) }), body, actions);
  }

  async function pluginPermissionAction(plugin, permission, verb) {
    var manifest = plugin.manifest || {};
    var id = manifest.id || '';
    if (!id || !permission) return;
    var labels = { grant: '授予', deny: '拒绝', revoke: '撤销' };
    try {
      await api('POST', '/api/platform/admin/plugins/' + encodeURIComponent(id) + '/permissions/' + encodeURIComponent(permission) + '/' + verb, {});
      await reloadAfterPluginChange();
      toast('已' + (labels[verb] || verb) + '权限 ' + permission, 'success');
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function uninstallPlugin(plugin) {
    var manifest = plugin.manifest || {};
    var id = manifest.id || '';
    if (!id) return;
    var confirmed = await showConfirmDialog({
      title: '卸载插件',
      desc: '将卸载「' + (manifest.name || id) + '」并撤销它在所有工作区的启用与授权；插件数据会保留，重装后需要重新启用与授权。',
      rows: [['插件', id], ['版本', manifest.version || '—'], ['来源', pluginSourceLabel(plugin)]],
      confirmText: '卸载',
      danger: true,
      warning: '卸载后该插件的控制台面板、应用与引擎入口立即不可用。'
    });
    if (!confirmed) return;
    try {
      await api('POST', '/api/platform/admin/plugins/' + encodeURIComponent(id) + '/uninstall', {});
      await reloadAfterPluginChange();
      toast('插件已卸载', 'success');
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function retryAgentWorkbench() {
    try {
      var kernel = state.kernel || (await loadKernel());
      var hasAgent = (kernel.installed || []).some(function (p) {
        return p.manifest && p.manifest.id === 'agent-workbench';
      });
      if (!hasAgent) {
        await api('POST', '/api/platform/admin/plugins/install', { sourceId: 'agent-workbench' });
      }
      await api('POST', '/api/platform/admin/plugins/agent-workbench/enable', {});
      await reloadAfterPluginChange();
      toast('Agent 工作台已安装并启用（未自动授予任何权限）', 'success');
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function viewExtensions() {
    var wrap = h('div', null, pageHead('管理', '扩展', '插件向站点注册功能；启用或停用即时生效。'));
    var kernel = state.kernel;
    if (!kernel) {
      wrap.appendChild(loadingCard('正在读取插件与状态…', 'cards'));
      return wrap;
    }
    var installed = kernel.installed || [];
    var installedIds = {};
    installed.forEach(function (p) { installedIds[(p.manifest && p.manifest.id) || ''] = true; });
    var profile = state.profile;
    if (profile && profile.agentWorkbenchSelected) {
      var agentPlugin = null;
      installed.forEach(function (p) {
        if (p.manifest && p.manifest.id === 'agent-workbench') agentPlugin = p;
      });
      if (!agentPlugin || !agentPlugin.enabled) {
        var noticeText = !agentPlugin
          ? '安装时勾选了 Agent 工作台但尚未安装（可能验签失败或包缺失）。可在此重试安装并启用；不会自动授予任何权限。'
          : '安装时勾选了 Agent 工作台但尚未启用。可在此重试启用；不会自动授予任何权限。';
        wrap.appendChild(h('section', { class: 'card' },
          h('h2', { class: 'card-title', text: 'Agent 工作台待完成' }),
          h('p', { class: 'card-desc', text: noticeText }),
          h('div', { class: 'card-foot' },
            h('span', { class: 'spacer' }),
            h('button', { class: 'btn primary', type: 'button', id: 'agent-retry', text: '重试安装并启用 Agent 工作台', onclick: retryAgentWorkbench })
          )
        ));
      }
    }

    var appList = (state.apps && state.apps.apps) || [];
    var appsCard = h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '应用' }),
      h('p', { class: 'card-desc', text: '应用按清单组合主题与插件，来自站点 apps/ 目录。' })
    );
    if (!appList.length) {
      appsCard.appendChild(h('div', { class: 'empty', text: '应用目录为空' }));
    } else {
      var appItems = h('div', { class: 'item-list' });
      appList.forEach(function (app) {
        appItems.appendChild(h('div', { class: 'item' },
          h('div', { class: 'item-icon', text: (app.icon || app.name || '?').charAt(0) }),
          h('div', { class: 'item-body' },
            h('div', { class: 'item-title-row' },
              h('h3', { class: 'item-title', text: app.name || app.id }),
              h('span', { class: 'item-meta', text: (app.id || '') + ' · v' + (app.version || '0') })
            ),
            app.description ? h('p', { class: 'item-desc', text: app.description }) : null,
            h('p', { class: 'item-meta', text: '主题：' + (app.theme || '—') + (app.plugins && app.plugins.length ? ' · 插件：' + app.plugins.join('、') : '') })
          )
        ));
      });
      appsCard.appendChild(appItems);
    }
    wrap.appendChild(appsCard);

    var installedList = h('div', { class: 'item-list' });
    if (!installed.length) installedList.appendChild(h('div', { class: 'empty', text: '还没有安装插件' }));
    installed.forEach(function (p) { installedList.appendChild(pluginRow(p, true)); });
    wrap.appendChild(h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '已安装插件' }),
      h('p', { class: 'card-desc', text: '共 ' + installed.length + ' 个；启停只影响当前站点，随时可切换。' }),
      installedList
    ));

    var available = (kernel.available || []).filter(function (p) {
      var id = (p.manifest && p.manifest.id) || '';
      return !installedIds[id] && (p.manifest || p.error);
    });
    var availList = h('div', { class: 'item-list' });
    if (!available.length) availList.appendChild(h('div', { class: 'empty', text: '没有可安装的插件' }));
    available.forEach(function (p) { availList.appendChild(pluginRow(p, false)); });
    wrap.appendChild(h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '可安装插件' }),
      h('p', { class: 'card-desc', text: '来自站点 plugins/ 目录与内置来源。' }),
      availList
    ));

    return wrap;
  }

  async function reloadAfterPluginChange() {
    await loadKernel();
    try { await loadOverview(); } catch (_) {}
    try { await loadSections(); } catch (_) {}
  }

  async function pluginAction(id, verb) {
    try {
      await api('POST', '/api/platform/admin/plugins/' + encodeURIComponent(id) + '/' + verb, {});
      await reloadAfterPluginChange();
      toast(verb === 'enable' ? '插件已启用' : '插件已停用', 'success');
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function installPlugin(sourceId) {
    try {
      await api('POST', '/api/platform/admin/plugins/install', { sourceId: sourceId });
      await reloadAfterPluginChange();
      toast('插件已安装', 'success');
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  /* -------------------- 视图：设置 -------------------- */

  var SETTINGS_CATEGORIES = [
    {
      id: 'site', zh: '站点与品牌', en: 'Site & brand',
      keywords: ['站点', '品牌', '资料', '名称', 'site', 'brand', 'name', 'profile'],
      items: [
        { zh: '站点资料', en: 'Site profile', keywords: ['profile', '资料'] },
        { zh: '站点名称', en: 'Site name', keywords: ['name', 'title', '名称'] },
        { zh: '恢复默认', en: 'Reset to default', keywords: ['reset', 'default', '默认'] },
        { zh: '保存设置', en: 'Save settings', keywords: ['save', 'settings', '保存'] }
      ]
    },
    {
      id: 'mode', zh: '使用模式', en: 'Usage mode',
      keywords: ['安装档位', '模式', '个人', '团队', '空白', 'usage mode', 'install profile', 'mode', 'personal', 'team', 'blank', 'profile'],
      items: [
        { zh: '使用模式（安装档位）', en: 'Usage mode (install profile)', keywords: ['mode', 'profile', '档位'] },
        { zh: '个人模式', en: 'Personal mode', keywords: ['personal', '个人'] },
        { zh: '团队模式', en: 'Team mode', keywords: ['team', '团队'] },
        { zh: '空白模式', en: 'Blank mode', keywords: ['blank', 'empty', '空白'] },
        { zh: '保存使用模式', en: 'Save usage mode', keywords: ['save', '保存'] }
      ]
    },
    {
      id: 'smtp', zh: '邮件', en: 'Email',
      keywords: ['邮件', '发件', '通知', 'smtp', 'mail', 'email', 'notification'],
      items: [
        { zh: 'SMTP 发件服务', en: 'SMTP mail service', keywords: ['smtp', 'mail', 'server', '服务器'] },
        { zh: 'SMTP 服务器', en: 'SMTP server', keywords: ['host', 'server', '服务器'] },
        { zh: '端口', en: 'Port', keywords: ['port'] },
        { zh: '加密方式', en: 'Encryption', keywords: ['tls', 'ssl', 'starttls', 'security', '加密'] },
        { zh: '用户名', en: 'Username', keywords: ['username', 'user', '账号'] },
        { zh: '密码 / 授权码', en: 'Password / auth code', keywords: ['password', 'auth', '密码'] },
        { zh: '发件人地址', en: 'From address', keywords: ['from', 'sender', '发件人'] },
        { zh: '通知接收邮箱', en: 'Notification recipient', keywords: ['notify', 'notification', 'recipient', '通知', '邮箱'] },
        { zh: '发送测试邮件', en: 'Send test email', keywords: ['test', 'send', '测试'] },
        { zh: '最近通知', en: 'Recent notifications', keywords: ['notifications', 'recent', '通知记录'] }
      ]
    },
    {
      id: 'maintenance', zh: '维护模式', en: 'Maintenance',
      keywords: ['维护', '公告', 'maintenance', 'offline'],
      items: [
        { zh: '维护模式', en: 'Maintenance mode', keywords: ['maintenance', 'offline', '维护'] },
        { zh: '开启维护模式', en: 'Enable maintenance mode', keywords: ['enable', '开启', '开关'] },
        { zh: '维护提示文案', en: 'Maintenance message', keywords: ['message', '文案', '提示'] },
        { zh: '保存设置', en: 'Save settings', keywords: ['save', '保存'] }
      ]
    },
    {
      id: 'backup', zh: '备份', en: 'Backup',
      keywords: ['备份', '恢复', '保留', '清理', 'backup', 'restore', 'retention', 'schedule'],
      items: [
        { zh: '定时备份', en: 'Scheduled backup', keywords: ['schedule', 'timer', 'cron', '定时'] },
        { zh: '备份保留策略', en: 'Backup retention policy', keywords: ['retention', 'policy', '保留', '策略'] },
        { zh: '手动备份与下载', en: 'Manual backup & download', keywords: ['manual', 'download', '手动', '下载'] },
        { zh: '立即备份', en: 'Create backup now', keywords: ['create', 'now', '立即'] },
        { zh: '备份口令', en: 'Backup password', keywords: ['password', 'passphrase', '口令'] },
        { zh: '恢复向导', en: 'Restore wizard', keywords: ['restore', 'wizard', '恢复'] },
        { zh: '恢复前安全备份', en: 'Pre-restore safety backup', keywords: ['pre-restore', 'safety', '恢复前'] },
        { zh: '删除备份', en: 'Delete backup', keywords: ['delete', 'remove', '删除'] }
      ]
    },
    {
      id: 'account', zh: '账号与安全', en: 'Account & security',
      keywords: ['账号', '安全', '两步验证', '隐私', '导出', 'account', 'security', 'totp', '2fa', 'mfa', 'privacy', 'export'],
      items: [
        { zh: '账号与安全', en: 'Account & security', keywords: ['account', 'security', '账号', '安全'] },
        { zh: '用户名', en: 'Username', keywords: ['username', 'user'] },
        { zh: '显示名称', en: 'Display name', keywords: ['display name', '昵称'] },
        { zh: '两步验证（TOTP）', en: 'Two-factor authentication (TOTP)', keywords: ['totp', '2fa', 'mfa', 'two-factor', '两步验证', '验证码'] },
        { zh: '绑定两步验证', en: 'Bind two-factor authentication', keywords: ['bind', 'setup', '绑定', '重新绑定'] },
        { zh: '导出我的数据（隐私导出）', en: 'Export my data (privacy export)', keywords: ['privacy', 'export', 'data', '隐私', '导出'] },
        { zh: '退出登录', en: 'Sign out', keywords: ['logout', 'sign out', '退出'] }
      ]
    },
    {
      id: 'about', zh: '关于', en: 'About',
      keywords: ['关于', '版本', '产品', 'about', 'version', 'product'],
      items: [
        { zh: '关于', en: 'About', keywords: ['about', '关于'] },
        { zh: '产品', en: 'Product', keywords: ['product', 'brand', '产品'] },
        { zh: '版本', en: 'Version', keywords: ['version', '版本'] },
        { zh: '工作区 ID', en: 'Workspace ID', keywords: ['workspace', 'id', '工作区'] },
        { zh: '控制台地址', en: 'Console URL', keywords: ['console', 'url', '地址'] }
      ]
    }
  ];

  function settingsUiLang() {
    try {
      if (window.HivePostI18n && typeof window.HivePostI18n.getLang === 'function') {
        return window.HivePostI18n.getLang() === 'en' ? 'en' : 'zh';
      }
    } catch (_) {}
    return document.documentElement.lang === 'en' ? 'en' : 'zh';
  }

  function settingsTextMatch(parts, query) {
    var haystack = parts.join(' ').toLowerCase();
    var terms = String(query || '').trim().toLowerCase().split(/\s+/).filter(Boolean);
    if (!terms.length) return true;
    return terms.every(function (term) { return haystack.indexOf(term) !== -1; });
  }

  function filterSettingsCategories(query) {
    var q = String(query || '').trim().toLowerCase();
    if (!q) {
      return SETTINGS_CATEGORIES.map(function (cat) { return { category: cat, nameHit: true, items: [] }; });
    }
    var matched = [];
    SETTINGS_CATEGORIES.forEach(function (cat) {
      var nameHit = settingsTextMatch([cat.zh, cat.en].concat(cat.keywords || []), q);
      var hits = (cat.items || []).filter(function (item) {
        return settingsTextMatch([item.zh, item.en].concat(item.keywords || []), q);
      });
      if (nameHit || hits.length) matched.push({ category: cat, nameHit: nameHit, items: hits });
    });
    return matched;
  }

  function settingsItemLabel(item) { return settingsUiLang() === 'en' ? item.en : item.zh; }
  function settingsCatLabel(cat) { return settingsUiLang() === 'en' ? cat.en : cat.zh; }

  function settingsSectionNode(id) {
    if (id === 'site') return sectionSite();
    if (id === 'mode') return sectionMode();
    if (id === 'smtp') return sectionSmtp();
    if (id === 'maintenance') return sectionMaintenance();
    if (id === 'backup') return sectionBackup();
    if (id === 'account') return sectionAccount();
    return sectionAbout();
  }

  function settingsHitsBanner(items) {
    var en = settingsUiLang() === 'en';
    var labels = items.map(settingsItemLabel);
    return h('div', {
      class: 'settings-search-summary', role: 'status',
      text: (en ? 'Matching settings: ' : '匹配设置项：') + labels.join(en ? ', ' : '、')
    });
  }

  function viewSettings() {
    var wrap = h('div', null, pageHead('系统', '设置', '站点资料、账号与运行环境。'));
    var searchInput = h('input', {
      class: 'input settings-search-input', id: 'settings-search', type: 'search',
      placeholder: '搜索设置项…', 'aria-label': '搜索设置', autocomplete: 'off', spellcheck: 'false'
    });
    searchInput.value = state.settingsQuery || '';
    var clearBtn = h('button', {
      class: 'settings-search-clear', type: 'button', 'aria-label': '清空搜索', title: '清空搜索', text: '×'
    });
    var catList = h('div', { class: 'settings-cat-list' });
    var searchBox = h('div', { class: 'settings-search' }, searchInput, clearBtn);
    var cats = h('div', { class: 'settings-cats' }, searchBox, catList);
    var panel = h('div', { class: 'settings-main' });

    function clearSearch() {
      state.settingsQuery = '';
      searchInput.value = '';
      applyFilter();
      searchInput.focus();
    }

    function applyFilter() {
      var query = String(state.settingsQuery || '').trim();
      var matches = filterSettingsCategories(query);
      var matchedMap = {};
      matches.forEach(function (m) { matchedMap[m.category.id] = m; });
      if (!matchedMap[state.settingsCat]) {
        state.settingsCat = matches.length ? matches[0].category.id : state.settingsCat;
      }
      clear(catList);
      matches.forEach(function (m) {
        var active = m.category.id === state.settingsCat;
        catList.appendChild(h('button', {
          class: 'cat-btn' + (active ? ' is-active' : ''),
          type: 'button',
          text: settingsCatLabel(m.category),
          onclick: function () { state.settingsCat = m.category.id; applyFilter(); }
        }));
      });
      clear(panel);
      clearBtn.hidden = !query;
      if (!matches.length) {
        panel.appendChild(h('section', { class: 'card state-card settings-empty' },
          h('h2', { class: 'state-card-title', text: '没有找到匹配的设置项' }),
          h('p', { class: 'state-card-desc', text: '试试其他关键词，或清空搜索查看全部设置分类。' }),
          h('div', { class: 'state-card-actions' },
            h('button', { class: 'btn btn-sm', type: 'button', text: '清空搜索', onclick: clearSearch })
          )
        ));
        return;
      }
      var activeMatch = matchedMap[state.settingsCat] || matches[0];
      if (query && activeMatch.items && activeMatch.items.length) {
        panel.appendChild(settingsHitsBanner(activeMatch.items));
      }
      panel.appendChild(settingsSectionNode(state.settingsCat));
    }

    clearBtn.addEventListener('click', clearSearch);
    searchInput.addEventListener('input', function () {
      state.settingsQuery = searchInput.value;
      applyFilter();
    });
    searchInput.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && searchInput.value) {
        event.preventDefault();
        clearSearch();
      }
    });

    applyFilter();
    wrap.appendChild(h('div', { class: 'settings-layout' }, cats, panel));
    return wrap;
  }

  function sectionSite() {
    var s = state.settings;
    if (!s) return loadingCard('正在读取站点设置…', 'form');
    var input = h('input', { class: 'input', id: 'site-name', type: 'text', maxlength: s.maxLength || 80 });
    input.value = s.siteName || '';
    var note = h('span', { class: 'saved-note', text: '当前设置已保存' });
    input.addEventListener('input', function () {
      note.textContent = '有未保存的更改';
      note.className = 'saved-note is-dirty';
    });
    var form = h('form', { class: 'card', onsubmit: function (event) { event.preventDefault(); saveSiteName(input.value); } });
    form.appendChild(h('h2', { class: 'card-title', text: '站点资料' }));
    form.appendChild(h('p', { class: 'card-desc', text: '站点名称显示在控制台标题与浏览器标签上。' }));
    form.appendChild(h('div', { class: 'field' },
      h('label', { for: 'site-name', text: '站点名称' }),
      input,
      h('span', { class: 'help', text: '最多 ' + (s.maxLength || 80) + ' 个字符；留空并保存恢复默认（' + (s.defaultSiteName || BRAND) + '）。' })
    ));
    form.appendChild(h('div', { class: 'card-foot' },
      note,
      h('span', { class: 'spacer' }),
      h('button', { class: 'btn ghost', type: 'button', text: '恢复默认', onclick: function () { input.value = ''; saveSiteName(''); } }),
      h('button', { class: 'btn primary', type: 'submit', text: '保存设置' })
    ));
    return form;
  }

  async function saveSiteName(value) {
    try {
      state.settings = await api('POST', '/api/console/settings', { siteName: value });
      if (state.overview) state.overview.siteName = state.settings.siteName;
      toast('设置已保存', 'success');
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  var PROFILE_OPTIONS = [
    {
      id: 'personal',
      title: '个人',
      desc: '适合一个人使用：默认一个工作区，界面更简洁，隐藏邀请与工作区切换。',
      points: '最多 1 个活动普通工作区 · 可另开 1 个保险柜工作区 · 无邀请/切换',
      svg: '<svg viewBox="0 0 240 132" role="img" aria-label="个人模式界面示意">' +
        '<rect class="w-bg" x="0" y="0" width="240" height="132" rx="10"/>' +
        '<rect class="w-side" x="8" y="8" width="58" height="116" rx="8"/>' +
        '<rect class="w-line w-strong" x="16" y="18" width="38" height="7" rx="3.5"/>' +
        '<rect class="w-line" x="16" y="34" width="30" height="6" rx="3"/>' +
        '<rect class="w-line w-faint" x="16" y="48" width="24" height="6" rx="3"/>' +
        '<rect class="w-panel" x="76" y="8" width="156" height="32" rx="8"/>' +
        '<rect class="w-line w-strong" x="88" y="20" width="66" height="8" rx="4"/>' +
        '<rect class="w-chip" x="182" y="18" width="38" height="12" rx="6"/>' +
        '<rect class="w-panel" x="76" y="48" width="156" height="32" rx="8"/>' +
        '<rect class="w-line" x="88" y="60" width="48" height="7" rx="3.5"/>' +
        '<rect class="w-panel" x="76" y="88" width="156" height="36" rx="8"/>' +
        '<rect class="w-line w-faint" x="88" y="100" width="96" height="6" rx="3"/>' +
        '<rect class="w-line w-faint" x="88" y="110" width="72" height="6" rx="3"/>' +
        '</svg>'
    },
    {
      id: 'team',
      title: '团队',
      desc: '适合多人协作：可创建多个工作区、邀请成员并按角色协作。',
      points: '多工作区 · 邀请成员与成员管理 · 创建默认团队工作区',
      svg: '<svg viewBox="0 0 240 132" role="img" aria-label="团队模式界面示意">' +
        '<rect class="w-bg" x="0" y="0" width="240" height="132" rx="10"/>' +
        '<rect class="w-side" x="8" y="8" width="66" height="116" rx="8"/>' +
        '<rect class="w-line w-strong" x="16" y="16" width="40" height="7" rx="3.5"/>' +
        '<rect class="w-panel" x="14" y="30" width="54" height="16" rx="5"/>' +
        '<rect class="w-line w-faint" x="20" y="35" width="34" height="5" rx="2.5"/>' +
        '<rect class="w-panel" x="14" y="50" width="54" height="16" rx="5"/>' +
        '<rect class="w-line w-faint" x="20" y="55" width="28" height="5" rx="2.5"/>' +
        '<rect class="w-panel" x="14" y="70" width="54" height="16" rx="5"/>' +
        '<rect class="w-line w-faint" x="20" y="75" width="38" height="5" rx="2.5"/>' +
        '<rect class="w-chip-soft" x="14" y="98" width="54" height="16" rx="5"/>' +
        '<rect class="w-chip" x="22" y="103" width="38" height="6" rx="3"/>' +
        '<rect class="w-panel" x="84" y="8" width="148" height="34" rx="8"/>' +
        '<rect class="w-line w-strong" x="96" y="20" width="60" height="8" rx="4"/>' +
        '<circle class="w-avatar" cx="196" cy="24" r="7"/>' +
        '<circle class="w-avatar" cx="184" cy="24" r="7"/>' +
        '<rect class="w-chip" x="204" y="19" width="22" height="10" rx="5"/>' +
        '<rect class="w-panel" x="84" y="50" width="70" height="34" rx="8"/>' +
        '<rect class="w-line w-faint" x="94" y="60" width="44" height="6" rx="3"/>' +
        '<rect class="w-line w-faint" x="94" y="70" width="30" height="6" rx="3"/>' +
        '<rect class="w-panel" x="162" y="50" width="70" height="34" rx="8"/>' +
        '<rect class="w-line w-faint" x="172" y="60" width="44" height="6" rx="3"/>' +
        '<rect class="w-line w-faint" x="172" y="70" width="30" height="6" rx="3"/>' +
        '<rect class="w-panel" x="84" y="90" width="148" height="34" rx="8"/>' +
        '<rect class="w-line w-faint" x="94" y="104" width="110" height="6" rx="3"/>' +
        '</svg>'
    },
    {
      id: 'blank',
      title: '空白',
      desc: '适合想从零开始的人：不预建任何工作区，首次进入后自行创建。',
      points: '无默认工作区 · 可自行创建工作区与邀请成员',
      svg: '<svg viewBox="0 0 240 132" role="img" aria-label="空白模式界面示意">' +
        '<rect class="w-bg" x="0" y="0" width="240" height="132" rx="10"/>' +
        '<rect class="w-side" x="8" y="8" width="58" height="116" rx="8"/>' +
        '<rect class="w-line w-strong" x="16" y="18" width="38" height="7" rx="3.5"/>' +
        '<rect class="w-line w-faint" x="16" y="34" width="28" height="6" rx="3"/>' +
        '<rect class="w-dash" x="80" y="16" width="152" height="100" rx="10"/>' +
        '<circle class="w-plus" cx="156" cy="48" r="14"/>' +
        '<rect class="w-plus-mark" x="154" y="40" width="4" height="16" rx="2"/>' +
        '<rect class="w-plus-mark" x="148" y="46" width="16" height="4" rx="2"/>' +
        '<rect class="w-line w-strong" x="112" y="72" width="88" height="8" rx="4"/>' +
        '<rect class="w-chip" x="126" y="90" width="60" height="14" rx="7"/>' +
        '</svg>'
    }
  ];

  function profileLabel(id) {
    if (id === 'personal') return '个人';
    if (id === 'team') return '团队';
    if (id === 'blank') return '空白';
    return id || '未知';
  }

  function sectionMode() {
    var profile = state.profile;
    if (!profile) return loadingCard('正在读取使用模式…', 'form');
    var current = profile.installProfile || 'personal';
    var chosen = state.profileChoice || current;
    var wrap = h('div', null);
    var head = h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '使用模式（安装档位）' }),
      h('p', { class: 'card-desc', text: '安装时默认使用「个人」模式；进入后台后可按需切换。切换只改变可用功能与工作区策略，不会删除或迁移已有数据。' }),
      h('dl', { class: 'rows' },
        kvRow('当前模式', profileLabel(current) + (profile.workspaceMode === 'single' ? '（单工作区）' : '（多工作区）')),
        kvRow('默认工作区', profile.defaultWorkspaceId || '尚未创建')
      )
    );
    if (profile.legacySeedPresent) {
      head.appendChild(h('p', { class: 'help', text: '既有实例保留 legacy_seed 合成种子区；真实数据请使用普通工作区。' }));
    }
    wrap.appendChild(head);

    var grid = h('div', { class: 'profile-grid', role: 'radiogroup', 'aria-label': '使用模式' });
    PROFILE_OPTIONS.forEach(function (opt) {
      var radio = h('input', {
        class: 'profile-radio', type: 'radio', id: 'console-profile-' + opt.id,
        name: 'consoleProfile', value: opt.id
      });
      radio.checked = chosen === opt.id;
      radio.addEventListener('change', function () {
        if (radio.checked) { state.profileChoice = opt.id; render(); }
      });
      var badge = h('span', { class: 'profile-badge', text: '当前模式' });
      badge.hidden = opt.id !== current;
      var preview = h('span', { class: 'profile-preview', 'aria-hidden': 'true' });
      preview.innerHTML = opt.svg;
      grid.appendChild(h('label', {
        class: 'profile-option' + (opt.id === current ? ' is-current' : ''),
        for: 'console-profile-' + opt.id
      },
        radio,
        preview,
        h('span', { class: 'profile-option-head' }, h('strong', { text: opt.title }), badge),
        h('span', { class: 'profile-option-desc', text: opt.desc }),
        h('span', { class: 'profile-option-points', text: opt.points })
      ));
    });

    var saveBtn = h('button', { class: 'btn primary', type: 'submit', text: '保存使用模式' });
    saveBtn.disabled = !chosen || chosen === current;
    var form = h('form', { class: 'card', onsubmit: function (event) {
      event.preventDefault();
      if (!chosen || chosen === current) return;
      saveProfile(chosen);
    } },
      h('h2', { class: 'card-title', text: '选择使用模式' }),
      h('p', { class: 'card-desc', text: '每张卡片上方是界面示意：选好后再保存生效。多工作区切回「个人」前需先把活动工作区处理到 1 个以内。' }),
      grid,
      h('div', { class: 'card-foot' },
        h('span', { class: 'saved-note', text: '修改后点击保存生效' }),
        h('span', { class: 'spacer' }),
        saveBtn
      )
    );
    wrap.appendChild(form);
    return wrap;
  }

  async function saveProfile(value) {
    try {
      state.profile = await api('PUT', '/api/platform/admin/instance/profile', { installProfile: value });
      state.profileChoice = state.profile.installProfile || value;
      toast('已切换为「' + profileLabel(state.profile.installProfile) + '」模式（不删除数据）', 'success');
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function sectionSmtp() {
    var data = state.smtp;
    if (!data) return loadingCard('正在读取邮件设置…', 'form');
    var c = data.config || {};
    var configured = !!data.configured;
    var note = h('span', { class: 'saved-note', text: configured ? '配置已保存' : '尚未保存配置' });
    function markDirty() { note.textContent = '有未保存的更改'; note.className = 'saved-note is-dirty'; }

    var hostInput = h('input', { class: 'input', id: 'smtp-host', type: 'text', placeholder: 'smtp.example.com', autocomplete: 'off', spellcheck: 'false' });
    hostInput.value = c.host || '';
    var portInput = h('input', { class: 'input', id: 'smtp-port', type: 'number', min: '1', max: '65535', placeholder: '587' });
    portInput.value = c.port || 587;
    var securitySelect = h('select', { class: 'select', id: 'smtp-security' },
      h('option', { value: 'starttls', text: 'STARTTLS（常用端口 587）' }),
      h('option', { value: 'tls', text: 'SSL/TLS（常用端口 465）' }),
      h('option', { value: 'none', text: '不加密（仅本机 / 内网中继）' })
    );
    securitySelect.value = c.security || 'starttls';
    var userInput = h('input', { class: 'input', id: 'smtp-username', type: 'text', placeholder: '通常为完整邮箱地址', autocomplete: 'off', spellcheck: 'false' });
    userInput.value = c.username || '';
    var passInput = h('input', {
      class: 'input', id: 'smtp-password', type: 'password', autocomplete: 'new-password',
      placeholder: c.passwordSet ? '已保存，留空保持不变' : '未设置'
    });
    var clearInput = h('input', { type: 'checkbox', id: 'smtp-clear-password' });
    clearInput.disabled = !c.passwordSet;
    var fromAddrInput = h('input', { class: 'input', id: 'smtp-from-address', type: 'email', placeholder: 'noreply@example.com', autocomplete: 'off', spellcheck: 'false' });
    fromAddrInput.value = c.fromAddress || '';
    var fromNameInput = h('input', { class: 'input', id: 'smtp-from-name', type: 'text', placeholder: '站点通知', autocomplete: 'off' });
    fromNameInput.value = c.fromName || '';
    var notifyAddrInput = h('input', { class: 'input', id: 'smtp-notify-address', type: 'email', placeholder: 'alerts@example.com', autocomplete: 'off', spellcheck: 'false' });
    notifyAddrInput.value = c.notifyAddress || '';

    [hostInput, portInput, securitySelect, userInput, passInput, fromAddrInput, fromNameInput, notifyAddrInput].forEach(function (el) {
      el.addEventListener('input', markDirty);
      el.addEventListener('change', markDirty);
    });
    clearInput.addEventListener('change', markDirty);

    var form = h('form', { class: 'card', onsubmit: function (event) {
      event.preventDefault();
      saveSmtp({
        host: hostInput.value.trim(),
        port: parseInt(portInput.value, 10) || 0,
        security: securitySelect.value,
        username: userInput.value.trim(),
        password: clearInput.checked ? '' : passInput.value,
        clearPassword: clearInput.checked,
        fromAddress: fromAddrInput.value.trim(),
        fromName: fromNameInput.value.trim(),
        notifyAddress: notifyAddrInput.value.trim()
      });
    } },
      h('h2', { class: 'card-title', text: 'SMTP 发件服务' }),
      h('p', { class: 'card-desc', text: '用于发送测试邮件与系统通知（如定时备份失败提醒）。密码只保存在站点数据目录且不会回显。' }),
      h('div', { class: 'field-grid' },
        h('div', { class: 'field' },
          h('label', { for: 'smtp-host', text: 'SMTP 服务器' }),
          hostInput,
          h('span', { class: 'help', text: '例如 smtp.example.com 或 smtp.qq.com' })
        ),
        h('div', { class: 'field' },
          h('label', { for: 'smtp-port', text: '端口' }),
          portInput,
          h('span', { class: 'help', text: '1–65535' })
        )
      ),
      h('div', { class: 'field' },
        h('label', { for: 'smtp-security', text: '加密方式' }),
        securitySelect,
        h('span', { class: 'help', text: '优先选择 STARTTLS 或 SSL/TLS；不加密仅适用于本机或可信内网中继。' })
      ),
      h('div', { class: 'field-grid' },
        h('div', { class: 'field' },
          h('label', { for: 'smtp-username', text: '用户名' }),
          userInput,
          h('span', { class: 'help', text: '可留空（无认证中继）；多数服务商需填写邮箱地址或账号。' })
        ),
        h('div', { class: 'field' },
          h('label', { for: 'smtp-password', text: '密码 / 授权码' }),
          passInput,
          h('span', { class: 'help', text: c.passwordSet ? '已保存密码；留空保存会保持不变。' : '结合用户名一起填写。' }),
          h('label', { class: 'check', for: 'smtp-clear-password' }, clearInput, h('span', { text: '清除已保存的密码' }))
        )
      ),
      h('div', { class: 'field-grid' },
        h('div', { class: 'field' },
          h('label', { for: 'smtp-from-address', text: '发件人地址' }),
          fromAddrInput,
          h('span', { class: 'help', text: '需与 SMTP 服务商允许的发件域一致。' })
        ),
        h('div', { class: 'field' },
          h('label', { for: 'smtp-from-name', text: '发件人名称（可选）' }),
          fromNameInput,
          h('span', { class: 'help', text: '显示在收件人邮件列表里，留空只显示地址。' })
        )
      ),
      h('div', { class: 'field' },
        h('label', { for: 'smtp-notify-address', text: '通知接收邮箱（可选）' }),
        notifyAddrInput,
        h('span', { class: 'help', text: '定时备份失败等系统通知会发到这里；留空则只保存发件服务、不发送系统通知。' })
      ),
      h('div', { class: 'card-foot' },
        note,
        h('span', { class: 'spacer' }),
        h('button', { class: 'btn primary', type: 'submit', text: '保存邮件设置' })
      )
    );

    var testTo = h('input', { class: 'input', id: 'smtp-test-to', type: 'email', placeholder: 'you@example.com', autocomplete: 'off', spellcheck: 'false' });
    var testNote = h('span', { class: 'saved-note', text: configured ? '使用已保存的配置发送' : '请先保存配置' });
    var testBtn = h('button', { class: 'btn', type: 'submit', text: '发送测试邮件' });
    testBtn.disabled = !configured;
    var testForm = h('form', { class: 'card', onsubmit: async function (event) {
      event.preventDefault();
      var to = testTo.value.trim();
      if (!to) { toast('请填写收件人邮箱', 'error'); return; }
      var oldLabel = testBtn.textContent;
      testBtn.disabled = true;
      testBtn.textContent = '正在发送…';
      testNote.className = 'saved-note';
      testNote.textContent = '正在连接 SMTP 服务器…';
      try {
        var res = await api('POST', '/api/console/smtp/test', { to: to });
        testNote.textContent = '已发送至 ' + (res && res.to ? res.to : to) + '（Message-ID ' + (res && res.messageId ? res.messageId : '—') + '）';
        toast('测试邮件已发送', 'success');
      } catch (err) {
        testNote.textContent = (err && err.message) || '发送失败';
        toast((err && err.message) || '发送失败', 'error');
      } finally {
        testBtn.textContent = oldLabel;
        testBtn.disabled = !(state.smtp && state.smtp.configured);
      }
    } },
      h('h2', { class: 'card-title', text: '发送测试邮件' }),
      h('p', { class: 'card-desc', text: '保存配置后向指定邮箱发送一封纯文本测试邮件，用于确认服务器、加密与认证是否可用。' }),
      h('div', { class: 'field' },
        h('label', { for: 'smtp-test-to', text: '收件人邮箱' }),
        testTo,
        h('span', { class: 'help', text: '测试邮件主题会带上当前站点名称，不会包含密码。' })
      ),
      h('div', { class: 'card-foot' },
        testNote,
        h('span', { class: 'spacer' }),
        testBtn
      )
    );
    return h('div', null, form, testForm, notificationsCard(data.notifications || []));
  }

  function notificationsCard(list) {
    var card = h('div', { class: 'card' },
      h('h2', { class: 'card-title', text: '最近通知' }),
      h('p', { class: 'card-desc', text: '系统通知最近的发送记录（最多 10 条）；仅发往通知接收邮箱，不包含口令等敏感内容。' })
    );
    if (!list.length) {
      card.appendChild(h('p', { class: 'help', text: '暂无通知记录。定时备份失败时会尝试发信并记录在这里。' }));
      return card;
    }
    var labels = { sent: '已发送', skipped: '已跳过', failed: '发送失败' };
    var wrap = h('div', { class: 'item-list' });
    list.forEach(function (n) {
      var status = n && n.status ? n.status : '';
      var badge = h('span', {
        class: 'badge ' + (status === 'sent' ? 'ok' : (status === 'failed' ? 'warn' : 'muted')),
        text: labels[status] || status || '未知'
      });
      var meta = [formatTimestamp(n && n.atMs)];
      if (n && n.recipient) meta.push(n.recipient);
      if (n && n.reason) meta.push(n.reason);
      var body = h('div', { class: 'item-body' },
        h('div', { class: 'item-title-row' }, h('h3', { class: 'item-title', text: (n && (n.subject || n.kind)) || '通知' }), badge),
        h('div', { class: 'item-meta', text: meta.join(' · ') })
      );
      if (n && n.detail) body.appendChild(h('p', { class: 'item-desc', text: n.detail }));
      wrap.appendChild(h('div', { class: 'item' }, body));
    });
    card.appendChild(wrap);
    return card;
  }

  async function saveSmtp(payload) {
    try {
      state.smtp = await api('POST', '/api/console/smtp', payload);
      toast('邮件设置已保存', 'success');
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function sectionMaintenance() {
    var s = state.settings;
    if (!s) return loadingCard('正在读取站点设置…', 'form');
    var m = s.maintenance || {};
    var o = state.overview || {};
    var canEdit = !!(o.account && o.account.instanceAdmin);
    var enabledInput = h('input', { type: 'checkbox', id: 'maintenance-enabled' });
    enabledInput.checked = !!m.enabled;
    if (!canEdit) enabledInput.disabled = true;
    var msgInput = h('input', {
      class: 'input', id: 'maintenance-message', type: 'text',
      maxlength: m.maxLength || 200, placeholder: m.defaultMessage || ''
    });
    msgInput.value = m.message || '';
    if (!canEdit) msgInput.disabled = true;
    var note = h('span', { class: 'saved-note', text: '当前设置已保存' });
    function markDirty() { note.textContent = '有未保存的更改'; note.className = 'saved-note is-dirty'; }
    enabledInput.addEventListener('change', markDirty);
    msgInput.addEventListener('input', markDirty);
    var badge = h('span', { class: 'badge ' + (m.enabled ? 'warn' : 'muted'), text: m.enabled ? '已开启' : '已关闭' });
    var form = h('form', { class: 'card', onsubmit: function (event) { event.preventDefault(); saveMaintenance(enabledInput.checked, msgInput.value); } });
    form.appendChild(h('h2', { class: 'card-title', text: '维护模式' }));
    form.appendChild(h('p', { class: 'card-desc', text: '开启后，非实例管理员访问站点页面会看到维护提示，调用接口返回 503；实例管理员不受影响，可随时进入控制台关闭。' }));
    form.appendChild(h('dl', { class: 'rows' },
      h('div', { class: 'row' }, h('dt', { text: '当前状态' }), h('dd', null, badge))
    ));
    if (!canEdit) {
      form.appendChild(h('p', { class: 'help', text: '仅实例管理员可修改维护模式，当前账号只读。' }));
    }
    form.appendChild(h('div', { class: 'field' },
      h('label', { class: 'check', for: 'maintenance-enabled' }, enabledInput, h('span', { text: '开启维护模式' })),
      h('span', { class: 'help', text: '开启期间正常用户无法使用工作区；建议先公告维护时间。' })
    ));
    form.appendChild(h('div', { class: 'field' },
      h('label', { for: 'maintenance-message', text: '维护提示文案' }),
      msgInput,
      h('span', { class: 'help', text: '最多 ' + (m.maxLength || 200) + ' 个字符；留空使用默认文案（' + (m.defaultMessage || '') + '）。' })
    ));
    var foot = h('div', { class: 'card-foot' }, note, h('span', { class: 'spacer' }));
    if (canEdit) foot.appendChild(h('button', { class: 'btn primary', type: 'submit', text: '保存设置' }));
    form.appendChild(foot);
    return form;
  }

  async function saveMaintenance(enabled, message) {
    try {
      state.settings = await api('POST', '/api/console/maintenance', { enabled: !!enabled, message: message || '' });
      toast(state.settings.maintenance && state.settings.maintenance.enabled ? '维护模式已开启' : '维护设置已保存', 'success');
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function formatTimestamp(ms) {
    if (typeof ms !== 'number' || ms <= 0) return '—';
    try { return new Date(ms).toLocaleString(); } catch (_) { return String(ms); }
  }

  function formatBytes(n) {
    if (typeof n !== 'number' || n < 0) return '—';
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + ' MB';
    return (n / 1024 / 1024 / 1024).toFixed(2) + ' GB';
  }

  async function createBackup(password, input, button) {
    if (!password || password.length < 8) {
      toast('备份口令至少 8 个字符', 'error');
      return;
    }
    if (button) { button.disabled = true; button.textContent = '正在备份…'; }
    try {
      await api('POST', '/api/console/backups', { password: password });
      if (input) input.value = '';
      toast('备份已创建', 'success');
      await loadBackup().catch(function () {});
      render();
    } catch (err) {
      toast(err.message, 'error');
      if (button) { button.disabled = false; button.textContent = '立即备份'; }
    }
  }

  function fallbackCopyText(text) {
    try {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.className = 'copy-fallback';
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand && document.execCommand('copy');
      document.body.removeChild(ta);
      return !!ok;
    } catch (_) {
      return false;
    }
  }

  function copyText(text, button) {
    function finish(ok) {
      if (ok) {
        toast('已复制到剪贴板', 'success');
        if (button) {
          var old = button.textContent;
          button.textContent = '已复制';
          setTimeout(function () { button.textContent = old; }, 1400);
        }
      } else {
        toast('复制失败，请手动选择文本复制', 'error');
      }
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        function () { finish(true); },
        function () { finish(fallbackCopyText(text)); }
      );
      return;
    }
    finish(fallbackCopyText(text));
  }

  function snippetBlock(title, text) {
    var button = h('button', {
      class: 'btn btn-sm', type: 'button', text: '复制',
      onclick: function () { copyText(text, button); }
    });
    return h('div', { class: 'code-block' },
      h('div', { class: 'code-head' }, h('span', { text: title }), button),
      h('pre', { class: 'code-text', text: text })
    );
  }

  async function saveSchedule(enabled, intervalHours, retention, button) {
    if (button) button.disabled = true;
    try {
      state.backupSchedule = await api('POST', '/api/console/backup-schedule', {
        enabled: !!enabled,
        intervalHours: intervalHours,
        retention: retention
      });
      toast('定时备份计划已保存', 'success');
      render();
    } catch (err) {
      toast(err.message, 'error');
      if (button) button.disabled = false;
    }
  }

  function scheduleCard() {
    var data = state.backupSchedule;
    var card = h('section', { class: 'card' });
    card.appendChild(h('h2', { class: 'card-title', text: '定时备份' }));
    card.appendChild(h('p', {
      class: 'card-desc',
      text: '配置备份计划并由系统定时器调用 hivepost-server-ops backup-scheduled：创建备份 → 校验 → 写入备份状态 → 只清理超出保留份数的 scheduled-* 备份。控制台只保存计划声明，不保存口令、也不会直接改动系统服务。'
    }));
    if (!data) {
      card.appendChild(skeletonInline('正在读取定时备份计划…'));
      return card;
    }
    var s = data.schedule || {};
    var limits = data.limits || {};
    var plan = data.plan || {};
    var status = data.status || {};
    var deploy = data.deploy || {};
    var enabled = !!s.enabled;
    var rows = [
      h('div', { class: 'row' },
        h('dt', { text: '计划状态' }),
        h('dd', null, h('span', { class: 'badge ' + (enabled ? 'ok' : 'muted'), text: enabled ? '已启用' : '已停用' }))),
      kvRow('执行间隔', (s.intervalHours || limits.defaultIntervalHours || 24) + ' 小时'),
      kvRow('保留份数', (s.retention || limits.defaultRetention || 7) + ' 份'),
      kvRow('下次预计', enabled ? (plan.nextDueAtMs ? formatTimestamp(plan.nextDueAtMs) + (plan.overdue ? '（已逾期）' : '') : '等待首次执行') : '—'),
      h('div', { class: 'row' },
        h('dt', { text: '最近尝试' }),
        h('dd', null,
          status.configured
            ? h('span', null, h('span', { text: formatTimestamp(status.lastAttemptAtMs) }), ' ',
                h('span', { class: 'badge ' + (status.lastAttemptOk === true ? 'ok' : 'warn'), text: status.lastAttemptOk === true ? '成功' : '失败' }))
            : h('span', { class: 'badge muted', text: '尚无执行记录' }))),
      kvRow('最近成功', formatTimestamp(status.lastSuccessAtMs)),
      kvRow('最近失败', status.lastFailureAtMs ? formatTimestamp(status.lastFailureAtMs) + (status.lastFailureCode ? '（' + status.lastFailureCode + '）' : '') : '—'),
      kvRow('备份 ID', status.backupId || '—'),
      kvRow('校验', status.verified === true ? '已通过' : (status.verified === false ? '未通过' : '—')),
      kvRow('耗时', typeof status.durationMs === 'number' ? status.durationMs + ' ms' : '—')
    ];
    card.appendChild(h('dl', { class: 'rows' }, rows));
    (plan.warnings || []).forEach(function (text) {
      card.appendChild(h('p', { class: 'schedule-warning', text: text }));
    });

    var enabledInput = h('input', { type: 'checkbox', id: 'schedule-enabled' });
    enabledInput.checked = enabled;
    var intervalInput = h('input', {
      class: 'input', id: 'schedule-interval', type: 'number',
      min: limits.minIntervalHours || 1, max: limits.maxIntervalHours || 168, step: 1
    });
    intervalInput.value = String(s.intervalHours || limits.defaultIntervalHours || 24);
    var retentionInput = h('input', {
      class: 'input', id: 'schedule-retention', type: 'number',
      min: limits.minRetention || 1, max: limits.maxRetention || 30, step: 1
    });
    retentionInput.value = String(s.retention || limits.defaultRetention || 7);
    var saveBtn = h('button', { class: 'btn primary btn-sm', type: 'submit', text: '保存计划' });
    var form = h('form', {
      onsubmit: function (event) {
        event.preventDefault();
        saveSchedule(enabledInput.checked, parseInt(intervalInput.value, 10), parseInt(retentionInput.value, 10), saveBtn);
      }
    },
      h('div', { class: 'schedule-grid' },
        h('div', { class: 'field' },
          h('label', { class: 'check', for: 'schedule-enabled' }, enabledInput, h('span', { text: '启用定时备份计划' })),
          h('span', { class: 'help', text: '仅声明计划并生成部署配置；实际执行取决于系统定时任务是否安装。' })),
        h('div', { class: 'field' },
          h('label', { for: 'schedule-interval', text: '间隔（小时）' }),
          intervalInput,
          h('span', { class: 'help', text: (limits.minIntervalHours || 1) + '–' + (limits.maxIntervalHours || 168) + '；推荐 6/12/24/48/72/168。' })),
        h('div', { class: 'field' },
          h('label', { for: 'schedule-retention', text: '保留份数' }),
          retentionInput,
          h('span', { class: 'help', text: (limits.minRetention || 1) + '–' + (limits.maxRetention || 30) + ' 份 scheduled-* 备份；不影响手动备份。' }))
      ),
      h('div', { class: 'card-foot' }, h('span', { class: 'spacer' }), saveBtn)
    );
    card.appendChild(form);

    var details = h('details', { class: 'deploy-details' });
    details.appendChild(h('summary', { text: '部署到系统定时任务（一键复制配置）' }));
    if (!deploy.available) {
      details.appendChild(h('p', { class: 'card-desc', text: deploy.reason || '当前模式无法生成部署配置。' }));
    } else {
      details.appendChild(h('p', {
        class: 'card-desc',
        text: '按下方配置安装系统定时任务；口令文件路径为 ' + (deploy.passwordFile || '站点 config/backup-password') + '，请自行在服务器上创建并限制权限。'
      }));
      if (deploy.systemdService) details.appendChild(snippetBlock('systemd · /etc/systemd/system/hivepost-backup.service', deploy.systemdService));
      if (deploy.systemdTimer) details.appendChild(snippetBlock('systemd · /etc/systemd/system/hivepost-backup.timer', deploy.systemdTimer));
      if (deploy.systemdEnable) details.appendChild(snippetBlock('systemd · 启用定时器', deploy.systemdEnable));
      if (deploy.cron) details.appendChild(snippetBlock('cron（crontab -e）', deploy.cron));
      else if (deploy.cronNote) details.appendChild(h('p', { class: 'help', text: deploy.cronNote }));
      if (deploy.schtasks) details.appendChild(snippetBlock('Windows 任务计划（管理员终端）', deploy.schtasks));
      else if (deploy.schtasksNote) details.appendChild(h('p', { class: 'help', text: deploy.schtasksNote }));
      (deploy.notes || []).forEach(function (note) {
        details.appendChild(h('p', { class: 'help', text: note }));
      });
    }
    card.appendChild(details);
    return card;
  }

  async function runBackupBatchDelete() {
    if (state.batchBusy) return;
    var backups = (state.backups || []).filter(function (item) { return !!state.backupSelected[item.name]; });
    if (!backups.length) return;
    var names = backups.map(function (item) { return item.name; });
    var preRestore = names.filter(function (name) { return name.indexOf('pre-restore-') === 0; });
    var rows = names.slice(0, 8).map(function (name) { return ['备份名称', name]; });
    if (names.length > 8) rows.push(['其余', '还有 ' + (names.length - 8) + ' 个备份']);
    var confirmed = await showConfirmDialog({
      title: '批量删除备份',
      desc: '将永久删除选中的 ' + names.length + ' 个备份及其全部文件，删除后无法恢复。',
      rows: rows,
      confirmText: '删除 ' + names.length + ' 个备份',
      danger: true,
      warning: preRestore.length
        ? '选中的恢复前安全备份默认受保护，确认后还需要再次显式确认。被恢复计划引用的备份会被服务端拒绝删除。'
        : '删除后无法下载或用于恢复；被恢复计划引用的备份会被服务端拒绝删除。'
    });
    if (!confirmed) return;
    if (preRestore.length) {
      var preRows = preRestore.slice(0, 8).map(function (name) { return ['备份名称', name]; });
      if (preRestore.length > 8) preRows.push(['其余', '还有 ' + (preRestore.length - 8) + ' 个恢复前安全备份']);
      var second = await showConfirmDialog({
        title: '再次确认删除恢复前安全备份',
        desc: '选中的恢复前安全备份默认受保护，再次确认将永久删除以下 ' + preRestore.length + ' 个备份。',
        rows: preRows,
        confirmText: '仍要删除',
        danger: true,
        warning: '此操作不可撤销。'
      });
      if (!second) return;
    }
    state.batchBusy = true;
    var result = await runBatchItems(backups, function (item) {
      var payload = { confirm: true };
      if (item.name.indexOf('pre-restore-') === 0) payload.confirmProtected = true;
      return api('DELETE', '/api/console/backups/' + encodeURIComponent(item.name), payload);
    }, function (item) { return item.name; });
    state.batchBusy = false;
    if (state.restoreBackupName && names.indexOf(state.restoreBackupName) !== -1) {
      state.restoreBackupName = '';
      state.restoreReport = null;
      state.restoreError = null;
    }
    state.backupSelected = {};
    try {
      await loadBackup();
    } catch (err) {
      state.backupError = (err && err.message) || String(err);
    }
    render();
    await reportBatchOutcome('删除', result, '个备份', 'Deleted', 'backups');
  }

  async function deleteBackup(name) {
    var preRestore = name.indexOf('pre-restore-') === 0;
    var confirmed = await showConfirmDialog({
      title: '删除备份',
      desc: '将永久删除备份 ' + name + ' 及其全部文件，删除后无法恢复。',
      rows: [['备份名称', name], ['备份类型', preRestore ? '恢复前安全备份' : '普通备份']],
      confirmText: '删除备份',
      danger: true,
      warning: preRestore
        ? '这是恢复前安全备份：若恢复失败将无法自动回滚。确认后还需要再次显式确认。'
        : '删除后无法下载或用于恢复；被恢复计划引用的备份会被服务端拒绝删除。'
    });
    if (!confirmed) return;
    var confirmProtected = false;
    if (preRestore) {
      var second = await showConfirmDialog({
        title: '再次确认删除恢复前安全备份',
        desc: '恢复前安全备份默认受保护。再次确认将永久删除 ' + name + '。',
        rows: [['备份名称', name]],
        confirmText: '仍要删除',
        danger: true,
        warning: '此操作不可撤销。'
      });
      if (!second) return;
      confirmProtected = true;
    }
    try {
      await api('DELETE', '/api/console/backups/' + encodeURIComponent(name), {
        confirm: true,
        confirmProtected: confirmProtected
      });
      if (state.restoreBackupName === name) {
        state.restoreBackupName = '';
        state.restoreReport = null;
        state.restoreError = null;
      }
      toast('备份已删除', 'success');
      await loadBackup().catch(function () {});
      render();
    } catch (err) {
      toast(err.message || String(err), 'error');
      await loadBackup().catch(function () {});
      render();
    }
  }

  function currentRetentionDraft() {
    if (state.retentionDraft) return state.retentionDraft;
    var policy = (state.backupRetention && state.backupRetention.policy) || {};
    state.retentionDraft = {
      enabled: !!policy.enabled,
      mode: policy.mode === 'days' ? 'days' : 'count',
      keepCount: typeof policy.keepCount === 'number' ? policy.keepCount : 7,
      keepDays: typeof policy.keepDays === 'number' ? policy.keepDays : 30
    };
    return state.retentionDraft;
  }

  function retentionRequest(draft) {
    return {
      enabled: !!draft.enabled,
      mode: draft.mode === 'days' ? 'days' : 'count',
      keepCount: parseInt(draft.keepCount, 10) || 0,
      keepDays: parseInt(draft.keepDays, 10) || 0
    };
  }

  function retentionProtectedLabel(reason) {
    if (reason === 'restore-plan') return '恢复计划引用';
    if (reason === 'pre-restore') return '恢复前安全备份';
    if (reason === 'scheduled') return '定时备份';
    return reason || '受保护';
  }

  async function saveRetention(button) {
    var draft = currentRetentionDraft();
    if (button) button.disabled = true;
    try {
      state.backupRetention = await api('POST', '/api/console/backup-retention', retentionRequest(draft));
      state.retentionPreview = state.backupRetention && state.backupRetention.plan ? state.backupRetention.plan : null;
      state.retentionPreviewError = '';
      toast('保留策略已保存', 'success');
      render();
    } catch (err) {
      toast(err.message || String(err), 'error');
      if (button) button.disabled = false;
    }
  }

  async function previewRetention(button) {
    var draft = currentRetentionDraft();
    if (button) button.disabled = true;
    try {
      var res = await api('POST', '/api/console/backup-retention/preview', retentionRequest(draft));
      state.retentionPreview = (res && res.plan) || null;
      state.retentionPreviewError = '';
      toast('已生成清理预览（只读）', 'success');
      render();
    } catch (err) {
      state.retentionPreviewError = err.message || String(err);
      toast(state.retentionPreviewError, 'error');
      if (button) button.disabled = false;
      render();
    }
  }

  async function runRetentionCleanup() {
    var plan = state.retentionPreview || (state.backupRetention && state.backupRetention.plan);
    var candidates = (plan && plan.candidates) || [];
    if (!candidates.length) {
      toast('没有命中保留策略的备份', 'error');
      return;
    }
    var rows = candidates.slice(0, 20).map(function (item) {
      return ['将删除', item.name + ' · ' + formatTimestamp(item.createdAtMs) + ' · ' + formatBytes(item.sizeBytes)];
    });
    if (candidates.length > 20) rows.push(['其余', '还有 ' + (candidates.length - 20) + ' 个备份']);
    var confirmed = await showConfirmDialog({
      title: '确认执行保留策略清理',
      desc: '将按已保存的保留策略永久删除以下普通备份，删除后无法恢复。',
      rows: rows,
      confirmText: '确认清理',
      danger: true,
      warning: '受保护的备份（.restore-plan.json 引用、pre-restore-*、scheduled-*）不会删除；升级回滚点不受影响。'
    });
    if (!confirmed) return;
    try {
      var res = await api('POST', '/api/console/backup-retention/cleanup', { confirm: true });
      var removed = (res && res.cleanup && res.cleanup.removed) || [];
      toast('保留策略清理完成：已删除 ' + removed.length + ' 个备份', 'success');
      state.retentionPreview = (res && res.plan) || null;
      await loadBackup().catch(function () {});
      render();
    } catch (err) {
      toast(err.message || String(err), 'error');
      render();
    }
  }

  function retentionCard() {
    var card = h('section', { class: 'card' });
    card.appendChild(h('h2', { class: 'card-title', text: '备份保留策略' }));
    card.appendChild(h('p', {
      class: 'card-desc',
      text: '为手动、上传与手动命名的普通备份设置自动保留规则（保留最近 N 份或最近 N 天；关闭或设为 0 表示不自动清理）。预览只读，执行清理前会再次确认；受保护的备份永不被清理。'
    }));
    var data = state.backupRetention;
    if (!data) {
      card.appendChild(skeletonInline('正在读取保留策略…'));
      return card;
    }
    var limits = data.limits || {};
    var draft = currentRetentionDraft();
    var previewPlan = state.retentionPreview || data.plan || null;
    var enabledInput = h('input', { type: 'checkbox', id: 'retention-enabled' });
    enabledInput.checked = !!draft.enabled;
    enabledInput.addEventListener('change', function () {
      draft.enabled = enabledInput.checked;
    });
    var modeSelect = h('select', { class: 'select', id: 'retention-mode' });
    [
      ['count', '保留最近份数'],
      ['days', '保留最近天数']
    ].forEach(function (entry) {
      var opt = h('option', { value: entry[0], text: entry[1] });
      if (draft.mode === entry[0]) opt.selected = true;
      modeSelect.appendChild(opt);
    });
    modeSelect.addEventListener('change', function () {
      draft.mode = modeSelect.value === 'days' ? 'days' : 'count';
    });
    var countInput = h('input', {
      class: 'input', id: 'retention-keep-count', type: 'number',
      min: 0, max: limits.maxKeepCount || 100, step: 1
    });
    countInput.value = String(typeof draft.keepCount === 'number' ? draft.keepCount : 7);
    countInput.addEventListener('input', function () {
      draft.keepCount = parseInt(countInput.value, 10) || 0;
    });
    var daysInput = h('input', {
      class: 'input', id: 'retention-keep-days', type: 'number',
      min: 0, max: limits.maxKeepDays || 3650, step: 1
    });
    daysInput.value = String(typeof draft.keepDays === 'number' ? draft.keepDays : 30);
    daysInput.addEventListener('input', function () {
      draft.keepDays = parseInt(daysInput.value, 10) || 0;
    });
    var saveBtn = h('button', {
      class: 'btn primary btn-sm', type: 'button', text: '保存保留策略',
      onclick: function () { saveRetention(saveBtn); }
    });
    var previewBtn = h('button', {
      class: 'btn btn-sm', type: 'button', text: '预览将清理的备份',
      onclick: function () { previewRetention(previewBtn); }
    });
    card.appendChild(h('div', { class: 'schedule-grid' },
      h('div', { class: 'field' },
        h('label', { class: 'check', for: 'retention-enabled' }, enabledInput, h('span', { text: '启用保留策略' })),
        h('span', { class: 'help', text: '关闭或把对应上限设为 0 时不自动清理；保存策略不会删除任何备份。' })),
      h('div', { class: 'field' },
        h('label', { for: 'retention-mode', text: '保留规则' }),
        modeSelect,
        h('span', { class: 'help', text: '只作用于手动/上传/手动命名的普通备份；scheduled-* 由上方定时备份的保留份数管理。' })),
      h('div', { class: 'field' },
        h('label', { for: 'retention-keep-count', text: '保留最近份数' }),
        countInput,
        h('span', { class: 'help', text: '0–' + (limits.maxKeepCount || 100) + ' 份；0 表示不自动清理。' })),
      h('div', { class: 'field' },
        h('label', { for: 'retention-keep-days', text: '保留最近天数' }),
        daysInput,
        h('span', { class: 'help', text: '0–' + (limits.maxKeepDays || 3650) + ' 天；0 表示不自动清理。' }))
    ));
    card.appendChild(h('div', { class: 'card-foot' },
      previewBtn,
      h('span', { class: 'spacer' }),
      saveBtn
    ));
    if (state.retentionPreviewError) {
      card.appendChild(h('p', { class: 'schedule-warning', text: state.retentionPreviewError }));
    }
    if (previewPlan) {
      var candidates = previewPlan.candidates || [];
      var protectedList = previewPlan.protected || [];
      var box = h('div', { class: 'retention-preview' });
      box.appendChild(h('dl', { class: 'rows' },
        kvRow('策略状态', previewPlan.active ? '生效中' : '未启用（不自动清理）'),
        kvRow('规则', previewPlan.mode === 'days'
          ? '保留最近 ' + previewPlan.limit + ' 天'
          : '保留最近 ' + previewPlan.limit + ' 份'),
        kvRow('将清理', candidates.length + ' 个备份 · ' + formatBytes(previewPlan.candidateBytes || 0)),
        kvRow('受保护（不清理）', protectedList.length + ' 个')
      ));
      if (candidates.length) {
        var list = h('dl', { class: 'rows' });
        candidates.forEach(function (item) {
          list.appendChild(h('div', { class: 'row' },
            h('dt', { text: item.name }),
            h('dd', null,
              h('span', { text: formatTimestamp(item.createdAtMs) }), ' ',
              h('span', { class: 'badge muted', text: formatBytes(item.sizeBytes) + ' · ' + item.files + ' 文件' }))));
        });
        box.appendChild(list);
      } else {
        box.appendChild(h('div', { class: 'empty', text: '按当前策略没有需要清理的备份' }));
      }
      if (protectedList.length) {
        box.appendChild(h('p', {
          class: 'help',
          text: '受保护：' + protectedList.map(function (item) {
            return item.name + '（' + retentionProtectedLabel(item.reason) + '）';
          }).join('、')
        }));
      }
      box.appendChild(h('p', {
        class: 'help',
        text: '预览只读：不会删除任何文件；执行清理只删除上方列出的普通备份，恢复计划引用、pre-restore-*、scheduled-* 与升级回滚点均不受影响。'
      }));
      var cleanupBtn = h('button', {
        class: 'btn btn-sm danger', type: 'button', text: '确认执行清理',
        disabled: !previewPlan.active || !candidates.length,
        onclick: function () { runRetentionCleanup(); }
      });
      box.appendChild(h('div', { class: 'card-foot' }, h('span', { class: 'spacer' }), cleanupBtn));
      card.appendChild(box);
    }
    return card;
  }

  function sectionBackup() {
    if (!state.overview) return loadingCard('正在读取备份状态…', 'cards');
    var o = state.overview || {};
    var canView = !!(o.account && o.account.instanceAdmin);
    var wrap = h('div', null);
    if (!canView) {
      var denied = h('section', { class: 'card' });
      denied.appendChild(h('h2', { class: 'card-title', text: '备份' }));
      denied.appendChild(h('p', { class: 'card-desc', text: '仅实例管理员可查看与创建备份。' }));
      wrap.appendChild(denied);
      return wrap;
    }
    if (state.backupError) {
      var errCard = h('section', { class: 'card' });
      errCard.appendChild(h('h2', { class: 'card-title', text: '备份' }));
      errCard.appendChild(h('p', { class: 'card-desc', text: '读取备份状态失败：' + state.backupError }));
      wrap.appendChild(errCard);
      return wrap;
    }
    if (!state.backup) return loadingCard('正在读取备份状态…', 'cards');
    wrap.appendChild(scheduleCard());

    var filesCard = h('section', { class: 'card' });
    filesCard.appendChild(h('h2', { class: 'card-title', text: '手动备份与下载' }));
    filesCard.appendChild(h('p', { class: 'card-desc', text: '立即创建一份加密整站备份到 backups/，或下载已有备份（zip）。恢复请使用 hivepost-server-ops 离线工具。' }));
    var passInput = h('input', {
      class: 'input', id: 'backup-password', type: 'password', maxlength: 256,
      autocomplete: 'new-password', placeholder: '备份口令（至少 8 个字符）'
    });
    var submitBtn = h('button', { class: 'btn primary btn-sm', type: 'submit', text: '立即备份' });
    var form = h('form', {
      onsubmit: function (event) {
        event.preventDefault();
        createBackup(passInput.value, passInput, submitBtn);
      }
    },
      h('div', { class: 'field' },
        h('label', { for: 'backup-password', text: '备份口令' }),
        passInput,
        h('span', { class: 'help', text: '口令用于加密封印备份，须与工作区保险柜口令一致（未初始化保险柜前无法备份）；仅本次使用、不保存不写日志，忘记无法恢复。' })
      ),
      h('div', { class: 'card-foot' }, h('span', { class: 'spacer' }), submitBtn)
    );
    filesCard.appendChild(form);

    var backups = state.backups || [];
    var validBackupNames = {};
    backups.forEach(function (item) { validBackupNames[item.name] = true; });
    state.backupSelected = batchSelectionPrune(state.backupSelected, validBackupNames);
    var backupChecks = {};
    var backupBatchBar = createBatchBar({
      label: '批量操作备份',
      selectAllLabel: '全选当前列表',
      actions: [{ label: '批量删除', danger: true, run: runBackupBatchDelete }],
      onToggleAll: function (checked) {
        backups.forEach(function (item) {
          if (checked) state.backupSelected[item.name] = true;
          else delete state.backupSelected[item.name];
        });
        syncBackupBatch();
      }
    });
    function syncBackupBatch() {
      var count = batchSelectionIds(state.backupSelected).length;
      backupBatchBar.update(count, backups.length, state.batchBusy);
      Object.keys(backupChecks).forEach(function (name) { backupChecks[name].checked = !!state.backupSelected[name]; });
    }
    if (!backups.length) {
      filesCard.appendChild(h('div', { class: 'empty', text: 'backups/ 里还没有备份' }));
    } else {
      filesCard.appendChild(backupBatchBar.el);
      var list = h('dl', { class: 'rows' });
      backups.forEach(function (item) {
        var href = '/api/console/backups/' + encodeURIComponent(item.name) + '/download';
        var link = h('a', { class: 'btn btn-sm', href: href, download: item.name + '.zip' }, '下载');
        var removeBtn = h('button', {
          class: 'btn btn-sm danger', type: 'button', text: '删除',
          onclick: function () { deleteBackup(item.name); }
        });
        var backupCheck = h('input', {
          class: 'batch-check', type: 'checkbox', 'aria-label': '选择备份'
        });
        backupCheck.checked = !!state.backupSelected[item.name];
        backupCheck.addEventListener('change', function () {
          if (backupCheck.checked) state.backupSelected[item.name] = true;
          else delete state.backupSelected[item.name];
          syncBackupBatch();
        });
        backupChecks[item.name] = backupCheck;
        var tags = [];
        if (item.name.indexOf('pre-restore-') === 0) {
          tags.push(h('span', { class: 'badge warn', text: '恢复前安全备份' }));
        }
        if (state.restorePlan && state.restorePlan.backupName === item.name) {
          tags.push(h('span', { class: 'badge warn', text: '恢复计划引用' }));
        }
        list.appendChild(h('div', { class: 'row' },
          h('dt', { text: item.name }),
          h('dd', null,
            h('label', { class: 'batch-inline-check' }, backupCheck),
            h('span', { text: formatTimestamp(item.createdAtMs) }), ' ',
            h('span', { class: 'badge muted', text: formatBytes(item.sizeBytes) + ' · ' + item.files + ' 文件' }), ' ',
            tags,
            tags.length ? ' ' : null,
            link, ' ',
            removeBtn
          )
        ));
      });
      filesCard.appendChild(list);
      syncBackupBatch();
    }
    wrap.appendChild(filesCard);
    wrap.appendChild(retentionCard());
    wrap.appendChild(sectionRestore());
    return wrap;
  }

  function includesLabel(inc) {
    if (!inc) return '—';
    var parts = [];
    if (inc.publisherRegistry) parts.push('发布者信任根');
    if (inc.hostPlatformKey) parts.push('平台 HSM 密钥');
    if (inc.appData) parts.push('应用数据');
    if (inc.appPackages) parts.push('应用包');
    return parts.length ? parts.join('、') : '基础（内核 + 平台数据）';
  }

  async function uploadBackupFile(file, input) {
    if (!file) return;
    state.restoreReport = null;
    state.restoreError = null;
    try {
      var res = await fetch('/api/console/backups/upload', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/zip', 'X-Hivepost-CSRF': state.csrf },
        body: file
      });
      var data = null;
      try { data = await res.json(); } catch (_) { data = null; }
      if (res.status === 401) { location.replace('/login?next=' + encodeURIComponent('/console')); throw new Error('未登录'); }
      if (!res.ok) {
        var err = new Error((data && (data.error || data.message)) || ('上传失败（' + res.status + '）'));
        if (data && data.code) err.code = data.code;
        throw err;
      }
      state.restoreBackupName = (data.backup && data.backup.name) || '';
      state.restorePassword = '';
      toast('备份已导入：' + state.restoreBackupName, 'success');
      await loadBackup().catch(function () {});
    } catch (err) {
      toast(err.message || String(err), 'error');
    }
    if (input) input.value = '';
    render();
  }

  async function verifyRestoreBackup() {
    var name = state.restoreBackupName;
    var password = state.restorePassword;
    if (!name) { toast('先选择或上传一个备份', 'error'); return; }
    if (!password || password.length < 8) { toast('备份口令至少 8 个字符', 'error'); return; }
    state.restoreReport = null;
    state.restoreError = null;
    try {
      var res = await api('POST', '/api/console/backups/' + encodeURIComponent(name) + '/verify', { password: password });
      state.restoreReport = (res && res.report) || null;
      toast('备份校验通过', 'success');
    } catch (err) {
      state.restoreError = { message: err.message || String(err), reason: err.reason || '' };
      toast(isVersionAhead(err.reason) ? '备份版本高于当前程序，请先升级程序' : err.message, 'error');
    }
    render();
  }

  async function planRestore() {
    var name = state.restoreBackupName;
    var password = state.restorePassword;
    var report = state.restoreReport;
    if (!name || !report) { toast('请先校验备份', 'error'); return; }
    var platform = report.platform || {};
    var confirmed = await showConfirmDialog({
      title: '安排恢复',
      desc: '将对备份 ' + name + ' 安排整站恢复：开启维护模式并写入恢复计划；真正覆盖数据要等停止服务后运行离线恢复命令。',
      rows: [
        ['目标备份', name],
        ['备份创建时间', formatTimestamp(report.createdAtMs)],
        ['平台 schema', 'v' + (platform.schemaVersion || '—')],
        ['备份格式', (report.format || '—') + ' · v' + (report.formatVersion || '—')]
      ],
      confirmText: '安排恢复',
      danger: true,
      warning: '恢复会以该备份覆盖当前站点的数据库与 data/（config/ themes/ plugins/ apps/ backups/ 保留）；执行前会自动创建恢复前安全备份。'
    });
    if (!confirmed) return;
    try {
      var res = await api('POST', '/api/console/restore/plan', { backupName: name, password: password, confirm: true });
      state.restorePlan = (res && res.plan) || null;
      if (res && res.maintenance && state.settings) state.settings.maintenance = res.maintenance;
      state.restorePassword = '';
      state.restoreReport = null;
      state.restoreError = null;
      toast('已安排恢复并开启维护模式', 'success');
      await loadBackup().catch(function () {});
      render();
    } catch (err) {
      state.restoreError = { message: err.message || String(err), reason: err.reason || '' };
      toast(isVersionAhead(err.reason) ? '备份版本高于当前程序，请先升级程序' : err.message, 'error');
      render();
    }
  }

  async function cancelRestorePlan() {
    var confirmed = await showConfirmDialog({
      title: '取消恢复安排',
      desc: '仅取消待执行的恢复计划；维护模式不会自动关闭，可在「维护模式」里单独关闭。',
      confirmText: '取消安排'
    });
    if (!confirmed) return;
    try {
      await api('DELETE', '/api/console/restore/plan');
      state.restorePlan = null;
      toast('已取消恢复安排', 'success');
      await loadBackup().catch(function () {});
      render();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function sectionRestore() {
    var card = h('section', { class: 'card' });
    card.appendChild(h('h2', { class: 'card-title', text: '恢复向导' }));
    card.appendChild(h('p', { class: 'card-desc', text: '选择或导入备份 → 用备份口令校验 → 安排恢复（自动开启维护模式）。真正覆盖数据在停服后用 hivepost-server-ops restore-site 离线执行，执行前会自动创建恢复前安全备份，失败自动回滚。' }));

    var plan = state.restorePlan;
    if (plan) {
      var banner = h('div', { class: 'restore-plan' });
      banner.appendChild(h('div', { class: 'restore-plan-head' },
        h('span', { class: 'badge warn', text: '已安排恢复' }),
        plan.expired ? h('span', { class: 'badge warn', text: '已过期' }) : null,
        h('strong', { text: plan.backupName })
      ));
      banner.appendChild(h('dl', { class: 'rows' },
        kvRow('备份创建时间', formatTimestamp(plan.backupCreatedAtMs)),
        kvRow('安排人', plan.requestedBy || '—'),
        kvRow('安排时间', formatTimestamp(plan.requestedAtMs)),
        kvRow('有效期至', formatTimestamp(plan.expiresAtMs)),
        kvRow('备份仍在 backups/', plan.backupExists ? '是' : '否（请重新导入或取消）')
      ));
      if (plan.expired) {
        banner.appendChild(h('p', {
          class: 'schedule-warning',
          text: '该恢复计划已超过 24 小时未执行：备份与口令可能已变化，建议取消后重新校验备份并再次安排恢复。'
        }));
      }
      var cmd = 'hivepost-server-ops restore-site "' + (plan.backupDir || ('backups/' + plan.backupName)) +
        '" --site-dir "' + (plan.siteDir || '.') + '" --password-file <口令文件>';
      banner.appendChild(h('p', { class: 'card-desc', text: '停服后在站点目录执行（口令文件内容为备份口令，仅本地临时保存）：' }));
      banner.appendChild(h('code', { class: 'restore-cmd', text: cmd }));
      banner.appendChild(h('div', { class: 'card-foot' },
        h('span', { class: 'spacer' }),
        h('button', { class: 'btn btn-sm', type: 'button', text: '取消恢复安排', onclick: cancelRestorePlan })
      ));
      card.appendChild(banner);
    }

    var backups = state.backups || [];
    var select = h('select', {
      class: 'select', id: 'restore-backup',
      onchange: function (event) {
        state.restoreBackupName = event.target.value;
        state.restoreReport = null;
        state.restoreError = null;
        render();
      }
    });
    select.appendChild(h('option', { value: '', text: backups.length ? '选择 backups/ 里的备份…' : '暂无备份' }));
    backups.forEach(function (item) {
      var opt = h('option', { value: item.name, text: item.name + ' · ' + formatTimestamp(item.createdAtMs) + ' · ' + formatBytes(item.sizeBytes) });
      if (item.name === state.restoreBackupName) opt.selected = true;
      select.appendChild(opt);
    });
    var fileInput = h('input', {
      class: 'input', id: 'restore-upload', type: 'file', accept: '.zip,application/zip',
      onchange: function (event) { uploadBackupFile(event.target.files && event.target.files[0], event.target); }
    });
    card.appendChild(h('div', { class: 'field' },
      h('label', { for: 'restore-backup', text: '1）选择备份或导入备份 zip' }),
      select,
      fileInput,
      h('span', { class: 'help', text: '可导入从其他站点下载的备份 zip（仅接受 HivePost 服务器备份，解包后上限 256 MiB / 5000 文件）。' })
    ));

    var pwInput = h('input', {
      class: 'input', id: 'restore-password', type: 'password', maxlength: 256, autocomplete: 'off',
      placeholder: '备份口令（创建该备份时的保险柜口令）',
      oninput: function (event) { state.restorePassword = event.target.value; }
    });
    pwInput.value = state.restorePassword || '';
    var verifyBtn = h('button', { class: 'btn btn-sm', type: 'button', text: '校验备份', onclick: verifyRestoreBackup });
    card.appendChild(h('div', { class: 'field' },
      h('label', { for: 'restore-password', text: '2）输入备份口令并校验' }),
      pwInput,
      h('div', { class: 'restore-actions' }, verifyBtn)
    ));

    var restoreError = state.restoreError;
    if (restoreError) {
      var ahead = isVersionAhead(restoreError.reason);
      card.appendChild(h('p', {
        class: 'schedule-warning',
        text: ahead
          ? '该备份来自更新版本的程序（' + restoreError.reason + '）：当前程序版本 v' + ((state.overview && state.overview.version) || '—') +
            ' 无法校验或恢复它。请先升级程序后再重试；不要用旧程序恢复该备份。'
          : restoreError.message
      }));
    }
    var report = state.restoreReport;
    if (report) {
      var platform = report.platform || {};
      var kernel = report.kernel || {};
      var tables = platform.tables || {};
      card.appendChild(h('div', { class: 'field' },
        h('label', { text: '3）校验结果（' + state.restoreBackupName + '）' }),
        h('dl', { class: 'rows' },
          kvRow('备份创建时间', formatTimestamp(report.createdAtMs)),
          kvRow('备份格式', (report.format || '—') + ' · v' + (report.formatVersion || '—')),
          kvRow('平台 schema', 'v' + (platform.schemaVersion || '—')),
          kvRow('内核事实数', typeof kernel.factCount === 'number' ? String(kernel.factCount) : '—'),
          kvRow('数据表', Object.keys(tables).length + ' 张'),
          kvRow('包含内容', includesLabel(platform.includes))
        )
      ));
      card.appendChild(h('div', { class: 'card-foot' },
        h('span', { class: 'spacer' }),
        h('button', { class: 'btn primary btn-sm', type: 'button', text: '安排恢复…', onclick: planRestore })
      ));
    } else if (state.restoreBackupName) {
      card.appendChild(h('p', { class: 'help', text: '选中备份并输入口令后点击「校验备份」；校验通过才会出现「安排恢复」。' }));
    }
    return card;
  }

  function openTotpDialog(alreadyEnabled) {
    var backdrop = h('div', { class: 'modal-backdrop', role: 'presentation' });
    var dialog = h('div', {
      class: 'modal modal-totp', role: 'dialog', 'aria-modal': 'true',
      'aria-label': alreadyEnabled ? '重新绑定两步验证' : '绑定两步验证'
    });
    backdrop.appendChild(dialog);
    function close() {
      document.removeEventListener('keydown', onKey);
      if (backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
    }
    function onKey(event) {
      if (event.key === 'Escape') { event.preventDefault(); close(); }
    }
    document.addEventListener('keydown', onKey);
    backdrop.addEventListener('mousedown', function (event) {
      if (event.target === backdrop) close();
    });

    function renderStep1() {
      clear(dialog);
      dialog.appendChild(h('h2', {
        class: 'modal-title',
        text: alreadyEnabled ? '重新绑定两步验证' : '绑定两步验证'
      }));
      dialog.appendChild(h('p', {
        class: 'modal-desc',
        text: alreadyEnabled
          ? '为确认本人操作，请重新输入当前登录密码，并输入当前验证器 6 位验证码或恢复码。'
          : '为确认本人操作，请重新输入当前登录密码（服务器只校验不保存，不是新密码）。'
      }));
      var pwInput = h('input', {
        class: 'input', id: 'totp-dialog-password', type: 'password',
        maxlength: 128, autocomplete: 'current-password'
      });
      var codeInput = alreadyEnabled
        ? h('input', {
            class: 'input', id: 'totp-dialog-existing-code', type: 'text',
            maxlength: 32, autocomplete: 'one-time-code', placeholder: '当前 6 位验证码或恢复码'
          })
        : null;
      var errorLine = h('p', { class: 'modal-error', role: 'alert' });
      var submitBtn = h('button', { class: 'btn primary', type: 'button', text: '验证并生成二维码' });
      var cancelBtn = h('button', { class: 'btn ghost', type: 'button', text: '取消', onclick: close });
      dialog.appendChild(h('div', { class: 'field' },
        h('label', { for: 'totp-dialog-password', text: '当前登录密码（重新认证，不是新密码）' }),
        pwInput));
      if (codeInput) {
        dialog.appendChild(h('div', { class: 'field' },
          h('label', { for: 'totp-dialog-existing-code', text: '当前 TOTP 验证码或恢复码（重新绑定必填）' }),
          codeInput));
      }
      dialog.appendChild(errorLine);
      dialog.appendChild(h('div', { class: 'card-foot modal-foot' },
        h('span', { class: 'spacer' }), cancelBtn, submitBtn));

      function submit() {
        var password = pwInput.value;
        if (!password) { errorLine.textContent = '请输入当前登录密码'; return; }
        var payload = { password: password };
        if (codeInput) payload.code = codeInput.value.trim();
        errorLine.textContent = '';
        submitBtn.disabled = true;
        submitBtn.textContent = '正在生成…';
        api('POST', '/api/auth/totp/setup', payload).then(function (enrollment) {
          renderStep2(enrollment || {});
        }).catch(function (err) {
          submitBtn.disabled = false;
          submitBtn.textContent = '验证并生成二维码';
          errorLine.textContent = (err && err.message) || String(err);
        });
      }
      submitBtn.addEventListener('click', submit);
      pwInput.addEventListener('keydown', function (event) {
        if (event.key === 'Enter') { event.preventDefault(); submit(); }
      });
      if (codeInput) {
        codeInput.addEventListener('keydown', function (event) {
          if (event.key === 'Enter') { event.preventDefault(); submit(); }
        });
      }
      pwInput.focus();
    }

    function renderStep2(enrollment) {
      clear(dialog);
      dialog.appendChild(h('h2', { class: 'modal-title', text: '扫码绑定两步验证' }));
      dialog.appendChild(h('p', {
        class: 'modal-desc',
        text: '用认证器 App 扫描二维码（本地生成，不联网）；也可手动输入密钥。一次性恢复码仅本次显示，请离线保存。'
      }));
      if (enrollment.qrSvg) {
        dialog.appendChild(h('img', {
          id: 'totp-dialog-qr', class: 'totp-qr', alt: 'TOTP 绑定二维码',
          width: 200, height: 200,
          src: 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(enrollment.qrSvg)
        }));
      }
      var copyBtn = h('button', {
        class: 'btn btn-sm', type: 'button', text: '复制密钥',
        onclick: function () { copyText(enrollment.secret || '', copyBtn); }
      });
      dialog.appendChild(h('div', { class: 'totp-secret-row' },
        h('div', { class: 'totp-secret-main' },
          h('span', { class: 'totp-label', text: '手动密钥（base32）' }),
          h('code', { class: 'totp-code', text: enrollment.secret || '' })),
        copyBtn));
      if (enrollment.otpauthUri) {
        dialog.appendChild(h('details', { class: 'totp-more' },
          h('summary', { text: 'otpauth URI' }),
          h('code', { class: 'totp-code', text: enrollment.otpauthUri })));
      }
      var recovery = enrollment.recoveryCodes || [];
      if (recovery.length) {
        dialog.appendChild(h('details', { class: 'totp-more' },
          h('summary', { text: '一次性恢复码（' + recovery.length + ' 个，仅本次显示）' }),
          h('ul', { class: 'totp-recovery' }, recovery.map(function (code) {
            return h('li', null, h('code', { class: 'totp-code', text: code }));
          }))));
      }
      var codeInput = h('input', {
        class: 'input', id: 'totp-dialog-confirm-code', type: 'text',
        maxlength: 8, inputmode: 'numeric', autocomplete: 'one-time-code',
        placeholder: '6 位验证码'
      });
      var errorLine = h('p', { class: 'modal-error', role: 'alert' });
      var confirmBtn = h('button', { class: 'btn primary', type: 'button', text: '确认绑定' });
      var cancelBtn = h('button', { class: 'btn ghost', type: 'button', text: '取消', onclick: close });
      dialog.appendChild(h('div', { class: 'field' },
        h('label', { for: 'totp-dialog-confirm-code', text: '输入认证器当前 6 位验证码以确认绑定' }),
        codeInput));
      dialog.appendChild(errorLine);
      dialog.appendChild(h('div', { class: 'card-foot modal-foot' },
        h('span', { class: 'spacer' }), cancelBtn, confirmBtn));

      function confirm() {
        var code = codeInput.value.trim();
        if (!code) { errorLine.textContent = '请输入 6 位验证码'; return; }
        errorLine.textContent = '';
        confirmBtn.disabled = true;
        confirmBtn.textContent = '正在确认…';
        api('POST', '/api/auth/totp/confirm', { code: code }).then(function () {
          close();
          toast('两步验证已启用', 'success');
          return loadOverview().catch(function () {}).then(function () { render(); });
        }).catch(function (err) {
          confirmBtn.disabled = false;
          confirmBtn.textContent = '确认绑定';
          errorLine.textContent = (err && err.message) || String(err);
        });
      }
      confirmBtn.addEventListener('click', confirm);
      codeInput.addEventListener('keydown', function (event) {
        if (event.key === 'Enter') { event.preventDefault(); confirm(); }
      });
      codeInput.focus();
    }

    document.body.appendChild(backdrop);
    renderStep1();
  }

  function sectionAccount() {
    var o = state.overview || {};
    var account = o.account || {};
    var ws = o.workspace || {};
    var totpEnabled = !!account.totpEnabled;
    var dl = h('dl', { class: 'rows' },
      kvRow('用户名', account.username || root.getAttribute('data-user') || '—'),
      kvRow('显示名称', account.displayName || '—'),
      kvRow('工作区', ws.name || '—', roleLabel(ws.role)),
      kvRow('实例管理员', account.instanceAdmin ? '是' : '否'),
      kvRow('两步验证（TOTP）', totpEnabled ? '已开启' : '未开启')
    );
    var buttons = [];
    buttons.push(h('button', {
      class: 'btn btn-sm', type: 'button', id: 'account-totp-bind',
      text: totpEnabled ? '重新绑定两步验证' : '绑定两步验证',
      onclick: function () { openTotpDialog(totpEnabled); }
    }));
    buttons.push(h('a', {
      class: 'btn btn-sm', id: 'account-settings-link', href: '/account',
      text: '账户设置'
    }));
    buttons.push(h('a', {
      class: 'btn btn-sm', href: '/api/account/privacy/export', download: '',
      text: '导出我的数据（隐私导出）'
    }));
    buttons.push(h('button', { class: 'btn btn-sm ghost', type: 'button', text: '退出登录', onclick: logout }));
    return h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '账号与安全' }),
      h('p', { class: 'card-desc', text: '当前登录账号与工作区角色；两步验证（TOTP）可在此绑定或重新绑定，点击后需重新输入登录密码确认本人操作。修改登录密码、隐私导出与更多账号设置在「账户设置」。' }),
      dl,
      h('div', { class: 'card-foot' }, h('span', { class: 'spacer' }), buttons)
    );
  }

  function sectionAbout() {
    var o = state.overview || {};
    var dl = h('dl', { class: 'rows' },
      kvRow('产品', o.brand || BRAND),
      kvRow('版本', o.version || '—'),
      kvRow('工作区 ID', (o.workspace && o.workspace.id) || '—'),
      kvRow('控制台地址', '/console')
    );
    return h('section', { class: 'card' },
      h('h2', { class: 'card-title', text: '关于' }),
      h('p', { class: 'card-desc', text: '站点控制台随服务器宿主提供；主题、插件与应用来自站点目录。' }),
      dl
    );
  }

  /* -------------------- 命令面板 -------------------- */

  function commands() {
    var list = [];
    Object.keys(VIEWS).forEach(function (id) {
      list.push({ label: '前往' + VIEWS[id].title, hint: VIEWS[id].section, run: function () { navigate(id); } });
    });
    list.push({
      label: '切换为' + (currentScheme() === 'dark' ? '浅色' : '深色') + '外观',
      hint: '外观',
      run: toggleScheme
    });
    ((state.themes && state.themes.themes) || []).forEach(function (t) {
      if (t.id === state.themes.activeThemeId) return;
      list.push({ label: '使用主题：' + (t.name || t.id), hint: '主题', run: function () { activateTheme(t.id); } });
    });
    ((state.sections && state.sections.sections) || []).forEach(function (sec) {
      list.push({ label: '打开插件视图：' + sec.title, hint: '插件', run: function () { navigate('section', sec.pluginId); } });
    });
    list.push({ label: '打开工作区', hint: '/workspace', run: function () { location.href = '/workspace'; } });
    list.push({ label: '创作台', hint: '/studio', run: function () { location.href = '/studio'; } });
    list.push({ label: '账户设置', hint: '/account', run: function () { location.href = '/account'; } });
    list.push({ label: '退出登录', hint: '账号', run: logout });
    return list;
  }

  function filteredCommands() {
    var q = state.palette.query.trim().toLowerCase();
    var all = commands();
    if (!q) return all;
    return all.filter(function (c) { return (c.label + ' ' + (c.hint || '')).toLowerCase().indexOf(q) !== -1; });
  }

  function fillPaletteList(list) {
    clear(list);
    var items = filteredCommands();
    if (!items.length) {
      list.appendChild(h('div', { class: 'palette-empty', text: '没有匹配的结果' }));
      return;
    }
    if (state.palette.index >= items.length) state.palette.index = items.length - 1;
    items.forEach(function (item, idx) {
      var btn = h('button', { class: 'palette-item' + (idx === state.palette.index ? ' is-active' : ''), type: 'button' },
        svgIcon('command'), h('span', { text: item.label }), h('span', { class: 'hint', text: item.hint || '' }));
      btn.addEventListener('click', function () { closePalette(); item.run(); });
      list.appendChild(btn);
    });
  }

  function openPalette() {
    state.palette = { open: true, query: '', index: 0 };
    paletteEl.hidden = false;
    clear(paletteEl);
    var input = h('input', {
      class: 'palette-input', type: 'text', placeholder: '搜索页面与操作…',
      'aria-label': '搜索与命令', autocomplete: 'off', spellcheck: 'false'
    });
    var list = h('div', { class: 'palette-list' });
    var panel = h('div', { class: 'palette-panel' },
      h('div', { class: 'palette-input-row' }, svgIcon('search'), input),
      list
    );
    paletteEl.appendChild(panel);
    paletteEl.onmousedown = function (event) { if (event.target === paletteEl) closePalette(); };
    input.addEventListener('input', function () {
      state.palette.query = input.value;
      state.palette.index = 0;
      fillPaletteList(list);
    });
    input.addEventListener('keydown', function (event) {
      var items = filteredCommands();
      if (event.key === 'ArrowDown') {
        event.preventDefault();
        state.palette.index = Math.min(state.palette.index + 1, Math.max(items.length - 1, 0));
        fillPaletteList(list);
      } else if (event.key === 'ArrowUp') {
        event.preventDefault();
        state.palette.index = Math.max(state.palette.index - 1, 0);
        fillPaletteList(list);
      } else if (event.key === 'Enter') {
        event.preventDefault();
        var item = items[state.palette.index];
        if (item) { closePalette(); item.run(); }
      }
    });
    fillPaletteList(list);
    input.focus();
  }

  function closePalette() {
    state.palette.open = false;
    paletteEl.hidden = true;
    paletteEl.onmousedown = null;
    clear(paletteEl);
  }

  /* -------------------- 账号动作 -------------------- */

  async function logout() {
    try { await api('POST', '/api/auth/logout', {}); } catch (_) {}
    location.href = '/login';
  }

  /* -------------------- 启动 -------------------- */

  async function boot() {
    initScheme();
    try {
      var res = await fetch('/api/auth/me', { credentials: 'same-origin' });
      var me = await res.json();
      if (!me || !me.authenticated) {
        location.replace('/login?next=' + encodeURIComponent('/console'));
        return;
      }
      state.csrf = me.csrfToken || '';
      var initial = parseHash();
      state.route = initial.route;
      state.sectionId = initial.sectionId;
      await Promise.all([
        ensureRouteData(state.route),
        loadSections().catch(function () {}),
        state.overview ? null : loadOverview().catch(function () {})
      ]);
      if (isInstanceAdmin()) await refreshUpdateBadge();
      render();
    } catch (err) {
      clear(root);
      root.appendChild(h('div', { class: 'console-boot', text: '控制台加载失败：' + (err && err.message ? err.message : String(err)) }));
    }
  }

  window.addEventListener('hashchange', function () {
    var next = parseHash();
    if (next.route === state.route && next.sectionId === state.sectionId) return;
    navigate(next.route, next.sectionId);
  });

  document.addEventListener('keydown', function (event) {
    if ((event.ctrlKey || event.metaKey) && (event.key || '').toLowerCase() === 'k') {
      event.preventDefault();
      if (state.palette.open) closePalette(); else openPalette();
    } else if (event.key === 'Escape' && state.palette.open) {
      closePalette();
    }
  });

  boot();
})();
