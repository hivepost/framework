/* HivePost 面板 SDK v1：沙箱 iframe 内的视觉组件与宿主桥 RPC 客户端。
 * 宿主只把它作为 HTML 文本注入沙箱面板；不暴露宿主 DOM、Cookie、网络或任意 API。
 * 插件只能通过 TimeloamPanel.rpc(api, params) 调用清单 consoleApis 声明的桥接口。
 */
(function () {
  'use strict';

  var PANEL_CSS = [
    ':root{--tl-paper:#fff;--tl-bg:#f6f7f7;--tl-ink:#1d2327;--tl-muted:#646970;--tl-line:#c3c4c7;--tl-soft:#f0f0f1;--tl-accent:#2f5d50;--tl-accent-ink:#1f4a3f;--tl-accent-soft:#e6f0ea;--tl-red:#b32d2e;--tl-red-soft:#fcf0f1;--tl-amber:#8a5a00;--tl-amber-soft:#fcf6e3;--tl-mono:Consolas,"Cascadia Code",monospace}',
    '*{box-sizing:border-box}',
    '[hidden]{display:none!important}',
    'html,body{height:100%}',
    'body.tl-panel{margin:0;background:var(--tl-bg);color:var(--tl-ink);font:12px/1.5 -apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",system-ui,sans-serif}',
    'body.tl-panel button,body.tl-panel input,body.tl-panel select,body.tl-panel textarea{font:inherit}',
    'body.tl-panel code,.tl-code{font-family:var(--tl-mono);font-size:11px;background:var(--tl-soft);border:1px solid #dcdcde;border-radius:2px;padding:0 4px;overflow-wrap:anywhere}',
    '.tl-app{display:flex;flex-direction:column;gap:8px;height:100%;min-height:0;padding:10px 12px}',
    '.tl-toolbar{display:flex;align-items:center;gap:6px;flex-wrap:wrap;background:var(--tl-paper);border:1px solid var(--tl-line);padding:6px 8px;box-shadow:0 1px 1px rgba(0,0,0,.04)}',
    '.tl-toolbar .tl-input{flex:1 1 220px;min-width:0}',
    '.tl-input,.tl-select{min-height:28px;border:1px solid #8c8f94;border-radius:3px;padding:4px 8px;min-width:0;background:#fff;color:var(--tl-ink);outline:none}',
    '.tl-select{padding:3px 6px;max-width:230px}',
    '.tl-input:focus,.tl-select:focus{border-color:var(--tl-accent);box-shadow:0 0 0 1px var(--tl-accent)}',
    '.tl-btn{min-height:28px;border:1px solid #8c8f94;background:#fff;color:var(--tl-ink);border-radius:3px;padding:3px 10px;cursor:pointer;white-space:nowrap}',
    '.tl-btn:hover:not(:disabled){border-color:var(--tl-accent);color:var(--tl-accent)}',
    '.tl-btn:disabled{opacity:.45;cursor:not-allowed}',
    '.tl-btn-primary{background:var(--tl-accent);border-color:var(--tl-accent);color:#fff}',
    '.tl-btn-primary:hover:not(:disabled){background:var(--tl-accent-ink);border-color:var(--tl-accent-ink);color:#fff}',
    '.tl-btn-ghost{background:#fff;color:var(--tl-muted)}',
    '.tl-btn-danger{color:var(--tl-red);border-color:#dba6a7;background:#fff}',
    '.tl-btn-danger:hover:not(:disabled){border-color:var(--tl-red);color:var(--tl-red);background:var(--tl-red-soft)}',
    '.tl-split{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(260px,1fr);gap:8px;flex:1;min-height:0}',
    '.tl-pane,.tl-list-pane,.tl-detail-pane{background:var(--tl-paper);border:1px solid var(--tl-line);min-width:0;min-height:0;box-shadow:0 1px 1px rgba(0,0,0,.04)}',
    '.tl-list-pane{overflow:auto;position:relative}',
    '.tl-detail-pane{overflow:auto;padding:10px 12px}',
    '.tl-table{width:100%;border-collapse:collapse;font-size:12px}',
    '.tl-table thead th{position:sticky;top:0;z-index:1;background:#fff;text-align:left;border-bottom:1px solid var(--tl-line);padding:7px 8px;font-weight:600;white-space:nowrap}',
    '.tl-table tbody td{border-bottom:1px solid #f0f0f1;padding:7px 8px;vertical-align:top}',
    '.tl-table tbody tr:nth-child(odd){background:#f6f7f7}',
    '.tl-table tbody tr{cursor:pointer;outline:none}',
    '.tl-table tbody tr:hover{background:#eef4f1}',
    '.tl-table tbody tr.selected{background:var(--tl-accent-soft);box-shadow:inset 3px 0 0 var(--tl-accent)}',
    '.tl-table tbody tr:focus-visible{box-shadow:inset 0 0 0 2px var(--tl-accent)}',
    '.tl-col-seq{width:54px;color:var(--tl-muted);font-family:var(--tl-mono);font-size:11px;white-space:nowrap}',
    '.tl-col-narrow{width:76px;color:var(--tl-muted);white-space:nowrap}',
    '.tl-col-time{width:96px;color:var(--tl-muted);font-family:var(--tl-mono);font-size:11px;white-space:nowrap}',
    '.tl-row-note{color:var(--tl-muted);font-size:11px;margin-top:2px}',
    '.tl-summary{margin-top:3px;color:var(--tl-ink);overflow-wrap:anywhere}',
    '.tl-empty,.tl-detail-empty{padding:34px 18px;text-align:center;color:var(--tl-muted)}',
    '.tl-empty{display:flex;flex-direction:column;align-items:center;gap:4px}',
    '.tl-empty .tl-empty-mark{font-size:22px;color:#8c8f94}',
    '.tl-empty strong{color:var(--tl-ink);font-size:13px}',
    '.tl-empty p{margin:0;max-width:420px}',
    '.tl-detail-empty{padding:20px 4px}',
    '.tl-footer{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;background:var(--tl-paper);border:1px solid var(--tl-line);padding:5px 8px;font-size:12px;box-shadow:0 1px 1px rgba(0,0,0,.04)}',
    '.tl-summary-text{color:var(--tl-muted)}',
    '.tl-pager{display:flex;align-items:center;gap:6px}',
    '.tl-page-info{min-width:88px;text-align:center;color:var(--tl-muted);font-family:var(--tl-mono);font-size:11px}',
    '.tl-notice-slot{margin:0}',
    '.tl-notice-slot[hidden]{display:none}',
    '.tl-notice{display:flex;align-items:flex-start;justify-content:space-between;gap:10px;border:1px solid var(--tl-line);border-left:4px solid #646970;background:#fff;padding:6px 10px;font-size:12px;line-height:1.55}',
    '.tl-notice p{margin:0;overflow-wrap:anywhere}',
    '.tl-notice-success{border-left-color:var(--tl-accent);background:var(--tl-accent-soft)}',
    '.tl-notice-warning{border-left-color:#b26a00;background:var(--tl-amber-soft)}',
    '.tl-notice-error{border-left-color:var(--tl-red);background:var(--tl-red-soft);color:#8a1f20}',
    '.tl-notice-dismiss{background:none;border:0;color:var(--tl-muted);cursor:pointer;font-size:16px;line-height:1;padding:0}',
    '.tl-notice-dismiss:hover{color:var(--tl-red)}',
    '.tl-detail-head{display:flex;align-items:flex-start;justify-content:space-between;gap:8px;margin-bottom:8px}',
    '.tl-detail-head h3{margin:0;font-size:14px;font-weight:600}',
    '.tl-badge{display:inline-flex;align-items:center;border:1px solid var(--tl-line);background:#fff;border-radius:2px;padding:0 6px;font-size:11px;color:var(--tl-muted);white-space:nowrap}',
    '.tl-badge-ok{border-color:#c5dcd1;background:var(--tl-accent-soft);color:var(--tl-accent-ink)}',
    '.tl-badge-warn{border-color:#ead4a4;background:var(--tl-amber-soft);color:var(--tl-amber)}',
    '.tl-badge-danger{border-color:#e6b8b8;background:var(--tl-red-soft);color:var(--tl-red)}',
    '.tl-meta-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px;margin-bottom:10px}',
    '.tl-meta-cell{background:#f6f7f7;border:1px solid #e2e4e7;padding:5px 7px;min-width:0}',
    '.tl-meta-cell.wide{grid-column:1/-1}',
    '.tl-meta-cell small{display:block;color:var(--tl-muted);font-size:10px;margin-bottom:2px}',
    '.tl-meta-cell strong,.tl-meta-cell code{display:block;overflow-wrap:anywhere}',
    '.tl-meta-cell code{background:transparent;border:0;padding:0}',
    '.tl-form{display:flex;flex-direction:column;gap:8px;margin:0}',
    '.tl-form-row{display:flex;flex-wrap:wrap;gap:6px;align-items:center}',
    '.tl-field{display:flex;flex-direction:column;gap:3px;font-size:12px}',
    '.tl-field label{color:var(--tl-muted);font-size:11px}',
    '.tl-field .tl-input,.tl-field .tl-select{width:100%;max-width:none}',
    '.tl-form-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}',
    '.tl-section{padding-bottom:10px;margin-bottom:10px;border-bottom:1px solid #e2e4e7}',
    '.tl-section:last-child{border-bottom:0;margin-bottom:0;padding-bottom:0}',
    '.tl-section h4{margin:0 0 6px;font-size:12px;font-weight:600}',
    '.tl-note{color:var(--tl-muted);font-size:11px;line-height:1.55;margin:8px 0 0}',
    '.tl-error{color:var(--tl-red);background:var(--tl-red-soft);border:1px solid #e6b8b8;padding:5px 8px;font-size:11px;overflow-wrap:anywhere}',
    '.tl-payload{margin:0;background:#f6f7f7;border:1px solid #e2e4e7;padding:8px;font:11px/1.55 var(--tl-mono);white-space:pre-wrap;overflow-wrap:anywhere}',
    '.tl-actions{display:flex;flex-wrap:wrap;gap:6px;align-items:center}',
    '@media (max-width:720px){.tl-split{grid-template-columns:minmax(0,1fr);grid-template-rows:minmax(180px,1fr) minmax(150px,1fr)}.tl-col-narrow{display:none}}'
  ].join('\n');

  function timeloamPanelRuntime() {
    'use strict';
    var pending = {};
    var seq = 0;
    var listenersReady = false;

    function ensureListener() {
      if (listenersReady) return;
      listenersReady = true;
      window.addEventListener('message', function (event) {
        if (event.source !== window.parent) return;
        var data = event.data || {};
        if (data.type !== 'tl-console-rpc-result') return;
        var request = pending[data.id];
        if (!request) return;
        delete pending[data.id];
        clearTimeout(request.timer);
        if (data.ok) {
          request.resolve(data.data);
        } else {
          var err = new Error(data.error || '宿主拒绝调用');
          if (data.code) err.code = data.code;
          request.reject(err);
        }
      });
    }

    function rpc(api, params) {
      ensureListener();
      return new Promise(function (resolve, reject) {
        var id = String(++seq) + '-' + Math.random().toString(36).slice(2, 8);
        var timer = setTimeout(function () {
          if (!pending[id]) return;
          delete pending[id];
          reject(new Error('宿主桥调用超时：' + api));
        }, 120000);
        pending[id] = { resolve: resolve, reject: reject, timer: timer };
        window.parent.postMessage({ type: 'tl-console-rpc', id: id, api: api, params: params || {} }, '*');
      });
    }

    function esc(value) {
      return String(value == null ? '' : value).replace(/[&<>"']/g, function (c) {
        return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
      });
    }

    function pad(n) { return n < 10 ? '0' + n : String(n); }
    function formatTime(ms, short) {
      var d = new Date(Number(ms) || 0);
      if (isNaN(d.getTime())) return String(ms);
      var day = short ? pad(d.getMonth() + 1) + '-' + pad(d.getDate()) : d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
      return day + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
    }

    function clearNotice(container) {
      if (!container) return;
      container.hidden = true;
      container.innerHTML = '';
    }
    function notice(container, type, text) {
      if (!container) return;
      container.innerHTML = '';
      var div = document.createElement('div');
      div.className = 'tl-notice tl-notice-' + (type || 'info');
      div.setAttribute('role', type === 'error' ? 'alert' : 'status');
      var p = document.createElement('p');
      p.textContent = String(text == null ? '' : text);
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'tl-notice-dismiss';
      btn.setAttribute('aria-label', '关闭通知');
      btn.textContent = '×';
      btn.addEventListener('click', function () { clearNotice(container); });
      div.appendChild(p);
      div.appendChild(btn);
      container.appendChild(div);
      container.hidden = false;
    }

    function table(container, options) {
      if (!container) return;
      options = options || {};
      var columns = options.columns || [];
      var rows = options.rows || [];
      var tableEl = document.createElement('table');
      tableEl.className = 'tl-table';
      var thead = document.createElement('thead');
      var headRow = document.createElement('tr');
      columns.forEach(function (col) {
        var th = document.createElement('th');
        if (col.className) th.className = col.className;
        th.textContent = col.label || '';
        headRow.appendChild(th);
      });
      thead.appendChild(headRow);
      tableEl.appendChild(thead);
      var tbody = document.createElement('tbody');
      rows.forEach(function (row, index) {
        var tr = document.createElement('tr');
        tr.tabIndex = 0;
        var key = options.getKey ? options.getKey(row) : index;
        tr.dataset.rowKey = String(key);
        if (options.isSelected && options.isSelected(row)) {
          tr.classList.add('selected');
          tr.setAttribute('aria-selected', 'true');
        }
        var cells = options.renderCells ? options.renderCells(row, index) : [];
        cells.forEach(function (cellHtml, cellIndex) {
          var td = document.createElement('td');
          var col = columns[cellIndex];
          if (col && col.className) td.className = col.className;
          td.innerHTML = cellHtml == null ? '' : cellHtml;
          tr.appendChild(td);
        });
        if (options.onSelect) {
          tr.addEventListener('click', function () { options.onSelect(row); });
          tr.addEventListener('keydown', function (event) {
            if (event.key !== 'Enter' && event.key !== ' ') return;
            event.preventDefault();
            options.onSelect(row);
          });
        }
        tbody.appendChild(tr);
      });
      tableEl.appendChild(tbody);
      container.innerHTML = '';
      container.appendChild(tableEl);
    }

    function pager(container, options) {
      if (!container) return;
      options = options || {};
      var page = Math.max(1, Number(options.page) || 1);
      var totalPages = Math.max(1, Number(options.totalPages) || 1);
      var disabled = Boolean(options.disabled);
      container.innerHTML = '';
      var wrap = document.createElement('div');
      wrap.className = 'tl-pager';
      var prev = document.createElement('button');
      prev.type = 'button';
      prev.className = 'tl-btn';
      prev.textContent = '上一页';
      prev.disabled = disabled || page <= 1;
      prev.addEventListener('click', function () { if (!prev.disabled && options.onPage) options.onPage(page - 1); });
      var info = document.createElement('span');
      info.className = 'tl-page-info';
      info.textContent = page + ' / ' + totalPages;
      var next = document.createElement('button');
      next.type = 'button';
      next.className = 'tl-btn';
      next.textContent = '下一页';
      next.disabled = disabled || page >= totalPages;
      next.addEventListener('click', function () { if (!next.disabled && options.onPage) options.onPage(page + 1); });
      wrap.appendChild(prev);
      wrap.appendChild(info);
      wrap.appendChild(next);
      container.appendChild(wrap);
    }

    function formValues(form) {
      var out = {};
      if (!form) return out;
      var data = new FormData(form);
      data.forEach(function (value, key) { out[key] = value; });
      return out;
    }
    function setBusy(el, busy) {
      if (!el) return;
      el.disabled = Boolean(busy);
      el.setAttribute('aria-busy', busy ? 'true' : 'false');
    }

    window.TimeloamPanel = {
      version: '1.0.0',
      rpc: rpc,
      esc: esc,
      formatTime: formatTime,
      notice: notice,
      clearNotice: clearNotice,
      table: table,
      pager: pager,
      formValues: formValues,
      setBusy: setBusy
    };
  }

  var runtimeSource = '(' + timeloamPanelRuntime.toString() + ')();';

  function inject(html) {
    var out = String(html == null ? '' : html);
    var styleTag = '<style data-tl-sdk="v1">\n' + PANEL_CSS + '\n</style>';
    var scriptTag = '<script data-tl-sdk="v1">\n' + runtimeSource + '\n</' + 'script>';
    var cspMeta = /<meta\s+http-equiv="Content-Security-Policy"[^>]*>/i;
    if (cspMeta.test(out)) {
      out = out.replace(cspMeta, function (m) { return m + '\n' + styleTag; });
    } else if (/<head>/i.test(out)) {
      out = out.replace(/<head>/i, function (m) { return m + '\n' + styleTag; });
    } else {
      out = styleTag + '\n' + out;
    }
    if (/<\/head>/i.test(out)) {
      out = out.replace(/<\/head>/i, function (m) { return scriptTag + '\n' + m; });
    } else {
      out = scriptTag + '\n' + out;
    }
    return out;
  }

  window.TimeloamPanelSdk = {
    version: '1.0.0',
    css: PANEL_CSS,
    runtime: runtimeSource,
    inject: inject
  };
})();
