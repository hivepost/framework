// HivePost 创作台（`/studio`）：登录后任何账号可用，仅读写本人创建的内容；
// 内容类型/分类法的维护仍在控制台（实例管理员）。无内联事件、严格 CSP 外置脚本/样式。
(function () {
  "use strict";

  var BRAND =
    (document.documentElement && document.documentElement.dataset && document.documentElement.dataset.brand) ||
    "HivePost";
  var root = document.getElementById("studio-root");
  if (!root) return;

  var STATUS_LABELS = {
    draft: "草稿",
    published: "已发布",
    archived: "已归档",
  };

  var CORE_BLOCKS = [
    { type: "paragraph", label: "段落" },
    { type: "heading", label: "标题" },
    { type: "list", label: "列表" },
    { type: "quote", label: "引用" },
    { type: "code", label: "代码块" },
    { type: "image", label: "图片" },
    { type: "note", label: "提示框" },
  ];

  var EMPTY_PREVIEW = {
    statusText: "",
    issues: [],
    html: "",
    valid: null,
  };

  var state = {
    session: {
      accountId: "",
      username: "",
      publicHandle: "",
      instanceAdmin: false,
      csrfToken: "",
    },
    types: [],
    terms: [],
    entries: [],
    mediaImages: [],
    pluginBlocks: [],
    filters: { type: "", status: "", q: "" },
    loading: false,
    saving: false,
    error: "",
    notice: "",
    editorOpen: false,
    editingId: null,
    editingStatus: "draft",
    draft: null,
    preview: {
      statusText: "",
      issues: [],
      html: "",
      valid: null,
    },
  };
  var elements = {};

  function h(tag, attrs) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var value = attrs[key];
        if (value === undefined || value === null || value === false) return;
        if (key === "text") {
          node.textContent = String(value);
        } else if (key === "className") {
          node.className = String(value);
        } else if (key === "dataset") {
          Object.keys(value).forEach(function (dataKey) {
            node.dataset[dataKey] = String(value[dataKey]);
          });
        } else if (key === "onclick" || key === "onsubmit" || key === "onchange" || key === "oninput") {
          node.addEventListener(
            key === "onclick"
              ? "click"
              : key === "onsubmit"
                ? "submit"
                : key === "onchange"
                  ? "change"
                  : "input",
            value
          );
        } else if (typeof value === "boolean") {
          if (value) node.setAttribute(key, "");
        } else {
          node.setAttribute(key, String(value));
        }
      });
    }
    for (var i = 2; i < arguments.length; i += 1) {
      appendChild(node, arguments[i]);
    }
    return node;
  }

  function appendChild(parent, child) {
    if (child === undefined || child === null || child === false) return;
    if (Array.isArray(child)) {
      child.forEach(function (item) {
        appendChild(parent, item);
      });
      return;
    }
    if (child instanceof Node) {
      parent.appendChild(child);
    } else {
      parent.appendChild(document.createTextNode(String(child)));
    }
  }

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function formatDate(ms) {
    if (!ms) return "—";
    try {
      return new Date(ms).toLocaleString("zh-CN", { hour12: false });
    } catch (_) {
      return "—";
    }
  }

  function memberSpacePath() {
    var handle = state.session.publicHandle || state.session.username;
    return handle ? "/space/" + encodeURIComponent(handle) : "/workspace";
  }

  function humanize(error) {
    var code = (error && error.code) || "";
    var map = {
      "auth.required": "登录会话已失效，请重新登录",
      "auth.csrf": "页面会话校验失败，请刷新后重试",
      "auth.password-change-required": "需先按新口令策略修改口令后才能继续",
      "content.slug-exists": "同类型下已存在相同 slug 的内容，请修改 slug",
      "content.slug": "slug 只能包含小写字母、数字与单连字符（1–80 字符）",
      "content.title": "标题不能为空或超过长度限制",
      "content.fields": "自定义字段校验未通过，请检查必填与类型",
      "content.body": "正文区块校验未通过，请检查区块内容",
      "content.media": "图片不存在或不是图片类型，请重新选择图片",
      "content.media-type": "仅支持 PNG / JPEG / WebP / GIF 图片",
      "content.media-size": "图片不能超过 8 MiB",
      "content.media-quota": "媒体库配额不足，无法继续上传",
      "content.media-empty": "图片文件内容为空",
      "content.media-invalid": "图片参数不合法",
      "content.term": "分类/标签选择不合法",
      "content.not-found": "内容不存在或不属于当前账号",
      "content.type": "内容类型不存在或不合法",
      "content.status": "内容状态不合法",
      "content.request": "请求格式不合法",
    };
    if (
      (code === "content.fields" || code === "content.body" || code === "content.media-invalid") &&
      error &&
      error.message
    ) {
      return error.message;
    }
    if (map[code]) return map[code];
    if (error && error.message) return error.message;
    return "请求失败，请稍后重试";
  }

  async function request(method, path, body, csrf) {
    var headers = { Accept: "application/json" };
    if (body !== undefined && body !== null) headers["Content-Type"] = "application/json";
    if (csrf && state.session.csrfToken) headers["X-Hivepost-CSRF"] = state.session.csrfToken;
    var response = await fetch(path, {
      method: method,
      credentials: "same-origin",
      headers: headers,
      body: body !== undefined && body !== null ? JSON.stringify(body) : undefined,
    });
    var data = null;
    try {
      data = await response.json();
    } catch (_) {
      data = null;
    }
    if (!response.ok) {
      var error = new Error((data && data.error) || "请求失败（HTTP " + response.status + "）");
      error.code = (data && data.code) || "";
      error.status = response.status;
      throw error;
    }
    return data || {};
  }

  function apiGet(path) {
    return request("GET", path, null, false);
  }

  function apiWrite(method, path, body) {
    return request(method, path, body, true);
  }

  async function uploadStudioMedia(file) {
    var params = new URLSearchParams();
    params.set("filename", (file && file.name) || "image");
    var headers = {
      Accept: "application/json",
      "Content-Type": "application/octet-stream",
    };
    if (state.session.csrfToken) headers["X-Hivepost-CSRF"] = state.session.csrfToken;
    var response = await fetch("/api/studio/content/media/upload?" + params.toString(), {
      method: "POST",
      credentials: "same-origin",
      headers: headers,
      body: file,
    });
    var data = null;
    try {
      data = await response.json();
    } catch (_) {
      data = null;
    }
    if (!response.ok) {
      var error = new Error((data && data.error) || "上传失败（HTTP " + response.status + "）");
      error.code = (data && data.code) || "";
      error.status = response.status;
      throw error;
    }
    return data || {};
  }

  function typesForSelect() {
    return state.types.slice();
  }

  function typeByKey(key) {
    for (var i = 0; i < state.types.length; i += 1) {
      if (state.types[i].key === key) return state.types[i];
    }
    return null;
  }

  function emptyFieldsFor(typeKey) {
    var fields = {};
    var type = typeByKey(typeKey);
    if (!type || !type.fields) return fields;
    type.fields.forEach(function (def) {
      if (def.kind === "boolean") fields[def.key] = false;
    });
    return fields;
  }

  function parseQueryFilters() {
    var params = new URLSearchParams();
    if (state.filters.type) params.set("type", state.filters.type);
    if (state.filters.status) params.set("status", state.filters.status);
    if (state.filters.q.trim()) params.set("q", state.filters.q.trim());
    var query = params.toString();
    return query ? "?" + query : "";
  }

  async function loadContent() {
    state.loading = true;
    render();
    try {
      var data = await apiGet("/api/studio/content" + parseQueryFilters());
      state.types = data.types || [];
      state.terms = data.terms || [];
      state.entries = (data.entries && data.entries.items) || [];
      state.mediaImages = data.mediaImages || [];
      state.pluginBlocks = data.pluginBlocks || [];
      state.error = "";
    } catch (error) {
      if (error.status === 401) {
        location.replace("/login?next=%2Fstudio");
        return;
      }
      state.error = humanize(error);
    } finally {
      state.loading = false;
      render();
    }
  }

  function setNotice(message) {
    state.notice = message || "";
    state.error = "";
  }

  function setError(message) {
    state.error = message || "";
    state.notice = "";
  }

  function readSession() {
    return apiGet("/api/auth/me").then(function (me) {
      if (!me || !me.authenticated) {
        location.replace("/login?next=%2Fstudio");
        return false;
      }
      state.session.accountId = (me.user && me.user.id) || "";
      state.session.username = (me.user && me.user.username) || "";
      state.session.publicHandle = (me.user && (me.user.publicHandle || me.user.username)) || "";
      state.session.instanceAdmin = Boolean(me.user && me.user.instanceAdmin);
      state.session.csrfToken = me.csrfToken || "";
      if (me.passwordChangeRequired) {
        location.replace("/account?onboarding=password");
        return false;
      }
      return true;
    });
  }

  function statusBadge(status) {
    return h("span", {
      className: "studio-badge studio-badge-" + (status || "draft"),
      text: STATUS_LABELS[status] || status || "—",
    });
  }

  function renderHeader() {
    var nav = h("nav", { className: "studio-nav", id: "studio-view-nav", "aria-label": "站点导航" });
    nav.appendChild(h("a", { href: "/workspace", text: "进入工作区" }));
    nav.appendChild(h("a", { href: "/account", text: "账户设置" }));
    if (state.session.username) {
      nav.appendChild(h("a", { href: memberSpacePath(), text: "我的个人空间" }));
    }
    if (state.session.instanceAdmin) {
      nav.appendChild(h("a", { href: "/console", text: "控制台" }));
    }
    var langButton = h("button", {
      type: "button",
      id: "studio-lang-button",
      "aria-label": "切换界面语言",
      title: "切换界面语言（中 / EN）",
      text: window.HivePostI18n ? window.HivePostI18n.label() : "EN",
      onclick: function () {
        if (window.HivePostI18n) window.HivePostI18n.toggle();
      },
    });
    var logoutButton = h("button", {
      type: "button",
      id: "studio-logout-button",
      text: "退出登录",
      onclick: async function () {
        try {
          if (state.session.csrfToken) await apiWrite("POST", "/api/auth/logout", {});
        } catch (_) {}
        location.replace("/login?next=%2Fstudio");
      },
    });
    return h(
      "header",
      { className: "studio-header" },
      h("h1", { id: "studio-title" }, BRAND + " ", h("span", { text: "创作台" })),
      nav,
      h(
        "div",
        { className: "studio-header-actions" },
        state.session.username ? h("span", { className: "studio-user", text: state.session.username }) : null,
        langButton,
        logoutButton
      )
    );
  }

  function renderToolbar() {
    var statusSelect = h("select", {
      id: "studio-filter-status",
      "aria-label": "按状态筛选",
      onchange: function (event) {
        state.filters.status = event.target.value;
        loadContent();
      },
    });
    [["", "全部状态"], ["draft", "草稿"], ["published", "已发布"], ["archived", "已归档"]].forEach(function (item) {
      var option = h("option", { value: item[0], text: item[1] });
      if (state.filters.status === item[0]) option.selected = true;
      statusSelect.appendChild(option);
    });
    var typeSelect = h("select", {
      id: "studio-filter-type",
      "aria-label": "按类型筛选",
      onchange: function (event) {
        state.filters.type = event.target.value;
        loadContent();
      },
    });
    var allTypes = h("option", { value: "", text: "全部类型" });
    if (!state.filters.type) allTypes.selected = true;
    typeSelect.appendChild(allTypes);
    state.types.forEach(function (type) {
      var option = h("option", { value: type.key, text: type.label || type.key });
      if (state.filters.type === type.key) option.selected = true;
      typeSelect.appendChild(option);
    });
    var searchInput = h("input", {
      id: "studio-filter-q",
      type: "search",
      value: state.filters.q,
      placeholder: "按标题或 slug 搜索…",
      "aria-label": "搜索我的内容",
      oninput: function (event) {
        state.filters.q = event.target.value;
      },
    });
    var searchForm = h(
      "form",
      {
        className: "studio-filters",
        id: "studio-filter-form",
        onsubmit: function (event) {
          event.preventDefault();
          loadContent();
        },
      },
      statusSelect,
      typeSelect,
      searchInput,
      h("button", { type: "submit", id: "studio-search-submit", text: "筛选" }),
      h("button", {
        type: "button",
        id: "studio-refresh",
        text: "刷新",
        onclick: function () {
          loadContent();
        },
      })
    );
    return h(
      "section",
      { className: "studio-card studio-toolbar" },
      searchForm,
      h("button", {
        type: "button",
        id: "studio-new-entry",
        className: "primary",
        text: "新建内容",
        onclick: function () {
          openNewEditor();
        },
      })
    );
  }

  function renderEntries() {
    var card = h("section", { className: "studio-card" });
    card.appendChild(h("h2", { text: "我的内容" }));
    if (state.loading) {
      card.appendChild(h("p", { className: "studio-hint", id: "studio-loading", text: "正在读取内容…" }));
      return card;
    }
    if (!state.entries.length) {
      card.appendChild(
        h("p", {
          className: "studio-hint",
          id: "studio-empty",
          text: "还没有符合条件的内容。点击「新建内容」开始创作。",
        })
      );
      return card;
    }
    var list = h("div", { className: "studio-list", id: "studio-entry-list" });
    state.entries.forEach(function (entry) {
      var actions = h("div", { className: "studio-row-actions" });
      actions.appendChild(
        h("button", {
          type: "button",
          text: "编辑",
          dataset: { action: "edit-entry", entryId: entry.id },
          onclick: function () {
            openEditor(entry.id);
          },
        })
      );
      if (entry.status !== "published") {
        actions.appendChild(
          h("button", {
            type: "button",
            text: "发布",
            dataset: { action: "publish-entry", entryId: entry.id },
            onclick: function () {
              changeStatus(entry.id, "published");
            },
          })
        );
      } else {
        actions.appendChild(
          h("button", {
            type: "button",
            text: "撤回",
            dataset: { action: "unpublish-entry", entryId: entry.id },
            onclick: function () {
              changeStatus(entry.id, "draft");
            },
          })
        );
      }
      if (entry.status !== "archived") {
        actions.appendChild(
          h("button", {
            type: "button",
            text: "归档",
            dataset: { action: "archive-entry", entryId: entry.id },
            onclick: function () {
              changeStatus(entry.id, "archived");
            },
          })
        );
      }
      if (entry.publicPath) {
        actions.appendChild(
          h("a", {
            className: "studio-link",
            href: entry.publicPath,
            target: "_blank",
            rel: "noopener",
            text: "查看",
          })
        );
      }
      actions.appendChild(
        h("button", {
          type: "button",
          className: "danger",
          text: "删除",
          dataset: { action: "delete-entry", entryId: entry.id },
          onclick: function () {
            deleteEntry(entry);
          },
        })
      );
      var terms = (entry.terms || [])
        .map(function (term) {
          return term.name || term.slug || "";
        })
        .filter(Boolean)
        .join(" · ");
      list.appendChild(
        h(
          "article",
          { className: "studio-row", dataset: { entryId: entry.id, status: entry.status } },
          h(
            "div",
            { className: "studio-row-main" },
            h("div", { className: "studio-row-title" }, h("strong", { text: entry.title })),
            h(
              "div",
              { className: "studio-row-meta" },
              h("span", { text: entry.typeLabel || entry.typeKey }),
              h("span", { text: " · " }),
              statusBadge(entry.status),
              h("span", { text: " · 更新于 " + formatDate(entry.updatedAtMs) }),
              terms ? h("span", { text: " · " + terms }) : null
            )
          ),
          actions
        )
      );
    });
    card.appendChild(list);
    return card;
  }

  function fieldInputFor(def, value, onValue) {
    var id = "studio-field-" + def.key;
    var label = h("label", { for: id, text: def.label + (def.required ? " *" : "") });
    var input;
    if (def.kind === "textarea") {
      input = h("textarea", { id: id, rows: "4", maxlength: def.maxChars ? String(def.maxChars) : null });
      input.value = value == null ? "" : String(value);
      input.addEventListener("input", function () {
        onValue(input.value);
      });
    } else if (def.kind === "select") {
      input = h("select", { id: id });
      var empty = h("option", { value: "", text: "请选择" });
      input.appendChild(empty);
      (def.options || []).forEach(function (option) {
        var item = h("option", { value: option, text: option });
        if (String(value == null ? "" : value) === String(option)) item.selected = true;
        input.appendChild(item);
      });
      input.addEventListener("change", function () {
        onValue(input.value);
      });
    } else if (def.kind === "boolean") {
      input = h("input", { id: id, type: "checkbox" });
      input.checked = Boolean(value);
      input.addEventListener("change", function () {
        onValue(input.checked);
      });
      return h("div", { className: "studio-check-row" }, input, label);
    } else if (def.kind === "number") {
      input = h("input", {
        id: id,
        type: "number",
        step: "any",
        value: value == null ? "" : String(value),
      });
      input.addEventListener("input", function () {
        onValue(input.value);
      });
    } else if (def.kind === "url") {
      input = h("input", {
        id: id,
        type: "url",
        placeholder: "https://…",
        value: value == null ? "" : String(value),
      });
      input.addEventListener("input", function () {
        onValue(input.value);
      });
    } else {
      input = h("input", {
        id: id,
        type: "text",
        maxlength: def.maxChars ? String(def.maxChars) : null,
        value: value == null ? "" : String(value),
      });
      input.addEventListener("input", function () {
        onValue(input.value);
      });
    }
    return h("div", { className: "studio-field" }, label, input);
  }

  function cloneBlocks(raw) {
    if (!Array.isArray(raw)) return [];
    try {
      return JSON.parse(JSON.stringify(raw));
    } catch (_) {
      return [];
    }
  }

  function findMediaBySha(sha) {
    if (!sha) return null;
    for (var i = 0; i < state.mediaImages.length; i += 1) {
      if (state.mediaImages[i].sha256 === sha) return state.mediaImages[i];
    }
    return null;
  }

  function findMediaById(id) {
    if (!id) return null;
    for (var i = 0; i < state.mediaImages.length; i += 1) {
      if (state.mediaImages[i].id === id) return state.mediaImages[i];
    }
    return null;
  }

  function addMediaImage(asset) {
    if (!asset || !asset.sha256) return;
    state.mediaImages = state.mediaImages.filter(function (item) {
      return item.sha256 !== asset.sha256;
    });
    state.mediaImages.unshift({
      id: asset.id || "",
      sha256: asset.sha256,
      filename: asset.filename || "",
      mime: asset.mime || "image/*",
      width: asset.width || null,
      height: asset.height || null,
      alt: asset.alt || "",
      variants: asset.variants || [],
      url: asset.url || "/media/" + asset.sha256,
    });
  }

  function blockSha(block) {
    if (!block) return "";
    if (typeof block.sha256 === "string" && block.sha256) return block.sha256;
    if (typeof block.src === "string") {
      var match = /^\/media\/([a-f0-9]{64})$/.exec(block.src);
      if (match) return match[1];
    }
    return "";
  }

  function normalizeBlockForEdit(raw) {
    if (!raw || typeof raw !== "object") return null;
    var copy;
    try {
      copy = JSON.parse(JSON.stringify(raw));
    } catch (_) {
      return null;
    }
    if (typeof copy.type !== "string") copy.type = "";
    if (copy.type === "image") {
      var sha = blockSha(copy);
      delete copy.src;
      delete copy.srcset;
      delete copy.sizes;
      delete copy.width;
      delete copy.height;
      copy.sha256 = sha || (typeof copy.sha256 === "string" ? copy.sha256 : "");
      if (typeof copy.alt !== "string") copy.alt = "";
    } else if (copy.type === "heading") {
      copy.level = copy.level === 3 ? 3 : 2;
      if (typeof copy.text !== "string") copy.text = "";
    } else if (copy.type === "list") {
      copy.ordered = Boolean(copy.ordered);
      copy.items = Array.isArray(copy.items)
        ? copy.items.map(function (item) {
            return typeof item === "string" ? item : String(item);
          })
        : [];
    } else if (copy.type === "code") {
      if (typeof copy.text !== "string") copy.text = "";
      if (typeof copy.language !== "string") delete copy.language;
    } else if (copy.type === "paragraph" || copy.type === "quote" || copy.type === "note") {
      if (typeof copy.text !== "string") copy.text = "";
    }
    if (!copy.schemaVersion) copy.schemaVersion = 1;
    return copy;
  }

  function createBlock(type) {
    if (type === "heading") return { type: "heading", schemaVersion: 1, level: 2, text: "" };
    if (type === "list") return { type: "list", schemaVersion: 1, ordered: false, items: [] };
    if (type === "quote") return { type: "quote", schemaVersion: 1, text: "" };
    if (type === "code") return { type: "code", schemaVersion: 1, language: "", text: "" };
    if (type === "note") return { type: "note", schemaVersion: 1, text: "" };
    if (type === "image") return { type: "image", schemaVersion: 1, sha256: "", alt: "" };
    if (type.indexOf("plugin/") === 0) return { type: type, schemaVersion: 1 };
    return { type: "paragraph", schemaVersion: 1, text: "" };
  }

  function findPluginBlockDef(type) {
    for (var i = 0; i < state.pluginBlocks.length; i += 1) {
      if (state.pluginBlocks[i].key === type) return state.pluginBlocks[i];
    }
    return null;
  }

  function blockLabel(type) {
    for (var i = 0; i < CORE_BLOCKS.length; i += 1) {
      if (CORE_BLOCKS[i].type === type) return CORE_BLOCKS[i].label;
    }
    var pluginDef = findPluginBlockDef(type);
    if (pluginDef) return pluginDef.title + "（" + pluginDef.key + "）";
    return type || "未知区块";
  }

  function openMediaPicker(options) {
    options = options || {};
    var selectedSha = options.selectedSha || "";
    var selectedId = options.selectedId || "";
    var search = "";
    var uploading = false;
    var errorMessage = "";
    var backdrop = h("div", {
      className: "studio-modal-backdrop",
      id: "studio-media-picker",
      role: "presentation",
    });
    var dialog = h("div", {
      className: "studio-modal",
      role: "dialog",
      "aria-modal": "true",
      "aria-label": options.title || "选择图片",
    });
    backdrop.appendChild(dialog);
    function close() {
      document.removeEventListener("keydown", onKey);
      if (backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
    }
    function onKey(event) {
      if (event.key === "Escape") {
        event.preventDefault();
        close();
      }
    }
    document.addEventListener("keydown", onKey);
    backdrop.addEventListener("mousedown", function (event) {
      if (event.target === backdrop) close();
    });

    var errorLine = h("p", {
      className: "studio-error studio-modal-error",
      id: "studio-media-error",
      role: "alert",
      text: errorMessage,
    });
    function setModalError(message) {
      errorMessage = message || "";
      errorLine.textContent = errorMessage;
    }
    dialog.appendChild(
      h(
        "div",
        { className: "studio-modal-head" },
        h("h2", { text: options.title || "选择图片" }),
        h("button", { type: "button", className: "studio-modal-close", text: "关闭", onclick: close })
      )
    );

    var grid = h("div", { className: "studio-media-grid", id: "studio-media-grid" });
    function renderGrid() {
      clearNode(grid);
      var keyword = search.trim().toLowerCase();
      var items = state.mediaImages.filter(function (asset) {
        if (!keyword) return true;
        var haystack = [asset.filename || "", asset.alt || "", asset.sha256 || ""].join(" ").toLowerCase();
        return haystack.indexOf(keyword) !== -1;
      });
      if (!items.length) {
        grid.appendChild(
          h("p", {
            className: "studio-hint studio-media-empty",
            id: "studio-media-empty",
            text: state.mediaImages.length ? "没有找到匹配的图片。" : "媒体库暂无图片，可在上方上传。",
          })
        );
        return;
      }
      items.forEach(function (asset) {
        var isSelected =
          (selectedId && asset.id === selectedId) ||
          (selectedSha && asset.sha256 === selectedSha);
        var button = h("button", {
          type: "button",
          className: "studio-media-item" + (isSelected ? " is-selected" : ""),
          dataset: { sha: asset.sha256 || "", mediaId: asset.id || "" },
          "aria-pressed": isSelected ? "true" : "false",
        });
        button.appendChild(
          h("img", {
            src: asset.url || "/media/" + asset.sha256,
            alt: asset.alt || asset.filename || "",
            loading: "lazy",
          })
        );
        var meta = h("div", { className: "studio-media-item-meta" });
        meta.appendChild(h("strong", { text: asset.filename || (asset.sha256 || "").slice(0, 12) }));
        meta.appendChild(
          h("span", {
            text:
              asset.width && asset.height
                ? asset.width + " × " + asset.height
                : asset.alt || "",
          })
        );
        button.appendChild(meta);
        button.addEventListener("click", function () {
          selectedSha = asset.sha256 || "";
          selectedId = asset.id || "";
          if (typeof options.onSelect === "function") {
            close();
            options.onSelect(asset);
            return;
          }
          renderGrid();
        });
        grid.appendChild(button);
      });
    }

    var searchInput = h("input", {
      type: "search",
      id: "studio-media-search",
      placeholder: "按文件名或 alt 搜索图片…",
      "aria-label": "按文件名或 alt 搜索图片",
      oninput: function (event) {
        search = event.target.value;
        renderGrid();
      },
    });
    var fileInput = h("input", {
      type: "file",
      id: "studio-media-file",
      accept: "image/png,image/jpeg,image/webp,image/gif",
      "aria-label": "选择图片文件",
    });
    var uploadBtn = h("button", {
      type: "button",
      id: "studio-media-upload",
      text: "上传图片",
      onclick: async function () {
        if (uploading) return;
        var file = fileInput.files && fileInput.files[0];
        if (!file) {
          setModalError("请选择要上传的图片");
          return;
        }
        uploading = true;
        uploadBtn.disabled = true;
        uploadBtn.textContent = "正在上传…";
        setModalError("");
        try {
          var result = await uploadStudioMedia(file);
          var asset = result.asset || null;
          if (!asset || !asset.sha256) throw new Error("上传结果缺少媒体信息");
          addMediaImage(asset);
          uploading = false;
          uploadBtn.disabled = false;
          uploadBtn.textContent = "上传图片";
          if (typeof options.onSelect === "function") {
            close();
            options.onSelect(asset);
            return;
          }
          selectedSha = asset.sha256;
          selectedId = asset.id || "";
          renderGrid();
        } catch (error) {
          uploading = false;
          uploadBtn.disabled = false;
          uploadBtn.textContent = "上传图片";
          if (error && error.status === 401) {
            close();
            location.replace("/login?next=%2Fstudio");
            return;
          }
          setModalError(humanize(error));
        }
      },
    });
    dialog.appendChild(
      h(
        "div",
        { className: "studio-media-toolbar" },
        searchInput,
        h("div", { className: "studio-media-upload-row" }, fileInput, uploadBtn)
      )
    );
    dialog.appendChild(errorLine);
    dialog.appendChild(grid);
    var footer = h("div", { className: "studio-modal-foot" });
    if (options.allowClear) {
      footer.appendChild(
        h("button", {
          type: "button",
          id: "studio-media-clear",
          text: options.clearLabel || "不使用封面",
          onclick: function () {
            close();
            if (typeof options.onClear === "function") options.onClear();
          },
        })
      );
    }
    footer.appendChild(
      h("span", {
        className: "studio-hint",
        text: "支持 PNG / JPEG / WebP / GIF，单张图片最多 8 MiB。",
      })
    );
    dialog.appendChild(footer);

    document.body.appendChild(backdrop);
    renderGrid();
    try {
      searchInput.focus();
    } catch (_) {}
  }

  function closeMediaPickers() {
    var pickers = document.querySelectorAll(".studio-modal-backdrop");
    for (var i = 0; i < pickers.length; i += 1) {
      if (pickers[i].parentNode) pickers[i].parentNode.removeChild(pickers[i]);
    }
  }

  function renderEditor() {
    if (!state.editorOpen || !state.draft) return null;
    var draft = state.draft;
    var card = h("section", { className: "studio-card studio-editor", id: "studio-editor" });
    card.appendChild(
      h("h2", {
        id: "studio-editor-title",
        text: state.editingId ? "编辑内容" : "新建内容",
      })
    );
    var typeSelect = h("select", {
      id: "studio-type",
      "aria-label": "内容类型",
      onchange: function (event) {
        var nextType = event.target.value;
        draft.typeKey = nextType;
        draft.fields = emptyFieldsFor(nextType);
        render();
      },
    });
    typesForSelect().forEach(function (type) {
      var option = h("option", { value: type.key, text: type.label || type.key });
      if (draft.typeKey === type.key) option.selected = true;
      typeSelect.appendChild(option);
    });
    var titleInput = h("input", {
      id: "studio-title-input",
      type: "text",
      maxlength: "120",
      value: draft.title,
      oninput: function (event) {
        draft.title = event.target.value;
      },
    });
    var slugInput = h("input", {
      id: "studio-slug",
      type: "text",
      maxlength: "80",
      placeholder: "小写字母、数字与单连字符，例如 my-first-post",
      value: draft.slug,
      oninput: function (event) {
        draft.slug = event.target.value;
      },
    });
    var excerptInput = h("textarea", {
      id: "studio-excerpt",
      rows: "2",
      maxlength: "300",
      oninput: function (event) {
        draft.excerpt = event.target.value;
      },
    });
    excerptInput.value = draft.excerpt || "";

    var form = h(
      "form",
      {
        id: "studio-entry-form",
        className: "studio-form",
        onsubmit: function (event) {
          event.preventDefault();
          saveEntry("draft");
        },
      },
      h("div", { className: "studio-field" }, h("label", { for: "studio-type", text: "内容类型" }), typeSelect),
      h("div", { className: "studio-field" }, h("label", { for: "studio-title-input", text: "标题" }), titleInput),
      h("div", { className: "studio-field" }, h("label", { for: "studio-slug", text: "slug" }), slugInput),
      h(
        "div",
        { className: "studio-field" },
        h("label", { for: "studio-excerpt", text: "摘要" }),
        excerptInput
      )
    );

    var typeDef = typeByKey(draft.typeKey);
    var fieldsBox = h("div", { id: "studio-fields", className: "studio-fields" });
    if (typeDef && typeDef.fields && typeDef.fields.length) {
      fieldsBox.appendChild(h("h3", { text: "自定义字段" }));
      typeDef.fields.forEach(function (def) {
        fieldsBox.appendChild(
          fieldInputFor(def, draft.fields ? draft.fields[def.key] : undefined, function (value) {
            if (!draft.fields) draft.fields = {};
            draft.fields[def.key] = value;
          })
        );
      });
    }
    form.appendChild(fieldsBox);

    var termsBox = h("div", { id: "studio-terms", className: "studio-fields" });
    if (state.terms.length) {
      termsBox.appendChild(h("h3", { text: "分类与标签" }));
      ["category", "tag"].forEach(function (taxonomy) {
        var group = state.terms.filter(function (term) {
          return term.taxonomy === taxonomy;
        });
        if (!group.length) return;
        var title = taxonomy === "category" ? "分类" : "标签";
        var row = h("div", { className: "studio-check-group", dataset: { taxonomy: taxonomy } });
        group.forEach(function (term) {
          var checkbox = h("input", { type: "checkbox", value: term.id, id: "studio-term-" + term.id });
          checkbox.checked = (draft.termIds || []).indexOf(term.id) >= 0;
          checkbox.addEventListener("change", function () {
            var ids = (draft.termIds || []).slice();
            if (checkbox.checked) {
              if (ids.indexOf(term.id) < 0) ids.push(term.id);
            } else {
              ids = ids.filter(function (id) {
                return id !== term.id;
              });
            }
            draft.termIds = ids;
          });
          row.appendChild(
            h("label", { className: "studio-check-row", for: "studio-term-" + term.id }, checkbox, h("span", { text: term.name }))
          );
        });
        termsBox.appendChild(h("div", { className: "studio-field" }, h("span", { className: "studio-label", text: title }), row));
      });
    }
    form.appendChild(termsBox);

    var blocksBox = h("div", { className: "studio-blocks", id: "studio-blocks" });
    var previewStatus = h("p", {
      className: "studio-hint studio-preview-status",
      id: "studio-preview-status",
    });
    var previewIssues = h("div", { className: "studio-preview-issues", id: "studio-preview-issues" });
    var previewDoc = h("div", { className: "studio-preview-doc", id: "studio-preview-doc" });

    function renderPreview() {
      var preview = state.preview || EMPTY_PREVIEW;
      previewStatus.textContent =
        preview.statusText || "尚未预览。点击「预览 / 校验」由服务端按块注册表校验并渲染。";
      clearNode(previewIssues);
      clearNode(previewDoc);
      (preview.issues || []).forEach(function (issue) {
        previewIssues.appendChild(
          h("p", {
            className: "studio-preview-issue",
            text: "区块 " + (Number(issue.index) + 1) + "：" + (issue.message || issue.code),
          })
        );
      });
      if (preview.valid && preview.html) previewDoc.innerHTML = preview.html;
    }

    function markPreviewDirty() {
      state.preview = {
        statusText: "内容已修改，请重新预览 / 校验。",
        issues: [],
        html: "",
        valid: null,
      };
      renderPreview();
    }

    function blockField(labelText, control, helpText) {
      return h(
        "div",
        { className: "studio-field studio-block-field" },
        h("label", { text: labelText }),
        control,
        helpText ? h("span", { className: "studio-hint", text: helpText }) : null
      );
    }

    function renderBlockCard(block, index) {
      var type = (block && block.type) || "";
      var blockCard = h("article", {
        className: "studio-block",
        dataset: { blockIndex: String(index), blockType: type },
      });
      function moveBy(delta) {
        var target = index + delta;
        if (target < 0 || target >= draft.blocks.length) return;
        var tmp = draft.blocks[target];
        draft.blocks[target] = draft.blocks[index];
        draft.blocks[index] = tmp;
        markPreviewDirty();
        renderBlocks();
      }
      function removeBlock() {
        draft.blocks.splice(index, 1);
        markPreviewDirty();
        renderBlocks();
      }
      blockCard.appendChild(
        h(
          "div",
          { className: "studio-block-head" },
          h("span", { className: "studio-block-title", text: "区块 " + (index + 1) + " · " + blockLabel(type) }),
          h(
            "div",
            { className: "studio-block-actions" },
            h("button", {
              type: "button",
              className: "studio-block-up",
              text: "上移",
              disabled: index === 0,
              dataset: { blockAction: "up" },
              onclick: function () {
                moveBy(-1);
              },
            }),
            h("button", {
              type: "button",
              className: "studio-block-down",
              text: "下移",
              disabled: index === draft.blocks.length - 1,
              dataset: { blockAction: "down" },
              onclick: function () {
                moveBy(1);
              },
            }),
            h("button", {
              type: "button",
              className: "studio-block-delete",
              text: "删除",
              dataset: { blockAction: "delete" },
              onclick: function () {
                removeBlock();
              },
            })
          )
        )
      );
      var fields = h("div", { className: "studio-block-fields" });
      if (type === "heading") {
        var levelSel = h(
          "select",
          { "aria-label": "级别" },
          h("option", { value: "2", text: "二级标题（##）" }),
          h("option", { value: "3", text: "三级标题（###）" })
        );
        levelSel.value = block.level === 3 ? "3" : "2";
        levelSel.addEventListener("change", function () {
          block.level = Number(levelSel.value) === 3 ? 3 : 2;
          markPreviewDirty();
        });
        var headingInput = h("input", {
          type: "text",
          maxlength: "160",
          "aria-label": "标题文本",
        });
        headingInput.value = block.text || "";
        headingInput.addEventListener("input", function () {
          block.text = headingInput.value;
          markPreviewDirty();
        });
        fields.appendChild(
          h(
            "div",
            { className: "studio-block-row" },
            blockField("级别", levelSel),
            blockField("标题文本", headingInput)
          )
        );
      } else if (type === "paragraph" || type === "quote" || type === "note") {
        var limits = type === "paragraph" ? 2000 : type === "quote" ? 1000 : 500;
        var textLabel = type === "quote" ? "引用内容" : type === "note" ? "提示内容" : "段落内容";
        var textArea = h("textarea", {
          rows: "4",
          maxlength: String(limits),
          className: "studio-block-textarea",
          "aria-label": textLabel,
        });
        textArea.value = block.text || "";
        textArea.addEventListener("input", function () {
          block.text = textArea.value;
          markPreviewDirty();
        });
        fields.appendChild(blockField(textLabel, textArea));
      } else if (type === "list") {
        var orderCheck = h("input", { type: "checkbox" });
        orderCheck.checked = Boolean(block.ordered);
        orderCheck.addEventListener("change", function () {
          block.ordered = orderCheck.checked;
          markPreviewDirty();
        });
        var itemsArea = h("textarea", {
          rows: "4",
          className: "studio-block-textarea",
          placeholder: "每行一个列表项（最多 50 项，每项最多 300 字符）",
          "aria-label": "列表项",
        });
        itemsArea.value = Array.isArray(block.items) ? block.items.join("\n") : "";
        itemsArea.addEventListener("input", function () {
          block.items = itemsArea.value
            .split("\n")
            .map(function (line) {
              return line.trim();
            })
            .filter(function (line) {
              return line.length > 0;
            });
          markPreviewDirty();
        });
        fields.appendChild(
          h("label", { className: "studio-check-row studio-block-check" }, orderCheck, h("span", { text: "有序列表" }))
        );
        fields.appendChild(blockField("列表项", itemsArea, "每行一个列表项；空行会被忽略。"));
      } else if (type === "code") {
        var langInput = h("input", {
          type: "text",
          maxlength: "20",
          placeholder: "可选，如 rust / js",
          "aria-label": "语言标记",
        });
        langInput.value = block.language || "";
        langInput.addEventListener("input", function () {
          var trimmed = langInput.value.trim();
          if (trimmed) block.language = trimmed;
          else delete block.language;
          markPreviewDirty();
        });
        var codeArea = h("textarea", {
          rows: "7",
          maxlength: "8000",
          className: "studio-block-textarea studio-block-code",
          "aria-label": "代码内容",
        });
        codeArea.value = block.text || "";
        codeArea.addEventListener("input", function () {
          block.text = codeArea.value;
          markPreviewDirty();
        });
        fields.appendChild(blockField("语言标记", langInput));
        fields.appendChild(blockField("代码内容", codeArea));
      } else if (type === "image") {
        var sha = blockSha(block);
        var media = findMediaBySha(sha);
        var imageRow = h("div", { className: "studio-image-field" });
        var imagePreview = h("div", { className: "studio-image-preview" });
        if (sha) {
          imagePreview.appendChild(
            h("img", {
              src: media ? media.url : "/media/" + sha,
              alt: block.alt || (media && media.alt) || "",
              loading: "lazy",
            })
          );
          var meta = h("div", { className: "studio-image-meta" });
          meta.appendChild(
            h("strong", { text: media ? media.filename : "当前图片（" + sha.slice(0, 8) + "…）" })
          );
          if (media && media.width && media.height) {
            meta.appendChild(h("span", { className: "studio-hint", text: media.width + " × " + media.height }));
          }
          imagePreview.appendChild(meta);
        } else {
          imagePreview.appendChild(h("p", { className: "studio-hint", text: "尚未选择图片" }));
        }
        imageRow.appendChild(imagePreview);
        imageRow.appendChild(
          h(
            "div",
            { className: "studio-image-actions" },
            h("button", {
              type: "button",
              className: "studio-media-trigger",
              id: "studio-image-choose-" + index,
              text: sha ? "更换图片" : "选择图片",
              onclick: function () {
                openMediaPicker({
                  title: "选择图片",
                  selectedSha: sha,
                  onSelect: function (asset) {
                    block.sha256 = asset.sha256;
                    delete block.src;
                    if (!block.alt && asset.alt) block.alt = asset.alt;
                    markPreviewDirty();
                    renderBlocks();
                  },
                });
              },
            }),
            sha
              ? h("button", {
                  type: "button",
                  text: "移除图片",
                  onclick: function () {
                    block.sha256 = "";
                    markPreviewDirty();
                    renderBlocks();
                  },
                })
              : null
          )
        );
        fields.appendChild(blockField("图片", imageRow));
        var altInput = h("input", {
          type: "text",
          maxlength: "120",
          placeholder: "图片 alt（最多 120 字符）",
          "aria-label": "Alt 文本",
        });
        altInput.value = block.alt || "";
        altInput.addEventListener("input", function () {
          block.alt = altInput.value;
          markPreviewDirty();
        });
        fields.appendChild(blockField("Alt 文本", altInput));
      } else if (type.indexOf("plugin/") === 0) {
        var pluginDef = findPluginBlockDef(type);
        if (pluginDef) {
          fields.appendChild(h("p", { className: "studio-hint", text: pluginDef.title + " — " + pluginDef.purpose }));
          (pluginDef.fields || []).forEach(function (field) {
            var maxChars = field.maxChars || 2000;
            var ctrl = field.multiline
              ? h("textarea", {
                  rows: "3",
                  maxlength: String(maxChars),
                  className: "studio-block-textarea",
                  "aria-label": field.label || field.name,
                })
              : h("input", {
                  type: "text",
                  maxlength: String(maxChars),
                  "aria-label": field.label || field.name,
                });
            ctrl.value = block[field.name] == null ? "" : String(block[field.name]);
            ctrl.addEventListener("input", function () {
              if (ctrl.value === "") delete block[field.name];
              else block[field.name] = ctrl.value;
              markPreviewDirty();
            });
            fields.appendChild(
              blockField(
                (field.label || field.name) + (field.required ? " *" : ""),
                ctrl,
                "字段键：" + field.name + (field.required ? " · 必填" : "")
              )
            );
          });
        } else {
          fields.appendChild(
            h("p", {
              className: "studio-warning",
              text:
                "未知或未启用插件的区块类型：" +
                type +
                "。保存前请删除该区块或重新启用对应插件。",
            })
          );
        }
      } else {
        fields.appendChild(
          h("p", {
            className: "studio-warning",
            text: "不支持的区块类型：" + (type || "（空）") + "。保存前请删除该区块。",
          })
        );
      }
      blockCard.appendChild(fields);
      return blockCard;
    }

    var addBlockType = h("select", {
      id: "studio-add-block",
      "aria-label": "选择要添加的区块类型",
    });
    var coreGroup = h("optgroup", { label: "核心区块" });
    CORE_BLOCKS.forEach(function (item) {
      coreGroup.appendChild(h("option", { value: item.type, text: item.label }));
    });
    addBlockType.appendChild(coreGroup);
    if (state.pluginBlocks.length) {
      var pluginGroup = h("optgroup", { label: "插件自定义块" });
      state.pluginBlocks.forEach(function (def) {
        pluginGroup.appendChild(h("option", { value: def.key, text: def.title + "（" + def.key + "）" }));
      });
      addBlockType.appendChild(pluginGroup);
    }
    var addBlockBtn = h("button", {
      type: "button",
      id: "studio-add-block-btn",
      text: "添加区块",
      onclick: function () {
        if (draft.blocks.length >= 50) {
          setError("正文区块最多 50 个");
          render();
          return;
        }
        draft.blocks.push(createBlock(addBlockType.value));
        markPreviewDirty();
        renderBlocks();
      },
    });

    function renderBlocks() {
      clearNode(blocksBox);
      if (addBlockBtn) addBlockBtn.disabled = draft.blocks.length >= 50;
      if (!draft.blocks.length) {
        blocksBox.appendChild(
          h("p", {
            className: "studio-hint studio-blocks-empty",
            id: "studio-blocks-empty",
            text: "还没有正文区块，从下方选择类型并添加。",
          })
        );
        return;
      }
      draft.blocks.forEach(function (block, index) {
        blocksBox.appendChild(renderBlockCard(block, index));
      });
    }

    var previewBtn = h("button", {
      type: "button",
      id: "studio-preview",
      text: "预览 / 校验",
      onclick: async function () {
        if (previewBtn.disabled) return;
        captureDraft();
        previewBtn.disabled = true;
        previewBtn.textContent = "正在校验…";
        state.preview = {
          statusText: "正在由服务端校验并渲染预览…",
          issues: [],
          html: "",
          valid: null,
        };
        renderPreview();
        try {
          var response = await apiWrite("POST", "/api/studio/content/preview", {
            title: (draft.title || "").trim() || "内容预览",
            description: (draft.excerpt || "").trim(),
            blocks: cloneBlocks(draft.blocks),
          });
          var issues = response.issues || [];
          var valid = Boolean(response.valid);
          state.preview = {
            statusText: valid
              ? "校验通过，共 " + ((response.blocks || []).length) + " 个区块"
              : "校验未通过，共 " + issues.length + " 个问题",
            issues: issues,
            html: valid ? response.html || "" : "",
            valid: valid,
          };
        } catch (error) {
          if (error && error.status === 401) {
            location.replace("/login?next=%2Fstudio");
            return;
          }
          state.preview = {
            statusText: "预览失败：" + humanize(error),
            issues: [],
            html: "",
            valid: null,
          };
        }
        previewBtn.disabled = false;
        previewBtn.textContent = "预览 / 校验";
        renderPreview();
      },
    });

    renderBlocks();
    renderPreview();

    form.appendChild(
      h(
        "div",
        { className: "studio-field studio-blocks-section" },
        h("span", { className: "studio-label", text: "正文区块" }),
        h("p", {
          className: "studio-hint",
          text: "正文由结构化区块组成：段落、标题、列表、引用、代码块、图片、提示框与插件自定义块表单；可先预览 / 校验，保存时由服务端严格校验并按块注册表渲染。",
        }),
        blocksBox,
        h("div", { className: "studio-block-add" }, addBlockType, addBlockBtn),
        h("div", { className: "studio-preview-head" }, previewBtn, previewStatus),
        previewIssues,
        previewDoc
      )
    );

    var featuredBox = h("div", { className: "studio-featured", id: "studio-featured" });
    function renderFeatured() {
      clearNode(featuredBox);
      var media = findMediaById(draft.featuredMediaId);
      var fallback =
        draft.featuredMedia && draft.featuredMedia.id === draft.featuredMediaId ? draft.featuredMedia : null;
      var preview = h("div", { className: "studio-featured-preview" });
      if (draft.featuredMediaId) {
        var sha = (media && media.sha256) || (fallback && fallback.sha256) || draft.featuredMediaSha || "";
        var src = (media && media.url) || (fallback && fallback.url) || (sha ? "/media/" + sha : "");
        if (src) {
          preview.appendChild(
            h("img", {
              src: src,
              alt: (media && media.alt) || (fallback && fallback.alt) || "",
              loading: "lazy",
            })
          );
        }
        var meta = h("div", { className: "studio-image-meta" });
        meta.appendChild(
          h("strong", {
            text: (media && media.filename) || (fallback && fallback.filename) || draft.featuredMediaId,
          })
        );
        if (media && media.width && media.height) {
          meta.appendChild(h("span", { className: "studio-hint", text: media.width + " × " + media.height }));
        }
        preview.appendChild(meta);
      } else {
        preview.appendChild(
          h("p", {
            className: "studio-hint",
            text: "尚未设置封面。点击「选择封面图」从媒体库挑选一张图片。",
          })
        );
      }
      featuredBox.appendChild(preview);
      featuredBox.appendChild(
        h(
          "div",
          { className: "studio-featured-actions" },
          h("button", {
            type: "button",
            id: "studio-featured-choose",
            className: "studio-media-trigger",
            text: draft.featuredMediaId ? "更换封面图" : "选择封面图",
            onclick: function () {
              var current = findMediaById(draft.featuredMediaId);
              var currentFallback =
                draft.featuredMedia && draft.featuredMedia.id === draft.featuredMediaId
                  ? draft.featuredMedia
                  : null;
              openMediaPicker({
                title: "选择封面图",
                selectedId: draft.featuredMediaId || "",
                selectedSha:
                  (current && current.sha256) ||
                  (currentFallback && currentFallback.sha256) ||
                  draft.featuredMediaSha ||
                  "",
                allowClear: Boolean(draft.featuredMediaId),
                clearLabel: "不使用封面",
                onSelect: function (asset) {
                  draft.featuredMediaId = asset.id || "";
                  draft.featuredMedia = asset;
                  draft.featuredMediaSha = asset.sha256 || "";
                  renderFeatured();
                },
                onClear: function () {
                  draft.featuredMediaId = "";
                  draft.featuredMedia = null;
                  draft.featuredMediaSha = "";
                  renderFeatured();
                },
              });
            },
          }),
          draft.featuredMediaId
            ? h("button", {
                type: "button",
                id: "studio-featured-clear",
                text: "移除封面",
                onclick: function () {
                  draft.featuredMediaId = "";
                  draft.featuredMedia = null;
                  draft.featuredMediaSha = "";
                  renderFeatured();
                },
              })
            : null
        )
      );
    }
    renderFeatured();
    form.appendChild(
      h(
        "div",
        { className: "studio-field" },
        h("span", { className: "studio-label", text: "封面图（可选，用于详情页顶部与 og:image）" }),
        featuredBox
      )
    );

    card.appendChild(form);
    card.appendChild(
      h(
        "div",
        { className: "studio-actions" },
        h("button", {
          type: "button",
          id: "studio-save-draft",
          text: state.saving ? "保存中…" : "保存草稿",
          disabled: state.saving,
          onclick: function () {
            saveEntry("draft");
          },
        }),
        h("button", {
          type: "button",
          id: "studio-publish",
          className: "primary",
          text: state.saving ? "保存中…" : state.editingStatus === "published" ? "更新并保持发布" : "保存并发布",
          disabled: state.saving,
          onclick: function () {
            saveEntry("published");
          },
        }),
        h("button", {
          type: "button",
          id: "studio-cancel",
          text: "取消",
          disabled: state.saving,
          onclick: function () {
            closeEditor();
          },
        })
      )
    );
    return card;
  }

  function render() {
    clearNode(root);
    elements = {};
    root.appendChild(renderHeader());
    elements.status = h("p", {
      id: "studio-status",
      className: "studio-status",
      role: "status",
      text: state.loading ? "正在加载…" : state.session.username ? "已登录：" + state.session.username + "。" : "",
    });
    elements.error = h("p", {
      id: "studio-error",
      className: "studio-error",
      role: "alert",
      text: state.error || "",
    });
    elements.notice = h("p", {
      id: "studio-notice",
      className: "studio-notice",
      role: "status",
      text: state.notice || "",
    });
    root.appendChild(elements.status);
    root.appendChild(elements.error);
    root.appendChild(elements.notice);
    root.appendChild(renderToolbar());
    if (state.editorOpen) root.appendChild(renderEditor());
    root.appendChild(renderEntries());
    root.dataset.ready = "true";
  }

  function captureDraft() {
    var draft = state.draft;
    if (!draft) return;
    var title = document.getElementById("studio-title-input");
    var slug = document.getElementById("studio-slug");
    var excerpt = document.getElementById("studio-excerpt");
    var type = document.getElementById("studio-type");
    if (title) draft.title = title.value;
    if (slug) draft.slug = slug.value;
    if (excerpt) draft.excerpt = excerpt.value;
    if (type) draft.typeKey = type.value;
  }

  function buildPayload(status) {
    var draft = state.draft;
    var typeDef = typeByKey(draft.typeKey);
    var fields = {};
    if (typeDef && typeDef.fields) {
      typeDef.fields.forEach(function (def) {
        var raw = draft.fields ? draft.fields[def.key] : undefined;
        if (def.kind === "boolean") {
          fields[def.key] = Boolean(raw);
        } else if (def.kind === "number") {
          if (raw === undefined || raw === null || String(raw).trim() === "") return;
          var num = Number(raw);
          if (!isFinite(num)) throw { code: "content.fields", message: "字段「" + def.label + "」必须是数字" };
          fields[def.key] = num;
        } else {
          var text = raw == null ? "" : String(raw).trim();
          if (!text) return;
          fields[def.key] = text;
        }
      });
    }
    return {
      typeKey: draft.typeKey,
      title: (draft.title || "").trim(),
      slug: (draft.slug || "").trim(),
      excerpt: (draft.excerpt || "").trim(),
      blocks: cloneBlocks(draft.blocks || []),
      fields: fields,
      termIds: (draft.termIds || []).slice(),
      featuredMediaId: draft.featuredMediaId || null,
      status: status,
    };
  }

  async function saveEntry(status) {
    if (state.saving) return;
    captureDraft();
    var draft = state.draft;
    if (!draft.title.trim()) {
      setError("请填写标题");
      render();
      return;
    }
    if (!draft.slug.trim()) {
      setError("请填写 slug");
      render();
      return;
    }
    var payload;
    try {
      payload = buildPayload(status);
    } catch (error) {
      setError(humanize(error));
      render();
      return;
    }
    state.saving = true;
    setError("");
    render();
    try {
      var result;
      if (state.editingId) {
        result = await apiWrite(
          "POST",
          "/api/studio/content/entries/" + encodeURIComponent(state.editingId),
          payload
        );
      } else {
        result = await apiWrite("POST", "/api/studio/content/entries", payload);
      }
      state.saving = false;
      var saved = result.entry || {};
      closeEditor();
      setNotice(saved.status === "published" ? "内容已发布。" : "草稿已保存。");
      await loadContent();
    } catch (error) {
      state.saving = false;
      setError(humanize(error));
      render();
    }
  }

  function emptyPreview() {
    return { statusText: "", issues: [], html: "", valid: null };
  }

  function resetDraftPreview() {
    state.preview = emptyPreview();
  }

  function openNewEditor() {
    var defaultType = state.types.length ? state.types[0].key : "post";
    state.editorOpen = true;
    state.editingId = null;
    state.editingStatus = "draft";
    state.draft = {
      typeKey: defaultType,
      title: "",
      slug: "",
      excerpt: "",
      blocks: [],
      fields: emptyFieldsFor(defaultType),
      termIds: [],
      featuredMediaId: "",
      featuredMedia: null,
      featuredMediaSha: "",
    };
    resetDraftPreview();
    setError("");
    state.notice = "";
    render();
    var titleInput = document.getElementById("studio-title-input");
    if (titleInput) titleInput.focus();
  }

  async function openEditor(entryId) {
    setError("");
    state.notice = "";
    try {
      var data = await apiGet("/api/studio/content/entries/" + encodeURIComponent(entryId));
      var entry = data.entry;
      if (!entry) throw { code: "content.not-found", message: "内容不存在" };
      var blocks = [];
      (Array.isArray(entry.blocks) ? entry.blocks : []).forEach(function (block) {
        var normalized = normalizeBlockForEdit(block);
        if (normalized) blocks.push(normalized);
      });
      state.editorOpen = true;
      state.editingId = entry.id;
      state.editingStatus = entry.status || "draft";
      state.draft = {
        typeKey: entry.typeKey,
        title: entry.title || "",
        slug: entry.slug || "",
        excerpt: entry.excerpt || "",
        blocks: blocks,
        fields: entry.fields || emptyFieldsFor(entry.typeKey),
        termIds: entry.termIds || [],
        featuredMediaId: entry.featuredMediaId || "",
        featuredMedia: entry.featuredMedia || null,
        featuredMediaSha: (entry.featuredMedia && entry.featuredMedia.sha256) || "",
      };
      resetDraftPreview();
      render();
      var editor = document.getElementById("studio-editor");
      if (editor && editor.scrollIntoView) {
        try {
          editor.scrollIntoView({ block: "start" });
        } catch (_) {}
      }
    } catch (error) {
      setError(humanize(error));
      render();
    }
  }

  function closeEditor() {
    closeMediaPickers();
    state.editorOpen = false;
    state.editingId = null;
    state.draft = null;
    state.saving = false;
    resetDraftPreview();
    render();
  }

  async function changeStatus(entryId, status) {
    setError("");
    state.notice = "";
    try {
      await apiWrite(
        "POST",
        "/api/studio/content/entries/" + encodeURIComponent(entryId) + "/status",
        { status: status }
      );
      setNotice(status === "published" ? "内容已发布。" : status === "archived" ? "内容已归档。" : "内容已撤回为草稿。");
      await loadContent();
    } catch (error) {
      setError(humanize(error));
      render();
    }
  }

  async function deleteEntry(entry) {
    var ok = window.confirm("确定删除这篇内容？此操作不可恢复。");
    if (!ok) return;
    setError("");
    state.notice = "";
    try {
      await apiWrite("DELETE", "/api/studio/content/entries/" + encodeURIComponent(entry.id), {});
      if (state.editingId === entry.id) closeEditor();
      setNotice("内容已删除。");
      await loadContent();
    } catch (error) {
      setError(humanize(error));
      render();
    }
  }

  async function boot() {
    render();
    try {
      var authenticated = await readSession();
      if (!authenticated) return;
      render();
      await loadContent();
    } catch (error) {
      if (error.status === 401) {
        location.replace("/login?next=%2Fstudio");
        return;
      }
      setError(humanize(error));
      render();
    }
  }

  boot();
})();
