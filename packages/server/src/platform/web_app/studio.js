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

  var state = {
    session: {
      accountId: "",
      username: "",
      instanceAdmin: false,
      csrfToken: "",
    },
    types: [],
    terms: [],
    entries: [],
    filters: { type: "", status: "", q: "" },
    loading: false,
    saving: false,
    error: "",
    notice: "",
    editorOpen: false,
    editingId: null,
    editingStatus: "draft",
    draft: null,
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
    return state.session.username
      ? "/space/" + encodeURIComponent(state.session.username)
      : "/workspace";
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
      "content.body": "正文格式校验未通过，请检查标记语法",
      "content.term": "分类/标签选择不合法",
      "content.not-found": "内容不存在或不属于当前账号",
      "content.type": "内容类型不存在或不合法",
      "content.status": "内容状态不合法",
      "content.request": "请求格式不合法",
    };
    if (code === "content.fields" && error && error.message) return error.message;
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

    var bodyInput = h("textarea", {
      id: "studio-body",
      rows: "14",
      maxlength: "20000",
      spellcheck: "false",
      placeholder: "支持轻量标记：## 标题、### 小标题、> 引用、- 列表、1. 列表、``` 代码块、:::plugin/<插件>/<块> 字段行 :::",
      oninput: function (event) {
        draft.body = event.target.value;
      },
    });
    bodyInput.value = draft.body || "";
    form.appendChild(
      h(
        "div",
        { className: "studio-field" },
        h("label", { for: "studio-body", text: "正文" }),
        bodyInput,
        h("p", {
          className: "studio-hint",
          text: "正文保存时由服务端解析为结构化区块并校验；不需要修改时保持原样即可。",
        })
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
    var body = document.getElementById("studio-body");
    var type = document.getElementById("studio-type");
    if (title) draft.title = title.value;
    if (slug) draft.slug = slug.value;
    if (excerpt) draft.excerpt = excerpt.value;
    if (body) draft.body = body.value;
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
      body: draft.body || "",
      fields: fields,
      termIds: (draft.termIds || []).slice(),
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
      body: "",
      fields: emptyFieldsFor(defaultType),
      termIds: [],
    };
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
      state.editorOpen = true;
      state.editingId = entry.id;
      state.editingStatus = entry.status || "draft";
      state.draft = {
        typeKey: entry.typeKey,
        title: entry.title || "",
        slug: entry.slug || "",
        excerpt: entry.excerpt || "",
        body: entry.body || "",
        fields: entry.fields || emptyFieldsFor(entry.typeKey),
        termIds: entry.termIds || [],
      };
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
    state.editorOpen = false;
    state.editingId = null;
    state.draft = null;
    state.saving = false;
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
