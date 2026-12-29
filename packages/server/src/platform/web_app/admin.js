// HivePost 实例管理后台脚本（ADR 0110 S3-A 外置资产 / S3-C 档位、插件重试与账号入口）。
// 约束：无内联脚本/内联样式；仅同源 fetch；写请求带 CSRF；错误经 role=alert 提示。
(function () {
  "use strict";
  var tbody = document.getElementById("accounts");
  var profileCurrent = document.getElementById("profile-current");
  var profileForm = document.getElementById("profile-form");
  var profileSave = document.getElementById("profile-save");
  var profileRadios = Array.prototype.slice.call(
    document.querySelectorAll('input[name="installProfile"]')
  );
  var profileOptions = Array.prototype.slice.call(document.querySelectorAll(".profile-option"));
  var legacyNotice = document.getElementById("legacy-notice");
  var pluginsList = document.getElementById("plugins-list");
  var pluginsEmpty = document.getElementById("plugins-empty");
  var agentWarning = document.getElementById("agent-warning");
  var agentWarningText = document.getElementById("agent-warning-text");
  var agentRetry = document.getElementById("agent-retry");
  var adminError = document.getElementById("admin-error");
  var adminStatus = document.getElementById("admin-status");
  var profileSection = document.getElementById("profile-section");
  var pluginsSection = document.getElementById("plugins-section");
  var accountsSection = document.getElementById("accounts-section");
  var opsSection = document.getElementById("ops-section");
  var backupStatusSummary = document.getElementById("backup-status-summary");
  var csrfToken = "";

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function showError(message) {
    adminError.textContent = message || "请求失败";
    adminError.hidden = false;
  }

  function clearError() {
    adminError.hidden = true;
    adminError.textContent = "";
  }

  function showStatus(message) {
    adminStatus.textContent = message || "";
  }

  function setBusy(section, busy) {
    if (section) section.setAttribute("aria-busy", busy ? "true" : "false");
  }

  function profileLabel(profile) {
    if (profile === "personal") return "个人（单工作区）";
    if (profile === "team") return "团队（多工作区/邀请）";
    if (profile === "blank") return "空白（无默认工作区）";
    return profile || "未知";
  }

  function selectedProfile() {
    for (var i = 0; i < profileRadios.length; i += 1) {
      if (profileRadios[i].checked) return profileRadios[i].value;
    }
    return "";
  }

  function syncProfileSelection() {
    var current = profileSection ? profileSection.getAttribute("data-current-profile") || "" : "";
    var chosen = selectedProfile();
    profileOptions.forEach(function (option) {
      var value = option.getAttribute("data-profile") || "";
      option.classList.toggle("is-current", value === current);
      var badge = option.querySelector("[data-profile-badge]");
      if (badge) badge.hidden = value !== current;
    });
    if (profileSave) profileSave.disabled = !chosen || chosen === current;
  }

  async function api(method, path, body) {
    var headers = { Accept: "application/json" };
    if (method !== "GET") {
      headers["Content-Type"] = "application/json";
      headers["X-Hivepost-CSRF"] = csrfToken;
    }
    var response = await fetch(path, {
      method: method,
      credentials: "same-origin",
      headers: headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    var text = await response.text();
    var data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_) {
      data = {};
    }
    if (!response.ok) {
      var error = new Error(data.error || "请求失败（HTTP " + response.status + "）");
      error.code = data.code || "";
      error.status = response.status;
      throw error;
    }
    return data;
  }

  async function fetchCsrf() {
    if (csrfToken) return;
    var me = await fetch("/api/auth/me", { credentials: "same-origin" }).then(function (r) {
      return r.json();
    });
    csrfToken = me.csrfToken || "";
  }

  async function loadProfile() {
    setBusy(profileSection, true);
    try {
      var data = await api("GET", "/api/platform/admin/instance/profile");
      var current = data.installProfile || "team";
      profileRadios.forEach(function (radio) {
        radio.checked = radio.value === current;
      });
      profileSection.setAttribute("data-current-profile", current);
      profileCurrent.textContent =
        "当前档位：" +
        profileLabel(current) +
        (data.defaultWorkspaceId ? " · 默认工作区：" + data.defaultWorkspaceId : " · 尚未创建默认工作区") +
        "。下方可切换档位（不删除数据）。";
      legacyNotice.hidden = !data.legacySeedPresent;
      syncProfileSelection();
      return data;
    } catch (error) {
      profileCurrent.textContent = "读取实例档位失败：" + error.message;
      throw error;
    } finally {
      setBusy(profileSection, false);
    }
  }

  function pluginItem(plugin) {
    var manifest = plugin.manifest || {};
    var li = document.createElement("li");
    li.className = "plugin-item";
    li.dataset.pluginId = manifest.id || "";
    var name = document.createElement("strong");
    name.textContent = (manifest.name || manifest.id || "未知插件") + (manifest.version ? " v" + manifest.version : "");
    var meta = document.createElement("span");
    meta.className = "hint";
    var granted = (plugin.grantedPermissions || []).length;
    meta.textContent =
      " · " +
      (manifest.id || "") +
      " · " +
      (plugin.enabled ? "实例已启用" : "实例未启用") +
      " · 已授权限 " +
      granted +
      " 项";
    li.appendChild(name);
    li.appendChild(meta);
    return li;
  }

  async function loadPlugins(profile) {
    setBusy(pluginsSection, true);
    try {
      var data = await api("GET", "/api/platform/admin/plugins");
      var plugins = data.plugins || [];
      clearNode(pluginsList);
      plugins.forEach(function (plugin) {
        pluginsList.appendChild(pluginItem(plugin));
      });
      pluginsEmpty.hidden = plugins.length > 0;
      var agent = null;
      plugins.forEach(function (plugin) {
        if (plugin.manifest && plugin.manifest.id === "agent-workbench") agent = plugin;
      });
      var selected = Boolean(profile && profile.agentWorkbenchSelected);
      var missing = selected && (!agent || !agent.enabled);
      agentWarning.hidden = !missing;
      if (missing) {
        agentWarningText.textContent = !agent
          ? "已勾选 Agent 工作台但尚未安装（可能初始化时验签失败/包缺失）。可在此重试安装并启用；不会自动授予任何权限。"
          : "已勾选 Agent 工作台但实例尚未启用。可在此重试启用；不会自动授予任何权限。";
      }
      return { plugins: plugins, agent: agent, selected: selected };
    } finally {
      setBusy(pluginsSection, false);
    }
  }

  async function loadAccounts() {
    setBusy(accountsSection, true);
    try {
      var data = await api("GET", "/api/platform/admin/accounts");
      clearNode(tbody);
      (data.accounts || []).forEach(function (account) {
        var tr = document.createElement("tr");
        var usernameTd = document.createElement("td");
        var code = document.createElement("code");
        code.textContent = account.username;
        usernameTd.appendChild(code);
        var adminTd = document.createElement("td");
        adminTd.textContent = account.instanceAdmin ? "是" : "否";
        var rolesTd = document.createElement("td");
        rolesTd.textContent =
          (account.workspaces || [])
            .map(function (workspace) {
              return workspace.name + "（" + workspace.role + "）";
            })
            .join("、") || "无";
        var stateTd = document.createElement("td");
        stateTd.textContent = account.disabled ? "已停用" : "正常";
        tr.appendChild(usernameTd);
        tr.appendChild(adminTd);
        tr.appendChild(rolesTd);
        tr.appendChild(stateTd);
        tbody.appendChild(tr);
      });
    } catch (error) {
      clearNode(tbody);
      var tr = document.createElement("tr");
      var td = document.createElement("td");
      td.colSpan = 4;
      td.textContent = "加载失败：" + error.message;
      tr.appendChild(td);
      tbody.appendChild(tr);
    } finally {
      setBusy(accountsSection, false);
    }
  }

  function formatTimestamp(ms) {
    if (!ms) return "无";
    try {
      return new Date(Number(ms)).toISOString();
    } catch (_) {
      return String(ms);
    }
  }

  async function loadBackupStatus() {
    setBusy(opsSection, true);
    try {
      var data = await api("GET", "/api/platform/admin/ops/backup-status");
      if (!data || !data.configured) {
        backupStatusSummary.textContent =
          "未配置定时备份状态（configured=false）：未发现有效状态文件；请用系统定时器周期调用 hivepost-server-ops backup-scheduled（控制台「设置 → 备份」可生成部署配置）。";
        return;
      }
      backupStatusSummary.textContent =
        "最近尝试：" +
        formatTimestamp(data.lastAttemptAtMs) +
        "（" +
        (data.lastAttemptOk ? "成功" : "失败") +
        "）· 最近成功：" +
        formatTimestamp(data.lastSuccessAtMs) +
        (data.lastFailureCode ? " · 失败码：" + data.lastFailureCode : "") +
        (data.backupId ? " · 备份：" + data.backupId : "") +
        (data.verified === undefined ? "" : " · 校验：" + (data.verified ? "通过" : "未通过")) +
        (data.durationMs === undefined ? "" : " · 耗时 " + data.durationMs + "ms");
    } catch (error) {
      backupStatusSummary.textContent = "读取备份状态失败：" + error.message;
    } finally {
      setBusy(opsSection, false);
    }
  }

  async function retryAgentInstall() {
    clearError();
    showStatus("正在安装并启用 Agent 工作台…");
    agentRetry.disabled = true;
    try {
      await fetchCsrf();
      var current = await api("GET", "/api/platform/admin/plugins");
      var installed = (current.plugins || []).some(function (plugin) {
        return plugin.manifest && plugin.manifest.id === "agent-workbench";
      });
      if (!installed) {
        await api("POST", "/api/platform/admin/plugins/install", { sourceId: "agent-workbench" });
      }
      await api("POST", "/api/platform/admin/plugins/agent-workbench/enable", {});
      showStatus("Agent 工作台已安装并启用（未自动授予任何权限）。");
      var profile = await loadProfile();
      await loadPlugins(profile);
    } catch (error) {
      showStatus("");
      showError("重试安装 Agent 工作台失败：" + error.message);
      try {
        var profileAfter = await loadProfile();
        await loadPlugins(profileAfter);
      } catch (_) {
        // 保留原始错误。
      }
    } finally {
      agentRetry.disabled = false;
    }
  }

  profileRadios.forEach(function (radio) {
    radio.addEventListener("change", syncProfileSelection);
  });

  profileForm.addEventListener("submit", async function (event) {
    event.preventDefault();
    clearError();
    showStatus("");
    var target = selectedProfile();
    if (!target) {
      showError("请先选择一个档位。");
      return;
    }
    profileForm.setAttribute("aria-busy", "true");
    if (profileSave) profileSave.disabled = true;
    try {
      await fetchCsrf();
      await api("PUT", "/api/platform/admin/instance/profile", { installProfile: target });
      showStatus("已切换为「" + profileLabel(target) + "」档位（不会删除或迁移已有数据）。");
      var profile = await loadProfile();
      await loadPlugins(profile);
    } catch (error) {
      showError("切换档位失败：" + error.message);
      syncProfileSelection();
    } finally {
      profileForm.setAttribute("aria-busy", "false");
    }
  });

  agentRetry.addEventListener("click", retryAgentInstall);

  document.getElementById("logout").addEventListener("click", async function () {
    try {
      await fetchCsrf();
      await api("POST", "/api/auth/logout", {});
    } catch (_) {}
    location.replace("/login");
  });

  async function boot() {
    showStatus("");
    try {
      var me = await fetch("/api/auth/me", { credentials: "same-origin" }).then(function (r) {
        return r.json();
      });
      csrfToken = me.csrfToken || "";
    } catch (_) {}
    try {
      var profile = await loadProfile();
      await Promise.all([loadPlugins(profile), loadAccounts(), loadBackupStatus()]);
    } catch (error) {
      showError(error.message || "加载失败");
    }
  }

  boot();
})();
