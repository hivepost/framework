// HivePost 登录/初始化页脚本（ADR 0110 S3-A 外置资产 / S3-C 安装档位与首次体验）。
// 约束：无内联脚本/内联样式/第三方请求；密码不自动填充、不回显、请求结束后清空输入。
(function () {
  "use strict";
  var form = document.getElementById("auth-form");
  var errorBox = document.getElementById("error");
  var progress = document.getElementById("progress");
  var title = document.getElementById("title");
  var sub = document.getElementById("sub");
  var confirmRow = document.getElementById("confirm-row");
  var confirmInput = document.getElementById("confirm");
  var passwordInput = document.getElementById("password");
  var setupTokenRow = document.getElementById("setup-token-row");
  var setupTokenInput = document.getElementById("setup-token");
  var profileRow = document.getElementById("profile-row");
  var agentRow = document.getElementById("agent-row");
  var agentCheckbox = document.getElementById("agent-workbench");
  var workspaceNameRow = document.getElementById("workspace-name-row");
  var workspaceNameInput = document.getElementById("setup-workspace-name");
  var submit = document.getElementById("submit");
  var totpForm = document.getElementById("totp-form");
  var totpCode = document.getElementById("totp-code");
  var totpSubmit = document.getElementById("totp-submit");
  var challengeId = null;
  var ALLOWED_NEXT = [];
  try {
    ALLOWED_NEXT = JSON.parse(document.body.dataset.allowedNext || "[]");
  } catch (_) {
    ALLOWED_NEXT = [];
  }
  var setup = false;

  function showError(message) {
    errorBox.textContent = message || "请求失败";
    errorBox.hidden = false;
  }

  function hideError() {
    errorBox.hidden = true;
    errorBox.textContent = "";
  }

  function setProgress(message) {
    if (progress) progress.textContent = message || "";
  }

  function setBusy(busy) {
    form.setAttribute("aria-busy", busy ? "true" : "false");
    submit.disabled = Boolean(busy);
    if (totpSubmit) totpSubmit.disabled = Boolean(busy);
    submit.textContent = busy
      ? setup
        ? "正在初始化…"
        : "正在登录…"
      : setup
        ? "创建管理员并开始"
        : "登录";
  }

  function allowedNextPath() {
    var next = new URLSearchParams(location.search).get("next");
    return next && ALLOWED_NEXT.includes(next) ? next : null;
  }

  function safeNextTarget(next, isAdmin, fallback) {
    if (next === "/app" || next === "/app/") return next;
    if (isAdmin && next) return next;
    return fallback;
  }

  function selectedProfile() {
    var checked = document.querySelector('input[name="install-profile"]:checked');
    return checked && checked.value ? checked.value : "personal";
  }

  function applyProfileDefaults(profile) {
    if (agentCheckbox) agentCheckbox.checked = profile !== "blank";
    if (workspaceNameRow) workspaceNameRow.classList.toggle("hidden", profile === "blank");
    if (workspaceNameInput) {
      workspaceNameInput.placeholder =
        profile === "team" ? "团队工作区" : profile === "personal" ? "我的工作区" : "";
    }
  }

  function bindProfileCards() {
    var radios = document.querySelectorAll('input[name="install-profile"]');
    Array.prototype.forEach.call(radios, function (radio) {
      radio.addEventListener("change", function () {
        if (radio.checked) applyProfileDefaults(radio.value);
      });
    });
  }

  async function loadMode() {
    try {
      var res = await fetch("/api/auth/me", { credentials: "same-origin" });
      var data = await res.json();
      if (data.authenticated && data.redirectTo) {
        var next = allowedNextPath();
        var isAdmin = Boolean(data.user && data.user.instanceAdmin);
        location.replace(safeNextTarget(next, isAdmin, data.redirectTo));
        return;
      }
      setup = Boolean(data.setupRequired);
      if (setup) {
        title.textContent = "初始化管理员账号";
        sub.textContent =
          "首次启动：没有默认账号密码，请创建第一个实例管理员，并选择安装档位与是否安装 Agent 工作台插件。";
        confirmRow.classList.remove("hidden");
        setupTokenRow.classList.remove("hidden");
        profileRow.classList.remove("hidden");
        agentRow.classList.remove("hidden");
        workspaceNameRow.classList.remove("hidden");
        passwordInput.setAttribute("autocomplete", "new-password");
        submit.textContent = "创建管理员并开始";
        applyProfileDefaults(selectedProfile());
      } else {
        setBusy(false);
      }
    } catch (_) {
      // 读取失败保持登录表单可用。
    }
  }

  bindProfileCards();

  form.addEventListener("submit", async function (event) {
    event.preventDefault();
    hideError();
    var username = document.getElementById("username").value.trim();
    var password = passwordInput.value;
    if (!username || !password) {
      showError("请输入用户名和密码");
      return;
    }
    if (setup && password !== confirmInput.value) {
      showError("两次输入的密码不一致");
      return;
    }
    var payload = { username: username, password: password };
    var headers = { "content-type": "application/json" };
    if (setup) {
      var profile = selectedProfile();
      payload.installProfile = profile;
      payload.agentWorkbench = Boolean(agentCheckbox && agentCheckbox.checked);
      if (profile !== "blank" && workspaceNameInput && workspaceNameInput.value.trim()) {
        payload.workspaceName = workspaceNameInput.value.trim();
      }
      var setupToken = setupTokenInput ? setupTokenInput.value.trim() : "";
      if (setupToken) headers["X-Hivepost-Setup-Token"] = setupToken;
    }
    hideError();
    setProgress(setup ? "正在创建管理员与初始化工作区…" : "正在登录…");
    setBusy(true);
    try {
      var res = await fetch(setup ? "/api/auth/setup" : "/api/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: headers,
        body: JSON.stringify(payload),
      });
      var data = {};
      try {
        data = await res.json();
      } catch (_) {}
      passwordInput.value = "";
      confirmInput.value = "";
      if (setupTokenInput) setupTokenInput.value = "";
      if (!res.ok) {
        showError(data.error || "请求失败（HTTP " + res.status + "）");
        setProgress("");
        return;
      }
      if (!setup && data.mfaRequired && data.challengeId) {
        challengeId = data.challengeId;
        form.classList.add("hidden");
        if (totpForm) totpForm.classList.remove("hidden");
        if (totpCode) {
          totpCode.value = "";
          totpCode.focus();
        }
        setProgress("密码校验通过，请输入认证器中的 6 位验证码或一个恢复码。");
        return;
      }
      if (setup && data.agentWorkbench && data.agentWorkbench.installFailed) {
        setProgress("初始化完成；Agent 工作台安装失败，可在管理后台重试。");
      } else {
        setProgress("初始化完成，正在进入工作台…");
      }
      var next = allowedNextPath();
      var isAdmin = Boolean(data.user && data.user.instanceAdmin);
      var target = safeNextTarget(next, isAdmin, data.redirectTo || "/");
      location.replace(target);
    } catch (err) {
      showError(err && err.message ? err.message : "网络错误");
      setProgress("");
    } finally {
      setBusy(false);
    }
  });

  if (totpForm) {
    totpForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      hideError();
      var code = totpCode ? totpCode.value.trim() : "";
      if (!challengeId) {
        showError("MFA 挑战已失效，请重新登录");
        return;
      }
      if (!code) {
        showError("请输入 6 位验证码或恢复码");
        return;
      }
      setProgress("正在验证…");
      setBusy(true);
      try {
        var res = await fetch("/api/auth/login/totp", {
          method: "POST",
          credentials: "same-origin",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ challengeId: challengeId, code: code }),
        });
        var data = {};
        try {
          data = await res.json();
        } catch (_) {}
        if (totpCode) totpCode.value = "";
        if (!res.ok) {
          if (data.code === "auth.totp-challenge") {
            challengeId = null;
            totpForm.classList.add("hidden");
            form.classList.remove("hidden");
            showError(data.error || "MFA 挑战已失效，请重新登录");
            setProgress("");
            passwordInput.focus();
            return;
          }
          showError(data.error || "验证失败（HTTP " + res.status + "）");
          setProgress("");
          return;
        }
        setProgress("验证通过，正在进入…");
        var next = allowedNextPath();
        var isAdmin = Boolean(data.user && data.user.instanceAdmin);
        var target = safeNextTarget(next, isAdmin, data.redirectTo || "/");
        location.replace(target);
      } catch (err) {
        showError(err && err.message ? err.message : "网络错误");
        setProgress("");
      } finally {
        setBusy(false);
      }
    });
  }

  loadMode();
})();
