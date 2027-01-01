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
  var forgotLink = document.getElementById("forgot-link");
  var resetRequestForm = document.getElementById("reset-request-form");
  var resetRequestIdentifier = document.getElementById("reset-identifier");
  var resetRequestError = document.getElementById("reset-request-error");
  var resetRequestProgress = document.getElementById("reset-request-progress");
  var resetRequestSubmit = document.getElementById("reset-request-submit");
  var resetRequestBack = document.getElementById("reset-request-back");
  var resetConfirmForm = document.getElementById("reset-confirm-form");
  var resetPassword = document.getElementById("reset-password");
  var resetPasswordConfirm = document.getElementById("reset-password-confirm");
  var resetConfirmError = document.getElementById("reset-confirm-error");
  var resetConfirmProgress = document.getElementById("reset-confirm-progress");
  var resetConfirmSubmit = document.getElementById("reset-confirm-submit");
  var resetConfirmBack = document.getElementById("reset-confirm-back");
  var resetToken = new URLSearchParams(location.search).get("reset") || "";
  var returnToTenant = (new URLSearchParams(location.search).get("returnToTenant") || "").trim();
  var langToggle = document.getElementById("lang-toggle");
  if (langToggle) {
    if (window.HivePostI18n) langToggle.textContent = window.HivePostI18n.label();
    langToggle.addEventListener("click", function () {
      if (window.HivePostI18n) window.HivePostI18n.toggle();
    });
  }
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
    if (next === "/workspace") return next;
    if (next === "/account") return next;
    if (next === "/studio") return next;
    if (isAdmin && next === "/console") return next;
    return fallback;
  }

  // 租户主机登录闭环：登录成功后以主域名会话 + CSRF 签发一次性交接 code，再以跨源表单 POST
  // 到服务端返回的 targetHost（禁止用 URL 参数拼主机，防 open redirect）的 `/_handoff` 落地。
  // code 只放在表单请求体（不进入 URL/查询串/Referrer）；任何一步失败返回 false 由调用方回落原逻辑。
  async function handoffToTenant(tenant, csrfToken) {
    var form = null;
    try {
      var res = await fetch("/api/auth/handoff", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "content-type": "application/json",
          "X-Hivepost-CSRF": csrfToken,
        },
        body: JSON.stringify({ targetHost: tenant }),
      });
      var data = {};
      try {
        data = await res.json();
      } catch (_) {}
      if (!res.ok || !data.code || !data.targetHost) return false;
      var targetHost = String(data.targetHost);
      if (!/^[a-z0-9.-]+(?::\d+)?$/.test(targetHost)) return false;
      form = document.createElement("form");
      form.method = "POST";
      form.action = location.protocol + "//" + targetHost + "/_handoff";
      form.hidden = true;
      var input = document.createElement("input");
      input.type = "hidden";
      input.name = "code";
      input.value = String(data.code);
      form.appendChild(input);
      document.body.appendChild(form);
      form.submit();
      return true;
    } catch (_) {
      if (form && form.parentNode) form.parentNode.removeChild(form);
      return false;
    }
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

  function showBox(el, message, visible) {
    if (!el) return;
    el.textContent = visible ? (message || "") : "";
    el.hidden = !visible;
  }

  function showResetConfirm() {
    form.classList.add("hidden");
    if (totpForm) totpForm.classList.add("hidden");
    if (forgotLink) forgotLink.classList.add("hidden");
    if (resetRequestForm) resetRequestForm.classList.add("hidden");
    if (resetConfirmForm) resetConfirmForm.classList.remove("hidden");
    title.textContent = "设置新密码";
    sub.textContent = "通过邮件中的一次性链接设置新登录密码。";
    setProgress("");
    if (resetPassword) {
      resetPassword.value = "";
      resetPassword.focus();
    }
  }

  function showForgotRequest() {
    hideError();
    form.classList.add("hidden");
    if (totpForm) totpForm.classList.add("hidden");
    if (forgotLink) forgotLink.classList.add("hidden");
    if (resetConfirmForm) resetConfirmForm.classList.add("hidden");
    if (resetRequestForm) resetRequestForm.classList.remove("hidden");
    showBox(resetRequestError, "", false);
    if (resetRequestProgress) resetRequestProgress.textContent = "";
    if (resetRequestIdentifier) resetRequestIdentifier.focus();
  }

  function showLoginForm() {
    if (resetRequestForm) resetRequestForm.classList.add("hidden");
    if (resetConfirmForm) resetConfirmForm.classList.add("hidden");
    form.classList.remove("hidden");
    if (forgotLink) forgotLink.classList.remove("hidden");
    title.textContent = "登录 " + (document.documentElement.getAttribute("data-brand") || "HivePost");
    sub.textContent = "请输入账号与密码。";
    setProgress("");
    hideError();
  }

  if (forgotLink) {
    forgotLink.addEventListener("click", showForgotRequest);
  }
  if (resetRequestBack) {
    resetRequestBack.addEventListener("click", showLoginForm);
  }
  if (resetConfirmBack) {
    resetConfirmBack.addEventListener("click", showLoginForm);
  }
  if (resetRequestForm) {
    resetRequestForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      showBox(resetRequestError, "", false);
      if (resetRequestProgress) resetRequestProgress.textContent = "";
      var identifier = resetRequestIdentifier ? resetRequestIdentifier.value.trim() : "";
      if (!identifier) {
        showBox(resetRequestError, "请输入用户名或邮箱", true);
        return;
      }
      if (resetRequestSubmit) resetRequestSubmit.disabled = true;
      if (resetRequestProgress) resetRequestProgress.textContent = "正在发送…";
      try {
        var res = await fetch("/api/auth/password-reset/request", {
          method: "POST",
          credentials: "same-origin",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ identifier: identifier }),
        });
        var data = {};
        try { data = await res.json(); } catch (_) {}
        if (!res.ok) {
          showBox(resetRequestError, data.error || ("请求失败（HTTP " + res.status + "）"), true);
          if (resetRequestProgress) resetRequestProgress.textContent = "";
          return;
        }
        if (resetRequestProgress) {
          resetRequestProgress.textContent = data.message || "如果该账号绑定了邮箱且站点已启用邮件服务，重置链接已发送，请查收邮件。";
        }
      } catch (err) {
        showBox(resetRequestError, "网络错误，请稍后再试", true);
        if (resetRequestProgress) resetRequestProgress.textContent = "";
      } finally {
        if (resetRequestSubmit) resetRequestSubmit.disabled = false;
      }
    });
  }
  if (resetConfirmForm) {
    resetConfirmForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      showBox(resetConfirmError, "", false);
      if (resetConfirmProgress) resetConfirmProgress.textContent = "";
      var next = resetPassword ? resetPassword.value : "";
      var confirmValue = resetPasswordConfirm ? resetPasswordConfirm.value : "";
      if (!next) {
        showBox(resetConfirmError, "请输入新密码", true);
        return;
      }
      if (next !== confirmValue) {
        showBox(resetConfirmError, "两次输入的新密码不一致", true);
        return;
      }
      if (resetConfirmSubmit) resetConfirmSubmit.disabled = true;
      if (resetConfirmProgress) resetConfirmProgress.textContent = "正在保存新密码…";
      try {
        var res = await fetch("/api/auth/password-reset/confirm", {
          method: "POST",
          credentials: "same-origin",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ token: resetToken, password: next }),
        });
        var data = {};
        try { data = await res.json(); } catch (_) {}
        if (!res.ok) {
          showBox(resetConfirmError, data.error || ("设置失败（HTTP " + res.status + "）"), true);
          if (resetConfirmProgress) resetConfirmProgress.textContent = "";
          return;
        }
        if (resetPassword) resetPassword.value = "";
        if (resetPasswordConfirm) resetPasswordConfirm.value = "";
        resetToken = "";
        try { history.replaceState(null, "", "/login"); } catch (_) {}
        showLoginForm();
        sub.textContent = "密码已重置，请使用新密码登录。";
        passwordInput.focus();
      } catch (err) {
        showBox(resetConfirmError, "网络错误，请稍后再试", true);
        if (resetConfirmProgress) resetConfirmProgress.textContent = "";
      } finally {
        if (resetConfirmSubmit) resetConfirmSubmit.disabled = false;
      }
    });
  }

  async function loadMode() {
    try {
      var res = await fetch("/api/auth/me", { credentials: "same-origin" });
      var data = await res.json();
      if (data.authenticated && data.redirectTo) {
        if (returnToTenant && data.csrfToken) {
          setProgress("正在前往个人站点…");
          if (await handoffToTenant(returnToTenant, data.csrfToken)) return;
        }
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
        if (forgotLink) forgotLink.classList.add("hidden");
        applyProfileDefaults(selectedProfile());
      } else {
        if (forgotLink) forgotLink.classList.remove("hidden");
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
      if (!setup && returnToTenant && data.csrfToken) {
        setProgress("正在前往个人站点…");
        if (await handoffToTenant(returnToTenant, data.csrfToken)) return;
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
        if (returnToTenant && data.csrfToken) {
          setProgress("正在前往个人站点…");
          if (await handoffToTenant(returnToTenant, data.csrfToken)) return;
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

  if (resetToken) {
    showResetConfirm();
  } else {
    loadMode();
  }
})();
