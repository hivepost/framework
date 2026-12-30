// HivePost 安装向导脚本（WordPress 式：测试数据库连接 → 安装并启动站点）。
// 约束：无内联脚本、无 eval、仅同源 JSON 请求。
(function () {
  "use strict";

  var form = document.getElementById("install-form");
  if (!form) return;
  var dbInput = document.getElementById("database-url");
  var testBtn = document.getElementById("test-db");
  var dbStatus = document.getElementById("db-status");
  var siteName = document.getElementById("site-name");
  var username = document.getElementById("admin-username");
  var email = document.getElementById("admin-email");
  var password = document.getElementById("admin-password");
  var passwordConfirm = document.getElementById("admin-password-confirm");
  var errorBox = document.getElementById("form-error");
  var submitBtn = document.getElementById("submit");
  var busy = false;
  var EMAIL_RE = /^[^\s@]+@[^\s@.]+(\.[^\s@.]+)+$/;
  var langToggle = document.getElementById("lang-toggle");
  if (langToggle) {
    if (window.HivePostI18n) langToggle.textContent = window.HivePostI18n.label();
    langToggle.addEventListener("click", function () {
      if (window.HivePostI18n) window.HivePostI18n.toggle();
    });
  }

  function setStatus(el, text, kind) {
    el.textContent = text || "";
    el.className = "status" + (kind ? " " + kind : "");
  }

  function showError(message) {
    errorBox.textContent = message || "";
    errorBox.hidden = !message;
  }

  function setBusy(value) {
    busy = value;
    testBtn.disabled = value;
    submitBtn.disabled = value;
    dbInput.disabled = value;
  }

  async function postJson(path, payload) {
    var response = await fetch(path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify(payload),
    });
    var data = null;
    try {
      data = await response.json();
    } catch (_) {
      data = null;
    }
    if (!response.ok) {
      var message = (data && data.error) || "请求失败（HTTP " + response.status + "）";
      var code = data && data.code ? "（" + data.code + "）" : "";
      throw new Error(message + code);
    }
    return data || {};
  }

  testBtn.addEventListener("click", async function () {
    if (busy) return;
    showError("");
    var url = dbInput.value.trim();
    if (!url) {
      setStatus(dbStatus, "请先填写数据库连接串。", "err");
      dbInput.focus();
      return;
    }
    setBusy(true);
    setStatus(dbStatus, "正在连接数据库…", "");
    try {
      var result = await postJson("/api/install/test-db", { databaseUrl: url });
      var text = "连接成功（" + (result.target || "数据库") + "）";
      if (result.initialized) {
        text += " · 注意：这个库已有站点数据，请换一个空库，或直接使用已有站点的配置";
      }
      setStatus(dbStatus, text, result.initialized ? "err" : "ok");
    } catch (err) {
      setStatus(dbStatus, "连接失败：" + (err && err.message ? err.message : String(err)), "err");
    } finally {
      setBusy(false);
    }
  });

  form.addEventListener("submit", async function (event) {
    event.preventDefault();
    if (busy) return;
    showError("");
    var url = dbInput.value.trim();
    var name = siteName.value.trim();
    var user = username.value.trim();
    var mail = email.value.trim();
    var pass = password.value;
    if (!url) {
      showError("请填写数据库连接串。");
      dbInput.focus();
      return;
    }
    if (!name) {
      showError("请填写站点名称。");
      siteName.focus();
      return;
    }
    if (!user) {
      showError("请填写用户名。");
      username.focus();
      return;
    }
    if (!EMAIL_RE.test(mail)) {
      showError("请填写正确的电子邮箱，例如 you@example.com。");
      email.focus();
      return;
    }
    if (!pass) {
      showError("请填写密码。");
      password.focus();
      return;
    }
    if (pass !== passwordConfirm.value) {
      showError("两次输入的密码不一致。");
      passwordConfirm.focus();
      return;
    }
    setBusy(true);
    submitBtn.textContent = "正在安装…";
    try {
      var result = await postJson("/api/install/run", {
        databaseUrl: url,
        siteName: name,
        adminUsername: user,
        adminEmail: mail,
        adminPassword: pass,
      });
      submitBtn.textContent = "安装完成，正在进入登录页…";
      setStatus(dbStatus, "", "");
      window.location.href = (result && result.next) || "/login";
    } catch (err) {
      submitBtn.textContent = "安装并启动站点";
      setBusy(false);
      showError("安装失败：" + (err && err.message ? err.message : String(err)));
    }
  });
})();
