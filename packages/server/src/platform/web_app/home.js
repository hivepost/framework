// HivePost 登录后首页脚本（ADR 0110 S3-A 外置资产；严格 CSP 无内联脚本）。
(function () {
  "use strict";
  var btn = document.getElementById("logout");
  btn.addEventListener("click", async function () {
    try {
      var me = await fetch("/api/auth/me", { credentials: "same-origin" }).then(function (r) {
        return r.json();
      });
      await fetch("/api/auth/logout", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json", "x-hivepost-csrf": me.csrfToken || "" },
        body: "{}",
      });
    } catch (_) {}
    location.replace("/login");
  });
})();
