(function () {
  'use strict';
  var status = document.getElementById('status');
  if (!status) return;
  var workspaceId = document.body.getAttribute('data-workspace-id') || '';
  if (!workspaceId) {
    status.textContent = '只读样例页面';
  }
})();
