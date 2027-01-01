// HivePost Web 工作台（ADR 0107 最小只读闭环 + ADR 0110 S3-A 写入基础）。
// 约束：无内联脚本/内联样式/第三方资源；设备私钥与 WK 只存在 WASM 内存；
// 仅 IndexedDB 存口令密封 keystore 与公开 ClientState；恢复码/明文仅短暂存在于
// 内存与用户显式展示/下载路径，锁定/确认/切换即清理。
(function () {
  "use strict";

  var BRAND = (document.documentElement && document.documentElement.dataset && document.documentElement.dataset.brand) || "HivePost";
  var DB_NAME = "hivepost-web";
  var DB_VERSION = 1;
  var LOCK_CHANNEL = "hivepost-web-lock/v1";
  var IDLE_LOCK_MS = 15 * 60 * 1000;
  var CLIENT_STATE_FORMAT = "hivepost-workspace-client-state";
  var CLIENT_SCHEMA = 1;
  var DEVICE_REQUEST_FORMAT = "hivepost-device-credential-request";
  var RECOVERY_CODES_FILE_FORMAT = "hivepost-workspace-recovery-codes";
  var OBJECT_TYPES = [
    "record_meta",
    "version_body",
    "asset",
    "evidence_meta",
    "fact_segment",
    "sync_envelope",
    "other",
  ];
  var OBJECT_KEY_PREFIXES = ["record", "version", "asset", "evidence", "fact", "sync", "other"];
  var WRITE_ROLES = ["workspace_owner", "workspace_admin", "workspace_editor"];
  var ROLE_LABELS = {
    workspace_owner: "所有者",
    workspace_admin: "管理员",
    workspace_editor: "编辑者",
    workspace_viewer: "查看者",
  };

  var appRoot = document.getElementById("app");
  if (!appRoot) return;
  // 同一 app.js 承载两个视图：`/account`（账户设置：账号与安全/2FA/隐私导出）与
  // `/workspace`（工作区/首次体验/保险柜）；服务端在页面壳上写入 data-view。
  var VIEW_ATTR = appRoot.getAttribute("data-view") || "";
  var APP_VIEW =
    VIEW_ATTR === "account" || location.pathname === "/account" ? "account" : "workspace";
  var IS_ACCOUNT_VIEW = APP_VIEW === "account";
  function memberSpacePath() {
    var name =
      session && session.publicHandle
        ? String(session.publicHandle)
        : session && session.username
          ? String(session.username)
          : "";
    return name ? "/space/" + encodeURIComponent(name) : "/workspace";
  }

  var session = {
    accountId: null,
    username: "",
    publicHandle: "",
    csrfToken: null,
    installProfile: "team",
    defaultWorkspaceId: null,
    agentWorkbenchInstalled: false,
    instanceAdmin: false,
    passwordChangeRequired: false,
    totpEnabled: false,
  };
  var local = {
    sealedKeystore: null,
    state: null,
    unlocked: false,
    deviceStatus: null,
    bundleInfo: null,
    workspaces: [],
    selectedWorkspaceId: null,
    memberRole: null,
    directoryHead: null,
    directorySha256: null,
    objects: [],
    objectPlaintext: null,
    objectViewKey: null,
    recoveryMaterial: null,
    accountRoot: null,
    pluginList: null,
    recoverySaved: false,
    agentWorkspaceEnabled: false,
    vaultPanelOpen: false,
    vaultEnabled: false,
    vaultConfirmOpen: false,
    ordinaryWorkspaces: [],
    selectedOrdinaryId: null,
    ordinaryDetail: null,
    loading: false,
    restricted: null,
    totpEnrollment: null,
    totpSetupOpen: false,
    accountProfile: null,
    accountProfileError: "",
    profileAvatarDraft: null,
    domainRequests: null,
    domainRequestsError: "",
    domainRequestDns: null,
    agent: {
      loading: false,
      loaded: false,
      overview: null,
      conversations: [],
      activeId: null,
      conversation: null,
      error: "",
      notice: "",
      busy: false,
      streaming: null,
    },
  };
  var wasm = null;
  var idleTimer = null;
  var lockChannel = null;
  var elements = {};

  class AppError extends Error {
    constructor(code, message, status) {
      super(message || code);
      this.code = code || "workspace.unsupported";
      this.status = status || 0;
    }
  }

  function humanize(error) {
    var code = error && error.code ? error.code : "";
    var map = {
      "auth.required": "登录会话已失效，请重新登录后继续",
      "auth.csrf": "页面会话校验失败，请刷新后重试",
      "workspace.keystore-unseal": "本地密钥口令不正确",
      "workspace.keystore": "本地密钥文件损坏或口令非法",
      "workspace.approval-denied": "安全码不一致，未登记设备",
      "workspace.device-credential": "设备凭证/请求/目录包校验失败",
      "workspace.device-revoked": "当前设备尚未加入工作区目录或已被撤销，请联系 Owner/Admin 处理",
      "workspace.forbidden": "当前账号没有该工作区权限",
      "workspace.directory": "工作区目录链校验失败",
      "workspace.key-envelope": "密钥信封校验失败",
      "workspace.key-unavailable": "当前设备未获得当前 epoch 的信封",
      "workspace.history-denied": "当前设备未获得该历史内容的密钥信封",
      "workspace.object": "对象密文校验失败、内容已损坏或对象不存在",
      "workspace.object-conflict": "该对象键已存在或已删除（对象不可覆盖；请使用新键另存为新版本）",
      "workspace.object-too-large": "对象或文件过大（上限约 16 MiB）",
      "workspace.rotation-pending": "密钥轮换未完成，当前只读；请先完成轮换",
      "workspace.quota": "工作区配额已超限",
      "workspace.unsupported": "当前操作不受支持",
      "workspace.http": "请求失败，请稍后重试",
      "workspace.request": "设备请求签名校验失败",
      "workspace.request-replay": "请求已被使用，请重试",
      "workspace.state": "本地工作区状态不存在或尚未解锁",
      "workspace.state-exists": "本地工作区状态已存在",
      "workspace.recovery": "恢复包/恢复码校验失败或缺少恢复材料",
      "workspace.recovery-claim": "恢复准入提交失败或响应不一致",
      "workspace.recovery-denied": "恢复被阻断：目录中仍有本账号可用的 Owner/Admin 设备，请先手动撤销后再试",
      "workspace.recovery-conflict": "恢复状态冲突（非恢复轮换或新设备已在目录中）",
      "workspace.invite-pending": "邀请不在可接受状态或尚未满足接受条件",
      "workspace.last-owner": "工作区至少需要保留一个 Owner 成员/设备",
      "workspace.mode": "当前安装档位不允许该操作",
      "workspace.deleted": "工作区已删除或内容访问已受限",
      "workspace.plugin": "插件配置或权限不合法",
      "workspace.plugin-not-installed": "插件未在实例级安装",
      "account.root-recovery": "账号根恢复套件口令错误、文件损坏或与服务端已登记根不一致",
      "auth.forbidden": "当前账号无权访问该管理接口",
      "auth.password-policy": "口令不符合安全策略（长度、常见弱口令或包含账号信息）",
      "auth.password-change-required": "需先按新口令策略修改口令后才能继续",
      "auth.totp-invalid": "验证码或恢复码不正确",
      "auth.totp-challenge": "MFA 挑战已失效，请重新登录",
      "auth.totp-state": "TOTP 状态冲突（已启用/未启用或需走运维重置）",
      "workspace.export": "工作区导出/导入包格式、口令或大小非法（单文件上限 256 MiB）",
      "workspace.export-incomplete": "当前设备缺少部分保留 epoch 的工作区密钥，无法完成完整导出",
      "privacy.account-not-found": "账号不存在",
      "privacy.too-large": "隐私导出数据超过 32 MiB 上限",
      "privacy.db": "隐私导出数据库操作失败",
      "privacy.export": "隐私导出归档生成失败",
      "plugin.delisted": "插件已下架，禁止安装/启用",
      "plugin.advisory.blocked": "插件存在严重安全公告，已阻止操作",
      "platform.unavailable": "服务暂时不可用，请稍后重试",
      "agent.not-found": "对话或运行不存在（或无权访问）",
      "agent.gateway-unconfigured": "模型网关尚未由实例管理员配置",
      "agent.read-only": "Agent 配置由实例管理员维护，成员只读",
      "agent.run-active": "对话有进行中或待审批的运行，请先处理",
      "agent.busy": "上一次运行仍在进行中，请稍候",
      "agent.message": "消息内容不能为空或超过长度/字符限制",
      "agent.title": "对话标题需为 1–40 个字符且不含控制字符",
      "agent.conversation-full": "对话消息已达上限，请新建对话",
      "agent.too-many-conversations": "对话数量已达上限，请先删除旧对话",
      "agent.internal": "Agent 请求失败，请稍后重试",
    };
    if (code && map[code]) return map[code];
    if (error && error.message) return error.message;
    return "操作失败，请重试";
  }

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
        } else if (key === "onclick" || key === "onsubmit") {
          node.addEventListener(key === "onclick" ? "click" : "submit", value);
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

  function setStatus(message, kind) {
    if (!elements.status) return;
    elements.status.textContent = message || "";
    elements.status.dataset.kind = kind || "info";
  }

  function setError(message) {
    if (!elements.error) return;
    elements.error.textContent = message || "";
  }

  function randomNonceHex(bytes) {
    var buf = new Uint8Array(bytes);
    crypto.getRandomValues(buf);
    return Array.prototype.map.call(buf, function (b) {
      return b.toString(16).padStart(2, "0");
    }).join("");
  }

  function bytesToBase64(bytes) {
    var chunk = 0x8000;
    var parts = [];
    for (var i = 0; i < bytes.length; i += chunk) {
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + chunk)));
    }
    return btoa(parts.join(""));
  }

  function base64ToBytes(text) {
    var binary = atob(text);
    var out = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
    return out;
  }

  function downloadBytes(filename, bytes, mime, sensitive) {
    var blob = new Blob([bytes], { type: mime || "application/octet-stream" });
    var url = URL.createObjectURL(blob);
    var a = h("a", { href: url, download: filename });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(
      function () {
        URL.revokeObjectURL(url);
      },
      sensitive ? 0 : 1000
    );
  }

  function downloadPublicJson(filename, value) {
    downloadBytes(
      filename,
      new TextEncoder().encode(JSON.stringify(value)),
      "application/json",
      false
    );
  }

  function sanitizeFileTail(name) {
    var base = String(name || "file").split(/[\\/]/).pop() || "file";
    var cleaned = base.replace(/[^A-Za-z0-9._:-]/g, "-").replace(/^-+/, "");
    if (!cleaned) cleaned = "file";
    return cleaned.slice(0, 120);
  }

  function isValidObjectKey(key) {
    if (!key || key.length > 160) return false;
    var parts = key.split("/");
    if (parts.length !== 2) return false;
    if (OBJECT_KEY_PREFIXES.indexOf(parts[0]) < 0) return false;
    if (!parts[1]) return false;
    return /^[A-Za-z0-9._:-]+$/.test(parts[1]);
  }

  function defaultObjectTypeForKey(key) {
    var prefix = String(key || "").split("/")[0];
    switch (prefix) {
      case "version":
        return "version_body";
      case "asset":
        return "asset";
      case "evidence":
        return "evidence_meta";
      case "fact":
        return "fact_segment";
      case "sync":
        return "sync_envelope";
      case "record":
        return "record_meta";
      default:
        return "other";
    }
  }

  function suggestNewVersionKey(oldKey) {
    var parts = String(oldKey).split("/");
    var prefix = OBJECT_KEY_PREFIXES.indexOf(parts[0]) >= 0 ? parts[0] : "version";
    var tail = parts.length > 1 ? parts[1] : "object";
    var suffix = "-v" + Date.now().toString(36);
    var maxTail = 160 - prefix.length - 1 - suffix.length;
    if (maxTail < 1) maxTail = 1;
    return prefix + "/" + tail.slice(0, maxTail) + suffix;
  }

  function encodeMetadata(raw) {
    var text = String(raw || "").trim();
    if (!text) return null;
    var value;
    try {
      value = JSON.parse(text);
    } catch (_) {
      throw new AppError("workspace.object", "元数据不是合法 JSON");
    }
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      throw new AppError("workspace.object", "元数据必须是 JSON 对象");
    }
    var bytes = new TextEncoder().encode(JSON.stringify(value));
    if (bytes.length > 8 * 1024) {
      throw new AppError("workspace.quota", "对象元数据超过 8 KiB 上限");
    }
    return bytesToBase64(bytes);
  }

  function objectPath(workspaceId, objectKey) {
    return (
      "/api/workspaces/" +
      encodeURIComponent(workspaceId) +
      "/objects/" +
      objectKey
    );
  }

  // ---------------- WASM 会话（私钥/WK 仅 WASM 内存） ----------------

  async function loadWasm() {
    var wasmPath = document.body.dataset.wasmAsset;
    if (!wasmPath) {
      throw new AppError("workspace.unsupported", "Web 工作台 WASM 资产未部署");
    }
    var response = await fetch(wasmPath, { credentials: "same-origin" });
    if (!response.ok) {
      throw new AppError("workspace.unsupported", "加载 WASM 资产失败");
    }
    var bytes = await response.arrayBuffer();
    var exportsRef = null;
    var imports = {
      env: {
        hivepost_env_random: function (ptr, len) {
          var view = new Uint8Array(exportsRef.memory.buffer, ptr, len);
          crypto.getRandomValues(view);
          return 0;
        },
        hivepost_env_now_ms: function () {
          return Date.now();
        },
      },
    };
    var instantiated = await WebAssembly.instantiate(bytes, imports);
    exportsRef = instantiated.instance.exports;
    var encoder = new TextEncoder();
    var decoder = new TextDecoder();

    function call(op, input) {
      var request = encoder.encode(JSON.stringify({ op: op, input: input || {} }));
      var inPtr = exportsRef.tl_alloc(request.length);
      if (!inPtr) throw new AppError("workspace.unsupported", "WASM 内存分配失败");
      new Uint8Array(exportsRef.memory.buffer, inPtr, request.length).set(request);
      var outPtr = exportsRef.tl_call(inPtr, request.length);
      exportsRef.tl_free(inPtr, request.length);
      if (!outPtr) throw new AppError("workspace.unsupported", "WASM 调用失败");
      try {
        var header = new Uint8Array(exportsRef.memory.buffer, outPtr, 4);
        var length =
          header[0] | (header[1] << 8) | (header[2] << 16) | (header[3] << 24);
        var body = new Uint8Array(exportsRef.memory.buffer, outPtr + 4, length);
        var response = JSON.parse(decoder.decode(body));
        if (!response.ok) {
          throw new AppError(
            response.error && response.error.code,
            response.error && response.error.message
          );
        }
        return response.result;
      } finally {
        exportsRef.tl_result_free(outPtr);
      }
    }

    return { call: call };
  }

  // ---------------- IndexedDB（仅密封 keystore + 公开 state） ----------------

  function openDb() {
    return new Promise(function (resolve, reject) {
      var request = indexedDB.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = function () {
        var db = request.result;
        if (!db.objectStoreNames.contains("keystore")) db.createObjectStore("keystore");
        if (!db.objectStoreNames.contains("state")) db.createObjectStore("state");
      };
      request.onsuccess = function () {
        resolve(request.result);
      };
      request.onerror = function () {
        reject(request.error || new Error("IndexedDB 打开失败"));
      };
    });
  }

  function withStore(storeName, mode, operation) {
    return openDb().then(function (db) {
      return new Promise(function (resolve, reject) {
        var tx = db.transaction(storeName, mode);
        var store = tx.objectStore(storeName);
        var value;
        try {
          var request = operation(store);
          if (request && typeof request === "object" && "onsuccess" in request) {
            request.onsuccess = function () {
              value = request.result;
            };
          }
        } catch (error) {
          reject(error);
          return;
        }
        tx.oncomplete = function () {
          db.close();
          resolve(value);
        };
        tx.onerror = function () {
          db.close();
          reject(tx.error || new Error("IndexedDB 事务失败"));
        };
        tx.onabort = function () {
          db.close();
          reject(tx.error || new Error("IndexedDB 事务中止"));
        };
      });
    });
  }

  function withKeystoreLock(task) {
    if (navigator.locks && navigator.locks.request) {
      return navigator.locks.request("hivepost-keystore", function () {
        return task();
      });
    }
    return task();
  }

  function idbGet(storeName, key) {
    return withStore(storeName, "readonly", function (store) {
      return store.get(key);
    });
  }

  function idbPut(storeName, key, value) {
    return withKeystoreLock(function () {
      return withStore(storeName, "readwrite", function (store) {
        return store.put(value, key);
      });
    });
  }

  function idbDeleteAccount(accountId) {
    return withKeystoreLock(function () {
      return Promise.all([
        withStore("keystore", "readwrite", function (store) {
          return store.delete(accountId);
        }),
        withStore("state", "readwrite", function (store) {
          return store.delete(accountId);
        }),
      ]);
    });
  }

  // ---------------- HTTP（会话 Cookie + CSRF + 设备签名） ----------------

  async function apiJson(method, path, body, options) {
    var opts = options || {};
    var headers = { Accept: "application/json" };
    if (opts.headers) {
      Object.keys(opts.headers).forEach(function (name) {
        if (opts.headers[name] !== undefined && opts.headers[name] !== null) {
          headers[name] = String(opts.headers[name]);
        }
      });
    }
    var bodyBytes;
    var requestBody;
    if (opts.rawBody !== undefined) {
      bodyBytes =
        opts.rawBody instanceof Uint8Array ? opts.rawBody : new Uint8Array(opts.rawBody);
      requestBody = bodyBytes;
      if (!headers["Content-Type"]) {
        headers["Content-Type"] = opts.contentType || "application/octet-stream";
      }
    } else if (body !== undefined) {
      var bodyText = JSON.stringify(body);
      bodyBytes = new TextEncoder().encode(bodyText);
      requestBody = bodyText;
      headers["Content-Type"] = "application/json";
    } else {
      bodyBytes = new Uint8Array(0);
    }
    if (method !== "GET" && method !== "HEAD") {
      if (!session.csrfToken) throw new AppError("auth.required", "缺少会话令牌");
      headers["X-Hivepost-CSRF"] = session.csrfToken;
    }
    if (opts.signed) {
      var digest = wasm.call("request_body_sha256", {
        bodyBase64: bytesToBase64(bodyBytes),
      }).bodySha256;
      var timestampMs = Date.now();
      var nonce = randomNonceHex(16);
      var signed = wasm.call("browser_sign_request", {
        method: method,
        path: path,
        workspaceId: opts.workspaceId || "",
        bodySha256: digest,
        timestampMs: timestampMs,
        nonce: nonce,
      });
      headers["X-Hivepost-Device"] = signed.deviceId;
      headers["X-Hivepost-Timestamp"] = String(timestampMs);
      headers["X-Hivepost-Nonce"] = nonce;
      headers["X-Hivepost-Signature"] = signed.signatureHex;
    }
    var response;
    try {
      response = await fetch(path, {
        method: method,
        headers: headers,
        credentials: "same-origin",
        body: requestBody,
      });
    } catch (_) {
      throw new AppError("workspace.http", "网络请求失败，请检查连接后重试");
    }
    if (!response.ok) {
      var data = null;
      try {
        data = await response.json();
      } catch (_) {
        data = null;
      }
      var code = (data && data.code) || (response.status === 401 ? "auth.required" : "workspace.http");
      var message = (data && data.error) || "请求失败（HTTP " + response.status + "）";
      throw new AppError(code, message, response.status);
    }
    if (opts.binary) return response.arrayBuffer();
    if (response.status === 204) return {};
    var text = await response.text();
    if (!text) return {};
    try {
      return JSON.parse(text);
    } catch (_) {
      throw new AppError("workspace.http", "服务端响应不是合法 JSON");
    }
  }

  function buildRequestJson(state) {
    var device = state && state.devices && state.devices[0];
    if (!device) return null;
    return {
      format: DEVICE_REQUEST_FORMAT,
      schema: CLIENT_SCHEMA,
      accountId: state.accountId,
      deviceId: device.deviceId,
      sigPublicKey: device.sigPublicKey,
      kexPublicKey: device.kexPublicKey,
      label: device.label,
      issuedAtMs: Date.now(),
    };
  }

  function validClientState(state) {
    return (
      state &&
      state.format === CLIENT_STATE_FORMAT &&
      state.schema === CLIENT_SCHEMA &&
      state.accountId === session.accountId &&
      Array.isArray(state.devices)
    );
  }

  function getWorkspaceState(workspaceId) {
    if (!local.state) return null;
    if (!local.state.workspaces) local.state.workspaces = {};
    if (!local.state.workspaces[workspaceId]) {
      local.state.workspaces[workspaceId] = {};
    }
    return local.state.workspaces[workspaceId];
  }

  async function savePublicState() {
    if (!local.state) return;
    if (!local.state.workspaces) local.state.workspaces = {};
    await idbPut("state", session.accountId, local.state);
  }

  // ---------------- 锁定 / 自动锁定 / 多标签页 ----------------

  function clearSensitiveUi() {
    local.workspaces = [];
    local.selectedWorkspaceId = null;
    local.memberRole = null;
    local.directoryHead = null;
    local.directorySha256 = null;
    local.objects = [];
    local.objectPlaintext = null;
    local.objectViewKey = null;
    local.recoveryMaterial = null;
    local.pluginList = null;
    local.recoverySaved = false;
    local.agentWorkspaceEnabled = false;
    clearNode(elements.workspaceList);
    clearNode(elements.workspaceDetail);
    clearNode(elements.objectTools);
    clearNode(elements.objectList);
    clearNode(elements.objectView);
    clearNode(elements.devicePanel);
    if (elements.governancePanel) clearNode(elements.governancePanel);
    if (elements.myInvitations) clearNode(elements.myInvitations);
    if (elements.recoveryPanel) {
      clearNode(elements.recoveryPanel);
      elements.recoveryPanel.hidden = true;
    }
    if (elements.recoveryWizardPanel) {
      clearNode(elements.recoveryWizardPanel);
      elements.recoveryWizardPanel.hidden = true;
    }
    if (elements.workspaceForm) elements.workspaceForm.reset();
  }

  function applyLocalLock(reason) {
    if (wasm) {
      try {
        wasm.call("browser_lock", {});
      } catch (_) {
        // 锁定清理尽量执行；失败不阻塞 UI 锁定。
      }
    }
    local.unlocked = false;
    local.deviceStatus = null;
    local.bundleInfo = null;
    clearSensitiveUi();
    stopIdleTimer();
    render();
    setStatus(reason || "已锁定；明文与解密密钥已从内存清除。", "info");
    setError("");
  }

  function requestLock(reason, broadcast) {
    applyLocalLock(reason);
    if (broadcast && lockChannel) {
      try {
        lockChannel.postMessage({ type: "lock" });
      } catch (_) {
        // BroadcastChannel 不可用不影响本标签页锁定。
      }
    }
  }

  function resetIdleTimer() {
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = null;
    if (!local.unlocked) return;
    idleTimer = setTimeout(function () {
      requestLock("已因空闲自动锁定", true);
    }, IDLE_LOCK_MS);
  }

  function stopIdleTimer() {
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = null;
  }

  // ---------------- 渲染 ----------------

  function renderShell() {
    clearNode(appRoot);
    elements.status = h("p", { id: "status", role: "status", text: "正在加载…" });
    elements.error = h("p", { id: "error", className: "error", role: "alert" });
    elements.statusBar = h("div", { className: "status-bar" });
    elements.lockButton = h("button", {
      type: "button",
      id: "lock-button",
      text: "锁定",
      hidden: true,
      onclick: function () {
        requestLock("已手动锁定；明文与解密密钥已从内存清除。", true);
      },
    });
    elements.logoutButton = h("button", {
      type: "button",
      id: "logout-button",
      text: "退出登录",
      hidden: true,
      onclick: async function () {
        try {
          if (session.csrfToken) {
            await apiJson("POST", "/api/auth/logout", {});
          }
        } catch (_) {
          // 会话失效也继续本地清理。
        }
        if (IS_ACCOUNT_VIEW) {
          session.csrfToken = null;
        } else {
          requestLock("已退出登录", true);
          session.csrfToken = null;
        }
        location.replace(IS_ACCOUNT_VIEW ? "/login?next=%2Faccount" : "/login?next=%2Fworkspace");
      },
    });
    elements.langButton = h("button", {
      type: "button",
      id: "lang-button",
      text: window.HivePostI18n ? window.HivePostI18n.label() : "EN",
      title: "切换界面语言（中 / EN）",
      "aria-label": "切换界面语言",
      onclick: function () {
        if (window.HivePostI18n) window.HivePostI18n.toggle();
      },
    });
    elements.statusBar.appendChild(elements.langButton);
    elements.statusBar.appendChild(elements.lockButton);
    elements.statusBar.appendChild(elements.logoutButton);
    elements.viewNav = h("nav", {
      className: "view-nav",
      id: "view-nav",
      "aria-label": "视图导航",
    });
    if (IS_ACCOUNT_VIEW) {
      // 账户设置视图：只构建账号与安全面板，不初始化工作区/保险柜面板。
      elements.securityPanel = h("section", {
        id: "security-panel",
        className: "panel",
        hidden: true,
      });
      appRoot.appendChild(h("h1", {}, BRAND + " ", h("span", { text: "账户设置" })));
      appRoot.appendChild(elements.viewNav);
      appRoot.appendChild(elements.statusBar);
      appRoot.appendChild(elements.status);
      appRoot.appendChild(elements.error);
      appRoot.appendChild(elements.securityPanel);
      return;
    }
    elements.devicePanel = h("section", { id: "device-panel", className: "panel" });
    elements.onboardingPanel = h("section", {
      id: "onboarding-panel",
      className: "panel onboarding",
      "aria-labelledby": "onboarding-title",
      hidden: true,
    });
    elements.profileHint = h("p", { id: "profile-hint", className: "hint" });
    elements.workspacesPanel = h("section", {
      id: "workspaces-panel",
      className: "panel",
      hidden: true,
    });
    elements.workspaceSlug = h("input", {
      id: "workspace-slug",
      type: "text",
      autocomplete: "off",
      placeholder: "slug（例如 my-workspace）",
      "aria-label": "工作区 slug",
    });
    elements.workspaceName = h("input", {
      id: "workspace-name",
      type: "text",
      autocomplete: "off",
      placeholder: "工作区名称",
      "aria-label": "工作区名称",
    });
    elements.workspaceForm = h(
      "form",
      {
        id: "workspace-create-form",
        className: "inline-form",
        onsubmit: async function (event) {
          event.preventDefault();
          setError("");
          try {
            await createWorkspaceFromForm();
          } catch (error) {
            setError(humanize(error));
            setStatus("");
          }
        },
      },
      h("label", { for: "workspace-slug", text: "新建工作区 slug" }),
      elements.workspaceSlug,
      h("label", { for: "workspace-name", text: "工作区名称" }),
      elements.workspaceName,
      h(
        "div",
        { className: "actions" },
        h("button", {
          type: "submit",
          id: "workspace-create-submit",
          text: "创建并初始化工作区",
        })
      )
    );
    elements.workspaceList = h("div", { id: "workspace-list", className: "list" });
    elements.workspaceDetail = h("div", {
      id: "workspace-detail",
      className: "detail",
    });
    elements.objectTools = h("div", { id: "object-tools", className: "object-tools" });
    elements.objectList = h("div", { id: "object-list", className: "list" });
    elements.objectView = h("div", { id: "object-view", className: "object-view" });
    elements.recoveryPanel = h("section", {
      id: "recovery-material-panel",
      className: "panel recovery",
      hidden: true,
    });
    elements.myInvitations = h("div", { id: "my-invitations", className: "list" });
    elements.governancePanel = h("div", {
      id: "governance-panel",
      className: "governance",
    });
    elements.recoveryWizardPanel = h("section", {
      id: "recovery-wizard-panel",
      className: "panel",
      hidden: true,
    });
    elements.importPanel = h("div", { id: "import-panel", className: "import-panel" });
    var importFile = h("input", {
      id: "import-file",
      type: "file",
      accept: ".json,application/json",
      "aria-label": "工作区导出包文件",
    });
    var importPassword = h("input", {
      id: "import-password",
      type: "password",
      autocomplete: "new-password",
      maxlength: "128",
      "aria-label": "导出包口令",
    });
    var importSlug = h("input", {
      id: "import-slug",
      type: "text",
      autocomplete: "off",
      placeholder: "新工作区 slug",
      "aria-label": "新工作区 slug",
    });
    var importName = h("input", {
      id: "import-name",
      type: "text",
      autocomplete: "off",
      placeholder: "新工作区名称",
      "aria-label": "新工作区名称",
    });
    var importForm = h(
      "form",
      {
        id: "workspace-import-form",
        className: "inline-form",
        onsubmit: async function (event) {
          event.preventDefault();
          setError("");
          var file = importFile.files && importFile.files[0];
          if (!file) {
            setError("请选择导出包文件");
            return;
          }
          try {
            await importWorkspaceFlow(
              file,
              importPassword.value,
              importSlug.value.trim(),
              importName.value.trim()
            );
          } catch (error) {
            setError(humanize(error));
            setStatus("");
          } finally {
            importPassword.value = "";
            importFile.value = "";
          }
        },
      },
      h("label", { for: "import-file", text: "工作区导出包文件（hivepost-workspace-export）" }),
      importFile,
      h("label", { for: "import-password", text: "导出包口令" }),
      importPassword,
      h("label", { for: "import-slug", text: "新工作区 slug" }),
      importSlug,
      h("label", { for: "import-name", text: "新工作区名称" }),
      importName,
      h(
        "div",
        { className: "actions" },
        h("button", { type: "submit", id: "workspace-import-submit", text: "导入为新工作区" })
      )
    );
    elements.importPanel.appendChild(h("h3", { text: "导入工作区导出包" }));
    elements.importPanel.appendChild(
      h("p", {
        className: "hint",
        text: "选择导出包并输入导出包口令，将创建新工作区（新 WK/目录/恢复包）并逐个导入对象（保留 objectKey/objectType/metadata）；不导入成员/邀请/历史目录/旧密钥；失败不会自动删除已创建工作区/对象。文件仅在浏览器内存中解密，不落持久化存储。",
      })
    );
    elements.importPanel.appendChild(importForm);
    elements.workspacesPanel.appendChild(h("h2", { text: "保险柜工作区（端到端加密）" }));
    elements.workspacesPanel.appendChild(
      h("p", {
        className: "hint",
        text: "正文与资产在当前浏览器本地加密/解密；工作区名称、对象键、成员、设备公钥、时间等元数据服务端可见。对象键不可覆盖，编辑请另存为新键；删除为逻辑删除（服务端密文保留至工作区清理）。",
      })
    );
    elements.workspacesPanel.appendChild(
      h(
        "div",
        { className: "actions" },
        h("button", {
          type: "button",
          id: "refresh-workspaces",
          text: "刷新工作区",
          onclick: async function () {
            setError("");
            try {
              await refreshWorkspaces();
            } catch (error) {
              setError(humanize(error));
            }
          },
        })
      )
    );
    elements.workspacesPanel.appendChild(elements.workspaceForm);
    elements.workspacesPanel.appendChild(elements.importPanel);
    elements.workspacesPanel.appendChild(elements.myInvitations);
    elements.workspacesPanel.appendChild(elements.workspaceList);
    elements.workspacesPanel.appendChild(elements.workspaceDetail);
    elements.workspacesPanel.appendChild(elements.objectTools);
    elements.workspacesPanel.appendChild(elements.objectList);
    elements.workspacesPanel.appendChild(elements.objectView);
    elements.workspacesPanel.appendChild(elements.governancePanel);
    elements.ordinaryPanel = h("section", { id: "ordinary-panel", className: "panel" });
    elements.settingsPanel = h("section", { id: "settings-panel", className: "panel" });
    elements.vaultPanel = h("section", { id: "vault-panel", className: "panel", hidden: true });
    elements.vaultIntro = h("div", { id: "vault-intro" });
    elements.vaultBody = h("div", { id: "vault-body" });
    elements.vaultBody.appendChild(elements.devicePanel);
    elements.vaultBody.appendChild(elements.workspacesPanel);
    elements.vaultBody.appendChild(elements.recoveryPanel);
    elements.vaultBody.appendChild(elements.recoveryWizardPanel);
    elements.vaultPanel.appendChild(elements.vaultIntro);
    elements.vaultPanel.appendChild(elements.vaultBody);
    appRoot.appendChild(h("h1", {}, BRAND + " ", h("span", { text: "工作区" })));
    appRoot.appendChild(elements.viewNav);
    appRoot.appendChild(elements.statusBar);
    appRoot.appendChild(elements.status);
    appRoot.appendChild(elements.error);
    appRoot.appendChild(elements.settingsPanel);
    appRoot.appendChild(elements.ordinaryPanel);
    elements.agentPanel = h("section", {
      id: "agent-workbench",
      className: "panel agent-workbench",
      "aria-labelledby": "agent-workbench-title",
      hidden: true,
    });
    appRoot.appendChild(elements.agentPanel);
    appRoot.appendChild(elements.onboardingPanel);
    appRoot.appendChild(elements.vaultPanel);
  }

  function renderLockedForm() {
    clearNode(elements.devicePanel);
    var input = h("input", {
      id: "unlock-passphrase",
      type: "password",
      autocomplete: "current-password",
      placeholder: "本地密钥口令",
      "aria-label": "本地密钥口令",
    });
    var form = h(
      "form",
      {
        id: "device-unlock-form",
        onsubmit: async function (event) {
          event.preventDefault();
          setError("");
          var passphrase = input.value;
          input.value = "";
          if (!passphrase) {
            setError("请输入本地密钥口令");
            return;
          }
          try {
            setStatus("正在解锁本地密钥…");
            var unlockInput = {
              sealedKeystore: local.sealedKeystore,
              passphrase: passphrase,
            };
            var credential =
              local.state &&
              local.state.devices &&
              local.state.devices[0] &&
              local.state.devices[0].credential;
            if (credential) unlockInput.credential = credential;
            var status = wasm.call("browser_unlock", unlockInput);
            local.unlocked = Boolean(status && status.unlocked);
            local.deviceStatus = status;
            resetIdleTimer();
            render();
            setStatus("本地密钥已解锁。", "ok");
            await refreshWorkspaces();
          } catch (error) {
            setError(humanize(error));
            setStatus("");
          }
        },
      },
      h("label", { for: "unlock-passphrase", text: "解锁本地密钥" }),
      input,
      h("div", { className: "actions" }, h("button", { type: "submit", text: "解锁" }))
    );
    elements.devicePanel.appendChild(h("h2", { text: "本机设备" }));
    elements.devicePanel.appendChild(
      h("p", { className: "hint", text: "已锁定：明文与解密密钥不在内存/DOM 中。" })
    );
    elements.devicePanel.appendChild(form);
    elements.devicePanel.appendChild(
      h("button", {
        type: "button",
        id: "clear-local-button",
        className: "danger",
        text: "清除本机密钥数据",
        onclick: async function () {
          if (!window.confirm("清除本机密钥数据后，本浏览器需要重新登记设备，确定继续？")) return;
          await idbDeleteAccount(session.accountId);
          local.sealedKeystore = null;
          local.state = null;
          try {
            await loadAccountRootInfo();
          } catch (_) {
            local.accountRoot = null;
          }
          if (lockChannel) {
            try {
              lockChannel.postMessage({ type: "lock" });
            } catch (_) {
              // ignore
            }
          }
          applyLocalLock("已清除本机密钥数据。");
        },
      })
    );
  }

  function renderInitForm() {
    clearNode(elements.devicePanel);
    elements.devicePanel.appendChild(h("h2", { text: "本机设备" }));
    if (!local.accountRoot) {
      elements.devicePanel.appendChild(
        h("p", {
          className: "hint",
          text: "服务端尚未登记账号根。可在本浏览器创建账号根并登记本机为首设备；浏览器将持有账号根，推荐高价值账号改用桌面/CLI 创建并离线保存恢复套件。",
        })
      );
      var rootLabel = h("input", {
        id: "account-root-label",
        type: "text",
        autocomplete: "off",
        value: "browser",
        placeholder: "设备名称",
        "aria-label": "设备名称",
      });
      var rootPass = h("input", {
        id: "account-root-passphrase",
        type: "password",
        autocomplete: "new-password",
        placeholder: "设置本地密钥口令（至少 8 位）",
        "aria-label": "本地密钥口令",
      });
      elements.devicePanel.appendChild(
        h(
          "form",
          {
            id: "account-root-init-form",
            onsubmit: async function (event) {
              event.preventDefault();
              setError("");
              var label = rootLabel.value.trim() || "browser";
              var passphrase = rootPass.value;
              rootPass.value = "";
              if (passphrase.length < 8) {
                setError("本地密钥口令至少 8 位");
                return;
              }
              try {
                var result = await createAccountRootFlow(label, passphrase);
                setStatus(
                  "账号根已创建并登记本机为首设备（" +
                    result.deviceId +
                    "）。请立即导出并离线保存账号根恢复套件。",
                  "ok"
                );
              } catch (error) {
                setError(humanize(error));
                setStatus("");
              }
            },
          },
          h("label", { for: "account-root-label", text: "设备名称" }),
          rootLabel,
          h("label", { for: "account-root-passphrase", text: "本地密钥口令" }),
          rootPass,
          h(
            "div",
            { className: "actions" },
            h("button", {
              type: "submit",
              id: "account-root-create-button",
              text: "创建账号根并登记本机",
            })
          )
        )
      );
      return;
    }
    elements.devicePanel.appendChild(
      h("p", {
        className: "hint",
        text:
          "服务端已登记账号根（" +
          String(local.accountRoot.rootPublicKey || "").slice(0, 16) +
          "…）。可导入账号根恢复套件（R2.1，要求本地无旧状态），或由另一台持根设备批准本浏览器作为追加设备。",
      })
    );
    var kitFileInput = h("input", {
      id: "account-kit-file",
      type: "file",
      accept: ".json,application/json",
      "aria-label": "账号根恢复套件文件",
    });
    var kitPasswordInput = h("input", {
      id: "account-kit-password",
      type: "password",
      autocomplete: "off",
      placeholder: "恢复套件口令",
      "aria-label": "恢复套件口令",
    });
    var kitKsPassInput = h("input", {
      id: "account-kit-keystore-passphrase",
      type: "password",
      autocomplete: "new-password",
      placeholder: "设置新的本地密钥口令（至少 8 位）",
      "aria-label": "本地密钥口令",
    });
    var kitLabelInput = h("input", {
      id: "account-kit-label",
      type: "text",
      autocomplete: "off",
      value: "recovered-browser",
      placeholder: "设备名称",
      "aria-label": "设备名称",
    });
    elements.devicePanel.appendChild(h("h3", { text: "导入账号根恢复套件（R2.1）" }));
    elements.devicePanel.appendChild(
      h(
        "form",
        {
          id: "account-kit-import-form",
          onsubmit: async function (event) {
            event.preventDefault();
            setError("");
            var file = kitFileInput.files && kitFileInput.files[0];
            var kitPassword = kitPasswordInput.value;
            var passphrase = kitKsPassInput.value;
            var label = kitLabelInput.value.trim() || "recovered-browser";
            kitPasswordInput.value = "";
            kitKsPassInput.value = "";
            if (!file) {
              setError("请选择账号根恢复套件文件");
              return;
            }
            if (!kitPassword) {
              setError("请输入恢复套件口令");
              return;
            }
            if (passphrase.length < 8) {
              setError("本地密钥口令至少 8 位");
              return;
            }
            try {
              var text = await file.text();
              kitFileInput.value = "";
              var kit = JSON.parse(text);
              text = null;
              setStatus("正在导入恢复套件并登记新设备…");
              var result = await importAccountKitFlow(kit, kitPassword, passphrase, label);
              kit = null;
              setStatus(
                "已通过恢复套件登记新设备（" +
                  result.deviceId +
                  "）。若工作区目录仍缺该设备，请按 R2.2/R2.3 继续恢复向导。",
                "ok"
              );
            } catch (error) {
              setError(humanize(error));
              setStatus("");
            }
          },
        },
        h("label", { for: "account-kit-file", text: "恢复套件文件（仅内存读取）" }),
        kitFileInput,
        h("label", { for: "account-kit-password", text: "恢复套件口令" }),
        kitPasswordInput,
        h("label", { for: "account-kit-keystore-passphrase", text: "新的本地密钥口令" }),
        kitKsPassInput,
        h("label", { for: "account-kit-label", text: "设备名称" }),
        kitLabelInput,
        h(
          "div",
          { className: "actions" },
          h("button", {
            type: "submit",
            id: "account-kit-import-button",
            text: "导入套件并登记本机",
          })
        )
      )
    );
    var labelInput = h("input", {
      id: "init-label",
      type: "text",
      autocomplete: "off",
      value: "browser",
      placeholder: "设备名称",
      "aria-label": "设备名称",
    });
    var passInput = h("input", {
      id: "init-passphrase",
      type: "password",
      autocomplete: "new-password",
      placeholder: "设置本地密钥口令（至少 8 位）",
      "aria-label": "本地密钥口令",
    });
    elements.devicePanel.appendChild(h("h3", { text: "登记浏览器设备（追加设备）" }));
    elements.devicePanel.appendChild(
      h("p", {
        className: "hint",
        text: "浏览器将作为追加设备登记；不生成、不持有账号根与恢复套件。",
      })
    );
    elements.devicePanel.appendChild(
      h(
        "form",
        {
          id: "device-init-form",
          onsubmit: async function (event) {
            event.preventDefault();
            setError("");
            var label = labelInput.value.trim() || "browser";
            var passphrase = passInput.value;
            passInput.value = "";
            if (passphrase.length < 8) {
              setError("本地密钥口令至少 8 位");
              return;
            }
            try {
              setStatus("正在生成浏览器设备密钥（WASM 本地）…");
              var result = wasm.call("browser_device_init", {
                accountId: session.accountId,
                label: label,
                passphrase: passphrase,
              });
              var state = {
                format: CLIENT_STATE_FORMAT,
                schema: CLIENT_SCHEMA,
                accountId: session.accountId,
                deviceId: result.deviceId,
                devices: [
                  {
                    deviceId: result.deviceId,
                    label: result.label,
                    sigPublicKey: result.sigPublicKey,
                    kexPublicKey: result.kexPublicKey,
                  },
                ],
                workspaces: {},
              };
              await idbPut("keystore", session.accountId, result.sealedKeystore);
              await idbPut("state", session.accountId, state);
              local.sealedKeystore = result.sealedKeystore;
              local.state = state;
              local.unlocked = true;
              local.deviceStatus = wasm.call("browser_status", {});
              resetIdleTimer();
              render();
              setStatus("已生成设备请求，请由持有账号根的设备批准。", "ok");
            } catch (error) {
              setError(humanize(error));
              setStatus("");
            }
          },
        },
        h("label", { for: "init-label", text: "设备名称" }),
        labelInput,
        h("label", { for: "init-passphrase", text: "本地密钥口令" }),
        passInput,
        h("div", { className: "actions" }, h("button", { type: "submit", id: "init-submit", text: "生成设备请求" }))
      )
    );
  }

  function renderPendingApproval() {
    var requestJson = buildRequestJson(local.state);
    var requestText = requestJson ? JSON.stringify(requestJson) : "";
    var requestArea = h("textarea", {
      id: "device-request-json",
      readonly: true,
      rows: 7,
      "aria-label": "设备凭证请求 JSON",
    });
    requestArea.value = requestText;
    var approvalArea = h("textarea", {
      id: "approval-json",
      rows: 8,
      placeholder: "粘贴 Owner 设备生成的设备凭证批准 JSON",
      "aria-label": "设备凭证批准 JSON",
    });
    var safetyInput = h("input", {
      id: "approval-safety-code",
      type: "text",
      autocomplete: "off",
      placeholder: "输入签发设备显示的安全码（逐组空格）",
      "aria-label": "安全码",
    });
    elements.devicePanel.appendChild(h("h2", { text: "等待设备批准" }));
    elements.devicePanel.appendChild(
      h("p", {
        className: "hint",
        text: "步骤 1：把下方请求交给持有账号根的设备执行 device-approve；步骤 2：粘贴批准 JSON 并输入签发设备显示的安全码完成核对。",
      })
    );
    elements.devicePanel.appendChild(h("label", { for: "device-request-json", text: "设备凭证请求" }));
    elements.devicePanel.appendChild(requestArea);
    elements.devicePanel.appendChild(
      h(
        "div",
        { className: "actions" },
        h("button", {
          type: "button",
          id: "copy-request-json",
          text: "复制请求 JSON",
          onclick: async function () {
            try {
              await navigator.clipboard.writeText(requestArea.value);
              setStatus("已复制公开设备请求 JSON。", "ok");
            } catch (_) {
              requestArea.focus();
              requestArea.select();
              setStatus("请手动复制已选中的请求 JSON。", "info");
            }
          },
        }),
        h("button", {
          type: "button",
          id: "download-request-json",
          text: "下载请求文件",
          onclick: function () {
            downloadPublicJson("hivepost-device-request.json", requestJson);
          },
        })
      )
    );
    elements.devicePanel.appendChild(h("label", { for: "approval-json", text: "设备凭证批准 JSON" }));
    elements.devicePanel.appendChild(approvalArea);
    elements.devicePanel.appendChild(h("label", { for: "approval-safety-code", text: "安全码核对" }));
    elements.devicePanel.appendChild(safetyInput);
    elements.devicePanel.appendChild(
      h(
        "div",
        { className: "actions" },
        h("button", {
          type: "button",
          id: "approval-submit",
          text: "核对安全码并登记设备",
          onclick: async function () {
            setError("");
            var approval;
            try {
              approval = JSON.parse(approvalArea.value.trim());
            } catch (_) {
              setError("批准 JSON 不是合法 JSON");
              return;
            }
            var expectedCode = safetyInput.value;
            safetyInput.value = "";
            try {
              setStatus("正在校验批准凭证与安全码…");
              var verified = wasm.call("browser_verify_approval", {
                approval: approval,
                expectedSafetyCode: expectedCode,
              });
              var register = await apiJson("POST", "/api/account/devices", {
                credential: verified.credential,
              });
              approvalArea.value = "";
              var device = local.state.devices[0];
              device.credential = verified.credential;
              device.credentialSha256 = verified.credentialSha256;
              local.bundleInfo = {
                bundle: verified.bundle,
                safetyCode: verified.safetyCode,
                fingerprint: verified.fingerprint,
              };
              await savePublicState();
              render();
              setStatus(
                "设备已登记（" +
                  ((register && register.status) || "active") +
                  "）。请让 Owner/Admin 将本设备加入工作区目录。",
                "ok"
              );
            } catch (error) {
              setError(humanize(error));
              setStatus("");
            }
          },
        })
      )
    );
  }

  function renderRegisteredDevice() {
    var info = local.bundleInfo;
    if (!info) {
      try {
        info = wasm.call("browser_export_bundle", {});
        local.bundleInfo = info;
      } catch (_) {
        info = null;
      }
    }
    elements.devicePanel.appendChild(h("h2", { text: "本机设备" }));
    var status = local.deviceStatus || {};
    elements.devicePanel.appendChild(
      h("p", {
        id: "device-summary",
        className: "hint",
        text:
          "设备 " +
          (status.deviceId || "") +
          "（" +
          (status.label || "") +
          "）已解锁；账号 " +
          (status.accountId || "") +
          "。",
      })
    );
    if (info) {
      elements.devicePanel.appendChild(
        h("p", {
          id: "device-safety-code",
          className: "code",
          text: "安全码：" + info.safetyCode,
        })
      );
      elements.devicePanel.appendChild(
        h("p", {
          id: "device-fingerprint",
          className: "hint",
          text: "指纹：" + info.fingerprint,
        })
      );
    }
    if (status.hasAccountRoot) {
      var exportPass = h("input", {
        id: "kit-export-passphrase",
        type: "password",
        autocomplete: "current-password",
        placeholder: "重新输入本地密钥口令",
        "aria-label": "本地密钥口令",
      });
      var exportKitPass = h("input", {
        id: "kit-export-kit-password",
        type: "password",
        autocomplete: "new-password",
        placeholder: "设置独立的恢复套件口令（至少 8 位）",
        "aria-label": "恢复套件口令",
      });
      var exportKitPass2 = h("input", {
        id: "kit-export-kit-password-confirm",
        type: "password",
        autocomplete: "new-password",
        placeholder: "再次输入恢复套件口令",
        "aria-label": "确认恢复套件口令",
      });
      var riskAck = h("input", { id: "kit-export-risk-ack", type: "checkbox" });
      elements.devicePanel.appendChild(h("h3", { text: "导出账号根恢复套件（R1 再导出）" }));
      elements.devicePanel.appendChild(
        h("p", {
          className: "hint",
          text: "风险说明：浏览器下载无法强制 0600 权限；套件含账号根私钥的加密载荷，不要上传云端/聊天/邮箱；丢失套件且全部设备丢失时将永久不可恢复（R3）。",
        })
      );
      elements.devicePanel.appendChild(
        h(
          "form",
          {
            id: "account-kit-export-form",
            onsubmit: async function (event) {
              event.preventDefault();
              setError("");
              var passphrase = exportPass.value;
              var kitPassword = exportKitPass.value;
              var kitPassword2 = exportKitPass2.value;
              exportPass.value = "";
              exportKitPass.value = "";
              exportKitPass2.value = "";
              if (!passphrase) {
                setError("请输入本地密钥口令");
                return;
              }
              if (kitPassword.length < 8) {
                setError("恢复套件口令至少 8 位");
                return;
              }
              if (kitPassword !== kitPassword2) {
                setError("两次输入的恢复套件口令不一致");
                return;
              }
              if (!riskAck.checked) {
                setError("请先勾选确认已阅读并接受上述风险说明");
                return;
              }
              riskAck.checked = false;
              try {
                var exported = exportAccountKitFlow(passphrase, kitPassword);
                exported = null;
                setStatus(
                  "已生成并下载账号根恢复套件（仅下载一次）。请离线妥善保管，不要上传云端或聊天工具。",
                  "ok"
                );
              } catch (error) {
                setError(humanize(error));
                setStatus("");
              }
            },
          },
          h("label", { for: "kit-export-passphrase", text: "本地密钥口令（重新输入）" }),
          exportPass,
          h("label", { for: "kit-export-kit-password", text: "恢复套件口令" }),
          exportKitPass,
          h("label", { for: "kit-export-kit-password-confirm", text: "确认恢复套件口令" }),
          exportKitPass2,
          h(
            "label",
            { className: "inline-check" },
            riskAck,
            h("span", { text: " 我已阅读并接受风险说明（浏览器下载不保证 0600；丢失即 R3）" })
          ),
          h(
            "div",
            { className: "actions" },
            h("button", {
              type: "submit",
              id: "kit-export-button",
              text: "生成并下载恢复套件",
            })
          )
        )
      );
    } else {
      elements.devicePanel.appendChild(
        h("p", {
          className: "hint",
          text: "当前浏览器设备为追加设备（不含账号根私钥），不能导出账号根恢复套件；请在持根设备（桌面/CLI/创建根的浏览器）导出。",
        })
      );
    }
    elements.devicePanel.appendChild(
      h("p", {
        className: "hint",
        text: "把下方设备目录包交给 Owner/Admin 执行 device-add-to-workspace（默认仅当前 epoch 信封；如用于历史只读需由 Owner/Admin 显式轮换并更新恢复包）。",
      })
    );
    if (info && info.bundle) {
      var bundleArea = h("textarea", {
        id: "device-bundle-json",
        readonly: true,
        rows: 8,
        "aria-label": "设备目录包 JSON",
      });
      bundleArea.value = JSON.stringify(info.bundle);
      elements.devicePanel.appendChild(bundleArea);
      elements.devicePanel.appendChild(
        h(
          "div",
          { className: "actions" },
          h("button", {
            type: "button",
            id: "copy-bundle-json",
            text: "复制目录包 JSON",
            onclick: async function () {
              try {
                await navigator.clipboard.writeText(bundleArea.value);
                setStatus("已复制公开设备目录包 JSON。", "ok");
              } catch (_) {
                bundleArea.focus();
                bundleArea.select();
                setStatus("请手动复制已选中的目录包 JSON。", "info");
              }
            },
          }),
          h("button", {
            type: "button",
            id: "download-bundle-json",
            text: "下载目录包文件",
            onclick: function () {
              downloadPublicJson("hivepost-device-bundle.json", info.bundle);
            },
          })
        )
      );
    }
    elements.devicePanel.appendChild(
      h(
        "div",
        { className: "actions" },
        h("button", {
          type: "button",
          id: "revoke-self-button",
          className: "danger",
          text: "撤销并清除本机设备",
          onclick: async function () {
            if (
              !window.confirm(
                "撤销设备不可逆；已导出的旧明文不可收回。确定撤销本机设备并清除本机密钥数据？"
              )
            ) {
              return;
            }
            try {
              var deviceId = (local.deviceStatus && local.deviceStatus.deviceId) || "";
              await apiJson("POST", "/api/account/devices/" + deviceId + "/revoke", {});
              await idbDeleteAccount(session.accountId);
              local.sealedKeystore = null;
              local.state = null;
              requestLock("本设备已撤销，本机密钥数据已清除。", true);
            } catch (error) {
              setError(humanize(error));
            }
          },
        })
      )
    );
  }

  function renderDevicePanel() {
    if (!local.unlocked) {
      if (local.sealedKeystore) {
        renderLockedForm();
      } else {
        renderInitForm();
      }
      return;
    }
    var hasCredential = Boolean(
      local.state &&
        local.state.devices &&
        local.state.devices[0] &&
        local.state.devices[0].credential
    );
    clearNode(elements.devicePanel);
    if (!hasCredential) {
      renderPendingApproval();
    } else {
      renderRegisteredDevice();
    }
  }

  function hasDeviceCredential() {
    return Boolean(
      local.state &&
        local.state.devices &&
        local.state.devices[0] &&
        local.state.devices[0].credential
    );
  }

  function hasExistingVaultState() {
    if (local.sealedKeystore || local.state || local.accountRoot) return true;
    return (local.workspaces || []).some(function (ws) {
      return ws && ws.vaultMode === "workspace_e2ee";
    });
  }

  function ordinaryWorkspaceId(ws) {
    return ws && (ws.workspaceId || ws.id);
  }

  function renderOrdinaryPanel() {
    if (!elements.ordinaryPanel) return;
    elements.ordinaryPanel.hidden = Boolean(local.restricted);
    clearNode(elements.ordinaryPanel);
    elements.ordinaryPanel.appendChild(h("h2", { text: "工作区" }));
    elements.ordinaryPanel.appendChild(
      h("p", {
        id: "ordinary-workspace-hint",
        className: "hint",
        text: "普通工作区：沿用平台工作区模型与服务端可读存储（PG + RBAC），默认不启用端到端加密。需要保险柜请到「设置 → 保险柜（可选）」。",
      })
    );
    elements.ordinaryPanel.appendChild(elements.profileHint);
    var personal = session.installProfile === "personal";
    var ordinaryCount = local.ordinaryWorkspaces.length;
    var canCreate = !local.restricted && (!personal || ordinaryCount === 0);
    if (canCreate) {
      var slugInput = h("input", {
        id: "ordinary-workspace-slug",
        type: "text",
        autocomplete: "off",
        placeholder: "slug（例如 my-workspace）",
        "aria-label": "普通工作区 slug",
      });
      var nameInput = h("input", {
        id: "ordinary-workspace-name",
        type: "text",
        autocomplete: "off",
        placeholder: "工作区名称",
        "aria-label": "普通工作区名称",
      });
      var createForm = h(
        "form",
        {
          id: "ordinary-workspace-create-form",
          className: "inline-form",
          onsubmit: async function (event) {
            event.preventDefault();
            setError("");
            var slug = slugInput.value.trim();
            var name = nameInput.value.trim();
            if (!slug || !name) {
              setError("请填写工作区 slug 与名称");
              return;
            }
            try {
              await createOrdinaryWorkspaceFlow(slug, name);
              slugInput.value = "";
              nameInput.value = "";
            } catch (error) {
              setError(humanize(error));
              setStatus("");
            }
          },
        },
        h("label", { for: "ordinary-workspace-slug", text: "新建普通工作区 slug" }),
        slugInput,
        h("label", { for: "ordinary-workspace-name", text: "工作区名称" }),
        nameInput,
        h(
          "div",
          { className: "actions" },
          h("button", {
            type: "submit",
            id: "ordinary-workspace-create-submit",
            text: "创建普通工作区",
          })
        )
      );
      elements.ordinaryPanel.appendChild(createForm);
    }
    elements.ordinaryPanel.appendChild(
      h(
        "div",
        { className: "actions" },
        h("button", {
          type: "button",
          id: "refresh-ordinary-workspaces",
          text: "刷新工作区",
          onclick: async function () {
            setError("");
            try {
              await refreshWorkspaces();
            } catch (error) {
              setError(humanize(error));
            }
          },
        })
      )
    );
    var list = h("div", { id: "ordinary-workspace-list", className: "list" });
    local.ordinaryWorkspaces.forEach(function (ws) {
      var wsId = ordinaryWorkspaceId(ws);
      list.appendChild(
        h(
          "div",
          { className: "row" },
          h(
            "div",
            { className: "row-main" },
            h("strong", { text: ws.name || ws.slug || wsId }),
            h("span", {
              className: "hint",
              text:
                " · " +
                (ROLE_LABELS[ws.role] || ws.role || "") +
                " · 普通工作区 · " +
                wsId,
            })
          ),
          h("button", {
            type: "button",
            text: "打开",
            dataset: { action: "open-ordinary-workspace", workspaceId: wsId },
            onclick: function () {
              openOrdinaryWorkspace(wsId).catch(function (error) {
                setError(humanize(error));
                setStatus("");
              });
            },
          })
        )
      );
    });
    if (local.ordinaryWorkspaces.length === 0) {
      list.appendChild(
        h("p", {
          className: "hint",
          text:
            session.installProfile === "blank"
              ? "当前为空白档：尚未创建普通工作区，请在下方填写 slug 与名称创建。"
              : "当前账号尚未加入普通工作区。",
        })
      );
    }
    elements.ordinaryPanel.appendChild(list);
    var detailBox = h("div", { id: "ordinary-workspace-detail", className: "detail" });
    var detail = local.ordinaryDetail;
    if (detail && detail.workspace) {
      var info = detail.workspace;
      var role = detail.role || "";
      detailBox.appendChild(h("h3", { text: "当前普通工作区" }));
      detailBox.appendChild(
        h("p", {
          id: "ordinary-workspace-summary",
          className: "hint",
          dataset: { workspaceId: info.id || "" },
          text:
            "工作区 " +
            (info.id || "") +
            " · " +
            (info.name || info.slug || "") +
            " · 角色 " +
            (ROLE_LABELS[role] || role || "") +
            " · 类型 普通工作区",
        })
      );
      detailBox.appendChild(
        h("p", {
          className: "hint",
          text: "普通工作区数据由平台服务端可读存储（PG + RBAC）承载；成员、角色与配额由平台鉴权。端到端加密内容与恢复套件在「设置 → 保险柜（可选）」中管理。",
        })
      );
      var members = Array.isArray(detail.members) ? detail.members : [];
      var memberList = h("ul", { id: "ordinary-workspace-members" });
      members.forEach(function (entry) {
        memberList.appendChild(
          h("li", {
            text:
              (entry.accountId || "") +
              " · " +
              (ROLE_LABELS[entry.role] || entry.role || "") +
              (entry.status ? " · " + entry.status : ""),
          })
        );
      });
      detailBox.appendChild(h("strong", { text: "成员" }));
      if (members.length > 0) {
        detailBox.appendChild(memberList);
      } else {
        detailBox.appendChild(h("p", { className: "hint", text: "成员列表按当前角色可见性返回。" }));
      }
    }
    elements.ordinaryPanel.appendChild(detailBox);
  }

  function renderSettingsPanel() {
    if (!elements.settingsPanel) return;
    elements.settingsPanel.hidden = Boolean(local.restricted);
    clearNode(elements.settingsPanel);
    elements.settingsPanel.appendChild(h("h2", { text: "设置" }));
    elements.settingsPanel.appendChild(h("h3", { text: "保险柜（可选）" }));
    elements.settingsPanel.appendChild(
      h("p", {
        id: "vault-entry-hint",
        className: "hint",
        text: "端到端加密工作区与浏览器套件属于可选保险柜模块；默认不启用，不进入首次体验。",
      })
    );
    elements.settingsPanel.appendChild(
      h("button", {
        type: "button",
        id: "vault-entry-button",
        text: "保险柜（可选）",
        onclick: function () {
          local.vaultPanelOpen = true;
          render();
        },
      })
    );
  }

  function renderVaultPanel() {
    if (!elements.vaultPanel) return;
    var restricted = Boolean(local.restricted);
    elements.vaultPanel.hidden = restricted || !local.vaultPanelOpen;
    if (elements.vaultPanel.hidden) {
      if (elements.vaultBody) elements.vaultBody.hidden = true;
      return;
    }
    clearNode(elements.vaultIntro);
    if (hasExistingVaultState()) local.vaultEnabled = true;
    elements.vaultIntro.appendChild(h("h2", { id: "vault-title", text: "保险柜（可选）" }));
    elements.vaultIntro.appendChild(
      h("p", {
        className: "hint",
        text: "端到端加密工作区、浏览器账号根/恢复套件与密钥管理。密钥仅存在本浏览器本地；服务端不持有明文与密钥。",
      })
    );
    elements.vaultIntro.appendChild(
      h(
        "div",
        { className: "actions" },
        h("button", {
          type: "button",
          id: "vault-panel-close",
          text: "收起保险柜",
          onclick: function () {
            local.vaultPanelOpen = false;
            render();
          },
        })
      )
    );
    if (!local.vaultEnabled) {
      elements.vaultIntro.appendChild(
        h("p", {
          id: "vault-enable-hint",
          className: "hint",
          text: "启用后将进入现有端到端加密流程（创建账号根/恢复套件，或导入恢复套件）；不启用不影响普通工作区。",
        })
      );
      elements.vaultIntro.appendChild(
        h(
          "div",
          { className: "actions" },
          h("button", {
            type: "button",
            id: "vault-enable-button",
            text: "启用保险柜（可选）",
            onclick: function () {
              local.vaultConfirmOpen = true;
              renderVaultPanel();
            },
          })
        )
      );
      if (local.vaultConfirmOpen) {
        elements.vaultIntro.appendChild(
          h(
            "div",
            { id: "vault-enable-confirm-panel", className: "panel" },
            h("p", {
              text: "二次确认：启用保险柜会在本浏览器启用端到端加密模块，并引导创建/导入账号根与恢复套件。确定启用？",
            }),
            h(
              "div",
              { className: "actions" },
              h("button", {
                type: "button",
                id: "vault-enable-confirm",
                text: "确认启用保险柜",
                onclick: function () {
                  local.vaultEnabled = true;
                  local.vaultConfirmOpen = false;
                  render();
                },
              }),
              h("button", {
                type: "button",
                id: "vault-enable-cancel",
                text: "取消",
                onclick: function () {
                  local.vaultConfirmOpen = false;
                  renderVaultPanel();
                },
              })
            )
          )
        );
      }
      elements.vaultBody.hidden = true;
      return;
    }
    elements.vaultBody.hidden = false;
  }

  async function openOrdinaryWorkspace(workspaceId) {
    setError("");
    var detail = await apiJson("GET", "/api/workspaces/" + encodeURIComponent(workspaceId));
    local.selectedOrdinaryId = workspaceId;
    local.ordinaryDetail = detail;
    renderOrdinaryPanel();
  }

  async function createOrdinaryWorkspaceFlow(slug, name) {
    setStatus("正在创建普通工作区…");
    var record = await apiJson("POST", "/api/workspaces/ordinary", {
      slug: slug,
      name: name,
    });
    await refreshWorkspaces();
    await openOrdinaryWorkspace(record.id);
    setStatus("普通工作区已创建。", "ok");
  }

  function renderOnboarding() {
    if (!elements.onboardingPanel) return;
    elements.onboardingPanel.hidden = Boolean(local.restricted) || !session.accountId;
    clearNode(elements.onboardingPanel);
    var hasOrdinary = local.ordinaryWorkspaces.length > 0;
    var hasVaultWorkspace = (local.workspaces || []).some(function (ws) {
      return ws && ws.vaultMode === "workspace_e2ee";
    });
    var workspaceDone = hasOrdinary || hasVaultWorkspace;
    var agentDone = !session.agentWorkbenchInstalled || local.agentWorkspaceEnabled;
    var blank = session.installProfile === "blank";
    elements.onboardingPanel.appendChild(h("h2", { id: "onboarding-title", text: "首次体验" }));
    elements.onboardingPanel.appendChild(
      h("p", {
        className: "hint",
        text: "按步骤完成初始化；不预置任何真实业务内容。完成后可继续使用普通工作区、管理成员（团队档）或查看 Agent 工作台。",
      })
    );
    var steps = [
      {
        key: "account",
        title: "1. 账号与登录",
        done: true,
        detail: "已登录；口令、TOTP 与账号安全在「账户设置」（/account）中管理。",
      },
      {
        key: "workspace",
        title: blank ? "2. 创建工作区" : "2. 默认工作区",
        done: workspaceDone,
        detail: hasOrdinary
          ? "普通工作区已就绪；可在下方打开或创建普通工作区。"
          : hasVaultWorkspace
            ? "已有保险柜工作区（端到端加密）；可在「设置 → 保险柜（可选）」中管理。"
            : "空白档暂无工作区：请在下方填写 slug 与名称创建普通工作区。",
      },
      {
        key: "agent",
        title: "3. Agent 工作台（可选）",
        done: agentDone,
        detail: !session.agentWorkbenchInstalled
          ? "本次安装未安装 Agent 工作台（未勾选或安装失败）；可在管理后台安装/重试，不安装不影响使用。"
          : local.agentWorkspaceEnabled
            ? "已在当前工作区启用（未自动授予权限；write-local-file 需显式授权且每次动作仍需人工确认）。"
            : "已安装但尚未在当前工作区启用；可在管理后台或工作区插件配置中管理，默认不授予任何权限。",
      },
    ];
    var list = h("ol", { className: "onboarding-steps" });
    steps.forEach(function (step) {
      var statusText =
        step.key === "agent" && !session.agentWorkbenchInstalled
          ? "已跳过（未安装）"
          : step.done
            ? "已完成"
            : "待完成";
      list.appendChild(
        h(
          "li",
          {
            className: "onboarding-step" + (step.done ? " done" : ""),
            dataset: { step: step.key, status: step.done ? "done" : "pending" },
          },
          h("strong", { text: step.title }),
          h("span", { className: "onboarding-status", text: " · " + statusText }),
          h("span", { className: "hint onboarding-detail", text: " " + step.detail })
        )
      );
    });
    elements.onboardingPanel.appendChild(list);
  }

  function renderWorkspaceShell() {
    elements.workspacesPanel.hidden = !local.unlocked;
    var personal = session.installProfile === "personal";
    var hasWorkspace = local.workspaces.length > 0;
    if (elements.profileHint) {
      if (personal) {
        elements.profileHint.textContent =
          "安装档位：个人（最多 1 个活动普通工作区与至多 1 个保险柜工作区；邀请与工作区切换已隐藏；如需多个工作区请在管理后台切换为团队档）。";
      } else if (session.installProfile === "blank") {
        elements.profileHint.textContent =
          "安装档位：空白（无默认工作区；请创建首个工作区，支持多个工作区与邀请成员）。";
      } else {
        elements.profileHint.textContent =
          "安装档位：团队（可创建多个工作区并邀请成员）。";
      }
    }
    if (elements.workspaceForm) {
      elements.workspaceForm.hidden =
        !local.unlocked ||
        !hasDeviceCredential() ||
        (personal && hasWorkspace);
    }
    if (elements.importPanel) {
      elements.importPanel.hidden =
        Boolean(local.restricted) ||
        !local.unlocked ||
        !hasDeviceCredential();
    }
    if (elements.workspacesPanel) {
      elements.workspacesPanel.hidden = Boolean(local.restricted) || !local.unlocked;
    }
  }

  function clearRecoveryPanel() {
    if (!elements.recoveryPanel) return;
    clearNode(elements.recoveryPanel);
    elements.recoveryPanel.hidden = true;
  }

  function downloadRecoveryCodes(material) {
    var payload = {
      format: RECOVERY_CODES_FILE_FORMAT,
      schema: CLIENT_SCHEMA,
      workspaceId: material.workspaceId,
      recoveryVersion: material.recoveryVersion,
      recoveryCode: material.recoveryCode,
      keeperCode: material.keeperCode,
    };
    downloadBytes(
      "hivepost-workspace-recovery-codes-" + material.workspaceId + ".json",
      new TextEncoder().encode(JSON.stringify(payload, null, 2)),
      "application/json",
      true
    );
  }

  function renderRecoveryPanel() {
    if (!elements.recoveryPanel) return;
    clearNode(elements.recoveryPanel);
    var material = local.recoveryMaterial;
    if (!material) {
      elements.recoveryPanel.hidden = true;
      return;
    }
    elements.recoveryPanel.hidden = false;
    elements.recoveryPanel.appendChild(h("h2", { text: "一次性恢复材料（仅显示一次）" }));
    elements.recoveryPanel.appendChild(
      h("p", {
        className: "hint",
        text: "恢复码与保管人码仅显示/下载这一次，不写入服务端、浏览器存储或日志。请立即离线保存（两份分开保管）；丢失且全部设备丢失时将无法恢复（R3）。保存后点击下方确认按钮清除页面与内存中的明文。",
      })
    );
    elements.recoveryPanel.appendChild(
      h("p", { className: "hint", text: "工作区：" + material.workspaceId })
    );
    elements.recoveryPanel.appendChild(
      h("p", { className: "hint", text: "恢复码（Recovery code）" })
    );
    elements.recoveryPanel.appendChild(
      h("p", { id: "recovery-code", className: "code", text: material.recoveryCode })
    );
    elements.recoveryPanel.appendChild(
      h("p", { className: "hint", text: "保管人码（Keeper code）" })
    );
    elements.recoveryPanel.appendChild(
      h("p", { id: "keeper-code", className: "code", text: material.keeperCode })
    );
    elements.recoveryPanel.appendChild(
      h(
        "div",
        { className: "actions" },
        h("button", {
          type: "button",
          id: "recovery-download-button",
          text: "下载恢复码文件",
          onclick: function () {
            if (local.recoveryMaterial) downloadRecoveryCodes(local.recoveryMaterial);
          },
        }),
        h("button", {
          type: "button",
          id: "recovery-confirm-button",
          className: "danger",
          text: "我已保存，清除恢复材料",
          onclick: function () {
            local.recoveryMaterial = null;
            local.recoverySaved = true;
            clearRecoveryPanel();
            renderOnboarding();
            setStatus("已确认保存；页面与内存中的恢复码/保管人码已清除。", "ok");
          },
        })
      )
    );
  }

  function renderViewNav() {
    if (!elements.viewNav) return;
    clearNode(elements.viewNav);
    function navLink(href, id, label) {
      return h("a", { href: href, id: id, text: label });
    }
    if (IS_ACCOUNT_VIEW) {
      elements.viewNav.appendChild(navLink("/workspace", "nav-workspace-link", "进入工作区"));
      elements.viewNav.appendChild(
        navLink("/workspace#agent-workbench", "nav-agent-link", "Agent 工作台")
      );
      elements.viewNav.appendChild(navLink("/studio", "nav-studio-link", "创作台"));
    } else {
      elements.viewNav.appendChild(
        h("a", {
          href: "#ordinary-panel",
          id: "nav-workspace-view",
          text: "工作区",
          onclick: function (event) {
            event.preventDefault();
            if (elements.ordinaryPanel && elements.ordinaryPanel.scrollIntoView) {
              try {
                elements.ordinaryPanel.scrollIntoView({ block: "start" });
              } catch (_) {}
            }
          },
        })
      );
      elements.viewNav.appendChild(
        h("a", {
          href: "#agent-workbench",
          id: "nav-agent-view",
          text: "Agent 工作台",
          onclick: function (event) {
            event.preventDefault();
            if (!local.agent.loaded && !local.agent.loading) {
              loadAgentWorkbench().catch(function () {});
            }
            if (elements.agentPanel && elements.agentPanel.scrollIntoView) {
              try {
                elements.agentPanel.scrollIntoView({ block: "start" });
              } catch (_) {}
            }
          },
        })
      );
      elements.viewNav.appendChild(
        h("a", {
          href: "#onboarding-panel",
          id: "nav-onboarding-view",
          text: "首次体验",
          onclick: function (event) {
            event.preventDefault();
            if (elements.onboardingPanel && elements.onboardingPanel.scrollIntoView) {
              try {
                elements.onboardingPanel.scrollIntoView({ block: "start" });
              } catch (_) {}
            }
          },
        })
      );
      elements.viewNav.appendChild(
        h("a", {
          href: "#vault-panel",
          id: "nav-vault-view",
          text: "保险柜",
          onclick: function (event) {
            event.preventDefault();
            local.vaultPanelOpen = true;
            render();
            if (elements.vaultPanel && elements.vaultPanel.scrollIntoView) {
              try {
                elements.vaultPanel.scrollIntoView({ block: "start" });
              } catch (_) {}
            }
          },
        })
      );
      elements.viewNav.appendChild(navLink("/studio", "nav-studio-link", "创作台"));
      elements.viewNav.appendChild(navLink("/account", "nav-account-link", "账户设置"));
    }
    if (session.username) {
      elements.viewNav.appendChild(
        navLink(memberSpacePath(), "nav-space-link", "我的个人空间")
      );
    }
    if (session.instanceAdmin) {
      elements.viewNav.appendChild(navLink("/console", "nav-console-link", "控制台"));
    }
  }

  // ---------------- 成员 Agent 工作台（/workspace 内视图，API /api/agent/*） ----------------

  function agentTime(ms) {
    if (!ms) return "—";
    try {
      return new Date(ms).toLocaleString("zh-CN", { hour12: false });
    } catch (_) {
      return "—";
    }
  }

  function agentJoin(items) {
    var list = Array.isArray(items) ? items : [];
    var sep = "、";
    try {
      if (
        window.HivePostI18n &&
        typeof window.HivePostI18n.getLang === "function" &&
        window.HivePostI18n.getLang() === "en"
      ) {
        sep = ", ";
      }
    } catch (_) {}
    return list.join(sep);
  }

  function agentStatusLabel(status) {
    var map = {
      idle: "空闲",
      running: "运行中",
      waiting_approval: "等待工具审批",
      completed: "已完成",
      failed: "失败",
      cancelled: "已取消",
    };
    return map[status] || status || "空闲";
  }

  async function agentNdjsonFetch(path, body, onEvent) {
    if (!session.csrfToken) throw new AppError("auth.required", "缺少会话令牌");
    var response;
    try {
      response = await fetch(path, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/x-ndjson",
          "X-Hivepost-CSRF": session.csrfToken,
        },
        credentials: "same-origin",
        body: JSON.stringify(body || {}),
      });
    } catch (_) {
      throw new AppError("workspace.http", "网络请求失败，请检查连接后重试");
    }
    if (!response.ok) {
      var data = null;
      try {
        data = await response.json();
      } catch (_) {
        data = null;
      }
      var code = (data && data.code) || (response.status === 401 ? "auth.required" : "workspace.http");
      var message = (data && data.error) || "请求失败（HTTP " + response.status + "）";
      throw new AppError(code, message, response.status);
    }
    function dispatchLine(line) {
      var trimmed = String(line || "").trim();
      if (!trimmed) return;
      try {
        onEvent(JSON.parse(trimmed));
      } catch (_) {}
    }
    if (!response.body || !response.body.getReader) {
      var text = await response.text();
      text.split("\n").forEach(dispatchLine);
      return;
    }
    var reader = response.body.getReader();
    var decoder = new TextDecoder();
    var buffer = "";
    while (true) {
      var chunk = await reader.read();
      if (chunk.done) break;
      buffer += decoder.decode(chunk.value, { stream: true });
      var lines = buffer.split("\n");
      buffer = lines.pop();
      lines.forEach(dispatchLine);
    }
    buffer += decoder.decode();
    if (buffer.trim()) dispatchLine(buffer);
  }

  async function loadAgentWorkbench() {
    if (IS_ACCOUNT_VIEW || local.restricted === "password") return;
    if (!elements.agentPanel) return;
    local.agent.loading = true;
    local.agent.error = "";
    renderAgentPanel();
    try {
      var overview = await apiJson("GET", "/api/agent");
      local.agent.overview = overview;
      local.agent.conversations = overview.conversations || [];
      local.agent.loaded = true;
      if (local.agent.activeId) {
        var stillThere = local.agent.conversations.some(function (item) {
          return item.id === local.agent.activeId;
        });
        if (stillThere) {
          await loadAgentConversation(local.agent.activeId, true);
        } else {
          local.agent.activeId = null;
          local.agent.conversation = null;
        }
      }
    } catch (error) {
      local.agent.error = humanize(error);
    }
    local.agent.loading = false;
    renderAgentPanel();
  }

  async function loadAgentConversation(conversationId, skipRender) {
    var data = await apiJson(
      "GET",
      "/api/agent/conversations/" + encodeURIComponent(conversationId)
    );
    local.agent.activeId = conversationId;
    local.agent.conversation = data.conversation || null;
    if (!skipRender) renderAgentPanel();
  }

  async function createAgentConversation(title) {
    if (local.agent.busy) return;
    local.agent.busy = true;
    local.agent.error = "";
    renderAgentPanel();
    try {
      var payload = {};
      var trimmed = (title || "").trim();
      if (trimmed) payload.title = trimmed;
      var created = await apiJson("POST", "/api/agent/conversations", payload);
      local.agent.activeId = created.conversation.id;
      local.agent.conversation = created.conversation;
      var overview = await apiJson("GET", "/api/agent");
      local.agent.overview = overview;
      local.agent.conversations = overview.conversations || [];
      local.agent.notice = "已新建对话。";
    } catch (error) {
      local.agent.error = humanize(error);
    }
    local.agent.busy = false;
    renderAgentPanel();
  }

  async function renameAgentConversation(conversationId) {
    if (local.agent.busy) return;
    var current = (local.agent.conversations || []).find(function (item) {
      return item.id === conversationId;
    });
    var next = window.prompt("重命名对话（1–40 个字符）", current ? current.title : "");
    if (next === null) return;
    next = next.trim();
    if (!next) return;
    local.agent.busy = true;
    local.agent.error = "";
    try {
      var result = await apiJson(
        "POST",
        "/api/agent/conversations/" + encodeURIComponent(conversationId) + "/rename",
        { title: next }
      );
      if (local.agent.activeId === conversationId) {
        local.agent.conversation = result.conversation || local.agent.conversation;
      }
      var overview = await apiJson("GET", "/api/agent");
      local.agent.overview = overview;
      local.agent.conversations = overview.conversations || [];
      local.agent.notice = "已重命名对话。";
    } catch (error) {
      local.agent.error = humanize(error);
    }
    local.agent.busy = false;
    renderAgentPanel();
  }

  async function deleteAgentConversation(conversationId) {
    if (local.agent.busy) return;
    if (!window.confirm("删除这个对话及其消息与运行记录？")) return;
    local.agent.busy = true;
    local.agent.error = "";
    renderAgentPanel();
    try {
      await apiJson(
        "DELETE",
        "/api/agent/conversations/" + encodeURIComponent(conversationId)
      );
      if (local.agent.activeId === conversationId) {
        local.agent.activeId = null;
        local.agent.conversation = null;
      }
      var overview = await apiJson("GET", "/api/agent");
      local.agent.overview = overview;
      local.agent.conversations = overview.conversations || [];
      local.agent.notice = "已删除对话。";
    } catch (error) {
      local.agent.error = humanize(error);
    }
    local.agent.busy = false;
    renderAgentPanel();
  }

  async function streamAgentRun(path, conversationId, body) {
    local.agent.busy = true;
    local.agent.error = "";
    local.agent.notice = "";
    local.agent.streaming = {
      conversationId: conversationId,
      runId: "",
      text: "",
      cancelled: false,
    };
    var streamState = local.agent.streaming;
    renderAgentPanel();
    try {
      await agentNdjsonFetch(path, body || {}, function (event) {
        if (!event || !event.type) return;
        if (event.type === "start") {
          streamState.runId = event.runId || "";
        } else if (event.type === "delta") {
          streamState.text += event.text || "";
          renderAgentPanel();
        } else if (event.type === "done") {
          if (event.conversation) local.agent.conversation = event.conversation;
        } else if (event.type === "error") {
          local.agent.error = humanize(
            new AppError(event.code || "agent.internal", event.message || "运行失败")
          );
        }
      });
    } catch (error) {
      local.agent.error = humanize(error);
    }
    local.agent.streaming = null;
    local.agent.busy = false;
    try {
      await loadAgentConversation(conversationId, true);
      var overview = await apiJson("GET", "/api/agent");
      local.agent.overview = overview;
      local.agent.conversations = overview.conversations || [];
    } catch (error) {
      if (!local.agent.error) local.agent.error = humanize(error);
    }
    renderAgentPanel();
  }

  function sendAgentMessage() {
    if (local.agent.busy || !local.agent.activeId) return;
    var input = document.getElementById("agent-message-input");
    var text = input ? input.value.trim() : "";
    if (!text) {
      local.agent.error = "请输入消息内容。";
      renderAgentPanel();
      return;
    }
    var conversationId = local.agent.activeId;
    local.agent.error = "";
    streamAgentRun(
      "/api/agent/conversations/" + encodeURIComponent(conversationId) + "/messages?stream=1",
      conversationId,
      { text: text }
    ).catch(function () {});
  }

  async function cancelAgentStream(conversationId) {
    var streamState = local.agent.streaming;
    if (!streamState || !streamState.runId || streamState.cancelled) return;
    streamState.cancelled = true;
    local.agent.error = "";
    renderAgentPanel();
    try {
      await apiJson(
        "POST",
        "/api/agent/conversations/" +
          encodeURIComponent(conversationId) +
          "/runs/" +
          encodeURIComponent(streamState.runId) +
          "/cancel",
        {}
      );
    } catch (error) {
      streamState.cancelled = false;
      local.agent.error = humanize(error);
      renderAgentPanel();
    }
  }

  function continueAgentRun(conversationId, runId) {
    if (local.agent.busy) return Promise.resolve();
    return streamAgentRun(
      "/api/agent/conversations/" +
        encodeURIComponent(conversationId) +
        "/runs/" +
        encodeURIComponent(runId) +
        "/continue?stream=1",
      conversationId
    );
  }

  function retryAgentRun(conversationId, runId) {
    if (local.agent.busy) return Promise.resolve();
    return streamAgentRun(
      "/api/agent/conversations/" +
        encodeURIComponent(conversationId) +
        "/runs/" +
        encodeURIComponent(runId) +
        "/retry?stream=1",
      conversationId
    );
  }

  async function cancelAgentRun(conversationId, runId) {
    if (local.agent.busy) return;
    local.agent.busy = true;
    local.agent.error = "";
    renderAgentPanel();
    try {
      await apiJson(
        "POST",
        "/api/agent/conversations/" +
          encodeURIComponent(conversationId) +
          "/runs/" +
          encodeURIComponent(runId) +
          "/cancel",
        {}
      );
      local.agent.notice = "运行已取消。";
      await loadAgentConversation(conversationId, true);
      var overview = await apiJson("GET", "/api/agent");
      local.agent.overview = overview;
      local.agent.conversations = overview.conversations || [];
    } catch (error) {
      local.agent.error = humanize(error);
    }
    local.agent.busy = false;
    renderAgentPanel();
  }

  async function decideAgentPending(conversationId, runId, invocationId, approve) {
    if (local.agent.busy) return;
    local.agent.busy = true;
    local.agent.error = "";
    local.agent.notice = "";
    renderAgentPanel();
    try {
      await apiJson(
        "POST",
        "/api/agent/conversations/" +
          encodeURIComponent(conversationId) +
          "/runs/" +
          encodeURIComponent(runId) +
          "/pending/" +
          encodeURIComponent(invocationId) +
          (approve ? "/approve" : "/deny"),
        {}
      );
      local.agent.busy = false;
      continueAgentRun(conversationId, runId);
    } catch (error) {
      local.agent.busy = false;
      local.agent.error = humanize(error);
      renderAgentPanel();
    }
  }

  function renderAgentPanel() {
    if (!elements.agentPanel || IS_ACCOUNT_VIEW) return;
    var panel = elements.agentPanel;
    panel.hidden = local.restricted === "password";
    if (panel.hidden) return;
    clearNode(panel);
    var overview = local.agent.overview || {};
    var gateway = overview.gateway || {};
    var gatewayConfig = gateway.config || {};
    var policy = overview.toolPolicy || {};
    var context = overview.context || {};
    var scheduledTasks = overview.scheduledTasks || [];
    var bridge = overview.bridge || {};
    var conversations = local.agent.conversations || [];
    var active = local.agent.conversation;
    var streaming = local.agent.streaming;

    panel.appendChild(
      h(
        "div",
        { className: "agent-head" },
        h(
          "div",
          null,
          h("h2", { id: "agent-workbench-title", text: "Agent 工作台" }),
          h("p", {
            className: "hint",
            text:
              "与 Agent 对话并完成任务：仅可访问本人的对话与运行；模型网关、工具审批策略、上下文来源、定时任务与桌面桥由实例管理员配置，此处只读。",
          })
        ),
        h("button", {
          type: "button",
          id: "agent-refresh",
          text: local.agent.loading ? "刷新中…" : "刷新",
          disabled: local.agent.loading,
          onclick: function () {
            loadAgentWorkbench().catch(function () {});
          },
        })
      )
    );

    panel.appendChild(
      h("p", {
        id: "agent-readonly-config",
        className: "hint agent-readonly-config",
        text:
          "模型网关：" +
          (gateway.configured ? gatewayConfig.model || "已配置" : "未配置") +
          " · 工具策略：" +
          (policy.mode || "manual") +
          " · 上下文来源：" +
          (agentJoin(context.sources) || "未启用") +
          " · 定时任务：" +
          scheduledTasks.length +
          " 个 · 桌面桥节点：" +
          ((bridge.nodes || []).length) +
          " 个（只读）",
      })
    );
    if (local.agent.error) {
      panel.appendChild(h("p", { id: "agent-error", className: "error", role: "alert", text: local.agent.error }));
    }
    if (local.agent.notice) {
      panel.appendChild(h("p", { id: "agent-notice", className: "hint", text: local.agent.notice }));
    }

    var titleInput = h("input", {
      id: "agent-title-input",
      type: "text",
      maxlength: "40",
      autocomplete: "off",
      placeholder: "新对话标题（可选）",
      "aria-label": "新对话标题",
    });
    var newForm = h(
      "form",
      {
        id: "agent-new-conversation-form",
        className: "agent-new-form",
        onsubmit: function (event) {
          event.preventDefault();
          var value = titleInput.value || "";
          titleInput.value = "";
          createAgentConversation(value).catch(function () {});
        },
      },
      titleInput,
      h("button", {
        type: "submit",
        id: "agent-new-conversation",
        text: "新建对话",
        disabled: local.agent.busy,
      })
    );

    var convList = h("div", { id: "agent-conversation-list", className: "agent-conversation-list" });
    if (!conversations.length) {
      convList.appendChild(
        h("p", {
          className: "hint",
          text: local.agent.loading ? "正在读取 Agent 状态…" : "还没有对话，点击「新建对话」开始。",
        })
      );
    }
    conversations.forEach(function (item) {
      var isActive = item.id === local.agent.activeId;
      convList.appendChild(
        h(
          "div",
          { className: "agent-conversation" + (isActive ? " active" : ""), dataset: { conversationId: item.id } },
          h(
            "button",
            {
              type: "button",
              className: "agent-conv-open",
              disabled: local.agent.busy,
              onclick: function () {
                loadAgentConversation(item.id).catch(function (error) {
                  local.agent.error = humanize(error);
                  renderAgentPanel();
                });
              },
            },
            h("strong", { text: item.title || "新对话" }),
            h("span", {
              className: "hint",
              text:
                agentStatusLabel(item.status) +
                " · " +
                (item.messageCount || 0) +
                " 条消息 · " +
                agentTime(item.updatedAtMs),
            })
          ),
          h(
            "div",
            { className: "agent-conv-actions" },
            h("button", {
              type: "button",
              className: "agent-conv-rename",
              text: "重命名",
              disabled: local.agent.busy,
              onclick: function () {
                renameAgentConversation(item.id).catch(function () {});
              },
            }),
            h("button", {
              type: "button",
              className: "agent-conv-delete danger",
              text: "删除",
              disabled: local.agent.busy,
              onclick: function () {
                deleteAgentConversation(item.id).catch(function () {});
              },
            })
          )
        )
      );
    });

    var main = h("div", { id: "agent-thread", className: "agent-main" });
    if (!active) {
      main.appendChild(
        h("div", {
          className: "empty",
          text: "新建或选择一个对话后即可与 Agent 对话；回复流式显示，工具调用需在本人对话中批准。",
        })
      );
    } else {
      main.appendChild(
        h(
          "div",
          { className: "agent-thread-head" },
          h(
            "div",
            null,
            h("strong", { id: "agent-active-title", text: active.title || "新对话" }),
            h("span", {
              className: "hint",
              text:
                " · " +
                (active.messages || []).length +
                " 条消息 · 更新于 " +
                agentTime(active.updatedAtMs),
            })
          ),
          h(
            "div",
            { className: "agent-conv-actions" },
            h("button", {
              type: "button",
              id: "agent-rename-active",
              text: "重命名",
              disabled: local.agent.busy,
              onclick: function () {
                renameAgentConversation(active.id).catch(function () {});
              },
            }),
            h("button", {
              type: "button",
              id: "agent-delete-active",
              className: "danger",
              text: "删除",
              disabled: local.agent.busy,
              onclick: function () {
                deleteAgentConversation(active.id).catch(function () {});
              },
            })
          )
        )
      );

      var messagesBox = h("div", { id: "agent-messages", className: "agent-messages" });
      var messages = active.messages || [];
      if (!messages.length) {
        messagesBox.appendChild(h("p", { className: "hint", text: "还没有消息。输入任务后，模型会按需调用工具并把结果回填继续生成回复。" }));
      }
      messages.forEach(function (msg) {
        if (msg.role === "user") {
          messagesBox.appendChild(
            h(
              "div",
              { className: "agent-msg user" },
              h("div", { className: "agent-msg-meta", text: "你 · " + agentTime(msg.atMs) }),
              h("div", { className: "agent-msg-text", text: msg.content || "" })
            )
          );
        } else if (msg.role === "assistant") {
          var assistantBox = h(
            "div",
            { className: "agent-msg assistant" },
            h("div", { className: "agent-msg-meta", text: "Agent · " + agentTime(msg.atMs) })
          );
          if (msg.content) {
            assistantBox.appendChild(h("div", { className: "agent-msg-text", text: msg.content }));
          }
          if (msg.toolCalls && msg.toolCalls.length) {
            var calls = h("div", { className: "agent-tool-calls" });
            msg.toolCalls.forEach(function (call) {
              calls.appendChild(h("span", { className: "agent-tool-tag", text: "调用工具 " + (call.name || "tool") }));
            });
            assistantBox.appendChild(calls);
          }
          messagesBox.appendChild(assistantBox);
        } else if (msg.role === "tool") {
          var fullText = msg.content || "";
          var preview = fullText.length > 1200 ? fullText.slice(0, 1200) + "\n…（已截断显示）" : fullText;
          messagesBox.appendChild(
            h(
              "div",
              { className: "agent-msg tool" },
              h("div", { className: "agent-msg-meta", text: "工具结果 · " + (msg.toolName || "tool") }),
              h("pre", { className: "agent-tool-result", text: preview })
            )
          );
        }
      });
      if (streaming && (streaming.text || streaming.runId || streaming.cancelled)) {
        var streamBox = h(
          "div",
          { className: "agent-msg assistant streaming" },
          h("div", {
            className: "agent-msg-meta",
            text: streaming.cancelled ? "Agent · 正在取消…" : "Agent · 正在回复…",
          }),
          h("div", {
            className: "agent-msg-text",
            text: streaming.text || (streaming.cancelled ? "" : "等待模型响应…"),
          })
        );
        if (streaming.runId && !streaming.cancelled) {
          streamBox.appendChild(
            h(
              "div",
              { className: "agent-msg-actions" },
              h("button", {
                type: "button",
                id: "agent-cancel-stream",
                className: "danger",
                text: "取消生成",
                onclick: function () {
                  cancelAgentStream(active.id).catch(function () {});
                },
              })
            )
          );
        }
        messagesBox.appendChild(streamBox);
      }
      main.appendChild(messagesBox);

      var runs = active.runs || [];
      var lastRun = runs.length ? runs[runs.length - 1] : null;
      if (lastRun) {
        if (lastRun.context) {
          var ctx = lastRun.context;
          main.appendChild(
            h("p", {
              id: "agent-context-meta",
              className: "hint agent-context-meta",
              text:
                "上下文引用：" +
                (agentJoin(ctx.sources) || "无") +
                " · 引用 " +
                ((ctx.items || []).length) +
                " 条 · " +
                (ctx.chars || 0) +
                " 字符" +
                (ctx.truncated ? " · 已截断" : "") +
                " · digest " +
                (ctx.digest || "").slice(0, 12),
            })
          );
        }
        if (lastRun.status === "waiting_approval") {
          var pendingList = lastRun.pending || [];
          var approvalBox = h(
            "div",
            { id: "agent-approval", className: "agent-approval" },
            h("strong", {
              text:
                "等待工具审批（" +
                pendingList.length +
                " 个待处理调用）",
            }),
            h("p", {
              className: "hint",
              text: "批准后宿主执行工具并把结果回填给模型继续生成回复；拒绝会告知模型调用被拒。桌面桥任务批准后进入节点队列。",
            })
          );
          pendingList.forEach(function (item) {
            approvalBox.appendChild(
              h(
                "div",
                { className: "agent-approval-item", dataset: { invocationId: item.invocationId } },
                h(
                  "div",
                  { className: "agent-approval-head" },
                  h("strong", { text: item.toolName || "tool" }),
                  h("span", { className: "hint", text: item.invocationId })
                ),
                h(
                  "div",
                  { className: "actions" },
                  h("button", {
                    type: "button",
                    className: "agent-pending-approve",
                    text: local.agent.busy ? "处理中…" : "批准并执行",
                    disabled: local.agent.busy,
                    onclick: function () {
                      decideAgentPending(active.id, lastRun.runId, item.invocationId, true).catch(function () {});
                    },
                  }),
                  h("button", {
                    type: "button",
                    className: "agent-pending-deny",
                    text: "拒绝",
                    disabled: local.agent.busy,
                    onclick: function () {
                      decideAgentPending(active.id, lastRun.runId, item.invocationId, false).catch(function () {});
                    },
                  })
                )
              )
            );
          });
          if (local.agent.busy) {
            approvalBox.appendChild(h("p", { className: "hint", text: "正在处理审批…" }));
          }
          main.appendChild(approvalBox);
        }
        if (lastRun.status === "running") {
          main.appendChild(
            h(
              "div",
              { id: "agent-run-status", className: "agent-run-status" },
              h("span", { className: "hint", text: "运行中…" }),
              h("button", {
                type: "button",
                id: "agent-cancel-run",
                className: "danger",
                text: "取消运行",
                disabled: local.agent.busy,
                onclick: function () {
                  cancelAgentRun(active.id, lastRun.runId).catch(function () {});
                },
              })
            )
          );
        } else if (lastRun.status === "failed" || lastRun.status === "cancelled") {
          main.appendChild(
            h(
              "div",
              { id: "agent-run-status", className: "agent-run-status" },
              h("span", {
                className: "error",
                text:
                  (lastRun.status === "cancelled" ? "已取消" : "运行失败") +
                  " · " +
                  (lastRun.error || "") +
                  (lastRun.errorMessage ? "：" + lastRun.errorMessage : ""),
              }),
              h("button", {
                type: "button",
                id: "agent-retry-run",
                text: "重试",
                disabled: local.agent.busy,
                onclick: function () {
                  retryAgentRun(active.id, lastRun.runId).catch(function () {});
                },
              })
            )
          );
        } else if (lastRun.status === "waiting_approval") {
          main.appendChild(
            h(
              "div",
              { id: "agent-run-status", className: "agent-run-status" },
              h("button", {
                type: "button",
                id: "agent-continue-run",
                text: "继续运行",
                disabled: local.agent.busy,
                onclick: function () {
                  continueAgentRun(active.id, lastRun.runId);
                },
              }),
              h("button", {
                type: "button",
                id: "agent-cancel-run",
                className: "danger",
                text: "取消运行",
                disabled: local.agent.busy,
                onclick: function () {
                  cancelAgentRun(active.id, lastRun.runId).catch(function () {});
                },
              })
            )
          );
        }
      }
      var input = h("textarea", {
        id: "agent-message-input",
        rows: "3",
        maxlength: "4000",
        placeholder: "输入消息（最多 4000 字符）",
        "aria-label": "消息内容",
        disabled: local.agent.busy,
      });
      var form = h(
        "form",
        {
          id: "agent-message-form",
          className: "agent-message-form",
          onsubmit: function (event) {
            event.preventDefault();
            sendAgentMessage();
          },
        },
        input,
        h("div", { className: "actions" },
          h("button", {
            type: "submit",
            id: "agent-send-message",
            text: local.agent.busy ? "运行中…" : "发送",
            disabled: local.agent.busy,
          })
        )
      );
      main.appendChild(form);
    }

    panel.appendChild(
      h(
        "div",
        { className: "agent-layout" },
        h("aside", { className: "agent-sidebar" }, newForm, convList),
        main
      )
    );
    var messagesNow = document.getElementById("agent-messages");
    if (messagesNow) messagesNow.scrollTop = messagesNow.scrollHeight;
  }

  function render() {
    if (!elements.status) renderShell();
    renderViewNav();
    if (IS_ACCOUNT_VIEW) {
      if (elements.lockButton) elements.lockButton.hidden = true;
      if (elements.logoutButton) elements.logoutButton.hidden = false;
      if (elements.securityPanel) {
        elements.securityPanel.hidden = false;
        renderSecurityPanel();
      }
      return;
    }
    if (elements.lockButton) elements.lockButton.hidden = !local.unlocked;
    if (elements.logoutButton) elements.logoutButton.hidden = false;
    if (!local.unlocked) {
      local.totpEnrollment = null;
      local.totpSetupOpen = false;
    }
    var restricted = Boolean(local.restricted);
    renderSettingsPanel();
    renderOrdinaryPanel();
    renderAgentPanel();
    renderOnboarding();
    renderVaultPanel();
    renderWorkspaceShell();
    if (local.vaultEnabled) {
      if (elements.devicePanel) elements.devicePanel.hidden = false;
      renderDevicePanel();
      renderRecoveryPanel();
      renderRecoveryWizardPanel();
    } else {
      if (elements.devicePanel) elements.devicePanel.hidden = true;
      if (elements.workspacesPanel) elements.workspacesPanel.hidden = true;
      if (elements.recoveryPanel) elements.recoveryPanel.hidden = true;
      if (elements.recoveryWizardPanel) elements.recoveryWizardPanel.hidden = true;
    }
    if (!local.unlocked) {
      clearNode(elements.workspaceList);
      clearNode(elements.workspaceDetail);
      clearNode(elements.objectTools);
      clearNode(elements.objectList);
      clearNode(elements.objectView);
      if (elements.governancePanel) clearNode(elements.governancePanel);
      if (elements.myInvitations) clearNode(elements.myInvitations);
    }
  }

  async function refreshWorkspaces() {
    setError("");
    clearNode(elements.workspaceList);
    var data = await apiJson("GET", "/api/workspaces");
    var all = (data && data.workspaces) || [];
    local.ordinaryWorkspaces = all.filter(function (ws) {
      return (ws.vaultMode || "") === "ordinary";
    });
    local.workspaces = all.filter(function (ws) {
      return (ws.vaultMode || "") === "workspace_e2ee";
    });
    if (hasExistingVaultState()) local.vaultEnabled = true;
    renderOrdinaryPanel();
    renderOnboarding();
    renderVaultPanel();
    if (local.ordinaryWorkspaces.length > 0) {
      var exists = local.ordinaryWorkspaces.some(function (ws) {
        return ordinaryWorkspaceId(ws) === local.selectedOrdinaryId;
      });
      if (!exists) {
        var preferred =
          local.ordinaryWorkspaces.find(function (ws) {
            return ordinaryWorkspaceId(ws) === session.defaultWorkspaceId;
          }) || local.ordinaryWorkspaces[0];
        await openOrdinaryWorkspace(ordinaryWorkspaceId(preferred)).catch(function () {});
      }
    } else {
      local.selectedOrdinaryId = null;
      local.ordinaryDetail = null;
      renderOrdinaryPanel();
    }
    if (!local.vaultEnabled || !local.unlocked) return;
    if (!hasDeviceCredential()) {
      elements.workspaceList.appendChild(
        h("p", { className: "hint", text: "请先完成设备登记与批准，再查看保险柜工作区。" })
      );
      return;
    }
    elements.workspaceList.setAttribute("aria-busy", "true");
    var workspaces = local.workspaces;
    elements.workspaceList.setAttribute("aria-busy", "false");
    renderWorkspaceShell();
    renderOnboarding();
    workspaces.forEach(function (ws) {
      var wsId = ws.workspaceId || ws.id;
      var stateText =
        ws.directoryVersion === 0 ? " · 未初始化" : " · epoch " + ws.keyEpoch;
      var openButton = h("button", {
        type: "button",
        text: "打开",
        dataset: { action: "open-workspace", workspaceId: wsId },
        onclick: function () {
          openWorkspace(wsId).catch(function (error) {
            setError(humanize(error));
            setStatus("");
          });
        },
      });
      elements.workspaceList.appendChild(
        h(
          "div",
          { className: "row" },
          h(
            "div",
            { className: "row-main" },
            h("strong", { text: ws.name || ws.slug || wsId }),
            h("span", {
              className: "hint",
              text:
                " · " +
                (ROLE_LABELS[ws.role] || ws.role || "") +
                stateText +
                " · " +
                wsId
            })
          ),
          openButton
        )
      );
    });
    if (workspaces.length === 0) {
      elements.workspaceList.appendChild(
        h("p", {
          className: "hint",
          text:
            session.installProfile === "blank"
              ? "当前为空白档：尚未创建保险柜工作区。可在上方表单创建并初始化首个保险柜工作区。"
              : "当前账号尚未加入保险柜工作区。",
        })
      );
    }
    if (session.installProfile === "personal") {
      clearNode(elements.myInvitations);
    } else {
      await loadMyInvitations();
    }
  }

  async function verifyDirectory(workspaceId) {
    var headView = await apiJson(
      "GET",
      "/api/workspaces/" + encodeURIComponent(workspaceId) + "/directory"
    );
    var version = headView && headView.version;
    if (!Number.isInteger(version) || version < 1 || version > 10000) {
      throw new AppError("workspace.directory", "目录版本非法");
    }
    var views = new Array(version);
    views[version - 1] = headView;
    for (var v = 1; v < version; v += 1) {
      views[v - 1] = await apiJson(
        "GET",
        "/api/workspaces/" + encodeURIComponent(workspaceId) + "/directory?version=" + v
      );
    }
    var wsState = local.state.workspaces && local.state.workspaces[workspaceId];
    var known =
      wsState && wsState.headVersion && wsState.headSha256
        ? { version: wsState.headVersion, sha256: wsState.headSha256 }
        : null;
    var verified = wasm.call("browser_verify_directory_views", {
      workspaceId: workspaceId,
      views: views,
      known: known,
    });
    var member = verified.head.members.find(function (entry) {
      return entry.accountId === session.accountId;
    });
    return {
      verified: verified,
      member: member || null,
    };
  }

  function clearObjectView() {
    if (elements.objectView) clearNode(elements.objectView);
    local.objectPlaintext = null;
    local.objectViewKey = null;
  }

  async function initializeWorkspaceFlow(workspaceId) {
    if (!local.unlocked) {
      throw new AppError("workspace.state", "本地密钥尚未解锁");
    }
    if (!hasDeviceCredential()) {
      throw new AppError("workspace.device-credential", "请先完成设备登记与批准");
    }
    setStatus("正在本地生成工作区密钥、目录与恢复包…");
    var material = wasm.call("browser_workspace_init", { workspaceId: workspaceId });
    var init;
    try {
      init = await apiJson(
        "POST",
        "/api/workspaces/" + encodeURIComponent(workspaceId) + "/initialize",
        {
          directory: material.directory,
          envelope: material.envelope,
          recoveryPackage: material.recoveryPackage,
        },
        { signed: true, workspaceId: workspaceId }
      );
    } catch (error) {
      material = null;
      throw error;
    }
    var wsState = getWorkspaceState(workspaceId);
    wsState.role = "workspace_owner";
    wsState.headVersion = 1;
    wsState.headSha256 = init.directorySha256 || material.directorySha256;
    wsState.readyEpochs = [1];
    wsState.verifiedCommitments = { "1": material.keyCommitment };
    wsState.latestRecoveryVersion = init.recoveryVersion || 1;
    wsState.updatedAtMs = Date.now();
    await savePublicState();
    local.recoveryMaterial = {
      workspaceId: workspaceId,
      recoveryVersion: init.recoveryVersion || 1,
      recoveryCode: material.recoveryCode,
      keeperCode: material.keeperCode,
    };
    material = null;
    renderRecoveryPanel();
    setStatus("工作区已初始化。请立即保存一次性恢复材料并确认清除。", "ok");
    return init;
  }

  async function createWorkspaceFromForm() {
    if (!local.unlocked || !hasDeviceCredential()) {
      throw new AppError("workspace.device-credential", "请先完成设备登记与批准");
    }
    var slug = elements.workspaceSlug.value.trim();
    var name = elements.workspaceName.value.trim();
    if (!slug || !name) {
      throw new AppError("workspace.directory", "请填写工作区 slug 与名称");
    }
    setStatus("正在创建工作区…");
    var record = await apiJson(
      "POST",
      "/api/workspaces",
      { slug: slug, name: name },
      { signed: true, workspaceId: "" }
    );
    var workspaceId = record.id;
    elements.workspaceSlug.value = "";
    elements.workspaceName.value = "";
    await refreshWorkspaces();
    try {
      await initializeWorkspaceFlow(workspaceId);
    } catch (error) {
      await refreshWorkspaces().catch(function () {});
      throw error;
    }
    await refreshWorkspaces();
    await openWorkspace(workspaceId);
    setStatus("工作区已创建并初始化；请保存一次性恢复材料后确认清除。", "ok");
  }

  function renderUninitializedWorkspace(detail) {
    clearNode(elements.workspaceDetail);
    clearNode(elements.objectTools);
    clearNode(elements.objectList);
    clearObjectView();
    if (elements.governancePanel) clearNode(elements.governancePanel);
    local.pluginList = null;
    var workspaceId = detail.id;
    var role = null;
    local.workspaces.forEach(function (ws) {
      if ((ws.workspaceId || ws.id) === workspaceId) role = ws.role;
    });
    local.memberRole = role;
    elements.workspaceDetail.appendChild(h("h3", { text: "工作区尚未初始化" }));
    elements.workspaceDetail.appendChild(
      h("p", {
        id: "workspace-summary",
        className: "hint",
        dataset: { workspaceId: workspaceId },
        text:
          "工作区 " +
          workspaceId +
          " · " +
          (detail.name || detail.slug || "") +
          " · 角色 " +
          (ROLE_LABELS[role] || role || "") +
          " · 尚未初始化（epoch 0）",
      })
    );
    if (role === "workspace_owner") {
      elements.workspaceDetail.appendChild(
        h("p", {
          className: "hint",
          text: "初始化将在本地生成工作区密钥、目录 v1 与恢复包，并上传加密材料到服务端；服务端不会获得密钥或恢复码。",
        })
      );
      elements.workspaceDetail.appendChild(
        h(
          "div",
          { className: "actions" },
          h("button", {
            type: "button",
            id: "workspace-init-button",
            text: "初始化工作区",
            onclick: async function () {
              setError("");
              try {
                await initializeWorkspaceFlow(workspaceId);
                await refreshWorkspaces();
                await openWorkspace(workspaceId);
                setStatus("工作区已初始化；请保存一次性恢复材料后确认清除。", "ok");
              } catch (error) {
                setError(humanize(error));
                setStatus("");
              }
            },
          })
        )
      );
    } else {
      elements.workspaceDetail.appendChild(
        h("p", {
          className: "hint",
          text: "等待工作区所有者完成初始化后再打开。",
        })
      );
    }
  }

  async function openWorkspace(workspaceId) {
    if (!local.unlocked) return;
    setError("");
    setStatus("正在校验目录链与解密密钥…");
    clearObjectView();
    clearNode(elements.objectList);
    clearNode(elements.objectTools);
    clearNode(elements.workspaceDetail);
    if (elements.governancePanel) clearNode(elements.governancePanel);
    local.pluginList = null;
    local.selectedWorkspaceId = workspaceId;
    local.memberRole = null;
    local.directoryHead = null;
    local.directorySha256 = null;
    local.objects = [];
    try {
      var detail = await apiJson(
        "GET",
        "/api/workspaces/" + encodeURIComponent(workspaceId)
      );
      var workspaceInfo = detail && detail.workspace ? detail.workspace : detail;
      if (workspaceInfo && workspaceInfo.directoryVersion === 0) {
        renderUninitializedWorkspace(workspaceInfo);
        setStatus("工作区尚未初始化。", "info");
        return;
      }
      var dirResult = await verifyDirectory(workspaceId);
      var verified = dirResult.verified;
      var head = verified.head;
      local.directoryHead = head;
      local.directorySha256 = verified.directorySha256;
      var wsState = getWorkspaceState(workspaceId);
      wsState.role = dirResult.member ? dirResult.member.role : undefined;
      wsState.headVersion = verified.headVersion;
      wsState.headSha256 = verified.directorySha256;
      wsState.updatedAtMs = Date.now();
      await savePublicState();

      if (!dirResult.member) {
        throw new AppError("workspace.forbidden", "当前账号不是工作区 active 成员");
      }
      local.memberRole = dirResult.member.role;
      var deviceEntry = null;
      dirResult.member.devices.forEach(function (device) {
        if (device.deviceId === (local.deviceStatus && local.deviceStatus.deviceId)) {
          deviceEntry = device;
        }
      });
      if (!deviceEntry) {
        throw new AppError(
          "workspace.device-revoked",
          "当前设备尚未加入工作区目录，需要 Owner/Admin 执行 device-add-to-workspace"
        );
      }

      // 同步个人信封：每次请求新 nonce/timestamp，由 WASM 内存设备私钥签名。
      var envResp = await apiJson(
        "GET",
        "/api/workspaces/" + encodeURIComponent(workspaceId) + "/envelopes/mine",
        undefined,
        { signed: true, workspaceId: workspaceId }
      );
      if (
        envResp.workspaceId !== workspaceId ||
        envResp.deviceId !== local.deviceStatus.deviceId ||
        !Array.isArray(envResp.envelopes)
      ) {
        throw new AppError("workspace.key-envelope", "个人信封响应身份不匹配");
      }
      var readyEpochs = [];
      var commitments = {};
      for (var i = 0; i < envResp.envelopes.length; i += 1) {
        var item = envResp.envelopes[i];
        var opened = wasm.call("browser_open_envelope", {
          envelope: item.envelope,
          directory: head,
          expectedEnvelopeSha256: item.envelopeSha256,
        });
        readyEpochs.push(opened.keyEpoch);
        commitments[String(opened.keyEpoch)] = opened.keyCommitment;
      }
      readyEpochs.sort(function (a, b) {
        return a - b;
      });
      wsState.readyEpochs = readyEpochs;
      wsState.verifiedCommitments = commitments;
      wsState.updatedAtMs = Date.now();
      await savePublicState();

      renderWorkspaceDetail(workspaceId, verified, dirResult.member);
      setStatus("目录链与密钥信封校验通过。", "ok");
      await loadObjects(workspaceId, head.keyEpoch);
    } catch (error) {
      local.memberRole = null;
      local.directoryHead = null;
      clearNode(elements.objectTools);
      clearObjectView();
      if (elements.governancePanel) clearNode(elements.governancePanel);
      local.pluginList = null;
      setError(humanize(error));
      setStatus("");
    }
  }

  function renderWorkspaceDetail(workspaceId, verified, member) {
    clearNode(elements.workspaceDetail);
    var head = verified.head;
    elements.workspaceDetail.appendChild(
      h("h3", { text: "当前工作区详情" })
    );
    elements.workspaceDetail.appendChild(
      h("p", {
        id: "workspace-summary",
        className: "hint",
        dataset: { workspaceId: workspaceId },
        text:
          "工作区 " +
          workspaceId +
          " · 角色 " +
          (ROLE_LABELS[member.role] || member.role) +
          " · 目录 v" +
          head.version +
          " · epoch " +
          head.keyEpoch +
          " · " +
          head.rotationState,
      })
    );
    var quotaBox = h("p", {
      id: "workspace-quota-summary",
      className: "hint",
      text: "配额：正在读取…",
    });
    elements.workspaceDetail.appendChild(quotaBox);
    loadQuotaSummary(workspaceId, quotaBox);
    if (member.role === "workspace_owner" || member.role === "workspace_admin") {
      var exportPw = h("input", {
        id: "workspace-export-password",
        type: "password",
        autocomplete: "new-password",
        maxlength: "128",
        "aria-label": "导出包口令",
      });
      var exportPw2 = h("input", {
        id: "workspace-export-password-confirm",
        type: "password",
        autocomplete: "new-password",
        maxlength: "128",
        "aria-label": "确认导出包口令",
      });
      var exportForm = h(
        "form",
        {
          id: "workspace-export-form",
          className: "inline-form",
          onsubmit: async function (event) {
            event.preventDefault();
            setError("");
            var p1 = exportPw.value;
            var p2 = exportPw2.value;
            exportPw.value = "";
            exportPw2.value = "";
            if (!p1) {
              setError("请输入导出包口令");
              return;
            }
            if (p1 !== p2) {
              setError("两次输入的导出包口令不一致");
              return;
            }
            try {
              await exportWorkspaceFlow(workspaceId, p1);
            } catch (error) {
              setError(humanize(error));
              setStatus("");
            }
          },
        },
        h("label", { for: "workspace-export-password", text: "导出包口令" }),
        exportPw,
        h("label", { for: "workspace-export-password-confirm", text: "确认导出包口令" }),
        exportPw2,
        h(
          "div",
          { className: "actions" },
          h("button", {
            type: "submit",
            id: "workspace-export-submit",
            text: "导出工作区（加密包）",
          })
        )
      );
      elements.workspaceDetail.appendChild(h("h4", { text: "导出工作区" }));
      elements.workspaceDetail.appendChild(
        h("p", {
          className: "hint",
          text: "Owner/Admin 可将全部未删除对象导出为口令加密的可携带包（hivepost-workspace-export schema 1，单文件上限 256 MiB）；不含 WK/私钥/恢复码/套件/成员/邀请。请牢记导出包口令。",
        })
      );
      elements.workspaceDetail.appendChild(exportForm);
    }
    var memberRows = head.members.map(function (entry) {
      return h("li", {
        text:
          (entry.accountId || entry.memberId) +
          " · " +
          (ROLE_LABELS[entry.role] || entry.role) +
          " · 设备 " +
          entry.devices.length,
      });
    });
    elements.workspaceDetail.appendChild(
      h("div", { className: "members" }, h("strong", { text: "成员" }), h("ul", null, memberRows))
    );
    renderObjectTools(workspaceId, member, head);
    renderGovernancePanel(workspaceId, member, head);
  }

  function renderObjectTools(workspaceId, member, head) {
    clearNode(elements.objectTools);
    var canWrite = WRITE_ROLES.indexOf(member.role) >= 0;
    if (!canWrite) {
      elements.objectTools.appendChild(
        h("p", {
          id: "object-readonly-hint",
          className: "hint",
          text: "当前角色为只读，不能创建、编辑或删除对象。",
        })
      );
      return;
    }
    if (head.rotationState !== "steady") {
      elements.objectTools.appendChild(
        h("p", {
          id: "object-rotation-hint",
          className: "hint",
          text: "密钥轮换未完成，暂不允许写入或删除对象；请先完成轮换。",
        })
      );
      return;
    }
    var keyInput = h("input", {
      id: "object-key",
      type: "text",
      autocomplete: "off",
      placeholder: "例如 record/my-note 或 version/note-1",
      "aria-label": "对象键",
    });
    var typeSelect = h("select", { id: "object-type", "aria-label": "对象类型" });
    OBJECT_TYPES.forEach(function (type) {
      typeSelect.appendChild(h("option", { value: type, text: type }));
    });
    typeSelect.value = "version_body";
    var contentArea = h("textarea", {
      id: "object-content",
      rows: 8,
      placeholder: "输入对象文本内容（正文仅在浏览器本地加密）",
      "aria-label": "对象文本内容",
    });
    var metaInput = h("input", {
      id: "object-metadata",
      type: "text",
      autocomplete: "off",
      placeholder: '可选 JSON 对象，例如 {"kind":"note"}',
      "aria-label": "对象元数据 JSON",
    });
    var fileInput = h("input", {
      id: "object-file-input",
      type: "file",
      hidden: true,
      "aria-label": "选择要导入的文件",
    });
    fileInput.addEventListener("change", function () {
      var file = fileInput.files && fileInput.files[0];
      fileInput.value = "";
      if (!file) return;
      setError("");
      importFileObject(workspaceId, file).catch(function (error) {
        setError(humanize(error));
        setStatus("");
      });
    });
    var form = h(
      "form",
      {
        id: "object-write-form",
        className: "object-form",
        onsubmit: async function (event) {
          event.preventDefault();
          setError("");
          try {
            await saveTextObject(workspaceId, keyInput, typeSelect, contentArea, metaInput);
          } catch (error) {
            setError(humanize(error));
            setStatus("");
          }
        },
      },
      h("h3", { text: "写入对象" }),
      h("p", {
        className: "hint",
        text: "对象键格式为「前缀/名称」（前缀：record/version/asset/evidence/fact/sync/other）；同键不可覆盖，编辑请使用「另存为新版本」；删除为逻辑删除。",
      }),
      h("label", { for: "object-key", text: "对象键" }),
      keyInput,
      h("label", { for: "object-type", text: "对象类型" }),
      typeSelect,
      h("label", { for: "object-content", text: "文本内容" }),
      contentArea,
      h("label", { for: "object-metadata", text: "元数据 JSON（可选）" }),
      metaInput,
      h(
        "div",
        { className: "actions" },
        h("button", {
          type: "submit",
          id: "object-write-submit",
          text: "保存文本对象（新键）",
        }),
        h("button", {
          type: "button",
          id: "object-import-button",
          text: "导入文件并保存",
          onclick: function () {
            fileInput.click();
          },
        }),
        fileInput
      )
    );
    elements.objectTools.appendChild(form);
  }

  async function putSealedObject(
    workspaceId,
    objectKey,
    objectType,
    plaintextBytes,
    metadataB64
  ) {
    if (!local.unlocked || local.selectedWorkspaceId !== workspaceId) {
      throw new AppError("workspace.state", "工作区未打开或已锁定");
    }
    var head = local.directoryHead;
    if (!head) {
      throw new AppError("workspace.state", "工作区尚未打开");
    }
    if (head.rotationState !== "steady") {
      throw new AppError("workspace.rotation-pending", "密钥轮换未完成，暂不允许写入");
    }
    if (!isValidObjectKey(objectKey)) {
      throw new AppError(
        "workspace.object",
        "对象键非法：需为「前缀/名称」（前缀 record/version/asset/evidence/fact/sync/other，名称仅字母数字 . _ : -）"
      );
    }
    var sealed = wasm.call("browser_object_seal", {
      workspaceId: workspaceId,
      objectKey: objectKey,
      objectType: objectType,
      keyEpoch: head.keyEpoch,
      plaintextBase64: bytesToBase64(plaintextBytes),
    });
    var container = base64ToBytes(sealed.containerBase64);
    var headers = {};
    if (metadataB64) headers["X-Hivepost-Object-Metadata-B64"] = metadataB64;
    return apiJson("PUT", objectPath(workspaceId, objectKey), undefined, {
      signed: true,
      workspaceId: workspaceId,
      rawBody: container,
      contentType: "application/octet-stream",
      headers: headers,
    });
  }

  async function saveTextObject(workspaceId, keyInput, typeSelect, contentArea, metaInput) {
    var key = keyInput.value.trim();
    if (!key) {
      throw new AppError("workspace.object", "请输入对象键（例如 record/my-note）");
    }
    var objectType = typeSelect.value;
    var metadataB64 = encodeMetadata(metaInput.value);
    var plaintext = new TextEncoder().encode(contentArea.value);
    setStatus("正在本地加密并保存对象…");
    await putSealedObject(workspaceId, key, objectType, plaintext, metadataB64);
    keyInput.value = "";
    contentArea.value = "";
    metaInput.value = "";
    await loadObjects(workspaceId, local.directoryHead.keyEpoch);
    setStatus("对象已保存：" + key, "ok");
  }

  async function importFileObject(workspaceId, file) {
    if (file.size > 16 * 1024 * 1024 - 4096) {
      throw new AppError("workspace.object-too-large", "文件过大（上限约 16 MiB）");
    }
    var keyInput = document.getElementById("object-key");
    var key = keyInput ? keyInput.value.trim() : "";
    if (!key) {
      key = "asset/" + sanitizeFileTail(file.name);
      if (keyInput) keyInput.value = key;
    }
    if (!isValidObjectKey(key)) {
      throw new AppError("workspace.object", "对象键非法：请修正后重试");
    }
    var typeSelect = document.getElementById("object-type");
    var metaInput = document.getElementById("object-metadata");
    var objectType =
      key.indexOf("asset/") === 0
        ? "asset"
        : typeSelect
        ? typeSelect.value
        : defaultObjectTypeForKey(key);
    if (typeSelect) typeSelect.value = objectType;
    var metadataB64 = encodeMetadata(metaInput ? metaInput.value : "");
    setStatus("正在读取文件并本地加密…");
    var buffer = await file.arrayBuffer();
    await putSealedObject(workspaceId, key, objectType, new Uint8Array(buffer), metadataB64);
    if (keyInput) keyInput.value = "";
    if (metaInput) metaInput.value = "";
    await loadObjects(workspaceId, local.directoryHead.keyEpoch);
    setStatus("文件已加密保存：" + key, "ok");
  }

  async function deleteObject(workspaceId, objectKey, headKeyEpoch) {
    if (
      !window.confirm(
        "删除对象 " +
          objectKey +
          "？这是逻辑删除：列表与读取将不再可见，已删键不可重建；服务端密文、旧备份与已导出副本不会立即销毁，成员此前已解密内容不可收回。"
      )
    ) {
      return;
    }
    setError("");
    setStatus("正在删除对象…");
    await apiJson("DELETE", objectPath(workspaceId, objectKey), undefined, {
      signed: true,
      workspaceId: workspaceId,
    });
    if (local.objectViewKey === objectKey) clearObjectView();
    await loadObjects(workspaceId, headKeyEpoch);
    setStatus("对象已逻辑删除：" + objectKey, "ok");
  }

  function prefillNewVersion(workspaceId, objectKey, objectType) {
    var keyInput = document.getElementById("object-key");
    if (!keyInput) {
      setError("当前无法写入（只读角色或轮换进行中）");
      return;
    }
    var contentArea = document.getElementById("object-content");
    var typeSelect = document.getElementById("object-type");
    var metaInput = document.getElementById("object-metadata");
    var newKey = suggestNewVersionKey(objectKey);
    keyInput.value = newKey;
    if (typeSelect) typeSelect.value = objectType || defaultObjectTypeForKey(newKey);
    if (contentArea) {
      if (local.objectPlaintext && local.objectPlaintext.objectKey === objectKey) {
        try {
          contentArea.value = new TextDecoder("utf-8", { fatal: true }).decode(
            local.objectPlaintext.bytes
          );
        } catch (_) {
          contentArea.value = "";
          setError("二进制对象无法在文本框中编辑；请下载后重新导入为文件");
        }
      } else {
        contentArea.value = "";
      }
    }
    if (metaInput) metaInput.value = JSON.stringify({ replaces: objectKey });
    keyInput.focus();
    setStatus(
      "已填入新对象键与当前内容；修改后保存将创建新版本（原对象保持不变）。",
      "info"
    );
  }

  async function loadObjects(workspaceId, headKeyEpoch) {
    clearNode(elements.objectList);
    var data = await apiJson(
      "GET",
      "/api/workspaces/" + encodeURIComponent(workspaceId) + "/objects"
    );
    local.objects = (data && data.objects) || [];
    if (local.objects.length === 0) {
      elements.objectList.appendChild(
        h("p", { className: "hint", text: "该工作区尚无对象。" })
      );
      return;
    }
    var canWrite =
      WRITE_ROLES.indexOf(local.memberRole) >= 0 &&
      local.directoryHead &&
      local.directoryHead.rotationState === "steady";
    local.objects.forEach(function (object) {
      var actions = h(
        "div",
        { className: "row-actions" },
        h("button", {
          type: "button",
          text: "读取解密",
          dataset: { action: "read-object", objectKey: object.objectKey },
          onclick: function () {
            readObject(workspaceId, object.objectKey, headKeyEpoch).catch(function (error) {
              clearObjectView();
              setError(humanize(error));
              setStatus("");
            });
          },
        })
      );
      if (canWrite) {
        actions.appendChild(
          h("button", {
            type: "button",
            className: "danger",
            text: "删除",
            dataset: { action: "delete-object", objectKey: object.objectKey },
            onclick: function () {
              deleteObject(workspaceId, object.objectKey, headKeyEpoch).catch(function (error) {
                setError(humanize(error));
                setStatus("");
              });
            },
          })
        );
      }
      elements.objectList.appendChild(
        h(
          "div",
          { className: "row" },
          h(
            "div",
            { className: "row-main" },
            h("strong", { text: object.objectKey }),
            h("span", {
              className: "hint",
              text:
                " · " +
                object.objectType +
                " · epoch " +
                object.keyEpoch +
                " · " +
                object.byteSize +
                "B",
            })
          ),
          actions
        )
      );
    });
  }

  async function readObject(workspaceId, objectKey, headKeyEpoch) {
    if (!local.unlocked || local.selectedWorkspaceId !== workspaceId) {
      throw new AppError("workspace.state", "工作区未打开或已锁定");
    }
    setError("");
    clearObjectView();
    setStatus("正在读取并本地解密对象…");
    try {
      var bytes = await apiJson("GET", objectPath(workspaceId, objectKey), undefined, {
        signed: true,
        workspaceId: workspaceId,
        binary: true,
      });
      var decoded = wasm.call("browser_open_object", {
        bytesBase64: bytesToBase64(new Uint8Array(bytes)),
        workspaceId: workspaceId,
        objectKey: objectKey,
        headKeyEpoch: headKeyEpoch,
      });
      var plaintextBytes = base64ToBytes(decoded.plaintextBase64);
      local.objectPlaintext = {
        objectKey: objectKey,
        bytes: plaintextBytes,
        objectType: decoded.header.objectType,
        keyEpoch: decoded.header.keyEpoch,
      };
      local.objectViewKey = objectKey;
      var text = "";
      try {
        text = new TextDecoder("utf-8", { fatal: true }).decode(plaintextBytes);
      } catch (_) {
        text = "[二进制内容 " + decoded.plaintextBytes + " 字节；可下载解密内容或导入为新对象]";
      }
      var pre = h("pre", { id: "object-text", text: text });
      elements.objectView.appendChild(
        h("p", {
          className: "hint",
          text:
            "对象 " +
            objectKey +
            " · 类型 " +
            decoded.header.objectType +
            " · epoch " +
            decoded.header.keyEpoch +
            " · " +
            decoded.plaintextBytes +
            "B · 摘要 " +
            decoded.containerDigest.slice(0, 16) +
            "…",
        })
      );
      var viewActions = h(
        "div",
        { className: "actions" },
        h("button", {
          type: "button",
          id: "object-export-button",
          text: "下载解密内容",
          onclick: function () {
            if (!local.objectPlaintext || local.objectPlaintext.objectKey !== objectKey) {
              setError("明文已清除，请重新读取对象");
              return;
            }
            var tail = objectKey.split("/").slice(1).join("_") || "object";
            downloadBytes(tail, local.objectPlaintext.bytes, "application/octet-stream", true);
          },
        })
      );
      if (
        WRITE_ROLES.indexOf(local.memberRole) >= 0 &&
        local.directoryHead &&
        local.directoryHead.rotationState === "steady"
      ) {
        viewActions.appendChild(
          h("button", {
            type: "button",
            id: "object-new-version-button",
            text: "另存为新版本",
            onclick: function () {
              prefillNewVersion(workspaceId, objectKey, decoded.header.objectType);
            },
          })
        );
      }
      elements.objectView.appendChild(viewActions);
      elements.objectView.appendChild(pre);
      setStatus("对象已解密并校验。", "ok");
    } catch (error) {
      clearObjectView();
      throw error;
    }
  }

  // ---------------- S3-B：共享视图/信封/轮换/恢复辅助 ----------------

  function knownOf(workspaceId) {
    var wsState =
      local.state && local.state.workspaces && local.state.workspaces[workspaceId];
    return wsState && wsState.headVersion && wsState.headSha256
      ? { version: wsState.headVersion, sha256: wsState.headSha256 }
      : null;
  }

  async function fetchDirectoryViews(workspaceId) {
    var headView = await apiJson(
      "GET",
      "/api/workspaces/" + encodeURIComponent(workspaceId) + "/directory"
    );
    var version = headView && headView.version;
    if (!Number.isInteger(version) || version < 1 || version > 10000) {
      throw new AppError("workspace.directory", "目录版本非法");
    }
    var views = new Array(version);
    views[version - 1] = headView;
    for (var v = 1; v < version; v += 1) {
      views[v - 1] = await apiJson(
        "GET",
        "/api/workspaces/" + encodeURIComponent(workspaceId) + "/directory?version=" + v
      );
    }
    var verified = wasm.call("browser_verify_directory_views", {
      workspaceId: workspaceId,
      views: views,
      known: knownOf(workspaceId),
    });
    return {
      views: views,
      verified: verified,
      head: verified.head,
      headSha: verified.directorySha256,
      headVersion: verified.headVersion,
    };
  }

  async function fetchMyEnvelopes(workspaceId) {
    var resp = await apiJson(
      "GET",
      "/api/workspaces/" + encodeURIComponent(workspaceId) + "/envelopes/mine",
      undefined,
      { signed: true, workspaceId: workspaceId }
    );
    if (
      resp.workspaceId !== workspaceId ||
      resp.deviceId !== local.deviceStatus.deviceId ||
      !Array.isArray(resp.envelopes)
    ) {
      throw new AppError("workspace.key-envelope", "个人信封响应身份不匹配");
    }
    return resp.envelopes;
  }

  async function postEnvelopes(workspaceId, envelopes) {
    var list = envelopes || [];
    for (var i = 0; i < list.length; i += 1) {
      var env = list[i];
      var posted = await apiJson(
        "POST",
        "/api/workspaces/" + encodeURIComponent(workspaceId) + "/envelopes",
        { envelope: env },
        { signed: true, workspaceId: workspaceId }
      );
      if (
        posted.keyEpoch !== env.keyEpoch ||
        posted.recipientDeviceId !== env.deviceId
      ) {
        throw new AppError("workspace.key-envelope", "信封上传响应不一致");
      }
    }
  }

  async function latestRecoveryVersion(workspaceId) {
    try {
      var view = await apiJson(
        "GET",
        "/api/workspaces/" + encodeURIComponent(workspaceId) + "/recovery-package",
        undefined,
        { signed: true, workspaceId: workspaceId }
      );
      return Number(view.recoveryVersion) || 0;
    } catch (error) {
      if (error && error.code === "workspace.recovery") return 0;
      throw error;
    }
  }

  async function finishPendingRotation(workspaceId, pending, submit) {
    var report = await apiJson(
      submit.method || "PUT",
      submit.path,
      { directory: pending.pendingDirectory },
      { signed: true, workspaceId: workspaceId }
    );
    if (report.rotationState !== "pending") {
      throw new AppError("workspace.directory", "服务端未接受 pending 目录");
    }
    await postEnvelopes(workspaceId, pending.envelopes);
    var completed = wasm.call("browser_rotate_complete", {
      workspaceId: workspaceId,
    });
    var completionReport = await apiJson(
      "PUT",
      "/api/workspaces/" + encodeURIComponent(workspaceId) + "/directory",
      { directory: completed.completionDirectory },
      { signed: true, workspaceId: workspaceId }
    );
    if (
      completionReport.rotationState !== "steady" ||
      completionReport.rotationCompleted !== true
    ) {
      throw new AppError("workspace.key-epoch", "服务端未完成轮换");
    }
    var latest = await latestRecoveryVersion(workspaceId);
    var mine = await fetchMyEnvelopes(workspaceId);
    var finished = wasm.call("browser_rotate_finish", {
      workspaceId: workspaceId,
      myEnvelopes: mine,
      latestRecoveryVersion: latest,
    });
    var putPkg = await apiJson(
      "PUT",
      "/api/workspaces/" + encodeURIComponent(workspaceId) + "/recovery-package",
      { package: finished.recoveryPackage },
      { signed: true, workspaceId: workspaceId }
    );
    if (putPkg.recoveryVersion !== finished.recoveryVersion) {
      throw new AppError("workspace.recovery", "恢复包新版本响应不一致");
    }
    var wsState = getWorkspaceState(workspaceId);
    wsState.headVersion = finished.directoryVersion;
    wsState.headSha256 = finished.directorySha256;
    wsState.readyEpochs = finished.readyEpochs;
    wsState.verifiedCommitments = finished.verifiedCommitments;
    wsState.latestRecoveryVersion = finished.recoveryVersion;
    wsState.updatedAtMs = Date.now();
    await savePublicState();
    return finished;
  }

  // ---------------- S3-B：账号根与恢复套件 ----------------

  async function loadAccountRootInfo() {
    try {
      local.accountRoot = await apiJson("GET", "/api/account/root");
    } catch (error) {
      if (
        error &&
        (error.status === 404 || error.code === "workspace.device-credential")
      ) {
        local.accountRoot = null;
      } else {
        throw error;
      }
    }
    return local.accountRoot;
  }

  function buildLocalStateFromAccountResult(result) {
    return {
      format: CLIENT_STATE_FORMAT,
      schema: CLIENT_SCHEMA,
      accountId: session.accountId,
      deviceId: result.deviceId,
      devices: [
        {
          deviceId: result.deviceId,
          label: result.label,
          sigPublicKey: result.sigPublicKey,
          kexPublicKey: result.kexPublicKey,
          credential: result.credential,
          credentialSha256: result.credentialSha256,
        },
      ],
      workspaces: {},
    };
  }

  async function persistAccountResult(result, rootView) {
    var state = buildLocalStateFromAccountResult(result);
    await idbPut("keystore", session.accountId, result.sealedKeystore);
    await idbPut("state", session.accountId, state);
    local.sealedKeystore = result.sealedKeystore;
    local.state = state;
    local.unlocked = true;
    local.deviceStatus = wasm.call("browser_status", {});
    local.bundleInfo = null;
    local.accountRoot = rootView || {
      accountId: result.accountId,
      rootPublicKey: result.rootPublicKey,
    };
    resetIdleTimer();
    render();
    await refreshWorkspaces();
  }

  async function createAccountRootFlow(label, passphrase) {
    setStatus("正在本地生成账号根与首设备密钥（WASM 内存）…");
    var result = wasm.call("browser_account_init", {
      accountId: session.accountId,
      label: label,
      passphrase: passphrase,
    });
    try {
      var rootView = await apiJson("POST", "/api/account/root", {
        rootPublicKey: result.rootPublicKey,
      });
      await apiJson("POST", "/api/account/devices", {
        credential: result.credential,
      });
      await persistAccountResult(result, rootView);
      return {
        accountId: result.accountId,
        deviceId: result.deviceId,
        rootPublicKey: result.rootPublicKey,
        safetyCode: result.safetyCode,
      };
    } catch (error) {
      try {
        wasm.call("browser_lock", {});
      } catch (_) {
        // ignore
      }
      throw error;
    }
  }

  async function importAccountKitFlow(kit, kitPassword, passphrase, label) {
    setStatus("正在校验服务端已登记账号根并解封恢复套件…");
    var rootView = await apiJson("GET", "/api/account/root");
    var result = wasm.call("browser_account_kit_import", {
      kit: kit,
      kitPassword: kitPassword,
      accountId: session.accountId,
      expectedRootPublicKey: rootView.rootPublicKey,
      passphrase: passphrase,
      label: label,
    });
    try {
      await apiJson("POST", "/api/account/devices", {
        credential: result.credential,
      });
      await persistAccountResult(result, rootView);
      return {
        accountId: result.accountId,
        deviceId: result.deviceId,
        rootPublicKey: result.rootPublicKey,
      };
    } catch (error) {
      try {
        wasm.call("browser_lock", {});
      } catch (_) {
        // ignore
      }
      throw error;
    }
  }

  function exportAccountKitFlow(passphrase, kitPassword) {
    var result = wasm.call("browser_account_kit_export", {
      sealedKeystore: local.sealedKeystore,
      passphrase: passphrase,
      kitPassword: kitPassword,
    });
    var bytes = new TextEncoder().encode(JSON.stringify(result.kit, null, 2));
    downloadBytes(
      "hivepost-account-root-recovery-kit-" + session.accountId + ".json",
      bytes,
      "application/json",
      true
    );
    bytes = null;
    return { accountId: result.accountId, rootPublicKey: result.rootPublicKey };
  }

  // ---------------- S3-B：成员 / 邀请 / 设备治理 ----------------

  async function memberSetRoleFlow(workspaceId, accountId, role) {
    var dirInfo = await fetchDirectoryViews(workspaceId);
    var result = wasm.call("browser_member_set_role", {
      workspaceId: workspaceId,
      views: dirInfo.views,
      known: knownOf(workspaceId),
      memberAccountId: accountId,
      role: role,
    });
    if (result.changed) {
      var report = await apiJson(
        "PUT",
        "/api/workspaces/" + encodeURIComponent(workspaceId) + "/directory",
        { directory: result.directory },
        { signed: true, workspaceId: workspaceId }
      );
      if (report.rotationState !== "steady") {
        throw new AppError("workspace.directory", "服务端未接受 steady 目录");
      }
      var wsState = getWorkspaceState(workspaceId);
      wsState.headVersion = result.directoryVersion;
      wsState.headSha256 = result.directorySha256;
      if (accountId === session.accountId) wsState.role = role;
      wsState.updatedAtMs = Date.now();
      await savePublicState();
    }
    return result;
  }

  async function memberRemoveFlow(workspaceId, accountId, recoveryCode, keeperCode) {
    var dirInfo = await fetchDirectoryViews(workspaceId);
    var pending = wasm.call("browser_member_remove", {
      workspaceId: workspaceId,
      views: dirInfo.views,
      known: knownOf(workspaceId),
      memberAccountId: accountId,
      recoveryCode: recoveryCode,
      keeperCode: keeperCode,
    });
    return finishPendingRotation(workspaceId, pending, {
      method: "POST",
      path:
        "/api/workspaces/" +
        encodeURIComponent(workspaceId) +
        "/members/" +
        encodeURIComponent(accountId) +
        "/remove",
    });
  }

  async function deviceRemoveFlow(workspaceId, deviceId, recoveryCode, keeperCode) {
    var dirInfo = await fetchDirectoryViews(workspaceId);
    var pending = wasm.call("browser_device_remove", {
      workspaceId: workspaceId,
      views: dirInfo.views,
      known: knownOf(workspaceId),
      deviceId: deviceId,
      recoveryCode: recoveryCode,
      keeperCode: keeperCode,
    });
    return finishPendingRotation(workspaceId, pending, {
      method: "PUT",
      path: "/api/workspaces/" + encodeURIComponent(workspaceId) + "/directory",
    });
  }

  async function deviceAddFlow(
    workspaceId,
    bundle,
    approveSafetyCode,
    rotateFromNow,
    recoveryCode,
    keeperCode
  ) {
    var dirInfo = await fetchDirectoryViews(workspaceId);
    var input = {
      workspaceId: workspaceId,
      views: dirInfo.views,
      known: knownOf(workspaceId),
      bundle: bundle,
      approveSafetyCode: approveSafetyCode,
      rotateFromNow: Boolean(rotateFromNow),
    };
    if (rotateFromNow) {
      input.recoveryCode = recoveryCode;
      input.keeperCode = keeperCode;
    } else {
      input.myEnvelopes = await fetchMyEnvelopes(workspaceId);
    }
    var result = wasm.call("browser_device_add", input);
    if (result.mode === "steady_current_epoch") {
      var report = await apiJson(
        "PUT",
        "/api/workspaces/" + encodeURIComponent(workspaceId) + "/directory",
        { directory: result.directory },
        { signed: true, workspaceId: workspaceId }
      );
      if (report.rotationState !== "steady") {
        throw new AppError("workspace.directory", "服务端未接受 steady 目录");
      }
      await postEnvelopes(workspaceId, [result.envelope]);
      var wsState = getWorkspaceState(workspaceId);
      wsState.headVersion = result.directoryVersion;
      wsState.headSha256 = result.directorySha256;
      wsState.updatedAtMs = Date.now();
      await savePublicState();
      return result;
    }
    return finishPendingRotation(workspaceId, result, {
      method: "PUT",
      path: "/api/workspaces/" + encodeURIComponent(workspaceId) + "/directory",
    });
  }

  async function workspaceRotateFlow(workspaceId, recoveryCode, keeperCode) {
    var dirInfo = await fetchDirectoryViews(workspaceId);
    var pending = wasm.call("browser_workspace_rotate", {
      workspaceId: workspaceId,
      views: dirInfo.views,
      known: knownOf(workspaceId),
      recoveryCode: recoveryCode,
      keeperCode: keeperCode,
    });
    return finishPendingRotation(workspaceId, pending, {
      method: "PUT",
      path: "/api/workspaces/" + encodeURIComponent(workspaceId) + "/directory",
    });
  }

  async function createInvitationFlow(workspaceId, invitee, role, historyScope, grantHistory) {
    var body = {
      inviteeAccountId: invitee,
      role: role,
      historyScope: historyScope,
    };
    if (historyScope === "full") body.grantHistory = Boolean(grantHistory);
    return apiJson(
      "POST",
      "/api/workspaces/" + encodeURIComponent(workspaceId) + "/invitations",
      body,
      { signed: true, workspaceId: workspaceId }
    );
  }

  async function approveInvitationFlow(
    workspaceId,
    invitation,
    bundle,
    approveSafetyCode,
    recoveryCode,
    keeperCode
  ) {
    var dirInfo = await fetchDirectoryViews(workspaceId);
    var input = {
      workspaceId: workspaceId,
      views: dirInfo.views,
      known: knownOf(workspaceId),
      invitationId: invitation.id,
      invitation: {
        status: invitation.status,
        inviteeAccountId: invitation.inviteeAccountId,
        role: invitation.role,
        historyScope: invitation.historyScope,
      },
      bundle: bundle,
      approveSafetyCode: approveSafetyCode,
      recoveryCode: recoveryCode,
      keeperCode: keeperCode,
    };
    if (invitation.historyScope === "full") {
      input.myEnvelopes = await fetchMyEnvelopes(workspaceId);
    }
    var result = wasm.call("browser_invite_approve", input);
    if (result.mode === "from_now") {
      var finished = await finishPendingRotation(workspaceId, result, {
        method: "PUT",
        path: "/api/workspaces/" + encodeURIComponent(workspaceId) + "/directory",
      });
      return {
        mode: "from_now",
        invitationId: invitation.id,
        directoryVersion: finished.directoryVersion,
        keyEpoch: finished.keyEpoch,
        recoveryVersion: finished.recoveryVersion,
      };
    }
    var report = await apiJson(
      "PUT",
      "/api/workspaces/" + encodeURIComponent(workspaceId) + "/directory",
      { directory: result.directory },
      { signed: true, workspaceId: workspaceId }
    );
    if (report.rotationState !== "steady") {
      throw new AppError("workspace.directory", "服务端未接受 steady 目录");
    }
    await postEnvelopes(workspaceId, result.envelopes);
    var wsState = getWorkspaceState(workspaceId);
    wsState.headVersion = result.directoryVersion;
    wsState.headSha256 = result.directorySha256;
    wsState.updatedAtMs = Date.now();
    await savePublicState();
    return {
      mode: "full",
      invitationId: invitation.id,
      directoryVersion: result.directoryVersion,
      keyEpoch: result.keyEpoch,
      envelopeEpochs: result.envelopeEpochs,
    };
  }

  async function acceptInvitationFlow(workspaceId, invitationId) {
    var accepted = await apiJson(
      "POST",
      "/api/workspaces/" +
        encodeURIComponent(workspaceId) +
        "/invitations/" +
        encodeURIComponent(invitationId) +
        "/accept",
      {},
      { signed: true, workspaceId: workspaceId }
    );
    if (accepted.status !== "accepted") {
      throw new AppError("workspace.invite-pending", "邀请未进入 accepted 状态");
    }
    var dirInfo = await fetchDirectoryViews(workspaceId);
    var envelopes = await fetchMyEnvelopes(workspaceId);
    var baseInput = {
      workspaceId: workspaceId,
      views: dirInfo.views,
      known: knownOf(workspaceId),
      invitationId: invitationId,
      role: accepted.role,
      historyScope: accepted.historyScope,
      invitedKeyEpoch: Number(accepted.invitedKeyEpoch) || 0,
      myEnvelopes: envelopes,
    };
    var result = wasm.call("browser_invite_accept", baseInput);
    var readySet = {};
    (result.readyEpochs || []).forEach(function (epoch) {
      readySet[String(epoch)] = true;
    });
    try {
      var list = await apiJson(
        "GET",
        "/api/workspaces/" + encodeURIComponent(workspaceId) + "/objects"
      );
      var objects = (list && list.objects) || [];
      var candidate = null;
      for (var i = 0; i < objects.length; i += 1) {
        if (objects[i] && objects[i].objectKey && readySet[String(objects[i].keyEpoch)]) {
          candidate = objects[i];
          if (objects[i].keyEpoch === dirInfo.head.keyEpoch) break;
        }
      }
      if (candidate) {
        var bytes = await apiJson(
          "GET",
          objectPath(workspaceId, candidate.objectKey),
          undefined,
          { signed: true, workspaceId: workspaceId, binary: true }
        );
        baseInput.sampleObject = {
          objectKey: candidate.objectKey,
          bytesBase64: bytesToBase64(new Uint8Array(bytes)),
        };
        result = wasm.call("browser_invite_accept", baseInput);
      }
    } catch (_) {
      // 样本对象校验失败不阻断接受（密钥已解封并校验）。
    }
    var member = dirInfo.head.members.find(function (entry) {
      return entry.accountId === session.accountId;
    });
    var wsState = getWorkspaceState(workspaceId);
    wsState.role = accepted.role || (member && member.role) || wsState.role;
    wsState.headVersion = result.directoryVersion;
    wsState.headSha256 = result.directorySha256;
    wsState.readyEpochs = result.readyEpochs;
    wsState.verifiedCommitments = result.verifiedCommitments;
    wsState.updatedAtMs = Date.now();
    await savePublicState();
    return result;
  }

  async function revokeInvitationFlow(workspaceId, invitationId) {
    return apiJson(
      "POST",
      "/api/workspaces/" +
        encodeURIComponent(workspaceId) +
        "/invitations/" +
        encodeURIComponent(invitationId) +
        "/revoke",
      {},
      { signed: true, workspaceId: workspaceId }
    );
  }

  async function deleteWorkspaceFlow(workspaceId, confirmName, retentionDays) {
    var body = { confirmName: confirmName };
    if (retentionDays) body.retentionDays = retentionDays;
    var report = await apiJson(
      "DELETE",
      "/api/workspaces/" + encodeURIComponent(workspaceId),
      body,
      { signed: true, workspaceId: workspaceId }
    );
    if (local.state && local.state.workspaces) {
      delete local.state.workspaces[workspaceId];
      await savePublicState();
    }
    local.selectedWorkspaceId = null;
    local.memberRole = null;
    local.directoryHead = null;
    local.directorySha256 = null;
    local.objects = [];
    local.pluginList = null;
    clearNode(elements.workspaceDetail);
    clearNode(elements.objectTools);
    clearNode(elements.objectList);
    clearObjectView();
    if (elements.governancePanel) clearNode(elements.governancePanel);
    await refreshWorkspaces();
    return report;
  }

  // ---------------- S3-B：插件配置与运行 ----------------

  async function loadWorkspacePlugins(workspaceId) {
    var data = await apiJson(
      "GET",
      "/api/workspaces/" + encodeURIComponent(workspaceId) + "/plugins"
    );
    local.pluginList = data;
    syncAgentPluginState(data);
    return data;
  }

  function syncAgentPluginState(data) {
    var list = (data && data.plugins) || [];
    var enabled = false;
    list.forEach(function (plugin) {
      if (plugin && plugin.pluginId === "agent-workbench" && plugin.workspace && plugin.workspace.enabled) {
        enabled = true;
      }
    });
    local.agentWorkspaceEnabled = enabled;
    renderOnboarding();
  }

  async function saveWorkspacePlugin(workspaceId, pluginId, enabled, grantedPermissions) {
    var record = await apiJson(
      "PUT",
      "/api/workspaces/" +
        encodeURIComponent(workspaceId) +
        "/plugins/" +
        encodeURIComponent(pluginId),
      { enabled: Boolean(enabled), grantedPermissions: grantedPermissions || [] },
      { signed: true, workspaceId: workspaceId }
    );
    return record;
  }

  async function runWorkspacePlugin(workspaceId, pluginId, kind, input, label) {
    var body = { input: input };
    if (kind === "engine" && label) body.label = label;
    var resp = await apiJson(
      "POST",
      "/api/workspaces/" +
        encodeURIComponent(workspaceId) +
        "/plugins/" +
        encodeURIComponent(pluginId) +
        "/" +
        kind +
        "/run",
      body,
      { signed: true, workspaceId: workspaceId }
    );
    return resp && resp.result !== undefined ? resp.result : resp;
  }

  // ---------------- S3-B：工作区恢复向导（R2.2 / R2.3） ----------------

  function computeBlockingDevices(head, member, selfDeviceId, accountDevices) {
    var blocking = [];
    (member.devices || []).forEach(function (entry) {
      if (entry.deviceId === selfDeviceId) return;
      for (var i = 0; i < accountDevices.length; i += 1) {
        var device = accountDevices[i];
        if (
          device.deviceId === entry.deviceId &&
          device.status === "active" &&
          device.sigPublicKey === entry.sigPublicKey &&
          device.kexPublicKey === entry.kexPublicKey &&
          device.credentialSha256 === entry.credentialSha256
        ) {
          blocking.push({
            deviceId: entry.deviceId,
            label: (device.label || "").trim() || "（无标签）",
          });
          break;
        }
      }
    });
    return blocking;
  }

  async function updateStateAfterRecovery(
    workspaceId,
    head,
    headSha,
    headVersion,
    member,
    readyEpochs,
    commitments,
    recoveryVersion
  ) {
    var wsState = getWorkspaceState(workspaceId);
    if (member && member.role) wsState.role = member.role;
    wsState.headVersion = headVersion;
    wsState.headSha256 = headSha;
    wsState.readyEpochs = readyEpochs;
    wsState.verifiedCommitments = commitments;
    wsState.latestRecoveryVersion = recoveryVersion;
    wsState.updatedAtMs = Date.now();
    await savePublicState();
  }

  async function revokeOldDevicesFlow(workspaceId, head, member, oldDeviceIds) {
    var devicesResp = await apiJson("GET", "/api/account/devices");
    var devices = (devicesResp && devicesResp.devices) || [];
    var directoryIds = {};
    (member.devices || []).forEach(function (device) {
      directoryIds[device.deviceId] = true;
    });
    var self = local.deviceStatus.deviceId;
    var revokeIds = [];
    (oldDeviceIds || []).forEach(function (id) {
      if (id && id !== self && revokeIds.indexOf(id) < 0) revokeIds.push(id);
    });
    devices.forEach(function (device) {
      var id = device.deviceId;
      if (
        id &&
        id !== self &&
        device.status === "active" &&
        !directoryIds[id] &&
        revokeIds.indexOf(id) < 0
      ) {
        revokeIds.push(id);
      }
    });
    var revoked = [];
    for (var i = 0; i < revokeIds.length; i += 1) {
      var resp = await apiJson(
        "POST",
        "/api/account/devices/" + encodeURIComponent(revokeIds[i]) + "/revoke",
        {}
      );
      if (resp && resp.deviceId === revokeIds[i]) revoked.push(revokeIds[i]);
    }
    return revoked;
  }

  async function workspaceRecoverFlow(workspaceId, recoveryCode, keeperCode) {
    var self = local.deviceStatus.deviceId;
    var dirInfo = await fetchDirectoryViews(workspaceId);
    var head = dirInfo.head;
    var views = dirInfo.views;
    var member = head.members.find(function (entry) {
      return entry.accountId === session.accountId;
    });
    if (!member) {
      throw new AppError("workspace.recovery-denied", "当前账号不是工作区成员");
    }
    var deviceInDir = (member.devices || []).some(function (device) {
      return device.deviceId === self;
    });
    var baseInput = {
      workspaceId: workspaceId,
      views: views,
      known: knownOf(workspaceId),
      recoveryCode: recoveryCode,
      keeperCode: keeperCode,
    };

    if (head.rotationState === "steady" && deviceInDir) {
      var pkgView = await apiJson(
        "GET",
        "/api/workspaces/" + encodeURIComponent(workspaceId) + "/recovery-package",
        undefined,
        { signed: true, workspaceId: workspaceId }
      );
      var mine = await fetchMyEnvelopes(workspaceId);
      baseInput.package = pkgView.package;
      baseInput.packageSha256 = pkgView.packageSha256;
      baseInput.myEnvelopes = mine;
      var healed = wasm.call("browser_workspace_recover_heal", baseInput);
      var latest = pkgView.recoveryVersion;
      if (healed.needsRepair) {
        var repaired = await apiJson(
          "PUT",
          "/api/workspaces/" + encodeURIComponent(workspaceId) + "/recovery-package",
          { package: healed.newRecoveryPackage },
          { signed: true, workspaceId: workspaceId }
        );
        if (repaired.recoveryVersion !== healed.newRecoveryVersion) {
          throw new AppError("workspace.recovery", "恢复包新版本响应不一致");
        }
        latest = healed.newRecoveryVersion;
      }
      await updateStateAfterRecovery(
        workspaceId,
        head,
        dirInfo.headSha,
        dirInfo.headVersion,
        member,
        healed.readyEpochs,
        healed.verifiedCommitments,
        latest
      );
      var revoked = await revokeOldDevicesFlow(
        workspaceId,
        head,
        member,
        healed.oldDeviceIds
      );
      return {
        mode: "heal",
        directoryVersion: head.version,
        keyEpoch: head.keyEpoch,
        recoveryVersion: latest,
        needsRepair: healed.needsRepair,
        revokedDeviceIds: revoked,
      };
    }

    var pendingInfo = null;
    if (head.rotationState === "pending") {
      var rotation = head.rotation || {};
      if (rotation.reason !== "recovery") {
        throw new AppError(
          "workspace.recovery-conflict",
          "当前 pending 轮换不是恢复轮换，请按正常轮换流程完成"
        );
      }
      if (rotation.initiatedByDeviceId !== self || head.signerDeviceId !== self) {
        throw new AppError(
          "workspace.recovery-denied",
          "当前设备不是该恢复轮换的发起设备"
        );
      }
      var pendingPkg = await apiJson(
        "GET",
        "/api/workspaces/" + encodeURIComponent(workspaceId) + "/recovery-package",
        undefined,
        { signed: true, workspaceId: workspaceId }
      );
      baseInput.package = pendingPkg.package;
      baseInput.packageSha256 = pendingPkg.packageSha256;
      var resumed = wasm.call("browser_workspace_recover_resume", baseInput);
      pendingInfo = {
        baseRecoveryVersion: resumed.baseRecoveryVersion,
        oldDeviceIds: resumed.oldDeviceIds,
        claimId: null,
      };
    } else if (head.rotationState === "steady" && !deviceInDir) {
      var read;
      try {
        read = await apiJson(
          "GET",
          "/api/workspaces/" + encodeURIComponent(workspaceId) + "/recovery-package/recovery",
          undefined,
          { signed: true, workspaceId: workspaceId }
        );
      } catch (error) {
        if (error && error.code === "workspace.recovery-denied") {
          var devicesResp = await apiJson("GET", "/api/account/devices");
          return {
            mode: "blocked",
            blockingDevices: computeBlockingDevices(
              head,
              member,
              self,
              (devicesResp && devicesResp.devices) || []
            ),
          };
        }
        throw error;
      }
      if (
        read.workspaceId !== workspaceId ||
        read.rotationState !== "steady" ||
        read.directoryVersion !== head.version ||
        read.directorySha256 !== dirInfo.headSha ||
        read.keyEpoch !== head.keyEpoch
      ) {
        throw new AppError("workspace.recovery", "恢复模式读取响应与已验证 head 不一致");
      }
      baseInput.package = read.package;
      baseInput.packageSha256 = read.packageSha256;
      var claimed = wasm.call("browser_workspace_recover_claim", baseInput);
      var accepted = await apiJson(
        "POST",
        "/api/workspaces/" + encodeURIComponent(workspaceId) + "/recovery-claim",
        {
          claim: claimed.claim,
          directory: claimed.directory,
          envelopes: claimed.envelopes,
          recoveryPackage: claimed.recoveryPackage,
        },
        { signed: true, workspaceId: workspaceId }
      );
      if (
        accepted.accepted !== true ||
        accepted.workspaceId !== workspaceId ||
        accepted.claimId !== claimed.claimId ||
        accepted.accountId !== session.accountId ||
        accepted.deviceId !== self ||
        accepted.directoryVersion !== claimed.directoryVersion ||
        accepted.directorySha256 !== claimed.directorySha256 ||
        accepted.keyEpoch !== claimed.keyEpoch ||
        accepted.rotationState !== "pending" ||
        accepted.rotationTargetEpoch !== claimed.rotationTargetEpoch ||
        accepted.recoveryVersion !== claimed.recoveryVersion ||
        accepted.recoveryPackageSha256 !== claimed.recoveryPackageSha256 ||
        accepted.envelopesStored !== claimed.envelopesStored ||
        JSON.stringify(accepted.retainedEpochs) !==
          JSON.stringify(claimed.retainedEpochs)
      ) {
        throw new AppError("workspace.recovery-claim", "恢复准入响应字段与提交不一致");
      }
      pendingInfo = {
        baseRecoveryVersion: claimed.recoveryVersion,
        oldDeviceIds: claimed.oldDeviceIds,
        claimId: claimed.claimId,
      };
    } else {
      throw new AppError("workspace.rotation-pending", "工作区状态不允许恢复");
    }

    var prepared = wasm.call("browser_workspace_recover_complete_prepare", {
      workspaceId: workspaceId,
    });
    for (var i = 0; i < prepared.envelopes.length; i += 1) {
      var env = prepared.envelopes[i];
      var posted = await apiJson(
        "POST",
        "/api/workspaces/" + encodeURIComponent(workspaceId) + "/envelopes",
        { envelope: env },
        { signed: true, workspaceId: workspaceId }
      );
      if (
        posted.keyEpoch !== prepared.newKeyEpoch ||
        posted.recipientDeviceId !== env.deviceId
      ) {
        throw new AppError("workspace.key-envelope", "新 epoch 信封上传响应不一致");
      }
    }
    var completionReport = await apiJson(
      "PUT",
      "/api/workspaces/" + encodeURIComponent(workspaceId) + "/directory",
      { directory: prepared.completionDirectory },
      { signed: true, workspaceId: workspaceId }
    );
    if (
      completionReport.rotationState !== "steady" ||
      completionReport.rotationCompleted !== true
    ) {
      throw new AppError("workspace.key-epoch", "服务端未完成恢复轮换");
    }
    var finished = wasm.call("browser_workspace_recover_finish", {
      workspaceId: workspaceId,
    });
    var pkgPut = await apiJson(
      "PUT",
      "/api/workspaces/" + encodeURIComponent(workspaceId) + "/recovery-package",
      { package: finished.recoveryPackage },
      { signed: true, workspaceId: workspaceId }
    );
    if (pkgPut.recoveryVersion !== finished.recoveryVersion) {
      throw new AppError("workspace.recovery", "恢复包新版本响应不一致");
    }
    var completionHead = prepared.completionDirectory;
    var completionMember = completionHead.members.find(function (entry) {
      return entry.accountId === session.accountId;
    });
    await updateStateAfterRecovery(
      workspaceId,
      completionHead,
      prepared.directorySha256,
      prepared.directoryVersion,
      completionMember,
      finished.readyEpochs,
      finished.verifiedCommitments,
      finished.recoveryVersion
    );
    var revokedIds = await revokeOldDevicesFlow(
      workspaceId,
      completionHead,
      completionMember,
      pendingInfo.oldDeviceIds
    );
    return {
      mode: "recovered",
      claimId: pendingInfo.claimId,
      pendingDirectoryVersion:
        head.rotationState === "pending" ? head.version : head.version + 1,
      directoryVersion: prepared.directoryVersion,
      keyEpoch: head.keyEpoch,
      newKeyEpoch: prepared.newKeyEpoch,
      recoveryVersion: finished.recoveryVersion,
      directorySha256: prepared.directorySha256,
      revokedDeviceIds: revokedIds,
    };
  }

  // ---------------- S3-B：渲染（邀请 / 治理 / 恢复向导 / 插件） ----------------

  function renderMyInvitations(invitations) {
    if (!elements.myInvitations) return;
    clearNode(elements.myInvitations);
    var pending = (invitations || []).filter(function (item) {
      return (
        item &&
        item.status === "pending" &&
        item.inviteeAccountId === session.accountId
      );
    });
    if (pending.length === 0) return;
    elements.myInvitations.appendChild(h("h3", { text: "待接受的邀请" }));
    pending.forEach(function (item) {
      var wsId = item.workspaceId || "";
      var expires = item.expiresAtMs
        ? new Date(item.expiresAtMs).toLocaleString()
        : "";
      elements.myInvitations.appendChild(
        h(
          "div",
          { className: "row" },
          h(
            "div",
            { className: "row-main" },
            h("strong", { text: "工作区 " + wsId }),
            h("span", {
              className: "hint",
              text:
                " · 角色 " +
                (ROLE_LABELS[item.role] || item.role) +
                " · 历史范围 " +
                (item.historyScope === "full" ? "全部历史" : "自接受起") +
                (expires ? " · 到期 " + expires : ""),
            })
          ),
          h("button", {
            type: "button",
            text: "接受邀请",
            id: "accept-invite-" + item.id,
            dataset: {
              action: "invite-accept",
              workspaceId: wsId,
              invitationId: item.id,
            },
            onclick: async function () {
              setError("");
              setStatus("正在接受邀请并校验目录/信封…");
              try {
                var result = await acceptInvitationFlow(wsId, item.id);
                await refreshWorkspaces();
                setStatus(
                  "已接受邀请：角色 " +
                    (ROLE_LABELS[result.role] || result.role) +
                    "，就绪 epoch " +
                    (result.readyEpochs || []).join(",") +
                    "。",
                  "ok"
                );
                await openWorkspace(wsId);
              } catch (error) {
                setError(humanize(error));
                setStatus("");
              }
            },
          })
        )
      );
    });
  }

  async function loadMyInvitations() {
    if (!elements.myInvitations) return;
    if (session.installProfile === "personal") {
      clearNode(elements.myInvitations);
      return;
    }
    try {
      var data = await apiJson("GET", "/api/invitations");
      renderMyInvitations((data && data.invitations) || []);
    } catch (error) {
      clearNode(elements.myInvitations);
    }
  }

  function renderRecoveryWizardPanel() {
    if (!elements.recoveryWizardPanel) return;
    clearNode(elements.recoveryWizardPanel);
    if (!local.unlocked || !hasDeviceCredential()) {
      elements.recoveryWizardPanel.hidden = true;
      return;
    }
    elements.recoveryWizardPanel.hidden = false;
    elements.recoveryWizardPanel.appendChild(h("h2", { text: "工作区恢复向导（R2.2 / R2.3）" }));
    elements.recoveryWizardPanel.appendChild(
      h("p", {
        className: "hint",
        text: "R2.2：若还有其他 Owner/Admin 设备可用，请由其在「成员与治理 → 添加已有成员新设备」核对安全码后把本设备加入工作区目录。R2.3：全部设备丢失时，用持账号根恢复套件导入的浏览器或桌面/CLI 执行恢复：读取恢复包 → 校验并解封 → 提交恢复准入 → 强制轮换 → 重建恢复包 → 撤销旧设备（不会自动撤销阻断设备）。R3：既无恢复套件且全部设备丢失时不可恢复，本系统不提供破窗按钮。",
      })
    );
    var wsInput = h("input", {
      id: "recover-workspace-id",
      type: "text",
      autocomplete: "off",
      placeholder: "工作区 ID（例如 ws_...）",
      "aria-label": "恢复工作区 ID",
    });
    var recoveryInput = h("input", {
      id: "recover-recovery-code",
      type: "password",
      autocomplete: "off",
      placeholder: "恢复码",
      "aria-label": "恢复码",
    });
    var keeperInput = h("input", {
      id: "recover-keeper-code",
      type: "password",
      autocomplete: "off",
      placeholder: "保管人码",
      "aria-label": "保管人码",
    });
    var output = h("div", { id: "recovery-wizard-output", className: "detail" });
    elements.recoveryWizardPanel.appendChild(
      h(
        "form",
        {
          id: "workspace-recover-form",
          className: "inline-form",
          onsubmit: async function (event) {
            event.preventDefault();
            setError("");
            var workspaceId = wsInput.value.trim();
            var recoveryCode = recoveryInput.value;
            var keeperCode = keeperInput.value;
            if (!workspaceId || !recoveryCode.trim() || !keeperCode.trim()) {
              setError("请填写工作区 ID、恢复码与保管人码");
              return;
            }
            try {
              setStatus("正在执行恢复流程（读取目录链/恢复包，密钥仅在 WASM 内存）…");
              var result = await workspaceRecoverFlow(workspaceId, recoveryCode, keeperCode);
              clearNode(output);
              if (result.mode === "blocked") {
                var devices = result.blockingDevices || [];
                output.appendChild(
                  h("p", {
                    className: "hint",
                    text:
                      "恢复被阻断：目录中仍存在本账号可用的 Owner/Admin active 设备。请确认是否为已丢失/旧设备；如需恢复，请先逐个手动撤销这些设备后重试（系统不会自动撤销）。",
                  })
                );
                devices.forEach(function (device) {
                  output.appendChild(
                    h(
                      "div",
                      { className: "row" },
                      h(
                        "div",
                        { className: "row-main" },
                        h("strong", { text: device.deviceId }),
                        h("span", { className: "hint", text: " · 标签：" + device.label })
                      ),
                      h("button", {
                        type: "button",
                        className: "danger",
                        text: "手动撤销此设备",
                        dataset: { action: "blocking-device-revoke", deviceId: device.deviceId },
                        onclick: async function () {
                          if (
                            !window.confirm(
                              "撤销设备不可逆；请确认这是已丢失/旧设备。确定撤销 " +
                                device.deviceId +
                                "？"
                            )
                          ) {
                            return;
                          }
                          try {
                            await apiJson(
                              "POST",
                              "/api/account/devices/" +
                                encodeURIComponent(device.deviceId) +
                                "/revoke",
                              {}
                            );
                            setStatus(
                              "已手动撤销设备 " + device.deviceId + "；请重新执行恢复。",
                              "ok"
                            );
                            clearNode(output);
                          } catch (error) {
                            setError(humanize(error));
                          }
                        },
                      })
                    )
                  );
                });
                setStatus("恢复被阻断：请先手动撤销阻断设备（不自动撤销）。", "info");
                return;
              }
              var lines = [];
              if (result.mode === "heal") {
                lines.push(
                  "已恢复/补建恢复包：目录 v" +
                    result.directoryVersion +
                    " · epoch " +
                    result.keyEpoch +
                    " · 恢复包 v" +
                    result.recoveryVersion +
                    (result.needsRepair ? "（已补建恢复包版本）" : "")
                );
              } else {
                lines.push(
                  "恢复完成：待定目录 v" +
                    result.pendingDirectoryVersion +
                    " → 完成目录 v" +
                    result.directoryVersion +
                    " · 新 epoch " +
                    result.newKeyEpoch +
                    " · 恢复包 v" +
                    result.recoveryVersion
                );
              }
              lines.push(
                "已撤销旧设备：" +
                  ((result.revokedDeviceIds || []).join("、") || "无")
              );
              output.appendChild(h("p", { className: "hint", text: lines.join("；") }));
              recoveryInput.value = "";
              keeperInput.value = "";
              await refreshWorkspaces();
              setStatus("恢复流程完成。", "ok");
              await openWorkspace(workspaceId);
            } catch (error) {
              setError(humanize(error));
              setStatus("");
            }
          },
        },
        h("label", { for: "recover-workspace-id", text: "工作区 ID" }),
        wsInput,
        h("label", { for: "recover-recovery-code", text: "恢复码" }),
        recoveryInput,
        h("label", { for: "recover-keeper-code", text: "保管人码" }),
        keeperInput,
        h(
          "div",
          { className: "actions" },
          h("button", {
            type: "submit",
            id: "workspace-recover-button",
            text: "执行恢复 / 继续恢复",
          })
        )
      )
    );
    elements.recoveryWizardPanel.appendChild(output);
  }

  function renderPluginSection(workspaceId, member, data) {
    var container = elements.governancePanel
      ? elements.governancePanel.querySelector("#plugin-section")
      : null;
    if (!container) return;
    clearNode(container);
    var canManage =
      member.role === "workspace_owner" || member.role === "workspace_admin";
    var canRun = WRITE_ROLES.indexOf(member.role) >= 0;
    container.appendChild(h("h4", { text: "工作区插件" }));
    if (!data || !data.plugins || data.plugins.length === 0) {
      container.appendChild(
        h("p", { className: "hint", text: "实例尚未安装任何插件（或列表为空）。" })
      );
      return;
    }
    data.plugins.forEach(function (plugin) {
      var ws = plugin.workspace || {};
      var enabledBox = h("input", {
        type: "checkbox",
        id: "plugin-enabled-" + plugin.pluginId,
        "aria-label": plugin.pluginId + " 工作区启用",
        disabled: !canManage,
      });
      enabledBox.checked = Boolean(ws.enabled);
      var permBoxes = [];
      var permList = h("div", { className: "plugin-perms" });
      (plugin.declaredPermissions || []).forEach(function (perm) {
        var box = h("input", {
          type: "checkbox",
          "aria-label": plugin.pluginId + " 权限 " + perm.id,
          disabled: !canManage,
        });
        box.checked = (ws.grantedPermissions || []).indexOf(perm.id) >= 0;
        box.dataset.permission = perm.id;
        permBoxes.push(box);
        permList.appendChild(
          h(
            "label",
            { className: "inline-check" },
            box,
            h("span", { text: " " + perm.id + "（" + (perm.why || "声明权限") + "）" })
          )
        );
      });
      var statusText =
        (plugin.installed ? "已安装" : "实例未安装") +
        (plugin.installed
          ? " · 实例" + (plugin.instanceEnabled ? "启用" : "停用")
          : "") +
        " · 工作区" +
        (ws.enabled ? "已启用" : "未启用");
      var row = h(
        "div",
        { className: "plugin-row", dataset: { pluginId: plugin.pluginId } },
        h(
          "div",
          { className: "row-main" },
          h("strong", {
            text:
              (plugin.name || plugin.pluginId) +
              (plugin.version ? " v" + plugin.version : ""),
          }),
          h("span", {
            className: "hint",
            text: " · " + plugin.pluginId + " · " + statusText,
          })
        ),
        h(
          "div",
          { className: "plugin-controls" },
          h("label", { className: "inline-check" }, enabledBox, h("span", { text: " 工作区启用" })),
          permList,
          canManage
            ? h("button", {
                type: "button",
                text: "保存插件配置",
                dataset: { action: "plugin-save", pluginId: plugin.pluginId },
                onclick: async function () {
                  setError("");
                  try {
                    var permissions = permBoxes
                      .filter(function (box) {
                        return box.checked;
                      })
                      .map(function (box) {
                        return box.dataset.permission;
                      });
                    await saveWorkspacePlugin(
                      workspaceId,
                      plugin.pluginId,
                      enabledBox.checked,
                      permissions
                    );
                    var fresh = await loadWorkspacePlugins(workspaceId);
                    renderPluginSection(workspaceId, member, fresh);
                    setStatus("插件配置已保存：" + plugin.pluginId, "ok");
                  } catch (error) {
                    setError(humanize(error));
                    setStatus("");
                  }
                },
              })
            : h("span", { className: "hint", text: "仅 Owner/Admin 可修改" })
        )
      );
      if (plugin.pluginId === "agent-workbench") {
        row.dataset.agentPlugin = "true";
        row.appendChild(
          h("p", {
            className: "hint",
            text: "Agent 工作台：启用不等于授权，默认不预选任何权限；write-local-file 需显式勾选且每次动作仍需人工确认；不调用外部模型/网络。",
          })
        );
      }
      container.appendChild(row);
    });
    syncAgentPluginState(data);
    var pluginSelect = h("select", { id: "plugin-run-select", "aria-label": "运行插件" });
    data.plugins
      .filter(function (plugin) {
        return plugin.installed;
      })
      .forEach(function (plugin) {
        pluginSelect.appendChild(
          h("option", {
            value: plugin.pluginId,
            text: (plugin.name || plugin.pluginId) + " (" + plugin.pluginId + ")",
          })
        );
      });
    var runInput = h("textarea", {
      id: "plugin-run-input",
      rows: 3,
      placeholder: "插件运行输入文本（结果仅在页面展示，不写入服务端日志）",
      "aria-label": "插件运行输入",
    });
    var runLabel = h("input", {
      id: "plugin-run-label",
      type: "text",
      autocomplete: "off",
      placeholder: "engine 输入标签（可选，默认 input.txt）",
      "aria-label": "engine 输入标签",
    });
    var runOutput = h("pre", { id: "plugin-run-output", className: "object-view" });
    var runRow = h(
      "div",
      { id: "plugin-run-section" },
      h("h4", { text: "运行插件（app / engine）" }),
      h("label", { for: "plugin-run-select", text: "选择插件" }),
      pluginSelect,
      h("label", { for: "plugin-run-label", text: "engine 标签（可选）" }),
      runLabel,
      h("label", { for: "plugin-run-input", text: "输入文本" }),
      runInput,
      h(
        "div",
        { className: "actions" },
        h("button", {
          type: "button",
          id: "plugin-run-app-button",
          text: "运行 App",
          disabled: !canRun,
          onclick: async function () {
            setError("");
            try {
              var result = await runWorkspacePlugin(
                workspaceId,
                pluginSelect.value,
                "app",
                runInput.value,
                null
              );
              runOutput.textContent =
                typeof result === "string" ? result : JSON.stringify(result, null, 2);
              setStatus("插件 App 已运行（结果仅页面展示）。", "ok");
            } catch (error) {
              runOutput.textContent = "";
              setError(humanize(error));
              setStatus("");
            }
          },
        }),
        h("button", {
          type: "button",
          id: "plugin-run-engine-button",
          text: "运行 Engine",
          disabled: !canRun,
          onclick: async function () {
            setError("");
            try {
              var result = await runWorkspacePlugin(
                workspaceId,
                pluginSelect.value,
                "engine",
                runInput.value,
                runLabel.value.trim() || null
              );
              runOutput.textContent =
                typeof result === "string" ? result : JSON.stringify(result, null, 2);
              setStatus("插件 Engine 已运行（结果仅页面展示）。", "ok");
            } catch (error) {
              runOutput.textContent = "";
              setError(humanize(error));
              setStatus("");
            }
          },
        })
      ),
      runOutput
    );
    container.appendChild(runRow);
  }

  function renderGovernancePanel(workspaceId, member, head) {
    var panel = elements.governancePanel;
    if (!panel) return;
    clearNode(panel);
    local.pluginList = null;
    var isOwner = member.role === "workspace_owner";
    var isAdmin = member.role === "workspace_admin";
    var canManage = isOwner || isAdmin;
    var steady = head.rotationState === "steady";
    panel.appendChild(h("h3", { text: "成员与治理" }));
    panel.appendChild(
      h("p", {
        className: "hint",
        text: "成员、设备与邀请的变更由浏览器本地构造/签名目录与信封（WASM 内存）；涉及轮换/移除的操作需要恢复码与保管人码，提交后立即清空输入。",
      })
    );
    var recoveryInput = h("input", {
      id: "gov-recovery-code",
      type: "password",
      autocomplete: "off",
      placeholder: "恢复码（仅轮换/移除时需要）",
      "aria-label": "治理恢复码",
    });
    var keeperInput = h("input", {
      id: "gov-keeper-code",
      type: "password",
      autocomplete: "off",
      placeholder: "保管人码（仅轮换/移除时需要）",
      "aria-label": "治理保管人码",
    });
    panel.appendChild(h("label", { for: "gov-recovery-code", text: "恢复码（敏感，仅内存）" }));
    panel.appendChild(recoveryInput);
    panel.appendChild(h("label", { for: "gov-keeper-code", text: "保管人码（敏感，仅内存）" }));
    panel.appendChild(keeperInput);
    function takeCodes() {
      var recoveryCode = recoveryInput.value;
      var keeperCode = keeperInput.value;
      recoveryInput.value = "";
      keeperInput.value = "";
      if (!recoveryCode.trim() || !keeperCode.trim()) {
        throw new AppError("workspace.recovery", "需要同时输入恢复码与保管人码");
      }
      return { recoveryCode: recoveryCode, keeperCode: keeperCode };
    }
    function reload() {
      return openWorkspace(workspaceId).catch(function (error) {
        setError(humanize(error));
      });
    }

    // 成员与设备列表
    var membersBox = h("div", { id: "governance-members" });
    head.members.forEach(function (entry) {
      var devicesBox = h("div", { className: "device-list" });
      (entry.devices || []).forEach(function (device) {
        var isSelfDevice =
          device.deviceId === (local.deviceStatus && local.deviceStatus.deviceId);
        devicesBox.appendChild(
          h(
            "div",
            { className: "row" },
            h(
              "div",
              { className: "row-main" },
              h("code", { text: device.deviceId }),
              h("span", {
                className: "hint",
                text: isSelfDevice ? " · 当前设备" : " · 成员设备",
              })
            ),
            canManage && !isSelfDevice && steady
              ? h("button", {
                  type: "button",
                  text: "移除设备并轮换",
                  className: "danger",
                  dataset: { action: "device-remove", deviceId: device.deviceId },
                  onclick: async function () {
                    if (
                      !window.confirm(
                        "移除设备将强制轮换密钥（期间只读）；被移除设备旧明文不可收回。确定移除设备 " +
                          device.deviceId +
                          "？"
                      )
                    ) {
                      return;
                    }
                    setError("");
                    try {
                      var codes = takeCodes();
                      setStatus("正在移除设备并轮换（WASM 本地）…");
                      await deviceRemoveFlow(
                        workspaceId,
                        device.deviceId,
                        codes.recoveryCode,
                        codes.keeperCode
                      );
                      await reload();
                      setStatus("设备已移除并完成轮换。", "ok");
                    } catch (error) {
                      setError(humanize(error));
                      setStatus("");
                    }
                  },
                })
              : null
          )
        );
      });
      var roleSelect = h("select", {
        "aria-label": entry.accountId + " 角色",
        disabled: !canManage || !steady,
      });
      ["workspace_owner", "workspace_admin", "workspace_editor", "workspace_viewer"].forEach(
        function (role) {
          roleSelect.appendChild(
            h("option", { value: role, text: ROLE_LABELS[role] || role })
          );
        }
      );
      roleSelect.value = entry.role;
      var selfAccount = entry.accountId === session.accountId;
      membersBox.appendChild(
        h(
          "div",
          { className: "member-card", dataset: { accountId: entry.accountId } },
          h(
            "div",
            { className: "row" },
            h(
              "div",
              { className: "row-main" },
              h("strong", { text: entry.accountId + (selfAccount ? "（当前账号）" : "") }),
              h("span", {
                className: "hint",
                text: " · " + (ROLE_LABELS[entry.role] || entry.role),
              })
            ),
            canManage && steady
              ? h(
                  "div",
                  { className: "actions" },
                  roleSelect,
                  h("button", {
                    type: "button",
                    text: "改角色",
                    dataset: { action: "member-set-role", accountId: entry.accountId },
                    onclick: async function () {
                      setError("");
                      try {
                        setStatus("正在更新成员角色…");
                        var result = await memberSetRoleFlow(
                          workspaceId,
                          entry.accountId,
                          roleSelect.value
                        );
                        await reload();
                        setStatus(
                          result.changed
                            ? "成员角色已更新为 " + (ROLE_LABELS[result.role] || result.role) + "。"
                            : "成员角色未变化。",
                          "ok"
                        );
                      } catch (error) {
                        setError(humanize(error));
                        setStatus("");
                      }
                    },
                  }),
                  h("button", {
                    type: "button",
                    text: "移除成员并轮换",
                    className: "danger",
                    dataset: { action: "member-remove", accountId: entry.accountId },
                    onclick: async function () {
                      if (
                        !window.confirm(
                          "移除成员将强制轮换密钥（期间只读）；被移除成员已解密内容不可收回。确定移除 " +
                            entry.accountId +
                            "？"
                        )
                      ) {
                        return;
                      }
                      setError("");
                      try {
                        var codes = takeCodes();
                        setStatus("正在移除成员并轮换（WASM 本地）…");
                        await memberRemoveFlow(
                          workspaceId,
                          entry.accountId,
                          codes.recoveryCode,
                          codes.keeperCode
                        );
                        await reload();
                        setStatus("成员已移除并完成轮换。", "ok");
                      } catch (error) {
                        setError(humanize(error));
                        setStatus("");
                      }
                    },
                  })
                )
              : null
          ),
          devicesBox
        )
      );
    });
    panel.appendChild(membersBox);

    if (canManage && steady) {
      // 已有成员新设备入目录
      var addAccountSelect = h("select", { id: "device-add-account", "aria-label": "目标成员账号" });
      head.members.forEach(function (entry) {
        addAccountSelect.appendChild(
          h("option", { value: entry.accountId, text: entry.accountId })
        );
      });
      var addBundleArea = h("textarea", {
        id: "device-add-bundle",
        rows: 5,
        placeholder: "粘贴新设备的公开目录包 JSON（DeviceBundle）",
        "aria-label": "新设备目录包 JSON",
      });
      var addSafetyInput = h("input", {
        id: "device-add-safety-code",
        type: "text",
        autocomplete: "off",
        placeholder: "输入新设备显示的安全码（逐组核对）",
        "aria-label": "新设备安全码",
      });
      var rotateCheck = h("input", {
        id: "device-add-rotate-from-now",
        type: "checkbox",
      });
      panel.appendChild(h("h4", { text: "添加已有成员新设备" }));
      panel.appendChild(
        h("p", {
          className: "hint",
          text: "默认仅向新设备发放当前 epoch 信封、不授予历史；勾选「显式轮换」则强制轮换并只授予新 epoch（需恢复码）。",
        })
      );
      panel.appendChild(h("label", { for: "device-add-account", text: "目标成员账号" }));
      panel.appendChild(addAccountSelect);
      panel.appendChild(h("label", { for: "device-add-bundle", text: "设备目录包 JSON" }));
      panel.appendChild(addBundleArea);
      panel.appendChild(h("label", { for: "device-add-safety-code", text: "安全码" }));
      panel.appendChild(addSafetyInput);
      panel.appendChild(
        h("label", { className: "inline-check" }, rotateCheck, h("span", { text: " 显式轮换（rotate_from_now，需恢复码）" }))
      );
      panel.appendChild(
        h(
          "div",
          { className: "actions" },
          h("button", {
            type: "button",
            id: "device-add-submit",
            text: "核对安全码并加入目录",
            onclick: async function () {
              setError("");
              var bundle;
              try {
                bundle = JSON.parse(addBundleArea.value.trim());
              } catch (_) {
                setError("设备目录包不是合法 JSON");
                return;
              }
              var safetyCode = addSafetyInput.value;
              addSafetyInput.value = "";
              try {
                var codes = rotateCheck.checked ? takeCodes() : {};
                setStatus("正在校验安全码并更新目录/信封…");
                var result = await deviceAddFlow(
                  workspaceId,
                  bundle,
                  safetyCode,
                  rotateCheck.checked,
                  codes.recoveryCode,
                  codes.keeperCode
                );
                addBundleArea.value = "";
                setStatus(
                  result.mode === "steady_current_epoch"
                    ? "新设备已加入目录（仅当前 epoch 信封）。"
                    : "新设备已加入目录并完成轮换（新 epoch " + result.keyEpoch + "）。",
                  "ok"
                );
                await reload();
              } catch (error) {
                setError(humanize(error));
                setStatus("");
              }
            },
          }),
          h("button", {
            type: "button",
            id: "workspace-rotate-button",
            text: "显式轮换密钥",
            onclick: async function () {
              if (!window.confirm("显式轮换将生成新 epoch 密钥并更新恢复包，期间工作区只读。确定继续？")) {
                return;
              }
              setError("");
              try {
                var codes = takeCodes();
                setStatus("正在执行显式轮换（WASM 本地）…");
                var finished = await workspaceRotateFlow(
                  workspaceId,
                  codes.recoveryCode,
                  codes.keeperCode
                );
                setStatus(
                  "轮换完成：新 epoch " + finished.keyEpoch + " · 恢复包 v" + finished.recoveryVersion,
                  "ok"
                );
                await reload();
              } catch (error) {
                setError(humanize(error));
                setStatus("");
              }
            },
          })
        )
      );
    }

    // 邀请（Owner/Admin）；个人档禁用邀请 API/UI（ADR 0110 §4.1）。
    if (canManage && session.installProfile !== "personal") {
      panel.appendChild(h("h4", { text: "邀请成员" }));
      var inviteeInput = h("input", {
        id: "invite-invitee",
        type: "text",
        autocomplete: "off",
        placeholder: "被邀请账号 ID（例如 acct_...）",
        "aria-label": "被邀请账号 ID",
      });
      var inviteRoleSelect = h("select", { id: "invite-role", "aria-label": "邀请角色" });
      ["workspace_editor", "workspace_viewer", "workspace_admin", "workspace_owner"].forEach(
        function (role) {
          inviteRoleSelect.appendChild(
            h("option", { value: role, text: ROLE_LABELS[role] || role })
          );
        }
      );
      var inviteScopeSelect = h("select", {
        id: "invite-history-scope",
        "aria-label": "历史范围",
      });
      inviteScopeSelect.appendChild(h("option", { value: "from_now", text: "from_now（仅接受后新内容）" }));
      inviteScopeSelect.appendChild(h("option", { value: "full", text: "full（允许读取全部历史）" }));
      var grantHistoryCheck = h("input", { id: "invite-grant-history", type: "checkbox" });
      var grantHistoryLabel = h(
        "label",
        { className: "inline-check", hidden: true },
        grantHistoryCheck,
        h("span", { text: " 允许读取全部历史（显式确认）" })
      );
      inviteScopeSelect.addEventListener("change", function () {
        grantHistoryLabel.hidden = inviteScopeSelect.value !== "full";
      });
      var inviteListBox = h("div", { id: "invite-list", className: "list" });
      var approveArea = h("div", { id: "invite-approve-area", hidden: true });
      async function refreshInviteList() {
        clearNode(inviteListBox);
        try {
          var data = await apiJson(
            "GET",
            "/api/workspaces/" + encodeURIComponent(workspaceId) + "/invitations"
          );
          var items = (data && data.invitations) || [];
          if (items.length === 0) {
            inviteListBox.appendChild(h("p", { className: "hint", text: "暂无邀请。" }));
            return;
          }
          items.forEach(function (item) {
            var row = h(
              "div",
              { className: "row", dataset: { invitationId: item.id } },
              h(
                "div",
                { className: "row-main" },
                h("strong", { text: item.inviteeAccountId }),
                h("span", {
                  className: "hint",
                  text:
                    " · " +
                    (ROLE_LABELS[item.role] || item.role) +
                    " · " +
                    (item.historyScope === "full" ? "全部历史" : "自接受起") +
                    " · " +
                    item.status +
                    " · " +
                    item.id,
                })
              )
            );
            if (item.status === "pending") {
              row.appendChild(
                h(
                  "div",
                  { className: "actions" },
                  h("button", {
                    type: "button",
                    text: "批准邀请",
                    dataset: { action: "invite-approve", invitationId: item.id },
                    onclick: function () {
                      clearNode(approveArea);
                      approveArea.hidden = false;
                      var bundleArea = h("textarea", {
                        id: "invite-approve-bundle",
                        rows: 5,
                        placeholder: "粘贴受邀设备的公开目录包 JSON（DeviceBundle）",
                        "aria-label": "受邀设备目录包 JSON",
                      });
                      var safetyInput = h("input", {
                        id: "invite-approve-safety-code",
                        type: "text",
                        autocomplete: "off",
                        placeholder: "输入受邀设备显示的安全码（逐组核对）",
                        "aria-label": "受邀设备安全码",
                      });
                      approveArea.appendChild(
                        h("p", {
                          className: "hint",
                          text:
                            "批准邀请 " +
                            item.id +
                            "（" +
                            item.inviteeAccountId +
                            " · " +
                            (item.historyScope === "full" ? "full：将授予全部历史 epoch 信封" : "from_now：将强制轮换并更新恢复包") +
                            "）",
                        })
                      );
                      approveArea.appendChild(h("label", { for: "invite-approve-bundle", text: "受邀设备目录包 JSON" }));
                      approveArea.appendChild(bundleArea);
                      approveArea.appendChild(h("label", { for: "invite-approve-safety-code", text: "安全码" }));
                      approveArea.appendChild(safetyInput);
                      approveArea.appendChild(
                        h("div", { className: "actions" },
                          h("button", {
                            type: "button",
                            id: "invite-approve-submit",
                            text: "核对安全码并批准邀请",
                            onclick: async function () {
                              setError("");
                              var bundle;
                              try {
                                bundle = JSON.parse(bundleArea.value.trim());
                              } catch (_) {
                                setError("设备目录包不是合法 JSON");
                                return;
                              }
                              var safetyCode = safetyInput.value;
                              safetyInput.value = "";
                              try {
                                var codes =
                                  item.historyScope === "from_now" ? takeCodes() : {};
                                setStatus("正在批准邀请（WASM 本地构造目录/信封）…");
                                var result = await approveInvitationFlow(
                                  workspaceId,
                                  item,
                                  bundle,
                                  safetyCode,
                                  codes.recoveryCode,
                                  codes.keeperCode
                                );
                                bundleArea.value = "";
                                approveArea.hidden = true;
                                clearNode(approveArea);
                                await refreshInviteList();
                                await reload();
                                setStatus(
                                  result.mode === "full"
                                    ? "邀请已批准（full）：已授予全部历史 epoch 信封。"
                                    : "邀请已批准（from_now）：已强制轮换，等待受邀账号接受。",
                                  "ok"
                                );
                              } catch (error) {
                                setError(humanize(error));
                                setStatus("");
                              }
                            },
                          })
                        )
                      );
                    },
                  }),
                  h("button", {
                    type: "button",
                    text: "撤销邀请",
                    dataset: { action: "invite-revoke", invitationId: item.id },
                    onclick: async function () {
                      if (!window.confirm("确定撤销邀请 " + item.id + "？")) return;
                      setError("");
                      try {
                        await revokeInvitationFlow(workspaceId, item.id);
                        setStatus("邀请已撤销。", "ok");
                        await refreshInviteList();
                      } catch (error) {
                        setError(humanize(error));
                      }
                    },
                  })
                )
              );
            }
            inviteListBox.appendChild(row);
          });
        } catch (error) {
          inviteListBox.appendChild(
            h("p", { className: "hint", text: "加载邀请列表失败：" + humanize(error) })
          );
        }
      }
      panel.appendChild(h("label", { for: "invite-invitee", text: "被邀请账号 ID" }));
      panel.appendChild(inviteeInput);
      panel.appendChild(h("label", { for: "invite-role", text: "邀请角色" }));
      panel.appendChild(inviteRoleSelect);
      panel.appendChild(h("label", { for: "invite-history-scope", text: "历史范围" }));
      panel.appendChild(inviteScopeSelect);
      panel.appendChild(grantHistoryLabel);
      panel.appendChild(
        h(
          "div",
          { className: "actions" },
          h("button", {
            type: "button",
            id: "invite-create-submit",
            text: "创建邀请",
            onclick: async function () {
              setError("");
              var invitee = inviteeInput.value.trim();
              if (!invitee) {
                setError("请输入被邀请账号 ID");
                return;
              }
              if (
                inviteScopeSelect.value === "full" &&
                !grantHistoryCheck.checked
              ) {
                setError("full 历史范围必须显式勾选「允许读取全部历史」");
                return;
              }
              try {
                setStatus("正在创建邀请…");
                await createInvitationFlow(
                  workspaceId,
                  invitee,
                  inviteRoleSelect.value,
                  inviteScopeSelect.value,
                  grantHistoryCheck.checked
                );
                inviteeInput.value = "";
                grantHistoryCheck.checked = false;
                setStatus("邀请已创建。", "ok");
                await refreshInviteList();
              } catch (error) {
                setError(humanize(error));
                setStatus("");
              }
            },
          }),
          h("button", {
            type: "button",
            id: "invite-refresh-button",
            text: "刷新邀请列表",
            onclick: function () {
              refreshInviteList();
            },
          })
        )
      );
      panel.appendChild(inviteListBox);
      panel.appendChild(approveArea);
      refreshInviteList();
    }

    // 插件区
    panel.appendChild(h("div", { id: "plugin-section" }));
    loadWorkspacePlugins(workspaceId)
      .then(function (data) {
        renderPluginSection(workspaceId, member, data);
      })
      .catch(function (error) {
        var container = panel.querySelector("#plugin-section");
        if (container) {
          clearNode(container);
          container.appendChild(
            h("p", { className: "hint", text: "加载插件列表失败：" + humanize(error) })
          );
        }
      });

    // 工作区删除（仅 Owner）
    if (isOwner) {
      panel.appendChild(h("h4", { text: "删除工作区" }));
      var deleteNameInput = h("input", {
        id: "workspace-delete-confirm-name",
        type: "text",
        autocomplete: "off",
        placeholder: "输入工作区名称以确认删除",
        "aria-label": "确认工作区名称",
      });
      var deleteDaysInput = h("input", {
        id: "workspace-delete-retention",
        type: "number",
        min: "1",
        max: "365",
        value: "7",
        "aria-label": "保留天数",
      });
      panel.appendChild(
        h("p", {
          className: "hint",
          text: "删除后内容立即受限，保留期内仅实例管理员可恢复元数据访问；到期清理密文/目录/信封/恢复包/成员/邀请/插件设置/应用行（保留脱敏墓碑/审计）。不提供立即物理销毁旁路。",
        })
      );
      panel.appendChild(h("label", { for: "workspace-delete-confirm-name", text: "工作区名称（二次确认）" }));
      panel.appendChild(deleteNameInput);
      panel.appendChild(h("label", { for: "workspace-delete-retention", text: "保留天数（1–365，默认 7）" }));
      panel.appendChild(deleteDaysInput);
      panel.appendChild(
        h(
          "div",
          { className: "actions" },
          h("button", {
            type: "button",
            id: "workspace-delete-button",
            className: "danger",
            text: "删除工作区",
            onclick: async function () {
              var confirmName = deleteNameInput.value.trim();
              var days = parseInt(deleteDaysInput.value, 10);
              if (!confirmName) {
                setError("请输入工作区名称以确认删除");
                return;
              }
              if (!Number.isInteger(days) || days < 1 || days > 365) {
                setError("保留天数必须为 1–365 的整数");
                return;
              }
              if (
                !window.confirm(
                  "删除工作区不可撤销（保留 " +
                    days +
                    " 天后到期清理）。内容立即受限；确定删除工作区「" +
                    confirmName +
                    "」？"
                )
              ) {
                return;
              }
              setError("");
              try {
                setStatus("正在删除工作区…");
                var report = await deleteWorkspaceFlow(workspaceId, confirmName, days);
                setStatus(
                  "工作区已删除：状态 " +
                    (report.status || "deleted") +
                    "，保留 " +
                    (report.retentionDays || days) +
                    " 天后清理。",
                  "ok"
                );
              } catch (error) {
                setError(humanize(error));
                setStatus("");
              }
            },
          })
        )
      );
    }
  }

  // ---------------- 账号安全（改密 / TOTP）与配额 / 导出导入（S3-D） ----------------

  async function loadQuotaSummary(workspaceId, target) {
    try {
      var quota = await apiJson(
        "GET",
        "/api/workspaces/" + encodeURIComponent(workspaceId) + "/quota"
      );
      var limits = quota.limits || {};
      var usage = quota.usage || {};
      target.textContent =
        "配额：对象 " +
        usage.objects +
        "/" +
        limits.maxObjects +
        " · 容量 " +
        usage.bytes +
        "/" +
        limits.maxBytes +
        " 字节 · 成员 " +
        usage.members +
        "/" +
        limits.maxMembers +
        " · 插件 " +
        usage.plugins +
        "/" +
        limits.maxPlugins;
    } catch (_) {
      target.textContent = "配额：仅 Owner/Admin 可查看";
    }
  }

  function randomWorkspaceId() {
    var bytes = new Uint8Array(16);
    window.crypto.getRandomValues(bytes);
    var hex = "";
    Array.prototype.forEach.call(bytes, function (byte) {
      hex += byte.toString(16).padStart(2, "0");
    });
    return "ws_" + hex;
  }

  async function exportWorkspaceFlow(workspaceId, password) {
    if (!local.unlocked || !wasm) {
      throw new AppError("workspace.state", "请先解锁本地密钥");
    }
    if (!password) {
      throw new AppError("workspace.export", "导出包口令不能为空");
    }
    var wsInfo = null;
    local.workspaces.forEach(function (ws) {
      if ((ws.workspaceId || ws.id) === workspaceId) wsInfo = ws;
    });
    if (!wsInfo) {
      throw new AppError("workspace.forbidden", "工作区不在当前列表中");
    }
    setStatus("正在校验目录与全部保留 epoch 密钥…");
    var dirResult = await fetchDirectoryViews(workspaceId);
    var envelopes = await fetchMyEnvelopes(workspaceId);
    setStatus("正在收集并本地解密对象以生成加密导出包…");
    var list = await apiJson(
      "GET",
      "/api/workspaces/" + encodeURIComponent(workspaceId) + "/objects?purpose=export"
    );
    var items = (list && list.objects) || [];
    var objects = [];
    for (var i = 0; i < items.length; i += 1) {
      var item = items[i];
      var buffer = await apiJson("GET", objectPath(workspaceId, item.objectKey), undefined, {
        signed: true,
        workspaceId: workspaceId,
        binary: true,
      });
      objects.push({
        objectKey: item.objectKey,
        objectType: item.objectType,
        metadata: item.metadata || {},
        containerBase64: bytesToBase64(new Uint8Array(buffer)),
      });
    }
    var result = wasm.call("browser_workspace_export", {
      workspaceId: workspaceId,
      password: password,
      workspace: { slug: wsInfo.slug || "", name: wsInfo.name || "" },
      views: dirResult.views,
      known: knownOf(workspaceId),
      myEnvelopes: envelopes,
      objects: objects,
      exportedAtMs: Date.now(),
    });
    objects = null;
    var bytes = base64ToBytes(result.exportBase64);
    downloadBytes(
      "hivepost-workspace-export-" + workspaceId + ".json",
      bytes,
      "application/json",
      true
    );
    setStatus(
      "已导出工作区加密包：对象 " +
        result.objectCount +
        " 个、明文 " +
        result.totalPlaintextBytes +
        " 字节、文件 " +
        result.fileBytes +
        " 字节（sha256 " +
        String(result.fileSha256 || "").slice(0, 16) +
        "…）。请离线保管导出包与口令。",
      "ok"
    );
  }

  async function importWorkspaceFlow(file, password, slug, name) {
    if (!local.unlocked || !wasm) {
      throw new AppError("workspace.state", "请先解锁本地密钥");
    }
    if (!hasDeviceCredential()) {
      throw new AppError("workspace.device-credential", "请先完成设备登记与批准");
    }
    if (!password || !slug || !name) {
      throw new AppError("workspace.export", "请填写导出包口令、新工作区 slug 与名称");
    }
    var buffer = await file.arrayBuffer();
    var exportBase64 = bytesToBase64(new Uint8Array(buffer));
    var workspaceId = randomWorkspaceId();
    setStatus("正在离线校验导出包并生成新工作区密钥/目录/恢复包…");
    var prep = wasm.call("browser_workspace_import_prepare", {
      workspaceId: workspaceId,
      slug: slug,
      name: name,
      exportBase64: exportBase64,
      password: password,
    });
    exportBase64 = null;
    await apiJson(
      "POST",
      "/api/workspaces",
      { workspaceId: workspaceId, slug: slug, name: name },
      { signed: true, workspaceId: workspaceId }
    );
    var init = await apiJson(
      "POST",
      "/api/workspaces/" + encodeURIComponent(workspaceId) + "/initialize",
      {
        directory: prep.directory,
        envelope: prep.envelope,
        recoveryPackage: prep.recoveryPackage,
      },
      { signed: true, workspaceId: workspaceId }
    );
    var wsState = getWorkspaceState(workspaceId);
    wsState.role = "workspace_owner";
    wsState.headVersion = 1;
    wsState.headSha256 = init.directorySha256 || prep.directorySha256;
    wsState.readyEpochs = [1];
    wsState.verifiedCommitments = { "1": prep.keyCommitment };
    wsState.latestRecoveryVersion = init.recoveryVersion || 1;
    wsState.updatedAtMs = Date.now();
    await savePublicState();
    local.recoveryMaterial = {
      workspaceId: workspaceId,
      recoveryVersion: init.recoveryVersion || 1,
      recoveryCode: prep.recoveryCode,
      keeperCode: prep.keeperCode,
    };
    renderRecoveryPanel();
    var total = prep.objects.length;
    var written = 0;
    try {
      for (var i = 0; i < total; i += 1) {
        var object = prep.objects[i];
        setStatus("正在导入对象 " + (i + 1) + "/" + total + "…");
        var sealed = wasm.call("browser_workspace_import_seal", {
          workspaceId: workspaceId,
          objectKey: object.objectKey,
        });
        var metadataHeader = bytesToBase64(
          new TextEncoder().encode(JSON.stringify(object.metadata || {}))
        );
        await apiJson("PUT", objectPath(workspaceId, object.objectKey), undefined, {
          signed: true,
          workspaceId: workspaceId,
          rawBody: base64ToBytes(sealed.containerBase64),
          contentType: "application/octet-stream",
          headers: { "X-Hivepost-Object-Metadata-B64": metadataHeader },
        });
        written += 1;
      }
      await apiJson(
        "GET",
        "/api/workspaces/" + encodeURIComponent(workspaceId) + "/objects?purpose=import"
      );
    } catch (error) {
      throw new AppError(
        error.code || "workspace.export",
        "导入中断：已写入 " +
          written +
          "/" +
          total +
          " 个对象（" +
          humanize(error) +
          "）；已创建工作区 " +
          workspaceId +
          " 与已写入对象未自动删除，请显式删除清理"
      );
    } finally {
      try {
        wasm.call("browser_workspace_import_clear", { workspaceId: workspaceId });
      } catch (_) {}
    }
    await refreshWorkspaces().catch(function () {});
    await openWorkspace(workspaceId).catch(function () {});
    setStatus(
      "已导入为新工作区 " +
        workspaceId +
        "：对象 " +
        written +
        "/" +
        total +
        " 个。请立即保存一次性恢复材料并确认清除。",
      "ok"
    );
  }

  async function exportPrivacyDataFlow(button) {
    setError("");
    setStatus("正在生成隐私导出归档…");
    if (button) button.disabled = true;
    try {
      var response = await fetch("/api/account/privacy/export", {
        method: "GET",
        credentials: "same-origin",
        headers: { Accept: "application/zip" },
      });
      if (!response.ok) {
        var data = null;
        try {
          data = await response.json();
        } catch (_) {
          data = null;
        }
        throw new AppError(
          (data && data.code) || "privacy.export",
          (data && data.error) || "隐私导出失败（HTTP " + response.status + "）",
          response.status
        );
      }
      var disposition = response.headers.get("Content-Disposition") || "";
      var match = /filename="([^"]+)"/.exec(disposition);
      var filename = match ? match[1] : "hivepost-privacy-export.zip";
      var buffer = await response.arrayBuffer();
      downloadBytes(filename, new Uint8Array(buffer), "application/zip", true);
      setStatus(
        "已生成隐私导出归档（" + buffer.byteLength + " 字节）并写入审计记录。",
        "ok"
      );
    } finally {
      if (button) button.disabled = false;
    }
  }

  async function loadAccountProfile() {
    local.accountProfile = null;
    local.accountProfileError = "";
    local.profileAvatarDraft = null;
    try {
      var data = await apiJson("GET", "/api/account/profile");
      local.accountProfile = (data && data.profile) || null;
    } catch (error) {
      local.accountProfileError = humanize(error);
    }
  }

  function renderPublicProfileSection() {
    elements.securityPanel.appendChild(h("h3", { id: "profile-title", text: "公开资料" }));
    if (local.restricted === "password") {
      elements.securityPanel.appendChild(
        h("p", {
          id: "profile-restricted-hint",
          className: "hint",
          text: "按新口令策略修改口令后可编辑公开资料。",
        })
      );
      return;
    }
    if (local.accountProfileError) {
      elements.securityPanel.appendChild(
        h("p", {
          id: "profile-error",
          className: "error",
          role: "alert",
          text: "读取公开资料失败：" + local.accountProfileError,
        })
      );
      return;
    }
    if (!local.accountProfile) {
      elements.securityPanel.appendChild(
        h("p", { id: "profile-loading", className: "hint", text: "正在读取公开资料…" })
      );
      return;
    }
    var profile = local.accountProfile;
    var handleInput = h("input", {
      id: "profile-handle",
      type: "text",
      maxlength: "32",
      autocomplete: "off",
      value: profile.handle || "",
    });
    var publicLink = h("a", {
      id: "profile-public-link",
      href: profile.publicPath || "/space/" + encodeURIComponent(profile.handle || ""),
      target: "_blank",
      rel: "noopener",
      text: "查看公开主页",
    });
    handleInput.addEventListener("input", function () {
      var next = handleInput.value.trim().toLowerCase();
      publicLink.href = "/space/" + encodeURIComponent(next);
    });
    var displayInput = h("input", {
      id: "profile-display-name",
      type: "text",
      maxlength: "80",
      value: profile.displayName || "",
      placeholder: "留空时公开页显示 @handle",
    });
    var bioArea = h("textarea", {
      id: "profile-bio",
      rows: "3",
      maxlength: "500",
      placeholder: "最多 500 字符，显示在公开主页简介区域",
    });
    bioArea.value = profile.bio || "";

    var avatarState = {
      id: profile.avatarMediaId || "",
      url: profile.avatarUrl || "",
    };
    if (local.profileAvatarDraft) {
      avatarState.id = local.profileAvatarDraft.id || "";
      avatarState.url = local.profileAvatarDraft.url || "";
    }
    var avatarPreview = h("img", {
      id: "profile-avatar-preview",
      className: "profile-avatar-preview",
      alt: "头像预览",
    });
    var removeAvatarBtn = h("button", {
      type: "button",
      id: "profile-avatar-remove",
      text: "移除头像",
    });
    function syncAvatarPreview() {
      if (avatarState.url) {
        avatarPreview.src = avatarState.url;
        avatarPreview.hidden = false;
      } else {
        avatarPreview.removeAttribute("src");
        avatarPreview.hidden = true;
      }
      removeAvatarBtn.hidden = !avatarState.url;
    }
    var avatarFile = h("input", {
      id: "profile-avatar-file",
      type: "file",
      accept: "image/png,image/jpeg,image/webp,image/gif",
      "aria-label": "选择头像图片",
    });
    var uploadAvatarBtn = h("button", {
      type: "button",
      id: "profile-avatar-upload",
      text: "上传头像",
    });
    uploadAvatarBtn.addEventListener("click", async function () {
      setError("");
      var file = avatarFile.files && avatarFile.files[0];
      if (!file) {
        setError("请选择要上传的头像图片");
        return;
      }
      uploadAvatarBtn.disabled = true;
      setStatus("正在上传头像…");
      try {
        var bytes = new Uint8Array(await file.arrayBuffer());
        var params = new URLSearchParams();
        params.set("filename", file.name || "avatar.png");
        var result = await apiJson(
          "POST",
          "/api/studio/content/media/upload?" + params.toString(),
          undefined,
          { rawBody: bytes, contentType: "application/octet-stream" }
        );
        var asset = result && result.asset;
        if (!asset || !asset.sha256) {
          throw new AppError("profile.avatar", "上传结果缺少媒体信息");
        }
        avatarState.id = asset.id || "";
        avatarState.url = asset.url || "/media/" + asset.sha256;
        local.profileAvatarDraft = { id: avatarState.id, url: avatarState.url };
        syncAvatarPreview();
        setStatus("头像已上传，点击「保存公开资料」后生效。", "ok");
      } catch (error) {
        setError(humanize(error));
        setStatus("");
      } finally {
        uploadAvatarBtn.disabled = false;
      }
    });
    removeAvatarBtn.addEventListener("click", function () {
      avatarState.id = "";
      avatarState.url = "";
      local.profileAvatarDraft = { id: "", url: "" };
      syncAvatarPreview();
    });
    syncAvatarPreview();

    var profileForm = h(
      "form",
      {
        id: "profile-form",
        className: "inline-form",
        onsubmit: async function (event) {
          event.preventDefault();
          setError("");
          var handle = handleInput.value.trim().toLowerCase();
          if (!handle) {
            setError("请填写公开 handle");
            return;
          }
          var avatarId = local.profileAvatarDraft
            ? local.profileAvatarDraft.id
            : profile.avatarMediaId || "";
          try {
            setStatus("正在保存公开资料…");
            var result = await apiJson("POST", "/api/account/profile", {
              handle: handle,
              displayName: displayInput.value.trim(),
              bio: bioArea.value,
              avatarMediaId: avatarId || null,
            });
            var updated = result && result.profile;
            if (updated) {
              local.accountProfile = updated;
              session.publicHandle = updated.handle || session.publicHandle;
              local.profileAvatarDraft = null;
            }
            setStatus("公开资料已保存。", "ok");
            renderViewNav();
            renderSecurityPanel();
          } catch (error) {
            setError(humanize(error));
            setStatus("");
          }
        },
      },
      h(
        "div",
        { className: "field" },
        h("label", { for: "profile-handle", text: "公开 handle" }),
        handleInput,
        h("p", {
          className: "hint",
          id: "profile-handle-hint",
          text: "3–32 位小写字母、数字、- 或 _；用于 /space/{handle}，修改后旧链接自动 302 到新地址。",
        }),
        publicLink
      ),
      h(
        "div",
        { className: "field" },
        h("label", { for: "profile-display-name", text: "显示名称" }),
        displayInput
      ),
      h(
        "div",
        { className: "field" },
        h("label", { for: "profile-bio", text: "简介" }),
        bioArea
      ),
      h(
        "div",
        { className: "field profile-avatar-field" },
        h("label", { for: "profile-avatar-file", text: "头像（PNG / JPEG / WebP / GIF，最大 8 MiB）" }),
        h(
          "div",
          { className: "profile-avatar-row" },
          avatarPreview,
          h(
            "div",
            { className: "profile-avatar-controls" },
            avatarFile,
            h("div", { className: "actions" }, uploadAvatarBtn, removeAvatarBtn)
          )
        )
      ),
      h(
        "div",
        { className: "actions" },
        h("button", { type: "submit", id: "profile-save", text: "保存公开资料" })
      )
    );
    elements.securityPanel.appendChild(profileForm);
  }

  async function loadDomainRequests() {
    local.domainRequestsError = "";
    try {
      var data = await apiJson("GET", "/api/account/domain-requests");
      local.domainRequests = (data && data.requests) || [];
    } catch (error) {
      local.domainRequests = null;
      local.domainRequestsError = humanize(error);
    }
  }

  function domainRequestStatusLabel(status) {
    if (status === "pending") return "待验证";
    if (status === "verified") return "已验证（待管理员批准）";
    if (status === "approved") return "已批准（已生效）";
    if (status === "rejected") return "已拒绝";
    return String(status || "—");
  }

  function renderDomainRequestsSection() {
    elements.securityPanel.appendChild(h("h3", { id: "domain-requests-title", text: "自定义域名" }));
    if (local.restricted === "password") {
      elements.securityPanel.appendChild(
        h("p", {
          id: "domain-requests-restricted-hint",
          className: "hint",
          text: "按新口令策略修改口令后可管理自定义域名。",
        })
      );
      return;
    }
    elements.securityPanel.appendChild(
      h("p", {
        id: "domain-requests-hint",
        className: "hint",
        text: "提交申请后将生成 DNS TXT 验证记录（值仅显示一次）；验证通过后需实例管理员批准才会写入路由并生效。",
      })
    );
    var hostInput = h("input", {
      id: "domain-request-host",
      type: "text",
      maxlength: "253",
      autocomplete: "off",
      placeholder: "shop.example.com",
    });
    var submitBtn = h("button", {
      type: "submit",
      id: "domain-request-submit",
      text: "提交申请",
    });
    var requestForm = h(
      "form",
      {
        id: "domain-request-form",
        className: "inline-form",
        onsubmit: async function (event) {
          event.preventDefault();
          setError("");
          var host = hostInput.value.trim();
          if (!host) {
            setError("请输入要绑定的域名");
            return;
          }
          submitBtn.disabled = true;
          setStatus("正在提交自定义域申请…");
          try {
            var result = await apiJson("POST", "/api/account/domain-requests", { host: host });
            if (result && result.dnsRecord && result.dnsRecord.value) {
              local.domainRequestDns = {
                host: (result.request && result.request.host) || host.toLowerCase(),
                name: result.dnsRecord.name || "_hivepost." + host.toLowerCase(),
                value: String(result.dnsRecord.value || ""),
              };
            }
            hostInput.value = "";
            await loadDomainRequests();
            setStatus("已创建自定义域申请并生成 DNS TXT 验证记录。", "ok");
            renderSecurityPanel();
          } catch (error) {
            setError(humanize(error));
            setStatus("");
          } finally {
            submitBtn.disabled = false;
          }
        },
      },
      h(
        "div",
        { className: "field" },
        h("label", { for: "domain-request-host", text: "域名（不含协议/路径/端口）" }),
        hostInput
      ),
      h("div", { className: "actions" }, submitBtn)
    );
    elements.securityPanel.appendChild(requestForm);
    if (local.domainRequestDns) {
      var dns = local.domainRequestDns;
      elements.securityPanel.appendChild(
        h(
          "div",
          { id: "domain-request-dns", className: "notice" },
          h("p", { text: "DNS TXT 验证记录（仅显示一次，请立即复制到 DNS 服务商）" }),
          h("p", { id: "domain-request-dns-name" },
            h("span", { text: "记录名：" }),
            h("code", { className: "mono", text: dns.name || "" })
          ),
          h("p", { id: "domain-request-dns-value" },
            h("span", { text: "记录值：" }),
            h("code", { className: "mono", text: dns.value || "" })
          ),
          h("p", {
            className: "hint",
            text: "仅本次显示；离开页面后不再回显，丢失可删除申请后重新创建。",
          }),
          h("div", { className: "actions" },
            h("button", {
              type: "button",
              id: "domain-request-dns-dismiss",
              text: "我已保存",
              onclick: function () {
                local.domainRequestDns = null;
                renderSecurityPanel();
              },
            })
          )
        )
      );
    }
    elements.securityPanel.appendChild(h("h3", { id: "domain-request-list-title", text: "我的自定义域申请" }));
    if (local.domainRequestsError) {
      elements.securityPanel.appendChild(
        h(
          "p",
          { id: "domain-request-error", className: "error", role: "alert" },
          h("span", { text: "读取自定义域申请失败：" }),
          h("span", { text: local.domainRequestsError })
        )
      );
      return;
    }
    if (!local.domainRequests) {
      elements.securityPanel.appendChild(
        h("p", { id: "domain-request-loading", className: "hint", text: "正在读取自定义域申请…" })
      );
      return;
    }
    if (!local.domainRequests.length) {
      elements.securityPanel.appendChild(
        h("p", { id: "domain-request-empty", className: "hint", text: "暂无自定义域申请。" })
      );
      return;
    }
    var listBox = h("div", { id: "domain-request-list" });
    local.domainRequests.forEach(function (item) {
      var actions = [];
      if (item.status === "pending") {
        actions.push(
          h("button", {
            type: "button",
            id: "domain-request-verify-" + item.id,
            className: "btn",
            text: "验证 DNS",
            onclick: async function (event) {
              if (event && event.currentTarget) event.currentTarget.disabled = true;
              setError("");
              setStatus("正在查询 DNS TXT 记录…");
              try {
                await apiJson(
                  "POST",
                  "/api/account/domain-requests/" + encodeURIComponent(item.id) + "/verify",
                  {}
                );
                await loadDomainRequests();
                setStatus("已验证 DNS，等待实例管理员批准。", "ok");
              } catch (error) {
                setError(humanize(error));
                setStatus("");
              }
              renderSecurityPanel();
            },
          })
        );
      }
      if (item.status === "pending" || item.status === "verified") {
        actions.push(
          h("button", {
            type: "button",
            id: "domain-request-cancel-" + item.id,
            className: "btn danger",
            text: "删除",
            onclick: async function () {
              if (!window.confirm("确定删除该自定义域申请？")) return;
              setError("");
              try {
                await apiJson("DELETE", "/api/account/domain-requests/" + encodeURIComponent(item.id));
                if (local.domainRequestDns && local.domainRequestDns.host === item.host) {
                  local.domainRequestDns = null;
                }
                await loadDomainRequests();
                setStatus("已删除自定义域申请。", "ok");
              } catch (error) {
                setError(humanize(error));
              }
              renderSecurityPanel();
            },
          })
        );
      }
      listBox.appendChild(
        h(
          "div",
          { className: "field domain-request-row", id: "domain-request-row-" + item.id },
          h("p", { className: "mono", text: item.host + " · " + item.handle }),
          h("p", { className: "hint" },
            h("span", { text: "状态：" }),
            h("span", { text: domainRequestStatusLabel(item.status) })
          ),
          item.decisionReason
            ? h("p", { className: "hint" },
              h("span", { text: "原因：" }),
              h("span", { text: item.decisionReason })
            )
            : null,
          actions.length ? h("div", { className: "actions" }, actions) : null
        )
      );
    });
    elements.securityPanel.appendChild(listBox);
  }

  function renderSecurityPanel() {
    if (!elements.securityPanel) return;
    clearNode(elements.securityPanel);
    elements.securityPanel.hidden = false;
    elements.securityPanel.appendChild(h("h2", { id: "security-title", text: "账号与安全" }));
    elements.securityPanel.appendChild(
      h("p", {
        id: "security-status",
        className: "hint",
        text:
          "账号 " +
          session.username +
          " · 角色 " +
          (session.instanceAdmin ? "实例管理员" : "普通用户") +
          " · TOTP " +
          (session.totpEnabled ? "已启用" : "未启用"),
      })
    );
    if (local.restricted === "password") {
      elements.securityPanel.appendChild(
        h("p", {
          className: "error",
          role: "alert",
          text: "当前管理员口令不符合新口令策略（至少 12 个字符、不含账号信息、非常见弱口令）。请先修改口令后才能继续使用其他功能。",
        })
      );
    }

    renderPublicProfileSection();
    renderDomainRequestsSection();

    // 修改口令
    elements.securityPanel.appendChild(h("h3", { text: "修改口令" }));
    elements.securityPanel.appendChild(
      h("p", {
        className: "hint",
        text: "这里的当前口令与新口令都是你的登录密码（当前账号密码）。不需要改密码时本节留空跳过即可。实例管理员至少 12 个字符、普通账号至少 8 个字符；不得包含用户名或为常见弱口令/重复序列。修改成功后其他设备会话将失效（保留当前会话）。",
      })
    );
    var pwCur = h("input", {
      id: "security-current-password",
      type: "password",
      autocomplete: "current-password",
      maxlength: "128",
    });
    var pwNew = h("input", {
      id: "security-new-password",
      type: "password",
      autocomplete: "new-password",
      maxlength: "128",
    });
    var pwConfirm = h("input", {
      id: "security-confirm-password",
      type: "password",
      autocomplete: "new-password",
      maxlength: "128",
    });
    var pwForm = h(
      "form",
      {
        id: "security-password-form",
        className: "inline-form",
        onsubmit: async function (event) {
          event.preventDefault();
          setError("");
          var currentPassword = pwCur.value;
          var newPassword = pwNew.value;
          var confirmPassword = pwConfirm.value;
          pwCur.value = "";
          pwNew.value = "";
          pwConfirm.value = "";
          if (!currentPassword || !newPassword) {
            setError("请填写当前口令与新口令");
            return;
          }
          if (newPassword !== confirmPassword) {
            setError("两次输入的新口令不一致");
            return;
          }
          try {
            setStatus("正在修改口令…");
            await apiJson("POST", "/api/auth/password", {
              currentPassword: currentPassword,
              newPassword: newPassword,
            });
            session.passwordChangeRequired = false;
            if (local.restricted === "password") {
              local.restricted = null;
              setStatus("口令已修改，正在进入…", "ok");
              location.replace(session.instanceAdmin ? "/console" : memberSpacePath());
              return;
            }
            setStatus("口令已修改；其他设备会话已撤销。", "ok");
            renderSecurityPanel();
          } catch (error) {
            setError(humanize(error));
            setStatus("");
          }
        },
      },
      h("label", { for: "security-current-password", text: "当前登录密码" }),
      pwCur,
      h("label", { for: "security-new-password", text: "新口令" }),
      pwNew,
      h("label", { for: "security-confirm-password", text: "确认新口令" }),
      pwConfirm,
      h(
        "div",
        { className: "actions" },
        h("button", { type: "submit", id: "security-password-submit", text: "修改口令" })
      )
    );
    elements.securityPanel.appendChild(pwForm);
    // TOTP 绑定 / 重绑 / 停用
    elements.securityPanel.appendChild(h("h3", { text: "TOTP 两步验证（2FA）" }));
    elements.securityPanel.appendChild(
      h("p", {
        className: "hint",
        text:
          "RFC 6238（SHA-1 / 6 位 / 30 秒）。两步验证为可选安全设置，所有账号（含实例管理员）都可自助开启；启用后登录时需要输入 6 位验证码或一次性恢复码。重新绑定需登录密码 + 现有验证码或恢复码；停用需重新输入登录密码与验证码。个人恢复码共 10 个，仅显示一次。",
      })
    );
    elements.securityPanel.appendChild(
      h("p", {
        className: "hint",
        text:
          "为什么已经登录还要再输密码：生成绑定密钥/二维码会拿到新的 2FA 凭据，属于敏感账号操作。行业通行做法（GitHub、Google、AWS 等）是即使已登录也要求重新输入一次登录密码确认本人操作，避免离开电脑时被他人绑定或替换 2FA；服务器只校验不保存该密码。",
      })
    );

    if (local.totpEnrollment) {
      var enrollment = local.totpEnrollment;
      elements.securityPanel.appendChild(h("h4", { id: "totp-enrollment-title", text: "一次性绑定材料（仅本次显示）" }));
      elements.securityPanel.appendChild(
        h("p", {
          className: "hint",
          text: "请立即在认证器 App 中添加密钥并离线保存恢复码；确认绑定或刷新/锁定后清除页面明文。",
        })
      );
      if (enrollment.qrSvg) {
        elements.securityPanel.appendChild(
          h("p", { className: "hint", text: "用认证器 App 扫描二维码（本地生成，不联网）" })
        );
        elements.securityPanel.appendChild(
          h("img", {
            id: "totp-qr",
            className: "totp-qr",
            alt: "TOTP 绑定二维码",
            width: "200",
            height: "200",
            src: "data:image/svg+xml;charset=utf-8," + encodeURIComponent(enrollment.qrSvg),
          })
        );
      }
      elements.securityPanel.appendChild(h("p", { className: "hint", text: "或手动输入密钥（base32）" }));
      elements.securityPanel.appendChild(
        h("p", { id: "totp-secret", className: "code", text: enrollment.secret })
      );
      elements.securityPanel.appendChild(
        h("p", { className: "hint", text: "otpauth URI（可复制到认证器）" })
      );
      elements.securityPanel.appendChild(
        h("p", { id: "totp-otpauth-uri", className: "code", text: enrollment.otpauthUri })
      );
      elements.securityPanel.appendChild(h("p", { className: "hint", text: "一次性恢复码（10 个）" }));
      var recoveryList = h("ul", { id: "totp-recovery-codes", className: "code-list" });
      (enrollment.recoveryCodes || []).forEach(function (code) {
        recoveryList.appendChild(h("li", { className: "code", text: code }));
      });
      elements.securityPanel.appendChild(recoveryList);
      var confirmCode = h("input", {
        id: "security-totp-confirm-code",
        type: "text",
        maxlength: "8",
        inputmode: "numeric",
        autocomplete: "one-time-code",
        spellcheck: "false",
      });
      var confirmForm = h(
        "form",
        {
          id: "security-totp-confirm-form",
          className: "inline-form",
          onsubmit: async function (event) {
            event.preventDefault();
            setError("");
            var code = confirmCode.value.trim();
            confirmCode.value = "";
            if (!code) {
              setError("请输入 6 位验证码");
              return;
            }
            try {
              await apiJson("POST", "/api/auth/totp/confirm", { code: code });
              local.totpEnrollment = null;
              local.totpSetupOpen = false;
              session.totpEnabled = true;
              setStatus("TOTP 已启用；其他设备会话已撤销。", "ok");
              renderSecurityPanel();
            } catch (error) {
              setError(humanize(error));
            }
          },
        },
        h("label", { for: "security-totp-confirm-code", text: "输入认证器当前 6 位验证码以确认绑定" }),
        confirmCode,
        h(
          "div",
          { className: "actions" },
          h("button", {
            type: "submit",
            id: "security-totp-confirm-submit",
            text: "确认绑定 TOTP",
          })
        )
      );
      elements.securityPanel.appendChild(confirmForm);
    } else if (!local.totpSetupOpen) {
      elements.securityPanel.appendChild(
        h("p", {
          className: "hint",
          text: "点击下方按钮开始绑定；为确认本人操作，下一步会要求再次输入登录密码（服务器只校验不保存）。",
        })
      );
      elements.securityPanel.appendChild(
        h(
          "div",
          { className: "actions" },
          h("button", {
            type: "button",
            id: "security-totp-open",
            text: session.totpEnabled ? "重新绑定 TOTP 两步验证" : "绑定 TOTP 两步验证",
            onclick: function () {
              setError("");
              local.totpSetupOpen = true;
              renderSecurityPanel();
            },
          })
        )
      );
    } else {
      var totpPw = h("input", {
        id: "security-totp-password",
        type: "password",
        autocomplete: "current-password",
        maxlength: "128",
      });
      var totpExistingCode = h("input", {
        id: "security-totp-existing-code",
        type: "text",
        maxlength: "32",
        autocomplete: "one-time-code",
        spellcheck: "false",
      });
      var setupNodes = [
        h("label", { for: "security-totp-password", text: "登录密码（重新认证，不是新密码）" }),
        totpPw,
      ];
      if (session.totpEnabled) {
        setupNodes.push(
          h("label", { for: "security-totp-existing-code", text: "当前 TOTP 验证码或恢复码（重新绑定必填）" }),
          totpExistingCode
        );
      }
      setupNodes.push(
        h(
          "div",
          { className: "actions" },
          h("button", {
            type: "submit",
            id: "security-totp-setup-submit",
            text: session.totpEnabled ? "重新生成绑定密钥" : "生成 TOTP 绑定密钥",
          }),
          h("button", {
            type: "button",
            id: "security-totp-cancel",
            text: "取消",
            onclick: function () {
              setError("");
              local.totpSetupOpen = false;
              renderSecurityPanel();
            },
          })
        )
      );
      var setupForm = h(
        "form",
        {
          id: "security-totp-setup-form",
          className: "inline-form",
          onsubmit: async function (event) {
            event.preventDefault();
            setError("");
            var password = totpPw.value;
            var code = totpExistingCode.value.trim();
            totpPw.value = "";
            totpExistingCode.value = "";
            if (!password) {
              setError("请输入当前登录密码");
              return;
            }
            try {
              var payload = { password: password };
              if (code) payload.code = code;
              local.totpEnrollment = await apiJson("POST", "/api/auth/totp/setup", payload);
              local.totpSetupOpen = false;
              setStatus("已生成一次性 TOTP 绑定材料；请添加并输入验证码确认。", "ok");
              renderSecurityPanel();
            } catch (error) {
              setError(humanize(error));
              setStatus("");
            }
          },
        },
        setupNodes
      );
      elements.securityPanel.appendChild(setupForm);
      totpPw.focus();
    }

    if (session.totpEnabled) {
      var disablePw = h("input", {
        id: "security-totp-disable-password",
        type: "password",
        autocomplete: "current-password",
        maxlength: "128",
      });
      var disableCode = h("input", {
        id: "security-totp-disable-code",
        type: "text",
        maxlength: "32",
        autocomplete: "one-time-code",
        spellcheck: "false",
      });
      var disableForm = h(
        "form",
        {
          id: "security-totp-disable-form",
          className: "inline-form",
          onsubmit: async function (event) {
            event.preventDefault();
            setError("");
            var password = disablePw.value;
            var code = disableCode.value.trim();
            disablePw.value = "";
            disableCode.value = "";
            if (!password || !code) {
              setError("停用 TOTP 需输入当前口令与验证码/恢复码");
              return;
            }
            try {
              await apiJson("POST", "/api/auth/totp/disable", { password: password, code: code });
              session.totpEnabled = false;
              setStatus("TOTP 已停用。", "ok");
              renderSecurityPanel();
            } catch (error) {
              setError(humanize(error));
              setStatus("");
            }
          },
        },
        h("label", { for: "security-totp-disable-password", text: "当前口令" }),
        disablePw,
        h("label", { for: "security-totp-disable-code", text: "当前 TOTP 验证码或恢复码" }),
        disableCode,
        h(
          "div",
          { className: "actions" },
          h("button", { type: "submit", id: "security-totp-disable-submit", text: "停用 TOTP" })
        )
      );
      elements.securityPanel.appendChild(disableForm);
    }

    elements.securityPanel.appendChild(h("h3", { text: "隐私与数据导出" }));
    elements.securityPanel.appendChild(
      h("p", {
        className: "hint",
        text:
          "导出当前账号的可下载归档（ZIP，内含 JSON）：账号资料、工作区成员关系、本人创建的内容与媒体元数据、本人账号操作记录。归档不包含口令哈希、会话令牌、TOTP 密钥/恢复码、设备密钥/凭据、工作区端到端密文或其他账号的个人数据；导出操作会写入审计。",
      })
    );
    var privacyButton = h("button", {
      id: "privacy-export-button",
      type: "button",
      text: "导出我的数据（ZIP）",
      onclick: async function () {
        try {
          await exportPrivacyDataFlow(privacyButton);
        } catch (error) {
          setError(humanize(error));
          setStatus("");
        }
      },
    });
    elements.securityPanel.appendChild(
      h("div", { className: "actions" }, privacyButton)
    );
  }

  // ---------------- 启动 ----------------

  async function boot() {
    renderShell();
    appRoot.dataset.ready = "true";
    appRoot.setAttribute("aria-busy", "true");
    try {
      var me = await fetch("/api/auth/me", { credentials: "same-origin" }).then(function (r) {
        return r.json();
      });
      if (!me || !me.authenticated) {
        location.replace(IS_ACCOUNT_VIEW ? "/login?next=%2Faccount" : "/login?next=%2Fworkspace");
        return;
      }
      session.accountId = me.user && me.user.id;
      session.username = (me.user && me.user.username) || "";
      session.publicHandle = (me.user && (me.user.publicHandle || me.user.username)) || "";
      session.csrfToken = me.csrfToken || null;
      session.installProfile = me.installProfile || "team";
      session.defaultWorkspaceId = me.defaultWorkspaceId || null;
      session.agentWorkbenchInstalled = Boolean(me.agentWorkbenchInstalled);
      session.instanceAdmin = Boolean(me.user && me.user.instanceAdmin);
      session.passwordChangeRequired = Boolean(me.passwordChangeRequired);
      session.totpEnabled = Boolean(me.totpEnabled);
      local.restricted = session.passwordChangeRequired ? "password" : null;
      if (IS_ACCOUNT_VIEW) {
        // 账户设置视图不加载 WASM/本地保险柜状态、不请求工作区接口；
        // 受限会话（需先改密）可打开本页，但其他接口仍由服务端 403 拦截。
        if (local.restricted !== "password") {
          await loadAccountProfile();
          await loadDomainRequests();
        }
        setStatus("已登录：" + session.username + "。", "info");
        render();
        if (local.restricted === "password") {
          setStatus("请先按新口令策略修改口令。", "info");
          if (elements.securityPanel && elements.securityPanel.scrollIntoView) {
            try {
              elements.securityPanel.scrollIntoView({ block: "start" });
            } catch (_) {}
          }
        }
        appRoot.setAttribute("aria-busy", "false");
        return;
      }
      if (session.passwordChangeRequired) {
        location.replace("/account?onboarding=password");
        return;
      }
      try {
        lockChannel = new BroadcastChannel(LOCK_CHANNEL);
        lockChannel.onmessage = function (event) {
          if (event.data && event.data.type === "lock" && local.unlocked) {
            applyLocalLock("另一标签页已锁定，当前页面已同步锁定。");
          }
        };
      } catch (_) {
        lockChannel = null;
      }
      ["pointerdown", "keydown", "touchstart"].forEach(function (name) {
        document.addEventListener(
          name,
          function () {
            resetIdleTimer();
          },
          { passive: true }
        );
      });

      try {
        wasm = await loadWasm();
      } catch (error) {
        wasm = {
          call: function () {
            throw new AppError(
              "workspace.unsupported",
              "Web 工作台 WASM 资产未部署，保险柜模块暂不可用"
            );
          },
        };
      }
      var sealed = await idbGet("keystore", session.accountId);
      var state = await idbGet("state", session.accountId);
      if (sealed) local.sealedKeystore = sealed;
      if (validClientState(state)) {
        local.state = state;
      } else if (state) {
        local.state = null;
      }
      try {
        await loadAccountRootInfo();
      } catch (_) {
        local.accountRoot = null;
      }
      if (hasExistingVaultState()) local.vaultEnabled = true;
      setStatus("已登录：" + session.username + "。", "info");
      render();
      await refreshWorkspaces();
      await loadAgentWorkbench();
      appRoot.setAttribute("aria-busy", "false");
    } catch (error) {
      setError(humanize(error));
      setStatus("");
      render();
      appRoot.setAttribute("aria-busy", "false");
    }
  }

  boot();
})();
