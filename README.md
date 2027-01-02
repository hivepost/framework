# HivePost

**An open-source kernel, shell, and theme/plugin/app runtime — runs on servers
and agents, and links separate deployments into one larger hive.**

*A hive of independent agents, not another silo.*

---

## Documentation

- **[docs/README.md](docs/README.md)** — documentation index by audience
- [Deployment & operations](docs/deployment.md) — process setup, reverse proxy/HTTPS, scheduled tasks, backup/restore, upgrades/rollback, monitoring, security checklist
- [Configuration reference](docs/configuration.md) — site directory, `config/hivepost.json`, CLI flags, every `HIVEPOST_*` environment variable, `data/` runtime files, schema and logs
- [Extension guide](docs/extensions.md) — theme / plugin / app manifests, actions & permissions, public pages, events, custom blocks, signing & publisher trust, lifecycle
- [HTTP API & routes](docs/api.md) — session/CSRF conventions, error codes, page routes and API groups (console, member agent, studio, integrations, MCP, metrics)
- [Architecture baseline](docs/architecture-baseline.md) — reference models, data planes, contracts, upgrade system, completion criteria, code map
- [Development journal](docs/journal.md) — slice-by-slice progress log

## What it is

**HivePost** is Nesee's open-source product for building agent and server
software. It provides four pieces that work together:

- **Kernel** — a small, stable core: event log, manifests, layouts, plugin host,
  vault, backup/sync primitives, capability/action gate, publisher registry.
- **Shell** — the desktop shell, workbench, and host shell, also open source:
  download, run, and modify it. Themes, plugins, and apps plug into the shell.
- **Themes / plugins / apps** — presentation and capability are added as
  packages instead of being baked into the core.
- **Server platform foundation** — accounts, multi-workspace support, app
  packages, quotas, multi-tenancy, and instance backup/restore belong to
  HivePost, not to any single product built on it.

A product built on HivePost keeps its own domain logic, themes, scenes, and
plugins; the shell and platform foundation stay shared and open.

## Runs everywhere, connects into one hive

| Form | What it is | Status |
| --- | --- | --- |
| **Desktop** | Kernel + shell + themes/plugins/apps running on a desktop. | Kernel, generic shell assets, and host HTTP API ready; desktop shell is being lifted into this repo |
| **Server** | Kernel + shell + platform foundation serving multiple workspaces and clients. | Kernel, generic shell, and server host (`packages/server`, incl. site-directory install wizard) ready; products extend it through `ServerProduct` |
| **Interconnect** | Separate deployments connect their data and work, forming a larger hive. | Roadmap |

## How it works

- **Small core** — runtime, plugin host, scheduling, state, sync, and publishing
  live in one kernel that stays out of the way.
- **Shell and themes** — the shell owns the app frame; themes own layout, skin,
  and adjustable settings; plugins add capability.
- **Minimal envelope for interconnect** — desktop↔server, agent↔server,
  agent↔agent, and server↔server links borrow the layered ideas of MCP, A2A,
  and AP2-style authorization, while the kernel only carries a minimal envelope
  and business semantics stay in applications/plugins.
- **Connected by design** — separate HivePost deployments can address each
  other, exchange data and work, and remain independent while doing so.

## Status

HivePost is in **early development**. The repository currently contains the
kernel, workspace packages, the generic host/shell (`packages/host`: site
layout/config, app manifest catalog, theme assembly, host HTTP API, generic
product shell assets), and the generic server host with its PostgreSQL platform
foundation (`packages/server`). Products built on HivePost extend it through
registration hooks (`ServerProduct`, capability resolvers, app manifests,
themes). Interfaces, layout, and module boundaries may still change.

## Packages

- `packages/core` — kernel: event log, manifests, plugin host, vault, backup/sync primitives, action gate, publisher registry.
- `packages/workspace-core` — workspace encryption/device/object primitives.
- `packages/workspace-wasm` — WASM build of workspace primitives for browser clients.
- `packages/host` — generic host/shell: site layout & config, app manifest catalog, theme assembly, HTTP host API, generic product shell assets (`workbench/`).
- `packages/server` — generic server host: PostgreSQL platform foundation (migrations, auth/session, workspaces, app platform), backup & restore, site-directory install wizard (`--site-dir`, WordPress-style `config/hivepost.json` + `data/` + `themes/` + `plugins/` + `apps/`), public site front end at `/` (theme-rendered home with latest published content; `/c/*` and `/p/*` public pages), public personal spaces at `/space/{handle}` (public handle defaults to the login username, customizable with reserved-word/case-insensitive uniqueness and 302 redirects for old handles; public display name, bio and avatar; `GET/POST /api/account/profile` for any signed-in account, own data only), account settings at `/account` (account & security: password change, TOTP 2FA, privacy export; any signed-in account, own data only), member studio at `/studio` (authoring page + `/api/studio/*` for any signed-in account: list/create/edit/publish/archive/delete own content only, structured body block editor with server preview/validate, featured image & thumbnail media picker with image upload), workspace app at `/workspace` (workspaces, onboarding and vault, plus the member Agent workbench view with own-conversation chat/streaming/tool approvals/context retrieval through `/api/agent/*`; account security panel split out to `/account`), and a single login at `/login` (role-based landing: instance admins → `/console`, members → their `/space/{handle}`; `next` whitelist `/workspace`, `/console`, `/account`, `/studio`; forced password change → `/account?onboarding=password`), admin-only site console (`/console` for instance admins: overview, content, themes, plugins/apps with read-only and confirmed write bridges such as `users.manage`, plugin source/signature badges, permission grant/deny/revoke controls and confirmed uninstall, settings incl. usage mode/install profile preview cards, SMTP mail settings with test send, maintenance mode, scheduled backup plan (deploy snippets for systemd timer/cron/schtasks) with status/create/download, restore wizard (import/verify/plan) and optional 2FA (TOTP binding with local QR code; logins ask for a 6-digit code once enabled), audit log viewer (instance + current-workspace management operations with action-prefix filter and id pagination), site health page (database, data directory, SMTP/notification, scheduled backup and maintenance checks with overall status), tasks page (built-in host task registry with due state, last runs, external timer command and recent event-bus records), command palette, light/dark semantic design tokens (colors, spacing, radii, typography, elevation and z-index), shared skeleton loading states across data views (overview, content, media, backups, settings, etc.) with error/retry switching, searchable settings (category/item filter with bilingual keywords and an empty state), and batch operations on content, media and backups (current-list selection and select-all, confirm dialogs with pre-restore double confirmation, sequential execution with partial-failure summary); theme preview renders any candidate theme's `publicLayout` with its saved settings without switching the active theme (`GET /api/themes/{id}/preview`, no-store, noindex, strict CSP), and the Appearance page shows server-generated script-free SVG thumbnails (`GET /api/themes/{id}/screenshot`) plus a Preview entry), `hivepost-server` and `hivepost-server-ops` binaries; `site-template/` holds the packaged sample config/theme/app and README.
- `xtask` — repository tooling: validates the site template and builds the deterministic server zip distribution (`cargo run -p xtask -- package-server`).

## Quick start (site directory, WordPress-style)

```bash
cargo build -p hivepost-server --bins
./target/debug/hivepost-server --site-dir /srv/hivepost --port 4318
```

Open `http://127.0.0.1:4318/`: an uninstalled site serves the install wizard (test PostgreSQL
connection → run migrations → create the first admin and default workspace → write
`config/hivepost.json`), then switches to the installed platform in the same process. Everything
the site owns lives under the site directory:

```text
<site>/
  config/hivepost.json    # generated by the wizard (databaseUrl, listen, siteName); never touched by upgrades
  data/  themes/  plugins/  apps/  backups/  logs/
```

Upgrades replace the program/assets only; `config/` and `data/` stay as they are. A site without
`config/hivepost.json` is uninstalled; a corrupt config fails closed at startup.

### Zip distribution & overwrite upgrade

```bash
cargo run -p xtask -- package-server --profile release
# -> release/server/hivepost-server-<version>-<target>.zip (+ .sha256)
```

The zip is a ready-to-run site directory: `hivepost-server` / `hivepost-server-ops`, `VERSION`,
`README.txt`, built-in official `plugins/`, sample `config/hivepost.example.json`, sample theme
`themes/hivepost-sample/`, sample app `apps/hivepost-sample/`, plus empty `data/`, `backups/`,
`logs/`. Front-end assets and the default theme are compiled into the binaries.

Run `hivepost-server` inside the extracted directory with no arguments: when the executable's
directory contains `config/` and `plugins/`, it becomes the site root automatically. To upgrade:
stop the server, extract the new zip over the same directory (it overwrites the programs,
`VERSION`, `README.txt`, `config/hivepost.example.json`, built-in `plugins/` and the sample
theme/app), then start it again. `config/hivepost.json`, `data/`, `backups/`, `logs/` and
user-added themes/plugins/apps are not in the zip and stay untouched. Startup migrates
automatically: site state (`data/site-state.json` via `hivepost_host::site_upgrade`, versioned
site migrations, fail-closed on downgrade `site.version-ahead` / ahead data `site.state-ahead`),
database schema (pending platform migrations run while connecting, checksummed and locked) and
kernel state (`align_state`). The site name (written to `config/hivepost.json` by the install wizard,
overridable in console settings) is shown on the login page, workspace home, instance admin page and
console titles; enabling maintenance mode adds a notice to the login page and returns 503 to
non-instance-admins.

- Update checks (upgrade system stage 4A): Console → System → Updates (instance admins only)
  shows the current version, site data schema, target platform, update channel (`stable` /
  `security`), signing trust-root status and official feed status, plus the latest check result
  stored in `data/ops/update-state.json` (mode 0600, atomic write). `POST
  /api/console/updates/check` verifies a signed `update-manifest` v1 (channel, version,
  `minFromVersion`, `schemaRange`, target platforms, package SHA-256/size, release notes,
  `publishedAt`, Ed25519 `signature` over the JCS-canonicalized manifest without `signature`)
  before anything else — the manifest comes either from a pasted offline manifest or is fetched
  from `HIVEPOST_UPDATE_FEED_URL` with `HIVEPOST_UPDATE_PUBLIC_KEY` (SPKI base64url, comma
  separated) as the trusted official update key. Bad or missing signatures fail closed
  (`update.signature`); downgrades (`update.downgrade`), too-low source versions
  (`update.source-too-old`), out-of-range site schemas (`update.schema-range`), ahead site state
  (`update.state-ahead`), channel/platform mismatches and incompatible installed extensions
  (plugin `hostVersion`, platform app `platformVersion`) block or reject the update (`blocked`
  status with a blocker list). Each check is audited as `system.update.check` (metadata only,
  never the release-notes body or key material); a newly available version publishes
  `system.upgrade.available` once per version. This stage discovers and validates updates;
  download, staging, install and restart switching are covered by stages 4C–4G below.

- Host rollback points (upgrade system stage 4B): Console → System → Updates also manages host-local
  rollback points (instance admins only, CSRF protected) stored under
  `data/ops/rollback-points/<pointId>/` (mode 0600, atomic writes, at most 5 kept, oldest pruned):
  each point combines a logical database snapshot (`database.bin`, the platform tables plus app
  data closure of the backup engine) and a program/site file snapshot (`files.bin`: `VERSION`,
  `config/`, `themes/`, `plugins/`, `apps/`, `data/` host state; `backups/`, `logs/`, `updates/`,
  `data/ops/rollback-points/` and the host key excluded), plus a MAC-signed `manifest.json`.
  Everything is encrypted with AES-256-GCM (gzip first) and authenticated with HMAC-SHA256 using
  keys derived via HKDF from the host-local temporary key `data/ops/rollback-key` (32 random bytes
  in hex, mode 0600, generated on first use; only the host process holds it, APIs/audits/state
  never echo it, and it is not part of user backup zips). Endpoints:
  `GET/POST /api/console/updates/rollback-points`, `GET/DELETE .../{id}`,
  `POST .../{id}/verify` (decrypts, checks manifest MAC, blob digests, snapshot structure and
  file paths; tampering returns `rollback.corrupt`, a missing host key returns `rollback.key`),
  and `POST .../{id}/restore`. Restore verifies the whole point first, enables maintenance mode
  and restores the previous maintenance state afterwards, replaces site files (files absent
  from the snapshot are removed; excluded directories stay untouched) and restores the database
  in a single transaction (existing platform/app schemas are dropped and rebuilt from the
  snapshot inside that transaction, so failures roll back completely); if either phase fails the
  pre-restore site files are put back and the request returns `rollback.restore`. Restarting the
  server after a restore is recommended. All operations are audited as `system.upgrade.rollback`
  (`detail.op = create|verify|restore|delete`, metadata only). The update check view embeds a
  `rollback` summary (capability, host key readiness, count, latest point); the upgrade engine
  uses it to create automatic pre-upgrade rollback points (see 4C-1).

- Upgrade preparation with automatic rollback point (upgrade system stage 4C-1):
  `POST /api/console/updates/upgrade/prepare` re-runs the full 4A manifest
  verification/compatibility gates (signature, channel/platform, downgrade,
  `minFromVersion`, site schema range/ahead, installed extension compatibility), then
  atomically claims the upgrade lock/transaction file `data/ops/upgrade-transaction.json`
  (`create_new`, mode 0600; schema 1 with token, stage, versions, package hash, key
  fingerprint, previous maintenance state), switches the site into maintenance mode
  (`站点正在升级，请稍候。`) and automatically creates a rollback point with
  `trigger: "upgrade"` before anything is downloaded or applied. Existing in-progress
  transactions return `409 upgrade.in-progress`; blocked extensions return
  `409 update.incompatible` with the blocker list; up-to-date manifests return
  `409 upgrade.not-available`; failed rollback point creation or maintenance switching
  rolls the preparation back completely (transaction removed, maintenance restored).
  Audits record `system.upgrade.start` (success/failure with stage and metadata) plus
  `system.upgrade.rollback` (`op: create`, `trigger: upgrade`). `POST
  /api/console/updates/upgrade/abort` restores the pre-preparation maintenance state
  (enabled flag and custom message), clears the transaction file and keeps the created
  upgrade rollback point; audits `system.upgrade.fail` (`reason: aborted`, or
  `no-active-upgrade` / `upgrade.none` when nothing is prepared). `GET
  /api/console/updates` embeds `upgrade: { inProgress, transaction }` (token never
  exposed). Console → System → Updates shows an "Upgrade preparation" card with the
  target version, rollback point id and a cancel button, and an available update offers
  "Start upgrade preparation (auto rollback point)". Download, staging, apply, restart
  switching and health checks are covered by stages 4C-2/4C-3/4D below.

- Update package staging (upgrade system stage 4C-2):
  `POST /api/console/updates/upgrade/stage` downloads the package from `package.url`
  recorded in the upgrade transaction, and `POST /api/console/updates/upgrade/stage/upload`
  accepts an offline package (`Content-Type: application/zip`; together with backup upload
  these are the only two allowed zip exceptions). Both require the transaction to be at
  `rollback-point-ready` and strictly verify the package size (`409 upgrade.package-size`),
  SHA-256 (`409 upgrade.package-hash`, must match the signed manifest) and ZIP structure
  (`409 upgrade.package`: rejects path traversal / absolute paths / duplicate entries /
  unsupported compression methods / ZIP64 / zip bombs / missing `VERSION` or
  `hivepost-server` binary, and forbids `config/hivepost.json` and `data/`, `backups/`,
  `logs/` contents). On success the package is written atomically to
  `updates/staging/<version>/package.zip` and the transaction advances to
  `package-staged` (recording source `feed`/`offline`, bytes, digest, entry count,
  uncompressed size and staged time). Failures keep the transaction retryable; an existing
  staged package returns `409 upgrade.state`; a manifest without a package URL returns
  `409 upgrade.source`; upstream errors return `502 upgrade.fetch`. Cancelling the upgrade
  preparation also removes `updates/staging/<version>` while keeping the upgrade rollback
  point. Audits record `system.upgrade.start` with `stage: package-staged` on success and
  `stage: staging` with the failure code (metadata only). Console → System → Updates adds
  "Download and stage package", an offline package file picker and staged package details;
  unpacking, replacement, restart switching and health checks are implemented in 4C-3/4D below.

- Update unpack, apply and auto-rollback (upgrade system stage 4C-3):
  `POST /api/console/updates/upgrade/unpack` extracts the staged package (stored and
  deflate entries, decompressed size and CRC-32 verified) into
  `updates/unpacked/<version>/`, re-checks the staged file SHA-256 against the
  transaction, and validates package assets (`VERSION` must contain the target version,
  built-in `plugins/*/plugin.json` manifests parse, sample config and theme JSON parse,
  no `updates/`, `data/`, `backups/`, `logs/` or `config/hivepost.json` entries). `POST
  /api/console/updates/upgrade/apply` copies unpacked files over the site (protected
  paths `config/hivepost.json`, `data/`, `backups/`, `logs/`, `updates/` are skipped;
  binaries are swapped with a rename fallback so a running executable can be replaced),
  then runs post-apply health checks (site config/state load, installed plugin manifests
  and theme JSON parse, host site health has no error). On success the transaction moves
  to `applied` (restart pending), maintenance returns to its pre-upgrade state, staging
  and unpacked directories are removed, and `system.upgrade.success` is audited. On any
  failure the host automatically restores the upgrade rollback point
  (`rollback_points::restore_point_for_upgrade`), clears the transaction, audits
  `system.upgrade.fail` (`reason: apply-failed`) plus `system.upgrade.rollback`
  (`op: restore`, `auto: true`), and returns `upgrade.apply-failed`. An `applied`
  transaction rejects abort (`409 upgrade.state`) and is finalized automatically when the
  next upgrade preparation starts. Console → System → Updates adds "Unpack and verify",
  "Apply to site" and an applied/restart-pending notice. Release switching and restart
  are implemented in 4D below.

- Release directory and switch protocol (upgrade system stage 4D-1):
  `packages/server/src/platform/deployment.rs` detects the deployment form
  (`site` / `systemd` / `container`; `HIVEPOST_DEPLOYMENT` overrides auto-detection,
  container markers and systemd `INVOCATION_ID` / `JOURNAL_STREAM` are detected
  automatically), installs verified packages into release directories
  `releases/<version>/` (atomic temp-dir swap, protected user paths skipped, Unix
  executable bits restored for `hivepost-server*`), and switches `current`
  (relative symlink on Unix via atomic rename, directory junction on Windows).
  `POST /api/console/updates/upgrade/apply` also installs `releases/<to_version>/`
  before the transaction moves to `applied` (recorded as
  `upgrade.transaction.release` and removed again on automatic rollback). `POST
  /api/console/updates/upgrade/switch` requires an `applied` transaction, atomically
  points `current` at `releases/<to_version>/`, advances the transaction to
  `switched`, prunes releases beyond five (never the current one) and audits
  `system.upgrade.success` (`stage: switched`). Container and systemd deployments
  are never modified in place: `apply` and `switch` return `409
  upgrade.manual-deploy` with rebuild/redeploy guidance (rebuild the image, or
  deploy to `releases/<version>/` and run `systemctl restart`), and `GET
  /api/console/updates` exposes `deployment: { form, inPlaceUpgrade, restartMode,
  currentRelease, releases, guidance }`. Rollback-point file snapshots exclude
  `releases/` and `current`; restoring a point re-aligns `current` with the
  restored `VERSION`. Console → System → Updates adds a deployment card and a
  "Switch to new release" action.

- Cross-platform restart protocol (upgrade system stage 4D-2): `POST
  /api/console/updates/upgrade/switch` now also restarts the service. On Unix the
  handler atomically swaps the `current` symlink, spawns the new release binary
  with the original arguments plus `--site-dir` and `HIVEPOST_RESTART_GRACE_MS`
  (the new process retries binding the listen address while the old one exits),
  records `restart: { mode: "self", launchedPid, ... }` and gracefully shuts the
  old process down after the response (forced exit after 1.5s as a fallback). On
  Windows it writes `data/ops/upgrade-restart-plan.json` (0600), holds an
  exclusive lock on `data/ops/upgrade-restart.lock`, spawns the detached updater
  helper (`hivepost-server __hivepost-upgrade-helper --plan <file>`), and exits;
  the helper waits for the lock (old process exit), swaps the `current` junction
  to `releases/<version>/`, launches the new binary with `logs/upgrade-restart.log`
  and writes `data/ops/upgrade-restart-result.json` (on failure it reverts the
  transaction from `switched` to `applied`). When the new process boots,
  `finalize_restart_on_boot` sees a `switched` transaction whose `current`
  release matches, clears the transaction, prunes old releases, marks the result
  finalized and audits `system.upgrade.success` (`stage: restarted`, system
  actor); `upgrade.lastRestart` exposes the result. Console → System → Updates
  shows restart progress/result and refreshes automatically after the restart.
  Integration tests `tests/upgrade_restart.rs` cover helper lock-wait/switch/
  launch/failure-revert and a full switch → restart → finalize round trip.

- Extension update pipeline (upgrade system stage 4E):
  `packages/host/src/extension_update_manifest.rs` defines the signed
  `extension-update-manifest` v1 (`channel`, `publishedAt`, `extensions[]` with
  `kind` plugin/theme/app, `id`, `version`, optional `minFromVersion` /
  `requiresHost`, `package { sha256, sizeBytes, url? }`, `releaseNotes`;
  Ed25519 signature verified against the official `HIVEPOST_UPDATE_PUBLIC_KEY`
  keys; fail-closed). `packages/server/src/platform/extension_updates.rs` and
  the console routes `GET /api/console/updates/extensions`, `POST
  /api/console/updates/extensions/check`, `.../stage`, `.../upload?kind=&id=&version=`
  and `.../apply` drive the pipeline (instance admins + CSRF only):

  * Check verifies the manifest (inline offline manifest or
    `HIVEPOST_EXTENSION_FEED_URL`), compares installed plugins (kernel state),
    themes (theme view) and apps (`server_apps`) against entries with
    `requiresHost`, `minFromVersion` and downgrade gates, stores
    `data/ops/extension-update-state.json` (0600, atomic) and audits
    `extension.update.check`; `GET /api/console/updates` embeds an
    `extensionUpdates` summary.
  * Stage downloads from `package.url` or accepts an offline zip through the
    `application/zip` upload exception, validates size and SHA-256 against the
    verified manifest, extracts strictly (stored/deflate only, CRC-32, path and
    size limits, no reserved directories, no duplicate entries) and validates
    per kind (plugin manifest + publisher signature via the publisher registry,
    theme `theme.json`, signed app package), then atomically stages into
    `updates/extensions/<kind>/<id>/<version>/` and audits
    `extension.update.start` / failure `extension.update.fail`.
  * Apply accepts one item or a batch of up to 16 (batch continues on per-item
    failures and returns per-item results). Plugins run through kernel
    `stage_update_from_path` + `confirm_update`; new permissions or trust
    resets require `confirmPermissions: true`, otherwise the API returns
    `409 extension.permissions-unconfirmed` with `permissionsAdded` /
    `trustReset`; plugin data (`keeps`) is preserved and the plugin is left
    disabled for explicit re-enable. Themes are swapped atomically with
    backup/rollback validation and keep `data/themes/state.json`. Apps reuse the
    signed app upgrade path (`apply_package_from_dir`); destructive migrations
    return `extension.destructive-confirm` and remain CLI-driven with a
    pre-upgrade backup. Success cleans staging state and audits
    `extension.update.success`, failures audit `extension.update.fail`.
  * Console → System → Updates adds an "Extension updates" card with feed
    status, offline manifest checking, per-item stage/upload/apply actions,
    permission confirmation prompts and batch apply for staged items.

- Update notifications and in-system notices (upgrade system stage 4F-1):
  upgrade and extension update lifecycles publish host events through the event
  bus: applying an update publishes `system.upgrade.succeeded`, apply failures
  publish `system.upgrade.failed`, a successful auto-rollback also publishes
  `system.upgrade.rollback`, and extension apply publishes per-item
  `extension.update.succeeded` / `extension.update.failed` (both added to the
  `HOST_EVENT_KINDS` whitelist so plugins can subscribe read-only). The existing
  subscriber delivers SMTP email for every event (`skipped` when SMTP or the
  notification address is unset). `packages/server/src/platform/notices.rs`
  stores in-system notices in `data/ops/system-notices.json` (schema 1, mode
  0600, atomic, up to 50 records); the event bus appends redacted notices for
  the update events (versions, stage, extension id, error code — never tokens
  or bodies). `GET /api/console/updates` now embeds `notifications` (recent
  update email deliveries) and `notices` (unread count + recent notices), and
  `GET /api/console/agent` embeds `notices`. Protected routes `POST
  /api/console/notices/{notice_id}/read` and `POST /api/console/notices/read-all`
  (instance admins + CSRF only; unknown ids return `404 notice.not-found`;
  audited as `system.notice.read`). Console → System → Updates adds an "Update
  notifications" card (notices with mark-read actions plus recent email
  deliveries), and the Agent page adds a "System notices" card.

- Maintenance window and automatic security update switch (upgrade system
  stage 4F-2): `updates` in `console/settings.json` is extended to
  `{ channel, autoSecurityEnabled, maintenanceWindow }`. Automatic security
  updates are off by default and can only be explicitly enabled by an instance
  admin through the new protected route `POST /api/console/updates/settings`
  (instance admins + CSRF). `maintenanceWindow` is a weekly UTC schedule
  (`enabled`, `weekdays` 1=Mon…7=Sun, `startMinute` 0–1439, `durationMinutes`
  15–720, may cross midnight) and is disabled by default (when disabled,
  automatic security updates are not time-restricted; when enabled they only
  run inside the window). Invalid channels return `400 update.channel` and
  invalid windows return `400 update.window`; saving persists to
  `console/settings.json` (0600) and audits `system.update.settings`. Channel
  switches keep the automatic switch and window settings; legacy or corrupt
  values normalize safely to stable/off/default. `GET /api/console/updates` now
  exposes `settings` and `window: { enabled, allowedNow, inWindow, timezone:
  "UTC", nextStartAtMs, windowEndsAtMs }`, and `autoUpdate` becomes `{
  supported: true, enabled, channel: "security", onlySecurity: true,
  windowEnabled, windowAllowsNow }`. Console → System → Updates adds an
  "Automatic security updates & maintenance window" card (explicit-enable
  confirmation dialog, switch, UTC weekday/start/duration form, live window
  state and next window). The execution task is implemented in stage 4F-3 below.

- Automatic security update task (upgrade system stage 4F-3): built-in host
  task `update.auto` (checked hourly, enabled only when
  `updates.autoSecurityEnabled = true`; off by default and only instance
  admins can explicitly enable it). When the maintenance window is enabled the
  task only runs inside the window (`task-run` skips with
  `skippedReason: outside-maintenance-window`; explicit `--task update.auto`
  is gated the same way). `updates::run_auto_security_in_ops` builds a minimal
  platform state in the ops process, fetches only from the official feed
  `HIVEPOST_UPDATE_FEED_URL`, and forces the `security` channel (a `stable`
  manifest is skipped with no side effects). It runs the full 4A preflight
  (signature/platform/downgrade/minimum source version/site schema/extension
  compatibility; blocked updates fail with `update.incompatible`), then reuses
  upgrade preparation (upgrade-lock transaction with `trigger: "auto"`,
  maintenance mode, automatic `trigger: upgrade` rollback point), staging
  from the official feed, unpack validation and apply (release directory
  installation, health check and automatic rollback on failure). Audits are
  written as the `system` actor (`system.update.check`, `system.upgrade.start`,
  `system.upgrade.rollback`, `system.upgrade.success/fail` with `auto: true`
  and fixed request id `auto-security-update`); a successful apply publishes
  `system.upgrade.succeeded` and writes an in-system notice.
  `data/ops/update-state.json` records `autoLastAttempt` (failed versions are
  retried after a 6-hour cooldown). The transaction stops at `applied` (files
  and `releases/<version>/` installed and verified); stage 4G-1 below adds the
  automatic switch-request hand-off that drives release switch/restart from the
  running server. The Updates page shows the latest automatic attempt and an
  automatic-update badge on the transaction; `GET /api/console/tasks` lists
  `update.auto`.
  Integration test `tests/upgrade_auto.rs` covers default-off, security-only
  enforcement, bad-signature rejection, outside-window skipping, the full
  in-window automatic apply to `applied` (rollback point, system audits,
  events, notices) and skipping when a transaction already exists.

- Automatic security update hand-off to switched (upgrade system stage 4G-1):
  after `update.auto` applies successfully (transaction `applied`,
  `trigger: auto`, `channel: security`, site deployment), the ops process
  atomically writes `data/ops/upgrade-switch-request.json` (schema 1, mode
  0600: transaction token, target version, `requestedAtMs`, source `auto`).
  The server mounts a lightweight watcher after platform routes are built
  (`HIVEPOST_SWITCH_REQUEST_POLL_MS`, default 2000ms; `0` disables it, which
  tests use). A request is consumed only when it matches the current
  transaction (stage `applied`, `trigger: auto`, `security` channel, equal
  token/toVersion, site deployment, within a 24-hour TTL); the watcher deletes
  the request before switching and calls the same implementation as
  `POST /api/console/updates/upgrade/switch` with a system session
  (`actorType: system`, `auto: true`, request id `auto-switch-request`):
  Unix self-restart or Windows updater helper, followed by the new process's
  `finalize_restart_on_boot` finishing at `restarted`. Invalid, expired,
  non-site-deployment and stale/mismatched requests are deleted and audited as
  `system.upgrade.switch-request` (failure) without retry; switch failures
  keep `applied` and leave the switch failure audit. Apply-failure rollback,
  abort, new preparation, manual switch, boot finalization and rollback-point
  restore remove or invalidate old requests. `GET /api/console/updates`
  exposes `upgrade.switchRequest` (without the token) and the Updates page
  shows the pending switch/restart state. Integration test
  `tests/upgrade_switch_request.rs` covers invalid/expired/mismatch drops with
  audit and the full request → switch/restart → system finalize chain;
  `tests/upgrade_auto.rs` asserts the request file (schema/0600/token/fields)
  and that disabled, non-security and bad-signature paths never create one.

- Update navigation badge and pending-switch banner (upgrade system stage 4G-2):
  `GET /api/console/updates/badge` (instance admins only; members get 403) and
  `updateBadge` embedded in `GET /api/console/overview` expose lightweight
  state and counts: available update (+version), blocked update (+blocker
  count), pending switch (`applied`), pending restart (`switched`), pending
  switch request, upgrade transaction stage/version/trigger, unread update
  notices, attention count and tone — never tokens, keys or paths. The console
  sidebar "System → Updates" entry shows a red/warn numeric badge; every
  console page shows a prominent banner when a release is pending switch or
  restart with a "Go to Updates" action; the badge refreshes on console boot,
  when entering Updates, after update/rollback/extension actions, after
  marking notices read and after a restart. The Updates page also schedules a
  refresh when an automatic switch request is pending.

- Rollback restore hardening and local-time maintenance window (upgrade system
  stage 4G-3): rollback point restore now clears the current upgrade
  transaction and pending switch request (switch requests are excluded from
  rollback snapshots), returns a post-restore health summary
  (`restored.health`: overall status, per-check status/summary for site
  config/state/plugins/themes plus the sanitized site health checks, failed
  check ids, `restartRecommended`), and reports
  `upgradeCleared: { transactionRemoved, switchRequestRemoved }`. The restore
  audit `system.upgrade.rollback` records `healthStatus`,
  `healthFailedChecks`, `healthCheckCount`, `upgradeTransactionRemoved`,
  `switchRequestRemoved` and `restartRecommended` without sensitive values.
  The console restore confirmation explains database/site-file restore,
  `current` release realignment, transaction/request cleanup and the restart
  recommendation; the Rollback points card marks the point linked to the
  current upgrade transaction, offers a one-click restore action for upgrade
  points, and renders the restore result with health checks and next steps.
  The maintenance window is still stored and evaluated in UTC (API
  unchanged), but the console shows configured weekdays/start/duration and
  the active/next window in the browser local timezone with UTC equivalents;
  the settings form edits in local time and converts back to a UTC weekly
  schedule on save (handling day rollover; conversion uses the current
  browser UTC offset while the stored UTC plan stays authoritative). Chinese
  and English copy is updated; unit tests cover UTC window state/next bounds
  and invalid windows, and integration tests cover restore health/audit/cleanup.

- UI language: `/assets/i18n.*.js` (served as `/i18n.js` on the install wizard) provides a
  shared Chinese/English layer. The chosen language is stored in `localStorage` (`hivepost.lang`)
  and can be toggled from the console top bar, login page, install wizard and workspace status
  bar; static labels, form placeholders, titles and aria labels are translated.
  The dictionary also covers console/workspace long-tail copy and supports `{name}` templates
  (e.g. `Every {n} hours`, `Latest {shown} of {total}`) for composed sentences such as counts,
  status badges, error messages and confirm dialogs; native `confirm`/`alert` prompts are
  localized as well. Untranslated fallback text is kept in Chinese. Content localization stays
  a plugin concern.

- Tools and MCP: Console → Tools lists plugin-declared capabilities (`actions[]` in plugin
  manifests) with side effects, required permissions and availability, plus built-in read-only
  host tools (`host__system-health`, `host__audit-query`, `host__backup-status`,
  `host__users-list`, `host__context-search`) that reuse existing host services. Every call — a console dry run or an
  MCP `tools/call` — is registered as pending first and only runs after explicit approval in
  the console; denied or expired calls drop their input payload. Setting
  `HIVEPOST_MCP_TOKEN` enables the MCP-compatible endpoint `POST /mcp` (Bearer auth;
  `initialize`, `tools/list`, `tools/call`, `resources/*`). Only available actions are exposed as
  `<pluginId>__<actionId>`; `tools/call` waits for console approval (header
  `x-hivepost-wait-ms`, default 30s, max 300s) and returns `pending_confirmation` if undecided.
  Platform audit records `capability.request/approve/deny/execute` metadata only — never input
  or output bodies.
- Agent site context retrieval: instance admins opt in per source in Console → Workspace →
  Agent (`content` published entries, `media` metadata, `notices` system notices; disabled by
  default). `POST /api/console/agent/context` validates and persists the source list and length
  cap (500–8000 chars, default 4000) in `data/ops/agent.json` and audits
  `agent.context.update` metadata only. Each Agent run assembles a bounded, read-only, redacted
  context block with source citations (`content:<type>/<slug>`, `media:<sha256>`,
  `notice:<id>`); the block is sent only as an ephemeral `system` message to the model, never
  stored in conversations or run records — runs keep only sources, citation refs, char count,
  truncation flag, digest and per-snippet length/hash, and audit `agent.context.assemble` with
  the same metadata. Models can also call the unified host read-only tool
  `host__context-search` (same pending/approve/execute pipeline and audit; only enabled sources
  are searchable, `context.disabled` / `context.source-disabled` fail closed) and the Agent page
  shows configured sources and per-run citations; context snippets stay out of run/audit/event
  payloads.
- Agent streaming output: `POST /api/console/agent/conversations/{id}/messages?stream=1` (also
  `/runs/{runId}/continue?stream=1` and `/runs/{runId}/retry?stream=1`) returns a bounded NDJSON
  stream (`application/x-ndjson; charset=utf-8`, `Cache-Control: no-store`,
  `X-Accel-Buffering: no`) of `start` / `delta` / `done` / `error` events; requests without
  `stream=1` keep the existing JSON response unchanged. `model_gateway` sends `stream: true` and
  parses OpenAI-compatible SSE `data:` fragments incrementally (content deltas, tool-call name/
  argument fragments, usage, `[DONE]`; JSON content arrays supported, chunked transfer decoded
  incrementally). If a server ignores `stream` and answers with JSON the gateway parses it as a
  non-stream response; HTTP 400/protocol errors before any delta trigger one non-stream retry,
  while auth/rate-limit/connect/timeout errors fail with their stable error codes. Incremental
  text is only written to the active stream response — never to `agent.json`, audit or event
  payloads — and the final assistant message is stored once. Cancelling a streaming run stops
  model reading (checked between deltas and every 100 ms while idle) without saving a partial
  assistant message. Console → Workspace → Agent consumes the stream via `fetch` reader, shows
  the streaming reply bubble with a "Cancel generation" action, and refreshes the canonical
  conversation on `done`.
- Agent conversation & interaction polish: `POST /api/console/agent/conversations/{id}/rename`
  (instance admin + CSRF; trimmed title 1–40 chars without control characters) updates the title
  in place and audits `agent.conversation.rename` with the conversation id and title length only
  (never the title text), returning the conversation snapshot. The Agent page conversation list
  adds title/ID keyword search and status filtering (all / idle / running / waiting_approval /
  completed / failed / cancelled) with match counts and clear-filters; conversation titles can be
  renamed inline; user, assistant and tool messages have copy buttons; run history can focus any
  run to inspect status, start/finish time, duration, model-call count, prompt/completion/total
  tokens, error and retry source, plus the full context-citation list (source, ref, title,
  snippet chars, snippet SHA-256 prefix, digest, assembled time and copy citations).
- Member Agent least privilege (R3 follow-up): tool catalogs are scoped per conversation —
  console admin conversations use the full catalog, member conversations (`/api/agent/*`) use
  only the member-safe subset. Member-visible tools are the host built-in read-only
  `host__context-search` (admin-enabled, redacted, bounded sources) and enabled plugin actions
  with `sideEffect: read`; `host__system-health`, `host__audit-query`, `host__backup-status` and
  `host__users-list` carry instance-level data and stay admin-only. In member runs a tool
  outside the subset is treated as unknown: the call is not registered as pending (no
  `agent.tool.request` audit), is never auto-approved even under `auto-read-host`, and the model
  receives an immediate `capability.not-found` tool result; approving or denying a pending
  invocation whose tool is outside the subset returns `403 agent.tool-forbidden` and is audited
  as a failed `agent.tool.approve`/`agent.tool.deny` (`detail.result: forbidden`,
  `detail.reason: agent.tool-forbidden`). Member `toolPolicy.autoApprovedTools` lists only
  `host__context-search`.

### Public read-only pages

- Plugin manifests can declare `publicPages[]` entries `{ "path": "/p/<path>", "title": "...",
  "action": "<action-id>" }` (up to 8 per plugin; paths live under the `/p/` namespace). Declaring a
  public page requires `needs.public-entry` (which maps to the `network` permission), a local plugin
  with `main` + `needs.js-runtime`, and a referenced action that is read-only (`sideEffect: "read"`,
  `confirm: false`, `binding.entry: "app"`).
- The host serves `GET /p/<path>` without login. The public service layer matches the declared
  route, checks plugin enablement, host capabilities, publisher policy and required permissions
  (`network` + `read-local` + the action's permission), then invokes the action with
  `{"path": "/p/<path>"}`. Missing, disabled, policy-blocked or unlicensed pages fail closed with a
  themed 404 (never a login redirect); maintenance mode returns the 503 maintenance page.
- Actions return a structured page document (`title`, optional `description`, up to 50 blocks
  drawn from the unified block registry: `heading`, `paragraph`, `list`, `cards`, `note`,
  `quote`, `code`, `definitions`, `links`, `image`). Body blocks and the active theme's
  `publicLayout` (`schema: 1`; nodes `stack` / `heading` / `text` / `page`; placeholders
  `{{site.name}}`, `{{theme.name}}`, `{{page.title}}`, `{{settings.<key>}}`; themes without
  `publicLayout` use the built-in default shell) share one validation/migration/server-render
  path; `stack` accepts only layout nodes (1–16 children, nesting depth ≤ 6) so semantic blocks
  cannot be placed inside it, and `page` is only valid in the layout shell. All text is
  HTML-escaped; responses carry strict CSP (`default-src 'none'; style-src 'self'; ...`, no
  scripts), `Cache-Control: no-store` and a content-addressed stylesheet at
  `/assets/public.<hash>.css`.
- Built-in sample plugin `public-notice` declares `/p/notice` (`render-notice`). Install and
  enable it, then grant `read-local` + `network` in the console to serve it publicly. Invalid page
  documents or action failures return a generic 500 page without leaking details; revoking
  `network`, disabling or uninstalling the plugin immediately returns 404.

### Typed content and public content pages

- Content model (platform tables, migration 12): `content_types` (content types with a JSONB field contract; seeded with `post` and `page`), `content_entries` (typed columns + structured `body` JSONB + `fields` JSONB + `draft` / `published` / `archived` status + `published_at`), `content_terms` (category / tag) and the `content_entry_terms` relation. No EAV/options key-value dump; all content tables are covered by platform backups and rollback points (29 tables since schema v12).
- Field contract: custom types declare up to 16 fields (`key`, `label`, `kind`: `text` / `textarea` / `number` / `boolean` / `url` / `select`, `required`, `maxChars`, `options`). Entry `fields` are strictly validated against the type contract; unknown fields, wrong types or missing required fields return `400 content.fields`. Bodies are controlled structured blocks (`heading`, `paragraph`, `list`, `quote`, `code`, `image`, `note`, plus enabled plugin custom blocks); writes accept either a structured `blocks` array (validated and normalized by the site block registry) or legacy lightweight markup (`##` / `###` headings, `> ` quotes, `- ` lists, `1. ` ordered lists, ``` code fences, `:::plugin/<pluginId>/<blockId>` field directives, blank lines for paragraphs) parsed into JSONB blocks on save (invalid/overlong/unclosed input returns `400 content.body`).
- Unified block (component) contract (`packages/host/src/blocks.rs`): one JSON node model `{type, schemaVersion, props, children}` with namespaced core keys (`core/<name>` for semantic blocks, `core/layout/<name>` for layout nodes; both contexts can use the wire alias `heading` and resolve to different registered types). Every type declares kind (`semantic` / `layout`), source (core or plugin-declared), allowed contexts, `schemaVersion`, a props schema (type / required / enum / range / format), child rule, version migrations, server renderer and safe fallback renderer. Content writes persist `schemaVersion: 1` on each block while keeping the existing flat block JSON shape; legacy blocks without `schemaVersion` are treated as version 0 and migrated on read. Unknown types, invalid props, child-rule violations and ahead versions fail closed on write/plugin documents/themes; stored unknown types or newer versions degrade to escaped plain text or are skipped (never raw HTML/script).
- Plugin custom blocks (block contract S4): local plugin manifests may declare `blocks[]` (up to 8 per plugin; `id` lowercase/digits/hyphens 1–32 chars, `title` 1–60, `purpose` 1–200, 1–8 string `fields[]` with `name` / `label` / `required` / `maxChars` 1–2000 / `multiline`). The full type key is `plugin/<pluginId>/<blockId>` and plugin blocks are document-context only, no children, `schemaVersion: 1`, strict declared-field validation (unknown/missing required/overlong/control chars fail closed). The host builds an owned block registry from **enabled** plugin manifests (`platform/plugin_blocks.rs` via `Kernel::extension_enabled_plugin_manifests`) and renders every field with a fixed escaped template (`<section class="hp-plugin-block" data-block="...">`), never executing plugin code or raw HTML. Plugin public pages/action documents and stored content bodies may contain plugin blocks; the console content markup accepts `:::plugin/<pluginId>/<blockId>` … `name: value` … `:::` directives. When the declaring plugin is disabled/uninstalled, stored plugin blocks degrade to escaped fallback text, new writes with unknown blocks fail with `400 content.body`, and plugin public pages fail closed with 404. The console exposes enabled plugin blocks with their declared field metadata (`GET /api/console/content` → `pluginBlocks`) so the block editor renders a typed field form (label / required / maxChars / multiline) and submits plain field values per block.
- Console "Manage → Content": entry list (filter by type / status / keyword), create and edit (type, title, slug, excerpt, structured body blocks, custom fields, categories/tags, status), publish / unpublish / restore draft / delete; the "Content types" card maintains field contracts (built-in types cannot be deleted; types still used by entries cannot be deleted); the "Categories & tags" card maintains taxonomies. The content editor is a minimal structured block editor: blocks (paragraph / heading / list / quote / code / image / note and enabled plugin custom blocks) are added, reordered and removed as cards with per-type fields and plugin block field forms; "Preview / validate" calls `POST /api/console/content/preview` with the draft blocks and receives `{valid, issues[], blocks, html}` — validation uses the same site block registry and media existence checks as save, issues are reported per block index, and valid drafts render to escaped preview HTML. Saving sends the `blocks` array; legacy markup clients remain supported. APIs: `GET /api/console/content`, `POST /api/console/content/entries`, `POST /api/console/content/preview`, `GET/POST/DELETE /api/console/content/entries/{id}`, `POST /api/console/content/entries/{id}/status`, `POST /api/console/content/types`, `DELETE /api/console/content/types/{key}`, `POST /api/console/content/terms`, `DELETE /api/console/content/terms/{id}`. Duplicate slug within the same type returns `409 content.slug-exists`. All routes require an instance admin + CSRF; writes audit `content.entry.create/update/status/delete`, `content.type.save/delete`, `content.term.save/delete` (ids, type, slug and status only — never the body).
- Public site home and personal spaces (R2-4 public handles & profiles): `GET /` is the public theme-rendered home page (latest published entries across types as cards linking to `/c/{type}/{slug}`, canonical/robots/OG/ETag caching, strict CSP, maintenance 503); `GET /space/{handle}` is the public personal space (case-insensitive public-handle lookup among active accounts, that account's published entries only, 404 for unknown or disabled accounts, no email/login-username/private fields). Every account has a public handle independent of its login username: it defaults to the username (`COALESCE(public_handle, username)`), can be customized to 3–32 lowercase letters/digits/`-`/`_` starting with a letter or digit (reserved words rejected; uniqueness is case-insensitive across all current and historical handles); changing it saves the old handle in `previous_handles` so old `/space/{old}` links return `302` with `Location: /space/{new}` and `Cache-Control: no-store`. Public profiles additionally carry an optional display name (≤80 chars), bio (≤500 chars, escaped plain text) and avatar (media-library image shown scaled in the profile page); `GET /api/account/profile` and `POST /api/account/profile` (any signed-in account, own row only, CSRF + `account.profile.update` audit without bio text) manage them and the `/account` page provides the public-profile form with avatar upload via `/api/studio/content/media/upload`. The owner sees extra `进入工作区` (`/workspace`), `创作台` (`/studio`) and `账户设置` (`/account`) links with `Cache-Control: no-store` while guests get the cacheable public page (and none of the owner links). Content detail pages link the author handle to `/space/{handle}`; member login/`/console` redirects and owner links use the current public handle. The sitemap lists `/`, every active account's current `/space/{handle}` and all published content entries. The workspace app now lives at `/workspace` (login required); `/` no longer serves it.
- Member studio and author API (R2-3, with structured block editor & media picker): `GET /studio` is the signed-in authoring page for any account (members and admins alike; strict CSP `script-src 'self'`, no `wasm-unsafe-eval`, `Cache-Control: no-store`, signed-out → `/login?next=%2Fstudio`). `/api/studio/content` returns only the current account's entries (plus readable content types, terms, enabled plugin blocks and own media images); `POST /api/studio/content/entries`, `GET/POST/DELETE /api/studio/content/entries/{id}`, `POST /api/studio/content/entries/{id}/status` and `POST /api/studio/content/preview` reuse the same content validation (field contracts, structured blocks / lightweight markup body parsing, term checks, slug uniqueness `409 content.slug-exists`) while enforcing ownership in SQL — other authors' entries (including admin-authored ones) return `404 content.not-found` for every verb; writes require CSRF and are audited as `content.entry.create/update/status/delete` (ids/type/slug/status only, never bodies); `/api/studio/content/types*` and `/terms*` do not exist for members, and `/api/console/content*` stays `403 console.forbidden`. `POST /api/studio/content/media/upload` lets any signed-in account upload an image as raw `application/octet-stream` bytes (CSRF required; studio accepts images only — PNG/JPEG/WebP/GIF — with magic-byte sniffing, the shared 8 MiB per-file limit, dedupe, quota and `content.media.upload` audit; the asset is owned by the uploader). The `/studio` page lists and filters own entries by status/type/keyword and provides a create/edit form (type, title, slug, excerpt, custom fields, categories/tags, featured image, and a structured body block editor for paragraph/heading/list/quote/code/image/note plus plugin custom block fields with move/delete, server preview/validate through `/api/studio/content/preview` showing issues and escaped HTML preview, and a thumbnail media picker modal with search/upload for image blocks and the cover) with save-draft, publish, unpublish, archive and delete actions plus navigation to `/workspace`, `/account`, `/space/{handle}` and (for admins) `/console`; console sidebar/command palette and the workspace/account/space owner links also link to `/studio`.
- Account settings and workspace/account split: `GET /account` is the signed-in account settings page (instance admins and regular members alike, own data only) containing password change, TOTP 2FA bind/re-bind/disable and privacy ZIP export; it uses the same strict app CSP (external script/style, no inline), `Cache-Control: no-store`, and redirects signed-out visitors to `/login?next=%2Faccount`. `GET /workspace` only serves the workspace, getting-started and vault views — the account & security panel is no longer built there — and both pages provide clear navigation between `/workspace` and `/account` (console sidebar, overview account card and command palette also link to `/account`; open `/app` and `/admin` remain 404). Login `next` whitelist is `/workspace`, `/console`, `/account`, `/studio` (`/console` stays admin-only); forced password change redirects to `/account?onboarding=password`; restricted sessions may load `/account` itself but other APIs (including privacy export) still return `403 auth.password-change-required`.
- Member Agent workbench (R3): the member-facing Agent workbench is a view inside `/workspace` (no new route; the login `next` whitelist stays `/workspace`, `/console`, `/account`, `/studio`) with navigation linking `/workspace`, `/studio` and `/account`, while console sidebar/command palette stay unchanged. Any signed-in account uses `/api/agent/*`: `GET /api/agent` returns own conversation summaries plus read-only instance configuration (model gateway settings without API key, tool policy, context sources, scheduled tasks, desktop bridge, tool catalog); `POST/GET/DELETE /api/agent/conversations`, `POST .../rename`, `POST .../messages?stream=1`, `POST .../runs/{runId}/continue|cancel|retry` and `POST .../runs/{runId}/pending/{invocationId}/approve|deny` reuse the existing runtime (conversation/run loop, tool approval/execution, cancel/retry, NDJSON streaming, admin-configured context retrieval). Conversation ownership is stored in SQL via migration 15's `agent_conversations (id, account_id, created_at)` table (`ON DELETE CASCADE`; conversation content stays in local `data/ops/agent.json` with an `accountId` field); every member read/write checks both the SQL owner row and the account id, and cross-account access (other members or admin-created/system conversations) returns `404 agent.not-found` for every verb. `/api/console/*` (including `/api/console/agent*`) stays `403 console.forbidden` for members, missing CSRF returns `403 auth.csrf`, restricted sessions get `403 auth.password-change-required`, and gateway/policy/context/scheduled/bridge write endpoints under `/api/agent/*` return `403 agent.read-only`. Audit keeps `agent.*` actions (plus `agent.tool.approve` / `agent.tool.deny` for member approvals) and enriches metadata with `actorAccountId` / `ownerAccountId`, never messages, replies, prompts, context snippets or tool inputs/outputs. Platform schema advances to v15: install/upgrade/restore/backup fixtures and the backup table list include `agent_conversations` (31 tables), and privacy export `account.json` lists owned `agentConversations` metadata (`agentConversationCount`). The `/workspace` workbench panel (`#agent-workbench`) supports conversation list/create/rename/delete, streaming replies (messages are sent with `{ text }`, the message list auto-scrolls to the newest message, and an in-stream “Cancel generation” button aborts the running stream through the cancel endpoint), pending tool approvals, continue/cancel/retry and read-only config summary; its dynamic labels (read-only config summary, conversation/message metadata, context citations, approval counts, run errors) are localized through zh→en templates (`/studio` and `/account` quick navigation link to `/workspace#agent-workbench`). Least privilege for the member tool catalog: `GET /api/agent` and `GET /api/agent/tools` expose only the member-safe subset — the host built-in read-only `host__context-search` (searches only admin-enabled context sources) plus enabled plugin actions with `sideEffect: read`; instance-level host tools (`host__system-health`, `host__audit-query`, `host__backup-status`, `host__users-list`), write/confirm plugin actions and desktop-bridge capabilities are never listed, never offered to the model in member conversations (a model request for them is answered immediately with `capability.not-found` “工具不存在或当前不可用” and never becomes a pending call, even under `auto-read-host`), and `toolPolicy.autoApprovedTools` in the member view lists only `host__context-search`. A member approve/deny for a pending invocation whose tool is outside the member subset (for example a forged or legacy `host__users-list` entry) returns `403 agent.tool-forbidden`, executes nothing, and audits `agent.tool.approve`/`agent.tool.deny` with `outcome: failure`, `detail.result: forbidden` and `detail.reason: agent.tool-forbidden`; the console admin scope keeps the full catalog unchanged.
- Public layer: `GET /c/{type}` lists published entries of that type (10 per page, cards linking to `/c/{type}/{slug}`, previous/next links when paginated); `GET /c/{type}/{slug}` renders body blocks, publish date, categories/tags and custom fields. Drafts, archived entries, unknown paths and invalid paths all return the themed 404 (never a login redirect); maintenance mode returns the 503 maintenance page. Pages reuse the active theme's `publicLayout` shell, strict CSP (no scripts, same-origin stylesheet only) and `Cache-Control: no-store`; all text is HTML-escaped.
- Public page contract additions: blocks `quote`, `code` (optional `language`), `definitions` (`{term, detail}` list) and `links` (same-origin absolute `/...` paths only); card items accept `href` (same-origin absolute path only); lists accept `ordered: true`. The existing sample plugin `public-notice` contract stays compatible.

### Scheduled tasks and events

- Generic host scheduler without an in-process daemon: an external system timer calls
  `hivepost-server-ops task-run --site-dir <site> --password-file <file> --due-only` (or
  `--data-dir <dir> --database-url <url>`); the host checks each built-in task's interval and
  last run and executes only due tasks. `--task <id>` runs one task explicitly (`--due-only`
  still applies the due check).
- Built-in tasks: `backup.scheduled` (uses the Console → Settings → Backup plan/retention and
  delegates to the existing scheduled backup runner) and `notifications.compact` (trims the
  notification log to the latest 200 records once a day). Each run is recorded in
  `data/ops/task-runs.json` (0600) and publishes `task.succeeded` / `task.failed` to the host
  event bus (`data/ops/events.jsonl`, bounded). Backup failure events
  (`backup.scheduled.failed`) are dispatched to the notification subscriber (failure email);
  success events (`backup.scheduled.succeeded`) are recorded for future subscribers.
  Console → System → Tasks lists built-in tasks, due state, last run, the copy-ready timer
  command and recent events. The legacy `backup-scheduled` command remains supported.
### Media library, caching/SEO, backup integration and external-user contract (C1-B)

- Media library (migration 13): `media_assets` stores metadata (unique `sha256`, `filename`,
  `mime`, `size_bytes`, `width`/`height`, `alt`/`title`, `variants` JSONB, `created_by`); object
  files live under the site's `data/media/objects/<sha[..2]>/<sha256>` content-addressed store
  (originals and size variants deduplicate at the same path). Uploads sniff MIME from magic bytes:
  only PNG / JPEG / WebP / GIF, PDF and plain text / Markdown are accepted; SVG / HTML / JS and
  other active content are rejected. Image dimensions are bounded (at most 12000 px per side and
  60 million pixels total); PNG / JPEG / WebP get 480w (small) / 960w (medium) downscaled variants
  (never upscaled), GIF keeps the original.
- Quotas and management: 8 MiB per file, 200 MiB / 2000 assets per library. Console
  "Manage → Media" supports upload (file + alt), preview, alt editing, copy `/media/<sha256>`,
  delete and "Clean up unused media". APIs: `GET /api/console/content/media`,
  `POST /api/console/content/media/upload` (raw bytes, `Content-Type: application/octet-stream`,
  route-level 8 MiB limit), `POST/DELETE /api/console/content/media/{id}`,
  `POST /api/console/content/media/cleanup`; instance admin + CSRF only, audited as
  `content.media.upload/update/delete/cleanup`. Deleting media referenced by an entry cover
  (`featured_media_id`) or body image block returns `409 content.media-in-use`; orphan cleanup
  removes only unreferenced assets and object files.
- Public media: `GET /media/{sha256}` (original or any variant digest) returns raw bytes with
  `Cache-Control: public, max-age=31536000, immutable`, `ETag` / conditional 304,
  `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'; sandbox`;
  images are `inline`, non-image attachments force `Content-Disposition: attachment` (UTF-8
  filename). Entries support a cover image `featuredMediaId` and body image blocks
  `![alt](/media/<sha256>)` (validated as an existing image on save); detail pages render
  `<figure class="hp-figure">` with `srcset` / `sizes`, `loading="lazy"`, `decoding="async"` and
  dimensions, and the cover feeds `og:image`.
- Caching and SEO: public content pages emit `canonical`, `meta robots` (`index,follow` normally,
  `noindex,nofollow` on error pages), Open Graph (`og:title` / `og:description` / `og:type` /
  `og:url` / `og:site_name` / `og:image`) and Twitter cards; responses carry `ETag` (SHA-256 of
  rendered HTML) and `Cache-Control: public, max-age=0, must-revalidate`, with `If-None-Match`
  returning 304 (no body, keeping ETag / Cache-Control / CSP). `GET /robots.txt` outputs the
  absolute Sitemap URL; `GET /sitemap.xml` lists published entries `/c/{type}/{slug}` with
  `lastmod` (up to 5000 entries); both return 503 in maintenance mode. `/p/*` plugin public pages
  keep `Cache-Control: no-store`.
- RSS 2.0 feeds: `GET /feed.xml` (site-wide), `GET /c/{type}/feed.xml` (per type) and
  `GET /space/{handle}/feed.xml` (per author; old handles 302 to the current handle's feed) each
  return the latest 30 published entries with absolute links, `guid`, `pubDate`, `<category>`
  and escaped titles/excerpts, served as `application/rss+xml; charset=utf-8` with `ETag` +
  `Cache-Control: public, max-age=0, must-revalidate` and `If-None-Match` 304; unknown
  types/accounts return 404 and maintenance mode returns 503. Public pages (home, personal space,
  type list and content detail) emit `<link rel="alternate" type="application/rss+xml">`
  autodiscovery tags in `<head>`.
- Route bindings (post-install `config/routes.json`, hot-reloaded): one backend serves multiple
  hosts / path prefixes, each bound to a surface and frontend. The file lives next to
  `config/hivepost.json` (created or edited by the operator after install; the install wizard never
  touches it). Each binding is `{ id, host, pathPrefix, surface, canonical?, frontend?,
  sessionScope?, handle? }`:
  - `host` is `*` (any host allowed by the base Host guard), an exact authority such as
    `example.com` / `example.com:4318`, or a tenant wildcard `*.example.com` (only `surface=space`,
    `pathPrefix=/`, `canonical=true`, base under `primaryHost` with the same port, at most one
    wildcard binding per table). `handle` is only used on an exact custom-domain binding together
    with `surface=space`, `pathPrefix=/`, `canonical=true` (lowercase public handle, unique per
    table, host not equal to the primary host / not shared with other bindings / not a reserved
    subdomain under the primary host). Exact hosts and wildcard tenant hosts are allowlisted
    dynamically by the table (and drop out as soon as the binding disappears). `pathPrefix` mounts the surface
    at that external prefix (default `/`); `surface` is one of `public-site`, `space`, `studio`,
    `account`, `workspace`, `console`; `frontend` is reserved for per-surface frontends (currently
    only the surface default is accepted); `sessionScope` is `host-only` (default; session cookie
    stays host-bound) or `shared-parent` (adds `Domain=<primary domain>` to the session and
    clear-cookie headers). Login-requiring surfaces bound to a separate exact host work with
    `host-only` too via the one-time cross-host login handoff; `shared-parent` is optional and only
    for deployments that explicitly want parent-domain cookie sharing.
  - Every surface needs exactly one site-level `canonical` binding (tenant wildcard / custom-domain
    bindings are canonical for their hosts but do not count toward that site-level quota);
    non-canonical bindings (for example
    `www.example.com` for `public-site`) and unowned paths on exact-bound hosts redirect to the
    canonical entry (`aliasRedirect`: `temporary` → `302` + `Cache-Control: no-store` (default),
    `permanent` → `301`). `primaryHost` declares the canonical site host (or it is derived from the
    exact `public-site` canonical binding).
  - Without `config/routes.json` the built-in defaults apply: `*` bindings mount `/`,
    `/space`, `/studio`, `/account`, `/workspace`, `/console` as canonical paths with host-only
    cookies — identical to the historical path model. `HIVEPOST_BASE_DOMAIN=<base>` remains as a
    shorthand that expands into the same table (primary path bindings where `space`/`studio` paths
    redirect, plus `space.<base>` / `studio.<base>` exact-host bindings and a `*.base` tenant
    wildcard read-only space binding, `shared-parent` cookies);
    it is mutually exclusive with `config/routes.json` (startup fails closed on ambiguity).
  - Dispatch runs before route matching: exact-host bindings shadow wildcard bindings which shadow
    `*` bindings; `/assets/*` and `/media/*` are shared pass-through; APIs belong to surfaces (exact
    hosts only expose the APIs of their bound surfaces and reject writes on non-canonical alias
    hosts with `405 http.method-not-allowed`; unowned `/api/*` returns `404 http.not-found`; primary
    hosts keep the historical full API routing). `space` hosts are read-only (`/{handle}` rewrites
    to `/space/{handle}`, `/` redirects to the primary home, other GET/HEAD paths redirect to the
    primary host, writes return `405`). Tenant hosts (`{handle}.<base>` via wildcard, or an exact
    custom domain with `handle`) are read-only too: `GET/HEAD /` rewrites to `/space/{handle}`,
    `GET/HEAD /feed.xml` rewrites to `/space/{handle}/feed.xml`, other GET/HEAD paths redirect to
    the     primary host, writes return `405`, `/api/*` returns `404` (except the explicit minimal
    handoff POST paths), `POST /_handoff` is the only extra page landing path (valid tenant hosts
    only; other hosts `404`, non-POST `405`), and reserved/invalid-handle subdomains return `404`
    (syntax-invalid hosts still `403 auth.host`; exact bindings such as
    `studio.<base>`/`space.<base>` always win).
    `studio` hosts serve the studio page at `/` (rewritten to
    `/studio`), `console` hosts at `/` (rewritten to `/console`), and `account` / `workspace`
    hosts resolve their native alias paths or a mount prefix.
  - Canonical URLs, RSS channel/self links, autodiscovery links, `robots.txt` and `sitemap.xml`
    are all generated from the table's canonical bindings (`public-site` for the site and content
    pages, `space` for personal spaces and author feeds; for a space handle a custom domain wins,
    then `{handle}.<base>` wildcard, then the legacy `space` binding; item links inside author
    feeds still point at the primary-host content pages; the primary-host `/space/{handle}` and
    `/space/{handle}/feed.xml` redirect directly to the tenant canonical entry). Old author
    handles redirect to the current handle's tenant canonical entry (or legacy local host when no
    tenant mapping exists).
  - Invalid updates are ignored at runtime: the last valid table keeps serving while the error is
    reported on stderr (`RoutingStore::last_error`); an invalid table present at startup fails the
    process (`routing.config`). Deleting `config/routes.json` falls back to the built-in defaults.
  - Console editor: **System → Routing & domains** (`GET/POST/DELETE /api/console/routing`,
    `POST /api/console/routing/preview`; instance admin + CSRF) shows the active table with its
    source (`config/routes.json`, `HIVEPOST_BASE_DOMAIN` or built-in defaults) and the latest
    hot-reload error, edits bindings and saves back to `config/routes.json` after
    `RoutingTable::from_json` validation (atomic write, `0600`, hot-reloaded immediately; read-only
    while `HIVEPOST_BASE_DOMAIN` is active), previews any Host + method + path resolution
    (pass-through / internal rewrite / redirect / reject, including the Host guard `403 auth.host`),
    and requires explicit confirmation for dangerous changes (removing/replacing a canonical binding,
    changing `primaryHost`, enabling `sessionScope: shared-parent`, adding/changing/removing tenant
    wildcard or custom-domain mappings `tenant-domain`). Saves and resets are audited
    as `routing.binding.update` / `routing.binding.delete` with metadata only (binding counts,
    changed field keys including `handle`, primary host, alias redirect policy, `dangerousKinds` —
    never the whole table). Dispatch rules and API ownership are unchanged; the console is only an
    editor and previewer.
  - Cross-host login handoff (host-only + one-time code): `POST /api/auth/handoff` (signed-in host +
    `X-Hivepost-CSRF`, body `{ targetHost, nextPath? }`) issues a 64-hex high-entropy code valid for
    90 seconds; `targetHost` may be an exact host binding in the active table, the canonical primary
    host, or a tenant host (wildcard-derived `{handle}.<base>[:port]` or a custom-domain exact host;
    case/port normalization matches `resolve`'s wildcard matching). Tenant targets are additionally
    validated fail-closed: the derived label must be a valid non-reserved tenant label and the
    derived handle must be the **current** public handle of an active account
    (`lower(COALESCE(public_handle, username))`; old handles are rejected); missing/reserved/
    old-handle/disabled/current-host/unbound/protocol/path/IP/invalid input all return the same
    `400 auth.handoff-target` with an indistinguishable message. `nextPath` must be one of the
    existing login `next` paths (`/workspace`, `/console`, `/account`, `/studio`) for exact/primary
    targets, and only `/` (or omitted, equivalent to `/`) for tenant targets
    (`//`, `scheme://`, backslash, control chars and other paths rejected with
    `400 auth.handoff-next`). `POST /api/auth/handoff/exchange` is a public route (outside
    `protected_guard`, still behind the Host/Origin guard; body `{ code, nextPath? }`; non-root
    `nextPath` on tenant hosts is also rejected with `400 auth.handoff-next`); migration 16's
    `auth_handoff_codes` table stores only the code's SHA-256 hash plus account, target host,
    optional next path, expiry and consumption time. Consumption is an atomic
    `UPDATE ... WHERE consumed_at IS NULL AND expires_at > now() AND target_host = $host` (single
    use, concurrent replay safe); expired/used/host-mismatched/forged/empty codes all return the
    same `401 auth.handoff-invalid`. On success it mints a target-host session with a host-only
    cookie (`Set-Cookie` never contains `Domain`), `Cache-Control: no-store`, login-equivalent
    session semantics (disabled accounts rejected, password-change-required/restricted state
    preserved, TOTP accounts must already have completed MFA on the original host; an account with
    an unconsumed unexpired TOTP challenge (`login_challenges`) is also rejected and the code is
    consumed) and a safe `redirectTo`. Tenant page loop: a tenant visitor page only adds a minimal
    relative login link `/login?returnToTenant=<tenant host>` (tenant host `302`s to the primary
    `/login?returnToTenant=<tenant host>`); the external `login.js` on the primary login page, after
    password or TOTP login succeeds (or when already signed in), calls `POST /api/auth/handoff` and
    builds a hidden cross-origin form to `POST /_handoff` using **only the server-returned
    `targetHost`** (form-urlencoded; valid tenant hosts only, other hosts `404`, non-POST `405`;
    success `303` to `/` + host-only cookie + `no-store`; failures return a generic `401` page
    without echoing the code; any failure falls back to `safeNextTarget`). PUBLIC_PAGE_CSP stays
    script-less; the login page CSP only appends bound tenant host sources to `form-action`. Known
    limitation: owner-view links (workspace/studio/account) on a tenant host redirect back to the
    primary host where the tenant's host-only session is absent (may land on the login page); no
    reverse handoff and no `shared-parent` are performed.
    Audit actions `auth.handoff.issue` / `auth.handoff.exchange` (success and failure) record only
    metadata (`accountId`, `targetHost`, `reason`, `ttlSecs`, `requestId`, `hasNextPath`) — never the
    plaintext code, a separate handle field, or next-path values; expired/consumed rows are
    opportunistically cleaned up.
  - Tenant hosts & custom domains: see [docs/tenant-hosts.md](docs/tenant-hosts.md) for the full
    contract (wildcard `*.domain` rules, `handle` custom-domain bindings, reserved labels,
    exact > wildcard > `*` precedence, read-only tenant semantics, canonical/feed/sitemap/old
    handle redirects, console `tenant-domain` confirmation, and DNS/wildcard TLS requirements).
  - Tenant custom-domain request workflow (v1: request + DNS TXT ownership proof + admin approval):
    members submit requests at `GET/POST /api/account/domain-requests` (normalized plain hostname,
    never equal to/under the primary host or an exact binding, current public handle must be a valid
    non-reserved tenant label, max 5 active requests per account, one active request per host); the
    creation response includes a one-time `dnsRecord: { type: "TXT", name: "_hivepost.<host>", value }`
    token while the database stores only its SHA-256 hash. `POST .../{id}/verify` performs a real DNS
    TXT lookup (`hickory-resolver`, 5s timeout with at least one retry, joined multi-string/quote/
    whitespace handling, constant-time hash comparison, fail-closed on lookup failure/timeout, rate
    limited to 10 per account per 60s); `DELETE .../{id}` removes `pending`/`verified` requests.
    Verification never activates a domain: an instance admin must approve in the console routing page
    (`GET /api/console/routing/domain-requests`, `POST .../{id}/approve`, `POST .../{id}/reject`),
    only from `verified`, only when the routing source is `routes-file` with a `primaryHost`, the
    account is active with a valid current handle and the host has no binding conflict, under a row
    lock so concurrent approvals succeed once; approval reuses the routing console's atomic
    `0600`/hot-reload write path to append the exact binding `{ id: "tenant-domain-<requestId>", host,
    pathPrefix: "/", surface: "space", canonical: true, handle }` to `config/routes.json`, after which
    the custom domain works immediately with existing read-only tenant-host semantics. Rejection
    accepts an optional reason (≤500 chars) and frees the host for re-request; revoking an approved
    domain is done by the admin deleting/replacing the binding in the routing editor (bindings are
    not auto-reclaimed on handle change/account disable); DNS A/AAAA/CNAME and TLS certificates must
    be prepared beforehand (no verify-and-activate / auto-TLS). `HIVEPOST_DNS_RESOLVER=<ip:port>`
    overrides DNS resolution (UDP, internal DNS/tests; failures still count as unverified). Audits
    `tenant.domain.request/verify/approve/reject/cancel` record metadata only (never token/token_hash);
    migration 17 adds the ephemeral `tenant_domain_requests` workflow table (excluded from backups;
    backup table list stays at 31). See [docs/tenant-hosts.md](docs/tenant-hosts.md) §9 and
    [docs/api.md](docs/api.md) §3.9.
  - Tenant-domain closure (slice ⑥): site health adds a sixth check `routing` (Routing & tenant
    domains) — a runtime `config/routes.json` hot-reload error (previous valid table still active)
    is `error`; stale tenant bindings (a custom-domain `handle` no longer an active account's current
    public handle, or a `{handle}.<base>` wildcard host of a disabled account that would 404) are
    `warning` with count, first example host and `staleBindings[]`, pointing admins to
    "System → Routing & domains"; all valid or no tenant bindings → `ok`. The console health page
    lists stale bindings and offers "Sync handle" for custom-domain bindings whose old handle
    uniquely maps to a renamed active account's current handle via
    `POST /api/console/routing/tenant-bindings/sync-handle` (same atomic `0600`/hot-reload write,
    `tenant-domain` danger confirmation and metadata-only `routing.binding.update` audit with
    `via: "tenant-handle-sync"`); `resolve` remains pure in-memory with no DB lookup, `routes.json`
    stays the single source of truth (no field/schema/migration/table/dependency changes). See
    [docs/tenant-hosts.md](docs/tenant-hosts.md) §10.
- Backup integration: platform schema v13 introduced media (30 tables = v12 + `media_assets`; current schema is v17 with `agent_conversations`; v16 `auth_handoff_codes` and v17 `tenant_domain_requests` are ephemeral tables excluded from backups so the backup table list stays at 31); new backup
  manifests add a `media` component (`{ file: "media", files, bytes, sha256 }` closure digest +
  `includes.mediaFiles`) and backup directories carry `media/objects/...`. Verify / restore
  check every file's SHA-256 and compare the set with `media_assets` (including variants);
  missing, tampered or mismatched files fail closed (`server-backup.closure` /
  `server-backup.media`); older schema ≤ 12 backups without the media component stay compatible.
  Rollback-point file snapshots include `data/media/`; full-site backup zips and `restore-site`
  carry media objects automatically.
- External-user contract v1 (reserved, no business tables): `packages/server/src/platform/external_users.rs`
  defines `ExternalUserProvider` (`provider_id` / `authenticate`) and
  `register_external_user_provider` injection. The host returns only `ExternalPrincipal`
  (`subject` / `displayName` / `provider` / `roles` / `scope: "public"` /
  `operatorSessionIssued: false` / `agentRepresentable: false` / `contract: "external-user/v1"`):
  it never issues operator sessions and the Agent never represents external users. Public
  endpoints `GET /api/external/v1/status` and `POST /api/external/v1/authenticate`
  (`{ "credential": "..." }`): no provider returns `503 external-user.unavailable`, invalid
  credentials `401 external-user.unauthorized`, provider failure `502 external-user.provider`,
  all responses `Cache-Control: no-store`; no external-user business tables are created.

### Scheduled tasks and events

- Plugin event subscriptions: a plugin manifest may declare `events[]` entries
  `{ "id": "...", "event": "<kind>", "action": "<action-id>", "title": "...", "purpose": "..." }`
  (up to 16 per plugin, unique lowercase-hyphen ids) to subscribe to host event-bus kinds from a
  fixed whitelist (`task.succeeded`, `task.failed`, `backup.scheduled.succeeded`,
  `backup.scheduled.failed`, `system.upgrade.available/succeeded/failed/rollback`,
  `extension.update.succeeded/failed`, `agent.run.waiting_approval/completed/failed/cancelled`)
  or to plugin custom event kinds `plugin.<plugin id>.<event id>`. The referenced action must be
  declared in `actions[]` and be read-only (`sideEffect: "read"`, `confirm: false`,
  `binding.entry: "app"`). When a matching event is published, the host invokes the action with
  `{"kind", "atMs", "payload"}` only if the plugin is enabled, passes policy checks and has the
  required permissions granted; execution uses a read-only projection (no kernel facts written, no
  side-effect host ops) and records delivery metadata plus output digest/bytes in
  `data/ops/event-deliveries.json` (0600 on Unix, atomic, latest 100; never output bodies).
  Console → System → Events shows the host event whitelist, subscription availability/permission
  gaps and recent deliveries. Custom-event subscriptions whose publisher plugin is missing or does
  not declare the event are marked `unknown-event`; disabling the publisher marks them
  `event-publisher-disabled`. Built-in sample plugin `task-receipt` subscribes to `task.succeeded`
  and `task.failed`.
- Plugin custom event publishing (extension contract v2): a local JS plugin manifest may declare
  `publishEvents[]` entries `{ "id": "...", "title": "...", "purpose": "...", "permission": "..." }`
  (up to 16 per plugin, unique lowercase-hyphen ids, `title` 1–60 chars, `purpose` 1–200 chars,
  optional `permission` must be listed in `permissions[]`). The full event kind is always
  `plugin.<plugin id>.<event id>` (source-bound namespace, max 128 chars), so a plugin cannot
  publish host events or another plugin's events. Declaring `publishEvents[]` requires
  `runs: "local"`, `main`, `needs.js-runtime` and the `read-local` permission. During an
  action run the injected host op `host.publishEvent(eventId, payloadJson)` queues a publish; the
  kernel validates the declaration, payload (JSON object ≤ 8 KiB), plugin enablement, host
  capabilities, publisher policy (delist/critical advisory), `read-local` plus the event's
  declared permission, and returns the validated events on `publishedEvents` (payload body is
  never serialized). The server event bus publishes them after capability execution (console or
  MCP) and workspace app runs and audits `system.event.publish` (plugin/event ids, payload
  SHA-256/bytes, trigger path — never payload body); read-only subscribers are dispatched as
  above. Instance admins can also publish a declared event on behalf of a plugin via
  `POST /api/console/events/publish` `{ "pluginId", "eventId", "payload" }` (CSRF required; same
  kernel validation and audit; failures are audited as `failure`). `GET /api/console/events` now
  also returns `pluginEvents` (declared custom events with availability/missing permissions and
  trust info), `recentEvents`, and each subscription's `eventSource` (`host`/`plugin` +
  `publisherPluginId`); Console → System → Events renders the custom event catalog, a publish
  form, and recent event-bus records.

### API tokens and webhooks

- Scoped API tokens: instance admins create/revoke tokens in Console → System → Integrations
  (`GET/POST /api/console/integrations/tokens`, `DELETE /api/console/integrations/tokens/{id}`;
  session + instance admin + CSRF, non-admins `403 console.forbidden`). The plaintext `hpat_*`
  token (32 random bytes) is returned exactly once; `data/ops/api-tokens.json` (0600 on Unix,
  atomic, bounded) stores only a domain-separated SHA-256 hash plus metadata (name, hash suffix
  hint, scopes, creator, timestamps, `revokedAtMs` / `lastUsedAtMs`, status). Scopes are a fixed
  allowlist: `events.read`, `webhooks.read`, `tokens.read` (no wildcards or admin scope). Tokens
  expire in 5 minutes–365 days, at most 32 may be active, revocation takes effect immediately,
  and expired/revoked tokens or tokens whose owning account is disabled fail closed. Integration
  endpoints `/api/integrations/v1/events` (`events.read`), `/api/integrations/v1/webhooks` and
  `/api/integrations/v1/webhooks/deliveries` (`webhooks.read`), and
  `/api/integrations/v1/tokens` (`tokens.read`) accept only `Authorization: Bearer hpat_*`,
  never read session cookies, require no CSRF header, and respond `Cache-Control: no-store`;
  they are fully isolated from login sessions, CSRF and `HIVEPOST_MCP_TOKEN`. Creation,
  revocation and authentication outcomes are audited as `integration.token.create/revoke/auth`
  (actor `account` or `service`, never token plaintext or hashes).
- Webhooks: Console → System → Integrations manages subscriptions (`GET/POST
  /api/console/integrations/webhooks`, `POST/DELETE .../webhooks/{id}`, `POST .../rotate-secret`,
  `POST .../test`; instance admin + CSRF). Each subscription stores name, URL, up to 16 event
  kinds (reusing the host event whitelist plus available plugin custom events declared via
  `publishEvents[]`), enabled flag and a `whsec_*` signing secret shown once on create/rotate;
  secrets are sealed with AES-256-GCM using an HKDF key derived from the persisted platform HSM
  key in `data/ops/webhooks.json` (0600, atomic, max 16 subscriptions); lists/audits expose only
  the hash-suffix hint and version. URLs must be `https` or loopback `http` (plain remote HTTP
  is rejected). Published host and plugin custom events append a sanitized event to
  `data/ops/webhook-events.jsonl` (0600, bounded); the in-process worker drains it every 500 ms
  and fans out to matching subscriptions. Pending payloads live in `data/ops/webhook-payloads/`
  and are deleted at terminal state; delivery records keep only metadata, status, HTTP status,
  error code and payload digest/bytes (never payload bodies, response bodies or secrets).
  Requests are signed with `X-HivePost-Signature: sha256=HMAC_SHA256(secret,
  "<X-HivePost-Timestamp>.<body>")`, `X-HivePost-Timestamp`, and JSON body
  `{ "deliveryId", "kind", "atMs", "payload" }`. Failures retry up to 3 attempts with exponential
  backoff (1s/2s), each subscription is limited to 20 attempts per 60-second sliding window
  (excess deliveries wait with 5s backoff), and pending deliveries are capped at 100. Manual test
  deliveries send a signed test request directly without publishing on the event bus. Creation,
  update, deletion, rotation and test actions are audited as `integration.webhook.*` without
  secrets; the integration API exposes subscription/delivery metadata for `webhooks.read` tokens.

### Mail (SMTP)

- Console → Settings → Mail saves the host SMTP service: server host/port, encryption
  (`none` / `starttls` / `tls`), optional username + password (AUTH PLAIN/LOGIN), sender address
  and sender name. The password is stored in `data/console/settings.json` (0600 on Unix), is
  never returned by the API (only `passwordSet`), and is not echoed in errors or audit detail;
  leaving it blank on save keeps the stored value, and clearing the username clears the password.
- "Send test email" posts `POST /api/console/smtp/test` (instance admin + CSRF) and sends a
  plain-text test message through the saved configuration (subject carries the site name), so
  connectivity, TLS and authentication can be verified.
- An optional "notification address" on the same form receives system notices. When a scheduled
  backup fails, the host sends a failure email (subject carries the site name, body carries the
  error code and next steps) through the saved SMTP settings and appends a redacted delivery
  record to `data/ops/notifications.jsonl` (0600, capped history; skipped when SMTP or recipient
  is unconfigured, failed when delivery fails). Console → Settings → Mail lists the latest
  notification records; success/failure notification never changes the original backup result.
- Account emails: creating an account (Admin API or the Users plugin) can include an optional
  email; the host issues a one-time, time-limited invite/set-password token and sends a link
  to `/login?reset=<token>`. The login page has "Forgot password?" → `POST
  /api/auth/password-reset/request` (generic response, rate-limited, sends to the account email
  only) and the same reset form consumes the token via `POST /api/auth/password-reset/confirm`
  (token hashes only in `hivepost_platform.account_action_tokens`, single use, 30 min for resets
  / 7 days for invites; success revokes existing sessions and invalidates other tokens).
  Upgrade events (`system.upgrade.available/succeeded/failed/rollback`) on the event bus are
  dispatched to the notification subscriber (email to the notification address).

### Privacy export

- Self-service export: any signed-in account can call `GET /api/account/privacy/export`
  (or use Account settings → `/account` → "Export my data (ZIP)" / Console overview →
  Account & security → "Export my data (privacy export)") to download
  `hivepost-privacy-export-<username>-<ms>.zip` (`application/zip`, `Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff`, `Content-Disposition: attachment`). Instance admins can
  export a specified account with `GET /api/console/privacy/export?username=<username>`
  (case-insensitive; missing/invalid username returns `400 privacy.subject`, unknown account
  `404 privacy.account-not-found`).
- Archive contents (stored JSON files, 32 MiB limit → `413 privacy.too-large`): `manifest.json`
  (format `hivepost-privacy-export` v1, `subject`, `requestedBy.mode` = `self` /
  `instance-admin`, `generatedAtMs`, file sizes + SHA-256, counts, included/excluded
  declarations), `account.json` (profile, email, status, instance roles, 2FA enabled/updated
  timestamps, account-root registration metadata, device and session metadata without tokens or
  keys), `workspaces.json` (memberships and roles), `content.json` (entries authored by the
  subject with body/fields/terms), `media.json` (metadata for media created by the subject;
  binary objects are not included), and `activity.json` (latest 5000 instance-scope audit events
  performed by the subject, with sensitive detail keys stripped and strings bounded).
- Redaction: password hashes and password material, account action tokens, login throttle and
  challenge tables, TOTP secrets and recovery codes, session token hashes and CSRF tokens,
  device keys and credentials, account-root keys, workspace E2EE ciphertext and keys,
  workspace-scope audit events and other accounts' personal data are never included. Queries
  are scoped to the subject (`account` RLS for self export, `instance` for admin export), and
  every export is audited as `account.privacy.export` (mode, subject, bytes, counts — never the
  archive body).

### Backup and restore

- Console → Settings → Backup: create an encrypted full-site backup, download any backup as a zip,
  or import a backup zip from another site (raw `application/zip` upload, unpacked limit 256 MiB /
  5000 files; absolute/`..`/backslash paths, symlinks, encrypted entries and zip64 are rejected).
- Restore wizard: pick or import a backup, verify it with the backup password (full read-only
  check: manifest/checksums, platform decryption, kernel restore check, workspace object closure),
  then confirm "arrange restore". Planning re-verifies the password, writes
  `backups/.restore-plan.json` (no password stored) and turns maintenance mode on; it never
  touches live data. Backups created by a newer program (higher platform schema or backup
  format version) are refused fail-closed with an explicit upgrade hint in the wizard; a
  restore plan is flagged as expired after 24 hours (re-verify and re-plan instead).
- Execution is offline: stop the server and run

  ```bash
  hivepost-server-ops restore-site <site>/backups/<name> --site-dir <site> --password-file <file>
  ```

  `--database-url` defaults to `config/hivepost.json`. `config/`, `themes/`, `plugins/`, `apps/`,
  `backups/` and `logs/` are kept; only `data/` and the `hivepost_platform` / `hivepost_app_*`
  schemas are replaced. A safety backup is created first (`backups/pre-restore-<ms>`, same password,
  skippable with `--skip-pre-restore-backup`); failures roll back from it automatically. After
  success the restore plan is cleared; data and schema follow the backup, and older versions are
  migrated on the next start (newer backups are refused fail-closed).
- Scheduled backups: Console → Settings → Backup saves a backup plan (`enabled`, interval 1–168
  hours, retention 1–30) and generates copy-ready deployment snippets (systemd service + timer,
  cron, Windows `schtasks`). The console only stores the plan and never stores the password; the
  OS timer invokes `hivepost-server-ops backup-scheduled --site-dir <site> --password-file <file>
  [--retention <n>]`, which takes an exclusive lock, creates `backups/scheduled-<ms>/`, verifies
  it read-only, atomically writes `data/ops/backup-status.json` (whitelisted summary only, 0600),
  then prunes only excess `scheduled-*` backups (manual/uploaded/pre-restore backups and any
  backup referenced by `.restore-plan.json` are never pruned). Failures write a failure status
  with a whitelisted error code and exit non-zero. The backup card shows the plan, next due
  time, last result and stale/failure warnings.
- Manual backup deletion: Console → Settings → Backup lists every backup with a Delete button
  requiring explicit confirmation. `DELETE /api/console/backups/{name}` (instance admin + CSRF,
  `confirm: true`) validates the backup name, only removes a direct legal backup directory under
  `backups/` (path traversal and paths outside the root are rejected with 400), returns 404 when
  missing, and refuses with 409 when the backup is referenced by `backups/.restore-plan.json`.
  `pre-restore-*` safety backups are protected by default: deletion additionally requires
  `confirmProtected: true` (a second confirmation dialog in the UI). Every delete attempt is
  audited as `console.backup.delete` with metadata only (name/size/files/createdAtMs/reason; no
  passwords or file contents); upgrade rollback points and other directories are untouched.
- Retention policy for ordinary backups: Console → Settings → Backup can persist a policy for
  manual, uploaded and manually named backups (keep latest N backups or latest N days; disabled
  or 0 means no automatic cleanup). `GET/POST /api/console/backup-retention` (instance admin;
  writes require CSRF) stores the policy in console settings and audits it as
  `console.backup.retention`; `POST /api/console/backup-retention/preview` is a read-only preview
  of candidates; `POST /api/console/backup-retention/cleanup` (explicit `confirm: true`) deletes
  only matching ordinary backups and audits `console.backup.cleanup`. Protected backups are never
  removed by this policy: backups referenced by `.restore-plan.json`, all `pre-restore-*` safety
  backups, and `scheduled-*` backups (still managed by the scheduled retention above). Cleanup
  takes the scheduled-backup lock and refuses to run while a scheduled task holds it; upgrade
  rollback points are never touched.

### CI and releases

- `.github/workflows/ci.yml` (push to `main` / pull request): `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` against a
  PostgreSQL 17 service (the real-PG integration tests run instead of being skipped), and
  `xtask verify-template`.
- `.github/workflows/release.yml`: builds the server zip on Linux, Windows and macOS. Manual
  dispatch uploads the artifacts; pushing a tag such as `v0.5.0` additionally publishes a GitHub
  Release with `hivepost-server-<version>-<platform>.zip` and its `.sha256` for every platform
  (the macOS arm64 leg is optional so runner capacity outages do not block publishing the other
  platforms). Release `v0.5.0` ships the hot-reloaded route binding table (`config/routes.json`
  multi-host/multi-entry routing with console editor, preview and audit), host-only cross-host
  login handoff, tenant subdomains `{handle}.<base>` and custom domains, the tenant custom-domain
  request workflow (DNS TXT verification + admin approval), the routing/tenant-domain site health
  check with admin handle sync, RSS 2.0 feeds, and the public home/personal-space/profile/studio
  split.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

The name and logo are trademarks of Nesee and are not granted by the license.

*An open-source project by [Nesee](https://nesee.cn).*

---

## 中文说明

**HivePost 是一个开源产品：提供内核、壳与主题/插件/应用运行时——既能跑在服务器上，也能跑在 Agent 上；不同部署之间可以数据连通，连成一个更大的蜂群。**

*一群独立的 Agent，而不是又一个孤岛。*

### 文档

- **[docs/README.md](docs/README.md)**：文档索引（按读者角色）
- [部署与运维手册](docs/deployment.md)：部署形态、安装向导、进程守护、反向代理与 HTTPS、定时任务、备份恢复、升级回滚、监控与安全清单
- [配置参考](docs/configuration.md)：站点目录、`config/hivepost.json` 字段、启动参数、`HIVEPOST_*` 环境变量全表、`data/` 运行时文件、平台 schema 与日志
- [扩展开发指南](docs/extensions.md)：主题 / 插件 / 应用清单契约、能力与权限、动作与公开页、事件、自定义块、签名与发布者信任、生命周期
- [HTTP API 与路由](docs/api.md)：会话与 CSRF 约定、错误码、页面路由、API 分组（控制台 / 成员 Agent / 创作台 / 集成 / MCP / 指标）
- [架构基线](docs/architecture-baseline.md)：参考系、数据平面、架构契约、升级系统、完成判据与代码位置
- [开发进度账](docs/journal.md)：切片进度记录

### 是什么

HivePost 是 Nesee 开源的产品，用于构建 Agent 与服务器软件，提供四块能力：

- **内核**：小而稳定的核心——事件日志、清单、布局、插件宿主、保险柜、备份/同步原语、能力/动作闸、发布者注册表。
- **壳**：桌面壳、工作台与宿主壳同样开源，**下载即用、可改**；主题、插件、应用装进壳里。
- **主题 / 插件 / 应用**：呈现与能力以包的形式加入，不写死在核心里。
- **服务器平台底座**：账号、多工作区、应用包、配额、多租户、实例备份恢复等归 HivePost，**不归任何单一产品**。

构建在 HivePost 上的产品保留自己的产品域、主题、场景与插件；壳与平台底座保持共享、开源。

### 多端运行，连成一个蜂群

| 形态 | 是什么 | 状态 |
| --- | --- | --- |
| **桌面** | 内核 + 壳 + 主题/插件/应用跑在桌面端。 | 内核、通用壳资产与宿主 HTTP API 已就绪；桌面壳正在迁入本仓 |
| **服务器** | 内核 + 壳 + 平台底座，面向多工作区与客户端。 | 内核、通用壳与服务器宿主（`packages/server`，含站点目录安装向导）已就绪；产品经 `ServerProduct` 扩展 |
| **互联** | 不同部署互相打通数据与工作，组成更大的蜂群。 | 路线图 |

### 工作方式

- **小内核**：运行时、插件宿主、调度、状态、同步、发布，都在一个存在感很低的核心里。
- **壳与主题**：壳负责应用框架；主题负责布局、样式与可调设置；插件提供能力扩展。
- **互联只给最小信封**：桌面↔服务器、Agent↔服务器、Agent↔Agent、服务器↔服务器借鉴 MCP / A2A 与 AP2 式授权思路分层；内核只带最小信封，业务语义归应用/插件。
- **天生相连**：不同 HivePost 部署可以互相寻址、交换数据与工作，同时各自保持独立。

### 快速开始（站点目录，WordPress 式）

```bash
cargo build -p hivepost-server --bins
./target/debug/hivepost-server --site-dir /srv/hivepost --port 4318
```

打开 `http://127.0.0.1:4318/`：未安装站点会进入安装向导（测试 PostgreSQL 连接 → 自动迁移 → 建首位管理员与默认工作区 → 写入 `config/hivepost.json`），完成后在同一进程内切到已安装站点。站点拥有的内容都在站点目录下：

```text
<站点>/
  config/hivepost.json    # 安装向导生成（databaseUrl / listen / siteName），升级不动它
  data/  themes/  plugins/  apps/  backups/  logs/
```

升级只替换程序与内置资产，`config/` 与 `data/` 保持原样；没有 `config/hivepost.json` 即视为未安装；配置损坏时启动 fail-closed。

### zip 发行包与覆盖升级

```bash
cargo run -p xtask -- package-server --profile release
# 产物：release/server/hivepost-server-<版本>-<平台>.zip（附 .sha256）
```

zip 解压即是可运行站点目录：`hivepost-server` / `hivepost-server-ops`、`VERSION`、`README.txt`、内置官方 `plugins/`、示例配置 `config/hivepost.example.json`、示例主题 `themes/hivepost-sample/`、示例应用 `apps/hivepost-sample/`，以及空的 `data/`、`backups/`、`logs/`。前端页面与默认主题编译在程序内，随程序升级。

在解压目录里直接运行 `hivepost-server`（无需参数）：exe 所在目录含 `config/` 与 `plugins/` 时自动作为站点根。覆盖升级：停服 → 把新 zip 解压覆盖到同一目录（覆盖程序、`VERSION`、`README.txt`、`config/hivepost.example.json`、内置 `plugins/` 与示例主题/应用）→ 重新启动。`config/hivepost.json`、`data/`、`backups/`、`logs/` 与用户新增的主题/插件/应用不在 zip 里，原样保留。启动自动迁移：站点状态（`data/site-state.json`，`hivepost_host::site_upgrade` 版本化站点迁移；降级启动 `site.version-ahead` 与数据超前 `site.state-ahead` 均 fail-closed）、数据库 schema（连接时自动应用待执行迁移，带校验和与锁）、内核状态（`align_state`）。

**更新检查（升级系统 4A）**：控制台「系统 → 更新」（仅实例管理员）展示当前版本、站点数据 schema、目标平台、更新通道（`stable` / `security`）、更新签名信任根与官方更新源配置状态，以及最近一次检查结果（存 `data/ops/update-state.json`，0600、原子写）。`POST /api/console/updates/check` 先校验签名更新清单 `update-manifest` v1（渠道、版本、`minFromVersion`、`schemaRange`、目标平台、包 SHA-256/大小、更新日志、`publishedAt`，以及对去掉 `signature` 后的清单做 JCS 规范化后的 Ed25519 签名）；清单来源为粘贴的离线清单或从 `HIVEPOST_UPDATE_FEED_URL` 拉取，受信任的官方更新公钥来自 `HIVEPOST_UPDATE_PUBLIC_KEY`（SPKI base64url，逗号分隔可配多把）。错签名/缺签名一律拒绝（`update.signature`）；降级（`update.downgrade`）、最低来源版本不足（`update.source-too-old`）、站点 schema 不在区间（`update.schema-range`）、站点数据超前（`update.state-ahead`）、通道/平台不符、以及已安装扩展不兼容（插件 `hostVersion`、平台应用 `platformVersion`）会阻断或拒绝更新（阻断时状态 `blocked` 并列出阻断项）。每次检查写审计 `system.update.check`（只记元信息，不记更新日志正文与密钥）；新版本首次可用时只公告一次 `system.upgrade.available`。本切片负责发现与校验；下载、暂存、应用、重启切换与自动更新闭环已在 4C–4G 落地（见下文）。

**回滚点（升级系统 4B）**：控制台「系统 → 更新」同时管理宿主内部回滚点（仅实例管理员 + CSRF），存于 `data/ops/rollback-points/<pointId>/`（0600、原子写、最多保留 5 个，超出淘汰最旧）：每个回滚点 = 数据库逻辑快照（`database.bin`，复用备份引擎的平台表 + 应用数据闭包导出）+ 站点文件快照（`files.bin`：`VERSION`、`config/`、`themes/`、`plugins/`、`apps/`、`data/` 本机状态；排除 `backups/`、`logs/`、`updates/`、`data/ops/rollback-points/` 与宿主密钥）+ 带 MAC 的 `manifest.json`。快照先 gzip 再用 AES-256-GCM 加密，密钥经 HKDF 从宿主本机临时密钥 `data/ops/rollback-key` 派生（32 字节随机 hex、0600、首次使用生成；仅宿主进程持有，API/审计/状态永不回显，也不进入用户备份 zip）；清单用同源 HMAC-SHA256 MAC 防篡改。接口：`GET/POST /api/console/updates/rollback-points`、`GET/DELETE .../{id}`、`POST .../{id}/verify`（解密 + 清单 MAC + 快照摘要 + 结构 + 文件路径校验；篡改返回 `rollback.corrupt`，宿主密钥缺失返回 `rollback.key`）、`POST .../{id}/restore`。恢复先完整校验快照，再自动开启维护模式并在结束后还原恢复前维护状态；文件替换按快照覆盖并移除快照外的新增文件（排除目录保持不动），数据库在单事务内清空现有平台/应用 schema 并按快照重建（失败整事务回滚）；任一阶段失败会回退已替换的站点文件并返回 `rollback.restore`；恢复完成后建议重启服务。所有操作审计 `system.upgrade.rollback`（`detail.op = create|verify|restore|delete`，仅元信息）。更新检查视图内嵌 `rollback` 摘要（能力、宿主密钥就绪、数量与最近回滚点），升级引擎据此在应用更新前自动创建回滚点（见 4C-1）。

**升级准备与自动升级回滚点（升级系统 4C-1）**：`POST /api/console/updates/upgrade/prepare` 先重新执行 4A 全量门控（验签、通道/平台、降级、`minFromVersion`、站点 schema 区间/超前、已安装扩展兼容），再原子占位升级锁与事务文件 `data/ops/upgrade-transaction.json`（`create_new`、0600；schema 1：令牌、阶段、版本、包哈希、密钥指纹、准备前维护状态），自动开启维护模式（`站点正在升级，请稍候。`）并在下载/应用任何内容之前自动创建 `trigger: "upgrade"` 回滚点。已有升级事务返回 `409 upgrade.in-progress`；扩展不兼容返回 `409 update.incompatible` 并附 `blockers`；已是最新返回 `409 upgrade.not-available`；创建回滚点或切换维护模式失败会完整撤销准备（删除事务文件、恢复维护状态）。审计 `system.upgrade.start`（成功/失败，含阶段与元信息）与 `system.upgrade.rollback`（`op: create`、`trigger: upgrade`）。`POST /api/console/updates/upgrade/abort` 恢复准备前的维护状态（开关与自定义文案）、清除事务文件并保留已创建的升级回滚点；审计 `system.upgrade.fail`（`reason: aborted`，无进行中事务时返回 `409 upgrade.none`）。`GET /api/console/updates` 内嵌 `upgrade: { inProgress, transaction }`（不回显令牌）。控制台「系统 → 更新」新增「升级准备」卡（目标版本、升级回滚点、取消按钮），可用更新时提供「开始升级准备（自动创建回滚点）」；下载、暂存、应用、重启切换与健康检查已在 4C-2/4C-3/4D 落地（见下文）。

**更新包 staging（升级系统 4C-2）**：`POST /api/console/updates/upgrade/stage` 从升级事务记录的 `package.url` 下载更新包，`POST /api/console/updates/upgrade/stage/upload` 上传离线更新包（`Content-Type: application/zip`，该路由与备份导入是仅有的两个 zip 例外）；两者要求事务处于 `rollback-point-ready`，严格校验包大小（`409 upgrade.package-size`）、SHA-256（`409 upgrade.package-hash`，必须与验签清单一致）与 ZIP 结构（`409 upgrade.package`：拒绝路径穿越/绝对路径/重复条目/不支持的压缩方式/ZIP64/压缩炸弹/缺少 `VERSION` 或 `hivepost-server` 程序、禁止携带 `config/hivepost.json` 与 `data/`、`backups/`、`logs/` 内容），通过后原子写入 `updates/staging/<版本>/package.zip` 并把事务推进到 `package-staged`（记录来源 `feed`/`offline`、字节数、摘要、条目数、解压总大小、暂存时间）；失败不改变事务阶段，可重试；已有暂存返回 `409 upgrade.state`；无清单地址时 `409 upgrade.source`；源错误 `502 upgrade.fetch`。取消升级准备会同时清理 `updates/staging/<版本>` 并保留升级回滚点。审计 `system.upgrade.start` 记录 `stage: package-staged` 成功与 `stage: staging` 失败（仅元信息）。控制台「升级准备」卡新增「下载并暂存更新包」「离线更新包」上传与暂存结果展示；解包替换、重启切换与健康检查已在 4C-3/4D 落地（见下文）。

**解包校验、应用与失败自动回滚（升级系统 4C-3）**：`POST /api/console/updates/upgrade/unpack` 对暂存包重验 SHA-256 后解出 stored/deflate 条目（校验解压大小与 CRC-32），原子解包到 `updates/unpacked/<版本>/` 并校验资产（`VERSION` 含目标版本、内置插件清单可解析、示例配置与主题 JSON 合法、不得含 `updates/` 等受保护路径）；`POST /api/console/updates/upgrade/apply` 把解包文件覆盖到站点（`config/hivepost.json`、`data/`、`backups/`、`logs/`、`updates/` 跳过；程序文件带改名回退以支持运行中替换），随后执行健康检查（站点配置/状态可读、已装插件清单与主题 JSON 合法、宿主健康检查无 error）；成功则事务进入 `applied`（待重启）、还原维护状态、清理暂存与解包目录并审计 `system.upgrade.success`；失败则自动回滚到升级回滚点、清除事务、审计 `system.upgrade.fail`（`reason: apply-failed`）与 `system.upgrade.rollback`（`op: restore`、`auto: true`）并返回 `upgrade.apply-failed`；`applied` 事务禁止取消（409 `upgrade.state`），下次开始升级准备时自动收尾。控制台新增「解包并校验」「应用到站点」与已应用待重启提示；发布切换与重启已在 4D 落地（见下文）。

**发布目录与切换协议（升级系统 4D-1）**：新增 `packages/server/src/platform/deployment.rs` 识别部署形态（站点目录 / systemd / 容器；`HIVEPOST_DEPLOYMENT=site|systemd|container` 可显式覆盖，自动识别容器标记与 systemd `INVOCATION_ID`/`JOURNAL_STREAM`），把校验通过的更新包安装到不可变发布目录 `releases/<版本>/`（先写临时目录再替换、跳过受保护用户路径、Unix 上恢复 `hivepost-server*` 可执行位），并维护 `current` 指针（Unix 为相对符号链接、原子 rename 切换；Windows 为目录联接）。`POST /api/console/updates/upgrade/apply` 在应用站点文件并通过健康检查后安装 `releases/<目标版本>/`（写入事务 `release` 字段，自动回滚时清理）。`POST /api/console/updates/upgrade/switch` 要求事务处于 `applied`，把 `current` 切换至 `releases/<目标版本>/`、事务进入 `switched`、清理超过 5 个的旧发布（永不删除 current 指向的发布）并审计 `system.upgrade.success`（`stage: switched`）。容器与 systemd 形态不原地修改文件：`apply`/`switch` 返回 `409 upgrade.manual-deploy` 并给出重建镜像或部署后 `systemctl restart` 的提示；`GET /api/console/updates` 新增 `deployment: { form, inPlaceUpgrade, restartMode, currentRelease, releases, guidance }`。回滚点文件快照排除 `releases/` 与 `current`，恢复后按恢复出的 `VERSION` 重新对齐 `current`。控制台「系统 → 更新」新增「部署形态」卡与「切换到新发布」按钮；Unix 自重启与 Windows updater helper 已在 4D-2 落地（见下文）。

**跨平台重启协议（升级系统 4D-2）**：`POST /api/console/updates/upgrade/switch` 同时负责重启服务。Unix 上先原子切换 `current` 符号链接，再以原参数加 `--site-dir` 拉起新发布目录中的服务端程序并注入 `HIVEPOST_RESTART_GRACE_MS`（新进程在旧进程退出期间重试绑定监听地址），事务记录 `restart: { mode: "self", launchedPid }`，旧进程写完响应后优雅退出（1.5 秒兜底强制退出）。Windows 上先写 `data/ops/upgrade-restart-plan.json`（0600）并独占持有 `data/ops/upgrade-restart.lock`，再启动分离的 updater helper（`hivepost-server __hivepost-upgrade-helper --plan <文件>`）后退出；helper 等待重启锁释放（即旧进程退出）后把 `current` 目录联接切到 `releases/<版本>/`，以日志重定向拉起新程序并写 `data/ops/upgrade-restart-result.json`（失败时把事务由 `switched` 回退为 `applied`）。新进程启动时 `finalize_restart_on_boot` 识别 `switched` 事务且 `current` 指向目标发布，清理事务、裁剪旧发布、标记重启结果并审计 `system.upgrade.success`（`stage: restarted`，系统身份）；`upgrade.lastRestart` 暴露最近重启结果。控制台「系统 → 更新」展示重启进度/结果并在重启后自动刷新。集成测试 `tests/upgrade_restart.rs` 覆盖 helper 等待锁/切换/拉起/失败回退与完整切换-重启-收尾链路。

**扩展更新管道（升级系统 4E）**：`packages/host/src/extension_update_manifest.rs` 定义签名 `extension-update-manifest` v1（通道 `stable`/`security`、`publishedAt`、`extensions[]`：`kind`（plugin/theme/app）、`id`、`version`、可选 `minFromVersion`/`requiresHost`、`package { sha256, sizeBytes, url? }`、`releaseNotes`；Ed25519 签名复用官方更新公钥 `HIVEPOST_UPDATE_PUBLIC_KEY` 验签、fail-closed）。`packages/server/src/platform/extension_updates.rs` 提供控制台接口（仅实例管理员 + CSRF）：`GET /api/console/updates/extensions`、`POST .../check`、`.../stage`、`.../upload?kind=&id=&version=`（`application/zip` 上传例外）、`.../apply`。检查支持离线清单或 `HIVEPOST_EXTENSION_FEED_URL`，对比已安装插件（内核状态）/主题（主题视图）/应用（`server_apps`）版本，执行 `requiresHost`、`minFromVersion` 与降级门控，状态写 `data/ops/extension-update-state.json`（0600、原子写）并审计 `extension.update.check`；`GET /api/console/updates` 内嵌 `extensionUpdates` 摘要。暂存按 `package.url` 下载或上传离线 zip，校验大小与 SHA-256，严格解包（仅 stored/deflate、CRC-32、路径/大小/条目上限、禁止保留目录与重复条目）并按类型校验（插件清单与发布者验签、主题 `theme.json`、签名应用包），原子写入 `updates/extensions/<kind>/<id>/<version>/`，审计 `extension.update.start`/失败 `extension.update.fail`。应用支持单项或最多 16 项批量（批量逐项执行、失败不中断并返回逐项结果）：插件走内核 `stage_update_from_path` + `confirm_update`（新增权限或信任重置需 `confirmPermissions: true`，否则返回 `409 extension.permissions-unconfirmed` 并附 `permissionsAdded`/`trustReset`；插件 `keeps` 数据保留，更新后插件停用需显式重新启用）；主题先备份再原子替换并做装配校验（失败回退），保留 `data/themes/state.json`；应用复用签名应用包升级通道 `apply_package_from_dir`（破坏性迁移返回 `extension.destructive-confirm`，仍走需升级前备份的运维 CLI）；成功后清理暂存并审计 `extension.update.success`。控制台「系统 → 更新」新增「扩展更新」卡：扩展更新源状态、离线清单检查、逐项下载暂存/离线上传/应用、新增权限确认弹窗与已暂存批量应用。

**更新通知与站内提醒（升级系统 4F-1）**：升级与扩展更新生命周期统一经宿主事件总线通知：应用更新成功发布 `system.upgrade.succeeded`，应用失败发布 `system.upgrade.failed`，自动回滚成功再发布 `system.upgrade.rollback`；扩展更新逐项发布 `extension.update.succeeded` / `extension.update.failed`（已加入 `HOST_EVENT_KINDS` 白名单，插件可只读订阅）。既有订阅者按事件发送 SMTP 通知（未配置 SMTP/通知邮箱时记为 `skipped`）。新增 `packages/server/src/platform/notices.rs`：站内系统提醒落盘 `data/ops/system-notices.json`（schema 1、0600、原子写、最多 50 条），事件总线为上述更新事件自动追加脱敏提醒（版本号、阶段、扩展 id、错误码，不含令牌/正文）；`GET /api/console/updates` 新增 `notifications`（最近更新发信记录）与 `notices`（未读数 + 最近提醒），`GET /api/console/agent` 新增 `notices`。新增保护接口 `POST /api/console/notices/{notice_id}/read` 与 `POST /api/console/notices/read-all`（仅实例管理员 + CSRF，不存在的提醒返回 404 `notice.not-found`，审计 `system.notice.read`）。控制台更新页新增「更新通知」卡（站内提醒、全部/单条标记已读、最近发信记录），Agent 页新增「系统提醒」卡；中英词条同步。

**维护窗口与自动安全更新开关（升级系统 4F-2）**：`console/settings.json` 的 `updates` 扩展为 `{ channel, autoSecurityEnabled, maintenanceWindow }`：自动安全更新默认关闭，只有实例管理员可通过新增保护接口 `POST /api/console/updates/settings`（仅实例管理员 + CSRF）显式开启；`maintenanceWindow` 为 UTC 周计划（`enabled`、`weekdays` 1=周一…7=周日、`startMinute` 0–1439、`durationMinutes` 15–720，可跨午夜），默认未启用（未启用时不限制时间，启用后自动安全更新只在窗口内运行）。非法通道返回 `400 update.channel`、非法窗口返回 `400 update.window`；保存写入 `console/settings.json`（0600）并审计 `system.update.settings`（不记敏感值）；更新通道切换保留自动安全更新开关与维护窗口设置；旧设置或损坏值安全归一化为稳定版/关闭/默认窗口。`GET /api/console/updates` 新增 `settings`、`window: { enabled, allowedNow, inWindow, timezone: "UTC", nextStartAtMs, windowEndsAtMs }`，`autoUpdate` 变为 `{ supported: true, enabled, channel: "security", onlySecurity: true, windowEnabled, windowAllowsNow }`；控制台「系统 → 更新」新增「自动安全更新与维护窗口」卡（显式开启确认对话框、开关、UTC 星期/开始时间/持续时长表单、窗口运行态与下次窗口展示）并同步中英词条；自动安装执行任务已在 4F-3 落地（见下文）。

**自动安全更新任务（升级系统 4F-3）**：新增内置任务 `update.auto`（每小时检查一次，仅当 `updates.autoSecurityEnabled = true` 时启用；默认关闭、仅实例管理员可显式开启）；维护窗口启用时仅在窗口内允许执行，窗口外 `task-run` 跳过（`skippedReason: outside-maintenance-window`），显式 `--task update.auto` 同样受窗口约束。任务实现 `updates::run_auto_security_in_ops`：在 ops 进程构造最小平台状态，只从官方源 `HIVEPOST_UPDATE_FEED_URL` 拉取签名清单并强制 `security` 通道（`stable` 清单跳过且不落任何副作用），执行完整 4A 门控（验签/平台/降级/最低来源版本/站点 schema/扩展兼容；阻断记 `update.incompatible` 并失败）；通过后复用升级准备（升级锁事务 `trigger: "auto"`、维护模式、自动创建 `trigger: upgrade` 回滚点）、暂存（官方源下载）、解包校验与应用（含发布目录安装、健康检查与失败自动回滚），审计为 `system` 身份（`system.update.check`、`system.upgrade.start`、`system.upgrade.rollback`、`system.upgrade.success/fail`，阶段记录带 `auto: true`，请求 id 固定 `auto-security-update`）；应用成功发布 `system.upgrade.succeeded` 并写站内提醒；状态记录 `data/ops/update-state.json` 的 `autoLastAttempt`（失败后同版本 6 小时冷却）。应用后事务进入 `applied`（文件与 `releases/<version>/` 已安装、健康检查通过），并写入切换重启请求交由服务端自动收尾到 `switched`/`restarted`（见 4G-1）。更新页展示最近自动安全更新结果与「自动安全更新」触发标记；`GET /api/console/tasks` 含 `update.auto` 描述与「最近自动安全更新」状态；集成测试 `tests/upgrade_auto.rs` 覆盖默认关闭、仅 security 通道、错签名拒绝、维护窗口外跳过、窗口内全链路自动应用到 `applied`（回滚点/系统审计/事件/提醒）与已有事务跳过。

**自动安全更新闭环到 switched（升级系统 4G-1）**：`update.auto` 应用成功（事务 `applied`、`trigger: auto`、`channel: security`、部署形态 `site`）后，ops 进程原子写入 `data/ops/upgrade-switch-request.json`（schema 1、0600，含事务令牌、目标版本、`requestedAtMs`、来源 `auto`）。服务端启动平台路由后挂载轻量 watcher（轮询间隔由 `HIVEPOST_SWITCH_REQUEST_POLL_MS` 控制，默认 2000ms，`0` 关闭供测试使用）：仅当请求与当前事务匹配（阶段 `applied`、`trigger: auto`、`security` 通道、令牌与目标版本一致、部署形态为站点目录、24 小时内未过期）时消费请求（先删除请求防重入），以系统会话（`actorType: system`、`auto: true`、固定请求 id `auto-switch-request`）调用与 `POST /api/console/updates/upgrade/switch` 相同的切换实现：Unix 自重启 / Windows updater helper，新进程启动时 `finalize_restart_on_boot` 收尾到 `restarted`（审计 `stage: restarted` 且 `trigger: auto`、`auto: true`）。无效/过期/部署形态不符/不匹配请求删除并审计 `system.upgrade.switch-request`（failure），不重试、不改动事务；切换失败保留 `applied` 并留下切换失败审计；应用失败回滚、取消、新的升级准备、手动切换、启动收尾与回滚点恢复都会清理或使旧请求失效。`GET /api/console/updates` 的 `upgrade.switchRequest` 暴露待切换请求摘要（不回显令牌），更新页显示「已请求切换重启」状态；集成测试 `tests/upgrade_switch_request.rs` 覆盖无效/过期/不匹配请求丢弃与审计、有效请求触发真实切换重启并由新进程系统身份收尾，`tests/upgrade_auto.rs` 断言切换请求文件（schema/0600/令牌/字段）以及关闭/非 security/错签名路径不产生请求。

**更新导航红点与待切换发布提示（升级系统 4G-2）**：新增轻量接口 `GET /api/console/updates/badge`（仅实例管理员，普通成员 403），并在 `GET /api/console/overview` 内嵌 `updateBadge`：返回是否有可用更新（含版本）/被阻断更新（含阻断数）/待切换发布（事务 `applied`）/待重启（事务 `switched`）/待处理切换请求/升级事务阶段与目标版本/未读更新提醒数/关注计数与色调，不泄露令牌、密钥或路径。控制台侧栏「系统 → 更新」显示红色/警示数字徽标；控制台任意页面顶部在有待切换/待重启发布时显示醒目横幅与「前往更新页」入口；进入控制台、进入更新页、执行更新/回滚/扩展动作、标记提醒已读与重启收尾后都会刷新徽标；更新页在存在待处理自动切换请求时自动定时刷新。补中英词条与 CSS。

**回滚入口强化与维护窗口本地时区显示（升级系统 4G-3）**：回滚点恢复成功后清理当前升级事务与待处理切换请求（切换请求同样从回滚点快照排除），响应 `restored.health` 返回恢复后健康检查摘要（总体状态、站点配置/状态/插件/主题检查 + 脱敏后的站点健康检查项、`failedChecks`、`restartRecommended`，不回显连接串/口令/密钥/路径），`restored.upgradeCleared` 返回 `{ transactionRemoved, switchRequestRemoved }`；审计 `system.upgrade.rollback` 的 restore 记录新增 `healthStatus`、`healthFailedChecks`、`healthCheckCount`、`upgradeTransactionRemoved`、`switchRequestRemoved`、`restartRecommended`。控制台恢复确认对话框改用明确的分项确认（数据库/站点文件/`current` 发布对齐/清理事务与待切换请求/重启建议）；回滚点卡标记「当前升级事务回滚点」，升级回滚点提供「一键恢复升级前状态」，恢复后展示恢复结果、健康检查与下一步指引；升级准备卡同步展示关联回滚点并提示恢复入口。维护窗口存储与后端计算保持 UTC（API 不变），控制台将配置的星期/开始时间/时长与「窗口开放中/下次窗口」按浏览器本地时区显示并同时标注 UTC 等价值；设置表单按本地时区填写、保存时换算回 UTC 周计划（正确处理跨日与星期位移；换算使用当前浏览器偏移，存储的 UTC 计划始终为准）；补中英词条；后端窗口计算单测与回滚点恢复健康检查/审计/清理请求测试覆盖。

### CI 与发布

- `.github/workflows/ci.yml`（推 `main` / PR）：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`（接 PostgreSQL 17 service，注入 `HIVEPOST_TEST_ADMIN_DATABASE_URL`，真实 PG 用例全部实跑）、`xtask verify-template`。
- `.github/workflows/release.yml`：在 Linux / Windows / macOS 三平台构建服务器 zip（macOS arm64 臂为可选，runner 容量不足时不阻塞其余平台发布）；手动触发只上传产物，推 `v*` tag（如 `v0.5.0`）时额外创建 GitHub Release，附三平台的 `hivepost-server-<版本>-<平台>.zip` 与 `.sha256`。`v0.5.0` 包含热加载路由绑定表（`config/routes.json` 一后端多主机/多入口与路由控制台编辑/预览/审计）、host-only 主机间登录交接、租户子域 `{handle}.<base>` 与自定义域、租户自定义域申请单（DNS TXT 验证 + 管理员审批）、路由/租户域站点健康检查与管理员同步 handle、RSS 2.0 订阅源，以及公开首页/个人空间/资料页/创作台路由拆分。

只有一个登录页 `/login`：实例管理员登录后进入站点控制台 `/console`（仅实例管理员可进，普通成员访问会被送回自己的公开个人空间 `/space/{handle}`），普通成员登录后进入自己的公开个人空间 `/space/{handle}`（handle 默认由登录用户名生成、可自定义；本人登录时页面显示「进入工作区」「创作台」与「账户设置」入口）。账号与安全已从旧工作区应用拆出到登录后可访问的 `/account`（账户设置：修改口令、TOTP 两步验证、隐私与数据导出；管理员与普通成员均可访问且仅本人数据；沿用严格 CSP 外置脚本/样式、`no-store`，未登录 302 `/login?next=%2Faccount`）；`/workspace` 承载工作区、Agent 工作台、首次体验与保险柜视图，不再显示账号与安全面板，并提供 `/workspace` ↔ `/account` ↔ `/studio` 导航（控制台侧栏、总览账号卡与命令面板同步提供「账户设置」入口）。`/studio` 为登录后可用的成员创作台（页面与 `/api/studio/*` 作者权限 API，仅本人内容，详见「类型化内容与公开内容页」）。公开站点首页为 `/`（主题渲染，展示最新已发布内容；`/c/*` 内容页与 `/p/*` 插件公开页继续作为公开服务面），无需登录即可访问；`/workspace` 与 `/account` 需要登录；登录 `next` 白名单为 `/workspace`、`/console`、`/account`、`/studio`；强制改密跳转 `/account?onboarding=password`（受限会话可打开 `/account` 页面，其他接口仍返回 403 `auth.password-change-required`）；旧 `/app` 与 `/admin` 保持 404。控制台左栏 总览 / 内容 / 媒体 / 外观 / 扩展 / 设置；插件视图支持只读桥与受控写桥（如「用户管理」的 `users.manage`：仅实例管理员可用，每次写操作由宿主弹出确认对话框并沿用平台审计）；「扩展」页对已安装插件展示来源（官方内置/市场/侧载/自建）、验签状态与判定、发布者、产物 SHA-256 摘要、自动更新开关、下架/安全公告与降级标记，提供权限与授权面板（逐项授予/拒绝/撤销，授予时由内核按推荐档位处理）以及带确认对话框的卸载（撤销所有工作区启用/授权、保留数据）；设置含站点资料、使用模式（个人/团队/空白三档，带界面预览卡片，默认个人，可随时切换且不删除迁移数据）、邮件（SMTP 服务器/端口/加密方式/用户名与密码/发件人，密码只写不回显，可发送纯文本测试邮件）、维护模式、备份（定时备份计划与部署配置生成、备份状态、立即生成加密整站备份、下载已有备份 zip、恢复向导：导入备份 zip / 口令校验 / 安排恢复，仅实例管理员）、账号与安全（可选 2FA：TOTP 二维码绑定/重新绑定/停用，启用后登录需输入验证码）、关于；系统另有「站点健康」页：一键检查 PostgreSQL、数据目录可写性、SMTP 与通知接收邮箱、定时备份状态与维护模式，给出总体状态（正常/需要留意/存在异常）、各检查项摘要与处理建议，响应不泄露连接串/口令/配置细节；「任务」页：展示内置宿主任务、启用/到期状态、最近运行与统一外部定时器命令并列出最近事件；「审计」页：查看实例与当前工作区的管理操作记录（时间、范围、操作者、动作、结果、目标、详情），支持动作前缀筛选与按 id 倒序分页加载，仅实例管理员可见；`Ctrl/⌘ K` 命令面板与亮/暗切换；控制台样式收敛为亮/暗语义设计令牌（颜色、间距、圆角、字号、阴影与层级），主要数据视图（总览、内容、媒体、备份、设置等）统一使用骨架屏加载态并支持完成/错误重试切换；设置页支持分类与设置项关键词搜索（中英词条同步匹配、分类命中提示与空态提示），不影响原有分类切换与保存流程；内容、媒体与备份列表支持批量操作（当前列表多选/全选与批量工具栏，批量发布/撤回/归档/删除，删除类操作二次确认与恢复前安全备份二次确认，逐项顺序执行、失败汇总弹窗并复用既有单项接口与审计）；外观页为主题列表展示服务端生成的无脚本 SVG 缩略图（`GET /api/themes/{id}/screenshot`），并提供「预览」入口打开候选主题预览（`GET /api/themes/{id}/preview`，按该主题的 `publicLayout` 与已保存设置渲染示例内容，不切换当前启用主题，带 noindex、no-store 与严格 CSP）。旧 `/admin` 与 `/app` 页面及资源已移除（旧地址 404），静态资源位于 `/assets/`。维护模式开启后，非实例管理员访问页面返回 503 维护提示页、调用接口返回 503 `site.maintenance`、登录页显示维护公告（仅实例管理员可切换）。站点名称（安装向导写入 `config/hivepost.json` 的 `siteName`，可在控制台设置里覆盖）统一显示在登录页、工作区页面与控制台标题。

- 界面中英：内置 `web_app/i18n.js` 双语层（安装页以 `/i18n.js` 提供），语言偏好存 `localStorage`（`hivepost.lang`），控制台顶栏、登录页、安装向导与工作区状态栏均可切换中/英；静态文案、表单占位、标题与 aria 标签自动翻译，词典已覆盖控制台/登录/安装/工作区的长尾文案与错误提示，并支持 `{name}` 占位模板（如「每 {n} 小时」「最近 {shown} 条（共 {total} 条）」）翻译拼接句、计数、状态徽标与确认对话框，原生 `confirm`/`alert` 也会本地化；未收录文案回退中文。内容多语言仍由插件负责。
- 工具与 MCP：控制台「管理 → 工具」列出已安装插件清单声明的能力动作（`actions[]`），展示副作用、所需权限与可用性；并内置只读宿主工具（`host__system-health` 站点健康、`host__audit-query` 审计查询、`host__backup-status` 备份状态、`host__users-list` 账号列表，复用现有宿主服务）；控制台「试运行」或 MCP `tools/call` 都只先登记待确认调用，在「待确认调用」中批准后才执行，拒绝或过期会清理输入载荷。设置环境变量 `HIVEPOST_MCP_TOKEN` 后启用兼容 MCP 的 `POST /mcp` 端点（Bearer 令牌；`initialize` / `tools/list` / `tools/call` / `resources/*`），只暴露当前可用的动作（工具名 `<pluginId>__<actionId>`）；`tools/call` 等待控制台确认（请求头 `x-hivepost-wait-ms`，默认 30 秒、上限 300 秒），超时先返回 `pending_confirmation`，批准后自动执行并把结果返回调用方。平台审计记录 `capability.request/approve/deny/execute` 元信息，不记录输入/输出正文。

### 公开只读页

- 插件清单可声明 `publicPages[]`：`{ "path": "/p/<路径>", "title": "...", "action": "<动作 id>" }`（每插件最多 8 项，路径限定在 `/p/` 命名空间）。声明公开页需同时声明 `needs.public-entry`（按映射同时声明 `network` 权限），且必须是声明 `main` 与 `needs.js-runtime` 的本机插件；引用的动作必须只读（`sideEffect: "read"`、`confirm: false`、`binding.entry: "app"`）。
- 宿主提供无需登录的 `GET /p/<路径>`：公开服务层匹配路由，检查插件启用状态、宿主能力、发布者策略与所需权限（`network` + `read-local` + 动作权限），再以 `{"path": "/p/<路径>"}` 调用只读动作。未声明、未启用、策略阻断或未授权统一 fail-closed 返回主题化 404（不跳登录）；维护模式返回 503 维护提示页。
- 动作返回结构化页面文档（`title`、可选 `description`、最多 50 个区块，全部来自统一块注册表：`heading` / `paragraph` / `list` / `cards` / `note` / `quote` / `code` / `definitions` / `links` / `image`）。正文块与当前主题的 `publicLayout`（`schema: 1`，节点 `stack` / `heading` / `text` / `page`，占位符 `{{site.name}}`、`{{theme.name}}`、`{{page.title}}`、`{{settings.<key>}}`；主题未声明时使用内置默认外壳）共用同一套校验/迁移/服务端渲染路径；`stack` 只允许布局节点（1–16 个子节点，嵌套深度 ≤ 6），语义块不能放进 stack，`page` 仅在外壳布局树中允许。全部文本 HTML 转义，响应带严格 CSP（无脚本、仅同源外置样式表 `/assets/public.<hash>.css`）与 `Cache-Control: no-store`。
- 内置示例插件 `public-notice` 声明 `/p/notice`（`render-notice` 动作）：安装并启用后在控制台授予 `read-local` 与 `network` 即可公开访问。页面文档非法或动作执行失败返回不泄露细节的 500 通用错误页；撤销 `network`、停用或卸载插件后公开访问立即 404。

### 类型化内容与公开内容页

- 内容模型（平台表，迁移 12）：`content_types`（内容类型与字段契约 JSONB，种子 `post` 文章 / `page` 页面）、`content_entries`（强类型列 + 结构化正文 `body` JSONB + `fields` JSONB + 状态 draft/published/archived + `published_at`）、`content_terms`（分类 category / 标签 tag）与 `content_entry_terms` 关联表；不建 EAV/options 键值垃圾场，内容表全部进入平台备份与回滚点（schema v12 起 29 表）。
- 字段契约：自定义类型最多声明 16 个字段（`key` / `label` / `kind`: `text` / `textarea` / `number` / `boolean` / `url` / `select` / `required` / `maxChars` / `options`）；保存条目时按类型契约严格校验 `fields`，未知字段、类型不符或必填缺失返回 `400 content.fields`。正文为受控结构化区块（`heading` / `paragraph` / `list` / `quote` / `code` / `image` / `note`，以及已启用插件的自定义块）；写入既接受结构化 `blocks` 数组（由站点块注册表校验并规范化），也兼容旧版轻量标记（`##` / `###` 标题、`> ` 引用、`- ` 列表、`1. ` 有序列表、``` 代码块、`:::plugin/<插件 id>/<块 id>` 字段指令、空行分段）解析为 JSONB 块；越界、未闭合代码块等返回 `400 content.body`。
- 插件自定义块（统一块契约 S4）：本机插件清单可声明 `blocks[]`（每插件最多 8 项；`id` 小写字母/数字/连字符 1–32 字符，`title` 1–60、`purpose` 1–200，`fields[]` 1–8 个纯文本字段：`name` / `label` / `required` / `maxChars` 1–2000 / `multiline`）。完整类型 key 固定为 `plugin/<插件 id>/<块 id>`，仅允许正文/页面文档上下文、不允许 children、`schemaVersion: 1`，写入时严格校验已声明字段（未知字段、必填缺失、超长、控制字符一律 fail-closed）。宿主按**已启用**插件清单构建自有块注册表（`platform/plugin_blocks.rs` 经 `Kernel::extension_enabled_plugin_manifests`），用固定安全模板渲染并转义全部字段文本（`<section class="hp-plugin-block" data-block="...">`），不执行插件代码、不输出原始 HTML。插件公开页/动作文档与已落库正文都可包含插件块；控制台正文支持 `:::plugin/<插件 id>/<块 id>` 起止、`name: value` 字段行。声明插件停用/卸载后，已落库插件块在公开页安全降级为转义纯文本，新写入未知块返回 `400 content.body`，插件公开页 fail-closed 404。 控制台通过 `GET /api/console/content` 的 `pluginBlocks` 获取已启用插件的自定义块及字段声明（label / required / maxChars / multiline），块编辑器据此渲染字段表单并按块提交纯文本字段值。
- 统一块（组件）契约（`packages/host/src/blocks.rs`）：一套 JSON 节点模型 `{type, schemaVersion, props, children}`，核心类型使用命名空间 key（语义块 `core/<name>`、布局节点 `core/layout/<name>`；`heading` 别名在正文上下文解析为 `core/heading`、在外壳布局上下文解析为 `core/layout/heading`，同上下文别名冲突由注册表校验拒绝）。每个类型声明 kind（semantic / layout）、来源（core 或插件声明）、允许上下文、`schemaVersion`、props schema（类型/必填/枚举/范围/格式）、子节点规则、版本迁移、服务端渲染与安全降级渲染。内容写入时在每个块上持久化 `schemaVersion: 1` 且保持原扁平块 JSON 形状；旧数据缺失版本按 0 迁移。未知类型、非法 props、子节点违规与超前版本在写入/插件文档/主题校验一律 fail-closed；已落库内容的未知类型或超前版本降级为转义纯文本或跳过（绝不输出原始 HTML/脚本）。
- 控制台「管理 → 内容」：条目列表（按类型 / 状态 / 关键词筛选）、新建与编辑（类型、标题、slug、摘要、结构化正文块、自定义字段、分类标签、状态）、发布 / 撤回 / 恢复草稿 / 删除；「内容类型」卡片维护字段契约（内置类型不可删除，仍被条目使用的类型不可删除）；「分类与标签」卡片维护分类法。内容编辑器为最小结构化块编辑器：段落 / 标题 / 列表 / 引用 / 代码 / 图片 / 提示框与已启用插件自定义块以卡片形式添加、上下移动、删除，按块类型提供字段表单（列表逐行、图片选媒体库与 alt、插件块按声明字段与必填/最大长度/多行渲染）；「预览 / 校验」调用 `POST /api/console/content/preview` 提交草稿块数组，返回 `{valid, issues[], blocks, html}`，校验复用保存时的站点块注册表与图片存在性检查，按区块下标给出问题，校验通过时返回统一渲染器生成的转义预览 HTML；保存提交 `blocks` 数组，旧版标记正文接口保持兼容。接口：`GET /api/console/content`、`POST /api/console/content/entries`、`POST /api/console/content/preview`、`GET/POST/DELETE /api/console/content/entries/{id}`、`POST /api/console/content/entries/{id}/status`、`POST /api/console/content/types`、`DELETE /api/console/content/types/{key}`、`POST /api/console/content/terms`、`DELETE /api/console/content/terms/{id}`；同名 slug 在同类型下返回 `409 content.slug-exists`；全部仅实例管理员 + CSRF，写操作审计 `content.entry.create/update/status/delete`、`content.type.save/delete`、`content.term.save/delete`（只记 id、类型、slug、状态，不记正文）。
- 公开站点首页与个人空间（R2-4 公开 handle 与资料增强）：`GET /` 为公开站点首页（主题渲染，跨类型最新已发布内容卡片链到 `/c/{type}/{slug}`，canonical/robots/OG/ETag 缓存、严格 CSP、维护模式 503）；`GET /space/{handle}` 为公开个人空间（按公开 handle 大小写不敏感匹配启用账号，仅展示该账号已发布内容，未知或停用账号 404，不输出邮箱/登录用户名/私有字段）。每个账号有独立于登录用户名的公开 handle：默认由用户名生成（`COALESCE(public_handle, username)`），可自定义为 3–32 位小写字母/数字/`-`/`_` 且以字母或数字开头（拒绝系统保留字，全站当前与历史 handle 大小写不敏感唯一）；改 handle 时旧 handle 写入 `previous_handles`，旧 `/space/{old}` 链接 302 到 `/space/{new}`（`Cache-Control: no-store`）。公开资料另可设置显示名称（≤80 字符）、简介（≤500 字符，纯文本转义渲染）与头像（引用媒体库图片，公开页缩略显示）；`GET/POST /api/account/profile`（任意登录账号仅本人行、写请求需 CSRF、审计 `account.profile.update` 仅记变更字段键与公开 handle，不记简介正文）管理资料，`/account` 账户设置页提供公开资料表单与头像上传（复用 `/api/studio/content/media/upload`）。本人登录访问个人空间时额外显示「进入工作区」（`/workspace`）、「创作台」（`/studio`）与「账户设置」（`/account`）链接且响应 `Cache-Control: no-store`，访客得到可缓存公开页（不含管理入口）；内容详情页作者链接到 `/space/{handle}`，成员登录落地与 `/console` 回跳、工作区/创作台/账户页导航均使用当前公开 handle。站点地图包含 `/`、全部启用账号当前 `/space/{handle}` 与全部已发布内容。工作区应用已迁到 `/workspace`（需要登录），`/` 不再返回旧工作区页面。
- 成员创作台与作者权限 API（R2-3，含正文块编辑器与媒体选择）：`GET /studio` 为登录后任意账号（普通成员与管理员）可用的创作台页面（严格 CSP `script-src 'self'`、不含 `wasm-unsafe-eval`、`Cache-Control: no-store`，未登录 302 `/login?next=%2Fstudio`）。`/api/studio/content` 仅返回当前账号自己的内容（同时提供可读的内容类型、分类标签、已启用插件块与本人媒体图片）；`POST /api/studio/content/entries`、`GET/POST/DELETE /api/studio/content/entries/{id}`、`POST /api/studio/content/entries/{id}/status`、`POST /api/studio/content/preview` 复用统一内容校验（字段契约、结构化区块/轻量标记正文解析、分类标签校验、同类型 slug 唯一 `409 content.slug-exists`），并在 SQL 层强制归属——其他作者（含管理员）的内容所有动词一律返回 `404 content.not-found`；写请求要求 CSRF，审计沿用 `content.entry.create/update/status/delete`（仅 id/类型/slug/状态，不记正文）；成员无法访问 `/api/studio/content/types*` 与 `/terms*`，`/api/console/content*` 对成员保持 `403 console.forbidden`。`POST /api/studio/content/media/upload` 允许任意登录账号以 `application/octet-stream` 原始字节上传图片（需 CSRF；创作台仅接受 PNG/JPEG/WebP/GIF 图片，复用魔数嗅探、单文件 8 MiB、去重、配额与 `content.media.upload` 审计，资产归属上传账号）。`/studio` 页面支持本人内容列表与按状态/类型/关键词筛选，以及新建/编辑表单（类型、标题、slug、摘要、自定义字段、分类标签、封面图与结构化正文块编辑器：段落/标题/列表/引用/代码/图片/提示框及插件自定义块字段，支持上移/下移/删除、经 `/api/studio/content/preview` 的服务端预览/校验与问题列表、缩略图媒体选择弹窗含搜索与上传）与保存草稿、发布、撤回、归档、删除，并提供 `/workspace`、`/account`、`/space/{handle}` 与（管理员）`/console` 导航；控制台侧栏/命令面板、工作区/账户设置/个人空间本人入口也提供 `/studio` 链接。
- 成员侧 Agent 工作台（R3）：成员 Agent 工作台作为 `/workspace` 内视图（不新增页面路径，登录 `next` 白名单保持 `/workspace`、`/console`、`/account`、`/studio`），`/workspace` ↔ `/studio` ↔ `/account` 导航互相联动，控制台侧栏/命令面板不受影响。任意登录账号通过 `/api/agent/*` 使用：`GET /api/agent` 返回本人对话摘要与只读实例配置（不泄露 API Key 的模型网关设置、工具策略、上下文来源、定时任务、桌面桥、工具目录）；`POST/GET/DELETE /api/agent/conversations`、`POST .../rename`、`POST .../messages?stream=1`、`POST .../runs/{runId}/continue|cancel|retry`、`POST .../runs/{runId}/pending/{invocationId}/approve|deny` 复用现有运行时（对话/运行闭环、工具审批与执行、取消/重试、NDJSON 流式回复、管理员已配置的上下文检索）。对话归属通过迁移 15 的 `agent_conversations (id, account_id, created_at)` 表落库（`ON DELETE CASCADE`；对话正文仍在本机 `data/ops/agent.json` 并带 `accountId` 字段），成员 API 每次读写都做 SQL 归属校验与账号归属核对，跨账号访问（其他成员或管理员/系统对话）所有动词一律 `404 agent.not-found`。普通成员访问 `/api/console/*`（含 `/api/console/agent*`）保持 `403 console.forbidden`，缺 CSRF `403 auth.csrf`，受限会话 `403 auth.password-change-required`，`/api/agent/*` 下网关/策略/上下文/定时任务/桌面桥写接口返回 `403 agent.read-only`。审计沿用 `agent.*` 动作（成员工具审批新增 `agent.tool.approve`/`agent.tool.deny`）并补齐 `actorAccountId`/`ownerAccountId`，只记元信息、不记消息、回复、提示词、上下文片段与工具输入输出。平台 schema 升至 v15：安装/升级/恢复/备份夹具与备份表清单纳入 `agent_conversations`（31 表），隐私导出 `account.json` 列出本人 `agentConversations` 元信息（`agentConversationCount`）。`/workspace` 提供 Agent 工作台面板（`#agent-workbench`：对话列表/新建/重命名/删除、流式回复（发送携带 `{ text }`，消息区自动滚动到最新一条，流式生成中提供「取消生成」按钮并经取消接口中止，取消/拒绝/重试均复用运行生命周期）、待审批工具操作、继续/取消/重试与只读配置摘要；只读配置摘要、对话/消息元信息、上下文引用、审批计数与运行错误等动态文案提供中英模板翻译，消息区在每次重绘后滚动到底部），`/studio`、`/account` 导航提供 `/workspace#agent-workbench` 入口。 最小权限（成员工具目录分范围）：`GET /api/agent` 与 `GET /api/agent/tools` 只返回成员安全子集——宿主内置只读 `host__context-search`（只检索管理员已启用的上下文来源）与已启用插件的只读动作（`sideEffect: read`）；实例级宿主工具（`host__system-health`、`host__audit-query`、`host__backup-status`、`host__users-list`）、写/需确认插件动作与桌面桥能力不出现在成员工具目录、不交给成员对话的模型（模型请求时即时回填 `capability.not-found`「工具不存在或当前不可用」，不登记待审批调用，即使策略为 `auto-read-host` 也不自动批准），成员视图的 `toolPolicy.autoApprovedTools` 只列 `host__context-search`。若成员对不在成员子集内的待审批调用（如伪造或遗留的 `host__users-list`）批准或拒绝，一律 `403 agent.tool-forbidden`、不执行任何动作，并记失败审计 `agent.tool.approve`/`agent.tool.deny`（`outcome: failure`、`detail.result: forbidden`、`detail.reason: agent.tool-forbidden`）；控制台管理员范围仍为完整工具目录。
- 公开层：`GET /c/{type}` 列出该类型已发布内容（每页 10 条，卡片链到 `/c/{type}/{slug}`，超过一页渲染上一页 / 下一页），`GET /c/{type}/{slug}` 渲染正文区块、发布日期、分类 / 标签与自定义字段；草稿、归档、不存在或非法路径统一返回主题化 404（不跳登录）；维护模式返回 503 维护页。复用当前主题的 `publicLayout` 外壳、严格 CSP（无脚本、仅同源外置样式表）与 `Cache-Control: no-store`，全部文本 HTML 转义。
- 主题公开页契约同步扩展：区块新增 `quote`、`code`（可选 `language`）、`definitions`（`{term, detail}` 列表）、`links`（仅同源绝对路径 `/...`）；`cards` 项可带 `href`（仅同源绝对路径），`list` 可带 `ordered: true`。示例插件 `public-notice` 的原契约保持兼容。

### 媒体库、缓存/SEO、备份衔接与外部用户契约（C1-B）

- 媒体库（迁移 13）：`media_assets` 保存元数据（唯一 `sha256`、`filename`、`mime`、`size_bytes`、`width`/`height`、`alt`/`title`、`variants` JSONB、`created_by`），对象文件按内容寻址存放在站点 `data/media/objects/<sha[..2]>/<sha256>`（原始文件与尺寸变体同址去重）。上传由服务端按魔数嗅探 MIME：仅接受 PNG / JPEG / WebP / GIF、PDF、纯文本 / Markdown；拒绝 SVG / HTML / JS 等活动内容；图片校验尺寸上限（单边最多 12000 像素、总像素最多 6000 万）；PNG / JPEG / WebP 自动生成 480w（small）/ 960w（medium）缩小变体（只缩小不放大），GIF 保留原图。
- 配额与管理：单文件最多 8 MiB，媒体库最多 200 MiB / 2000 个资产；控制台「管理 → 媒体」支持上传（文件 + alt）、预览、alt 编辑、复制 `/media/<sha256>`、删除与「清理未使用媒体」。接口：`GET /api/console/content/media`、`POST /api/console/content/media/upload`（原始字节，`Content-Type: application/octet-stream`，路由级 8 MiB 上限）、`POST/DELETE /api/console/content/media/{id}`、`POST /api/console/content/media/cleanup`；仅实例管理员 + CSRF，审计 `content.media.upload/update/delete/cleanup`。被内容引用（条目封面 `featured_media_id` 或正文图片块）的媒体删除返回 `409 content.media-in-use`；孤儿清理只删除未被引用资产与对象文件。
- 公开媒体：`GET /media/{sha256}`（原始或任一变体摘要）返回原始字节与 `Cache-Control: public, max-age=31536000, immutable`、`ETag` / 条件请求 304、`X-Content-Type-Options: nosniff`、`Content-Security-Policy: default-src 'none'; sandbox`；图片 `inline`，非图片附件强制 `Content-Disposition: attachment`（含 UTF-8 文件名）。条目支持封面图 `featuredMediaId` 与正文图片块 `![alt](/media/<sha256>)`（保存时校验图片存在且为图片类型），详情页渲染 `<figure class="hp-figure">` 图片（含 `srcset` / `sizes`、`loading="lazy"`、`decoding="async"`、宽高），封面同时用于 `og:image`。
- 缓存与 SEO：内容公开页输出 `canonical`、`meta robots`（正常 `index,follow`，错误页 `noindex,nofollow`）、Open Graph（`og:title` / `og:description` / `og:type` / `og:url` / `og:site_name` / `og:image`）与 Twitter 卡片；响应带 `ETag`（渲染 HTML 的 SHA-256）与 `Cache-Control: public, max-age=0, must-revalidate`，`If-None-Match` 命中返回 304（无正文，保留 ETag / Cache-Control / CSP）。`GET /robots.txt` 输出 Sitemap 绝对地址；`GET /sitemap.xml` 列出已发布条目的 `/c/{type}/{slug}` 与 `lastmod`（最多 5000 条）；维护模式下两者返回 503。`/p/*` 插件公开页保持原 `Cache-Control: no-store`。公开订阅源（RSS 2.0）：`GET /feed.xml`（全站）、`GET /c/{type}/feed.xml`（按类型）、`GET /space/{handle}/feed.xml`（按作者，旧 handle 302 到当前 handle 的订阅源）各输出最近 30 条已发布内容（绝对链接、`guid`、`pubDate`、`<category>` 与全部转义的标题/摘要），响应 `application/rss+xml; charset=utf-8`、`ETag` + `Cache-Control: public, max-age=0, must-revalidate` 并支持 `If-None-Match` 返回 304；未知类型/账号 404、维护模式 503。公开页（首页、个人空间、类型列表、内容详情）`<head>` 输出 `<link rel="alternate" type="application/rss+xml">` 自动发现链接。
- 路由绑定表（后置配置 `config/routes.json`，热加载）：一台后端服务多个主机或路径前缀，每个入口绑定一个业务面与前端。文件与 `config/hivepost.json` 同放站点 `config/`（安装后由运维或控制台创建/修改，安装向导不碰它）。每条绑定为 `{ id, host, pathPrefix, surface, canonical?, frontend?, sessionScope?, handle? }`：
  - `host` 取 `*`（任意经基础 Host 守卫放行的主机）、精确主机（如 `example.com` / `example.com:4318`）或通配租户主机（`*.example.com`，可带端口须与 `primaryHost` 一致；仅 `surface=space`、`pathPrefix=/`、`canonical=true`，每表最多一条）。精确主机与通配租户主机按绑定表动态加入 Host/Origin 白名单，绑定移除后立即失效。`handle` 仅用于精确主机自定义域（`surface=space`、`pathPrefix=/`、`canonical=true`；小写 3–32 位公开 handle、每表唯一、主机不等同主域名/不与其它绑定共享/不为主域名下保留子域）。`pathPrefix` 是该业务面的对外挂载前缀（默认 `/`）；`surface` 为 `public-site`、`space`、`studio`、`account`、`workspace`、`console` 之一；`frontend` 预留给业务面自定义前端（当前只接受各业务面默认前端）；`sessionScope` 取 `host-only`（默认，会话 Cookie 主机绑定）或 `shared-parent`（会话与清除 Cookie 追加 `Domain=<规范主域名>`）。需要登录态的业务面绑到独立精确主机时默认同样使用 `host-only`，跨主机登录由一次性 code 登录交接完成；`shared-parent` 仅在确需父域 Cookie 共享时显式启用。
  - 每个业务面需要且只能有一个**站点级** `canonical` 绑定（租户通配/自定义域绑定不计入该计数，但自身必须 `canonical=true`）；非 canonical 绑定（如 `www.example.com` 的 `public-site`）与精确绑定主机上的未归属路径都会跳转到规范入口（`aliasRedirect`：`temporary` 默认 → `302` + `Cache-Control: no-store`；`permanent` → `301`）。`primaryHost` 声明规范站点主域名（省略时取 `public-site` 的精确 canonical 绑定主机）。
  - 未提供 `config/routes.json` 时使用内置默认绑定：`*` 主机上 `/`、`/space`、`/studio`、`/account`、`/workspace`、`/console` 各自原生挂载且为 canonical，Cookie 主机绑定——与历史纯路径模型完全一致。`HIVEPOST_BASE_DOMAIN=<主域名>` 保留为便捷写法：展开成同一张表（主域名路径绑定中 `space`/`studio` 路径转为跳转，另加 `space.<base>` / `studio.<base>` 两条精确主机绑定与 `*.base` 租户通配只读空间绑定，会话 `shared-parent`）；它与 `config/routes.json` 互斥，同时配置在启动期 fail-closed。
  - 分发在路由匹配之前执行：精确主机绑定 > 匹配的通配租户主机 > `*` 绑定；`/assets/*` 与 `/media/*` 为共享直通；接口按业务面归属（精确主机只开放其绑定业务面的接口，非规范别名主机上的写接口返回 `405 http.method-not-allowed`；未开放接口返回 `404 http.not-found`；主域名 / `*` 主机保持历史全量路由）。`space` 主机只读（`/{handle}` 改写为 `/space/{handle}`，根路径回主域名首页，其余 GET/HEAD 回主域名同路径，写请求 `405`）；`studio` 主机 `/` 改写为 `/studio`、`console` 主机 `/` 改写为 `/console`，`account` / `workspace` 主机按原生别名路径或挂载前缀解析。租户主机（通配 `{handle}.<base>` 或精确自定义域 + `handle`）同样只读：`GET/HEAD /` 改写为 `/space/{handle}`，`GET/HEAD /feed.xml` 改写为 `/space/{handle}/feed.xml`，其余 GET/HEAD 回主域名同路径，写请求 `405`，`/api/*` 返回 `404`（仅显式最小 handoff POST 路径例外）；保留字/非法 handle 子域返回 `404`（语法非法主机仍 `403 auth.host`；`studio`/`space` 等精确主机始终优先于通配）；租户主机另显式直通页面落地路径 `POST /_handoff`（仅有效租户主机；其它主机 `404`、非 `POST` `405`）。
  - `canonical`、RSS 频道/自链接、订阅源自动发现、`robots.txt` 与 `sitemap.xml` 统一按绑定表的 canonical 入口生成（站点与内容页取 `public-site`，个人空间与作者订阅源取 `space`；单个 handle 优先自定义域，其次 `{handle}.<base>` 通配租户主机，否则既有 `space` 绑定；作者订阅源里的条目链接仍指向主域名内容页；主域名 `/space/{handle}` 与 `/space/{handle}/feed.xml` 直接 302 到租户规范入口）；旧作者 handle 302 到当前 handle 的租户规范入口（无租户映射时留在当前主机相对跳转）。
  - 运行期非法更新不破坏服务：保留上一份有效表（错误输出到 stderr，`RoutingStore::last_error`）；启动期表非法直接 fail-closed（`routing.config`）；删除 `config/routes.json` 即恢复内置默认绑定。
  - 控制台「系统 → 路由与域名」（`GET/POST/DELETE /api/console/routing`、`POST /api/console/routing/preview`，实例管理员 + CSRF）：展示当前生效绑定表与来源（`config/routes.json` / `HIVEPOST_BASE_DOMAIN` / 内置默认）及最近一次热加载错误；可编辑绑定并保存写回 `config/routes.json`（保存前 `RoutingTable::from_json` 校验，临时文件 + 原子替换、Unix `0600`，热加载立即生效；`HIVEPOST_BASE_DOMAIN` 生效时只读）；支持任意 Host + method + path 解析预览（直通 / 内部改写 / 跳转 / 拒绝，含 Host 守卫 `403 auth.host`）；危险变更（删除或更换 canonical 绑定、修改 `primaryHost`、开启 `sessionScope: shared-parent`、新增/变更/删除租户通配或自定义域映射 `tenant-domain`）需二次确认；保存与恢复默认记审计 `routing.binding.update` / `routing.binding.delete`，仅记录元信息（绑定数量、变更字段键含 `handle`、主域名、别名跳转策略、`dangerousKinds`），不落整张绑定表。分发规则与接口归属不变，控制台只是表的编辑器与预览器。
  - 租户子域与自定义域：设计约定（通配 `*.domain`、`handle` 自定义域、保留子域表、优先级、只读语义、规范地址与 DNS/证书要求）见 [docs/tenant-hosts.md](docs/tenant-hosts.md)；控制台编辑行新增「租户 handle」输入（留空 = 普通/通配绑定），保存/恢复与预览审计同步。租户主机只读语义不变，但支持通过一次性 code 取得 host-only 登录态（切片 ④，见下条与 `docs/tenant-hosts.md` §8）。
  - 租户自定义域申请单（v1）：成员在账户设置提交自定义域申请（`GET/POST /api/account/domain-requests`）：host 规范化校验（纯主机名/无端口协议路径通配/IP、拒绝主域名及子域与现有精确绑定）、当前公开 handle 需为合法非保留租户 label、每账号最多 5 条活跃申请、同 host 活跃唯一；创建响应的 `dnsRecord: { type: "TXT", name: "_hivepost.<host>", value }` 仅本次回显 token，库中只存 SHA-256 哈希；`POST .../{id}/verify` 执行真实 DNS TXT 查询（`hickory-resolver`，5 秒超时 + 至少重试 1 次、多段拼接/引号/空白处理、候选值哈希常量时间比较、失败/超时 fail-closed，每账号 60 秒最多 10 次）；`DELETE .../{id}` 仅可删 `pending/verified`。验证通过**不自动生效**：实例管理员在控制台路由页「自定义域申请」审批（`GET /api/console/routing/domain-requests`、`POST .../{id}/approve`、`POST .../{id}/reject`），仅 `verified` 可批准，且要求路由来源为 `routes-file`、已声明 `primaryHost`、账号仍启用且当前 handle 合法、host 无绑定冲突，事务行锁防并发重复审批，复用路由控制台同一原子写/`0600`/热加载流程向 `config/routes.json` 追加精确绑定 `{ id: "tenant-domain-<requestId>", host, pathPrefix: "/", surface: "space", canonical: true, handle }`；批准后该自定义域立即按既有只读租户主机语义生效。拒绝可带原因（≤500 字）并允许同 host 重新申请；撤销已批准域由管理员在路由编辑器删除/替换绑定（不随 handle 改名/停用自动回收）；审批前需自备该域名 DNS 与 TLS 证书（不做验证即生效/自动签发）。DNS 解析可用 `HIVEPOST_DNS_RESOLVER=<ip:port>` 覆盖（内网 DNS/测试，仅 UDP，失败仍按未通过）。审计 `tenant.domain.request/verify/approve/reject/cancel` 仅元信息（无 token/token_hash）；迁移 17 新增临时工作流表 `tenant_domain_requests`（不进备份，备份仍 31 表）。详见 [docs/tenant-hosts.md](docs/tenant-hosts.md) §9 与 [docs/api.md](docs/api.md) §3.9。
  - 主机间登录交接（host-only + 一次性 code）：`POST /api/auth/handoff`（登录态 + `X-Hivepost-CSRF`，请求体 `{ targetHost, nextPath? }`）由已登录主机签发 64 位 hex 高熵一次性 code（TTL 90 秒）；`targetHost` 可为当前生效绑定表的精确主机绑定、规范主域名或租户主机（通配派生 `{handle}.<base>[:端口]` 或自定义域；大小写/端口规范化与 `resolve` 通配匹配一致；租户目标额外 fail-closed 校验派生 label 合法非保留字且 handle 是某启用账号的**当前**公开 handle（旧 handle/停用/不存在与其它非法输入统一 `400 auth.handoff-target` 且文案不区分具体原因））。`nextPath`：精确主机/主域名维持既有登录 next 白名单（`/workspace`、`/console`、`/account`、`/studio`；拒绝 `//`、`scheme://`、反斜杠、控制字符与白名单外路径 `400 auth.handoff-next`），租户目标仅接受 `/` 或缺省（等价 `/`，其余 `400 auth.handoff-next`）。`POST /api/auth/handoff/exchange` 为公开路由（`protected_guard` 之外，仍经 Host/Origin 守卫；请求体 `{ code, nextPath? }`；租户主机上非根 nextPath 同样拒绝）；迁移 16 的 `auth_handoff_codes` 表只存 code 的 SHA-256 哈希、账号、目标主机、可选 next、过期与消费时间，以原子 `UPDATE ... WHERE consumed_at IS NULL AND expires_at > now() AND target_host = $host` 单次消费防并发重放，过期/已用/主机不符/伪造/空 code 统一 `401 auth.handoff-invalid`；成功后签发目标主机 host-only 会话（`Set-Cookie` 永不带 `Domain`）、`Cache-Control: no-store`，会话语义与正常登录一致（停用账号拒绝、强制改密/受限状态保持、TOTP 账号必须已在原主机完成 MFA；账号存在未消费未过期的 TOTP pending 挑战时兑换同样拒绝并消费 code），并返回安全 `redirectTo`。租户主机页面闭环：租户访客页仅加最小「登录」入口（相对路径 `/login?returnToTenant=<租户主机>`，经租户主机 302 到主域名登录页），主域名登录页外链脚本在登录/TOTP 成功后调用 `POST /api/auth/handoff` 并**只用服务端返回的 `targetHost`** 以隐藏表单跨源 POST 一次性 code 到租户主机 `POST /_handoff`（`application/x-www-form-urlencoded`；仅有效租户主机受理，其它主机 404、非 POST 405；成功 `303` 到 `/` + host-only Cookie + no-store；失败通用 `401` 错误页不回显 code），失败则回落原 `safeNextTarget` 逻辑；公共页 CSP 保持无脚本不变，登录页 CSP 仅在存在租户绑定时把绑定表租户主机来源追加到 `form-action`。已知限制：租户 owner 视图的「进入工作区/创作台/账户设置」链接在租户主机会 302 回主域名（主域名无该 host-only 会话时可能落登录页），不做反向交接、不启用 `shared-parent`。审计 `auth.handoff.issue` / `auth.handoff.exchange`（成功与失败）仅记录元信息（`accountId`、`targetHost`、`reason`、`ttlSecs`、`requestId`、`hasNextPath`），不落明文 code、独立 handle 或 next 路径值；过期/已消费记录机会式清理。
  - 租户域收口（切片 ⑥）：站点健康检查新增第六项「路由与租户域」（`routing`）：`config/routes.json` 运行期热加载失败（仍沿用上一份有效表）→ `error`；现存租户绑定（精确自定义域 `handle` 不再属于启用账号当前公开 handle，或通配 `*.base` 下停用账号当前 handle 子域会 404）→ `warning`，给出数量、首个示例 host 与 `staleBindings[]` 并指引到「系统 → 路由与域名」处理；全部有效或未启用租户绑定 → `ok`。控制台健康页展示失效绑定列表，可同步的自定义域绑定提供「同步 handle」按钮（二次确认后调用 `POST /api/console/routing/tenant-bindings/sync-handle`，复用同一原子写 `0600`/热加载、`tenant-domain` 危险确认与 `routing.binding.update` 审计 `via=tenant-handle-sync` 仅元信息）；`resolve` 仍纯内存解析不查库，`routes.json` 仍是唯一真相源，不改字段结构、不加迁移（schema 仍 v17）、不加新表、不新增依赖。详见 [docs/tenant-hosts.md](docs/tenant-hosts.md) §10。
- 备份衔接：平台 schema v13 引入媒体（当时 30 表 = v12 + `media_assets`；当前为 v17 并含 `agent_conversations` 归属表，v16 `auth_handoff_codes` 与 v17 `tenant_domain_requests` 均为临时表不进备份，备份表清单仍为 31 表），新备份清单新增 `media` 组件（`{ file: "media", files, bytes, sha256 }` 闭包摘要 + `includes.mediaFiles`），备份目录携带 `media/objects/...`。校验 / 恢复逐文件校验 SHA-256 并与 `media_assets`（含 variants）集合比对，缺失、篡改或不一致 fail-closed（`server-backup.closure` / `server-backup.media`）；旧 schema ≤ 12 备份不携带媒体组件并保持兼容。回滚点文件快照包含 `data/media/`，整站备份 zip 与 `restore-site` 自动携带媒体对象。
- 外部用户预留收口（契约 v1，不落业务表）：新增 `packages/server/src/platform/external_users.rs`，定义 `ExternalUserProvider`（`provider_id` / `authenticate`）与 `register_external_user_provider` 注入。宿主只返回 `ExternalPrincipal`（`subject` / `displayName` / `provider` / `roles` / `scope: "public"` / `operatorSessionIssued: false` / `agentRepresentable: false` / `contract: "external-user/v1"`），永不签发操作者会话、Agent 永不代表外部用户。公开端点 `GET /api/external/v1/status` 与 `POST /api/external/v1/authenticate`（`{ "credential": "..." }`）：未注入 provider 返回 `503 external-user.unavailable`，非法凭据 `401 external-user.unauthorized`，provider 异常 `502 external-user.provider`，所有响应 `Cache-Control: no-store`；不创建外部用户业务表。

### 计划任务与事件

- 通用宿主任务调度不常驻守护进程：外部系统定时器调用 `hivepost-server-ops task-run --site-dir <站点> --password-file <口令文件> --due-only`（或 `--data-dir <目录> --database-url <连接串>`），由宿主按内置任务的间隔与最近运行记录只执行到期任务；`--task <id>` 可显式执行单个任务（同时带 `--due-only` 时仍先判断是否到期）。
- 内置任务：`backup.scheduled`（沿用控制台「设置 → 备份」的计划与保留份数，调用既有定时备份执行逻辑）、`notifications.compact`（每天把通知日志整理为最近 200 条）、`agent.scheduled`（执行到期的 Agent 定时任务定义，见上文 Agent 小节；有启用的定时任务时每小时检查一次，按各任务间隔判断到期）与 `update.auto`（自动安全更新，默认关闭；由实例管理员显式开启并受维护窗口约束，见上文升级章节 4F-3）。每次运行写入 `data/ops/task-runs.json`（0600）并向宿主事件总线发布 `task.succeeded` / `task.failed` 事件（`data/ops/events.jsonl`，限长压缩）；`backup.scheduled.failed` 事件由订阅者发送失败通知邮件，`backup.scheduled.succeeded` 事件供后续订阅者使用。控制台「系统 → 任务」展示内置任务、到期状态、最近运行、可复制的定时器命令与最近事件；旧 `backup-scheduled` 命令继续可用。
- 插件事件订阅：插件清单可声明 `events[]` 项 `{ "id": "...", "event": "<kind>", "action": "<动作 id>", "title": "...", "purpose": "..." }`（每插件最多 16 项，id 为小写字母/数字/连字符且唯一），可订阅宿主事件白名单（`task.succeeded`、`task.failed`、`backup.scheduled.succeeded`、`backup.scheduled.failed`、`system.upgrade.available/succeeded/failed/rollback`、`extension.update.succeeded/failed`、`agent.run.waiting_approval/completed/failed/cancelled`）或插件自定义事件 `plugin.<插件 id>.<事件 id>`；引用的动作必须在 `actions[]` 中声明且为只读、免确认、app 绑定（`sideEffect: "read"`、`confirm: false`、`binding.entry: "app"`）。匹配事件发布时，仅当插件已启用、通过发布策略检查且所需权限已授予，宿主才以 `{"kind", "atMs", "payload"}` 调用该动作；投递以只读投影执行（不写内核事实、不注入副作用宿主操作），并把元信息与输出摘要/字节数记入 `data/ops/event-deliveries.json`（Unix 0600、原子写、最多 100 条，不保存输出正文）。控制台「系统 → 事件」展示宿主事件白名单、订阅可用性/权限缺口与最近投递。订阅插件自定义事件时，发布插件未安装或未声明该事件标记 `unknown-event`，发布插件停用标记 `event-publisher-disabled`；内置示例插件 `task-receipt` 订阅 `task.succeeded` 与 `task.failed`。
- 插件自定义事件发布（扩展契约 v2）：本机 JS 插件清单可声明 `publishEvents[]` 项 `{ "id": "...", "title": "...", "purpose": "...", "permission": "..." }`（每插件最多 16 项，id 为小写字母/数字/连字符且唯一，`title` 1–60 字、`purpose` 1–200 字，可选 `permission` 必须在 `permissions[]` 中声明）；完整事件名固定为 `plugin.<插件 id>.<事件 id>`（来源绑定命名空间，≤128 字符），插件无法伪造宿主事件或其他插件事件。声明 `publishEvents[]` 需为 `runs: "local"` 且声明 `main`、`needs.js-runtime` 与 `read-local` 权限。动作运行时宿主注入 `host.publishEvent(eventId, payloadJson)` 收集待发布事件，内核校验声明、载荷（JSON 对象 ≤ 8 KiB）、插件启用/宿主能力/发布策略（下架与 critical 公告）、`read-local` 与事件声明的额外权限，并把通过校验的事件放入运行结果 `publishedEvents`（载荷正文不进入序列化输出）；服务端在能力面（控制台 / MCP）与工作区应用运行成功后经事件总线发布并审计 `system.event.publish`（插件/事件 id、载荷 SHA-256/字节数与触发路径，不记载荷正文），随后按上面的只读订阅投递。实例管理员也可通过 `POST /api/console/events/publish` `{ "pluginId", "eventId", "payload" }`（需 CSRF；同一内核校验与审计，失败记 `failure`）代插件发布已声明事件。`GET /api/console/events` 新增 `pluginEvents`（可发布事件目录与可用性/缺权限/信任信息）、`recentEvents`，订阅项新增 `eventSource`（`host` / `plugin`）与 `publisherPluginId`；控制台「系统 → 事件」展示插件自定义事件目录、发布表单与最近事件总线记录。

### API Token 与 Webhook（集成基线）

- 作用域 Token：实例管理员在控制台「系统 → 集成」创建/撤销（`GET/POST /api/console/integrations/tokens`、`DELETE /api/console/integrations/tokens/{id}`；会话 + 实例管理员 + CSRF，成员返回 `403 console.forbidden`）。明文 `hpat_*`（32 字节随机数）只在创建时返回一次；`data/ops/api-tokens.json`（Unix 0600、原子写、限长）只保存域分离 SHA-256 哈希与元信息（名称、哈希后缀提示、作用域、创建者、时间、`revokedAtMs` / `lastUsedAtMs`、状态）。作用域为固定白名单 `events.read` / `webhooks.read` / `tokens.read`（无通配符或管理域越权）；有效期 5 分钟–365 天，最多 32 个活跃令牌；撤销立即生效，过期/撤销/所属账号停用均 fail-closed。集成接口 `GET /api/integrations/v1/events`（`events.read`）、`GET /api/integrations/v1/webhooks` 与 `GET /api/integrations/v1/webhooks/deliveries`（`webhooks.read`）、`GET /api/integrations/v1/tokens`（`tokens.read`）仅接受 `Authorization: Bearer hpat_*`，不读会话 Cookie、不要求 CSRF，响应 `Cache-Control: no-store`，与登录会话、CSRF 与 `HIVEPOST_MCP_TOKEN` 完全隔离。创建/撤销/鉴权结果写实例审计 `integration.token.create/revoke/auth`（操作者类型 `account`/`service`，不含令牌原文或哈希）。
- Webhook：控制台「系统 → 集成」管理订阅（`GET/POST /api/console/integrations/webhooks`、`POST/DELETE .../webhooks/{id}`、`POST .../rotate-secret`、`POST .../test`；实例管理员 + CSRF）。每条订阅含名称、地址、最多 16 个事件类型（复用宿主事件白名单与已安装插件 `publishEvents[]` 声明的可用自定义事件）、启用标记与 `whsec_*` 签名密钥；密钥只在创建/轮换时回显一次，使用由持久化平台 HSM 根密钥经 HKDF 派生的 AES-256-GCM 密钥密封存入 `data/ops/webhooks.json`（0600、原子写、最多 16 条订阅），列表/审计只显示哈希后缀提示与版本。地址仅允许 `https` 或本机回环 `http`（远端明文 HTTP 拒绝）。宿主与插件自定义事件发布时向 `data/ops/webhook-events.jsonl`（0600、限长）追加脱敏事件，进程内 worker 每 500ms 取走队列并按订阅扇出；待投递载荷单独存放于 `data/ops/webhook-payloads/` 并在终态删除，投递记录只保留元信息、状态、HTTP 状态码、错误码与载荷摘要/字节数（不保存载荷、响应正文或密钥）。请求带 `X-HivePost-Signature: sha256=HMAC_SHA256(secret, "<X-HivePost-Timestamp>.<body>")`、`X-HivePost-Timestamp`，JSON 请求体 `{ "deliveryId", "kind", "atMs", "payload" }`。失败最多 3 次指数退避重试（1s/2s），每订阅 60 秒滑动窗口最多 20 次尝试（超出排队退避 5s），待投递上限 100；“测试投递”只向该订阅发送一条签名测试请求，不写事件总线。创建/更新/删除/轮换/测试写审计 `integration.webhook.*`（不含密钥）；集成接口按 `webhooks.read` 返回订阅与投递元信息。

### Agent（模型网关与工具调用闭环）

- 控制台「工作台 → Agent」是第一方系统应用的最小闭环，不写进内核特权路径：模型经宿主模型网关调用，工具来自统一能力面（宿主内置只读工具 + 已安装且已授权的插件 `actions[]`，工具名 `<pluginId>__<actionId>` / `host__<actionId>`）。
- 模型网关（`packages/server/src/platform/model_gateway.rs`）：只对接 OpenAI 兼容的 `POST {baseUrl}/chat/completions`（Base URL 填到 `/v1` 路径，仅接受 `http://` / `https://`，拒绝含用户信息/查询串的地址）；模型名称、超时（1000–120000 毫秒）与 API Key 保存在控制台设置文件（`data/console/settings.json`，Unix 0600），API Key 只写不回显、留空保存保持原值、可显式清除；「测试连接」发送最小探针并返回模型名/延迟/用量。错误码固定（`model.config/auth/rate-limit/http/timeout/connect/tls/protocol`），不回显服务端响应正文或密钥。
- 工具调用闭环（`packages/server/src/platform/agent.rs`）：发送消息后宿主把对话与工具定义交给模型；模型返回工具调用时，宿主按统一能力面逐个登记为待确认调用（调用方 `source = model`、`client = agent`、`userId = 当前管理员`、`reason = agent run <runId>`），运行进入 `waiting_approval`，在 Agent 页（或「工具」页）批准并执行或拒绝后点击继续（页面在批准/拒绝后自动继续），宿主把工具输出（超长截断）、`capability.denied` 或失败原因作为工具结果回填给模型进入下一轮，直到模型给出最终回复（单次运行最多 6 次模型调用、单轮最多 6 个工具调用）。未知/不可用工具或非法参数不会登记，宿主立即把 `capability.not-found` / `capability.input-invalid` 等错误回填给模型并在同一次运行内继续。等待审批期间不能向同一对话发送新消息（409 `agent.run-active`）。
- 工具审批策略：`POST /api/console/agent/policy` 切换 `manual`（默认，全部人工批准）与 `auto-read-host`（自动批准宿主内置只读工具）；策略存于 `data/ops/agent.json` 的 `toolPolicy`。`auto-read-host` 下模型请求宿主内置只读工具时，宿主仍先经统一能力面登记调用（调用方 `model`/`agent`），随即以决定者 `agent-policy` 批准并执行并把输出回填模型；插件动作与非只读工具在该策略下仍需人工批准。每次自动批准写调用记录与审计 `agent.tool.auto_approved`（含策略名、工具名、输出摘要/字节数或失败码），可随时切回 `manual`。
- 成员侧 Agent 最小权限（R3 补强）：工具目录按对话范围收窄——控制台管理员对话用完整目录，成员对话（`/api/agent/*`）只用成员安全子集：宿主内置只读 `host__context-search`（仅管理员已启用来源、脱敏有界片段）+ 已启用插件只读动作（`sideEffect: read`）；`host__system-health`/`host__audit-query`/`host__backup-status`/`host__users-list` 属实例级信息，写/需确认插件动作与桌面桥能力也不对成员开放。成员运行中请求范围外工具按未知工具处理：不登记待审批（无 `agent.tool.request` 审计）、`auto-read-host` 下也不自动批准、即时回填 `capability.not-found` 后继续运行；对范围外待审批调用（伪造/遗留）的批准或拒绝一律 `403 agent.tool-forbidden`（失败审计 `agent.tool.approve`/`agent.tool.deny`，`detail.result=forbidden`、`detail.reason=agent.tool-forbidden`）。成员策略视图 `autoApprovedTools` 只列 `host__context-search`。
- 站点上下文检索（`packages/server/src/platform/agent_context.rs`）：实例管理员在控制台 Agent 页选择上下文来源（`content` 已发布内容、`media` 媒体元数据、`notices` 系统提醒；默认不启用），`POST /api/console/agent/context`（实例管理员 + CSRF）校验并保存来源白名单与长度上限（500–8000 字符，默认 4000，每次运行最多引用 8 条、单条片段最多 240 字符），配置写入 `data/ops/agent.json` 并审计 `agent.context.update`（只记来源与上限）。每次 Agent 运行按最近用户消息只读检索已启用来源（草稿/归档不可见、媒体不含二进制与路径），装配带来源引用（`content:<type>/<slug>`、`media:<sha256>`、`notice:<id>`）的上下文块；片段只作为临时 `system` 消息发给模型，不写入对话消息、运行状态、审计或事件：运行记录只保存 `context` 元信息（来源、引用 ref/标题、片段字符数与 SHA-256、总字符数、truncated、digest），并审计 `agent.context.assemble`（同元信息，无正文）；超出长度上限按来源顺序截断并标记 `truncated`。模型也可调用宿主内置只读工具 `host__context-search`（进入统一能力面/待确认/批准/审计与 MCP 工具目录，仅可检索已启用来源：未启用来源返回 `context.source-disabled`，未启用任何来源返回 `context.disabled`）。控制台 Agent 页新增「站点上下文」配置卡与运行上下文引用展示（来源、引用 ref/标题、字符数与截断标记）。
- 流式输出（`model_gateway.rs` + `agent.rs`）：`POST /api/console/agent/conversations/{id}/messages?stream=1`（以及 `/runs/{runId}/continue?stream=1`、`/runs/{runId}/retry?stream=1`）返回有界 NDJSON 流（`application/x-ndjson; charset=utf-8`、`Cache-Control: no-store`、`X-Accel-Buffering: no`），事件类型 `start`（对话/运行 id）/ `delta`（增量文本）/ `done`（最终对话快照）/ `error`；不带 `stream=1` 时保持既有 JSON 响应不变。模型网关发送 `stream: true`，增量解析 OpenAI 兼容 SSE `data:` 分片（文本增量含字符串与文本片段数组、工具调用名称与参数跨分片拼接、用量、`[DONE]`，并增量解码 chunked 传输）；服务端忽略 `stream` 直接返回 JSON 时按非流式响应解析，未产生任何增量前的 HTTP 400/协议错误回退一次非流式调用，鉴权/限流/连接/超时仍返回固定错误码（流式总超时受网关超时约束）。增量文本只发送给当前流式响应，不写入 `agent.json`、审计或事件载荷；最终助手消息仍只保存一条。取消运行会在分片之间及空闲 100ms 轮询时中止模型读取，不保存半截助手消息；运行失败/取消时流以 `done` 事件返回最终对话状态。控制台 Agent 页通过 `fetch` 流式读取 NDJSON，实时展示「正在生成…」气泡与「取消生成」按钮，收到 `done` 后以服务端对话快照刷新。
- 会话与交互完善：新增 `POST /api/console/agent/conversations/{id}/rename`（实例管理员 + CSRF；标题去除首尾空白后 1–40 字符且不含控制字符，失败 `400 agent.title`、不存在 `404 agent.not-found`），更新标题并返回对话快照，审计 `agent.conversation.rename`（只记对话 id 与标题字符数，不记标题正文）。控制台 Agent 页对话列表新增标题/ID 关键词搜索与状态筛选（全部/空闲/运行中/等待工具审批/已完成/失败/已取消），显示匹配数量、空态与清除筛选；对话标题支持原地重命名；用户、助手与工具消息提供复制按钮；运行历史可点击任意运行切换查看详情（状态、开始/完成时间、耗时、模型调用次数、输入/输出/总计 Token、错误与重试来源），并展示该次运行的完整上下文引用明细（来源、ref、标题、片段字符数、片段 SHA-256 前缀、digest、装配时间与「复制引用」）。
- Agent 事件：运行时经宿主事件总线发布 `agent.run.waiting_approval`（载荷含对话/运行 id、待确认数量与工具名）、`agent.run.completed`（对话/运行 id、轮数、Token 用量）、`agent.run.failed`（对话/运行 id、错误码）、`agent.run.cancelled`（对话/运行 id、取消时待确认数量），四者加入插件可订阅白名单 `HOST_EVENT_KINDS`；插件可按现有 `events[]` 契约声明只读订阅动作（如运行完成回执），投递记录写入 `data/ops/event-deliveries.json`。事件载荷与审计均不含消息正文、模型回复或工具输出正文。
- 运行生命周期：`POST /api/console/agent/conversations/{id}/runs/{runId}/cancel` 取消等待审批或进行中的运行（运行置为 `cancelled`、待确认调用被拒绝、为未返回的工具调用补齐 `agent.cancelled` 工具占位并发布 `agent.run.cancelled` 事件，审计 `agent.run.cancelled`）；`POST .../runs/{runId}/retry` 重试最近一次失败或已取消的运行（先生成新运行并记录 `retriedFrom`，缺失的工具结果补齐取消占位后重新驱动模型/工具闭环，审计 `agent.run.retry`）。已完成运行不可取消或重试（409 `agent.run-state`）。控制台 Agent 页展示最近运行历史（状态、轮数、Token、错误）及最新运行的取消/重试按钮。
- 定时任务与调度：`POST /api/console/agent/scheduled` 创建 Agent 定时任务（标题 ≤60 字符、提示词 ≤2000 字符只存本机且不写审计、间隔 1–168 小时、可启用/停用，最多 8 个），`POST/DELETE /api/console/agent/scheduled/{id}` 更新/删除，`POST .../{id}/run` 立即执行；每次执行在定时任务专属对话中追加提示词并驱动模型/工具闭环（受工具审批策略约束）。宿主内置任务 `agent.scheduled` 接入 `tasks.rs`：有启用的定时任务时按小时检查，外部定时器执行 `hivepost-server-ops task-run --due-only`（或 `--task agent.scheduled`）时在 ops 进程中按各自 `lastRunAtMs` 与间隔判断到期并运行到期的定时任务（报告 `detail.tasks` 含 taskId/对话/运行/状态；无到期任务时不连接模型；所在对话仍有等待审批/进行中运行会跳过该任务直到处理完成）。Agent 状态文件（`data/ops/agent.json`）在每次访问前按文件签名检测跨进程写入并重新加载，控制台与 ops 进程共享同一状态。审计 `agent.scheduled.create/update/delete/run` 只记任务 id、间隔、启用状态与运行 id，不记提示词正文。
- 桌面桥契约 v1（本地能力与保险柜解密执行路由）：控制台「工作台 → Agent → 桌面桥」配对桌面节点（`POST /api/console/agent/bridge/nodes`，节点令牌 `hbnode_*` 只回显一次、状态文件仅存 SHA-256，最多 8 个节点；`DELETE .../nodes/{nodeId}` 撤销并立即使令牌失效、关联进行中桥任务失败）。节点进程以 `Authorization: Bearer <节点令牌>` 调用公开契约端点：`POST /api/agent-bridge/v1/register` 声明本地能力（`id`/`title`/`purpose`/`sideEffect: read|local-write|external`/`vault`/可选 `input` JSON Schema，每节点最多 16 个）、`POST /api/agent-bridge/v1/poll` 领取已批准任务、`POST /api/agent-bridge/v1/jobs/{jobId}/result` 提交 `completed`（可带 `result`）或 `failed`（`error.message`）。已注册节点的每个能力在 Agent 工具目录中暴露为 `desktop__<nodeId>__<capabilityId>`（`sourceType: desktop`）；模型调用时宿主登记桥任务 `bridge-*`（`pending_confirmation`，始终需控制台人工批准，不参与 `auto-read-host`），批准后入队由节点领取，节点提交结果后在 Agent 页点击「继续运行」把结果回填模型（拒绝回填 `capability.denied`、失败回填 `agent.bridge-failed`、过期回填 `agent.bridge-expired`，撤销节点后调用已移除工具即时回填 `capability.not-found`）。保险柜契约：`vault: true` 的本地能力由桌面节点在本地解密并执行，服务端不持有也不接收保险柜密钥/明文，节点只回传**脱敏摘要对象**（宿主强制 `vault` 能力结果必须是 JSON 对象）；任务状态与平台审计 `agent.bridge.*` 只记节点/任务 id、能力、输入输出哈希/字节数与失败码，输入在任务完成/失败/拒绝/撤销后清理，结果正文在回填模型后清理；状态文件 `data/ops/agent-bridge.json`（0600、原子写、最多 40 条任务）不存令牌明文。
- 状态与审计：对话与运行记录只保存在本机 `data/ops/agent.json`（0600、原子写、最多 20 个对话、每对话 100 条消息、每对话保留最近 20 次运行；对话带 `accountId` 归属，归属索引另存平台表 `agent_conversations` 供成员侧 SQL 校验）；平台审计只记 `agent.gateway.update/test`、`agent.policy.update`、`agent.context.update/assemble`、`agent.conversation.create/delete/rename`、`agent.message.send`、`agent.tool.request/auto_approved/approve/deny`、`agent.run.continue/completed/failed/cancelled/retry`、`agent.scheduled.create/update/delete/run` 元信息（对话/运行 id、工具名、Token 用量、间隔、上下文来源/引用/摘要，以及 `actorAccountId`/`ownerAccountId` 操作者与归属），不记消息正文、模型输出、提示词、上下文片段与工具输入输出。控制台接口均仅实例管理员（`/api/console/agent*`），非管理员 403、缺 CSRF 403；成员侧接口为 `/api/agent/*`（本人对话与运行；越权 404；配置只读不可改）；成员工作台入口为 `/workspace` 内视图。

### 邮件（SMTP）

- 控制台「设置 → 邮件」保存宿主 SMTP 发件服务：服务器地址/端口、加密方式（不加密 / STARTTLS / SSL-TLS）、可选用户名与密码（AUTH PLAIN / LOGIN）、发件人地址与发件人名称，以及可选的「通知接收邮箱」。密码保存在 `data/console/settings.json`（Unix 上 0600），接口只返回 `passwordSet` 不回显密码，错误与审计也不含密码；保存时留空口令保持不变，清空用户名会同时清除口令。
- 「发送测试邮件」调用 `POST /api/console/smtp/test`（仅实例管理员 + CSRF），用已保存配置发出纯文本测试邮件（主题带当前站点名），用于先验证连通性、加密与认证。
- 定时备份失败通知：填写通知接收邮箱后，系统定时备份失败时会通过已保存的 SMTP 配置自动发信（主题带站点名，正文含错误码与处理建议），无论成功、跳过或失败都会向 `data/ops/notifications.jsonl` 追加脱敏记录（0600、限制历史长度，不含口令）；控制台「最近通知」展示最近 10 条。通知结果不影响定时备份本身的错误码与备份状态。
- 账号邮件：创建账号（平台管理接口或用户管理插件）可附带可选邮箱，宿主签发一次性限时邀请/设置口令令牌并向该邮箱发送 `/login?reset=<令牌>` 链接；登录页「忘记密码？」调用 `POST /api/auth/password-reset/request`（统一提示防枚举、按标识与来源 IP 限速、仅发往账号绑定邮箱），重置表单通过 `POST /api/auth/password-reset/confirm` 消费令牌（库中仅存 SHA-256 哈希于 `account_action_tokens`，单次使用，重置 30 分钟 / 邀请 7 天有效；成功会撤销既有会话并作废其余令牌）。事件总线上的升级事件（`system.upgrade.available/succeeded/failed/rollback`）由订阅者向通知接收邮箱发送邮件。

### 隐私导出（自助数据导出）

- 自助导出：任意已登录账号可调用 `GET /api/account/privacy/export`（或在「账户设置」`/account` 点击「导出我的数据（ZIP）」、控制台「总览 → 账号与安全 → 导出我的数据（隐私导出）」）下载 `hivepost-privacy-export-<用户名>-<毫秒>.zip`（`application/zip`、`Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`Content-Disposition: attachment`）。实例管理员可通过 `GET /api/console/privacy/export?username=<用户名>` 代指定账号导出（用户名大小写不敏感；缺参/非法返回 `400 privacy.subject`，账号不存在返回 `404 privacy.account-not-found`）。
- 归档内容（stored JSON 多文件，未压缩总上限 32 MiB，超限返回 `413 privacy.too-large`）：`manifest.json`（格式 `hivepost-privacy-export` v1、目标账号 `subject`、请求者 `requestedBy.mode` = `self` / `instance-admin`、生成时间、文件字节数与 SHA-256 清单、计数、included/excluded 声明）、`account.json`（账号资料、公开 handle 与历史 handle、显示名称、简介、头像媒体标识、邮箱、状态、实例角色、2FA 启用/更新时间、账号根注册元信息、不含令牌/密钥的设备与会话元数据）、`workspaces.json`（工作区成员关系与角色）、`content.json`（本人创建的内容条目，含正文/字段/分类标签）、`media.json`（本人上传的媒体元数据，不含二进制对象）、`activity.json`（本人执行的最近 5000 条实例级账号操作审计，敏感详情键剔除、长字符串截断）。
- 脱敏边界：不包含口令哈希与口令材料、账号动作令牌、登录限速/挑战表、TOTP 密钥与恢复码、会话令牌哈希与 CSRF 令牌、设备密钥与凭据、账号根密钥、工作区端到端密文与密钥信封、工作区级审计事件以及其他账号的个人数据。查询按目标账号作用域执行（本人走 `account` RLS，管理员走 `instance`），每次导出写审计 `account.privacy.export`（只记 mode/目标账号/字节数/计数，不含归档正文）。

### 备份与恢复

- 控制台「设置 → 备份」：立即生成加密整站备份、下载已有备份 zip，或导入其他站点的备份 zip（原始 `application/zip` 上传，解包上限 256 MiB / 5000 文件；拒绝绝对路径、`..`、反斜杠、符号链接、加密条目与 zip64）。
- 恢复向导：选择或导入备份 → 用备份口令校验（只读完整校验：清单/校验和、平台解密、内核恢复检查、工作区对象闭包）→ 确认「安排恢复」。安排阶段会重新校验口令、写入 `backups/.restore-plan.json`（不含口令）并开启维护模式，不改动线上数据。来自更新版本程序的备份（平台 schema 或备份格式版本更高）按 fail-closed 拒绝，并在恢复向导中明确提示先升级程序；恢复计划超过 24 小时会标记为已过期（建议取消后重新校验并安排）。
- 执行是离线的：停服后运行

  ```bash
  hivepost-server-ops restore-site <站点>/backups/<name> --site-dir <站点> --password-file <口令文件>
  ```

  `--database-url` 缺省读 `config/hivepost.json`。保留 `config/`、`themes/`、`plugins/`、`apps/`、`backups/`、`logs/`，只替换 `data/` 与 `hivepost_platform` / `hivepost_app_*` schema。恢复前自动创建安全备份（`backups/pre-restore-<ms>`，同口令，可用 `--skip-pre-restore-backup` 跳过），失败自动回滚；成功后清除恢复计划，数据与 schema 跟随备份，较旧版本在下次启动时自动迁移（比当前程序新的备份按既有规则 fail-closed）。
- 定时备份：控制台「设置 → 备份」可保存备份计划（启用、间隔 1–168 小时、保留 1–30 份）并一键复制部署配置（systemd service + timer / cron / Windows `schtasks`）。控制台只保存计划、不保存口令；系统定时器周期调用 `hivepost-server-ops backup-scheduled --site-dir <站点> --password-file <口令文件> [--retention <份数>]`：取独占锁 → 创建 `backups/scheduled-<毫秒>/` → 只读校验 → 原子写入 `data/ops/backup-status.json`（仅白名单摘要，0600）→ 只清理超出保留份数的 `scheduled-*` 备份（手动/上传/恢复前备份以及 `.restore-plan.json` 引用的备份永不清理）。失败也会写入失败状态（白名单错误码）并返回非零退出码。备份卡展示计划、下次预计时间、最近结果以及超期/失败告警。
- 手动备份删除：控制台「设置 → 备份」的每个备份行提供「删除」按钮并逐项确认。`DELETE /api/console/backups/{name}`（仅实例管理员 + CSRF，请求体 `confirm: true`）校验备份名称，只允许删除 `backups/` 根目录下的合法直系备份目录（非法名称/路径穿越返回 400），不存在返回 404，被 `backups/.restore-plan.json` 引用时返回 409 并保留文件。`pre-restore-*` 恢复前安全备份默认受保护：手动删除必须额外显式传入 `confirmProtected: true`（界面会二次确认）。每次删除尝试写审计 `console.backup.delete`，只记录备份名/字节数/文件数/创建时间等元信息与拒绝原因，不记口令或文件内容；不会清理升级回滚点或备份根以外的目录。
- 普通备份保留策略：控制台「设置 → 备份」可为手动、上传与手动命名的普通备份保存保留策略（保留最近 N 份或最近 N 天；关闭或设为 0 表示不自动清理）。`GET/POST /api/console/backup-retention`（仅实例管理员，写入需 CSRF）持久化到控制台设置并审计 `console.backup.retention`；`POST /api/console/backup-retention/preview` 只读预览将清理的备份（不删除、不落盘）；`POST /api/console/backup-retention/cleanup`（需显式 `confirm: true`）只删除策略命中的普通备份并审计 `console.backup.cleanup`。受保护备份永不被该策略清理：`.restore-plan.json` 引用的备份、全部 `pre-restore-*` 恢复前安全备份，以及仍由上方定时备份 retention 管理的 `scheduled-*`；执行清理前会获取定时备份独占锁，定时任务运行期间拒绝清理；升级回滚点不受影响。

### 状态

HivePost 处于**早期开发**阶段。当前仓库包含内核、工作区包、通用壳/宿主（`packages/host`）与通用服务器宿主及 PostgreSQL 平台底座（`packages/server`，可执行 `hivepost-server` / `hivepost-server-ops`）。产品通过 `ServerProduct`、能力解析器等扩展点接入；接口、目录结构与模块边界仍可能变化。

### 许可证

采用 [Apache License 2.0](LICENSE)。

名称与标识为 Nesee 的商标，许可证不包含商标授权。

*由 [Nesee](https://nesee.cn) 开源的项目。*

---

## Repository layout

```
packages/core              hivepost-core — event log, manifests, bundles, layouts,
                           WASM/JS plugin runtime, jobs, capabilities & action gate,
                           vault, backup/sync extension points, publisher registry,
                           official plugins (packages/core/plugins)
packages/workspace-core    hivepost-workspace-core — E2EE workspace format & crypto
packages/workspace-wasm    hivepost-workspace-wasm — browser workspace WASM ABI
packages/host              hivepost-host — site layout/config/state upgrade, app manifest
                           catalog, theme assembly, host HTTP API, generic workbench shell
packages/server            hivepost-server — server host, PostgreSQL platform foundation,
                           site wizard/console, site-template/ (zip distribution samples)
xtask                      repository tooling — template verification & zip packaging
docs/                      documentation — index, deployment, configuration, extensions, API, architecture baseline
docs/journal.md            development journal — one short entry per slice (what/verified/commit/next)
```

Run the test suite:

```bash
cargo test --workspace -j 1
# with a real PostgreSQL for the platform/site integration tests:
HIVEPOST_TEST_ADMIN_DATABASE_URL=postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable cargo test --workspace -j 1
```

Build / verify the server zip distribution:

```bash
cargo run -p xtask -- verify-template
cargo run -p xtask -- package-server --profile release
```
