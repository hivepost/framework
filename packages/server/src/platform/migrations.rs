use super::PlatformError;
use sha2::{Digest, Sha256};
use std::time::Instant;
use tokio_postgres::Client;

/// 当前程序期望的平台 schema 版本（最后一个迁移的版本号）。
pub const PLATFORM_SCHEMA_VERSION: i32 = 17;

/// 固定会话级 advisory lock 键，避免并发迁移进程互相踩踏。
pub(crate) const MIGRATION_LOCK_KEY: i64 = 0x544C_5030_0001;

#[derive(Debug, Clone, Copy)]
pub struct Migration {
    pub version: i32,
    pub name: &'static str,
    pub sql: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    pub from_version: i32,
    pub to_version: i32,
    pub applied: Vec<i32>,
}

pub(crate) const MIGRATION_METADATA_SQL: &str = r#"
CREATE SCHEMA IF NOT EXISTS hivepost_platform;
CREATE TABLE IF NOT EXISTS hivepost_platform.schema_migrations (
    version INTEGER PRIMARY KEY CHECK (version > 0),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
    checksum TEXT NOT NULL CHECK (length(checksum) = 64),
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    execution_ms BIGINT NOT NULL DEFAULT 0 CHECK (execution_ms >= 0)
);
"#;

/// 迁移 1：最小平台表（账号/工作区/成员/角色/会话/审计），全部不含业务域概念。
/// 所有工作区范围表带 `workspace_id`；`accounts`/`roles`/`instance_role_grants`
/// 为明确实例级表；`sessions.workspace_id` 可空表示实例级会话；
/// `audit_events` 通过 `scope + workspace_id` 约束显式区分实例级与工作区级事件。
const MIGRATION_0001_SQL: &str = r#"
CREATE TABLE hivepost_platform.accounts (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
    username TEXT NOT NULL CHECK (length(btrim(username)) BETWEEN 1 AND 128),
    display_name TEXT NOT NULL DEFAULT '' CHECK (length(display_name) <= 256),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX accounts_username_ci_unique
    ON hivepost_platform.accounts (lower(username));

CREATE TABLE hivepost_platform.workspaces (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
    slug TEXT NOT NULL CHECK (length(btrim(slug)) BETWEEN 1 AND 128),
    name TEXT NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 200),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX workspaces_slug_ci_unique
    ON hivepost_platform.workspaces (lower(slug));

CREATE TABLE hivepost_platform.roles (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    scope TEXT NOT NULL CHECK (scope IN ('instance', 'workspace')),
    name TEXT NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 128),
    description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 512),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO hivepost_platform.roles (id, scope, name, description) VALUES
    ('instance_admin', 'instance', '实例管理员', '管理实例、账号、配额、备份与信任根；不默认获得工作区内容权限'),
    ('workspace_owner', 'workspace', '工作区所有者', '管理工作区成员、角色与工作区设置'),
    ('workspace_admin', 'workspace', '工作区管理员', '协助管理工作区成员与设置'),
    ('workspace_editor', 'workspace', '工作区编辑者', '读写工作区内容'),
    ('workspace_viewer', 'workspace', '工作区查看者', '只读查看工作区内容');

CREATE TABLE hivepost_platform.workspace_memberships (
    workspace_id TEXT NOT NULL REFERENCES hivepost_platform.workspaces(id) ON DELETE CASCADE,
    account_id TEXT NOT NULL REFERENCES hivepost_platform.accounts(id) ON DELETE CASCADE,
    role_id TEXT NOT NULL REFERENCES hivepost_platform.roles(id) ON DELETE RESTRICT,
    granted_by TEXT REFERENCES hivepost_platform.accounts(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, account_id)
);
CREATE INDEX workspace_memberships_account_idx
    ON hivepost_platform.workspace_memberships (account_id);

CREATE TABLE hivepost_platform.instance_role_grants (
    account_id TEXT NOT NULL REFERENCES hivepost_platform.accounts(id) ON DELETE CASCADE,
    role_id TEXT NOT NULL REFERENCES hivepost_platform.roles(id) ON DELETE RESTRICT,
    granted_by TEXT REFERENCES hivepost_platform.accounts(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, role_id)
);

CREATE TABLE hivepost_platform.sessions (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
    account_id TEXT NOT NULL REFERENCES hivepost_platform.accounts(id) ON DELETE CASCADE,
    workspace_id TEXT REFERENCES hivepost_platform.workspaces(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash) BETWEEN 32 AND 128),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CHECK (expires_at > created_at)
);
CREATE INDEX sessions_account_idx ON hivepost_platform.sessions (account_id);
CREATE INDEX sessions_expires_idx ON hivepost_platform.sessions (expires_at);

CREATE TABLE hivepost_platform.audit_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scope TEXT NOT NULL CHECK (scope IN ('instance', 'workspace')),
    workspace_id TEXT REFERENCES hivepost_platform.workspaces(id) ON DELETE RESTRICT,
    actor_type TEXT NOT NULL DEFAULT 'system' CHECK (actor_type IN ('account', 'system', 'service', 'agent')),
    actor_id TEXT,
    action TEXT NOT NULL CHECK (length(action) BETWEEN 1 AND 128),
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
    request_id TEXT,
    target_type TEXT,
    target_id TEXT,
    detail JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(detail) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT audit_events_scope_workspace CHECK (
        (scope = 'instance' AND workspace_id IS NULL)
        OR (scope = 'workspace' AND workspace_id IS NOT NULL)
    )
);
CREATE INDEX audit_events_workspace_time_idx
    ON hivepost_platform.audit_events (workspace_id, created_at DESC);
CREATE INDEX audit_events_time_idx
    ON hivepost_platform.audit_events (created_at DESC);
"#;

/// 迁移 2：平台账号口令哈希与会话 CSRF 令牌（S0-2 平台认证/会话落 PG）。
/// 只加可空列以兼容旧版本空库/重跑；新登录/初始化写入非空值。
const MIGRATION_0002_SQL: &str = r#"
ALTER TABLE hivepost_platform.accounts
    ADD COLUMN password_hash TEXT,
    ADD COLUMN password_updated_at TIMESTAMPTZ;

ALTER TABLE hivepost_platform.sessions
    ADD COLUMN csrf_token TEXT;
"#;

/// 迁移 3：多成员工作区 E2EE 平台数据模型（ADR 0101 §3–§7，S1 切片 2A）。
/// 只增不改迁移 1/2；旧 `ws_default` 与既有行默认标记 `legacy_seed`/`key_epoch=0`。
/// 工作区删除采用保留期 + 脱敏墓碑（不物理删除 `workspaces` 行，保留审计外键锚点）。
const MIGRATION_0003_SQL: &str = r#"
ALTER TABLE hivepost_platform.workspaces
    ADD COLUMN vault_mode TEXT NOT NULL DEFAULT 'legacy_seed'
        CHECK (vault_mode IN ('legacy_seed', 'workspace_e2ee')),
    ADD COLUMN key_epoch BIGINT NOT NULL DEFAULT 0 CHECK (key_epoch >= 0),
    ADD COLUMN rotation_state TEXT NOT NULL DEFAULT 'steady'
        CHECK (rotation_state IN ('steady', 'pending')),
    ADD COLUMN directory_version BIGINT NOT NULL DEFAULT 0 CHECK (directory_version >= 0),
    ADD COLUMN directory_sha256 TEXT
        CHECK (directory_sha256 IS NULL OR length(directory_sha256) = 64),
    ADD COLUMN updated_by TEXT REFERENCES hivepost_platform.accounts(id) ON DELETE SET NULL,
    ADD COLUMN deleted_at TIMESTAMPTZ,
    ADD COLUMN purge_after TIMESTAMPTZ,
    ADD COLUMN content_restricted BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE hivepost_platform.workspaces
    DROP CONSTRAINT workspaces_status_check;
ALTER TABLE hivepost_platform.workspaces
    ADD CONSTRAINT workspaces_status_check
        CHECK (status IN ('active', 'archived', 'deleted'));
ALTER TABLE hivepost_platform.workspaces
    ADD CONSTRAINT workspaces_vault_mode_consistency CHECK (
        (vault_mode = 'legacy_seed' AND key_epoch = 0 AND rotation_state = 'steady'
            AND directory_version = 0 AND directory_sha256 IS NULL)
        OR (vault_mode = 'workspace_e2ee' AND (
            (directory_version = 0 AND directory_sha256 IS NULL AND key_epoch >= 0)
            OR (directory_version > 0 AND key_epoch >= 1 AND directory_sha256 IS NOT NULL)
        ))
    );

ALTER TABLE hivepost_platform.workspace_memberships
    ADD COLUMN status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'suspended')),
    ADD COLUMN removed_at TIMESTAMPTZ,
    ADD COLUMN removed_by TEXT REFERENCES hivepost_platform.accounts(id) ON DELETE SET NULL;

CREATE TABLE hivepost_platform.account_roots (
    account_id TEXT PRIMARY KEY REFERENCES hivepost_platform.accounts(id) ON DELETE CASCADE,
    root_public_key TEXT NOT NULL UNIQUE
        CHECK (length(root_public_key) = 64 AND root_public_key ~ '^[0-9a-f]{64}$'),
    schema INTEGER NOT NULL DEFAULT 1 CHECK (schema >= 1),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE hivepost_platform.account_devices (
    device_id TEXT PRIMARY KEY CHECK (length(device_id) BETWEEN 1 AND 128),
    account_id TEXT NOT NULL REFERENCES hivepost_platform.accounts(id) ON DELETE CASCADE,
    sig_public_key TEXT NOT NULL CHECK (length(sig_public_key) = 64),
    kex_public_key TEXT NOT NULL CHECK (length(kex_public_key) = 64),
    credential_json TEXT NOT NULL,
    credential_sha256 TEXT NOT NULL CHECK (length(credential_sha256) = 64),
    label TEXT NOT NULL DEFAULT '' CHECK (char_length(label) <= 120),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ,
    UNIQUE (account_id, sig_public_key)
);
CREATE INDEX account_devices_account_idx
    ON hivepost_platform.account_devices (account_id, status);

CREATE TABLE hivepost_platform.workspace_invitations (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
    workspace_id TEXT NOT NULL REFERENCES hivepost_platform.workspaces(id) ON DELETE CASCADE,
    invitee_account_id TEXT NOT NULL REFERENCES hivepost_platform.accounts(id) ON DELETE CASCADE,
    role_id TEXT NOT NULL REFERENCES hivepost_platform.roles(id) ON DELETE RESTRICT,
    history_scope TEXT NOT NULL DEFAULT 'from_now'
        CHECK (history_scope IN ('from_now', 'full')),
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'accepted', 'revoked', 'expired')),
    invited_by TEXT NOT NULL REFERENCES hivepost_platform.accounts(id) ON DELETE RESTRICT,
    approved_by_device_id TEXT REFERENCES hivepost_platform.account_devices(device_id) ON DELETE SET NULL,
    directory_version BIGINT CHECK (directory_version IS NULL OR directory_version >= 1),
    invited_key_epoch BIGINT NOT NULL CHECK (invited_key_epoch >= 1),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ,
    CHECK (expires_at > created_at),
    CHECK (history_scope <> 'full' OR approved_by_device_id IS NOT NULL)
);
CREATE UNIQUE INDEX workspace_invitations_pending_unique
    ON hivepost_platform.workspace_invitations (workspace_id, invitee_account_id)
    WHERE status = 'pending';
CREATE INDEX workspace_invitations_invitee_idx
    ON hivepost_platform.workspace_invitations (invitee_account_id, status);

CREATE TABLE hivepost_platform.workspace_directories (
    workspace_id TEXT NOT NULL REFERENCES hivepost_platform.workspaces(id) ON DELETE CASCADE,
    version BIGINT NOT NULL CHECK (version >= 1),
    previous_sha256 TEXT CHECK (previous_sha256 IS NULL OR length(previous_sha256) = 64),
    directory_sha256 TEXT NOT NULL CHECK (length(directory_sha256) = 64),
    document_json TEXT NOT NULL CHECK (octet_length(document_json) <= 262144),
    signer_device_id TEXT NOT NULL REFERENCES hivepost_platform.account_devices(device_id) ON DELETE RESTRICT,
    signature TEXT NOT NULL,
    key_epoch BIGINT NOT NULL CHECK (key_epoch >= 0),
    rotation_state TEXT NOT NULL CHECK (rotation_state IN ('steady', 'pending')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, version)
);

CREATE TABLE hivepost_platform.workspace_key_epochs (
    workspace_id TEXT NOT NULL REFERENCES hivepost_platform.workspaces(id) ON DELETE CASCADE,
    epoch BIGINT NOT NULL CHECK (epoch >= 1),
    state TEXT NOT NULL CHECK (state IN ('pending', 'active', 'retired')),
    directory_version BIGINT NOT NULL CHECK (directory_version >= 1),
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    activated_at TIMESTAMPTZ,
    retired_at TIMESTAMPTZ,
    PRIMARY KEY (workspace_id, epoch)
);
CREATE UNIQUE INDEX workspace_key_epochs_one_pending
    ON hivepost_platform.workspace_key_epochs (workspace_id) WHERE state = 'pending';
CREATE UNIQUE INDEX workspace_key_epochs_one_active
    ON hivepost_platform.workspace_key_epochs (workspace_id) WHERE state = 'active';

CREATE TABLE hivepost_platform.workspace_key_envelopes (
    envelope_id TEXT PRIMARY KEY CHECK (length(envelope_id) BETWEEN 1 AND 128),
    workspace_id TEXT NOT NULL REFERENCES hivepost_platform.workspaces(id) ON DELETE CASCADE,
    key_epoch BIGINT NOT NULL CHECK (key_epoch >= 1),
    recipient_account_id TEXT NOT NULL REFERENCES hivepost_platform.accounts(id) ON DELETE CASCADE,
    recipient_device_id TEXT NOT NULL REFERENCES hivepost_platform.account_devices(device_id) ON DELETE CASCADE,
    recipient_kex_public_key TEXT NOT NULL CHECK (length(recipient_kex_public_key) = 64),
    sender_device_id TEXT NOT NULL REFERENCES hivepost_platform.account_devices(device_id) ON DELETE RESTRICT,
    envelope_sha256 TEXT NOT NULL CHECK (length(envelope_sha256) = 64),
    envelope_json TEXT NOT NULL CHECK (octet_length(envelope_json) <= 16384),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, recipient_device_id, key_epoch),
    UNIQUE (workspace_id, envelope_sha256)
);
CREATE INDEX workspace_key_envelopes_recipient_idx
    ON hivepost_platform.workspace_key_envelopes (workspace_id, recipient_device_id, key_epoch);

CREATE TABLE hivepost_platform.workspace_recovery_packages (
    workspace_id TEXT NOT NULL REFERENCES hivepost_platform.workspaces(id) ON DELETE CASCADE,
    recovery_version BIGINT NOT NULL CHECK (recovery_version >= 1),
    package_sha256 TEXT NOT NULL CHECK (length(package_sha256) = 64),
    package_json TEXT NOT NULL CHECK (octet_length(package_json) <= 262144),
    updated_by_device_id TEXT NOT NULL REFERENCES hivepost_platform.account_devices(device_id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, recovery_version)
);

CREATE TABLE hivepost_platform.workspace_objects (
    workspace_id TEXT NOT NULL REFERENCES hivepost_platform.workspaces(id) ON DELETE CASCADE,
    object_key TEXT NOT NULL CHECK (length(object_key) BETWEEN 1 AND 200),
    object_type TEXT NOT NULL CHECK (object_type IN (
        'record_meta', 'version_body', 'asset', 'evidence_meta',
        'fact_segment', 'sync_envelope', 'other'
    )),
    key_epoch BIGINT NOT NULL CHECK (key_epoch >= 1),
    cipher_sha256 TEXT NOT NULL CHECK (length(cipher_sha256) = 64),
    byte_size BIGINT NOT NULL CHECK (byte_size > 0 AND byte_size <= 16777216),
    storage_relpath TEXT NOT NULL CHECK (length(storage_relpath) BETWEEN 1 AND 512),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object'),
    created_by_device_id TEXT REFERENCES hivepost_platform.account_devices(device_id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at TIMESTAMPTZ,
    PRIMARY KEY (workspace_id, object_key),
    UNIQUE (workspace_id, cipher_sha256)
);
CREATE INDEX workspace_objects_epoch_idx
    ON hivepost_platform.workspace_objects (workspace_id, key_epoch);

CREATE TABLE hivepost_platform.workspace_object_refs (
    workspace_id TEXT NOT NULL,
    from_key TEXT NOT NULL,
    to_key TEXT NOT NULL,
    relation TEXT NOT NULL CHECK (relation IN ('version_body', 'asset', 'evidence', 'parent', 'dependency')),
    PRIMARY KEY (workspace_id, from_key, to_key, relation),
    FOREIGN KEY (workspace_id, from_key)
        REFERENCES hivepost_platform.workspace_objects(workspace_id, object_key) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, to_key)
        REFERENCES hivepost_platform.workspace_objects(workspace_id, object_key) ON DELETE CASCADE
);

CREATE TABLE hivepost_platform.workspace_quotas (
    workspace_id TEXT PRIMARY KEY REFERENCES hivepost_platform.workspaces(id) ON DELETE CASCADE,
    max_bytes BIGINT NOT NULL CHECK (max_bytes > 0),
    max_objects BIGINT NOT NULL CHECK (max_objects > 0),
    max_members INTEGER NOT NULL CHECK (max_members BETWEEN 1 AND 64),
    max_plugins INTEGER NOT NULL CHECK (max_plugins > 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE hivepost_platform.workspace_plugins (
    workspace_id TEXT NOT NULL REFERENCES hivepost_platform.workspaces(id) ON DELETE CASCADE,
    plugin_id TEXT NOT NULL CHECK (length(plugin_id) BETWEEN 1 AND 128),
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    granted_permissions JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(granted_permissions) = 'array'),
    updated_by TEXT REFERENCES hivepost_platform.accounts(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, plugin_id)
);
"#;

/// 迁移 4：工作区恢复准入幂等记录表（ADR 0104 §2，S1 恢复切片 B）。
/// 只新增 `workspace_recovery_claims`，不改迁移 1–3；只存公开元数据、请求语义指纹
/// 与首次接受结果 JSON，不含 WK/私钥/恢复码/信封密文/明文。
const MIGRATION_0004_SQL: &str = r#"
CREATE TABLE hivepost_platform.workspace_recovery_claims (
    workspace_id TEXT NOT NULL REFERENCES hivepost_platform.workspaces(id) ON DELETE CASCADE,
    claim_id TEXT NOT NULL CHECK (length(claim_id) BETWEEN 1 AND 128),
    account_id TEXT NOT NULL REFERENCES hivepost_platform.accounts(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL REFERENCES hivepost_platform.account_devices(device_id) ON DELETE CASCADE,
    previous_directory_sha256 TEXT NOT NULL CHECK (length(previous_directory_sha256) = 64),
    directory_version BIGINT NOT NULL CHECK (directory_version >= 1),
    directory_sha256 TEXT NOT NULL CHECK (length(directory_sha256) = 64),
    key_epoch BIGINT NOT NULL CHECK (key_epoch >= 1),
    rotation_target_epoch BIGINT NOT NULL CHECK (rotation_target_epoch = key_epoch + 1),
    recovery_version BIGINT NOT NULL CHECK (recovery_version >= 1),
    request_sha256 TEXT NOT NULL CHECK (length(request_sha256) = 64),
    result_json TEXT NOT NULL CHECK (octet_length(result_json) <= 65536),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, claim_id),
    UNIQUE (workspace_id, directory_version),
    UNIQUE (workspace_id, directory_sha256)
);
CREATE INDEX workspace_recovery_claims_account_idx
    ON hivepost_platform.workspace_recovery_claims (workspace_id, account_id, created_at DESC);
"#;

/// 迁移 5：PostgreSQL RLS 工作区隔离纵深防御（ADR 0105 §4.2，S1 余项切片 A）。
/// 只追加事务局部作用域辅助函数与策略并启用 `ENABLE + FORCE ROW LEVEL SECURITY`，
/// 不改表结构/既有数据；上下文 GUC 固定为 `hivepost.scope_kind` /
/// `hivepost.workspace_id` / `hivepost.account_id`（未设置即 fail-closed）。
const MIGRATION_0005_SQL: &str = r#"
CREATE FUNCTION hivepost_platform.rls_scope_kind() RETURNS text
LANGUAGE sql STABLE AS $$
    SELECT COALESCE(NULLIF(current_setting('hivepost.scope_kind', true), ''), 'none')
$$;

CREATE FUNCTION hivepost_platform.rls_workspace_id() RETURNS text
LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('hivepost.workspace_id', true), '')
$$;

CREATE FUNCTION hivepost_platform.rls_account_id() RETURNS text
LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('hivepost.account_id', true), '')
$$;

-- 内容表（严格）：仅 workspace 匹配或 maintenance。
ALTER TABLE hivepost_platform.workspace_directories ENABLE ROW LEVEL SECURITY;
ALTER TABLE hivepost_platform.workspace_directories FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_directories_scope ON hivepost_platform.workspace_directories
    FOR ALL
    USING (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    )
    WITH CHECK (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    );

ALTER TABLE hivepost_platform.workspace_key_epochs ENABLE ROW LEVEL SECURITY;
ALTER TABLE hivepost_platform.workspace_key_epochs FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_key_epochs_scope ON hivepost_platform.workspace_key_epochs
    FOR ALL
    USING (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    )
    WITH CHECK (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    );

ALTER TABLE hivepost_platform.workspace_key_envelopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE hivepost_platform.workspace_key_envelopes FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_key_envelopes_scope ON hivepost_platform.workspace_key_envelopes
    FOR ALL
    USING (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    )
    WITH CHECK (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    );

ALTER TABLE hivepost_platform.workspace_recovery_packages ENABLE ROW LEVEL SECURITY;
ALTER TABLE hivepost_platform.workspace_recovery_packages FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_recovery_packages_scope ON hivepost_platform.workspace_recovery_packages
    FOR ALL
    USING (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    )
    WITH CHECK (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    );

ALTER TABLE hivepost_platform.workspace_recovery_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE hivepost_platform.workspace_recovery_claims FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_recovery_claims_scope ON hivepost_platform.workspace_recovery_claims
    FOR ALL
    USING (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    )
    WITH CHECK (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    );

ALTER TABLE hivepost_platform.workspace_objects ENABLE ROW LEVEL SECURITY;
ALTER TABLE hivepost_platform.workspace_objects FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_objects_scope ON hivepost_platform.workspace_objects
    FOR ALL
    USING (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    )
    WITH CHECK (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    );

ALTER TABLE hivepost_platform.workspace_object_refs ENABLE ROW LEVEL SECURITY;
ALTER TABLE hivepost_platform.workspace_object_refs FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_object_refs_scope ON hivepost_platform.workspace_object_refs
    FOR ALL
    USING (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    )
    WITH CHECK (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    );

-- 元数据表：workspaces（id 列；account 仅本人 active 成员可读，写仅 workspace/instance/maintenance）。
ALTER TABLE hivepost_platform.workspaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE hivepost_platform.workspaces FORCE ROW LEVEL SECURITY;
CREATE POLICY workspaces_select ON hivepost_platform.workspaces
    FOR SELECT
    USING (
        hivepost_platform.rls_scope_kind() IN ('maintenance', 'instance')
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND id = hivepost_platform.rls_workspace_id())
        OR (hivepost_platform.rls_scope_kind() = 'account'
            AND EXISTS (
                SELECT 1 FROM hivepost_platform.workspace_memberships wm
                WHERE wm.workspace_id = workspaces.id
                  AND wm.account_id = hivepost_platform.rls_account_id()
                  AND wm.status = 'active'
            ))
    );
CREATE POLICY workspaces_insert ON hivepost_platform.workspaces
    FOR INSERT
    WITH CHECK (
        hivepost_platform.rls_scope_kind() IN ('maintenance', 'instance')
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND id = hivepost_platform.rls_workspace_id())
    );
CREATE POLICY workspaces_update ON hivepost_platform.workspaces
    FOR UPDATE
    USING (
        hivepost_platform.rls_scope_kind() IN ('maintenance', 'instance')
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND id = hivepost_platform.rls_workspace_id())
    )
    WITH CHECK (
        hivepost_platform.rls_scope_kind() IN ('maintenance', 'instance')
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND id = hivepost_platform.rls_workspace_id())
    );
CREATE POLICY workspaces_delete ON hivepost_platform.workspaces
    FOR DELETE
    USING (
        hivepost_platform.rls_scope_kind() IN ('maintenance', 'instance')
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND id = hivepost_platform.rls_workspace_id())
    );

-- workspace_memberships：account 仅本人行只读；instance/maintenance/workspace 按白名单。
ALTER TABLE hivepost_platform.workspace_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE hivepost_platform.workspace_memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_memberships_select ON hivepost_platform.workspace_memberships
    FOR SELECT
    USING (
        hivepost_platform.rls_scope_kind() IN ('maintenance', 'instance')
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
        OR (hivepost_platform.rls_scope_kind() = 'account'
            AND account_id = hivepost_platform.rls_account_id())
    );
CREATE POLICY workspace_memberships_insert ON hivepost_platform.workspace_memberships
    FOR INSERT
    WITH CHECK (
        hivepost_platform.rls_scope_kind() IN ('maintenance', 'instance')
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    );
CREATE POLICY workspace_memberships_update ON hivepost_platform.workspace_memberships
    FOR UPDATE
    USING (
        hivepost_platform.rls_scope_kind() IN ('maintenance', 'instance')
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    )
    WITH CHECK (
        hivepost_platform.rls_scope_kind() IN ('maintenance', 'instance')
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    );
CREATE POLICY workspace_memberships_delete ON hivepost_platform.workspace_memberships
    FOR DELETE
    USING (
        hivepost_platform.rls_scope_kind() IN ('maintenance', 'instance')
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    );

-- workspace_invitations：account 仅本人被邀请行只读；写仅 workspace/maintenance。
ALTER TABLE hivepost_platform.workspace_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE hivepost_platform.workspace_invitations FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_invitations_select ON hivepost_platform.workspace_invitations
    FOR SELECT
    USING (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
        OR (hivepost_platform.rls_scope_kind() = 'account'
            AND invitee_account_id = hivepost_platform.rls_account_id())
    );
CREATE POLICY workspace_invitations_insert ON hivepost_platform.workspace_invitations
    FOR INSERT
    WITH CHECK (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    );
CREATE POLICY workspace_invitations_update ON hivepost_platform.workspace_invitations
    FOR UPDATE
    USING (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    )
    WITH CHECK (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    );
CREATE POLICY workspace_invitations_delete ON hivepost_platform.workspace_invitations
    FOR DELETE
    USING (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    );

-- workspace_quotas / workspace_plugins：仅 workspace 匹配或 maintenance。
ALTER TABLE hivepost_platform.workspace_quotas ENABLE ROW LEVEL SECURITY;
ALTER TABLE hivepost_platform.workspace_quotas FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_quotas_scope ON hivepost_platform.workspace_quotas
    FOR ALL
    USING (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    )
    WITH CHECK (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    );

ALTER TABLE hivepost_platform.workspace_plugins ENABLE ROW LEVEL SECURITY;
ALTER TABLE hivepost_platform.workspace_plugins FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_plugins_scope ON hivepost_platform.workspace_plugins
    FOR ALL
    USING (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    )
    WITH CHECK (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    );

-- audit_events：按 scope 拆分 SELECT/INSERT；工作区行仅本工作区可见/可写，
-- 实例行（workspace_id IS NULL）仅 instance/maintenance 可读、允许来自 workspace/account/instance scope 写入。
ALTER TABLE hivepost_platform.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE hivepost_platform.audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_events_select ON hivepost_platform.audit_events
    FOR SELECT
    USING (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND scope = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
        OR (hivepost_platform.rls_scope_kind() = 'instance'
            AND scope = 'instance'
            AND workspace_id IS NULL)
    );
CREATE POLICY audit_events_insert ON hivepost_platform.audit_events
    FOR INSERT
    WITH CHECK (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND scope = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
        OR (scope = 'instance'
            AND workspace_id IS NULL
            AND hivepost_platform.rls_scope_kind() IN ('workspace', 'account', 'instance'))
    );
"#;

/// 迁移 6：设备请求 nonce 与恢复限速共享状态（ADR 0106 §4.1，S1 余项切片 A）。
/// 两张实例级临时运维表（无 workspace_id，不启用工作区 RLS；不含密钥/请求体/明文 IP 或账号）；
/// 不进整实例备份/单工作区恢复/verifier，不改变迁移 1–5。
const MIGRATION_0006_SQL: &str = r#"
CREATE TABLE hivepost_platform.workspace_request_nonces (
    device_id TEXT NOT NULL REFERENCES hivepost_platform.account_devices(device_id) ON DELETE CASCADE,
    nonce TEXT NOT NULL CHECK (nonce ~ '^[0-9a-f]{32}$'),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, nonce)
);
CREATE INDEX workspace_request_nonces_expires_idx
    ON hivepost_platform.workspace_request_nonces (expires_at);

CREATE TABLE hivepost_platform.recovery_rate_attempts (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    bucket_key TEXT NOT NULL CHECK (bucket_key ~ '^[0-9a-f]{64}$'),
    attempt_at_ms BIGINT NOT NULL CHECK (attempt_at_ms >= 0)
);
CREATE INDEX recovery_rate_attempts_bucket_idx
    ON hivepost_platform.recovery_rate_attempts (bucket_key, attempt_at_ms);
CREATE INDEX recovery_rate_attempts_time_idx
    ON hivepost_platform.recovery_rate_attempts (attempt_at_ms);
"#;

/// 迁移 7：服务端应用包平台表与工作区级 RLS（ADR 0109 §6.1–§6.2，S2-A）。
/// 只新增 4 张表（`server_apps`/`server_app_migrations`/`server_app_operations`/`workspace_apps`），
/// `workspace_apps` 启用 `ENABLE + FORCE ROW LEVEL SECURITY`（仅 `workspace`/`maintenance`）；
/// `server_app_operations` 为可丢弃生命周期观测，不进备份闭包/单工作区恢复；不改迁移 1–6。
const MIGRATION_0007_SQL: &str = r#"
CREATE TABLE hivepost_platform.server_apps (
    app_id TEXT PRIMARY KEY CHECK (app_id ~ '^app-[a-z0-9]([a-z0-9-]{0,33}[a-z0-9])?$'),
    name TEXT NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 80),
    version TEXT NOT NULL CHECK (version ~ '^[0-9]+\.[0-9]+\.[0-9]+$'),
    publisher_id TEXT NOT NULL CHECK (length(publisher_id) BETWEEN 1 AND 128),
    namespace TEXT NOT NULL CHECK (length(namespace) BETWEEN 1 AND 128),
    key_fingerprint TEXT NOT NULL CHECK (key_fingerprint ~ '^[0-9a-f]{64}$'),
    publisher_control_epoch BIGINT NOT NULL DEFAULT 0 CHECK (publisher_control_epoch >= 0),
    artifact_sha256 TEXT NOT NULL CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$'),
    manifest_sha256 TEXT NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
    manifest_json TEXT NOT NULL CHECK (octet_length(manifest_json) <= 65536),
    signature_json TEXT NOT NULL CHECK (octet_length(signature_json) <= 4096),
    runtime_class TEXT NOT NULL CHECK (runtime_class = 'first-party'),
    status TEXT NOT NULL CHECK (status IN ('installed', 'disabled', 'uninstalled_retained')),
    disabled_reason TEXT CHECK (disabled_reason IS NULL OR char_length(disabled_reason) <= 200),
    schema_version INTEGER NOT NULL CHECK (schema_version >= 0),
    installed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    uninstalled_at TIMESTAMPTZ,
    CHECK ((status = 'uninstalled_retained') = (uninstalled_at IS NOT NULL))
);

CREATE TABLE hivepost_platform.server_app_migrations (
    app_id TEXT NOT NULL REFERENCES hivepost_platform.server_apps(app_id) ON DELETE RESTRICT,
    version INTEGER NOT NULL CHECK (version >= 1),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    checksum TEXT NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'),
    destructive BOOLEAN NOT NULL DEFAULT false,
    app_version TEXT NOT NULL CHECK (app_version ~ '^[0-9]+\.[0-9]+\.[0-9]+$'),
    sql_text TEXT NOT NULL CHECK (octet_length(sql_text) <= 262144),
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    execution_ms BIGINT NOT NULL DEFAULT 0 CHECK (execution_ms >= 0),
    PRIMARY KEY (app_id, version)
);

CREATE TABLE hivepost_platform.server_app_operations (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    app_id TEXT NOT NULL REFERENCES hivepost_platform.server_apps(app_id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('install', 'upgrade', 'disable', 'enable', 'uninstall', 'reinstall', 'purge-schema')),
    from_version TEXT,
    to_version TEXT,
    status TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'failed')),
    error_code TEXT CHECK (error_code IS NULL OR length(error_code) <= 64),
    actor_type TEXT NOT NULL DEFAULT 'service' CHECK (actor_type IN ('account', 'service', 'system')),
    actor_id TEXT,
    request_id TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ
);
CREATE INDEX server_app_operations_app_idx
    ON hivepost_platform.server_app_operations (app_id, started_at);

CREATE TABLE hivepost_platform.workspace_apps (
    workspace_id TEXT NOT NULL REFERENCES hivepost_platform.workspaces(id) ON DELETE CASCADE,
    app_id TEXT NOT NULL REFERENCES hivepost_platform.server_apps(app_id) ON DELETE RESTRICT,
    status TEXT NOT NULL CHECK (status IN ('enabled', 'disabled', 'needs-reconsent', 'retained')),
    enabled_version TEXT,
    consent_sha256 TEXT CHECK (consent_sha256 IS NULL OR consent_sha256 ~ '^[0-9a-f]{64}$'),
    granted_capabilities JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(granted_capabilities) = 'array'),
    granted_data_domains JSONB NOT NULL DEFAULT '["app-data"]'::jsonb
        CHECK (jsonb_typeof(granted_data_domains) = 'array'
               AND (jsonb_array_length(granted_data_domains) = 0
                    OR granted_data_domains = '["app-data"]'::jsonb)),
    consented_by TEXT REFERENCES hivepost_platform.accounts(id) ON DELETE SET NULL,
    consented_at TIMESTAMPTZ,
    updated_by TEXT REFERENCES hivepost_platform.accounts(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, app_id),
    CHECK (status <> 'enabled' OR (enabled_version IS NOT NULL AND consent_sha256 IS NOT NULL)),
    CHECK (jsonb_array_length(granted_capabilities) <= 8)
);

ALTER TABLE hivepost_platform.workspace_apps ENABLE ROW LEVEL SECURITY;
ALTER TABLE hivepost_platform.workspace_apps FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_apps_scope ON hivepost_platform.workspace_apps
    FOR ALL
    USING (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    )
    WITH CHECK (
        hivepost_platform.rls_scope_kind() = 'maintenance'
        OR (hivepost_platform.rls_scope_kind() = 'workspace'
            AND workspace_id = hivepost_platform.rls_workspace_id())
    );
"#;

/// 迁移 8：S3 安装档位/首次体验/认证与运维安全基线（ADR 0110 §5.2，D7）。
/// 只追加：`instance_settings`、`account_totp`、临时运维表 `login_throttle`/`login_challenges`
/// 与 `accounts.password_policy_version`；不改迁移 1–7、不改既有表语义/工作区 RLS。
/// 已有账号的实例插入 `instance_settings(1,'team',NULL,FALSE)`（避免改变既有多工作区/邀请能力，
/// 不自动安装/启用任何插件、不迁移/不删除 `ws_default`）；新空库不插入，由 setup 写入档位。
const MIGRATION_0008_SQL: &str = r#"
CREATE TABLE hivepost_platform.instance_settings (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    install_profile TEXT NOT NULL CHECK (install_profile IN ('personal','team','blank')),
    default_workspace_id TEXT REFERENCES hivepost_platform.workspaces(id) ON DELETE SET NULL,
    agent_workbench_selected BOOLEAN NOT NULL DEFAULT TRUE,
    updated_by TEXT REFERENCES hivepost_platform.accounts(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE hivepost_platform.account_totp (
    account_id TEXT PRIMARY KEY REFERENCES hivepost_platform.accounts(id) ON DELETE CASCADE,
    secret_ciphertext TEXT NOT NULL,
    secret_nonce TEXT NOT NULL CHECK (secret_nonce ~ '^[0-9a-f]{24}$'),
    confirmed_at TIMESTAMPTZ,
    last_used_step BIGINT CHECK (last_used_step IS NULL OR last_used_step >= 0),
    recovery_code_hashes JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(recovery_code_hashes) = 'array'),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 临时运维表：不启用工作区 RLS，不进备份/单工作区恢复/verifier
CREATE TABLE hivepost_platform.login_throttle (
    bucket_key TEXT PRIMARY KEY CHECK (bucket_key ~ '^[0-9a-f]{64}$'),
    failures INTEGER NOT NULL DEFAULT 0 CHECK (failures >= 0),
    lock_round INTEGER NOT NULL DEFAULT 0 CHECK (lock_round >= 0),
    locked_until TIMESTAMPTZ,
    last_failure_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX login_throttle_locked_idx ON hivepost_platform.login_throttle (locked_until);

CREATE TABLE hivepost_platform.login_challenges (
    challenge_hash TEXT PRIMARY KEY CHECK (challenge_hash ~ '^[0-9a-f]{64}$'),
    account_id TEXT NOT NULL REFERENCES hivepost_platform.accounts(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    consumed_at TIMESTAMPTZ
);
CREATE INDEX login_challenges_expires_idx ON hivepost_platform.login_challenges (expires_at);

ALTER TABLE hivepost_platform.accounts
    ADD COLUMN password_policy_version INTEGER NOT NULL DEFAULT 0 CHECK (password_policy_version >= 0);

INSERT INTO hivepost_platform.instance_settings (id, install_profile, default_workspace_id, agent_workbench_selected)
SELECT 1, 'team', NULL, FALSE
WHERE EXISTS (SELECT 1 FROM hivepost_platform.accounts);
"#;

/// 迁移 9：普通工作区类型（ADR 0113/0114，Q5）。
/// 只扩展 `workspaces.vault_mode` 取值与一致性约束：新增 `ordinary`（普通工作区，沿用现有平台
/// 工作区模型与服务端可读存储）；`legacy_seed` / `workspace_e2ee` 语义与既有行不变，不改迁移 1–8。
const MIGRATION_0009_SQL: &str = r#"
ALTER TABLE hivepost_platform.workspaces
    DROP CONSTRAINT workspaces_vault_mode_check;
ALTER TABLE hivepost_platform.workspaces
    ADD CONSTRAINT workspaces_vault_mode_check
        CHECK (vault_mode IN ('legacy_seed', 'workspace_e2ee', 'ordinary'));

ALTER TABLE hivepost_platform.workspaces
    DROP CONSTRAINT workspaces_vault_mode_consistency;
ALTER TABLE hivepost_platform.workspaces
    ADD CONSTRAINT workspaces_vault_mode_consistency CHECK (
        (vault_mode IN ('legacy_seed', 'ordinary') AND key_epoch = 0 AND rotation_state = 'steady'
            AND directory_version = 0 AND directory_sha256 IS NULL)
        OR (vault_mode = 'workspace_e2ee' AND (
            (directory_version = 0 AND directory_sha256 IS NULL AND key_epoch >= 0)
            OR (directory_version > 0 AND key_epoch >= 1 AND directory_sha256 IS NOT NULL)
        ))
    );
"#;

/// 迁移 10：账号电子邮箱（初始管理员收集邮箱；用于展示与“用户名或邮箱登录”）。
/// 仅给 `accounts` 追加 `email` 列（空串表示未登记）与大小写不敏感唯一索引（空串不参与唯一）；
/// 不改迁移 1–9 的其他结构。
const MIGRATION_0010_SQL: &str = r#"
ALTER TABLE hivepost_platform.accounts
    ADD COLUMN IF NOT EXISTS email TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX IF NOT EXISTS accounts_email_ci_unique
    ON hivepost_platform.accounts (lower(email)) WHERE email <> '';
"#;

/// 迁移 11：账号一次性动作令牌（邀请设置口令 / 忘记口令重置）。
/// 只存令牌哈希（SHA-256 hex），不存明文；临时认证表不启用工作区 RLS，不进平台备份清单
/// （与 `login_challenges` 同类临时运维表）。
const MIGRATION_0011_SQL: &str = r#"
CREATE TABLE hivepost_platform.account_action_tokens (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES hivepost_platform.accounts(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL CHECK (purpose IN ('invite', 'password_reset')),
    token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX account_action_tokens_account_purpose_idx
    ON hivepost_platform.account_action_tokens (account_id, purpose);
CREATE INDEX account_action_tokens_expires_idx
    ON hivepost_platform.account_action_tokens (expires_at);
"#;

/// 迁移 12：类型化内容模型（内容类型/内容条目/分类法/条目-分类关系）。
/// 采用强类型列 + JSONB 字段（`fields` 按内容类型的字段契约校验，`body` 为严格受控的结构化块），
/// 不建 EAV/options 键值垃圾场；内容对外公开可读，属于实例级平台表（不进工作区 RLS）。
const MIGRATION_0012_SQL: &str = r#"
CREATE TABLE hivepost_platform.content_types (
    key TEXT PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9-]{1,31}$'),
    label TEXT NOT NULL CHECK (length(btrim(label)) BETWEEN 1 AND 60),
    description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 300),
    fields JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(fields) = 'array'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO hivepost_platform.content_types (key, label, description, fields) VALUES
    ('post', '文章', '站点的文章内容', '[{"key":"subtitle","label":"副标题","kind":"text","required":false,"maxChars":120}]'::jsonb),
    ('page', '页面', '独立静态页面', '[]'::jsonb);

CREATE TABLE hivepost_platform.content_terms (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    taxonomy TEXT NOT NULL CHECK (taxonomy IN ('category', 'tag')),
    slug TEXT NOT NULL CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND length(slug) <= 80),
    name TEXT NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 60),
    description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 300),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX content_terms_taxonomy_slug_unique
    ON hivepost_platform.content_terms (taxonomy, lower(slug));

CREATE TABLE hivepost_platform.content_entries (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    type_key TEXT NOT NULL REFERENCES hivepost_platform.content_types(key) ON UPDATE CASCADE ON DELETE RESTRICT,
    slug TEXT NOT NULL CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND length(slug) <= 80),
    title TEXT NOT NULL CHECK (length(btrim(title)) BETWEEN 1 AND 120),
    excerpt TEXT NOT NULL DEFAULT '' CHECK (length(excerpt) <= 300),
    body JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(body) = 'array'),
    fields JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(fields) = 'object'),
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'published', 'archived')),
    author_id TEXT REFERENCES hivepost_platform.accounts(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    published_at TIMESTAMPTZ,
    CHECK (status <> 'published' OR published_at IS NOT NULL)
);
CREATE UNIQUE INDEX content_entries_type_slug_unique
    ON hivepost_platform.content_entries (type_key, lower(slug));
CREATE INDEX content_entries_public_idx
    ON hivepost_platform.content_entries (type_key, status, published_at DESC);
CREATE INDEX content_entries_updated_idx
    ON hivepost_platform.content_entries (updated_at DESC);
CREATE INDEX content_entries_author_idx
    ON hivepost_platform.content_entries (author_id);

CREATE TABLE hivepost_platform.content_entry_terms (
    entry_id TEXT NOT NULL REFERENCES hivepost_platform.content_entries(id) ON DELETE CASCADE,
    term_id TEXT NOT NULL REFERENCES hivepost_platform.content_terms(id) ON DELETE CASCADE,
    PRIMARY KEY (entry_id, term_id)
);
CREATE INDEX content_entry_terms_term_idx
    ON hivepost_platform.content_entry_terms (term_id);
"#;

/// 迁移 13：媒体库与内容封面关联（内容寻址对象存放在 `data/media/objects/`，平台表只存元数据与变体索引）。
/// MIME/尺寸/大小在写入时由服务端嗅探与校验；`variants` 记录尺寸变体的内容寻址摘要，不存路径/URL。
const MIGRATION_0013_SQL: &str = r#"
CREATE TABLE hivepost_platform.media_assets (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    sha256 TEXT NOT NULL UNIQUE CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    filename TEXT NOT NULL CHECK (length(btrim(filename)) BETWEEN 1 AND 120),
    mime TEXT NOT NULL CHECK (mime IN ('image/png', 'image/jpeg', 'image/webp', 'image/gif', 'application/pdf', 'text/plain', 'text/markdown')),
    size_bytes BIGINT NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 8388608),
    width INTEGER CHECK (width IS NULL OR width > 0),
    height INTEGER CHECK (height IS NULL OR height > 0),
    alt TEXT NOT NULL DEFAULT '' CHECK (length(alt) <= 300),
    title TEXT NOT NULL DEFAULT '' CHECK (length(title) <= 120),
    variants JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(variants) = 'array'),
    created_by TEXT REFERENCES hivepost_platform.accounts(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX media_assets_created_idx
    ON hivepost_platform.media_assets (created_at DESC, id DESC);

ALTER TABLE hivepost_platform.content_entries
    ADD COLUMN featured_media_id TEXT REFERENCES hivepost_platform.media_assets(id) ON DELETE SET NULL;
CREATE INDEX content_entries_featured_media_idx
    ON hivepost_platform.content_entries (featured_media_id);
"#;

/// 迁移 14：账号公开资料（R2-4 公开 handle 与资料增强）。
/// `public_handle` 为空表示沿用登录用户名（`COALESCE(public_handle, username)` 为当前公开 handle）；
/// `previous_handles` 保存历史 handle（小写、按时间追加）用于旧 `/space/{handle}` 链接 302 到新地址；
/// `public_bio` 最多 500 字符；`avatar_media_id` 只引用媒体库图片（删除媒体时置空）。
const MIGRATION_0014_SQL: &str = r#"
ALTER TABLE hivepost_platform.accounts
    ADD COLUMN public_handle TEXT,
    ADD COLUMN previous_handles TEXT[] NOT NULL DEFAULT '{}'::text[],
    ADD COLUMN public_bio TEXT NOT NULL DEFAULT '' CHECK (char_length(public_bio) <= 500),
    ADD COLUMN avatar_media_id TEXT REFERENCES hivepost_platform.media_assets(id) ON DELETE SET NULL;

ALTER TABLE hivepost_platform.accounts
    ADD CONSTRAINT accounts_public_handle_format CHECK (
        public_handle IS NULL OR public_handle ~ '^[a-z0-9][a-z0-9_-]{2,31}$'
    );
CREATE UNIQUE INDEX accounts_public_handle_ci_unique
    ON hivepost_platform.accounts (lower(COALESCE(public_handle, username)));
CREATE INDEX accounts_avatar_media_idx
    ON hivepost_platform.accounts (avatar_media_id);
"#;

/// 迁移 15：成员 Agent 对话归属（R3 成员侧 Agent 工作台）。
/// 对话消息/运行正文仍保存在本机 `data/ops/agent.json`（复用现有 Agent 运行时）；
/// 平台表只记录对话 id 与归属账号 `account_id`，成员 API 的每次读写都以该表 SQL 归属校验为准，
/// 账号删除时级联清理；系统定时任务对话（无归属账号）不落表。
const MIGRATION_0015_SQL: &str = r#"
CREATE TABLE hivepost_platform.agent_conversations (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    account_id TEXT NOT NULL REFERENCES hivepost_platform.accounts(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX agent_conversations_account_idx
    ON hivepost_platform.agent_conversations (account_id, created_at DESC);
"#;

/// 迁移 16：主机间登录交接一次性 code（host-only 跨主机登录）。
/// 只存 code 的 SHA-256 哈希（绝不明文）、账号、目标主机、可选安全站内 next、过期与消费时间；
/// 短 TTL、单次消费（`consumed_at` 原子条件更新）。临时认证表不启用工作区 RLS，
/// 不进平台备份清单（与 `login_challenges` / `account_action_tokens` 同类）。
const MIGRATION_0016_SQL: &str = r#"
CREATE TABLE hivepost_platform.auth_handoff_codes (
    code_hash TEXT PRIMARY KEY CHECK (code_hash ~ '^[0-9a-f]{64}$'),
    account_id TEXT NOT NULL REFERENCES hivepost_platform.accounts(id) ON DELETE CASCADE,
    target_host TEXT NOT NULL CHECK (length(target_host) BETWEEN 1 AND 255),
    next_path TEXT CHECK (next_path IS NULL OR (length(next_path) BETWEEN 1 AND 512 AND left(next_path, 1) = '/')),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (expires_at > created_at)
);
CREATE INDEX auth_handoff_codes_account_idx
    ON hivepost_platform.auth_handoff_codes (account_id);
CREATE INDEX auth_handoff_codes_expires_idx
    ON hivepost_platform.auth_handoff_codes (expires_at);
"#;

/// 迁移 17：租户自定义域申请单（成员申请 + DNS TXT 验证 + 实例管理员审批后才写入 `config/routes.json`）。
/// 只存验证 token 的 SHA-256 哈希（绝不明文）；临时工作流表不进平台备份清单（备份仍 31 表），
/// 不启用工作区 RLS。同一 host 的非终态/已通过申请唯一（部分唯一索引）。
const MIGRATION_0017_SQL: &str = r#"
CREATE TABLE hivepost_platform.tenant_domain_requests (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    account_id TEXT NOT NULL REFERENCES hivepost_platform.accounts(id) ON DELETE CASCADE,
    handle TEXT NOT NULL CHECK (length(handle) BETWEEN 1 AND 64),
    host TEXT NOT NULL CHECK (length(host) BETWEEN 3 AND 253),
    status TEXT NOT NULL CHECK (status IN ('pending','verified','approved','rejected')),
    token_hash TEXT NOT NULL CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    verified_at TIMESTAMPTZ,
    decided_at TIMESTAMPTZ,
    decided_by TEXT REFERENCES hivepost_platform.accounts(id),
    decision_reason TEXT CHECK (decision_reason IS NULL OR length(decision_reason) <= 500),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (verified_at IS NULL OR status IN ('verified','approved','rejected')),
    CHECK (status NOT IN ('verified','approved') OR verified_at IS NOT NULL),
    CHECK (status NOT IN ('approved','rejected') OR decided_at IS NOT NULL)
);
CREATE UNIQUE INDEX tenant_domain_requests_active_host_idx
    ON hivepost_platform.tenant_domain_requests (host)
    WHERE status IN ('pending','verified','approved');
CREATE INDEX tenant_domain_requests_account_idx
    ON hivepost_platform.tenant_domain_requests (account_id, created_at DESC);
"#;

pub const PLATFORM_MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "platform_core",
        sql: MIGRATION_0001_SQL,
    },
    Migration {
        version: 2,
        name: "platform_auth_columns",
        sql: MIGRATION_0002_SQL,
    },
    Migration {
        version: 3,
        name: "platform_workspace_e2ee",
        sql: MIGRATION_0003_SQL,
    },
    Migration {
        version: 4,
        name: "platform_workspace_recovery_claims",
        sql: MIGRATION_0004_SQL,
    },
    Migration {
        version: 5,
        name: "platform_rls_workspace_scope",
        sql: MIGRATION_0005_SQL,
    },
    Migration {
        version: 6,
        name: "platform_shared_nonce_and_rate_limits",
        sql: MIGRATION_0006_SQL,
    },
    Migration {
        version: 7,
        name: "platform_server_apps",
        sql: MIGRATION_0007_SQL,
    },
    Migration {
        version: 8,
        name: "platform_s3_experience_and_security",
        sql: MIGRATION_0008_SQL,
    },
    Migration {
        version: 9,
        name: "platform_workspace_ordinary",
        sql: MIGRATION_0009_SQL,
    },
    Migration {
        version: 10,
        name: "platform_account_email",
        sql: MIGRATION_0010_SQL,
    },
    Migration {
        version: 11,
        name: "platform_account_action_tokens",
        sql: MIGRATION_0011_SQL,
    },
    Migration {
        version: 12,
        name: "platform_content_model",
        sql: MIGRATION_0012_SQL,
    },
    Migration {
        version: 13,
        name: "platform_media_library",
        sql: MIGRATION_0013_SQL,
    },
    Migration {
        version: 14,
        name: "platform_public_profiles",
        sql: MIGRATION_0014_SQL,
    },
    Migration {
        version: 15,
        name: "platform_agent_conversations",
        sql: MIGRATION_0015_SQL,
    },
    Migration {
        version: 16,
        name: "platform_auth_handoff_codes",
        sql: MIGRATION_0016_SQL,
    },
    Migration {
        version: 17,
        name: "platform_tenant_domain_requests",
        sql: MIGRATION_0017_SQL,
    },
];

pub fn checksum_hex(sql: &str) -> String {
    // 统一换行符，避免不同平台 checkout 的 CRLF/LF 导致已应用迁移校验和误判。
    let normalized = sql.replace("\r\n", "\n");
    let digest = Sha256::digest(normalized.as_bytes());
    hex::encode(digest)
}

fn validate_migrations(migrations: &[Migration]) -> Result<(), PlatformError> {
    for (index, migration) in migrations.iter().enumerate() {
        let expected = index as i32 + 1;
        if migration.version != expected {
            return Err(PlatformError::migration(format!(
                "迁移列表必须从版本 1 起连续递增；期望 {expected}，实际 {}",
                migration.version
            )));
        }
        if migration.name.trim().is_empty() || migration.name.len() > 128 {
            return Err(PlatformError::migration(format!(
                "迁移 {} 的名称非法",
                migration.version
            )));
        }
        if migration.sql.trim().is_empty() {
            return Err(PlatformError::migration(format!(
                "迁移 {} 的 SQL 为空",
                migration.version
            )));
        }
    }
    Ok(())
}

fn pg_error_summary(error: &tokio_postgres::Error) -> String {
    match error.as_db_error() {
        Some(db) => format!("{} ({})", db.code().code(), db.message()),
        None => "数据库执行错误".to_string(),
    }
}

/// 执行版本化迁移：空库自动建目录与最小平台表；重复执行幂等；
/// 每个迁移在单事务内执行（DDL + 迁移记录同提交/同回滚），失败不留半状态。
pub async fn apply_migrations(
    client: &mut Client,
    migrations: &[Migration],
) -> Result<MigrationReport, PlatformError> {
    validate_migrations(migrations)?;
    client
        .query_one("SELECT pg_advisory_lock($1)", &[&MIGRATION_LOCK_KEY])
        .await
        .map_err(|error| {
            PlatformError::migration(format!("获取迁移锁失败：{}", pg_error_summary(&error)))
        })?;
    let result = apply_migrations_locked(client, migrations).await;
    let _ = client
        .query_one("SELECT pg_advisory_unlock($1)", &[&MIGRATION_LOCK_KEY])
        .await;
    result
}

async fn apply_migrations_locked(
    client: &mut Client,
    migrations: &[Migration],
) -> Result<MigrationReport, PlatformError> {
    let tx = client.transaction().await.map_err(|error| {
        PlatformError::migration(format!(
            "开启迁移初始化事务失败：{}",
            pg_error_summary(&error)
        ))
    })?;
    if let Err(error) = tx.batch_execute(MIGRATION_METADATA_SQL).await {
        let message = pg_error_summary(&error);
        let _ = tx.rollback().await;
        return Err(PlatformError::migration(format!(
            "初始化迁移元数据表失败：{message}"
        )));
    }
    tx.commit().await.map_err(|error| {
        PlatformError::migration(format!(
            "提交迁移元数据表失败：{}",
            pg_error_summary(&error)
        ))
    })?;

    let rows = client
        .query(
            "SELECT version, name, checksum FROM hivepost_platform.schema_migrations ORDER BY version ASC",
            &[],
        )
        .await
        .map_err(|error| {
            PlatformError::migration(format!("读取迁移记录失败：{}", pg_error_summary(&error)))
        })?;
    let mut applied_versions = Vec::new();
    for row in rows {
        let version: i32 = row.get(0);
        let name: String = row.get(1);
        let checksum: String = row.get(2);
        let migration = migrations
            .iter()
            .find(|migration| migration.version == version)
            .ok_or_else(|| {
                PlatformError::new(
                    "platform.schema-ahead",
                    format!("数据库包含当前程序未知的迁移版本 {version}；拒绝降级启动"),
                )
            })?;
        if migration.name != name || checksum_hex(migration.sql) != checksum {
            return Err(PlatformError::new(
                "platform.migration-checksum",
                format!("已应用迁移 {version} 的名称或校验和与当前程序不一致"),
            ));
        }
        applied_versions.push(version);
    }
    let expected_history: Vec<i32> = (1..=applied_versions.len() as i32).collect();
    if applied_versions != expected_history {
        return Err(PlatformError::new(
            "platform.migration-history",
            "已应用迁移版本存在缺口或乱序",
        ));
    }

    let from_version = applied_versions.last().copied().unwrap_or(0);
    let mut applied = Vec::new();
    for migration in migrations {
        if migration.version <= from_version {
            continue;
        }
        let checksum = checksum_hex(migration.sql);
        let started = Instant::now();
        let tx = client.transaction().await.map_err(|error| {
            PlatformError::migration(format!(
                "开启迁移 {} 事务失败：{}",
                migration.version,
                pg_error_summary(&error)
            ))
        })?;
        if let Err(error) = tx.batch_execute("SET LOCAL lock_timeout = '5s'").await {
            let message = pg_error_summary(&error);
            let _ = tx.rollback().await;
            return Err(PlatformError::migration(format!(
                "设置迁移 {} 锁超时失败：{message}",
                migration.version
            )));
        }
        if let Err(error) = tx.batch_execute(migration.sql).await {
            let message = pg_error_summary(&error);
            let _ = tx.rollback().await;
            return Err(PlatformError::migration(format!(
                "迁移 {} ({}) 执行失败，已回滚：{message}",
                migration.version, migration.name
            )));
        }
        let execution_ms = started.elapsed().as_millis() as i64;
        if let Err(error) = tx
            .execute(
                "INSERT INTO hivepost_platform.schema_migrations (version, name, checksum, execution_ms) VALUES ($1, $2, $3, $4)",
                &[
                    &migration.version,
                    &migration.name,
                    &checksum,
                    &execution_ms,
                ],
            )
            .await
        {
            let message = pg_error_summary(&error);
            let _ = tx.rollback().await;
            return Err(PlatformError::migration(format!(
                "记录迁移 {} 失败，已回滚：{message}",
                migration.version
            )));
        }
        if let Err(error) = tx.commit().await {
            return Err(PlatformError::migration(format!(
                "提交迁移 {} 失败：{}",
                migration.version,
                pg_error_summary(&error)
            )));
        }
        applied.push(migration.version);
    }

    Ok(MigrationReport {
        from_version,
        to_version: migrations
            .last()
            .map(|migration| migration.version)
            .unwrap_or(from_version),
        applied,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_is_stable_across_line_endings_and_validates_version_sequence() {
        assert_eq!(
            checksum_hex("SELECT 1;\nSELECT 2;"),
            checksum_hex("SELECT 1;\r\nSELECT 2;")
        );
        let valid = [Migration {
            version: 1,
            name: "one",
            sql: "SELECT 1;",
        }];
        assert!(validate_migrations(&valid).is_ok());
        let gap = [Migration {
            version: 2,
            name: "two",
            sql: "SELECT 2;",
        }];
        assert!(validate_migrations(&gap).is_err());
    }
}
