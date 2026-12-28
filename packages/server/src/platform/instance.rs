//! S3-C 实例安装档位与 Agent 工作台安装辅助（ADR 0110 §4 / D3 / D4 / D7）。
//!
//! - `instance_settings`（单行 id=1）：`installProfile`（personal|team|blank）、默认工作区、
//!   `agentWorkbenchSelected`；`workspaceMode` 由档位派生（personal=single，其余=multi）；
//! - `GET/PUT /api/platform/admin/instance/profile`：仅 `instance_admin` 会话 + CSRF
//!   （`protected_guard` 强制）；切档受活动工作区数量约束（多→单 >1 返回 409 `workspace.mode`），
//!   不删除/不迁移工作区，切档写 `instance.profile.changed` 审计；
//! - Agent 工作台第一方插件（`agent-workbench`）不写死内核：安装/启用只走通用内核插件生命周期，
//!   由 `precheck_source_install` 先做只读验签预检，失败降级不阻断 setup。

use super::auth::{AuthError, PlatformSession};
use super::db::{begin_scoped_tx, DbScope, PlatformDb};
use super::logging::RequestContext;
use super::web::PlatformWebState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use hivepost_core::kernel::Kernel;
use hivepost_core::KernelError;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio_postgres::GenericClient;

/// 第一方 Agent 工作台插件 id（独立于 S0 样例 `s0-agent`；不在内核 default_plugins）。
pub const AGENT_WORKBENCH_ID: &str = "agent-workbench";

/// 档位约束检查/更新使用的固定 advisory lock 键，序列化并发切档与 setup 的档位写入。
pub(crate) const INSTANCE_PROFILE_LOCK_KEY: i64 = 0x544C_5030_0004;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallProfile {
    Personal,
    Team,
    Blank,
}

impl InstallProfile {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "personal" => Some(Self::Personal),
            "team" => Some(Self::Team),
            "blank" => Some(Self::Blank),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Team => "team",
            Self::Blank => "blank",
        }
    }

    pub fn workspace_mode(self) -> &'static str {
        match self {
            Self::Personal => "single",
            Self::Team | Self::Blank => "multi",
        }
    }

    pub fn default_workspace_name(self) -> &'static str {
        match self {
            Self::Personal => "我的工作区",
            Self::Team => "团队工作区",
            Self::Blank => "",
        }
    }
}

#[derive(Clone, Debug)]
pub struct InstanceSettings {
    pub install_profile: String,
    pub default_workspace_id: Option<String>,
    pub agent_workbench_selected: bool,
    pub updated_by: Option<String>,
    pub updated_at_ms: Option<i64>,
    pub legacy_seed_present: bool,
}

impl Default for InstanceSettings {
    fn default() -> Self {
        Self {
            // 既有实例（迁移 8 已写 team）与缺失行兜底：team/multi 不改变既有多工作区/邀请能力。
            install_profile: "team".to_string(),
            default_workspace_id: None,
            agent_workbench_selected: false,
            updated_by: None,
            updated_at_ms: None,
            legacy_seed_present: false,
        }
    }
}

impl InstanceSettings {
    pub fn profile(&self) -> InstallProfile {
        InstallProfile::parse(&self.install_profile).unwrap_or(InstallProfile::Team)
    }

    pub fn workspace_mode(&self) -> &'static str {
        self.profile().workspace_mode()
    }

    pub fn to_json(&self) -> Value {
        json!({
            "installProfile": self.install_profile,
            "workspaceMode": self.workspace_mode(),
            "defaultWorkspaceId": self.default_workspace_id,
            "agentWorkbenchSelected": self.agent_workbench_selected,
            "legacySeedPresent": self.legacy_seed_present,
            "updatedBy": self.updated_by,
            "updatedAtMs": self.updated_at_ms,
        })
    }
}

/// 读取实例设置（无行时返回 team 默认兜底；`legacy_seed_present` 查询 `ws_default` 是否存在）。
pub async fn load_instance_settings<C: GenericClient>(
    client: &C,
) -> Result<InstanceSettings, tokio_postgres::Error> {
    let legacy_seed_present: bool = client
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM hivepost_platform.workspaces
                           WHERE id = 'ws_default' AND vault_mode = 'legacy_seed')",
            &[],
        )
        .await?
        .get(0);
    let row = client
        .query_opt(
            "SELECT install_profile, default_workspace_id, agent_workbench_selected,
                    updated_by, (EXTRACT(EPOCH FROM updated_at) * 1000)::bigint
             FROM hivepost_platform.instance_settings WHERE id = 1",
            &[],
        )
        .await?;
    match row {
        Some(row) => Ok(InstanceSettings {
            install_profile: row.get(0),
            default_workspace_id: row.get(1),
            agent_workbench_selected: row.get(2),
            updated_by: row.get(3),
            updated_at_ms: row.get(4),
            legacy_seed_present,
        }),
        None => Ok(InstanceSettings {
            legacy_seed_present,
            ..InstanceSettings::default()
        }),
    }
}

pub async fn load_profile(db: &PlatformDb) -> Result<InstanceSettings, AuthError> {
    db.run(|client| {
        Box::pin(async move {
            let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
            let settings = load_instance_settings(&tx).await?;
            tx.commit().await?;
            Ok(settings)
        })
    })
    .await
    .map_err(AuthError::from)
}

/// 当前活动普通工作区计数（个人档约束）：`status <> 'deleted'` 且非 `content_restricted` 的
/// `ordinary`/`legacy_seed` 行（ADR 0114，Q5；保险柜 `workspace_e2ee` 作为可选模块不计入
/// 普通工作区上限，可按需启用 1 个）。
pub async fn count_active_workspaces<C: GenericClient>(
    client: &C,
) -> Result<i64, tokio_postgres::Error> {
    let row = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.workspaces
             WHERE vault_mode IN ('ordinary', 'legacy_seed')
               AND status <> 'deleted'
               AND content_restricted = FALSE",
            &[],
        )
        .await?;
    Ok(row.get(0))
}

/// 当前活动保险柜工作区计数（个人档约束：可选保险柜最多 1 个，与普通工作区并存）。
pub async fn count_active_vault_workspaces<C: GenericClient>(
    client: &C,
) -> Result<i64, tokio_postgres::Error> {
    let row = client
        .query_one(
            "SELECT count(*) FROM hivepost_platform.workspaces
             WHERE vault_mode = 'workspace_e2ee'
               AND status <> 'deleted'
               AND content_restricted = FALSE",
            &[],
        )
        .await?;
    Ok(row.get(0))
}

pub async fn update_instance_profile(
    db: &PlatformDb,
    actor_id: &str,
    request_id: &str,
    new_profile: InstallProfile,
) -> Result<InstanceSettings, AuthError> {
    let actor_id = actor_id.to_string();
    let request_id = request_id.to_string();
    let outcome: Result<InstanceSettings, AuthError> = db
        .run(move |client| {
            let actor_id = actor_id.clone();
            let request_id = request_id.clone();
            Box::pin(async move {
                let tx = begin_scoped_tx(client, &DbScope::Instance).await?;
                tx.query_one(
                    "SELECT pg_advisory_xact_lock($1)",
                    &[&INSTANCE_PROFILE_LOCK_KEY],
                )
                .await?;
                let current = load_instance_settings(&tx).await?;
                let old_profile = current.install_profile.clone();
                if old_profile == new_profile.as_str() {
                    tx.commit().await?;
                    return Ok(Ok(current));
                }
                if new_profile == InstallProfile::Personal {
                    let active = count_active_workspaces(&tx).await?;
                    let vaults = count_active_vault_workspaces(&tx).await?;
                    if active > 1 || vaults > 1 {
                        return Ok(Err(AuthError::conflict(
                            "workspace.mode",
                            "当前存在多个活动工作区，无法切换到个人档（请先减少到 1 个普通工作区与至多 1 个保险柜工作区）",
                        )));
                    }
                }
                tx.execute(
                    "INSERT INTO hivepost_platform.instance_settings
                     (id, install_profile, default_workspace_id, agent_workbench_selected, updated_by, updated_at)
                     VALUES (1, $1, $2, $3, $4, now())
                     ON CONFLICT (id) DO UPDATE SET
                       install_profile = EXCLUDED.install_profile,
                       updated_by = EXCLUDED.updated_by,
                       updated_at = now()",
                    &[
                        &new_profile.as_str(),
                        &current.default_workspace_id,
                        &current.agent_workbench_selected,
                        &actor_id,
                    ],
                )
                .await?;
                let detail = json!({
                    "oldProfile": old_profile,
                    "newProfile": new_profile.as_str(),
                });
                tx.execute(
                    "INSERT INTO hivepost_platform.audit_events
                     (scope, workspace_id, actor_type, actor_id, action, outcome, request_id,
                      target_type, target_id, detail)
                     VALUES ('instance', NULL, 'account', $1, 'instance.profile.changed',
                             'success', $2, 'instance', '1', $3)",
                    &[&actor_id, &request_id, &detail],
                )
                .await?;
                let updated = load_instance_settings(&tx).await?;
                tx.commit().await?;
                Ok(Ok(updated))
            })
        })
        .await?;
    outcome
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UpdateProfileBody {
    install_profile: String,
}

fn json_error(status: StatusCode, code: &'static str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({ "error": message.into(), "code": code })),
    )
        .into_response()
}

fn auth_error_response(error: AuthError) -> Response {
    error.into_response()
}

pub fn routes() -> Router<PlatformWebState> {
    Router::new().route(
        "/api/platform/admin/instance/profile",
        get(get_profile).put(put_profile),
    )
}

async fn get_profile(State(state): State<PlatformWebState>) -> Response {
    match load_profile(&state.db).await {
        Ok(settings) => Json(settings.to_json()).into_response(),
        Err(error) => auth_error_response(error),
    }
}

async fn put_profile(
    State(state): State<PlatformWebState>,
    Extension(session): Extension<PlatformSession>,
    Extension(request_ctx): Extension<RequestContext>,
    body: axum::body::Bytes,
) -> Response {
    let request: UpdateProfileBody = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "auth.validation",
                "请求体不是合法 JSON、缺少 installProfile 或含未知字段",
            )
        }
    };
    let Some(profile) = InstallProfile::parse(&request.install_profile) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "auth.validation",
            "installProfile 只能是 personal、team 或 blank",
        );
    };
    match update_instance_profile(
        &state.db,
        &session.account_id,
        &request_ctx.request_id,
        profile,
    )
    .await
    {
        Ok(settings) => Json(settings.to_json()).into_response(),
        Err(error) => auth_error_response(error),
    }
}

// ───────────────────────── Agent 工作台（第一方插件，通用生命周期） ─────────────────────────

#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentWorkbenchStatus {
    pub installed: bool,
    pub enabled: bool,
}

pub fn agent_workbench_status(kernel: &Kernel) -> Result<AgentWorkbenchStatus, KernelError> {
    let view = kernel.state()?;
    let plugin = view
        .installed
        .iter()
        .find(|plugin| plugin.manifest.id == AGENT_WORKBENCH_ID);
    Ok(AgentWorkbenchStatus {
        installed: plugin.is_some(),
        enabled: plugin.map(|plugin| plugin.enabled).unwrap_or(false),
    })
}

pub fn agent_workbench_installed(kernel: &Kernel) -> Result<bool, KernelError> {
    Ok(agent_workbench_status(kernel)?.installed)
}

/// 按通用插件生命周期安装并启用 `agent-workbench`（幂等：已安装不重复 install；
/// enabled 本身幂等）。不自动授予任何权限（ADR 0110 §4.4）。
pub fn ensure_agent_workbench(kernel: &mut Kernel) -> Result<AgentWorkbenchStatus, KernelError> {
    let status = agent_workbench_status(kernel)?;
    if !status.installed {
        kernel.install(AGENT_WORKBENCH_ID)?;
    }
    kernel.enable(AGENT_WORKBENCH_ID)?;
    agent_workbench_status(kernel)
}
