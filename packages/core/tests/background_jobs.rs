mod support;
use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

use hivepost_core::jobs::{
    BackgroundRunStatus, DEFAULT_JOB_AUTHORIZATION_MAX_RUNS, DEFAULT_JOB_AUTHORIZATION_TTL_MS,
    MAX_JOB_AUTHORIZATION_MAX_RUNS, MAX_JOB_AUTHORIZATION_TTL_MS,
};
use hivepost_core::kernel::{HostProfile, Kernel};
use hivepost_core::manifest::{Manifest, PermissionTier};
use hivepost_core::KernelError;
use serde_json::Value;
use tempfile::tempdir;

fn write_plugin(
    sources: &Path,
    id: &str,
    needs_json: &str,
    permissions: &[(&str, &str)],
    jobs_json: &str,
) {
    let permissions_json = permissions
        .iter()
        .map(|(perm, why)| format!(r#"{{"id":"{perm}","why":"{why}"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let root = sources.join(id);
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("plugin.json"),
        format!(
            r#"{{
              "schema": 1,
              "id": "{id}",
              "name": "后台任务演示插件",
              "version": "0.1.0",
              "runs": "local",
              "hostVersion": ">=0.1",
              "needs": {needs_json},
              "data": {{ "where": "local-vault", "operator": null }},
              "permissions": [{permissions_json}],
              "requires": [],
              "keeps": ["jobs"],
              "backgroundJobs": {jobs_json}
            }}"#
        ),
    )
    .unwrap();
}

fn jobs_host() -> HostProfile {
    HostProfile::new("后台任务测试宿主", "0.1.0", &["background-jobs"])
}

fn code_of<T: std::fmt::Debug>(result: Result<T, KernelError>) -> String {
    result
        .expect_err("expected coded kernel error")
        .code()
        .unwrap_or("none")
        .to_string()
}

fn facts_of(kernel: &Kernel, kind: &str) -> Vec<Value> {
    kernel
        .state()
        .unwrap()
        .facts
        .into_iter()
        .filter(|fact| fact.kind == kind)
        .map(|fact| fact.payload)
        .collect()
}

const INDEX_JOB: &str = r#"[
  {
    "id": "reindex",
    "title": "重建记忆索引",
    "purpose": "把我已授权的资料整理成可检索索引",
    "permission": "read-local",
    "maxRuntimeMs": 5000,
    "maxRunsPerHour": 3,
    "maxOutputBytes": 2048
  }
]"#;

#[test]
fn needs_vocabulary_is_known_and_new_capabilities_are_not_default_resident() {
    for need in [
        "local-inference",
        "background-jobs",
        "sync-transport",
        "secure-storage",
        "notifications",
    ] {
        assert!(
            hivepost_core::manifest::KNOWN_NEEDS.contains(&need),
            "needs 词表缺少：{need}"
        );
    }

    // 参考宿主没有实现这些能力，不得默认声明或默认常驻。
    let desktop = support::desktop_profile();
    let server = support::server_profile(&"00".repeat(32));
    for need in [
        "local-inference",
        "background-jobs",
        "sync-transport",
        "secure-storage",
        "notifications",
    ] {
        assert!(!desktop.capabilities.contains(need));
        assert!(!server.capabilities.contains(need));
    }

    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    fs::create_dir_all(&sources).unwrap();
    write_plugin(
        &sources,
        "jobs-required",
        r#"{"background-jobs":"required"}"#,
        &[("read-local", "整理我的资料")],
        INDEX_JOB,
    );
    write_plugin(
        &sources,
        "jobs-optional",
        r#"{"background-jobs":"optional"}"#,
        &[("read-local", "整理我的资料")],
        INDEX_JOB,
    );

    // required：参考宿主给不出能力，插件装不上。
    let mut desktop_kernel = Kernel::new(
        tmp.path().join("desktop"),
        sources.clone(),
        support::desktop_profile(),
    )
    .unwrap();
    let err = desktop_kernel.install("jobs-required").unwrap_err();
    assert!(err.to_string().contains("background-jobs"), "{err}");

    // optional：可降级安装，但后台任务入口如实返回 job.host-unavailable。
    desktop_kernel.install("jobs-optional").unwrap();
    desktop_kernel.grant("jobs-optional", "read-local").unwrap();
    desktop_kernel.enable("jobs-optional").unwrap();
    let view = desktop_kernel
        .background_job_view("jobs-optional", "reindex")
        .unwrap();
    assert_eq!(view.title, "重建记忆索引");
    assert_eq!(view.purpose, "把我已授权的资料整理成可检索索引");
    assert_eq!(view.permission, "read-local");
    assert_eq!(view.max_runtime_ms, 5000);
    assert_eq!(view.max_runs_per_hour, 3);
    assert_eq!(view.max_output_bytes, 2048);
    assert!(!view.paused);
    assert!(view.active_run_id.is_none());
    assert!(view.last_run.is_none());
    let err = desktop_kernel
        .start_background_job_run("jobs-optional", "reindex")
        .unwrap_err();
    assert_eq!(err.code(), Some("job.host-unavailable"));
    assert!(facts_of(&desktop_kernel, "job.run.started").is_empty());

    // 宿主显式注入 background-jobs 能力后才可安装 required 插件并启动任务。
    let mut host_kernel = Kernel::new(tmp.path().join("host"), sources, jobs_host()).unwrap();
    host_kernel.install("jobs-required").unwrap();
    host_kernel.grant("jobs-required", "read-local").unwrap();
    host_kernel.enable("jobs-required").unwrap();
    host_kernel
        .grant_background_job("jobs-required", "reindex", "founder", None, None)
        .unwrap();
    let run = host_kernel
        .start_background_job_run("jobs-required", "reindex")
        .unwrap();
    assert_eq!(run.status, BackgroundRunStatus::Running);
    assert!(run.run_id.starts_with("jrun-"), "{}", run.run_id);
}

#[test]
fn declarative_job_lifecycle_pause_resume_permission_and_replay() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    fs::create_dir_all(&sources).unwrap();
    write_plugin(
        &sources,
        "jobs-demo",
        r#"{"background-jobs":"required"}"#,
        &[("read-local", "整理我的资料")],
        INDEX_JOB,
    );

    let mut kernel = Kernel::new(tmp.path().join("data"), sources.clone(), jobs_host()).unwrap();
    kernel.install("jobs-demo").unwrap();
    kernel.grant("jobs-demo", "read-local").unwrap();
    kernel.enable("jobs-demo").unwrap();

    let jobs = kernel.list_background_jobs().unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].job_id, "reindex");
    assert_eq!(jobs[0].runs_last_hour, 0);
    assert!(jobs[0].authorization.is_none());

    // 无逐任务授权不能启动（ADR 0047 取代插件永久档权限门）。
    assert_eq!(
        code_of(kernel.start_background_job_run("jobs-demo", "reindex")),
        "job.authorization-required"
    );
    let granted = kernel
        .grant_background_job("jobs-demo", "reindex", "founder", None, None)
        .unwrap();
    assert!(granted.active);
    assert_eq!(granted.permission, "read-local");

    // 启动与用户暂停：进行中的 run 被登记失败，后续启动被拒。
    let run1 = kernel
        .start_background_job_run("jobs-demo", "reindex")
        .unwrap();
    let started = facts_of(&kernel, "job.run.started");
    assert_eq!(started.len(), 1);
    assert_eq!(started[0]["permission"], "read-local");
    assert_eq!(started[0]["grantedBy"], "founder");
    assert!(started[0]["authorizationExpiresAtMs"].is_u64());
    let view = kernel.background_job_view("jobs-demo", "reindex").unwrap();
    assert_eq!(view.active_run_id.as_deref(), Some(run1.run_id.as_str()));
    assert_eq!(view.authorization.as_ref().unwrap().runs_used, 1);

    let paused = kernel
        .pause_background_job("jobs-demo", "reindex", "founder", Some("先停一下"))
        .unwrap();
    assert!(paused.paused);
    assert!(paused.active_run_id.is_none());
    let last = paused.last_run.unwrap();
    assert_eq!(last.status, BackgroundRunStatus::Failed);
    assert_eq!(last.error.as_deref(), Some("job.paused"));
    let paused_fact = facts_of(&kernel, "job.paused");
    assert_eq!(paused_fact[0]["by"], "founder");
    assert_eq!(paused_fact[0]["reason"], "先停一下");
    let failed = facts_of(&kernel, "job.run.failed");
    assert_eq!(failed[0]["error"], "job.paused");

    let before = facts_of(&kernel, "job.run.started").len();
    let err = kernel
        .start_background_job_run("jobs-demo", "reindex")
        .unwrap_err();
    assert_eq!(err.code(), Some("job.paused"));
    assert_eq!(facts_of(&kernel, "job.run.started").len(), before);

    // 恢复后再次启动并成功完成。
    let resumed = kernel
        .resume_background_job("jobs-demo", "reindex", "founder")
        .unwrap();
    assert!(!resumed.paused);
    assert_eq!(facts_of(&kernel, "job.resumed").len(), 1);
    let run2 = kernel
        .start_background_job_run("jobs-demo", "reindex")
        .unwrap();
    let finished = kernel
        .finish_background_job_run("jobs-demo", "reindex", &run2.run_id, 128)
        .unwrap();
    assert_eq!(finished.status, BackgroundRunStatus::Finished);
    assert_eq!(finished.output_bytes, Some(128));
    assert!(finished.duration_ms.is_some());
    assert!(finished.finished_at_ms.is_some());
    let done_fact = facts_of(&kernel, "job.run.finished");
    assert_eq!(done_fact.len(), 1);
    assert_eq!(done_fact[0]["outputBytes"], 128);
    assert!(done_fact[0]["durationMs"].is_u64());
    let view = kernel.background_job_view("jobs-demo", "reindex").unwrap();
    assert_eq!(view.last_run.unwrap().run_id, run2.run_id);
    assert_eq!(view.runs_last_hour, 2);

    // 撤销插件级权限（ADR 0069）：插件保持启用，只收尾依赖该权限的后台任务授权与活动 run。
    let before_revoke = kernel.background_job_view("jobs-demo", "reindex").unwrap();
    assert!(before_revoke.authorization.as_ref().unwrap().active);
    kernel.revoke("jobs-demo", "read-local").unwrap();
    let after_revoke = kernel.background_job_view("jobs-demo", "reindex").unwrap();
    assert!(!after_revoke.authorization.as_ref().unwrap().active);
    assert_eq!(
        after_revoke
            .authorization
            .as_ref()
            .unwrap()
            .revoked_reason
            .as_deref(),
        Some("permission-revoked")
    );
    let plugin = kernel
        .state()
        .unwrap()
        .installed
        .into_iter()
        .find(|p| p.manifest.id == "jobs-demo")
        .unwrap();
    assert!(plugin.enabled);
    // 重新授予权限与逐任务授权（ADR 0047）后继续；「仅这一次」档位不影响后台任务。
    kernel
        .grant_with_tier("jobs-demo", "read-local", Some(PermissionTier::Once))
        .unwrap();
    kernel.enable("jobs-demo").unwrap();
    kernel
        .grant_background_job("jobs-demo", "reindex", "founder", None, None)
        .unwrap();
    let run3 = kernel
        .start_background_job_run("jobs-demo", "reindex")
        .unwrap();

    // 运行中撤销插件级权限 → 活动 run 立即记为 permission.revoked（插件仍保持启用）。
    kernel.revoke("jobs-demo", "read-local").unwrap();
    let view = kernel.background_job_view("jobs-demo", "reindex").unwrap();
    assert!(view.active_run_id.is_none());
    let revoked_run = view.last_run.unwrap();
    assert_eq!(revoked_run.run_id, run3.run_id);
    assert_eq!(revoked_run.status, BackgroundRunStatus::Failed);
    assert_eq!(revoked_run.error.as_deref(), Some("permission.revoked"));
    assert_eq!(
        code_of(kernel.finish_background_job_run("jobs-demo", "reindex", &run3.run_id, 64)),
        "job.run-state"
    );

    // 重新打开数据目录：暂停状态与运行记录由 facts.jsonl 重建。
    kernel
        .pause_background_job("jobs-demo", "reindex", "founder", None)
        .unwrap();
    drop(kernel);
    let mut reopened = Kernel::new(tmp.path().join("data"), sources, jobs_host()).unwrap();
    let jobs = reopened.list_background_jobs().unwrap();
    assert_eq!(jobs.len(), 1);
    assert!(jobs[0].paused);
    let last = jobs[0].last_run.clone().unwrap();
    assert_eq!(last.status, BackgroundRunStatus::Failed);
    assert_eq!(last.error.as_deref(), Some("permission.revoked"));
    assert!(
        !reopened
            .resume_background_job("jobs-demo", "reindex", "founder")
            .unwrap()
            .paused
    );
}

#[test]
fn plugin_lifecycle_closes_active_job_runs_and_reinstall_can_restart() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    fs::create_dir_all(&sources).unwrap();
    let jobs = r#"[{
      "id": "reindex",
      "title": "重建记忆索引",
      "purpose": "把我已授权的资料整理成可检索索引",
      "permission": "read-local",
      "maxRunsPerHour": 6
    }]"#;
    write_plugin(
        &sources,
        "jobs-life",
        r#"{"background-jobs":"required"}"#,
        &[("read-local", "整理我的资料")],
        jobs,
    );
    let mut kernel = Kernel::new(tmp.path().join("data"), sources, jobs_host()).unwrap();
    kernel.install("jobs-life").unwrap();
    kernel.grant("jobs-life", "read-local").unwrap();
    kernel.enable("jobs-life").unwrap();
    kernel
        .grant_background_job("jobs-life", "reindex", "founder", None, None)
        .unwrap();

    // 停用：活动 run 立即记为 plugin-disabled；重新启用后不被旧 run 阻塞。
    let run1 = kernel
        .start_background_job_run("jobs-life", "reindex")
        .unwrap();
    kernel.disable("jobs-life", "user").unwrap();
    let view = kernel.background_job_view("jobs-life", "reindex").unwrap();
    assert!(view.active_run_id.is_none());
    let last = view.last_run.unwrap();
    assert_eq!(last.run_id, run1.run_id);
    assert_eq!(last.status, BackgroundRunStatus::Failed);
    assert_eq!(last.error.as_deref(), Some("plugin-disabled"));
    kernel.enable("jobs-life").unwrap();
    let run2 = kernel
        .start_background_job_run("jobs-life", "reindex")
        .unwrap();
    assert_ne!(run2.run_id, run1.run_id);

    // 撤销权限（ADR 0069：不停用插件，只收尾依赖该权限的任务授权与活动 run）。
    kernel.revoke("jobs-life", "read-local").unwrap();
    let view = kernel.background_job_view("jobs-life", "reindex").unwrap();
    assert!(view.active_run_id.is_none());
    let last = view.last_run.unwrap();
    assert_eq!(last.run_id, run2.run_id);
    assert_eq!(last.status, BackgroundRunStatus::Failed);
    assert_eq!(last.error.as_deref(), Some("permission.revoked"));
    assert!(!view.authorization.as_ref().unwrap().active);
    assert_eq!(
        view.authorization
            .as_ref()
            .unwrap()
            .revoked_reason
            .as_deref(),
        Some("permission-revoked")
    );

    // 卸载：活动 run 记为 plugin-removed；重装同一插件后可立即重新启动。
    kernel.grant("jobs-life", "read-local").unwrap();
    kernel.enable("jobs-life").unwrap();
    kernel
        .grant_background_job("jobs-life", "reindex", "founder", None, None)
        .unwrap();
    let run3 = kernel
        .start_background_job_run("jobs-life", "reindex")
        .unwrap();
    kernel.uninstall("jobs-life").unwrap();
    assert_eq!(
        code_of(kernel.background_job_view("jobs-life", "reindex")),
        "job.not-found"
    );
    kernel.install("jobs-life").unwrap();
    kernel.grant("jobs-life", "read-local").unwrap();
    kernel.enable("jobs-life").unwrap();
    let view = kernel.background_job_view("jobs-life", "reindex").unwrap();
    assert!(view.active_run_id.is_none());
    let last = view.last_run.unwrap();
    assert_eq!(last.run_id, run3.run_id);
    assert_eq!(last.status, BackgroundRunStatus::Failed);
    assert_eq!(last.error.as_deref(), Some("plugin-removed"));
    // 卸载自动撤销任务授权，重装后必须重新授权，旧授权不复活。
    let auth = view.authorization.unwrap();
    assert!(!auth.active);
    assert_eq!(auth.revoked_reason.as_deref(), Some("plugin-uninstalled"));
    assert_eq!(
        code_of(kernel.start_background_job_run("jobs-life", "reindex")),
        "job.authorization-required"
    );
    let regranted = kernel
        .grant_background_job("jobs-life", "reindex", "founder", None, None)
        .unwrap();
    assert!(regranted.active);
    assert_eq!(regranted.runs_used, 0);
    let run4 = kernel
        .start_background_job_run("jobs-life", "reindex")
        .unwrap();
    assert_ne!(run4.run_id, run3.run_id);
}

#[test]
fn job_authorization_defaults_budget_expiry_and_revoke() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    fs::create_dir_all(&sources).unwrap();
    let jobs = r#"[{
      "id": "reindex",
      "title": "重建记忆索引",
      "purpose": "把我已授权的资料整理成可检索索引",
      "permission": "read-local",
      "maxRunsPerHour": 6
    }]"#;
    write_plugin(
        &sources,
        "jobs-auth",
        r#"{"background-jobs":"required"}"#,
        &[("read-local", "整理我的资料")],
        jobs,
    );
    let mut kernel = Kernel::new(tmp.path().join("data"), sources, jobs_host()).unwrap();
    kernel.install("jobs-auth").unwrap();
    kernel.grant("jobs-auth", "read-local").unwrap();
    kernel.enable("jobs-auth").unwrap();

    assert_eq!(
        code_of(kernel.start_background_job_run("jobs-auth", "reindex")),
        "job.authorization-required"
    );
    assert!(facts_of(&kernel, "job.run.started").is_empty());

    // 默认值：24 小时 / 10 次；越界参数与未知任务被拒。
    let auth = kernel
        .grant_background_job("jobs-auth", "reindex", "founder", None, None)
        .unwrap();
    assert_eq!(auth.permission, "read-local");
    assert_eq!(auth.granted_by, "founder");
    assert_eq!(auth.max_runs, DEFAULT_JOB_AUTHORIZATION_MAX_RUNS);
    assert_eq!(auth.runs_used, 0);
    assert!(auth.active);
    assert!(auth.expires_at_ms - auth.granted_at_ms <= DEFAULT_JOB_AUTHORIZATION_TTL_MS);
    assert!(auth.expires_at_ms - auth.granted_at_ms > DEFAULT_JOB_AUTHORIZATION_TTL_MS - 1_000);
    assert!(kernel
        .grant_background_job("jobs-auth", "reindex", "founder", Some(999), None)
        .is_err());
    assert!(kernel
        .grant_background_job(
            "jobs-auth",
            "reindex",
            "founder",
            Some(MAX_JOB_AUTHORIZATION_TTL_MS + 1),
            None
        )
        .is_err());
    assert!(kernel
        .grant_background_job("jobs-auth", "reindex", "founder", None, Some(0))
        .is_err());
    assert!(kernel
        .grant_background_job(
            "jobs-auth",
            "reindex",
            "founder",
            None,
            Some(MAX_JOB_AUTHORIZATION_MAX_RUNS + 1)
        )
        .is_err());
    assert_eq!(
        code_of(kernel.grant_background_job("jobs-auth", "missing", "founder", None, None)),
        "job.not-found"
    );

    // 次数预算 1 次：用尽后拒绝新启动；重新授权重置次数。
    kernel
        .grant_background_job("jobs-auth", "reindex", "founder", None, Some(1))
        .unwrap();
    let run1 = kernel
        .start_background_job_run("jobs-auth", "reindex")
        .unwrap();
    let view = kernel.background_job_view("jobs-auth", "reindex").unwrap();
    let auth_view = view.authorization.unwrap();
    assert_eq!(auth_view.runs_used, 1);
    assert!(!auth_view.active);
    kernel
        .finish_background_job_run("jobs-auth", "reindex", &run1.run_id, 16)
        .unwrap();
    assert_eq!(
        code_of(kernel.start_background_job_run("jobs-auth", "reindex")),
        "job.authorization-exhausted"
    );
    assert_eq!(facts_of(&kernel, "job.run.started").len(), 1);

    let regranted = kernel
        .grant_background_job("jobs-auth", "reindex", "founder", None, Some(2))
        .unwrap();
    assert_eq!(regranted.runs_used, 0);
    assert!(regranted.active);
    let run2 = kernel
        .start_background_job_run("jobs-auth", "reindex")
        .unwrap();

    // 撤销授权：活动 run 记为 authorization-revoked，后续启动被拒；重复撤销幂等。
    let revoked = kernel
        .revoke_background_job("jobs-auth", "reindex", "founder", Some("先收回"))
        .unwrap();
    assert!(!revoked.active);
    assert_eq!(revoked.revoked_by.as_deref(), Some("founder"));
    assert_eq!(revoked.revoked_reason.as_deref(), Some("先收回"));
    let view = kernel.background_job_view("jobs-auth", "reindex").unwrap();
    assert!(view.active_run_id.is_none());
    let last = view.last_run.unwrap();
    assert_eq!(last.run_id, run2.run_id);
    assert_eq!(last.status, BackgroundRunStatus::Failed);
    assert_eq!(last.error.as_deref(), Some("authorization-revoked"));
    assert_eq!(
        code_of(kernel.start_background_job_run("jobs-auth", "reindex")),
        "job.authorization-required"
    );
    let revoked_facts = facts_of(&kernel, "job.authorization.revoked").len();
    kernel
        .revoke_background_job("jobs-auth", "reindex", "founder", None)
        .unwrap();
    assert_eq!(
        facts_of(&kernel, "job.authorization.revoked").len(),
        revoked_facts
    );

    // 授权到期：active 变 false，新启动返回 job.authorization-expired，不写运行事实。
    let expiring = kernel
        .grant_background_job("jobs-auth", "reindex", "founder", Some(1_000), Some(2))
        .unwrap();
    assert!(expiring.active);
    thread::sleep(Duration::from_millis(1_100));
    let view = kernel.background_job_view("jobs-auth", "reindex").unwrap();
    assert!(!view.authorization.unwrap().active);
    let started_before = facts_of(&kernel, "job.run.started").len();
    assert_eq!(
        code_of(kernel.start_background_job_run("jobs-auth", "reindex")),
        "job.authorization-expired"
    );
    assert_eq!(facts_of(&kernel, "job.run.started").len(), started_before);
}

#[test]
fn background_job_resource_caps_rate_limit_and_error_codes() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    fs::create_dir_all(&sources).unwrap();
    let jobs = r#"[
      {
        "id": "slow",
        "title": "慢任务",
        "purpose": "用于验证运行时长上限",
        "permission": "read-local",
        "maxRuntimeMs": 1000,
        "maxRunsPerHour": 5,
        "maxOutputBytes": 2048
      },
      {
        "id": "bounded",
        "title": "受限任务",
        "purpose": "用于验证并发、输出上限与每小时次数",
        "permission": "read-local",
        "maxRuntimeMs": 5000,
        "maxRunsPerHour": 2,
        "maxOutputBytes": 1024
      },
      {
        "id": "manual",
        "title": "手工失败任务",
        "purpose": "用于验证失败上报与状态错误码",
        "permission": "read-local",
        "maxRuntimeMs": 5000,
        "maxRunsPerHour": 5,
        "maxOutputBytes": 1024
      }
    ]"#;
    write_plugin(
        &sources,
        "jobs-caps",
        r#"{"background-jobs":"required"}"#,
        &[("read-local", "整理我的资料")],
        jobs,
    );

    let mut kernel = Kernel::new(tmp.path().join("data"), sources, jobs_host()).unwrap();
    kernel.install("jobs-caps").unwrap();
    kernel.grant("jobs-caps", "read-local").unwrap();
    kernel.enable("jobs-caps").unwrap();
    for job_id in ["slow", "bounded", "manual"] {
        kernel
            .grant_background_job("jobs-caps", job_id, "founder", None, None)
            .unwrap();
    }

    assert_eq!(
        code_of(kernel.start_background_job_run("no-such-plugin", "slow")),
        "job.not-found"
    );
    assert_eq!(
        code_of(kernel.start_background_job_run("jobs-caps", "missing-job")),
        "job.not-found"
    );

    // 运行时长超过 maxRuntimeMs：写 failed 事实并返回 job.runtime-exceeded。
    let slow_run = kernel
        .start_background_job_run("jobs-caps", "slow")
        .unwrap();
    thread::sleep(Duration::from_millis(1100));
    assert_eq!(
        code_of(kernel.finish_background_job_run("jobs-caps", "slow", &slow_run.run_id, 10)),
        "job.runtime-exceeded"
    );
    let slow_view = kernel.background_job_view("jobs-caps", "slow").unwrap();
    let slow_last = slow_view.last_run.unwrap();
    assert_eq!(slow_last.status, BackgroundRunStatus::Failed);
    assert_eq!(slow_last.error.as_deref(), Some("job.runtime-exceeded"));
    let failed_facts = facts_of(&kernel, "job.run.failed");
    assert!(failed_facts
        .iter()
        .any(|payload| payload["error"] == "job.runtime-exceeded"));

    // 并发拒绝：同一任务已有运行中的 run。
    let bounded1 = kernel
        .start_background_job_run("jobs-caps", "bounded")
        .unwrap();
    assert_eq!(
        code_of(kernel.start_background_job_run("jobs-caps", "bounded")),
        "job.already-running"
    );

    // 输出字节超过 maxOutputBytes：写 failed 事实并返回 job.output-limit。
    assert_eq!(
        code_of(kernel.finish_background_job_run("jobs-caps", "bounded", &bounded1.run_id, 1025)),
        "job.output-limit"
    );
    let bounded_view = kernel.background_job_view("jobs-caps", "bounded").unwrap();
    assert_eq!(
        bounded_view.last_run.as_ref().unwrap().error.as_deref(),
        Some("job.output-limit")
    );

    // 第 2 次启动成功（恰好等于输出上限），随后第三次触发被每小时次数限制拒绝。
    let bounded2 = kernel
        .start_background_job_run("jobs-caps", "bounded")
        .unwrap();
    let finished = kernel
        .finish_background_job_run("jobs-caps", "bounded", &bounded2.run_id, 1024)
        .unwrap();
    assert_eq!(finished.status, BackgroundRunStatus::Finished);
    assert_eq!(finished.output_bytes, Some(1024));
    assert_eq!(
        code_of(kernel.start_background_job_run("jobs-caps", "bounded")),
        "job.rate-limited"
    );

    // 失败上报、重复结束与 runId/jobId 不匹配。
    let manual_run = kernel
        .start_background_job_run("jobs-caps", "manual")
        .unwrap();
    let failed = kernel
        .fail_background_job_run("jobs-caps", "manual", &manual_run.run_id, "disk-full")
        .unwrap();
    assert_eq!(failed.status, BackgroundRunStatus::Failed);
    assert_eq!(failed.error.as_deref(), Some("disk-full"));
    assert_eq!(
        code_of(kernel.fail_background_job_run("jobs-caps", "manual", &manual_run.run_id, "again")),
        "job.run-state"
    );
    assert_eq!(
        code_of(kernel.finish_background_job_run("jobs-caps", "bounded", &bounded2.run_id, 1)),
        "job.run-state"
    );
    assert_eq!(
        code_of(kernel.finish_background_job_run("jobs-caps", "manual", "jrun-999999", 1)),
        "job.run-state"
    );

    // 插件未启用时拒绝启动。
    kernel.disable("jobs-caps", "user").unwrap();
    assert_eq!(
        code_of(kernel.start_background_job_run("jobs-caps", "slow")),
        "job.plugin-disabled"
    );

    // 清单校验：声明 backgroundJobs 必须同时声明 needs.background-jobs；远程入口不得声明。
    let missing_need = Manifest::from_json_str(
        r#"{
          "schema": 1, "id": "legacy-job", "name": "缺少 needs", "version": "0.1.0",
          "runs": "local", "hostVersion": ">=0.1",
          "needs": {},
          "data": { "where": "local-vault", "operator": null },
          "permissions": [{ "id": "read-local", "why": "整理资料" }],
          "requires": [], "keeps": [],
          "backgroundJobs": [{
            "id": "reindex", "title": "重建索引", "purpose": "整理资料", "permission": "read-local"
          }]
        }"#,
    )
    .unwrap_err();
    assert!(missing_need.to_string().contains("needs.background-jobs"));

    let remote_job = Manifest::from_json_str(
        r#"{
          "schema": 1, "id": "remote-job", "name": "远程入口带任务", "version": "0.1.0",
          "runs": "remote-entry", "hostVersion": ">=0.1",
          "needs": { "background-jobs": "required", "network": "required" },
          "data": { "where": "remote-owner", "operator": "远程运营者" },
          "permissions": [
            { "id": "read-local", "why": "整理资料" },
            { "id": "network", "why": "连接远程服务" }
          ],
          "requires": [], "keeps": [],
          "remoteEndpoint": "https://remote.example.test",
          "backgroundJobs": [{
            "id": "reindex", "title": "重建索引", "purpose": "整理资料", "permission": "read-local"
          }]
        }"#,
    )
    .unwrap_err();
    assert!(remote_job.to_string().contains("backgroundJobs"));
}
