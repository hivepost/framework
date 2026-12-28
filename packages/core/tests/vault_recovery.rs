mod support;
use hivepost_core::kernel::Kernel;
use hivepost_core::vault::RecoveryInputs;
use hivepost_core::KernelError;
use std::fs;
use tempfile::tempdir;

fn seed_sources() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins")
}

fn hsm_key_hex() -> String {
    "2a".repeat(32)
}

fn assert_code(err: &KernelError, code: &str) {
    assert_eq!(err.code(), Some(code), "unexpected error: {err}");
}

#[test]
fn vault_initialize_unlock_keeper_and_health_are_fact_sourced() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let mut kernel =
        Kernel::new(data_dir.clone(), seed_sources(), support::desktop_profile()).unwrap();

    let before = kernel.state().unwrap();
    assert!(!before.vault.initialized);
    assert!(before.facts.iter().all(|f| f.kind != "vault.initialized"));

    let init = kernel.vault_initialize("桌面口令").unwrap();
    assert_eq!(init.recovery_code.len(), 27);
    assert_eq!(init.threshold, 2);
    assert_eq!(init.shares, vec!["vault-password", "recovery-code"]);
    assert!(!init.cloud_recovery);
    assert!(data_dir.join("vault.json").is_file());
    assert!(data_dir.join("escrow.json").is_file());
    assert!(init.health.initialized);
    assert!(init.health.warnings.contains(&"keeper-missing".to_string()));
    assert!(init
        .health
        .warnings
        .contains(&"cloud-recovery-unavailable".to_string()));
    assert!(!init.health.full_forget_recoverable);

    let err = kernel.vault_initialize("再来一次").unwrap_err();
    assert!(matches!(err, KernelError::Conflict(_)));

    let unlocked = kernel.vault_unlock("桌面口令").unwrap();
    assert_eq!(unlocked.vmk.len(), 32);
    let err = kernel.vault_unlock("错误口令").unwrap_err();
    assert_code(&err, "vault.unseal");

    // 设置保管人：失败的尝试也落 escrow.keeper-set 事实，成功后版本递增并返回一次性 keeper-code。
    let err = kernel.vault_set_keeper("桌面口令", "   ").unwrap_err();
    assert_code(&err, "escrow.shape");
    let err = kernel.vault_set_keeper("错误口令", "张三").unwrap_err();
    assert_code(&err, "escrow.unseal");
    let keeper = kernel.vault_set_keeper("桌面口令", "张三").unwrap();
    assert_eq!(keeper.keeper_code.len(), 27);
    assert_eq!(keeper.escrow_version, 2);
    assert!(keeper.health.keeper_set);
    assert_eq!(keeper.health.keeper_name.as_deref(), Some("张三"));
    assert!(!keeper.health.full_forget_recoverable);
    assert_eq!(keeper.health.missing_for_full_forget, vec!["platform-hsm"]);
    assert_eq!(keeper.health.warnings, vec!["cloud-recovery-unavailable"]);

    let confirmed = kernel.vault_confirm_keeper().unwrap();
    assert_eq!(confirmed.months_since_previous, 0);
    assert!(confirmed.health.keeper_confirmed_at_ms.is_some());
    assert_eq!(confirmed.health.months_since_keeper_confirmed, Some(0));

    let state = kernel.state().unwrap();
    let keeper_facts: Vec<_> = state
        .facts
        .iter()
        .filter(|f| f.kind == "escrow.keeper-set")
        .collect();
    assert_eq!(keeper_facts.len(), 3);
    assert_eq!(keeper_facts[0].payload["result"], "failed");
    assert_eq!(keeper_facts[0].payload["errorCode"], "escrow.shape");
    assert_eq!(keeper_facts[1].payload["result"], "failed");
    assert_eq!(keeper_facts[1].payload["errorCode"], "escrow.unseal");
    assert_eq!(keeper_facts[2].payload["result"], "ok");
    assert_eq!(keeper_facts[2].payload["version"], 2);
    assert!(state.facts.iter().any(|f| f.kind == "vault.initialized"));
    assert!(state
        .facts
        .iter()
        .any(|f| { f.kind == "escrow.keeper-confirmed" && f.payload["monthsSincePrevious"] == 0 }));

    // 重建内核：健康度与解封能力都来自持久化文件 + 事实日志。
    let mut rebuilt = Kernel::new(data_dir, seed_sources(), support::desktop_profile()).unwrap();
    let state2 = rebuilt.state().unwrap();
    assert!(state2.vault.initialized);
    assert!(state2.vault.keeper_set);
    assert_eq!(state2.vault.keeper_name.as_deref(), Some("张三"));
    assert_eq!(rebuilt.vault_unlock("桌面口令").unwrap().vmk, unlocked.vmk);
}

#[test]
fn server_host_cloud_recovery_full_forget_and_collusion_paths() {
    let tmp = tempdir().unwrap();
    let key_hex = hsm_key_hex();
    let host = support::server_profile(&key_hex);

    // 服务器宿主：开柜即有平台 HSM 份额，但还没设保管人。
    let data_a = tmp.path().join("server-a");
    let mut kernel_a = Kernel::new(data_a.clone(), seed_sources(), host.clone()).unwrap();
    let init = kernel_a.vault_initialize("服务器口令").unwrap();
    assert!(init.cloud_recovery);
    assert_eq!(
        init.shares,
        vec!["vault-password", "recovery-code", "platform-hsm"]
    );
    assert!(init.health.warnings.contains(&"keeper-missing".to_string()));
    assert!(!init
        .health
        .warnings
        .contains(&"cloud-recovery-unavailable".to_string()));
    assert_eq!(init.health.missing_for_full_forget, vec!["keeper-code"]);

    let keeper = kernel_a.vault_set_keeper("服务器口令", "王五").unwrap();
    assert_eq!(keeper.escrow_version, 2);
    assert!(keeper.health.full_forget_recoverable);
    assert!(keeper.health.warnings.is_empty());
    assert_eq!(keeper.health.shares.len(), 4);
    assert_eq!(keeper.health.threshold, Some(2));

    let vmk_original = kernel_a.vault_unlock("服务器口令").unwrap().vmk;
    let recovery_code = init.recovery_code;
    let keeper_code = keeper.keeper_code;

    // 模拟新机：只剩云端托管包（escrow.json），本柜目录全部没有。
    let data_b = tmp.path().join("server-b");
    fs::create_dir_all(&data_b).unwrap();
    fs::copy(data_a.join("escrow.json"), data_b.join("escrow.json")).unwrap();
    let mut kernel_b = Kernel::new(data_b.clone(), seed_sources(), host.clone()).unwrap();
    assert!(!kernel_b.state().unwrap().vault.initialized);

    // 全忘路径：仅 keeper-code + 平台 HSM 份额（合谋/全忘两条描述是同一组因子）。
    let recovered = kernel_b
        .vault_recover(&RecoveryInputs {
            keeper_code: Some(&keeper_code),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(recovered.vmk, vmk_original);
    assert!(recovered.via.contains(&"keeper-code".to_string()));
    assert!(recovered.via.contains(&"platform-hsm".to_string()));

    // 忘口令路径：恢复码 + 平台份额。
    let recovered_by_code = kernel_b
        .vault_recover(&RecoveryInputs {
            recovery_code: Some(&recovery_code),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(recovered_by_code.vmk, vmk_original);
    assert!(recovered_by_code.via.contains(&"recovery-code".to_string()));

    // 同一份 escrow 到了离线桌面宿主：keeper 单独 1 份 < 阈值 2，全忘必死。
    let data_desktop = tmp.path().join("desktop-copy");
    fs::create_dir_all(&data_desktop).unwrap();
    fs::copy(data_a.join("escrow.json"), data_desktop.join("escrow.json")).unwrap();
    fs::copy(data_a.join("vault.json"), data_desktop.join("vault.json")).unwrap();
    let mut desktop_copy =
        Kernel::new(data_desktop, seed_sources(), support::desktop_profile()).unwrap();
    let err = desktop_copy
        .vault_recover(&RecoveryInputs {
            keeper_code: Some(&keeper_code),
            ..Default::default()
        })
        .unwrap_err();
    assert_code(&err, "escrow.shares");
    let health = desktop_copy.state().unwrap().vault;
    assert!(!health.cloud_recovery);
    assert!(health
        .warnings
        .contains(&"cloud-recovery-unavailable".to_string()));

    // 跳过路径：服务器上不设保管人，全忘只剩平台份额 1 份 < 2，稳定码 escrow.shares。
    let data_skip = tmp.path().join("server-skip");
    let mut skip_kernel = Kernel::new(data_skip.clone(), seed_sources(), host.clone()).unwrap();
    skip_kernel.vault_initialize("跳过口令").unwrap();
    let data_skip_new = tmp.path().join("server-skip-new");
    fs::create_dir_all(&data_skip_new).unwrap();
    fs::copy(
        data_skip.join("escrow.json"),
        data_skip_new.join("escrow.json"),
    )
    .unwrap();
    let mut skip_new = Kernel::new(data_skip_new, seed_sources(), host.clone()).unwrap();
    let err = skip_new
        .vault_recover(&RecoveryInputs::default())
        .unwrap_err();
    assert_code(&err, "escrow.shares");
    assert!(err.to_string().contains("2"));
}

#[test]
fn cloud_recovery_capability_gates_plugins_per_host() {
    let tmp = tempdir().unwrap();
    let sources = tmp.path().join("sources");
    fs::create_dir_all(sources.join("cloud-notes")).unwrap();
    fs::write(
        sources.join("cloud-notes/plugin.json"),
        r#"{
          "schema": 1, "id": "cloud-notes", "name": "云恢复笔记", "version": "0.1.0",
          "runs": "local", "hostVersion": ">=0.1",
          "needs": { "cloud-recovery": "required" },
          "data": { "where": "local-vault+cloud-cipher", "operator": null },
          "permissions": [],
          "requires": [], "keeps": ["notes"]
        }"#,
    )
    .unwrap();

    let desktop = Kernel::new(
        tmp.path().join("desktop-data"),
        sources.clone(),
        support::desktop_profile(),
    )
    .unwrap();
    assert!(desktop
        .available_sources()
        .iter()
        .any(|a| a.manifest.is_some()));
    let err = {
        let mut k = Kernel::new(
            tmp.path().join("desktop-data-2"),
            sources.clone(),
            support::desktop_profile(),
        )
        .unwrap();
        k.install("cloud-notes").unwrap_err()
    };
    assert!(matches!(err, KernelError::NotAllowed(_)));
    assert!(!desktop
        .state()
        .unwrap()
        .host
        .capabilities
        .iter()
        .any(|c| c == "cloud-recovery"));

    let mut server = Kernel::new(
        tmp.path().join("server-data"),
        sources,
        support::server_profile(&hsm_key_hex()),
    )
    .unwrap();
    server.install("cloud-notes").unwrap();
    let state = server.state().unwrap();
    assert!(state
        .host
        .capabilities
        .iter()
        .any(|c| c == "cloud-recovery"));
}
