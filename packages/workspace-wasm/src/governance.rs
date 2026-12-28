//! S3-B 浏览器账号根/恢复套件、工作区治理（成员/设备/邀请/轮换）与恢复向导
//! 的 WASM 高层 ops（ADR 0110 §3.2/§3.5/§3.6）。
//!
//! 约束：
//! - 纯密码学/格式复用 `hivepost-workspace-core`（与 CLI/桌面共用同一实现）；
//! - WK/私钥/恢复码只存在 WASM 内存或用户显式一次性展示/下载路径，不返回
//!   `wkHex`/`sigSecretHex`/`kexSecretHex`/`accountRootPrivateKey`；
//! - 多步流程（轮换/恢复）的中间密钥只保存在 `BrowserState` 内存，锁定即清零；
//! - 网络/文件操作由宿主 JS 在 op 之间完成（JS 只编排 HTTP 与拼装公开 JSON）。

use super::{
    decode_base64, err, opt_str, req_str, req_u64, verify_directory_views_head, BrowserIdentity,
    BrowserState, PendingImport, PendingRecovery, PendingRotation,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use hivepost_workspace_core::canonical::WORKSPACE_ROLES;
use hivepost_workspace_core::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const CODE_DIRECTORY: &str = "workspace.directory";
const CODE_RECOVERY: &str = "workspace.recovery";
const CODE_KEY_ENVELOPE: &str = "workspace.key-envelope";
const CODE_RECOVERY_CLAIM: &str = "workspace.recovery-claim";
const CODE_ACCOUNT_ROOT: &str = "account.root-recovery";

struct ActorContext {
    account_id: String,
    device_id: String,
    sig_secret_hex: String,
    kex_secret_hex: String,
    sig_public_key: String,
    kex_public_key: String,
    credential_sha256: String,
}

fn actor(state: &BrowserState) -> Result<ActorContext, KernelError> {
    let identity = state
        .identity
        .as_ref()
        .ok_or_else(|| err("workspace.state", "浏览器设备尚未解锁"))?;
    let credential_sha256 = state
        .credential_sha256
        .clone()
        .ok_or_else(|| err("workspace.device-credential", "尚未导入/登记设备凭证"))?;
    Ok(ActorContext {
        account_id: identity.account_id.clone(),
        device_id: identity.device_id.clone(),
        sig_secret_hex: identity.keys.sig_secret_hex(),
        kex_secret_hex: identity.keys.kex_secret_hex(),
        sig_public_key: identity.keys.sig_public_key_hex(),
        kex_public_key: identity.keys.kex_public_key_hex(),
        credential_sha256,
    })
}

fn require_unlocked(state: &BrowserState) -> Result<&BrowserIdentity, KernelError> {
    state
        .identity
        .as_ref()
        .ok_or_else(|| err("workspace.state", "浏览器设备尚未解锁"))
}

fn verify_views(input: &Value) -> Result<(WorkspaceDirectory, String), KernelError> {
    let (head, head_sha, _) = verify_directory_views_head(input)?;
    Ok((head, head_sha))
}

fn require_actor_device<'a>(
    head: &'a WorkspaceDirectory,
    state: &BrowserState,
    ctx: &ActorContext,
) -> Result<(&'a DirectoryMember, &'a DirectoryDevice), KernelError> {
    let Some(member) = head
        .members
        .iter()
        .find(|member| member.account_id == ctx.account_id)
    else {
        return Err(err("workspace.forbidden", "当前账号不是工作区 active 成员"));
    };
    let Some((entry_member, entry)) = head.device_entry(&ctx.device_id) else {
        return Err(err(
            "workspace.device-revoked",
            "当前设备不在目录 active 设备中",
        ));
    };
    if entry_member.account_id != ctx.account_id
        || entry.sig_public_key != ctx.sig_public_key
        || entry.kex_public_key != ctx.kex_public_key
    {
        return Err(err("workspace.device-revoked", "当前设备公钥与目录不一致"));
    }
    if let Some(known_sha) = state.credential_sha256.as_deref() {
        if known_sha != entry.credential_sha256 {
            return Err(err(
                "workspace.device-revoked",
                "当前设备凭证摘要与目录不一致",
            ));
        }
    }
    Ok((member, entry))
}

fn require_owner_admin(role: &str) -> Result<(), KernelError> {
    if matches!(role, "workspace_owner" | "workspace_admin") {
        Ok(())
    } else {
        Err(err(
            "workspace.forbidden",
            "该操作需要 Owner/Admin 设备与角色",
        ))
    }
}

fn require_steady(head: &WorkspaceDirectory) -> Result<(), KernelError> {
    if head.rotation_state == "steady" {
        Ok(())
    } else {
        Err(err(
            "workspace.rotation-pending",
            "工作区已处于轮换 pending 状态",
        ))
    }
}

fn parse_codes(input: &Value, required: bool) -> Result<Option<RecoveryCodes>, KernelError> {
    let recovery = opt_str(input, "recoveryCode").unwrap_or_default();
    let keeper = opt_str(input, "keeperCode").unwrap_or_default();
    if recovery.trim().is_empty() && keeper.trim().is_empty() {
        if required {
            return Err(err(CODE_RECOVERY, "该操作需要恢复码与保管人码输入"));
        }
        return Ok(None);
    }
    if recovery.trim().is_empty() || keeper.trim().is_empty() {
        return Err(err(CODE_RECOVERY, "需要同时提供恢复码与保管人码"));
    }
    Ok(Some(RecoveryCodes {
        recovery_code: recovery,
        keeper_code: keeper,
    }))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeviceBundle {
    format: String,
    schema: u32,
    account_id: String,
    device_id: String,
    sig_public_key: String,
    kex_public_key: String,
    credential_sha256: String,
    label: String,
    fingerprint: String,
    safety_code: String,
}

fn parse_bundle(value: &Value) -> Result<(DeviceBundle, String), KernelError> {
    let bundle: DeviceBundle = serde_json::from_value(value.clone()).map_err(|_| {
        err(
            "workspace.device-credential",
            "设备目录包字段非法或含未知字段",
        )
    })?;
    let safety = validate_device_bundle_fields(&DeviceBundleFields {
        format: &bundle.format,
        schema: bundle.schema,
        account_id: &bundle.account_id,
        device_id: &bundle.device_id,
        sig_public_key: &bundle.sig_public_key,
        kex_public_key: &bundle.kex_public_key,
        credential_sha256: &bundle.credential_sha256,
        fingerprint: &bundle.fingerprint,
        safety_code: &bundle.safety_code,
    })?;
    Ok((bundle, safety))
}

fn parse_my_envelopes(
    input: &Value,
    workspace_id: &str,
    ctx: &ActorContext,
) -> Result<Vec<WorkspaceKeyEnvelope>, KernelError> {
    let items = input
        .get("myEnvelopes")
        .and_then(Value::as_array)
        .ok_or_else(|| err(CODE_KEY_ENVELOPE, "missing myEnvelopes array"))?;
    let mut envelopes = Vec::with_capacity(items.len());
    for item in items {
        let (env_value, expected_sha) = match item.get("envelope") {
            Some(value) => (value, item.get("envelopeSha256").and_then(Value::as_str)),
            None => (item, None),
        };
        let envelope: WorkspaceKeyEnvelope = serde_json::from_value(env_value.clone())
            .map_err(|_| err(CODE_KEY_ENVELOPE, "信封字段非法或含未知字段"))?;
        envelope.validate_shape()?;
        let computed = sha256_hex(&envelope.canonical_json()?);
        if let Some(listed) = expected_sha {
            if listed != computed {
                return Err(err(CODE_KEY_ENVELOPE, "信封摘要与响应不一致"));
            }
        }
        if envelope.workspace_id != workspace_id
            || envelope.device_id != ctx.device_id
            || envelope.member_id != ctx.account_id
        {
            return Err(err(CODE_KEY_ENVELOPE, "信封身份/归属不匹配"));
        }
        envelopes.push(envelope);
    }
    Ok(envelopes)
}

fn open_envelope_for_device(
    envelope: &WorkspaceKeyEnvelope,
    directory: &WorkspaceDirectory,
    ctx: &ActorContext,
    expected_epoch: u64,
) -> Result<[u8; 32], KernelError> {
    envelope.validate_shape()?;
    if envelope.workspace_id != directory.workspace_id
        || envelope.device_id != ctx.device_id
        || envelope.member_id != ctx.account_id
        || envelope.key_epoch != expected_epoch
        || envelope.recipient_key_agreement_public_key != ctx.kex_public_key
    {
        return Err(err(CODE_KEY_ENVELOPE, "信封身份/epoch/收件公钥不匹配"));
    }
    let Some((sender_member, sender_device)) = directory.device_entry(&envelope.sender_device_id)
    else {
        return Err(err(CODE_KEY_ENVELOPE, "信封发送者不在当前目录中"));
    };
    if !matches!(
        sender_member.role.as_str(),
        "workspace_owner" | "workspace_admin"
    ) {
        return Err(err(CODE_KEY_ENVELOPE, "信封发送者不是 Owner/Admin 设备"));
    }
    let expectations = EnvelopeExpectations {
        workspace_id: directory.workspace_id.as_str(),
        member_id: envelope.member_id.as_str(),
        device_id: envelope.device_id.as_str(),
        key_epoch: envelope.key_epoch,
        sender_device_id: envelope.sender_device_id.as_str(),
        recipient_kex_public_key_hex: envelope.recipient_key_agreement_public_key.as_str(),
    };
    let wk = open_workspace_key_envelope(
        envelope,
        &ctx.kex_secret_hex,
        &expectations,
        &sender_device.sig_public_key,
    )?;
    let expected_commitment =
        workspace_key_commitment(&wk, &directory.workspace_id, expected_epoch);
    if envelope.key_commitment != expected_commitment {
        return Err(err(CODE_KEY_ENVELOPE, "keyCommitment 校验失败"));
    }
    Ok(wk)
}

fn open_own_epochs(
    directory: &WorkspaceDirectory,
    ctx: &ActorContext,
    envelopes: &[WorkspaceKeyEnvelope],
    epochs: &[u64],
) -> Result<BTreeMap<u64, [u8; 32]>, KernelError> {
    let mut wks = BTreeMap::new();
    for epoch in epochs {
        let envelope = envelopes
            .iter()
            .find(|envelope| envelope.device_id == ctx.device_id && envelope.key_epoch == *epoch);
        let Some(envelope) = envelope else {
            if *epoch < directory.key_epoch {
                return Err(err(
                    "workspace.history-denied",
                    "本设备没有该历史 epoch 的信封",
                ));
            }
            return Err(err(
                "workspace.key-unavailable",
                "本设备没有当前 epoch 的信封",
            ));
        };
        let wk = open_envelope_for_device(envelope, directory, ctx, *epoch)?;
        wks.insert(*epoch, wk);
    }
    Ok(wks)
}

fn commitments_for(workspace_id: &str, wks: &BTreeMap<u64, [u8; 32]>) -> Value {
    let mut map = serde_json::Map::new();
    for (epoch, wk) in wks {
        map.insert(
            epoch.to_string(),
            json!(workspace_key_commitment(wk, workspace_id, *epoch)),
        );
    }
    Value::Object(map)
}

fn build_directory(
    ctx: &ActorContext,
    workspace_id: &str,
    version: u64,
    previous_sha256: Option<String>,
    key_epoch: u64,
    rotation_state: &str,
    rotation: Option<RotationInfo>,
    members: Vec<DirectoryMember>,
) -> Result<(WorkspaceDirectory, String), KernelError> {
    let directory = build_signed_directory(DirectoryBuildInput {
        workspace_id,
        version,
        previous_sha256,
        key_epoch,
        rotation_state,
        rotation,
        members,
        signer_device_id: &ctx.device_id,
        signer_sig_secret_hex: &ctx.sig_secret_hex,
    })?;
    let sha = directory.directory_sha256()?;
    Ok((directory, sha))
}

fn seal_to_device(
    ctx: &ActorContext,
    workspace_id: &str,
    member_account_id: &str,
    device_id: &str,
    kex_public_key: &str,
    epoch: u64,
    wk: &[u8; 32],
) -> Result<WorkspaceKeyEnvelope, KernelError> {
    seal_envelope_to(EnvelopeSealTarget {
        workspace_id,
        member_account_id,
        device_id,
        recipient_kex_public_key_hex: kex_public_key,
        key_epoch: epoch,
        wk,
        sender_device_id: &ctx.device_id,
        sender_sig_secret_hex: &ctx.sig_secret_hex,
    })
}

/// 开启轮换：生成 pending 目录、新 WK、全部 active 设备的新 epoch 信封并记录待完成状态。
fn begin_rotation(
    state: &mut BrowserState,
    ctx: &ActorContext,
    workspace_id: &str,
    head: &WorkspaceDirectory,
    head_sha: &str,
    new_members: Vec<DirectoryMember>,
    reason: &str,
    codes: RecoveryCodes,
) -> Result<Value, KernelError> {
    require_steady(head)?;
    let new_epoch = head
        .key_epoch
        .checked_add(1)
        .ok_or_else(|| err("workspace.key-epoch", "keyEpoch 溢出"))?;
    let (pending, pending_sha) = build_directory(
        ctx,
        workspace_id,
        head.version + 1,
        Some(head_sha.to_string()),
        head.key_epoch,
        "pending",
        Some(RotationInfo {
            target_epoch: new_epoch,
            initiated_by_device_id: ctx.device_id.clone(),
            reason: reason.to_string(),
        }),
        new_members.clone(),
    )?;
    let new_wk = random_bytes::<32>();
    let mut envelopes = Vec::new();
    for member in &pending.members {
        if member.status != "active" {
            continue;
        }
        for device in &member.devices {
            envelopes.push(seal_to_device(
                ctx,
                workspace_id,
                &member.account_id,
                &device.device_id,
                &device.kex_public_key,
                new_epoch,
                &new_wk,
            )?);
        }
    }
    state.pending_rotations.insert(
        workspace_id.to_string(),
        PendingRotation {
            new_epoch,
            new_wk,
            pending_version: pending.version,
            pending_sha256: pending_sha.clone(),
            pending_members: new_members,
            codes,
            completion: None,
        },
    );
    Ok(json!({
        "pendingDirectory": serde_json::to_value(&pending).map_err(KernelError::from)?,
        "pendingDirectoryVersion": pending.version,
        "pendingDirectorySha256": pending_sha,
        "newKeyEpoch": new_epoch,
        "envelopes": envelopes
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()
            .map_err(KernelError::from)?,
    }))
}

fn merge_json(base: Value, extra: Value) -> Value {
    let mut object = base.as_object().cloned().unwrap_or_default();
    if let Some(extra) = extra.as_object() {
        for (key, value) in extra {
            object.insert(key.clone(), value.clone());
        }
    }
    Value::Object(object)
}

fn rotate_finish(
    state: &mut BrowserState,
    ctx: &ActorContext,
    workspace_id: &str,
    input: &Value,
) -> Result<Value, KernelError> {
    let Some(pending) = state.pending_rotations.get(workspace_id) else {
        return Err(err("workspace.rotation-pending", "没有进行中的轮换流程"));
    };
    let Some(completion) = pending.completion.clone() else {
        return Err(err("workspace.rotation-pending", "轮换尚未完成目录提交"));
    };
    let latest_recovery_version = req_u64(input, "latestRecoveryVersion", CODE_RECOVERY)?;
    let envelopes = parse_my_envelopes(input, workspace_id, ctx)?;
    let epochs: Vec<u64> = (1..=pending.new_epoch).collect();
    let wks = open_own_epochs(&completion, ctx, &envelopes, &epochs)?;
    let opened_new = wks.get(&pending.new_epoch).copied().unwrap_or_default();
    if opened_new != pending.new_wk {
        return Err(err(
            CODE_KEY_ENVELOPE,
            "新 epoch 信封解出的密钥与本地新 WK 不一致",
        ));
    }
    let recovery_version = latest_recovery_version
        .checked_add(1)
        .ok_or_else(|| err(CODE_RECOVERY, "恢复包版本溢出"))?;
    let package = build_recovery_package_for_epochs(
        workspace_id,
        recovery_version,
        &ctx.device_id,
        &ctx.sig_secret_hex,
        &wks,
        &pending.codes,
    )?;
    for (epoch, wk) in &wks {
        state.wks.insert((workspace_id.to_string(), *epoch), *wk);
    }
    state.pending_rotations.remove(workspace_id);
    let final_sha = completion.directory_sha256()?;
    Ok(json!({
        "workspaceId": workspace_id,
        "directoryVersion": completion.version,
        "directorySha256": final_sha,
        "keyEpoch": completion.key_epoch,
        "recoveryPackage": serde_json::to_value(&package).map_err(KernelError::from)?,
        "recoveryVersion": recovery_version,
        "readyEpochs": epochs,
        "verifiedCommitments": commitments_for(workspace_id, &wks),
    }))
}

fn parse_recovery_package(
    input: &Value,
    workspace_id: &str,
) -> Result<WorkspaceRecoveryPackage, KernelError> {
    let package_value = input
        .get("package")
        .ok_or_else(|| err(CODE_RECOVERY, "missing package"))?;
    let package: WorkspaceRecoveryPackage = serde_json::from_value(package_value.clone())
        .map_err(|_| err(CODE_RECOVERY, "恢复包字段非法或含未知字段"))?;
    package.validate_shape()?;
    if package.workspace_id != workspace_id {
        return Err(err(CODE_RECOVERY, "恢复包 workspaceId 与目标工作区不一致"));
    }
    let canonical = package.canonical_json()?;
    let sha = sha256_hex(&canonical);
    if let Some(expected) = opt_str(input, "packageSha256") {
        if expected != sha {
            return Err(err(CODE_RECOVERY, "恢复包摘要与响应不一致"));
        }
    }
    Ok(package)
}

fn recovery_signer_pub(
    package: &WorkspaceRecoveryPackage,
    directory: &WorkspaceDirectory,
) -> Result<String, KernelError> {
    let signer = directory
        .device_entry(&package.updated_by_device_id)
        .map(|(member, device)| (member.role.clone(), device.sig_public_key.clone()));
    let Some((role, pubkey)) = signer else {
        return Err(err(CODE_RECOVERY, "恢复包签名设备不在已验证目录中"));
    };
    require_owner_admin(&role)?;
    package.verify_signature(&pubkey)?;
    Ok(pubkey)
}

fn unseal_retained(
    package: &WorkspaceRecoveryPackage,
    signer_pub: &str,
    codes: &RecoveryCodes,
    expected_epochs: &[u64],
) -> Result<BTreeMap<u64, [u8; 32]>, KernelError> {
    let unlock = RecoveryUnlockInputs {
        recovery_code: Some(codes.recovery_code.as_str()),
        keeper_code: Some(codes.keeper_code.as_str()),
        hsm_secret_key_hex: None,
    };
    let keyring = open_workspace_recovery_package(package, signer_pub, &unlock)?;
    let epochs: Vec<u64> = keyring.keys.iter().map(|entry| entry.key_epoch).collect();
    if epochs != expected_epochs {
        return Err(err(
            CODE_RECOVERY,
            "恢复密钥环 epoch 集合与已验证目录 head 不一致",
        ));
    }
    let mut wks = BTreeMap::new();
    for entry in &keyring.keys {
        wks.insert(entry.key_epoch, entry.wk_bytes()?);
    }
    Ok(wks)
}

fn expected_epochs(head: &WorkspaceDirectory) -> Vec<u64> {
    (1..=head.key_epoch).collect()
}

fn own_old_device_ids(head: &WorkspaceDirectory, ctx: &ActorContext) -> Vec<String> {
    head.members
        .iter()
        .find(|member| member.account_id == ctx.account_id)
        .map(|member| {
            member
                .devices
                .iter()
                .filter(|device| device.device_id != ctx.device_id)
                .map(|device| device.device_id.clone())
                .collect()
        })
        .unwrap_or_default()
}

fn issue_root_device(
    account_id: &str,
    label: &str,
    root: &AccountRoot,
) -> Result<(String, DeviceKeys, DeviceCredential, String), KernelError> {
    let device_id = new_device_id();
    let keys = DeviceKeys::generate();
    let credential = root.issue_credential(&DeviceCredentialParams {
        account_id: account_id.to_string(),
        device_id: device_id.clone(),
        sig_public_key: keys.sig_public_key_hex(),
        kex_public_key: keys.kex_public_key_hex(),
        label: label.to_string(),
        issued_at_ms: now_ms().max(1),
        expires_at_ms: None,
    })?;
    credential.validate_shape()?;
    let credential_sha256 = credential.credential_sha256()?;
    Ok((device_id, keys, credential, credential_sha256))
}

fn validate_label(raw: &str) -> Result<String, KernelError> {
    let label = raw.trim();
    let label = if label.is_empty() { "browser" } else { label };
    if label.chars().count() > MAX_LABEL_CHARS {
        return Err(err("workspace.device-credential", "设备标签超过长度上限"));
    }
    Ok(label.to_string())
}

fn account_material_result(
    account_id: String,
    label: String,
    device_id: String,
    keys: &DeviceKeys,
    credential: &DeviceCredential,
    credential_sha256: String,
    sealed: &SealedWorkspaceDeviceKeys,
    root_public_key: String,
) -> Result<Value, KernelError> {
    Ok(json!({
        "sealedKeystore": serde_json::to_value(sealed).map_err(KernelError::from)?,
        "credential": serde_json::to_value(credential).map_err(KernelError::from)?,
        "accountId": account_id,
        "deviceId": device_id,
        "label": label,
        "sigPublicKey": keys.sig_public_key_hex(),
        "kexPublicKey": keys.kex_public_key_hex(),
        "credentialSha256": credential_sha256,
        "safetyCode": credential.safety_code()?,
        "fingerprint": credential.fingerprint_hex()?,
        "rootPublicKey": root_public_key,
    }))
}

pub(crate) fn dispatch(
    op: &str,
    input: &Value,
    state: &mut BrowserState,
) -> Result<Value, KernelError> {
    match op {
        "browser_account_init" => browser_account_init(input, state),
        "browser_account_kit_export" => browser_account_kit_export(input, state),
        "browser_account_kit_import" => browser_account_kit_import(input, state),
        "browser_member_set_role" => browser_member_set_role(input, state),
        "browser_member_remove" => browser_member_remove(input, state),
        "browser_device_add" => browser_device_add(input, state),
        "browser_device_remove" => browser_device_remove(input, state),
        "browser_workspace_rotate" => browser_workspace_rotate(input, state),
        "browser_rotate_complete" => browser_rotate_complete(input, state),
        "browser_rotate_finish" => {
            let workspace_id = req_str(input, "workspaceId", CODE_DIRECTORY)?;
            let ctx = actor(state)?;
            rotate_finish(state, &ctx, &workspace_id, input)
        }
        "browser_invite_approve" => browser_invite_approve(input, state),
        "browser_invite_accept" => browser_invite_accept(input, state),
        "browser_workspace_recover_claim" => browser_workspace_recover_claim(input, state),
        "browser_workspace_recover_resume" => browser_workspace_recover_resume(input, state),
        "browser_workspace_recover_complete_prepare" => {
            browser_workspace_recover_complete_prepare(input, state)
        }
        "browser_workspace_recover_finish" => browser_workspace_recover_finish(input, state),
        "browser_workspace_recover_heal" => browser_workspace_recover_heal(input, state),
        "browser_workspace_export" => browser_workspace_export(input, state),
        "browser_workspace_import_prepare" => browser_workspace_import_prepare(input, state),
        "browser_workspace_import_seal" => browser_workspace_import_seal(input, state),
        "browser_workspace_import_clear" => browser_workspace_import_clear(input, state),
        other => Err(err(
            "workspace.unsupported",
            format!("unknown wasm op {other}"),
        )),
    }
}

fn browser_account_init(input: &Value, state: &mut BrowserState) -> Result<Value, KernelError> {
    let account_id = req_str(input, "accountId", "workspace.device-credential")?;
    validate_account_id(&account_id, "accountId", "workspace.device-credential")?;
    let label = validate_label(&opt_str(input, "label").unwrap_or_default())?;
    let passphrase = req_str(input, "passphrase", "workspace.keystore")?;
    if passphrase.is_empty() {
        return Err(err("workspace.keystore", "keystore 口令不能为空"));
    }
    if state.identity.is_some() {
        return Err(err(
            "workspace.state-exists",
            "浏览器设备已初始化/已解锁，拒绝覆盖",
        ));
    }
    let root = AccountRoot::generate();
    let (device_id, keys, credential, credential_sha256) =
        issue_root_device(&account_id, &label, &root)?;
    let payload = KeystorePayload {
        format: DEVICE_KEYS_PAYLOAD_FORMAT.to_string(),
        schema: SCHEMA_V1,
        account_id: account_id.clone(),
        account_root_private_key: Some(root.secret_hex()),
        devices: vec![KeystoreDeviceKey {
            device_id: device_id.clone(),
            sig_private_key: keys.sig_secret_hex(),
            kex_private_key: keys.kex_secret_hex(),
            label: label.clone(),
        }],
    };
    let sealed = seal_workspace_device_keys(&passphrase, &payload)?;
    let root_public_key = root.public_key_hex();
    state.identity = Some(BrowserIdentity {
        account_id: account_id.clone(),
        device_id: device_id.clone(),
        label: label.clone(),
        keys: DeviceKeys::from_secret_hex(&keys.sig_secret_hex(), &keys.kex_secret_hex())?,
    });
    state.credential = Some(credential.clone());
    state.credential_sha256 = Some(credential_sha256.clone());
    state.account_root_public_key = Some(root_public_key.clone());
    account_material_result(
        account_id,
        label,
        device_id,
        &keys,
        &credential,
        credential_sha256,
        &sealed,
        root_public_key,
    )
}

fn browser_account_kit_export(input: &Value, state: &BrowserState) -> Result<Value, KernelError> {
    let identity = require_unlocked(state)?;
    let passphrase = req_str(input, "passphrase", "workspace.keystore-unseal")?;
    let kit_password = req_str(input, "kitPassword", CODE_ACCOUNT_ROOT)?;
    if kit_password.is_empty() {
        return Err(err(CODE_ACCOUNT_ROOT, "账号根恢复套件口令不能为空"));
    }
    let sealed_value = input
        .get("sealedKeystore")
        .ok_or_else(|| err("workspace.keystore", "missing sealedKeystore"))?;
    let sealed: SealedWorkspaceDeviceKeys = serde_json::from_value(sealed_value.clone())
        .map_err(|_| err("workspace.keystore", "keystore 字段非法或含未知字段"))?;
    let payload = unseal_workspace_device_keys(&sealed, &passphrase)?;
    if payload.account_id != identity.account_id {
        return Err(err(
            "workspace.forbidden",
            "keystore accountId 与当前登录账号不一致",
        ));
    }
    let root_secret = payload.account_root_private_key.ok_or_else(|| {
        err(
            "workspace.keystore",
            "本地 keystore 不含账号根私钥，无法导出账号根恢复套件",
        )
    })?;
    let root = AccountRoot::from_secret_hex(&root_secret)?;
    let root_public_key = root.public_key_hex();
    let recovery_payload = AccountRootRecoveryPayload {
        format: ACCOUNT_ROOT_RECOVERY_PAYLOAD_FORMAT.to_string(),
        schema: SCHEMA_V1,
        account_id: identity.account_id.clone(),
        root_public_key: root_public_key.clone(),
        root_private_key: root.secret_hex(),
        created_at_ms: now_ms().max(1),
    };
    let kit = seal_account_root_recovery_kit(&kit_password, &recovery_payload)?;
    Ok(json!({
        "kit": serde_json::to_value(&kit).map_err(KernelError::from)?,
        "format": kit.format,
        "schema": kit.schema,
        "accountId": kit.account_id,
        "rootPublicKey": root_public_key,
    }))
}

fn browser_account_kit_import(
    input: &Value,
    state: &mut BrowserState,
) -> Result<Value, KernelError> {
    let account_id = req_str(input, "accountId", CODE_ACCOUNT_ROOT)?;
    validate_account_id(&account_id, "accountId", CODE_ACCOUNT_ROOT)?;
    let expected_root = req_str(input, "expectedRootPublicKey", CODE_ACCOUNT_ROOT)?;
    let kit_password = req_str(input, "kitPassword", CODE_ACCOUNT_ROOT)?;
    let passphrase = req_str(input, "passphrase", "workspace.keystore")?;
    if passphrase.is_empty() {
        return Err(err("workspace.keystore", "keystore 口令不能为空"));
    }
    let label = validate_label(&opt_str(input, "label").unwrap_or_default())?;
    if state.identity.is_some() {
        return Err(err(
            "workspace.state-exists",
            "本地已存在设备状态/keystore，拒绝覆盖（新设备请用追加设备流程）",
        ));
    }
    let kit_value = input
        .get("kit")
        .ok_or_else(|| err(CODE_ACCOUNT_ROOT, "missing kit"))?;
    let kit: AccountRootRecoveryKit = serde_json::from_value(kit_value.clone())
        .map_err(|_| err(CODE_ACCOUNT_ROOT, "账号根恢复套件字段非法或含未知字段"))?;
    let recovered = unseal_account_root_recovery_kit(&kit, &kit_password)?;
    recovered.validate()?;
    if recovered.account_id != account_id {
        return Err(err(
            CODE_ACCOUNT_ROOT,
            "账号根恢复套件 accountId 与当前登录账号不一致",
        ));
    }
    if recovered.root_public_key != expected_root {
        return Err(err(
            CODE_ACCOUNT_ROOT,
            "账号根恢复套件与服务端已登记账号根不一致（禁止静默覆盖）",
        ));
    }
    let root = AccountRoot::from_secret_hex(&recovered.root_private_key)
        .map_err(|_| err(CODE_ACCOUNT_ROOT, "账号根恢复套件 rootPrivateKey 非法"))?;
    if root.public_key_hex() != recovered.root_public_key {
        return Err(err(CODE_ACCOUNT_ROOT, "账号根恢复套件公钥派生不符"));
    }
    let (device_id, keys, credential, credential_sha256) =
        issue_root_device(&account_id, &label, &root)?;
    let payload = KeystorePayload {
        format: DEVICE_KEYS_PAYLOAD_FORMAT.to_string(),
        schema: SCHEMA_V1,
        account_id: account_id.clone(),
        account_root_private_key: Some(root.secret_hex()),
        devices: vec![KeystoreDeviceKey {
            device_id: device_id.clone(),
            sig_private_key: keys.sig_secret_hex(),
            kex_private_key: keys.kex_secret_hex(),
            label: label.clone(),
        }],
    };
    let sealed = seal_workspace_device_keys(&passphrase, &payload)?;
    let root_public_key = root.public_key_hex();
    state.identity = Some(BrowserIdentity {
        account_id: account_id.clone(),
        device_id: device_id.clone(),
        label: label.clone(),
        keys: DeviceKeys::from_secret_hex(&keys.sig_secret_hex(), &keys.kex_secret_hex())?,
    });
    state.credential = Some(credential.clone());
    state.credential_sha256 = Some(credential_sha256.clone());
    state.account_root_public_key = Some(root_public_key.clone());
    account_material_result(
        account_id,
        label,
        device_id,
        &keys,
        &credential,
        credential_sha256,
        &sealed,
        root_public_key,
    )
}

fn browser_member_set_role(input: &Value, state: &BrowserState) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", CODE_DIRECTORY)?;
    let member_account_id = req_str(input, "memberAccountId", CODE_DIRECTORY)?;
    let new_role = req_str(input, "role", CODE_DIRECTORY)?;
    validate_account_id(&member_account_id, "memberAccountId", CODE_DIRECTORY)?;
    if !WORKSPACE_ROLES.contains(&new_role.as_str()) {
        return Err(err(CODE_DIRECTORY, "成员角色不受支持"));
    }
    let ctx = actor(state)?;
    let (head, head_sha) = verify_views(input)?;
    require_steady(&head)?;
    let (actor_member, _) = require_actor_device(&head, state, &ctx)?;
    require_owner_admin(&actor_member.role)?;
    let Some(target) = head
        .members
        .iter()
        .find(|member| member.account_id == member_account_id)
    else {
        return Err(err("workspace.forbidden", "目标账号不是工作区 active 成员"));
    };
    let previous_role = target.role.clone();
    if previous_role == new_role {
        return Ok(json!({
            "workspaceId": workspace_id,
            "memberAccountId": member_account_id,
            "previousRole": previous_role,
            "role": new_role,
            "changed": false,
            "directory": serde_json::to_value(&head).map_err(KernelError::from)?,
            "directorySha256": head_sha,
            "directoryVersion": head.version,
            "keyEpoch": head.key_epoch,
            "rotationState": head.rotation_state,
        }));
    }
    let new_members: Vec<DirectoryMember> = head
        .members
        .iter()
        .map(|member| {
            let mut cloned = member.clone();
            if member.account_id == member_account_id {
                cloned.role = new_role.clone();
            }
            cloned
        })
        .collect();
    let (directory, sha) = build_directory(
        &ctx,
        &workspace_id,
        head.version + 1,
        Some(head_sha),
        head.key_epoch,
        "steady",
        None,
        new_members,
    )?;
    Ok(json!({
        "workspaceId": workspace_id,
        "memberAccountId": member_account_id,
        "previousRole": previous_role,
        "role": new_role,
        "changed": true,
        "directory": serde_json::to_value(&directory).map_err(KernelError::from)?,
        "directorySha256": sha,
        "directoryVersion": directory.version,
        "keyEpoch": directory.key_epoch,
        "rotationState": directory.rotation_state,
        "signerDeviceId": ctx.device_id,
    }))
}

fn browser_member_remove(input: &Value, state: &mut BrowserState) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", CODE_DIRECTORY)?;
    let member_account_id = req_str(input, "memberAccountId", CODE_DIRECTORY)?;
    validate_account_id(&member_account_id, "memberAccountId", CODE_DIRECTORY)?;
    let codes = parse_codes(input, true)?.expect("required codes");
    let ctx = actor(state)?;
    let (head, head_sha) = verify_views(input)?;
    require_steady(&head)?;
    let (actor_member, _) = require_actor_device(&head, state, &ctx)?;
    require_owner_admin(&actor_member.role)?;
    if !head
        .members
        .iter()
        .any(|member| member.account_id == member_account_id)
    {
        return Err(err("workspace.forbidden", "目标账号不是工作区 active 成员"));
    }
    let new_members: Vec<DirectoryMember> = head
        .members
        .iter()
        .filter(|member| member.account_id != member_account_id)
        .cloned()
        .collect();
    let pending = begin_rotation(
        state,
        &ctx,
        &workspace_id,
        &head,
        &head_sha,
        new_members,
        "member_removed",
        codes,
    )?;
    Ok(merge_json(
        pending,
        json!({
            "mode": "member_remove",
            "memberAccountId": member_account_id,
            "note": "被移除成员/设备后续请求将被拒绝；已导出或离线持有的旧 epoch 明文不可收回",
        }),
    ))
}

fn browser_device_add(input: &Value, state: &mut BrowserState) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", CODE_DIRECTORY)?;
    let bundle_value = input
        .get("bundle")
        .ok_or_else(|| err("workspace.device-credential", "missing bundle"))?;
    let (bundle, safety_code) = parse_bundle(bundle_value)?;
    let approve_code = req_str(input, "approveSafetyCode", "workspace.approval-denied")?;
    validate_confirmation_code(&safety_code, &approve_code, "新增设备")?;
    let rotate_from_now = input
        .get("rotateFromNow")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let ctx = actor(state)?;
    let (head, head_sha) = verify_views(input)?;
    require_steady(&head)?;
    let (actor_member, _) = require_actor_device(&head, state, &ctx)?;
    require_owner_admin(&actor_member.role)?;
    let Some(target_member) = head
        .members
        .iter()
        .find(|member| member.account_id == bundle.account_id)
    else {
        return Err(err("workspace.forbidden", "目标账号不是工作区 active 成员"));
    };
    if head.device_entry(&bundle.device_id).is_some() {
        return Err(err(
            "workspace.device-credential",
            "该设备已存在于工作区目录",
        ));
    }
    if target_member.devices.len() >= MAX_DEVICES_PER_MEMBER {
        return Err(err(CODE_DIRECTORY, "单账号设备数超过 16 上限"));
    }
    let new_device = DirectoryDevice {
        device_id: bundle.device_id.clone(),
        sig_public_key: bundle.sig_public_key.clone(),
        kex_public_key: bundle.kex_public_key.clone(),
        credential_sha256: bundle.credential_sha256.clone(),
    };
    let new_members: Vec<DirectoryMember> = head
        .members
        .iter()
        .map(|member| {
            let mut cloned = member.clone();
            if member.account_id == bundle.account_id {
                cloned.devices.push(new_device.clone());
            }
            cloned
        })
        .collect();
    if rotate_from_now {
        let codes = parse_codes(input, true)?.expect("required codes");
        let pending = begin_rotation(
            state,
            &ctx,
            &workspace_id,
            &head,
            &head_sha,
            new_members,
            "explicit_rotate",
            codes,
        )?;
        return Ok(merge_json(
            pending,
            json!({
                "mode": "rotate_from_now",
                "accountId": bundle.account_id,
                "deviceId": bundle.device_id,
                "safetyCodeVerified": true,
                "historyScope": "from_now",
                "envelopeEpochs": [head.key_epoch + 1],
            }),
        ));
    }
    let wk = match state
        .wks
        .get(&(workspace_id.clone(), head.key_epoch))
        .copied()
    {
        Some(wk) => wk,
        None => {
            let envelopes = parse_my_envelopes(input, &workspace_id, &ctx)?;
            let wks = open_own_epochs(&head, &ctx, &envelopes, &[head.key_epoch])?;
            *wks.get(&head.key_epoch).expect("current epoch key")
        }
    };
    let (directory, sha) = build_directory(
        &ctx,
        &workspace_id,
        head.version + 1,
        Some(head_sha),
        head.key_epoch,
        "steady",
        None,
        new_members,
    )?;
    let envelope = seal_to_device(
        &ctx,
        &workspace_id,
        &bundle.account_id,
        &bundle.device_id,
        &bundle.kex_public_key,
        head.key_epoch,
        &wk,
    )?;
    Ok(json!({
        "mode": "steady_current_epoch",
        "workspaceId": workspace_id,
        "accountId": bundle.account_id,
        "deviceId": bundle.device_id,
        "safetyCodeVerified": true,
        "historyScope": "current_epoch_only",
        "directory": serde_json::to_value(&directory).map_err(KernelError::from)?,
        "directoryVersion": directory.version,
        "directorySha256": sha,
        "keyEpoch": head.key_epoch,
        "rotationState": "steady",
        "envelope": serde_json::to_value(&envelope).map_err(KernelError::from)?,
        "envelopeEpochs": [head.key_epoch],
    }))
}

fn browser_device_remove(input: &Value, state: &mut BrowserState) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", CODE_DIRECTORY)?;
    let device_id = req_str(input, "deviceId", CODE_DIRECTORY)?;
    validate_device_id(&device_id, "deviceId", CODE_DIRECTORY)?;
    let codes = parse_codes(input, true)?.expect("required codes");
    let ctx = actor(state)?;
    let (head, head_sha) = verify_views(input)?;
    require_steady(&head)?;
    let (actor_member, _) = require_actor_device(&head, state, &ctx)?;
    require_owner_admin(&actor_member.role)?;
    if device_id == ctx.device_id {
        return Err(err(
            CODE_DIRECTORY,
            "不能移除当前签名设备，请由其他 Owner/Admin 设备执行",
        ));
    }
    let Some((removed_account, removed_role)) = head
        .device_entry(&device_id)
        .map(|(member, _)| (member.account_id.clone(), member.role.clone()))
    else {
        return Err(err("workspace.device-credential", "设备不在工作区目录中"));
    };
    let new_members: Vec<DirectoryMember> = head
        .members
        .iter()
        .map(|member| {
            let mut cloned = member.clone();
            cloned
                .devices
                .retain(|device| device.device_id != device_id);
            cloned
        })
        .collect();
    let pending = begin_rotation(
        state,
        &ctx,
        &workspace_id,
        &head,
        &head_sha,
        new_members,
        "device_revoked",
        codes,
    )?;
    Ok(merge_json(
        pending,
        json!({
            "mode": "device_remove",
            "removedDeviceId": device_id,
            "removedDeviceAccountId": removed_account,
            "removedDeviceRole": removed_role,
            "reason": "device_revoked",
        }),
    ))
}

fn browser_workspace_rotate(input: &Value, state: &mut BrowserState) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", CODE_DIRECTORY)?;
    let codes = parse_codes(input, true)?.expect("required codes");
    let ctx = actor(state)?;
    let (head, head_sha) = verify_views(input)?;
    require_steady(&head)?;
    let (actor_member, _) = require_actor_device(&head, state, &ctx)?;
    require_owner_admin(&actor_member.role)?;
    let pending = begin_rotation(
        state,
        &ctx,
        &workspace_id,
        &head,
        &head_sha,
        head.members.clone(),
        "explicit_rotate",
        codes,
    )?;
    Ok(merge_json(pending, json!({ "mode": "explicit_rotate" })))
}

fn browser_rotate_complete(input: &Value, state: &mut BrowserState) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", CODE_DIRECTORY)?;
    let ctx = actor(state)?;
    let Some(pending) = state.pending_rotations.get(&workspace_id) else {
        return Err(err("workspace.rotation-pending", "没有进行中的轮换流程"));
    };
    let (completion, sha) = build_directory(
        &ctx,
        &workspace_id,
        pending.pending_version + 1,
        Some(pending.pending_sha256.clone()),
        pending.new_epoch,
        "steady",
        None,
        pending.pending_members.clone(),
    )?;
    let version = completion.version;
    let key_epoch = completion.key_epoch;
    let completion_value = serde_json::to_value(&completion).map_err(KernelError::from)?;
    if let Some(pending) = state.pending_rotations.get_mut(&workspace_id) {
        pending.completion = Some(completion);
    }
    Ok(json!({
        "workspaceId": workspace_id,
        "completionDirectory": completion_value,
        "directoryVersion": version,
        "directorySha256": sha,
        "keyEpoch": key_epoch,
        "rotationState": "steady",
    }))
}

fn browser_invite_approve(input: &Value, state: &mut BrowserState) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", CODE_DIRECTORY)?;
    let invitation_id = req_str(input, "invitationId", CODE_DIRECTORY)?;
    let invitation = input
        .get("invitation")
        .ok_or_else(|| err(CODE_DIRECTORY, "missing invitation"))?;
    let invitation_status = invitation
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if invitation_status != "pending" {
        return Err(err("workspace.invite-pending", "邀请不处于 pending 状态"));
    }
    let invitee_account_id = invitation
        .get("inviteeAccountId")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let invite_role = invitation
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let history_scope = invitation
        .get("historyScope")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if !WORKSPACE_ROLES.contains(&invite_role.as_str()) {
        return Err(err(CODE_DIRECTORY, "邀请角色非法"));
    }
    if !matches!(history_scope.as_str(), "from_now" | "full") {
        return Err(err(CODE_DIRECTORY, "邀请 historyScope 不受支持"));
    }
    let bundle_value = input
        .get("bundle")
        .ok_or_else(|| err("workspace.device-credential", "missing bundle"))?;
    let (bundle, safety_code) = parse_bundle(bundle_value)?;
    if bundle.account_id != invitee_account_id {
        return Err(err(
            "workspace.forbidden",
            "设备目录包 accountId 与邀请被邀请人不一致",
        ));
    }
    let approve_code = req_str(input, "approveSafetyCode", "workspace.approval-denied")?;
    validate_confirmation_code(&safety_code, &approve_code, "受邀设备")?;
    let ctx = actor(state)?;
    let (head, head_sha) = verify_views(input)?;
    require_steady(&head)?;
    let (actor_member, _) = require_actor_device(&head, state, &ctx)?;
    require_owner_admin(&actor_member.role)?;
    if head
        .members
        .iter()
        .any(|member| member.account_id == bundle.account_id)
    {
        return Err(err("workspace.forbidden", "该账号已是工作区成员"));
    }
    if head.device_entry(&bundle.device_id).is_some() {
        return Err(err(
            "workspace.device-credential",
            "该设备已存在于工作区目录",
        ));
    }
    let mut new_members = head.members.clone();
    new_members.push(DirectoryMember {
        member_id: bundle.account_id.clone(),
        account_id: bundle.account_id.clone(),
        role: invite_role.clone(),
        status: "active".to_string(),
        devices: vec![DirectoryDevice {
            device_id: bundle.device_id.clone(),
            sig_public_key: bundle.sig_public_key.clone(),
            kex_public_key: bundle.kex_public_key.clone(),
            credential_sha256: bundle.credential_sha256.clone(),
        }],
    });
    if history_scope == "from_now" {
        let codes = parse_codes(input, true)?.expect("required codes");
        let pending = begin_rotation(
            state,
            &ctx,
            &workspace_id,
            &head,
            &head_sha,
            new_members,
            "invite_from_now",
            codes,
        )?;
        return Ok(merge_json(
            pending,
            json!({
                "mode": "from_now",
                "invitationId": invitation_id,
                "inviteeAccountId": bundle.account_id,
                "historyScope": history_scope,
                "role": invite_role,
                "invitationStatus": "pending",
                "safetyCodeVerified": true,
            }),
        ));
    }
    let envelopes = parse_my_envelopes(input, &workspace_id, &ctx)?;
    let epochs = expected_epochs(&head);
    let wks = open_own_epochs(&head, &ctx, &envelopes, &epochs)?;
    let (directory, sha) = build_directory(
        &ctx,
        &workspace_id,
        head.version + 1,
        Some(head_sha),
        head.key_epoch,
        "steady",
        None,
        new_members,
    )?;
    let mut new_envelopes = Vec::with_capacity(epochs.len());
    for epoch in &epochs {
        let wk = wks.get(epoch).expect("epoch key");
        new_envelopes.push(seal_to_device(
            &ctx,
            &workspace_id,
            &bundle.account_id,
            &bundle.device_id,
            &bundle.kex_public_key,
            *epoch,
            wk,
        )?);
    }
    Ok(json!({
        "mode": "full",
        "workspaceId": workspace_id,
        "invitationId": invitation_id,
        "inviteeAccountId": bundle.account_id,
        "historyScope": history_scope,
        "role": invite_role,
        "invitationStatus": "pending",
        "safetyCodeVerified": true,
        "directory": serde_json::to_value(&directory).map_err(KernelError::from)?,
        "directoryVersion": directory.version,
        "directorySha256": sha,
        "keyEpoch": head.key_epoch,
        "envelopes": new_envelopes
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()
            .map_err(KernelError::from)?,
        "envelopeEpochs": epochs,
    }))
}

fn browser_invite_accept(input: &Value, state: &mut BrowserState) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", CODE_DIRECTORY)?;
    let invitation_id = req_str(input, "invitationId", CODE_DIRECTORY)?;
    let role = req_str(input, "role", CODE_DIRECTORY)?;
    let history_scope = req_str(input, "historyScope", CODE_DIRECTORY)?;
    let invited_key_epoch = req_u64(input, "invitedKeyEpoch", CODE_DIRECTORY)?;
    if !WORKSPACE_ROLES.contains(&role.as_str()) {
        return Err(err(CODE_DIRECTORY, "目录成员角色非法"));
    }
    let ctx = actor(state)?;
    let (head, head_sha) = verify_views(input)?;
    let (actor_member, _) = require_actor_device(&head, state, &ctx)?;
    if actor_member.role != role {
        return Err(err(CODE_DIRECTORY, "目录角色与邀请不一致"));
    }
    let envelopes = parse_my_envelopes(input, &workspace_id, &ctx)?;
    let wks = match history_scope.as_str() {
        "from_now" => {
            for envelope in &envelopes {
                if envelope.key_epoch <= invited_key_epoch {
                    return Err(err(
                        "workspace.history-denied",
                        "from_now 新成员不得持有旧 epoch 信封",
                    ));
                }
            }
            let envelope = envelopes
                .iter()
                .find(|envelope| envelope.key_epoch == head.key_epoch)
                .ok_or_else(|| err("workspace.key-unavailable", "缺少当前 epoch 的信封"))?;
            let wk = open_envelope_for_device(envelope, &head, &ctx, head.key_epoch)?;
            let mut map = BTreeMap::new();
            map.insert(head.key_epoch, wk);
            map
        }
        "full" => {
            let epochs = expected_epochs(&head);
            open_own_epochs(&head, &ctx, &envelopes, &epochs)?
        }
        _ => return Err(err(CODE_DIRECTORY, "邀请历史范围不受支持")),
    };
    let mut sample_verified = false;
    let mut sample_object_key: Option<String> = None;
    if let Some(sample) = input.get("sampleObject").filter(|value| !value.is_null()) {
        let object_key = req_str(sample, "objectKey", "workspace.object")?;
        let bytes = decode_base64(sample, "bytesBase64", "workspace.object")?;
        let parsed = parse_workspace_object(&bytes)?;
        let header_epoch = parsed.header.key_epoch;
        let Some(wk) = wks.get(&header_epoch) else {
            return Err(err(
                "workspace.key-epoch",
                "样本对象 epoch 不在可解密钥集合中",
            ));
        };
        let (opened, _plaintext) =
            open_workspace_object(wk, &bytes, &workspace_id, Some(header_epoch))?;
        if opened.object_key != object_key {
            return Err(err("workspace.object", "样本对象 objectKey 不匹配"));
        }
        sample_verified = true;
        sample_object_key = Some(object_key);
    }
    for (epoch, wk) in &wks {
        state.wks.insert((workspace_id.clone(), *epoch), *wk);
    }
    let ready_epochs: Vec<u64> = wks.keys().copied().collect();
    Ok(json!({
        "workspaceId": workspace_id,
        "invitationId": invitation_id,
        "status": "accepted",
        "role": role,
        "historyScope": history_scope,
        "directoryVersion": head.version,
        "directorySha256": head_sha,
        "keyEpoch": head.key_epoch,
        "readyEpochs": ready_epochs,
        "verifiedCommitments": commitments_for(&workspace_id, &wks),
        "sampleVerified": sample_verified,
        "sampleObjectKey": sample_object_key,
    }))
}

fn browser_workspace_recover_claim(
    input: &Value,
    state: &mut BrowserState,
) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", CODE_RECOVERY)?;
    let codes = parse_codes(input, true)?.expect("required codes");
    let ctx = actor(state)?;
    let (head, head_sha) = verify_views(input)?;
    if head.rotation_state != "steady" {
        return Err(err(
            "workspace.rotation-pending",
            "工作区已处于轮换 pending 状态，请改用恢复续跑",
        ));
    }
    let Some(own_member) = head
        .members
        .iter()
        .find(|member| member.account_id == ctx.account_id)
    else {
        return Err(err("workspace.recovery-denied", "当前账号不是工作区成员"));
    };
    require_owner_admin(&own_member.role)?;
    if own_member
        .devices
        .iter()
        .any(|device| device.device_id == ctx.device_id)
    {
        return Err(err("workspace.recovery-conflict", "新设备已在目录中"));
    }
    let package = parse_recovery_package(input, &workspace_id)?;
    let signer_pub = recovery_signer_pub(&package, &head)?;
    let epochs = expected_epochs(&head);
    let retained_wks = unseal_retained(&package, &signer_pub, &codes, &epochs)?;
    let root_public_key = state
        .account_root_public_key
        .clone()
        .ok_or_else(|| err(CODE_ACCOUNT_ROOT, "本地 keystore 不含账号根私钥"))?;
    let mut pending_members = head.members.clone();
    let own = pending_members
        .iter_mut()
        .find(|member| member.account_id == ctx.account_id)
        .expect("member exists");
    own.devices.push(DirectoryDevice {
        device_id: ctx.device_id.clone(),
        sig_public_key: ctx.sig_public_key.clone(),
        kex_public_key: ctx.kex_public_key.clone(),
        credential_sha256: ctx.credential_sha256.clone(),
    });
    let new_recovery_version = package
        .recovery_version
        .checked_add(1)
        .ok_or_else(|| err(CODE_RECOVERY, "恢复包版本溢出"))?;
    let target_epoch = head
        .key_epoch
        .checked_add(1)
        .ok_or_else(|| err("workspace.key-epoch", "keyEpoch 溢出"))?;
    let (pending_dir, pending_sha) = build_directory(
        &ctx,
        &workspace_id,
        head.version + 1,
        Some(head_sha.clone()),
        head.key_epoch,
        "pending",
        Some(RotationInfo {
            target_epoch,
            initiated_by_device_id: ctx.device_id.clone(),
            reason: "recovery".to_string(),
        }),
        pending_members.clone(),
    )?;
    let mut claim = WorkspaceRecoveryClaim {
        format: WORKSPACE_RECOVERY_CLAIM_FORMAT.to_string(),
        schema: SCHEMA_V1,
        claim_id: new_recovery_claim_id(),
        workspace_id: workspace_id.clone(),
        account_id: ctx.account_id.clone(),
        new_device_id: ctx.device_id.clone(),
        root_public_key,
        previous_directory_sha256: head_sha,
        target_directory_version: pending_dir.version,
        key_epoch: head.key_epoch,
        rotation_state: "pending".to_string(),
        rotation_target_epoch: target_epoch,
        recovery_version: new_recovery_version,
        retained_epochs: epochs.clone(),
        issued_at_ms: now_ms().max(1),
        signature: String::new(),
    };
    claim.sign(&ctx.sig_secret_hex)?;
    let claim_id = claim.claim_id.clone();
    let mut envelopes = Vec::with_capacity(retained_wks.len());
    for (epoch, wk) in &retained_wks {
        envelopes.push(seal_to_device(
            &ctx,
            &workspace_id,
            &ctx.account_id,
            &ctx.device_id,
            &ctx.kex_public_key,
            *epoch,
            wk,
        )?);
    }
    let package_new = build_recovery_package_for_epochs(
        &workspace_id,
        new_recovery_version,
        &ctx.device_id,
        &ctx.sig_secret_hex,
        &retained_wks,
        &codes,
    )?;
    let package_sha = sha256_hex(&package_new.canonical_json()?);
    let old_device_ids = own_old_device_ids(&head, &ctx);
    state.pending_recoveries.insert(
        workspace_id.clone(),
        PendingRecovery {
            pending_version: pending_dir.version,
            pending_sha256: pending_sha.clone(),
            key_epoch: head.key_epoch,
            pending_members,
            retained_wks,
            base_recovery_version: new_recovery_version,
            codes,
            old_device_ids: old_device_ids.clone(),
            new_epoch: None,
            new_wk: None,
            completion_version: None,
            completion_sha256: None,
            completion_members: None,
        },
    );
    Ok(json!({
        "workspaceId": workspace_id,
        "claim": serde_json::to_value(&claim).map_err(KernelError::from)?,
        "claimId": claim_id,
        "accountId": ctx.account_id,
        "deviceId": ctx.device_id,
        "directory": serde_json::to_value(&pending_dir).map_err(KernelError::from)?,
        "directoryVersion": pending_dir.version,
        "directorySha256": pending_sha,
        "keyEpoch": head.key_epoch,
        "rotationState": "pending",
        "rotationTargetEpoch": target_epoch,
        "recoveryVersion": new_recovery_version,
        "recoveryPackage": serde_json::to_value(&package_new).map_err(KernelError::from)?,
        "recoveryPackageSha256": package_sha,
        "retainedEpochs": epochs,
        "envelopes": envelopes
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()
            .map_err(KernelError::from)?,
        "envelopesStored": envelopes.len(),
        "oldDeviceIds": old_device_ids,
    }))
}

fn browser_workspace_recover_resume(
    input: &Value,
    state: &mut BrowserState,
) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", CODE_RECOVERY)?;
    let codes = parse_codes(input, true)?.expect("required codes");
    let ctx = actor(state)?;
    let (head, head_sha) = verify_views(input)?;
    if head.rotation_state != "pending" {
        return Err(err(
            "workspace.rotation-pending",
            "工作区不处于轮换 pending 状态",
        ));
    }
    let Some(rotation) = head.rotation.as_ref() else {
        return Err(err(
            "workspace.rotation-pending",
            "pending 目录缺少 rotation",
        ));
    };
    if rotation.reason != "recovery" {
        return Err(err(
            "workspace.recovery-conflict",
            "当前 pending 轮换不是恢复轮换，请按正常轮换流程完成",
        ));
    }
    if rotation.initiated_by_device_id != ctx.device_id || head.signer_device_id != ctx.device_id {
        return Err(err(
            "workspace.recovery-denied",
            "当前设备不是该恢复轮换的发起设备",
        ));
    }
    let (actor_member, _) = require_actor_device(&head, state, &ctx)?;
    require_owner_admin(&actor_member.role)?;
    let package = parse_recovery_package(input, &workspace_id)?;
    let signer_pub = recovery_signer_pub(&package, &head)?;
    if package.updated_by_device_id != ctx.device_id {
        return Err(err(
            CODE_RECOVERY_CLAIM,
            "恢复包 updatedByDeviceId 与当前恢复设备不一致",
        ));
    }
    let epochs = expected_epochs(&head);
    let retained_wks = unseal_retained(&package, &signer_pub, &codes, &epochs)?;
    let old_device_ids = own_old_device_ids(&head, &ctx);
    state.pending_recoveries.insert(
        workspace_id.clone(),
        PendingRecovery {
            pending_version: head.version,
            pending_sha256: head_sha.clone(),
            key_epoch: head.key_epoch,
            pending_members: head.members.clone(),
            retained_wks,
            base_recovery_version: package.recovery_version,
            codes,
            old_device_ids: old_device_ids.clone(),
            new_epoch: None,
            new_wk: None,
            completion_version: None,
            completion_sha256: None,
            completion_members: None,
        },
    );
    Ok(json!({
        "workspaceId": workspace_id,
        "resumed": true,
        "pendingDirectoryVersion": head.version,
        "pendingDirectorySha256": head_sha,
        "keyEpoch": head.key_epoch,
        "baseRecoveryVersion": package.recovery_version,
        "retainedEpochs": epochs,
        "oldDeviceIds": old_device_ids,
    }))
}

fn browser_workspace_recover_complete_prepare(
    input: &Value,
    state: &mut BrowserState,
) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", CODE_RECOVERY)?;
    let ctx = actor(state)?;
    let Some(pending) = state.pending_recoveries.get(&workspace_id) else {
        return Err(err("workspace.state", "恢复流程尚未开始"));
    };
    let new_epoch = pending
        .key_epoch
        .checked_add(1)
        .ok_or_else(|| err("workspace.key-epoch", "keyEpoch 溢出"))?;
    let new_wk = random_bytes::<32>();
    let new_member_entry = pending
        .pending_members
        .iter()
        .find(|member| member.account_id == ctx.account_id)
        .and_then(|member| {
            member
                .devices
                .iter()
                .find(|device| device.device_id == ctx.device_id)
        })
        .cloned()
        .ok_or_else(|| err(CODE_DIRECTORY, "恢复 pending 目录缺少新设备条目"))?;
    let mut completion_members = pending.pending_members.clone();
    {
        let own = completion_members
            .iter_mut()
            .find(|member| member.account_id == ctx.account_id)
            .ok_or_else(|| err(CODE_DIRECTORY, "恢复目录缺少恢复账号成员"))?;
        own.devices = vec![new_member_entry];
    }
    let (completion, completion_sha) = build_directory(
        &ctx,
        &workspace_id,
        pending.pending_version + 1,
        Some(pending.pending_sha256.clone()),
        new_epoch,
        "steady",
        None,
        completion_members.clone(),
    )?;
    let mut envelopes = Vec::new();
    for member in &completion_members {
        if member.status != "active" {
            continue;
        }
        for device in &member.devices {
            envelopes.push(seal_to_device(
                &ctx,
                &workspace_id,
                &member.account_id,
                &device.device_id,
                &device.kex_public_key,
                new_epoch,
                &new_wk,
            )?);
        }
    }
    let completion_version = completion.version;
    let completion_value = serde_json::to_value(&completion).map_err(KernelError::from)?;
    if let Some(pending) = state.pending_recoveries.get_mut(&workspace_id) {
        pending.new_epoch = Some(new_epoch);
        pending.new_wk = Some(new_wk);
        pending.completion_version = Some(completion_version);
        pending.completion_sha256 = Some(completion_sha.clone());
        pending.completion_members = Some(completion_members);
    }
    Ok(json!({
        "workspaceId": workspace_id,
        "completionDirectory": completion_value,
        "directoryVersion": completion_version,
        "directorySha256": completion_sha,
        "newKeyEpoch": new_epoch,
        "envelopes": envelopes
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()
            .map_err(KernelError::from)?,
    }))
}

fn browser_workspace_recover_finish(
    input: &Value,
    state: &mut BrowserState,
) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", CODE_RECOVERY)?;
    let ctx = actor(state)?;
    let Some(pending) = state.pending_recoveries.get(&workspace_id).cloned() else {
        return Err(err("workspace.state", "恢复流程尚未开始"));
    };
    let (Some(new_epoch), Some(new_wk)) = (pending.new_epoch, pending.new_wk) else {
        return Err(err("workspace.state", "恢复轮换尚未生成新 epoch 密钥"));
    };
    let mut all_wks = pending.retained_wks.clone();
    all_wks.insert(new_epoch, new_wk);
    let final_recovery_version = pending
        .base_recovery_version
        .checked_add(1)
        .ok_or_else(|| err(CODE_RECOVERY, "恢复包版本溢出"))?;
    let package = build_recovery_package_for_epochs(
        &workspace_id,
        final_recovery_version,
        &ctx.device_id,
        &ctx.sig_secret_hex,
        &all_wks,
        &pending.codes,
    )?;
    for (epoch, wk) in &all_wks {
        state.wks.insert((workspace_id.clone(), *epoch), *wk);
    }
    state.pending_recoveries.remove(&workspace_id);
    let ready_epochs: Vec<u64> = all_wks.keys().copied().collect();
    Ok(json!({
        "workspaceId": workspace_id,
        "recoveryPackage": serde_json::to_value(&package).map_err(KernelError::from)?,
        "recoveryVersion": final_recovery_version,
        "keyEpoch": new_epoch,
        "readyEpochs": ready_epochs,
        "verifiedCommitments": commitments_for(&workspace_id, &all_wks),
        "oldDeviceIds": pending.old_device_ids,
    }))
}

fn browser_workspace_recover_heal(
    input: &Value,
    state: &mut BrowserState,
) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", CODE_RECOVERY)?;
    let codes = parse_codes(input, true)?.expect("required codes");
    let ctx = actor(state)?;
    let (head, head_sha) = verify_views(input)?;
    if head.rotation_state != "steady" {
        return Err(err(
            "workspace.rotation-pending",
            "工作区已处于轮换 pending 状态",
        ));
    }
    let (actor_member, _) = require_actor_device(&head, state, &ctx)?;
    require_owner_admin(&actor_member.role)?;
    let package = parse_recovery_package(input, &workspace_id)?;
    let signer_pub = recovery_signer_pub(&package, &head)?;
    let epochs = expected_epochs(&head);
    let old_device_ids = own_old_device_ids(&head, &ctx);
    if package.key_epochs != epochs {
        let envelopes = parse_my_envelopes(input, &workspace_id, &ctx)?;
        let wks = open_own_epochs(&head, &ctx, &envelopes, &epochs)?;
        let next_version = package
            .recovery_version
            .checked_add(1)
            .ok_or_else(|| err(CODE_RECOVERY, "恢复包版本溢出"))?;
        let rebuilt = build_recovery_package_for_epochs(
            &workspace_id,
            next_version,
            &ctx.device_id,
            &ctx.sig_secret_hex,
            &wks,
            &codes,
        )?;
        for (epoch, wk) in &wks {
            state.wks.insert((workspace_id.clone(), *epoch), *wk);
        }
        return Ok(json!({
            "workspaceId": workspace_id,
            "needsRepair": true,
            "newRecoveryPackage": serde_json::to_value(&rebuilt).map_err(KernelError::from)?,
            "newRecoveryVersion": next_version,
            "directoryVersion": head.version,
            "directorySha256": head_sha,
            "keyEpoch": head.key_epoch,
            "readyEpochs": epochs,
            "verifiedCommitments": commitments_for(&workspace_id, &wks),
            "oldDeviceIds": old_device_ids,
        }));
    }
    let wks = unseal_retained(&package, &signer_pub, &codes, &epochs)?;
    for (epoch, wk) in &wks {
        state.wks.insert((workspace_id.clone(), *epoch), *wk);
    }
    Ok(json!({
        "workspaceId": workspace_id,
        "needsRepair": false,
        "newRecoveryPackage": Value::Null,
        "recoveryVersion": package.recovery_version,
        "directoryVersion": head.version,
        "directorySha256": head_sha,
        "keyEpoch": head.key_epoch,
        "readyEpochs": epochs,
        "verifiedCommitments": commitments_for(&workspace_id, &wks),
        "oldDeviceIds": old_device_ids,
    }))
}

// ───────────────────────── 工作区导出/导入（S3-D / ADR 0110 §5.8 D10） ─────────────────────────

fn browser_workspace_export(input: &Value, state: &mut BrowserState) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", "workspace.export")?;
    validate_workspace_id(&workspace_id, "workspace.export")?;
    let password = req_str(input, "password", "workspace.export")?;
    if password.is_empty() {
        return Err(err("workspace.export", "导出包口令不能为空"));
    }
    let ctx = actor(state)?;
    let (head, head_sha) = verify_views(input)?;
    if head.workspace_id != workspace_id {
        return Err(err("workspace.directory", "目录 workspaceId 不匹配"));
    }
    if head.rotation_state != "steady" {
        return Err(err("workspace.rotation-pending", "轮换未完成期间禁止导出"));
    }
    let (member, _entry) = require_actor_device(&head, state, &ctx)?;
    require_owner_admin(&member.role)?;
    let envelopes = parse_my_envelopes(input, &workspace_id, &ctx)?;
    let wks = match open_own_epochs(&head, &ctx, &envelopes, &expected_epochs(&head)) {
        Ok(wks) => wks,
        Err(error) => {
            if matches!(
                error.code(),
                Some("workspace.history-denied")
                    | Some("workspace.key-unavailable")
                    | Some("workspace.key-envelope")
            ) {
                return Err(err(
                    "workspace.export-incomplete",
                    "当前设备缺少部分保留 epoch 的工作区密钥，无法完成完整导出",
                ));
            }
            return Err(error);
        }
    };
    let workspace_value = input
        .get("workspace")
        .ok_or_else(|| err("workspace.export", "missing workspace"))?;
    let slug = workspace_value
        .get("slug")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let name = workspace_value
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let items = input
        .get("objects")
        .and_then(Value::as_array)
        .ok_or_else(|| err("workspace.export", "missing objects array"))?;
    let mut entries: Vec<(String, String, Value, Vec<u8>)> = Vec::with_capacity(items.len());
    for item in items {
        let object_key = req_str(item, "objectKey", "workspace.export")?;
        validate_object_key(&object_key)?;
        let object_type = req_str(item, "objectType", "workspace.export")?;
        let metadata = item.get("metadata").cloned().unwrap_or_else(|| json!({}));
        if !metadata.is_object() {
            return Err(err("workspace.export", "对象 metadata 必须是 JSON 对象"));
        }
        let container = decode_base64(item, "containerBase64", "workspace.export")?;
        let parsed = parse_workspace_object(&container)?;
        if parsed.header.workspace_id != workspace_id
            || parsed.header.object_key != object_key
            || parsed.header.object_type != object_type
        {
            return Err(err("workspace.export", "对象容器 header 与列表不一致"));
        }
        let Some(wk) = wks.get(&parsed.header.key_epoch) else {
            return Err(err(
                "workspace.export-incomplete",
                "对象所属 epoch 缺少工作区密钥，无法完成完整导出",
            ));
        };
        let (header, plaintext) =
            open_workspace_object(wk, &container, &workspace_id, Some(parsed.header.key_epoch))?;
        if header.object_key != object_key || header.object_type != object_type {
            return Err(err("workspace.export", "对象容器 header 与列表不一致"));
        }
        entries.push((object_key, object_type, metadata, plaintext));
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(err("workspace.export", "对象列表存在重复 objectKey"));
    }
    let mut objects = Vec::with_capacity(entries.len());
    let mut total_plaintext_bytes: u64 = 0;
    for (object_key, object_type, metadata, plaintext) in entries {
        total_plaintext_bytes = total_plaintext_bytes.saturating_add(plaintext.len() as u64);
        objects.push(WorkspaceExportObject {
            object_key,
            object_type,
            metadata,
            plaintext_sha256: sha256_hex(&plaintext),
            byte_length: plaintext.len() as u64,
            plaintext_base64: BASE64.encode(&plaintext),
        });
    }
    let exported_at_ms = input
        .get("exportedAtMs")
        .and_then(Value::as_u64)
        .filter(|value| *value > 0)
        .unwrap_or_else(|| now_ms().max(1));
    let payload = WorkspaceExportPayload {
        format: WORKSPACE_EXPORT_PAYLOAD_FORMAT.to_string(),
        schema: SCHEMA_V1,
        exported_at_ms,
        workspace: WorkspaceExportWorkspace {
            slug: slug.clone(),
            name: name.clone(),
        },
        source: WorkspaceExportSource {
            workspace_id: workspace_id.clone(),
            directory_version: head.version,
            directory_sha256: head_sha.clone(),
            key_epoch: head.key_epoch,
        },
        objects,
    };
    let sealed = seal_workspace_export(&password, &payload)?;
    let bytes = sealed.canonical_json()?;
    if bytes.len() > MAX_WORKSPACE_EXPORT_FILE_BYTES {
        return Err(err("workspace.export", "导出包超过 256 MiB 单文件上限"));
    }
    let object_count = payload.objects.len();
    Ok(json!({
        "workspaceId": workspace_id,
        "format": WORKSPACE_EXPORT_FORMAT,
        "schema": SCHEMA_V1,
        "exportBase64": BASE64.encode(&bytes),
        "fileBytes": bytes.len(),
        "fileSha256": sha256_hex(&bytes),
        "objectCount": object_count,
        "totalPlaintextBytes": total_plaintext_bytes,
        "exportedAtMs": exported_at_ms,
        "workspace": { "slug": slug, "name": name },
        "source": {
            "workspaceId": workspace_id,
            "directoryVersion": head.version,
            "directorySha256": head_sha,
            "keyEpoch": head.key_epoch,
        },
    }))
}

fn browser_workspace_import_prepare(
    input: &Value,
    state: &mut BrowserState,
) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", "workspace.export")?;
    validate_workspace_id(&workspace_id, "workspace.export")?;
    let slug = req_str(input, "slug", "workspace.export")?
        .trim()
        .to_string();
    let name = req_str(input, "name", "workspace.export")?
        .trim()
        .to_string();
    if slug.is_empty() || name.is_empty() {
        return Err(err("workspace.export", "导入工作区 slug/name 不能为空"));
    }
    let password = req_str(input, "password", "workspace.export")?;
    let export_bytes = decode_base64(input, "exportBase64", "workspace.export")?;
    if export_bytes.len() > MAX_WORKSPACE_EXPORT_FILE_BYTES {
        return Err(err("workspace.export", "导出包超过 256 MiB 单文件上限"));
    }
    let sealed = parse_sealed_workspace_export(&export_bytes)?;
    let payload = unseal_workspace_export(&sealed, &password)?;
    let ctx = actor(state)?;
    let material = build_workspace_init_material(&WorkspaceInitInput {
        workspace_id: &workspace_id,
        account_id: &ctx.account_id,
        device_id: &ctx.device_id,
        sig_secret_hex: &ctx.sig_secret_hex,
        kex_public_key_hex: &ctx.kex_public_key,
        credential_sha256: &ctx.credential_sha256,
    })?;
    let objects: Vec<Value> = payload
        .objects
        .iter()
        .map(|object| {
            json!({
                "objectKey": object.object_key,
                "objectType": object.object_type,
                "metadata": object.metadata,
                "plaintextSha256": object.plaintext_sha256,
                "byteLength": object.byte_length,
            })
        })
        .collect();
    let total_plaintext_bytes: u64 = payload
        .objects
        .iter()
        .map(|object| object.byte_length)
        .sum();
    let object_count = payload.objects.len();
    let source = json!({
        "workspaceId": payload.source.workspace_id,
        "directoryVersion": payload.source.directory_version,
        "directorySha256": payload.source.directory_sha256,
        "keyEpoch": payload.source.key_epoch,
    });
    state.wks.insert((workspace_id.clone(), 1), material.wk);
    state.pending_imports.insert(
        workspace_id.clone(),
        PendingImport {
            payload,
            new_wk: material.wk,
        },
    );
    Ok(json!({
        "workspaceId": workspace_id,
        "slug": slug,
        "name": name,
        "directory": serde_json::to_value(&material.directory).map_err(KernelError::from)?,
        "envelope": serde_json::to_value(&material.envelope).map_err(KernelError::from)?,
        "recoveryPackage": serde_json::to_value(&material.recovery_package).map_err(KernelError::from)?,
        "recoveryCode": material.recovery_codes.recovery_code,
        "keeperCode": material.recovery_codes.keeper_code,
        "keyCommitment": material.key_commitment,
        "directorySha256": material.directory_sha256,
        "directoryVersion": 1,
        "keyEpoch": 1,
        "recoveryVersion": 1,
        "objectCount": object_count,
        "totalPlaintextBytes": total_plaintext_bytes,
        "objects": objects,
        "source": source,
    }))
}

fn browser_workspace_import_seal(
    input: &Value,
    state: &mut BrowserState,
) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", "workspace.export")?;
    let object_key = req_str(input, "objectKey", "workspace.export")?;
    let pending = state
        .pending_imports
        .get(&workspace_id)
        .ok_or_else(|| err("workspace.state", "不存在进行中的工作区导入"))?;
    let object = pending
        .payload
        .objects
        .iter()
        .find(|object| object.object_key == object_key)
        .ok_or_else(|| err("workspace.export", "导入载荷中不存在该对象"))?;
    let plaintext = object.decode_plaintext()?;
    let container = seal_workspace_object(
        &pending.new_wk,
        &workspace_id,
        &object.object_key,
        &object.object_type,
        1,
        1,
        &plaintext,
    )?;
    let digest = container_digest(&container)?;
    Ok(json!({
        "workspaceId": workspace_id,
        "objectKey": object.object_key,
        "objectType": object.object_type,
        "keyEpoch": 1,
        "containerBase64": BASE64.encode(&container),
        "containerDigest": digest,
        "byteSize": container.len(),
        "plaintextSha256": object.plaintext_sha256,
    }))
}

fn browser_workspace_import_clear(
    input: &Value,
    state: &mut BrowserState,
) -> Result<Value, KernelError> {
    let workspace_id = req_str(input, "workspaceId", "workspace.export")?;
    let cleared = match state.pending_imports.remove(&workspace_id) {
        Some(mut pending) => {
            pending.new_wk.fill(0);
            true
        }
        None => false,
    };
    Ok(json!({ "workspaceId": workspace_id, "cleared": cleared }))
}
