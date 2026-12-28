//! 工作区可携带导出/导入 CLI 流程（ADR 0110 §5.8 / D10，`hivepost-workspace-export` schema 1）。
//!
//! - `workspace-export`：Owner/Admin 且为目录内 active 设备、工作区 steady、可解全部保留
//!   epoch 与未删除对象；任一 epoch/对象缺密钥返回 `workspace.export-incomplete`；
//!   单文件上限 256 MiB；导出包口令只从文件/stdin 读取，不进 argv/日志/输出；
//! - `workspace-import`：离线校验 + 解包后创建新工作区（新 workspaceId/WK1/目录/恢复包），
//!   逐对象 `HPWOBJ01` 封装 `PUT`（保留 objectKey/objectType/metadata）；不导入成员/邀请/
//!   历史目录/旧密钥；失败中途停止并报告已写入数，不自动删除已创建的工作区/对象；
//! - stdout 只输出公开摘要（无明文/密钥/口令/恢复码）。

use super::flow::{
    ensure_login_account, fetch_my_envelopes, load_wk_for_epoch, sync_directory, write_json_private,
};
use super::*;
use crate::workspace_vault::{
    build_workspace_init_material, now_ms, open_workspace_object, parse_sealed_workspace_export,
    parse_workspace_object, seal_workspace_export, seal_workspace_object, sha256_hex,
    unseal_workspace_export, validate_object_key, WorkspaceExportObject, WorkspaceExportPayload,
    WorkspaceExportSource, WorkspaceExportWorkspace, WorkspaceInitInput,
    MAX_WORKSPACE_EXPORT_FILE_BYTES, SCHEMA_V1, WORKSPACE_EXPORT_FORMAT,
    WORKSPACE_EXPORT_PAYLOAD_FORMAT,
};
use base64::Engine as _;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

fn require_export_password(rt: &WorkspaceClient) -> Result<String, CliError> {
    rt.export_password
        .clone()
        .filter(|password| !password.is_empty())
        .ok_or_else(|| {
            CliError::usage(
                "缺少导出包口令：请提供 --export-password-file 或 --export-password-stdin",
            )
        })
}

pub(crate) fn cmd_workspace_export(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let workspace_id = args.require("workspace")?.to_string();
    let out = args.require("out")?.to_string();
    let export_password = require_export_password(rt)?;
    let identity = rt.identity()?;
    let (head, head_sha) = sync_directory(rt, &workspace_id)?;
    if head.rotation_state != "steady" {
        return Err(cli_err(
            "workspace.rotation-pending",
            "轮换未完成期间禁止导出",
        ));
    }
    let Some((member, _device)) = head.device_entry(&identity.device_id) else {
        return Err(cli_err(
            "workspace.forbidden",
            "当前设备不在工作区目录中，无法导出",
        ));
    };
    if member.account_id != identity.account_id {
        return Err(cli_err("workspace.forbidden", "当前设备不属于当前账号"));
    }
    if !matches!(member.role.as_str(), "workspace_owner" | "workspace_admin") {
        return Err(cli_err(
            "workspace.forbidden",
            "仅工作区 Owner/Admin 可导出工作区",
        ));
    }
    let envelopes = fetch_my_envelopes(rt, &workspace_id, &identity)?;
    // 全部保留 epoch（1..=head.key_epoch）：任一 epoch 缺密钥 → workspace.export-incomplete。
    let mut wks: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
    for epoch in 1..=head.key_epoch {
        match load_wk_for_epoch(&head, &identity, &envelopes, epoch) {
            Ok(wk) => {
                wks.insert(epoch, wk);
            }
            Err(error)
                if matches!(
                    error.code,
                    "workspace.history-denied"
                        | "workspace.key-unavailable"
                        | "workspace.key-envelope"
                ) =>
            {
                return Err(cli_err(
                    "workspace.export-incomplete",
                    "当前设备缺少部分保留 epoch 的工作区密钥，无法完成完整导出",
                ));
            }
            Err(error) => return Err(error),
        }
    }
    let detail = rt.session_json("GET", &format!("/api/workspaces/{workspace_id}"), None)?;
    let slug = detail["workspace"]["slug"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| cli_err("workspace.export", "工作区详情缺少 slug"))?
        .to_string();
    let name = detail["workspace"]["name"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| cli_err("workspace.export", "工作区详情缺少名称"))?
        .to_string();
    // purpose=export 同时触发服务端记录 workspace.exported 尽力而为活动标记
    //（仅计数/字节/摘要；只表示此刻获取了导出清单，不代表导出包已生成/离开实例，非取证级）。
    let list = rt.session_json(
        "GET",
        &format!("/api/workspaces/{workspace_id}/objects?purpose=export"),
        None,
    )?;
    let listed = list["objects"]
        .as_array()
        .ok_or_else(|| cli_err("workspace.export", "对象列表响应缺少 objects"))?;
    let mut entries: Vec<(String, String, Value)> = Vec::with_capacity(listed.len());
    for item in listed {
        let object_key = item["objectKey"]
            .as_str()
            .ok_or_else(|| cli_err("workspace.export", "对象列表项缺少 objectKey"))?
            .to_string();
        validate_object_key(&object_key).map_err(CliError::from_kernel)?;
        let object_type = item["objectType"]
            .as_str()
            .ok_or_else(|| cli_err("workspace.export", "对象列表项缺少 objectType"))?
            .to_string();
        let metadata = item.get("metadata").cloned().unwrap_or_else(|| json!({}));
        if !metadata.is_object() {
            return Err(cli_err("workspace.export", "对象 metadata 不是 JSON 对象"));
        }
        entries.push((object_key, object_type, metadata));
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(cli_err("workspace.export", "对象列表存在重复 objectKey"));
    }
    let mut objects = Vec::with_capacity(entries.len());
    let mut total_plaintext_bytes: u64 = 0;
    for (object_key, listed_type, metadata) in entries {
        let container = rt.signed_request_bytes(
            "GET",
            &format!("/api/workspaces/{workspace_id}/objects/{object_key}"),
            &[],
            &workspace_id,
            &[],
        )?;
        let parsed = parse_workspace_object(&container).map_err(CliError::from_kernel)?;
        if parsed.header.workspace_id != workspace_id
            || parsed.header.object_key != object_key
            || parsed.header.object_type != listed_type
        {
            return Err(cli_err("workspace.export", "对象容器 header 与列表不一致"));
        }
        let Some(wk) = wks.get(&parsed.header.key_epoch) else {
            return Err(cli_err(
                "workspace.export-incomplete",
                "对象所属 epoch 缺少工作区密钥，无法完成完整导出",
            ));
        };
        let (header, plaintext) =
            open_workspace_object(wk, &container, &workspace_id, Some(parsed.header.key_epoch))
                .map_err(CliError::from_kernel)?;
        if header.object_key != object_key || header.object_type != listed_type {
            return Err(cli_err("workspace.export", "对象容器 header 与列表不一致"));
        }
        total_plaintext_bytes = total_plaintext_bytes.saturating_add(plaintext.len() as u64);
        objects.push(WorkspaceExportObject {
            object_key,
            object_type: listed_type,
            metadata,
            plaintext_sha256: sha256_hex(&plaintext),
            byte_length: plaintext.len() as u64,
            plaintext_base64: base64::engine::general_purpose::STANDARD.encode(&plaintext),
        });
    }
    let exported_at_ms = now_ms().max(1);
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
    let sealed =
        seal_workspace_export(&export_password, &payload).map_err(CliError::from_kernel)?;
    let bytes = sealed.canonical_json().map_err(CliError::from_kernel)?;
    if bytes.len() > MAX_WORKSPACE_EXPORT_FILE_BYTES {
        return Err(cli_err("workspace.export", "导出包超过 256 MiB 单文件上限"));
    }
    write_private_file(Path::new(&out), &bytes, true).map_err(CliError::from_kernel)?;
    let object_count = payload.objects.len();
    Ok(json!({
        "format": WORKSPACE_EXPORT_FORMAT,
        "schema": SCHEMA_V1,
        "workspaceId": workspace_id,
        "out": out,
        "objectCount": object_count,
        "totalPlaintextBytes": total_plaintext_bytes,
        "fileBytes": bytes.len(),
        "fileSha256": sha256_hex(&bytes),
        "exportedAtMs": exported_at_ms,
        "workspace": { "slug": slug, "name": name },
        "source": {
            "workspaceId": workspace_id,
            "directoryVersion": head.version,
            "directorySha256": head_sha,
            "keyEpoch": head.key_epoch,
        },
        "note": "导出包已用导出包口令加密（Argon2id + AES-256-GCM）；不含 WK/私钥/恢复码/套件/成员/邀请。",
    }))
}

pub(crate) fn cmd_workspace_import(
    rt: &mut WorkspaceClient,
    args: &ParsedArgs,
) -> Result<Value, CliError> {
    let input = args.require("in")?.to_string();
    let slug = args.require("slug")?.trim().to_string();
    let name = args.require("name")?.trim().to_string();
    let recovery_out = args.require("recovery-out")?.to_string();
    let export_password = require_export_password(rt)?;
    if slug.is_empty() || name.is_empty() {
        return Err(CliError::usage("--slug 与 --name 不能为空"));
    }
    let metadata = fs::metadata(&input).map_err(|_| cli_err(CODE_IO, "读取导出包失败"))?;
    if metadata.len() as usize > MAX_WORKSPACE_EXPORT_FILE_BYTES {
        return Err(cli_err("workspace.export", "导出包超过 256 MiB 单文件上限"));
    }
    let bytes = fs::read(&input).map_err(|_| cli_err(CODE_IO, "读取导出包失败"))?;
    let sealed = parse_sealed_workspace_export(&bytes).map_err(CliError::from_kernel)?;
    let payload =
        unseal_workspace_export(&sealed, &export_password).map_err(CliError::from_kernel)?;
    let identity = rt.identity()?;
    let (account_id, credential_sha) = {
        let state = rt.require_state()?;
        let meta = state
            .device_meta(&identity.device_id)
            .cloned()
            .ok_or_else(|| cli_err(CODE_STATE, "本地设备元数据缺失"))?;
        let sha = meta
            .credential_sha256
            .ok_or_else(|| cli_err(CODE_STATE, "本地设备尚未完成凭证导入/登记"))?;
        (state.account_id.clone(), sha)
    };
    ensure_login_account(rt, &account_id)?;
    let record = rt.signed_json(
        "POST",
        "/api/workspaces",
        Some(&json!({ "slug": slug, "name": name })),
        "",
        &[],
    )?;
    let workspace_id = record["id"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| cli_err("workspace.directory", "创建响应缺少工作区 id"))?
        .to_string();
    let material = build_workspace_init_material(&WorkspaceInitInput {
        workspace_id: &workspace_id,
        account_id: &account_id,
        device_id: &identity.device_id,
        sig_secret_hex: &identity.sig_secret_hex(),
        kex_public_key_hex: &identity.kex_public_key(),
        credential_sha256: &credential_sha,
    })
    .map_err(CliError::from_kernel)?;
    let codes_file = RecoveryCodesFile {
        format: RECOVERY_CODES_FILE_FORMAT.to_string(),
        schema: CLIENT_SCHEMA,
        workspace_id: workspace_id.clone(),
        recovery_version: 1,
        recovery_code: material.recovery_codes.recovery_code.clone(),
        keeper_code: material.recovery_codes.keeper_code.clone(),
    };
    write_json_private(Path::new(&recovery_out), &codes_file)?;
    let init = rt.signed_json(
        "POST",
        &format!("/api/workspaces/{workspace_id}/initialize"),
        Some(&json!({
            "directory": material.directory,
            "envelope": material.envelope,
            "recoveryPackage": material.recovery_package,
        })),
        &workspace_id,
        &[],
    );
    let init = match init {
        Ok(value) => value,
        Err(error) => {
            let _ = fs::remove_file(&recovery_out);
            return Err(error);
        }
    };
    let directory_sha = material.directory_sha256;
    let commitment = material.key_commitment;
    let wk = material.wk;
    {
        let state = rt.require_state()?;
        state.set_head(&workspace_id, 1, &directory_sha);
        let entry = state.workspace(&workspace_id);
        entry.role = Some("workspace_owner".to_string());
        entry
            .verified_commitments
            .insert("1".to_string(), commitment.clone());
        entry.ready_epochs = vec![1];
        entry.latest_recovery_version = Some(1);
    }
    rt.save_state()?;

    // 导入前配额预检（对象数/明文字节上限；不满足时不写入任何对象）。
    let quota = rt.session_json(
        "GET",
        &format!("/api/workspaces/{workspace_id}/quota"),
        None,
    )?;
    let max_objects = quota["limits"]["maxObjects"].as_i64().unwrap_or(i64::MAX);
    let max_bytes = quota["limits"]["maxBytes"].as_i64().unwrap_or(i64::MAX);
    let total_plaintext_bytes: u64 = payload
        .objects
        .iter()
        .map(|object| object.byte_length)
        .sum();
    if payload.objects.len() as i64 > max_objects || total_plaintext_bytes as i64 > max_bytes {
        return Err(cli_err(
            "workspace.quota",
            format!(
                "导出包对象数量/容量超过目标工作区配额上限（对象 {}/{}，明文字节 {}/{}）；已创建工作区 {workspace_id} 未写入对象，请显式删除清理",
                payload.objects.len(),
                max_objects,
                total_plaintext_bytes,
                max_bytes
            ),
        ));
    }

    let mut written = 0usize;
    let mut written_bytes: u64 = 0;
    for object in &payload.objects {
        let plaintext = object.decode_plaintext().map_err(CliError::from_kernel)?;
        let container = seal_workspace_object(
            &wk,
            &workspace_id,
            &object.object_key,
            &object.object_type,
            1,
            1,
            &plaintext,
        )
        .map_err(CliError::from_kernel)?;
        let metadata_bytes = serde_json::to_vec(&object.metadata)
            .map_err(|_| cli_err(CODE_IO, "metadata 编码失败"))?;
        let metadata_header = base64::engine::general_purpose::STANDARD.encode(&metadata_bytes);
        let extra: Vec<(&str, &str)> =
            vec![("X-Hivepost-Object-Metadata-B64", metadata_header.as_str())];
        let path = format!(
            "/api/workspaces/{workspace_id}/objects/{}",
            object.object_key
        );
        match rt.signed_request_bytes("PUT", &path, &container, &workspace_id, &extra) {
            Ok(_) => {
                written += 1;
                written_bytes = written_bytes.saturating_add(plaintext.len() as u64);
            }
            Err(error) => {
                return Err(cli_err(
                    error.code,
                    format!(
                        "导入中断：已写入 {written}/{} 个对象后失败（{}：{}）；已创建工作区 {workspace_id} 与已写入对象未自动删除，请显式删除清理",
                        payload.objects.len(),
                        error.code,
                        error.message
                    ),
                ));
            }
        }
    }
    // purpose=import 触发服务端记录 workspace.imported 活动标记（导入收尾时对目标工作区
    // 清单的确认；仅计数/字节/摘要，可重试重复产生，非取证级）。
    let _ = rt.session_json(
        "GET",
        &format!("/api/workspaces/{workspace_id}/objects?purpose=import"),
        None,
    )?;
    Ok(json!({
        "workspaceId": workspace_id,
        "slug": record["slug"],
        "name": record["name"],
        "vaultMode": record["vaultMode"],
        "importedObjects": written,
        "totalPlaintextBytes": written_bytes,
        "directoryVersion": init["directoryVersion"],
        "keyEpoch": init["keyEpoch"],
        "keyCommitment": commitment,
        "recoveryVersion": init["recoveryVersion"],
        "recoveryCodesFile": recovery_out,
        "source": {
            "workspaceId": payload.source.workspace_id,
            "directoryVersion": payload.source.directory_version,
            "keyEpoch": payload.source.key_epoch,
        },
        "note": "已导入到新工作区（新 WK/目录/恢复包）；未导入成员/邀请/历史目录/旧密钥；恢复码仅写入该 0600 文件，请离线保管。",
    }))
}
