//! `hivepost-workspace` 参数解析与 `run_cli` 薄入口（S1 切片 3）。
//!
//! 口令/恢复码只从文件或 stdin 读取；stdout 只输出摘要/公开字段，
//! 不打印明文正文、WK、私钥、口令、恢复码/保管人码或请求体。

use super::flow::*;
use super::state::read_text_secret_file;
use super::*;
use std::io::Read as _;

pub const HELP_TEXT: &str = "\
hivepost-workspace <命令> [选项]

全局选项：
  --server <http(s)://host[:port]>      平台服务器地址
  --state-dir <目录>                     本地状态目录（默认 .hivepost-workspace）
  --username <账号>                      平台登录账号
  --password-file <文件>                 平台登录口令文件（或 --password-stdin）
  --keystore-password-file <文件>        本地 keystore 口令文件（或 --keystore-password-stdin）
  --kit-password-file <文件>             恢复套件口令文件（仅 account-recovery-export/account-recover；或 --kit-password-stdin）
  --export-password-file <文件>          导出包口令文件（仅 workspace-export/workspace-import；或 --export-password-stdin；不写日志/输出）
  --device <dv_...>                      多设备时选择当前设备
  --json                                 输出机器可读 JSON（stdout）
  --help                                 显示本帮助

命令（账号/设备）：
  init --label <名称>                    生成账号根+首设备，写 keystore/状态并登记设备
  device-add-request --out <req.json>    新设备生成密钥并发起凭证请求（等待可信设备签发）
  device-approve --in <req.json> --out <approval.json>
                                         持有账号根的设备签发设备凭证（离线）
  device-import --in <approval.json>     新设备校验并登记设备凭证
  device-bundle --out <bundle.json>      导出设备目录包（含指纹/安全码/二维码载荷）
  device-list                            列出本账号设备
  device-revoke --device <dv_...>        全局不可逆撤销设备并清理本地密钥
  account-recovery-export --out <kit.json>
                                         导出账号根恢复套件（独立套件口令密封，0600，拒绝覆盖）
  account-recover --kit <kit.json> [--label <名称>]
                                         R2.1：用账号根恢复套件登记新设备并写本地 keystore/状态

命令（工作区）：
  workspace-create --slug <slug> --name <名称> --recovery-out <codes.json> [--workspace-id ws_..]
  workspace-init --workspace <ws> --recovery-out <codes.json>
                                          初始化既有未初始化 workspace_e2ee 空壳（默认工作区 onboarding）
  workspace-list | workspace-show --workspace <ws_...>
  workspace-rotate --workspace <ws> --recovery-file <codes.json>
  workspace-delete --workspace <ws> --confirm-name <工作区名> [--retention-days N]
  directory-show --workspace <ws> [--version N] [--out <dir.json>]
  member-set-role --workspace <ws> --member <accountId> --role <role>
                                          Owner/Admin：修改既有成员角色（steady 目录，不轮换密钥）
  member-remove --workspace <ws> --member <accountId> --recovery-file <codes.json>
  device-add-to-workspace --workspace <ws> --bundle <bundle.json> --approve-safety-code <安全码> [--rotate-from-now --recovery-file <codes.json>]
                                          将已有成员的已批准新设备加入工作区目录；默认仅当前 epoch 信封、不要求恢复码且不授予历史 epoch；
                                          --rotate-from-now 必须提供恢复码并更新恢复包版本
  device-remove-from-workspace --workspace <ws> --device <dv_...> --recovery-file <codes.json>
                                          从目录移除设备并强制轮换（新 WK/新恢复包版本），需恢复码

命令（邀请）：
  invite-create --workspace <ws> --invitee <accountId> --role <role> [--history-scope from_now|full]
  invite-list | invite-list-workspace --workspace <ws>
  invite-revoke --workspace <ws> --invitation <id>
  invite-approve --workspace <ws> --invitation <id> --bundle <bundle.json> --approve-safety-code <安全码> --recovery-file <codes.json>
  invite-accept --workspace <ws> --invitation <id>

命令（对象/恢复）：
  object-put --workspace <ws> --key <objectKey> --in <明文文件> [--type <type>] [--metadata <json>]
  object-get --workspace <ws> --key <objectKey> --out <明文输出文件>
  object-list --workspace <ws>
  recovery-fetch --workspace <ws> --out <package.json> [--directory-out <dir.json>]
  recovery-unseal --workspace <ws> [--package-file <P> --directory-file <D>] --codes-file <codes.json> [--sample-object <key>]
  workspace-recover --workspace <ws> --codes-file <codes.json> [--recovery-code-file <file> --keeper-code-file <file>] [--sample-object <key>]
                                         R2.3–R2.4 全流程：恢复模式读取/解封/恢复准入/强制轮换/撤销旧设备

命令（工作区导出/导入，hivepost-workspace-export schema 1）：
  workspace-export --workspace <ws> --out <导出包.json> --export-password-file <文件> [--export-password-stdin]
                                          Owner/Admin 完整导出（全部保留 epoch 与未删除对象；缺密钥失败；≤256 MiB）
  workspace-import --in <导出包.json> --slug <slug> --name <名称> --recovery-out <codes.json> --export-password-file <文件> [--export-password-stdin]
                                          离线校验并导入为新工作区（新 WK/目录/恢复包；不导入成员/邀请/旧密钥）
";

#[derive(Debug, Clone, Default)]
pub struct ParsedArgs {
    pub command: String,
    values: BTreeMap<String, String>,
    flags: BTreeSet<String>,
}

impl ParsedArgs {
    /// 桌面 NAPI 门面复用同一命令流程时构造最小参数集（不经 argv）。
    pub(crate) fn command_only(command: &str) -> Self {
        Self {
            command: command.to_string(),
            values: BTreeMap::new(),
            flags: BTreeSet::new(),
        }
    }

    pub(crate) fn with_value(mut self, name: &str, value: impl Into<String>) -> Self {
        self.values.insert(name.to_string(), value.into());
        self
    }

    pub(crate) fn with_flag(mut self, name: &str) -> Self {
        self.flags.insert(name.to_string());
        self
    }

    pub(crate) fn value(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(|value| value.as_str())
    }

    pub(crate) fn require(&self, name: &str) -> Result<&str, CliError> {
        self.value(name)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| CliError::usage(format!("缺少必填参数 --{name}")))
    }

    pub(crate) fn has_flag(&self, name: &str) -> bool {
        self.flags.contains(name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

const GLOBAL_VALUES: [&str; 6] = [
    "server",
    "state-dir",
    "username",
    "password-file",
    "keystore-password-file",
    "device",
];

struct CommandSpec {
    values: &'static [&'static str],
}

fn command_spec(command: &str) -> Option<CommandSpec> {
    let spec = match command {
        "init" => CommandSpec { values: &["label"] },
        "device-add-request" => CommandSpec {
            values: &["label", "out"],
        },
        "device-approve" => CommandSpec {
            values: &["in", "out"],
        },
        "device-import" => CommandSpec { values: &["in"] },
        "device-bundle" => CommandSpec { values: &["out"] },
        "device-list" => CommandSpec { values: &[] },
        "device-revoke" => CommandSpec {
            values: &["device"],
        },
        "account-recovery-export" => CommandSpec {
            values: &["out", "kit-password-file"],
        },
        "account-recover" => CommandSpec {
            values: &["kit", "label", "kit-password-file"],
        },
        "workspace-create" => CommandSpec {
            values: &["slug", "name", "workspace-id", "recovery-out"],
        },
        "workspace-init" => CommandSpec {
            values: &["workspace", "recovery-out"],
        },
        "workspace-list" => CommandSpec { values: &[] },
        "workspace-show" => CommandSpec {
            values: &["workspace"],
        },
        "workspace-rotate" => CommandSpec {
            values: &["workspace", "recovery-file"],
        },
        "workspace-delete" => CommandSpec {
            values: &["workspace", "confirm-name", "retention-days"],
        },
        "directory-show" => CommandSpec {
            values: &["workspace", "version", "out"],
        },
        "member-remove" => CommandSpec {
            values: &["workspace", "member", "recovery-file"],
        },
        "device-add-to-workspace" => CommandSpec {
            values: &[
                "workspace",
                "bundle",
                "approve-safety-code",
                "recovery-file",
            ],
        },
        "device-remove-from-workspace" => CommandSpec {
            values: &["workspace", "device", "recovery-file"],
        },
        "member-set-role" => CommandSpec {
            values: &["workspace", "member", "role"],
        },
        "invite-create" => CommandSpec {
            values: &[
                "workspace",
                "invitee",
                "role",
                "history-scope",
                "expires-in-secs",
            ],
        },
        "invite-list" => CommandSpec { values: &[] },
        "invite-list-workspace" => CommandSpec {
            values: &["workspace"],
        },
        "invite-revoke" => CommandSpec {
            values: &["workspace", "invitation"],
        },
        "invite-approve" => CommandSpec {
            values: &[
                "workspace",
                "invitation",
                "bundle",
                "approve-safety-code",
                "recovery-file",
            ],
        },
        "invite-accept" => CommandSpec {
            values: &["workspace", "invitation"],
        },
        "object-put" => CommandSpec {
            values: &["workspace", "key", "in", "type", "metadata"],
        },
        "object-get" => CommandSpec {
            values: &["workspace", "key", "out"],
        },
        "object-list" => CommandSpec {
            values: &["workspace"],
        },
        "recovery-fetch" => CommandSpec {
            values: &["workspace", "out", "directory-out"],
        },
        "recovery-unseal" => CommandSpec {
            values: &[
                "workspace",
                "package-file",
                "directory-file",
                "codes-file",
                "recovery-code-file",
                "keeper-code-file",
                "sample-object",
            ],
        },
        "workspace-recover" => CommandSpec {
            values: &[
                "workspace",
                "codes-file",
                "recovery-code-file",
                "keeper-code-file",
                "sample-object",
            ],
        },
        "workspace-export" => CommandSpec {
            values: &["workspace", "out", "export-password-file"],
        },
        "workspace-import" => CommandSpec {
            values: &[
                "workspace",
                "in",
                "slug",
                "name",
                "recovery-out",
                "export-password-file",
            ],
        },
        _ => return None,
    };
    Some(spec)
}

fn parse_args(args: &[String]) -> Result<ParsedArgs, CliError> {
    let command = args[0].clone();
    let Some(spec) = command_spec(&command) else {
        return Err(CliError::usage(format!(
            "未知命令：{command}（使用 --help 查看用法）"
        )));
    };
    let mut parsed = ParsedArgs {
        command,
        values: BTreeMap::new(),
        flags: BTreeSet::new(),
    };
    let mut index = 1;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--json"
            || arg == "--rotate-from-now"
            || arg == "--password-stdin"
            || arg == "--keystore-password-stdin"
            || arg == "--kit-password-stdin"
            || arg == "--export-password-stdin"
            || arg == "--help"
        {
            if arg == "--kit-password-stdin"
                && !matches!(
                    parsed.command.as_str(),
                    "account-recovery-export" | "account-recover"
                )
            {
                return Err(CliError::usage(
                    "--kit-password-stdin 仅适用于 account-recovery-export / account-recover",
                ));
            }
            if arg == "--export-password-stdin"
                && !matches!(
                    parsed.command.as_str(),
                    "workspace-export" | "workspace-import"
                )
            {
                return Err(CliError::usage(
                    "--export-password-stdin 仅适用于 workspace-export / workspace-import",
                ));
            }
            parsed
                .flags
                .insert(arg.trim_start_matches("--").to_string());
            index += 1;
            continue;
        }
        let Some(body) = arg.strip_prefix("--") else {
            return Err(CliError::usage(format!("不支持的参数：{arg}")));
        };
        let (name, inline_value) = match body.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (body, None),
        };
        let allowed = GLOBAL_VALUES.contains(&name) || spec.values.contains(&name);
        if !allowed {
            return Err(CliError::usage(format!("未知参数 --{name}")));
        }
        let value = match inline_value {
            Some(value) => value,
            None => {
                index += 1;
                args.get(index)
                    .cloned()
                    .ok_or_else(|| CliError::usage(format!("参数 --{name} 缺少取值")))?
            }
        };
        parsed.values.insert(name.to_string(), value);
        index += 1;
    }
    Ok(parsed)
}

fn read_stdin_secret() -> Result<String, CliError> {
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .map_err(|_| cli_err(CODE_CLI, "读取 stdin 失败"))?;
    let trimmed = text.trim_matches(|ch| ch == '\r' || ch == '\n');
    if trimmed.trim().is_empty() {
        return Err(CliError::usage("stdin 未提供口令"));
    }
    Ok(trimmed.to_string())
}

fn build_runtime(parsed: &ParsedArgs) -> Result<WorkspaceClient, CliError> {
    let state_dir = parsed
        .value("state-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(".hivepost-workspace"));
    let selected_device = if matches!(
        parsed.command.as_str(),
        "device-revoke" | "device-remove-from-workspace"
    ) {
        None
    } else {
        parsed.value("device").map(str::to_string)
    };
    let mut runtime = WorkspaceClient::new(
        parsed.value("server").map(str::to_string),
        state_dir,
        selected_device,
    );
    runtime.username = parsed.value("username").map(str::to_string);
    if let Some(path) = parsed.value("password-file") {
        runtime.login_password = Some(read_text_secret_file(path, "登录口令")?);
    }
    if let Some(path) = parsed.value("keystore-password-file") {
        runtime.keystore_password = Some(read_text_secret_file(path, "keystore 口令")?);
    }
    if let Some(path) = parsed.value("kit-password-file") {
        runtime.kit_password = Some(read_text_secret_file(path, "恢复套件口令")?);
    }
    if parsed.value("kit-password-file").is_some() && parsed.has_flag("kit-password-stdin") {
        return Err(CliError::usage(
            "--kit-password-file 与 --kit-password-stdin 不能同时使用",
        ));
    }
    if parsed.value("export-password-file").is_some() && parsed.has_flag("export-password-stdin") {
        return Err(CliError::usage(
            "--export-password-file 与 --export-password-stdin 不能同时使用",
        ));
    }
    if let Some(path) = parsed.value("export-password-file") {
        runtime.export_password = Some(read_text_secret_file(path, "导出包口令")?);
    }
    let stdin_flags = [
        parsed.has_flag("password-stdin"),
        parsed.has_flag("keystore-password-stdin"),
        parsed.has_flag("kit-password-stdin"),
        parsed.has_flag("export-password-stdin"),
    ]
    .into_iter()
    .filter(|flag| *flag)
    .count();
    if stdin_flags > 1 {
        return Err(CliError::usage(
            "--password-stdin、--keystore-password-stdin、--kit-password-stdin 与 --export-password-stdin 不能同时使用",
        ));
    }
    if parsed.has_flag("password-stdin") {
        runtime.login_password = Some(read_stdin_secret()?);
    }
    if parsed.has_flag("keystore-password-stdin") {
        runtime.keystore_password = Some(read_stdin_secret()?);
    }
    if parsed.has_flag("kit-password-stdin") {
        runtime.kit_password = Some(read_stdin_secret()?);
    }
    if parsed.has_flag("export-password-stdin") {
        runtime.export_password = Some(read_stdin_secret()?);
    }
    Ok(runtime)
}

pub(crate) fn dispatch(rt: &mut WorkspaceClient, parsed: &ParsedArgs) -> Result<Value, CliError> {
    match parsed.command.as_str() {
        "init" => cmd_init(rt, parsed),
        "device-add-request" => cmd_device_add_request(rt, parsed),
        "device-approve" => cmd_device_approve(rt, parsed),
        "device-import" => cmd_device_import(rt, parsed),
        "device-bundle" => cmd_device_bundle(rt, parsed),
        "device-list" => cmd_device_list(rt, parsed),
        "device-revoke" => cmd_device_revoke(rt, parsed),
        "account-recovery-export" => cmd_account_recovery_export(rt, parsed),
        "account-recover" => cmd_account_recover(rt, parsed),
        "workspace-create" => cmd_workspace_create(rt, parsed),
        "workspace-init" => cmd_workspace_init(rt, parsed),
        "workspace-list" => cmd_workspace_list(rt, parsed),
        "workspace-show" => cmd_workspace_show(rt, parsed),
        "workspace-rotate" => cmd_workspace_rotate(rt, parsed),
        "workspace-delete" => cmd_workspace_delete(rt, parsed),
        "directory-show" => cmd_directory_show(rt, parsed),
        "device-add-to-workspace" => cmd_device_add_to_workspace(rt, parsed),
        "device-remove-from-workspace" => cmd_device_remove_from_workspace(rt, parsed),
        "member-set-role" => cmd_member_set_role(rt, parsed),
        "member-remove" => cmd_member_remove(rt, parsed),
        "invite-create" => cmd_invite_create(rt, parsed),
        "invite-list" => cmd_invite_list(rt, parsed),
        "invite-list-workspace" => cmd_invite_list_workspace(rt, parsed),
        "invite-revoke" => cmd_invite_revoke(rt, parsed),
        "invite-approve" => cmd_invite_approve(rt, parsed),
        "invite-accept" => cmd_invite_accept(rt, parsed),
        "object-put" => cmd_object_put(rt, parsed),
        "object-get" => cmd_object_get(rt, parsed),
        "object-list" => cmd_object_list(rt, parsed),
        "recovery-fetch" => cmd_recovery_fetch(rt, parsed),
        "recovery-unseal" => cmd_recovery_unseal(rt, parsed),
        "workspace-recover" => cmd_workspace_recover(rt, parsed),
        "workspace-export" => super::export::cmd_workspace_export(rt, parsed),
        "workspace-import" => super::export::cmd_workspace_import(rt, parsed),
        other => Err(CliError::usage(format!("未知命令：{other}"))),
    }
}

fn render_ok(value: Value, json_mode: bool) -> CliOutput {
    if json_mode {
        let mut object = match value {
            Value::Object(map) => map,
            other => {
                let mut map = serde_json::Map::new();
                map.insert("result".to_string(), other);
                map
            }
        };
        object.insert("ok".to_string(), Value::Bool(true));
        let text = serde_json::to_string(&Value::Object(object))
            .unwrap_or_else(|_| "{\"ok\":true}".to_string());
        return CliOutput {
            exit_code: 0,
            stdout: format!("{text}\n"),
            stderr: String::new(),
        };
    }
    let mut lines = Vec::new();
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                let rendered = match &item {
                    Value::String(text) => text.clone(),
                    Value::Null => "null".to_string(),
                    other => serde_json::to_string(other).unwrap_or_default(),
                };
                lines.push(format!("{key}: {rendered}"));
            }
        }
        other => lines.push(serde_json::to_string(&other).unwrap_or_default()),
    }
    let mut stdout = lines.join("\n");
    stdout.push('\n');
    CliOutput {
        exit_code: 0,
        stdout,
        stderr: String::new(),
    }
}

fn render_err(error: &CliError, json_mode: bool) -> CliOutput {
    let exit_code = if error.usage { 2 } else { 1 };
    let stdout = if json_mode {
        let value = json!({ "ok": false, "code": error.code, "error": error.message });
        format!("{}\n", serde_json::to_string(&value).unwrap_or_default())
    } else {
        String::new()
    };
    CliOutput {
        exit_code,
        stdout,
        stderr: format!("error[{}]: {}\n", error.code, error.message),
    }
}

pub fn run_cli(args: &[String]) -> CliOutput {
    let json_mode = args.iter().any(|arg| arg == "--json");
    if args.is_empty() {
        return CliOutput {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!("{HELP_TEXT}\nerror[workspace.cli]: command required\n"),
        };
    }
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return CliOutput {
            exit_code: 0,
            stdout: HELP_TEXT.to_string(),
            stderr: String::new(),
        };
    }
    let result = (|| -> Result<Value, CliError> {
        let parsed = parse_args(args)?;
        let mut runtime = build_runtime(&parsed)?;
        dispatch(&mut runtime, &parsed)
    })();
    match result {
        Ok(value) => render_ok(value, json_mode),
        Err(error) => render_err(&error, json_mode),
    }
}
