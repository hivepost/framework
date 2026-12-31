use crate::error::KernelError;
use rquickjs::{Context, Function, Object, Runtime};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

pub const JS_MEMORY_LIMIT_BYTES: usize = 16 * 1024 * 1024;
pub const JS_STACK_LIMIT_BYTES: usize = 512 * 1024;
pub const JS_TIMEOUT_MS: u64 = 800;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct HostOpCall {
    pub op: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
    /// 动作提议的待执行载荷正文（ADR 0056）：只在本次运行内存中交给宿主，
    /// 由宿主暂存数据目录 action-payloads/，不进事实/日志/响应/app.ran。
    #[serde(default)]
    pub payload: Option<String>,
}

#[derive(Debug, Clone)]
pub struct JsRunOutput {
    pub output_json: String,
    pub host_logs: Vec<String>,
    pub host_calls: Vec<HostOpCall>,
}

/// 同步上下文读取回调（ADR 0052）：输入 `(recordId, purpose)`，返回 JSON 字符串。
pub type HostReadHook = dyn Fn(String, String) -> String;

/// 在 QuickJS 沙箱中运行 TS/JS 应用插件：
/// - 没有 Node、文件、网络、进程全局；只注入 `host` 对象；
/// - `host.log` 恒可用；`host.sha256` 仅在清单声明了 `crypto-sha256` 时注入；
/// - 宿主注入点（文件写入/公账/外部导出/联网/硬件）只在内核按权限放行时注入；
/// - 内存上限、栈上限、中断回调（墙钟超时）。
pub fn run_js_with_caps(
    source: &str,
    input: &str,
    caps: &[&str],
) -> Result<JsRunOutput, KernelError> {
    run_js_with_config(source, input, caps, &serde_json::json!({}))
}

pub fn run_js_with_config(
    source: &str,
    input: &str,
    caps: &[&str],
    config: &serde_json::Value,
) -> Result<JsRunOutput, KernelError> {
    run_js_with_host_ops(source, input, caps, config, &[])
}

pub fn run_js_with_host_ops(
    source: &str,
    input: &str,
    caps: &[&str],
    config: &serde_json::Value,
    host_ops: &[&str],
) -> Result<JsRunOutput, KernelError> {
    run_js_with_host_ops_and_hook(source, input, caps, config, host_ops, None)
}

/// 与 `run_js_with_host_ops` 相同，但可选注入 `host.readContext(recordId, purpose)`（ADR 0052）。
/// 只有 `host_ops` 含 `read-bridge` 且提供回调时才注入，回调返回 JSON 字符串。
pub fn run_js_with_host_ops_and_hook(
    source: &str,
    input: &str,
    caps: &[&str],
    config: &serde_json::Value,
    host_ops: &[&str],
    read_hook: Option<Rc<HostReadHook>>,
) -> Result<JsRunOutput, KernelError> {
    let config_json = serde_json::to_string(config).unwrap_or_else(|_| "{}".to_string());
    run_js_with_limits_and_config(
        source,
        input,
        caps,
        &config_json,
        host_ops,
        read_hook,
        JS_TIMEOUT_MS,
        JS_MEMORY_LIMIT_BYTES,
        JS_STACK_LIMIT_BYTES,
    )
}

pub fn run_js_with_limits(
    source: &str,
    input: &str,
    caps: &[&str],
    timeout_ms: u64,
    memory_bytes: usize,
    stack_bytes: usize,
) -> Result<JsRunOutput, KernelError> {
    run_js_with_limits_and_config(
        source,
        input,
        caps,
        "{}",
        &[],
        None,
        timeout_ms,
        memory_bytes,
        stack_bytes,
    )
}

fn run_js_with_limits_and_config(
    source: &str,
    input: &str,
    caps: &[&str],
    config_json: &str,
    host_ops: &[&str],
    read_hook: Option<Rc<HostReadHook>>,
    timeout_ms: u64,
    memory_bytes: usize,
    stack_bytes: usize,
) -> Result<JsRunOutput, KernelError> {
    let rt = Runtime::new().map_err(|e| js_err("初始化 JS 运行时失败", e))?;
    rt.set_memory_limit(memory_bytes);
    rt.set_max_stack_size(stack_bytes);
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));

    let ctx = Context::full(&rt).map_err(|e| js_err("创建 JS 上下文失败", e))?;
    let source = source.to_string();
    let input = input.to_string();
    let config_json = config_json.to_string();
    let caps: Vec<String> = caps.iter().map(|cap| cap.to_string()).collect();
    let host_ops: Vec<String> = host_ops.iter().map(|op| op.to_string()).collect();

    let result = ctx.with(move |ctx| -> rquickjs::Result<JsRunOutput> {
        let globals = ctx.globals();
        let host = Object::new(ctx.clone())?;
        let logs = Rc::new(RefCell::new(Vec::<String>::new()));
        let calls = Rc::new(RefCell::new(Vec::<HostOpCall>::new()));

        let log_fn = Function::new(ctx.clone(), {
            let logs = Rc::clone(&logs);
            move |level: String, message: String| {
                logs.borrow_mut().push(format!("[{level}] {message}"));
            }
        })?;
        host.set("log", log_fn)?;

        let config_value = ctx.json_parse(config_json)?;
        host.set("config", config_value)?;

        if caps.iter().any(|cap| cap == "crypto-sha256") {
            let sha_fn = Function::new(ctx.clone(), |text: String| -> String {
                hex::encode(Sha256::digest(text.as_bytes()))
            })?;
            host.set("sha256", sha_fn)?;
        }

        if host_ops.iter().any(|op| op == "write-local-file") {
            let calls = Rc::clone(&calls);
            let fn_write = Function::new(
                ctx.clone(),
                move |name: String, content: String| -> String {
                    calls.borrow_mut().push(HostOpCall {
                        op: "write-local-file".into(),
                        target: None,
                        name: Some(name),
                        content: Some(content),
                        payload: None,
                    });
                    "ok".into()
                },
            )?;
            host.set("writeLocalFile", fn_write)?;
        }
        if host_ops.iter().any(|op| op == "write-public-ledger") {
            let calls = Rc::clone(&calls);
            let fn_ledger = Function::new(ctx.clone(), move |entry: String| -> String {
                calls.borrow_mut().push(HostOpCall {
                    op: "write-public-ledger".into(),
                    target: None,
                    name: None,
                    content: Some(entry),
                    payload: None,
                });
                "ok".into()
            })?;
            host.set("appendPublicLedger", fn_ledger)?;
        }
        if host_ops.iter().any(|op| op == "export-external") {
            let calls = Rc::clone(&calls);
            let fn_export = Function::new(
                ctx.clone(),
                move |destination: String, content: String| -> String {
                    calls.borrow_mut().push(HostOpCall {
                        op: "export-external".into(),
                        target: Some(destination),
                        name: None,
                        content: Some(content),
                        payload: None,
                    });
                    "ok".into()
                },
            )?;
            host.set("exportExternal", fn_export)?;
        }
        if host_ops.iter().any(|op| op == "network") {
            let calls = Rc::clone(&calls);
            let fn_network = Function::new(
                ctx.clone(),
                move |target: String, payload: String| -> String {
                    calls.borrow_mut().push(HostOpCall {
                        op: "network".into(),
                        target: Some(target),
                        name: None,
                        content: Some(payload),
                        payload: None,
                    });
                    "ok".into()
                },
            )?;
            host.set("networkRequest", fn_network)?;
        }
        if host_ops.iter().any(|op| op == "device-hardware") {
            let calls = Rc::clone(&calls);
            let fn_hardware = Function::new(ctx.clone(), move |kind: String| -> String {
                calls.borrow_mut().push(HostOpCall {
                    op: "device-hardware".into(),
                    target: Some(kind),
                    name: None,
                    content: None,
                    payload: None,
                });
                "ok".into()
            })?;
            host.set("useHardware", fn_hardware)?;
        }
        if let Some(reader) = read_hook {
            if host_ops.iter().any(|op| op == "read-bridge") {
                let fn_read = Function::new(
                    ctx.clone(),
                    move |record_id: String, purpose: String| -> String {
                        reader(record_id, purpose)
                    },
                )?;
                host.set("readContext", fn_read)?;
            }
        }
        if host_ops.iter().any(|op| op == "propose-action") {
            let calls = Rc::clone(&calls);
            let fn_propose = Function::new(
                ctx.clone(),
                move |spec: String, payload: rquickjs::function::Opt<String>| -> String {
                    calls.borrow_mut().push(HostOpCall {
                        op: "propose-action".into(),
                        target: None,
                        name: None,
                        content: Some(spec),
                        payload: payload.0,
                    });
                    "queued".into()
                },
            )?;
            host.set("proposeAction", fn_propose)?;
        }
        if host_ops.iter().any(|op| op == "publish-event") {
            let calls = Rc::clone(&calls);
            let fn_publish = Function::new(
                ctx.clone(),
                move |event: String, payload: rquickjs::function::Opt<String>| -> String {
                    calls.borrow_mut().push(HostOpCall {
                        op: "publish-event".into(),
                        target: None,
                        name: Some(event),
                        content: Some(payload.0.unwrap_or_else(|| "{}".into())),
                        payload: None,
                    });
                    "queued".into()
                },
            )?;
            host.set("publishEvent", fn_publish)?;
        }

        globals.set("host", host)?;
        ctx.eval::<(), _>(source.into_bytes())?;
        let run: Function = globals.get("run")?;
        let value: rquickjs::Value = run.call((input,))?;
        let json = ctx.json_stringify(value)?;
        let output_json = match json {
            Some(text) => text.to_string()?,
            None => "null".to_string(),
        };
        let host_logs = logs.borrow().clone();
        let host_calls = calls.borrow().clone();
        Ok(JsRunOutput {
            output_json,
            host_logs,
            host_calls,
        })
    });

    result.map_err(|e| js_err("JS 插件执行失败或超出资源限制", e))
}

fn js_err(prefix: &str, err: rquickjs::Error) -> KernelError {
    KernelError::NotAllowed(format!("{prefix}：{err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injects_only_declared_host_capabilities() {
        let source = r#"
            function run(input) {
                host.log('info', 'hello from plugin');
                return { digest: host.sha256(input), length: input.length };
            }
        "#;
        let out = run_js_with_caps(source, "hello", &["crypto-sha256"]).unwrap();
        assert_eq!(
            out.output_json,
            r#"{"digest":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824","length":5}"#
        );
        assert!(out
            .host_logs
            .iter()
            .any(|line| line.contains("hello from plugin")));

        let err = run_js_with_caps(source, "hello", &[]).unwrap_err();
        assert!(matches!(err, KernelError::NotAllowed(_)));
    }

    #[test]
    fn no_node_or_require_globals_are_present() {
        let source = r#"
            function run() {
                return {
                    hasRequire: typeof require !== 'undefined',
                    hasProcess: typeof process !== 'undefined',
                    hasFetch: typeof fetch !== 'undefined',
                    hasFs: typeof fs !== 'undefined'
                };
            }
        "#;
        let out = run_js_with_caps(source, "", &[]).unwrap();
        assert_eq!(
            out.output_json,
            r#"{"hasRequire":false,"hasProcess":false,"hasFetch":false,"hasFs":false}"#
        );
    }

    #[test]
    fn timeout_interrupts_infinite_loop() {
        let source = "function run() { while (true) {} }";
        let err = run_js_with_limits(
            source,
            "",
            &[],
            50,
            JS_MEMORY_LIMIT_BYTES,
            JS_STACK_LIMIT_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, KernelError::NotAllowed(_)));
    }

    #[test]
    fn injects_effective_config_object() {
        let source =
            "function run() { return { tag: host.config.tag, source: host.config.source }; }";
        let cfg = serde_json::json!({ "tag": "套件默认", "source": "bundle:hivepost-demo" });
        let out = run_js_with_config(source, "", &[], &cfg).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&out.output_json).unwrap();
        assert_eq!(parsed["tag"], "套件默认");
        assert_eq!(parsed["source"], "bundle:hivepost-demo");
        let empty = run_js_with_config(
            "function run() { return typeof host.config; }",
            "",
            &[],
            &serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(empty.output_json, r#""object""#);
    }
}
