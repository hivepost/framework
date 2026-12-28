use crate::error::KernelError;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;
use wasmtime::component::{bindgen, Component, HasSelf, Linker};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder};

bindgen!({
    path: "wit/engine-plugin.wit",
    world: "engine-plugin",
});

pub const ENGINE_FUEL: u64 = 2_000_000;
pub const ENGINE_TIMEOUT_MS: u64 = 1_500;
pub const ENGINE_MEMORY_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct EngineRunOutput {
    pub bytes: u32,
    pub digest: String,
    pub verified: bool,
    pub host_logs: Vec<String>,
}

struct HostState {
    logs: Vec<String>,
    limits: StoreLimits,
    config: BTreeMap<String, String>,
}

impl host::Host for HostState {
    fn log(&mut self, level: String, message: String) {
        self.logs.push(format!("[{level}] {message}"));
    }

    fn sha256(&mut self, data: Vec<u8>) -> String {
        hex::encode(Sha256::digest(&data))
    }

    fn config(&mut self, key: String) -> Option<String> {
        self.config.get(&key).cloned()
    }
}

/// 在 Wasmtime 沙箱内运行 WIT 引擎插件：
/// - 导入只来自 `host` 接口显式注入的 log / sha256 / config；
/// - fuel 限制 CPU 指令量；
/// - epoch deadline + 看门狗线程限制墙钟时间；
/// - StoreLimits 限制线性内存。
pub fn run_engine_with_limits(
    wasm_path: &Path,
    label: &str,
    payload: &[u8],
    fuel: u64,
    timeout_ms: u64,
    memory_bytes: usize,
) -> Result<EngineRunOutput, KernelError> {
    run_engine_with_config_and_limits(
        wasm_path,
        label,
        payload,
        &BTreeMap::new(),
        fuel,
        timeout_ms,
        memory_bytes,
    )
}

pub fn run_engine_with_config(
    wasm_path: &Path,
    label: &str,
    payload: &[u8],
    config: &BTreeMap<String, String>,
) -> Result<EngineRunOutput, KernelError> {
    run_engine_with_config_and_limits(
        wasm_path,
        label,
        payload,
        config,
        ENGINE_FUEL,
        ENGINE_TIMEOUT_MS,
        ENGINE_MEMORY_BYTES,
    )
}

fn run_engine_with_config_and_limits(
    wasm_path: &Path,
    label: &str,
    payload: &[u8],
    plugin_config: &BTreeMap<String, String>,
    fuel: u64,
    timeout_ms: u64,
    memory_bytes: usize,
) -> Result<EngineRunOutput, KernelError> {
    let wasm_bytes = std::fs::read(wasm_path)?;
    let component_bytes = wit_component::ComponentEncoder::default()
        .module(&wasm_bytes)
        .map_err(|e| KernelError::Validation(format!("引擎不是合法的核心 WASM 模块：{e}")))?
        .encode()
        .map_err(|e| KernelError::Validation(format!("WASM 组件封装失败：{e}")))?;

    let mut config = Config::new();
    config.wasm_component_model(true);
    config.consume_fuel(true);
    config.epoch_interruption(true);
    let engine = Engine::new(&config)
        .map_err(|e| KernelError::Validation(format!("Wasmtime 引擎初始化失败：{e}")))?;
    let component = Component::from_binary(&engine, &component_bytes)
        .map_err(|e| KernelError::Validation(format!("加载 WASM 组件失败：{e}")))?;

    let limits = StoreLimitsBuilder::new().memory_size(memory_bytes).build();
    let mut store = Store::new(
        &engine,
        HostState {
            logs: Vec::new(),
            limits,
            config: plugin_config.clone(),
        },
    );
    store.limiter(|state| &mut state.limits);
    store
        .set_fuel(fuel)
        .map_err(|e| KernelError::Validation(format!("设置 fuel 失败：{e}")))?;
    store.set_epoch_deadline(1);

    let mut linker: Linker<HostState> = Linker::new(&engine);
    host::add_to_linker::<_, HasSelf<_>>(&mut linker, |state| state)
        .map_err(|e| KernelError::Validation(format!("挂载宿主能力失败：{e}")))?;

    let bindings = EnginePlugin::instantiate(&mut store, &component, &linker)
        .map_err(|e| KernelError::NotAllowed(format!("实例化引擎插件失败：{e}")))?;

    let watchdog_engine = engine.clone();
    let watchdog = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(timeout_ms));
        watchdog_engine.increment_epoch();
    });

    let call_result = bindings.call_run(&mut store, label, payload);
    let host_logs = store.into_data().logs;
    drop(watchdog);

    let (bytes, digest, verified) = call_result
        .map_err(|e| KernelError::NotAllowed(format!("引擎插件执行失败或超出资源限制：{e}")))?;

    Ok(EngineRunOutput {
        bytes,
        digest,
        verified,
        host_logs,
    })
}

pub fn run_engine(
    wasm_path: &Path,
    label: &str,
    payload: &[u8],
) -> Result<EngineRunOutput, KernelError> {
    run_engine_with_config(wasm_path, label, payload, &BTreeMap::new())
}
