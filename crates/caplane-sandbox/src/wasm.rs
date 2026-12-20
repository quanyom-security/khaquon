use crate::{IsolationLevel, Result, SandboxBackend, SandboxError, SandboxOutput, SandboxRequest};
use serde::{Deserialize, Serialize};

/// Wasmtime capability-sandbox configuration: zero ambient FS/net/env by default.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmSandboxConfig {
    pub allow_ambient_fs: bool,
    pub allow_ambient_net: bool,
    pub allow_ambient_env: bool,
    pub fuel_limit: u64,
    pub max_memory_bytes: usize,
    pub wall_clock_ms: u64,
}

impl Default for WasmSandboxConfig {
    fn default() -> Self {
        Self {
            allow_ambient_fs: false,
            allow_ambient_net: false,
            allow_ambient_env: false,
            fuel_limit: 10_000_000,
            max_memory_bytes: 64 * 1024 * 1024,
            wall_clock_ms: 5_000,
        }
    }
}

impl WasmSandboxConfig {
    pub fn validate(&self) -> Result<()> {
        if self.allow_ambient_fs || self.allow_ambient_net || self.allow_ambient_env {
            return Err(SandboxError::InvalidConfig(
                "WASM sandbox forbids ambient FS/net/env capabilities".into(),
            ));
        }
        if self.fuel_limit == 0 || self.fuel_limit > 1_000_000_000 {
            return Err(SandboxError::InvalidConfig(
                "fuel_limit out of bounds".into(),
            ));
        }
        if self.max_memory_bytes == 0 || self.max_memory_bytes > 512 * 1024 * 1024 {
            return Err(SandboxError::InvalidConfig(
                "max_memory_bytes out of bounds".into(),
            ));
        }
        if self.wall_clock_ms == 0 || self.wall_clock_ms > 60_000 {
            return Err(SandboxError::InvalidConfig(
                "wall_clock_ms out of bounds".into(),
            ));
        }
        Ok(())
    }
}

pub struct WasmSandboxBackend {
    pub config: WasmSandboxConfig,
}

impl WasmSandboxBackend {
    pub fn new(config: WasmSandboxConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config })
    }
}

impl SandboxBackend for WasmSandboxBackend {
    fn name(&self) -> &'static str {
        "wasmtime"
    }

    fn isolation_level(&self) -> IsolationLevel {
        if cfg!(feature = "wasm") {
            IsolationLevel::WasmCapability
        } else {
            IsolationLevel::NoneUnavailable
        }
    }

    fn is_available(&self) -> bool {
        cfg!(feature = "wasm")
    }

    fn execute(&self, req: &SandboxRequest) -> Result<SandboxOutput> {
        self.config.validate()?;
        req.validate()?;
        #[cfg(not(feature = "wasm"))]
        {
            Err(SandboxError::Unavailable(
                "compiled without `wasm` feature (fail closed)".into(),
            ))
        }
        #[cfg(feature = "wasm")]
        {
            // When `wasm` feature is enabled, callers invoke `execute_wasm_module`
            // with compiled WAT/WASM bytes under fuel + memory + epoch caps.
            Err(SandboxError::InvalidConfig(
                "use execute_wasm_module for WASM byte execution".into(),
            ))
        }
    }
}

#[cfg(feature = "wasm")]
pub const MAX_WASM_MODULE_BYTES: usize = 16 * 1024 * 1024;

#[cfg(feature = "wasm")]
pub fn execute_wasm_module(
    config: &WasmSandboxConfig,
    wasm_bytes: &[u8],
    export_fn: &str,
) -> Result<i32> {
    config.validate()?;
    if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_WASM_MODULE_BYTES {
        return Err(SandboxError::InvalidConfig(
            "wasm module size out of bounds".into(),
        ));
    }
    let mut eng_cfg = wasmtime::Config::new();
    eng_cfg.consume_fuel(true);
    eng_cfg.epoch_interruption(true);
    eng_cfg.wasm_threads(false);
    eng_cfg.wasm_component_model(false);
    eng_cfg.wasm_relaxed_simd(false);
    eng_cfg.max_wasm_stack(512 * 1024);
    let engine = wasmtime::Engine::new(&eng_cfg)
        .map_err(|e| SandboxError::ExecutionFailed(e.to_string()))?;
    let module = wasmtime::Module::new(&engine, wasm_bytes)
        .map_err(|e| SandboxError::ExecutionFailed(e.to_string()))?;
    let limits = wasmtime::StoreLimitsBuilder::new()
        .memory_size(config.max_memory_bytes)
        .table_elements(10_000)
        .instances(1)
        .memories(1)
        .tables(1)
        .build();
    let mut store = wasmtime::Store::new(&engine, limits);
    store.limiter(|state| state);
    store
        .set_fuel(config.fuel_limit)
        .map_err(|e| SandboxError::ExecutionFailed(e.to_string()))?;
    store.set_epoch_deadline(1);
    let linker = wasmtime::Linker::new(&engine);
    let instance = linker
        .instantiate(&mut store, &module)
        .map_err(|e| SandboxError::ExecutionFailed(e.to_string()))?;
    let func = instance
        .get_typed_func::<(), i32>(&mut store, export_fn)
        .map_err(|e| SandboxError::ExecutionFailed(e.to_string()))?;

    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_bg = std::sync::Arc::clone(&stop);
    let eng_bg = engine.clone();
    let deadline = std::time::Duration::from_millis(config.wall_clock_ms);
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let timer = std::thread::spawn(move || {
        if rx.recv_timeout(deadline).is_err() && !stop_bg.load(std::sync::atomic::Ordering::SeqCst)
        {
            eng_bg.increment_epoch();
        }
    });
    let call_res = func.call(&mut store, ());
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = tx.send(());
    let _ = timer.join();
    call_res.map_err(|e| SandboxError::ExecutionFailed(e.to_string()))
}
