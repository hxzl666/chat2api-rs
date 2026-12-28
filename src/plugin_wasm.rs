#![cfg(feature = "plugin-wasm")]
#![forbid(unsafe_code)]

//! Wasmtime-based WebAssembly sandbox runtime for chat2api-rs plugins.
//!
//! This module implements a defense-in-depth, zero-WASI, per-invocation isolated
//! WASM execution engine aligned with `CHAT2API_PLUGIN_DESIGN.md`:
//!
//! - **Engine isolation & limits**: Cranelift JIT, deterministic fuel metering,
//!   wall-clock epoch interruption, native WASM stack limit, threads/multi-memory/
//!   memory64 disabled.
//! - **Zero ambient authority**: No WASI imports, no filesystem, no network, no
//!   environment variables, no clock, and no host imports linked by default. Any
//!   module declaring imports is rejected at compile/load time.
//! - **Per-invocation instance isolation**: Every hook call creates a fresh
//!   `wasmtime::Store`, `StoreLimits`, and `Instance` from an immutable compiled
//!   `Module`, preventing cross-request state leakage and trap poisoning.
//! - **JSON String ABI**: Strict `(memory, alloc, dealloc, on_hook)` export
//!   contract with pre-allocation input/output size checks and bounds-checked
//!   linear memory access.
//! - **Dual timeout protection**: Combines deterministic instruction fuel budgets
//!   with a background `Condvar`-driven epoch ticker that traps stuck guests
//!   even in tight loops, plus Tokio `spawn_blocking` + per-plugin semaphore
//!   concurrency limiting.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tracing::{debug, warn};
use wasmtime::{
    Config, Engine, ExternType, Linker, Memory, Module, OptLevel, Store, StoreLimits,
    StoreLimitsBuilder, Trap, ValType,
};

/// Current plugin hook envelope API version.
pub const PLUGIN_API_VERSION: &str = "1.0";

/// Size of a standard WebAssembly linear memory page (64 KiB).
pub const WASM_PAGE_SIZE: usize = 65_536;

/// Upper bound accepted by [`WasmSandboxConfig::validate`] for `max_module_bytes` (64 MiB).
pub const MAX_MODULE_BYTES_CAP: usize = 64 * 1024 * 1024;
/// Upper bound accepted by [`WasmSandboxConfig::validate`] for `max_tables`.
pub const MAX_TABLES_CAP: usize = 64;
/// Upper bound accepted by [`WasmSandboxConfig::validate`] for `max_table_elements`.
pub const MAX_TABLE_ELEMENTS_CAP: usize = 1_000_000;
/// Lower bound accepted by [`WasmSandboxConfig::validate`] for `epoch_tick_interval` (100 µs).
pub const MIN_EPOCH_TICK_INTERVAL: Duration = Duration::from_micros(100);
/// Upper bound accepted by [`WasmSandboxConfig::validate`] for `epoch_tick_interval` (1 s).
pub const MAX_EPOCH_TICK_INTERVAL: Duration = Duration::from_secs(1);

/// Required guest export: linear memory.
pub const EXPORT_MEMORY: &str = "memory";
/// Required guest export: `(len: i32) -> (ptr: i32)`.
pub const EXPORT_ALLOC: &str = "alloc";
/// Required guest export: `(ptr: i32, len: i32) -> ()`.
pub const EXPORT_DEALLOC: &str = "dealloc";
/// Required guest export: `(ptr: i32, len: i32) -> (packed_ptr_len: i64)`.
pub const EXPORT_ON_HOOK: &str = "on_hook";

// ---------------------------------------------------------------------------
// Configuration & Budgets
// ---------------------------------------------------------------------------

/// Cranelift optimization level wrapper (decouples callers from `wasmtime` types).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmOptLevel {
    None,
    Speed,
    SpeedAndSize,
}

impl Default for WasmOptLevel {
    fn default() -> Self {
        Self::Speed
    }
}

impl From<WasmOptLevel> for OptLevel {
    fn from(level: WasmOptLevel) -> Self {
        match level {
            WasmOptLevel::None => OptLevel::None,
            WasmOptLevel::Speed => OptLevel::Speed,
            WasmOptLevel::SpeedAndSize => OptLevel::SpeedAndSize,
        }
    }
}

/// Global sandbox configuration for `WasmRuntime` and default per-plugin budgets.
///
/// Default values follow `CHAT2API_PLUGIN_DESIGN.md` (§4.6 & §8.2).
#[derive(Debug, Clone)]
pub struct WasmSandboxConfig {
    /// Maximum linear memory per plugin invocation in bytes (default: 32 MiB).
    pub max_memory_bytes: usize,
    /// Maximum elements in any single WASM table (default: 10,000).
    pub max_table_elements: usize,
    /// Maximum instances per `Store` (default: 1).
    pub max_instances: usize,
    /// Maximum linear memories per `Store` (default: 1).
    pub max_memories: usize,
    /// Maximum tables per `Store` (default: 2, valid range: `1..=MAX_TABLES_CAP`).
    pub max_tables: usize,
    /// Maximum native stack size for WASM calls in bytes (default: 512 KiB).
    pub max_wasm_stack_bytes: usize,
    /// Maximum compiled input `.wasm`/`.wat` module payload size in bytes (default: 16 MiB).
    pub max_module_bytes: usize,
    /// Default & upper-ceiling deterministic fuel budget per hook invocation (default: 10,000,000).
    pub default_fuel_budget: u64,
    /// Default & upper-ceiling wall-clock execution timeout per invocation (default: 10 ms).
    pub default_timeout: Duration,
    /// Background epoch ticker resolution (default: 1 ms, valid range: `100µs..=1s` and `<= default_timeout`).
    pub epoch_tick_interval: Duration,
    /// Maximum UTF-8 JSON input payload size in bytes (default: 1 MiB).
    pub max_input_bytes: usize,
    /// Maximum UTF-8 JSON output payload size in bytes (default: 256 KiB).
    pub max_output_bytes: usize,
    /// Maximum concurrent invocations per plugin instance (default: 4).
    pub max_concurrency: usize,
    /// Whether failed `memory.grow` / `table.grow` immediately traps (default: true).
    pub trap_on_grow_failure: bool,
    /// Cranelift JIT optimization level (default: `Speed`).
    pub opt_level: WasmOptLevel,
}

impl Default for WasmSandboxConfig {
    fn default() -> Self {
        Self {
            max_memory_bytes: 32 * 1024 * 1024,
            max_table_elements: 10_000,
            max_instances: 1,
            max_memories: 1,
            max_tables: 2,
            max_wasm_stack_bytes: 512 * 1024,
            max_module_bytes: 16 * 1024 * 1024,
            default_fuel_budget: 10_000_000,
            default_timeout: Duration::from_millis(10),
            epoch_tick_interval: Duration::from_millis(1),
            max_input_bytes: 1 * 1024 * 1024,
            max_output_bytes: 256 * 1024,
            max_concurrency: 4,
            trap_on_grow_failure: true,
            opt_level: WasmOptLevel::Speed,
        }
    }
}

impl WasmSandboxConfig {
    /// Validate sandbox configuration invariants before building a `WasmRuntime`.
    pub fn validate(&self) -> Result<(), WasmPluginError> {
        if self.max_memory_bytes < WASM_PAGE_SIZE {
            return Err(WasmPluginError::InvalidConfig(format!(
                "max_memory_bytes ({}) must be at least 1 WASM page ({WASM_PAGE_SIZE} bytes)",
                self.max_memory_bytes
            )));
        }
        if self.max_instances == 0 {
            return Err(WasmPluginError::InvalidConfig(
                "max_instances must be at least 1".to_string(),
            ));
        }
        if self.max_memories == 0 {
            return Err(WasmPluginError::InvalidConfig(
                "max_memories must be at least 1".to_string(),
            ));
        }
        if self.max_tables == 0 || self.max_tables > MAX_TABLES_CAP {
            return Err(WasmPluginError::InvalidConfig(format!(
                "max_tables ({}) must be in 1..={MAX_TABLES_CAP}",
                self.max_tables
            )));
        }
        if self.max_table_elements == 0 || self.max_table_elements > MAX_TABLE_ELEMENTS_CAP {
            return Err(WasmPluginError::InvalidConfig(format!(
                "max_table_elements ({}) must be in 1..={MAX_TABLE_ELEMENTS_CAP}",
                self.max_table_elements
            )));
        }
        if self.max_wasm_stack_bytes < 64 * 1024 {
            return Err(WasmPluginError::InvalidConfig(format!(
                "max_wasm_stack_bytes ({}) must be at least 65536 bytes",
                self.max_wasm_stack_bytes
            )));
        }
        if self.max_module_bytes == 0 || self.max_module_bytes > MAX_MODULE_BYTES_CAP {
            return Err(WasmPluginError::InvalidConfig(format!(
                "max_module_bytes ({}) must be in 1..={MAX_MODULE_BYTES_CAP}",
                self.max_module_bytes
            )));
        }
        if self.default_fuel_budget == 0 {
            return Err(WasmPluginError::InvalidConfig(
                "default_fuel_budget must be greater than 0".to_string(),
            ));
        }
        if self.default_timeout.is_zero() {
            return Err(WasmPluginError::InvalidConfig(
                "default_timeout must be non-zero".to_string(),
            ));
        }
        if self.epoch_tick_interval < MIN_EPOCH_TICK_INTERVAL
            || self.epoch_tick_interval > MAX_EPOCH_TICK_INTERVAL
        {
            return Err(WasmPluginError::InvalidConfig(format!(
                "epoch_tick_interval ({:?}) must be in {:?}..={:?}",
                self.epoch_tick_interval, MIN_EPOCH_TICK_INTERVAL, MAX_EPOCH_TICK_INTERVAL
            )));
        }
        if self.epoch_tick_interval > self.default_timeout {
            return Err(WasmPluginError::InvalidConfig(format!(
                "epoch_tick_interval ({:?}) must not exceed default_timeout ({:?})",
                self.epoch_tick_interval, self.default_timeout
            )));
        }
        if self.max_input_bytes == 0 || self.max_input_bytes > i32::MAX as usize {
            return Err(WasmPluginError::InvalidConfig(format!(
                "max_input_bytes ({}) must be in 1..={}",
                self.max_input_bytes,
                i32::MAX
            )));
        }
        if self.max_output_bytes == 0 || self.max_output_bytes > i32::MAX as usize {
            return Err(WasmPluginError::InvalidConfig(format!(
                "max_output_bytes ({}) must be in 1..={}",
                self.max_output_bytes,
                i32::MAX
            )));
        }
        if self.max_concurrency == 0 {
            return Err(WasmPluginError::InvalidConfig(
                "max_concurrency must be at least 1".to_string(),
            ));
        }
        Ok(())
    }

    fn build_store_limits(&self) -> StoreLimits {
        StoreLimitsBuilder::new()
            .memory_size(self.max_memory_bytes)
            .table_elements(self.max_table_elements)
            .instances(self.max_instances)
            .tables(self.max_tables)
            .memories(self.max_memories)
            .trap_on_grow_failure(self.trap_on_grow_failure)
            .build()
    }
}

/// Optional per-invocation budget overrides (tighten-only).
///
/// Every override is clamped via `min` against the runtime's [`WasmSandboxConfig`]
/// ceilings so callers may tighten budgets (for example, a stricter 3 ms deadline
/// for `stream.event`) but can never relax fuel, timeout, or I/O caps beyond the
/// configured sandbox policy.
#[derive(Debug, Clone, Default)]
pub struct InvocationLimits {
    /// Override fuel budget for this invocation (must be > 0; clamped to `config.default_fuel_budget`).
    pub fuel_budget: Option<u64>,
    /// Override wall-clock timeout for this invocation (must be > 0; clamped to `config.default_timeout`).
    pub timeout: Option<Duration>,
    /// Override max input bytes (must be > 0; clamped to `config.max_input_bytes`).
    pub max_input_bytes: Option<usize>,
    /// Override max output bytes (must be > 0; clamped to `config.max_output_bytes`).
    pub max_output_bytes: Option<usize>,
}

// ---------------------------------------------------------------------------
// Hook Envelope & Telemetry DTOs
// ---------------------------------------------------------------------------

/// Standard JSON input envelope passed to guest `on_hook`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HookRequest {
    pub api_version: String,
    pub hook: String,
    pub request_id: String,
    pub deadline_ms: u64,
    pub payload: serde_json::Value,
}

impl HookRequest {
    /// Construct a `HookRequest` using the current `PLUGIN_API_VERSION`.
    pub fn new(
        hook: impl Into<String>,
        request_id: impl Into<String>,
        deadline: Duration,
        payload: serde_json::Value,
    ) -> Self {
        Self {
            api_version: PLUGIN_API_VERSION.to_string(),
            hook: hook.into(),
            request_id: request_id.into(),
            deadline_ms: u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX),
            payload,
        }
    }
}

/// Permitted decision actions a plugin may return (§4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookAction {
    Continue,
    Reject,
    Respond,
    Drop,
    Terminate,
    Observe,
}

/// Structured rejection payload when `action == HookAction::Reject`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookRejection {
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub code: Option<String>,
    pub message: String,
}

/// Standard JSON output envelope returned by guest `on_hook`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HookResponse {
    pub action: HookAction,
    #[serde(default)]
    pub patch: Option<serde_json::Value>,
    #[serde(default)]
    pub state: Option<serde_json::Value>,
    #[serde(default)]
    pub error: Option<HookRejection>,
}

/// Raw JSON string execution result with resource accounting telemetry.
#[derive(Debug, Clone)]
pub struct RawJsonResult {
    pub output_json: String,
    pub raw_output_bytes: usize,
    pub fuel_consumed: u64,
    pub elapsed: Duration,
}

/// Typed hook execution result with resource accounting telemetry.
#[derive(Debug, Clone)]
pub struct HookInvocationResult {
    pub response: HookResponse,
    pub raw_output_bytes: usize,
    pub fuel_consumed: u64,
    pub elapsed: Duration,
}

// ---------------------------------------------------------------------------
// Error Mapping
// ---------------------------------------------------------------------------

/// Structured error categories emitted by the WASM sandbox runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasmPluginError {
    /// Invalid runtime or invocation configuration.
    InvalidConfig(String),
    /// Failed to initialize Wasmtime `Engine` or background epoch ticker.
    EngineInit(String),
    /// Raw `.wasm`/`.wat` module payload exceeded `max_module_bytes` before compilation.
    ModuleTooLarge { actual: usize, limit: usize },
    /// WASM/WAT compilation or validation failed.
    CompileError(String),
    /// Module declared a forbidden import (e.g. WASI, filesystem, network, host).
    DisallowedImport { module: String, name: String },
    /// Module is missing a required ABI export.
    MissingExport {
        name: &'static str,
        expected: &'static str,
    },
    /// Module exported the right name with an incompatible WASM signature.
    InvalidExportSignature {
        name: &'static str,
        expected: &'static str,
    },
    /// Module instantiation failed.
    InstantiationError(String),
    /// Plugin reached its per-plugin concurrency ceiling.
    ConcurrencyLimitExceeded {
        plugin_id: String,
        max_concurrency: usize,
    },
    /// Serialized input exceeded `max_input_bytes`.
    InputTooLarge { actual: usize, limit: usize },
    /// Guest claimed an output buffer exceeding `max_output_bytes`.
    OutputTooLarge { actual: usize, limit: usize },
    /// Host-side JSON serialization failed.
    SerializationError(String),
    /// Guest returned non-UTF-8 bytes or invalid `HookResponse` JSON.
    InvalidOutputJson(String),
    /// Guest `alloc(len)` returned null (`0`) or out-of-bounds pointer.
    AllocationFailed { requested: usize },
    /// Guest violated the JSON string ABI contract.
    AbiViolation(String),
    /// Guest exhausted its deterministic instruction fuel budget.
    FuelExhausted { budget: u64 },
    /// Guest exceeded its wall-clock deadline and was interrupted via epoch trap.
    Timeout { timeout: Duration },
    /// Guest exceeded linear memory / table / instance resource limits.
    MemoryLimitExceeded(String),
    /// Guest triggered a WASM call stack overflow.
    StackOverflow,
    /// Guest or host attempted an out-of-bounds linear memory read/write.
    MemoryOutOfBounds(String),
    /// Guest executed a trapping instruction (e.g. `unreachable`, divide-by-zero).
    GuestTrap { code: String, detail: String },
    /// Uncategorized runtime or blocking-task join failure.
    RuntimeError(String),
}

impl WasmPluginError {
    /// Stable machine-readable error code for audit logging and metrics.
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "invalid_config",
            Self::EngineInit(_) => "engine_init",
            Self::ModuleTooLarge { .. } => "module_too_large",
            Self::CompileError(_) => "compile_error",
            Self::DisallowedImport { .. } => "disallowed_import",
            Self::MissingExport { .. } => "missing_export",
            Self::InvalidExportSignature { .. } => "invalid_export_signature",
            Self::InstantiationError(_) => "instantiation_error",
            Self::ConcurrencyLimitExceeded { .. } => "concurrency_limit_exceeded",
            Self::InputTooLarge { .. } => "input_too_large",
            Self::OutputTooLarge { .. } => "output_too_large",
            Self::SerializationError(_) => "serialization_error",
            Self::InvalidOutputJson(_) => "invalid_output_json",
            Self::AllocationFailed { .. } => "allocation_failed",
            Self::AbiViolation(_) => "abi_violation",
            Self::FuelExhausted { .. } => "fuel_exhausted",
            Self::Timeout { .. } => "timeout",
            Self::MemoryLimitExceeded(_) => "memory_limit_exceeded",
            Self::StackOverflow => "stack_overflow",
            Self::MemoryOutOfBounds(_) => "memory_out_of_bounds",
            Self::GuestTrap { .. } => "guest_trap",
            Self::RuntimeError(_) => "runtime_error",
        }
    }

    /// Returns `true` if the error was caused by hitting a sandbox resource limit.
    pub fn is_resource_exhaustion(&self) -> bool {
        matches!(
            self,
            Self::FuelExhausted { .. }
                | Self::Timeout { .. }
                | Self::MemoryLimitExceeded(_)
                | Self::StackOverflow
                | Self::ConcurrencyLimitExceeded { .. }
                | Self::ModuleTooLarge { .. }
                | Self::OutputTooLarge { .. }
        )
    }

    /// Returns `true` if this failure should increment the plugin's circuit breaker.
    ///
    /// Caller-side input-size/config errors do not blame the plugin.
    pub fn counts_toward_circuit_breaker(&self) -> bool {
        !matches!(
            self,
            Self::InvalidConfig(_) | Self::InputTooLarge { .. } | Self::SerializationError(_)
        )
    }
}

impl fmt::Display for WasmPluginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid wasm sandbox config: {msg}"),
            Self::EngineInit(msg) => write!(f, "failed to initialize wasmtime engine: {msg}"),
            Self::ModuleTooLarge { actual, limit } => {
                write!(f, "wasm module too large: {actual} bytes (limit {limit})")
            }
            Self::CompileError(msg) => write!(f, "failed to compile wasm module: {msg}"),
            Self::DisallowedImport { module, name } => {
                write!(
                    f,
                    "disallowed wasm import '{module}::{name}' (WASI/network/filesystem/host imports are disabled)"
                )
            }
            Self::MissingExport { name, expected } => {
                write!(f, "missing required wasm export '{name}' ({expected})")
            }
            Self::InvalidExportSignature { name, expected } => {
                write!(
                    f,
                    "invalid wasm export signature for '{name}': expected {expected}"
                )
            }
            Self::InstantiationError(msg) => write!(f, "wasm instantiation failed: {msg}"),
            Self::ConcurrencyLimitExceeded {
                plugin_id,
                max_concurrency,
            } => write!(
                f,
                "plugin '{plugin_id}' exceeded concurrency limit ({max_concurrency})"
            ),
            Self::InputTooLarge { actual, limit } => {
                write!(f, "plugin input too large: {actual} bytes (limit {limit})")
            }
            Self::OutputTooLarge { actual, limit } => {
                write!(f, "plugin output too large: {actual} bytes (limit {limit})")
            }
            Self::SerializationError(msg) => write!(f, "failed to serialize hook input: {msg}"),
            Self::InvalidOutputJson(msg) => write!(f, "invalid plugin JSON output: {msg}"),
            Self::AllocationFailed { requested } => {
                write!(f, "guest alloc({requested}) failed")
            }
            Self::AbiViolation(msg) => write!(f, "plugin ABI violation: {msg}"),
            Self::FuelExhausted { budget } => {
                write!(f, "plugin exhausted fuel budget ({budget})")
            }
            Self::Timeout { timeout } => {
                write!(f, "plugin timed out after {} ms", timeout.as_millis())
            }
            Self::MemoryLimitExceeded(msg) => {
                write!(f, "plugin exceeded memory/resource limit: {msg}")
            }
            Self::StackOverflow => write!(f, "plugin triggered wasm stack overflow"),
            Self::MemoryOutOfBounds(msg) => write!(f, "wasm memory out of bounds: {msg}"),
            Self::GuestTrap { code, detail } => {
                write!(f, "plugin trapped ({code}): {detail}")
            }
            Self::RuntimeError(msg) => write!(f, "wasm runtime error: {msg}"),
        }
    }
}

impl std::error::Error for WasmPluginError {}

// ---------------------------------------------------------------------------
// ABI Pointer Packing & Epoch Helpers
// ---------------------------------------------------------------------------

/// Pack `(ptr, len)` into a single `i64` return value for `on_hook`.
///
/// Layout: high 32 bits = `ptr`, low 32 bits = `len`.
#[inline]
pub fn pack_ptr_len(ptr: u32, len: u32) -> i64 {
    (((ptr as u64) << 32) | (len as u64)) as i64
}

/// Unpack an `on_hook` `i64` return value into `(ptr, len)`.
#[inline]
pub fn unpack_ptr_len(packed: i64) -> (u32, u32) {
    let raw = packed as u64;
    let ptr = (raw >> 32) as u32;
    let len = (raw & 0xFFFF_FFFF) as u32;
    (ptr, len)
}

/// Convert a wall-clock timeout and epoch tick interval into relative epoch ticks.
///
/// Adds one guard tick after ceiling division so a call starting just before an
/// imminent ticker wakeup still receives at least `timeout` of execution time.
fn timeout_to_epoch_ticks(timeout: Duration, tick_interval: Duration) -> u64 {
    let timeout_nanos = timeout.as_nanos();
    let tick_nanos = tick_interval.as_nanos().max(1);
    let ceil_ticks = timeout_nanos.div_ceil(tick_nanos).max(1);
    let ticks = ceil_ticks.saturating_add(1);
    u64::try_from(ticks).unwrap_or(u64::MAX)
}

/// Map a `wasmtime::Error` (compatible with both Wasmtime 36 LTS and 42–51+) into
/// `WasmPluginError`.
fn map_wasmtime_error(
    err: wasmtime::Error,
    fuel_budget: u64,
    timeout: Duration,
) -> WasmPluginError {
    let full_msg = format!("{err:#}");
    if let Some(trap) = err.downcast_ref::<Trap>() {
        return match trap {
            Trap::OutOfFuel => WasmPluginError::FuelExhausted {
                budget: fuel_budget,
            },
            Trap::Interrupt => WasmPluginError::Timeout { timeout },
            Trap::StackOverflow => WasmPluginError::StackOverflow,
            Trap::MemoryOutOfBounds => WasmPluginError::MemoryOutOfBounds(full_msg),
            Trap::AllocationTooLarge => WasmPluginError::MemoryLimitExceeded(full_msg),
            other => WasmPluginError::GuestTrap {
                code: format!("{other:?}"),
                detail: full_msg,
            },
        };
    }

    let lower = full_msg.to_ascii_lowercase();
    if lower.contains("out of fuel") {
        WasmPluginError::FuelExhausted {
            budget: fuel_budget,
        }
    } else if lower.contains("epoch") || lower.contains("interrupt") {
        WasmPluginError::Timeout { timeout }
    } else if is_memory_limit_message(&lower) {
        WasmPluginError::MemoryLimitExceeded(full_msg)
    } else {
        WasmPluginError::RuntimeError(full_msg)
    }
}

fn is_memory_limit_message(lower_msg: &str) -> bool {
    (lower_msg.contains("memory") || lower_msg.contains("table") || lower_msg.contains("instance"))
        && (lower_msg.contains("limit")
            || lower_msg.contains("exceeds")
            || lower_msg.contains("grow")
            || lower_msg.contains("minimum size")
            || lower_msg.contains("maximum")
            || lower_msg.contains("resource"))
}

// ---------------------------------------------------------------------------
// Background Epoch Ticker (Clean Shutdown via Condvar)
// ---------------------------------------------------------------------------

struct EpochTicker {
    stop_flag: Arc<AtomicBool>,
    signal: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

impl EpochTicker {
    fn spawn(engine: Engine, interval: Duration) -> Result<Self, WasmPluginError> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let signal = Arc::new((Mutex::new(false), Condvar::new()));

        let thread_stop = Arc::clone(&stop_flag);
        let thread_signal = Arc::clone(&signal);

        let handle = thread::Builder::new()
            .name("chat2api-wasm-epoch".to_string())
            .spawn(move || {
                let (lock, cvar) = &*thread_signal;
                let mut stopped = match lock.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                while !*stopped && !thread_stop.load(Ordering::Acquire) {
                    let (guard, _) = match cvar.wait_timeout(stopped, interval) {
                        Ok(res) => res,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    stopped = guard;
                    if *stopped || thread_stop.load(Ordering::Acquire) {
                        break;
                    }
                    engine.increment_epoch();
                }
            })
            .map_err(|e| WasmPluginError::EngineInit(format!("spawn epoch ticker: {e}")))?;

        Ok(Self {
            stop_flag,
            signal,
            handle: Some(handle),
        })
    }
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        let (lock, cvar) = &*self.signal;
        if let Ok(mut stopped) = lock.lock() {
            *stopped = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

// ---------------------------------------------------------------------------
// WasmRuntime & Per-Store State
// ---------------------------------------------------------------------------

struct SandboxStoreState {
    limits: StoreLimits,
}

struct WasmRuntimeInner {
    engine: Engine,
    config: WasmSandboxConfig,
    _epoch_ticker: EpochTicker,
}

/// Shared Wasmtime sandbox runtime.
///
/// Cheap to clone (`Arc`-backed). Owns the configured `wasmtime::Engine` and a
/// single background epoch ticker thread that stops automatically when the last
/// runtime handle and all compiled [`WasmPlugin`] instances are dropped.
#[derive(Clone)]
pub struct WasmRuntime {
    inner: Arc<WasmRuntimeInner>,
}

impl fmt::Debug for WasmRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmRuntime")
            .field("config", &self.inner.config)
            .finish()
    }
}

impl WasmRuntime {
    /// Create a new sandboxed Wasmtime runtime with fuel, epoch interruption,
    /// stack bounds, and zero WASI/host capabilities.
    pub fn new(config: WasmSandboxConfig) -> Result<Self, WasmPluginError> {
        config.validate()?;

        let mut wt_cfg = Config::new();
        wt_cfg.consume_fuel(true);
        wt_cfg.epoch_interruption(true);
        // Note: `Config::wasm_threads` is gated behind `wasmtime`'s `threads` Cargo feature.
        // With minimal features (`["std", "runtime", "cranelift"]`), Wasmtime already compiles
        // out / disables the threads proposal by default; `validate_module_sandbox_abi` also
        // statically rejects shared memories as defense-in-depth.
        wt_cfg.wasm_multi_memory(false);
        wt_cfg.wasm_memory64(false);
        wt_cfg.max_wasm_stack(config.max_wasm_stack_bytes);
        wt_cfg.cranelift_opt_level(config.opt_level.into());

        let engine = Engine::new(&wt_cfg).map_err(|e| WasmPluginError::EngineInit(e.to_string()))?;
        let epoch_ticker = EpochTicker::spawn(engine.clone(), config.epoch_tick_interval)?;

        Ok(Self {
            inner: Arc::new(WasmRuntimeInner {
                engine,
                config,
                _epoch_ticker: epoch_ticker,
            }),
        })
    }

    /// Return a reference to the runtime's sandbox configuration.
    pub fn config(&self) -> &WasmSandboxConfig {
        &self.inner.config
    }

    /// Compile and validate a binary `.wasm` plugin module (recommended for production).
    ///
    /// Enforces `config.max_module_bytes` prior to compilation, strictly rejects
    /// WebAssembly text format (`.wat`), any non-empty import list (including WASI),
    /// missing/mismatched ABI exports, or initial linear memory declarations exceeding
    /// `config.max_memory_bytes`.
    pub fn compile_binary(
        &self,
        plugin_id: impl Into<String>,
        wasm_bytes: &[u8],
    ) -> Result<WasmPlugin, WasmPluginError> {
        self.check_module_size(wasm_bytes.len())?;
        let module = Module::from_binary(&self.inner.engine, wasm_bytes)
            .map_err(|e| WasmPluginError::CompileError(e.to_string()))?;
        self.build_plugin(plugin_id.into(), module)
    }

    /// Compile and validate either a `.wasm` binary or `.wat` text module.
    ///
    /// Enforces `config.max_module_bytes` prior to compilation. Parsing `.wat`
    /// requires `wasmtime`'s `wat` feature to be enabled. Production loaders should
    /// prefer [`Self::compile_binary`].
    pub fn compile_wat_or_wasm(
        &self,
        plugin_id: impl Into<String>,
        source: impl AsRef<[u8]>,
    ) -> Result<WasmPlugin, WasmPluginError> {
        let bytes = source.as_ref();
        self.check_module_size(bytes.len())?;
        let module = Module::new(&self.inner.engine, bytes)
            .map_err(|e| WasmPluginError::CompileError(e.to_string()))?;
        self.build_plugin(plugin_id.into(), module)
    }

    fn check_module_size(&self, actual: usize) -> Result<(), WasmPluginError> {
        let limit = self.inner.config.max_module_bytes;
        if actual > limit {
            return Err(WasmPluginError::ModuleTooLarge { actual, limit });
        }
        Ok(())
    }

    fn build_plugin(
        &self,
        plugin_id: String,
        module: Module,
    ) -> Result<WasmPlugin, WasmPluginError> {
        validate_module_sandbox_abi(&module, self.inner.config.max_memory_bytes)?;

        Ok(WasmPlugin {
            plugin_id: Arc::from(plugin_id),
            runtime: self.clone(),
            module,
            concurrency: Arc::new(Semaphore::new(self.inner.config.max_concurrency)),
        })
    }
}

/// Statically audit a compiled `Module` before any instantiation or execution.
fn validate_module_sandbox_abi(
    module: &Module,
    max_memory_bytes: usize,
) -> Result<(), WasmPluginError> {
    // 1. Strict Zero-WASI / Zero-Capability enforcement: reject ALL imports.
    if let Some(import) = module.imports().next() {
        return Err(WasmPluginError::DisallowedImport {
            module: import.module().to_string(),
            name: import.name().to_string(),
        });
    }

    // 2. Verify required exports and exact signatures.
    let mut found_memory = false;
    let mut found_alloc = false;
    let mut found_dealloc = false;
    let mut found_on_hook = false;

    for export in module.exports() {
        match export.name() {
            EXPORT_MEMORY => match export.ty() {
                ExternType::Memory(mem_ty) => {
                    if mem_ty.is_shared() || mem_ty.is_64() {
                        return Err(WasmPluginError::InvalidExportSignature {
                            name: EXPORT_MEMORY,
                            expected: "unshared 32-bit linear memory",
                        });
                    }
                    let min_bytes = mem_ty
                        .minimum()
                        .saturating_mul(WASM_PAGE_SIZE as u64);
                    if min_bytes > max_memory_bytes as u64 {
                        return Err(WasmPluginError::MemoryLimitExceeded(format!(
                            "module declares initial memory of {min_bytes} bytes, exceeding limit of {max_memory_bytes} bytes"
                        )));
                    }
                    found_memory = true;
                }
                _ => {
                    return Err(WasmPluginError::InvalidExportSignature {
                        name: EXPORT_MEMORY,
                        expected: "memory",
                    });
                }
            },
            EXPORT_ALLOC => match export.ty() {
                ExternType::Func(func_ty) => {
                    let params: Vec<ValType> = func_ty.params().collect();
                    let results: Vec<ValType> = func_ty.results().collect();
                    if params.len() != 1
                        || !matches!(params[0], ValType::I32)
                        || results.len() != 1
                        || !matches!(results[0], ValType::I32)
                    {
                        return Err(WasmPluginError::InvalidExportSignature {
                            name: EXPORT_ALLOC,
                            expected: "(i32) -> (i32)",
                        });
                    }
                    found_alloc = true;
                }
                _ => {
                    return Err(WasmPluginError::InvalidExportSignature {
                        name: EXPORT_ALLOC,
                        expected: "func (i32) -> (i32)",
                    });
                }
            },
            EXPORT_DEALLOC => match export.ty() {
                ExternType::Func(func_ty) => {
                    let params: Vec<ValType> = func_ty.params().collect();
                    let results: Vec<ValType> = func_ty.results().collect();
                    if params.len() != 2
                        || !matches!(params[0], ValType::I32)
                        || !matches!(params[1], ValType::I32)
                        || !results.is_empty()
                    {
                        return Err(WasmPluginError::InvalidExportSignature {
                            name: EXPORT_DEALLOC,
                            expected: "(i32, i32) -> ()",
                        });
                    }
                    found_dealloc = true;
                }
                _ => {
                    return Err(WasmPluginError::InvalidExportSignature {
                        name: EXPORT_DEALLOC,
                        expected: "func (i32, i32) -> ()",
                    });
                }
            },
            EXPORT_ON_HOOK => match export.ty() {
                ExternType::Func(func_ty) => {
                    let params: Vec<ValType> = func_ty.params().collect();
                    let results: Vec<ValType> = func_ty.results().collect();
                    if params.len() != 2
                        || !matches!(params[0], ValType::I32)
                        || !matches!(params[1], ValType::I32)
                        || results.len() != 1
                        || !matches!(results[0], ValType::I64)
                    {
                        return Err(WasmPluginError::InvalidExportSignature {
                            name: EXPORT_ON_HOOK,
                            expected: "(i32, i32) -> (i64)",
                        });
                    }
                    found_on_hook = true;
                }
                _ => {
                    return Err(WasmPluginError::InvalidExportSignature {
                        name: EXPORT_ON_HOOK,
                        expected: "func (i32, i32) -> (i64)",
                    });
                }
            },
            _ => {}
        }
    }

    if !found_memory {
        return Err(WasmPluginError::MissingExport {
            name: EXPORT_MEMORY,
            expected: "linear memory",
        });
    }
    if !found_alloc {
        return Err(WasmPluginError::MissingExport {
            name: EXPORT_ALLOC,
            expected: "func (i32) -> (i32)",
        });
    }
    if !found_dealloc {
        return Err(WasmPluginError::MissingExport {
            name: EXPORT_DEALLOC,
            expected: "func (i32, i32) -> ()",
        });
    }
    if !found_on_hook {
        return Err(WasmPluginError::MissingExport {
            name: EXPORT_ON_HOOK,
            expected: "func (i32, i32) -> (i64)",
        });
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Compiled Plugin Handle & Isolated Execution
// ---------------------------------------------------------------------------

/// A compiled, ABI-verified, thread-safe WASM plugin handle.
///
/// Cloning is cheap (`Arc` / `Module` clone). Every invocation runs inside an
/// isolated `wasmtime::Store` + fresh `wasmtime::Instance` with bounded
/// concurrency.
#[derive(Clone)]
pub struct WasmPlugin {
    plugin_id: Arc<str>,
    runtime: WasmRuntime,
    module: Module,
    concurrency: Arc<Semaphore>,
}

impl fmt::Debug for WasmPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmPlugin")
            .field("plugin_id", &self.plugin_id)
            .field("available_permits", &self.concurrency.available_permits())
            .finish()
    }
}

impl WasmPlugin {
    /// Stable plugin identifier used for logging and error reporting.
    pub fn plugin_id(&self) -> &str {
        &self.plugin_id
    }

    /// Asynchronously invoke `on_hook` with a typed [`HookRequest`].
    ///
    /// Acquires a per-plugin concurrency permit (bounded by the timeout), then
    /// runs the isolated WASM instance inside `tokio::task::spawn_blocking` so
    /// Tokio worker threads are never blocked by guest CPU work.
    pub async fn invoke_async(
        &self,
        request: &HookRequest,
        overrides: Option<InvocationLimits>,
    ) -> Result<HookInvocationResult, WasmPluginError> {
        let input_json = serde_json::to_string(request)
            .map_err(|e| WasmPluginError::SerializationError(e.to_string()))?;

        let raw = self.invoke_raw_json_async(input_json, overrides).await?;
        let response: HookResponse = serde_json::from_str(&raw.output_json)
            .map_err(|e| WasmPluginError::InvalidOutputJson(e.to_string()))?;

        Ok(HookInvocationResult {
            response,
            raw_output_bytes: raw.raw_output_bytes,
            fuel_consumed: raw.fuel_consumed,
            elapsed: raw.elapsed,
        })
    }

    /// Asynchronously invoke `on_hook` with a raw UTF-8 JSON string payload.
    pub async fn invoke_raw_json_async(
        &self,
        input_json: String,
        overrides: Option<InvocationLimits>,
    ) -> Result<RawJsonResult, WasmPluginError> {
        let cfg = &self.runtime.inner.config;
        let effective = resolve_limits(cfg, overrides.as_ref())?;

        if input_json.len() > effective.max_input_bytes {
            return Err(WasmPluginError::InputTooLarge {
                actual: input_json.len(),
                limit: effective.max_input_bytes,
            });
        }

        let deadline = tokio::time::Instant::now() + effective.timeout;

        let permit = match tokio::time::timeout_at(
            deadline,
            Arc::clone(&self.concurrency).acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            Ok(Err(_closed)) => {
                return Err(WasmPluginError::RuntimeError(
                    "plugin concurrency semaphore closed".to_string(),
                ));
            }
            Err(_elapsed) => {
                return Err(WasmPluginError::ConcurrencyLimitExceeded {
                    plugin_id: self.plugin_id.to_string(),
                    max_concurrency: cfg.max_concurrency,
                });
            }
        };

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(WasmPluginError::Timeout {
                timeout: effective.timeout,
            });
        }

        let exec_limits = EffectiveLimits {
            timeout: remaining,
            ..effective
        };

        // Shared cancellation flag ensures a queued `spawn_blocking` task skips
        // WASM execution if the async deadline expires before it even starts.
        let cancelled = Arc::new(AtomicBool::new(false));
        let task_cancelled = Arc::clone(&cancelled);
        let plugin = self.clone();

        let join_handle = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if task_cancelled.load(Ordering::Acquire) {
                return Err(WasmPluginError::Timeout {
                    timeout: effective.timeout,
                });
            }
            plugin.execute_isolated(&input_json, exec_limits)
        });

        match tokio::time::timeout_at(deadline, join_handle).await {
            Ok(Ok(Ok(result))) => Ok(result),
            Ok(Ok(Err(WasmPluginError::Timeout { .. }))) => Err(WasmPluginError::Timeout {
                timeout: effective.timeout,
            }),
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(join_err)) => Err(WasmPluginError::RuntimeError(format!(
                "wasm blocking task failed: {join_err}"
            ))),
            Err(_elapsed) => {
                cancelled.store(true, Ordering::Release);
                // The running WASM instance is also armed with Wasmtime epoch
                // interruption for `remaining`, so it will trap and drop its permit.
                Err(WasmPluginError::Timeout {
                    timeout: effective.timeout,
                })
            }
        }
    }

    /// Synchronously invoke `on_hook` with a typed [`HookRequest`].
    ///
    /// Uses non-blocking permit acquisition (`try_acquire_owned`) so calling from
    /// synchronous contexts cannot deadlock. Async callers should prefer
    /// [`Self::invoke_async`].
    pub fn invoke_sync(
        &self,
        request: &HookRequest,
        overrides: Option<InvocationLimits>,
    ) -> Result<HookInvocationResult, WasmPluginError> {
        let input_json = serde_json::to_string(request)
            .map_err(|e| WasmPluginError::SerializationError(e.to_string()))?;

        let raw = self.invoke_raw_json_sync(&input_json, overrides)?;
        let response: HookResponse = serde_json::from_str(&raw.output_json)
            .map_err(|e| WasmPluginError::InvalidOutputJson(e.to_string()))?;

        Ok(HookInvocationResult {
            response,
            raw_output_bytes: raw.raw_output_bytes,
            fuel_consumed: raw.fuel_consumed,
            elapsed: raw.elapsed,
        })
    }

    /// Synchronously invoke `on_hook` with a raw UTF-8 JSON string payload.
    pub fn invoke_raw_json_sync(
        &self,
        input_json: &str,
        overrides: Option<InvocationLimits>,
    ) -> Result<RawJsonResult, WasmPluginError> {
        let cfg = &self.runtime.inner.config;
        let effective = resolve_limits(cfg, overrides.as_ref())?;

        if input_json.len() > effective.max_input_bytes {
            return Err(WasmPluginError::InputTooLarge {
                actual: input_json.len(),
                limit: effective.max_input_bytes,
            });
        }

        let _permit = self.concurrency.try_acquire().map_err(|_| {
            WasmPluginError::ConcurrencyLimitExceeded {
                plugin_id: self.plugin_id.to_string(),
                max_concurrency: cfg.max_concurrency,
            }
        })?;

        self.execute_isolated(input_json, effective)
    }

    /// Core sandboxed execution path: creates a brand-new `Store` and `Instance`
    /// with zero linked host imports, executes the JSON string ABI, and drops
    /// all guest state upon return.
    fn execute_isolated(
        &self,
        input_json: &str,
        limits: EffectiveLimits,
    ) -> Result<RawJsonResult, WasmPluginError> {
        let started = Instant::now();
        let cfg = &self.runtime.inner.config;
        let engine = &self.runtime.inner.engine;

        // 1. Fresh Store + StoreLimits (per-invocation memory/table/instance isolation).
        let state = SandboxStoreState {
            limits: cfg.build_store_limits(),
        };
        let mut store = Store::new(engine, state);
        store.limiter(|s| &mut s.limits);

        // 2. Arm both deterministic fuel metering and wall-clock epoch interruption.
        store
            .set_fuel(limits.fuel_budget)
            .map_err(|e| map_wasmtime_error(e, limits.fuel_budget, limits.timeout))?;
        let epoch_ticks = timeout_to_epoch_ticks(limits.timeout, cfg.epoch_tick_interval);
        store.set_epoch_deadline(epoch_ticks);
        store.epoch_deadline_trap();

        // 3. Instantiate with an EMPTY Linker (zero WASI, zero network/FS/host imports).
        let linker = Linker::new(engine);
        let instance = linker
            .instantiate(&mut store, &self.module)
            .map_err(|e| map_instantiation_error(e, limits.fuel_budget, limits.timeout))?;

        // 4. Resolve ABI exports.
        let memory: Memory =
            instance
                .get_memory(&mut store, EXPORT_MEMORY)
                .ok_or(WasmPluginError::MissingExport {
                    name: EXPORT_MEMORY,
                    expected: "linear memory",
                })?;

        let alloc_fn = instance
            .get_typed_func::<i32, i32>(&mut store, EXPORT_ALLOC)
            .map_err(|_| WasmPluginError::InvalidExportSignature {
                name: EXPORT_ALLOC,
                expected: "(i32) -> (i32)",
            })?;

        let dealloc_fn = instance
            .get_typed_func::<(i32, i32), ()>(&mut store, EXPORT_DEALLOC)
            .map_err(|_| WasmPluginError::InvalidExportSignature {
                name: EXPORT_DEALLOC,
                expected: "(i32, i32) -> ()",
            })?;

        let on_hook_fn = instance
            .get_typed_func::<(i32, i32), i64>(&mut store, EXPORT_ON_HOOK)
            .map_err(|_| WasmPluginError::InvalidExportSignature {
                name: EXPORT_ON_HOOK,
                expected: "(i32, i32) -> (i64)",
            })?;

        // 5. Allocate input buffer in guest linear memory and write UTF-8 JSON bytes.
        let input_bytes = input_json.as_bytes();
        let input_len_i32 = i32::try_from(input_bytes.len()).map_err(|_| {
            WasmPluginError::InputTooLarge {
                actual: input_bytes.len(),
                limit: limits.max_input_bytes,
            }
        })?;

        let in_ptr_i32 = alloc_fn
            .call(&mut store, input_len_i32)
            .map_err(|e| map_wasmtime_error(e, limits.fuel_budget, limits.timeout))?;
        let in_ptr = in_ptr_i32 as u32 as usize;

        if !input_bytes.is_empty() {
            if in_ptr == 0 {
                return Err(WasmPluginError::AllocationFailed {
                    requested: input_bytes.len(),
                });
            }
            validate_memory_range(&memory, &store, in_ptr, input_bytes.len()).map_err(|_| {
                WasmPluginError::AllocationFailed {
                    requested: input_bytes.len(),
                }
            })?;
            memory
                .write(&mut store, in_ptr, input_bytes)
                .map_err(|e| WasmPluginError::MemoryOutOfBounds(e.to_string()))?;
        }

        // 6. Execute guest hook entrypoint.
        let packed_out = on_hook_fn
            .call(&mut store, (in_ptr_i32, input_len_i32))
            .map_err(|e| map_wasmtime_error(e, limits.fuel_budget, limits.timeout))?;

        let (out_ptr_u32, out_len_u32) = unpack_ptr_len(packed_out);
        let out_ptr = out_ptr_u32 as usize;
        let out_len = out_len_u32 as usize;

        if packed_out == 0 {
            return Err(WasmPluginError::AbiViolation(
                "on_hook returned 0 (null pointer and zero length)".to_string(),
            ));
        }

        // 7. Enforce output size ceiling BEFORE allocating host memory (prevents OOM DoS).
        if out_len > limits.max_output_bytes {
            return Err(WasmPluginError::OutputTooLarge {
                actual: out_len,
                limit: limits.max_output_bytes,
            });
        }
        if out_len > 0 && out_ptr == 0 {
            return Err(WasmPluginError::AbiViolation(
                "on_hook returned null output pointer with non-zero length".to_string(),
            ));
        }

        validate_memory_range(&memory, &store, out_ptr, out_len)?;

        // 8. Copy output bytes from guest linear memory into host buffer.
        let mut out_buf = vec![0u8; out_len];
        if out_len > 0 {
            memory
                .read(&store, out_ptr, &mut out_buf)
                .map_err(|e| WasmPluginError::MemoryOutOfBounds(e.to_string()))?;
        }

        // 9. Best-effort guest deallocation (store will be dropped right after anyway).
        if !input_bytes.is_empty() && in_ptr != 0 {
            if let Err(err) = dealloc_fn.call(&mut store, (in_ptr_i32, input_len_i32)) {
                warn!(
                    plugin_id = %self.plugin_id,
                    error = %err,
                    "guest dealloc(input) failed; ignoring because store is being dropped"
                );
            }
        }
        if out_len > 0 && out_ptr != 0 {
            // Avoid double-free if guest reused input buffer in place.
            if out_ptr != in_ptr || out_len != input_bytes.len() {
                if let Err(err) = dealloc_fn.call(&mut store, (out_ptr_u32 as i32, out_len_u32 as i32)) {
                    warn!(
                        plugin_id = %self.plugin_id,
                        error = %err,
                        "guest dealloc(output) failed; ignoring because store is being dropped"
                    );
                }
            }
        }

        // 10. Compute telemetry and validate UTF-8 output.
        let remaining_fuel = store.get_fuel().unwrap_or(0);
        let fuel_consumed = limits.fuel_budget.saturating_sub(remaining_fuel);
        let elapsed = started.elapsed();

        let output_json = String::from_utf8(out_buf)
            .map_err(|e| WasmPluginError::InvalidOutputJson(format!("output is not UTF-8: {e}")))?;

        debug!(
            plugin_id = %self.plugin_id,
            fuel_consumed,
            output_bytes = output_json.len(),
            elapsed_us = elapsed.as_micros(),
            "wasm plugin invocation completed"
        );

        Ok(RawJsonResult {
            raw_output_bytes: output_json.len(),
            output_json,
            fuel_consumed,
            elapsed,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct EffectiveLimits {
    fuel_budget: u64,
    timeout: Duration,
    max_input_bytes: usize,
    max_output_bytes: usize,
}

fn resolve_limits(
    cfg: &WasmSandboxConfig,
    overrides: Option<&InvocationLimits>,
) -> Result<EffectiveLimits, WasmPluginError> {
    let fuel_budget = overrides
        .and_then(|o| o.fuel_budget)
        .map(|v| v.min(cfg.default_fuel_budget))
        .unwrap_or(cfg.default_fuel_budget);
    if fuel_budget == 0 {
        return Err(WasmPluginError::InvalidConfig(
            "invocation fuel_budget must be greater than 0".to_string(),
        ));
    }

    let timeout = overrides
        .and_then(|o| o.timeout)
        .map(|v| v.min(cfg.default_timeout))
        .unwrap_or(cfg.default_timeout);
    if timeout.is_zero() {
        return Err(WasmPluginError::InvalidConfig(
            "invocation timeout must be non-zero".to_string(),
        ));
    }

    let max_input_bytes = overrides
        .and_then(|o| o.max_input_bytes)
        .map(|v| v.min(cfg.max_input_bytes))
        .unwrap_or(cfg.max_input_bytes);
    if max_input_bytes == 0 {
        return Err(WasmPluginError::InvalidConfig(
            "invocation max_input_bytes must be greater than 0".to_string(),
        ));
    }

    let max_output_bytes = overrides
        .and_then(|o| o.max_output_bytes)
        .map(|v| v.min(cfg.max_output_bytes))
        .unwrap_or(cfg.max_output_bytes);
    if max_output_bytes == 0 {
        return Err(WasmPluginError::InvalidConfig(
            "invocation max_output_bytes must be greater than 0".to_string(),
        ));
    }

    Ok(EffectiveLimits {
        fuel_budget,
        timeout,
        max_input_bytes,
        max_output_bytes,
    })
}

fn validate_memory_range(
    memory: &Memory,
    store: &Store<SandboxStoreState>,
    ptr: usize,
    len: usize,
) -> Result<(), WasmPluginError> {
    let mem_size = memory.data_size(store);
    let end = ptr.checked_add(len).ok_or_else(|| {
        WasmPluginError::MemoryOutOfBounds(format!(
            "pointer overflow: ptr={ptr}, len={len}"
        ))
    })?;
    if end > mem_size {
        return Err(WasmPluginError::MemoryOutOfBounds(format!(
            "range {ptr}..{end} exceeds guest linear memory size ({mem_size} bytes)"
        )));
    }
    Ok(())
}

fn map_instantiation_error(
    err: wasmtime::Error,
    fuel_budget: u64,
    timeout: Duration,
) -> WasmPluginError {
    let mapped = map_wasmtime_error(err, fuel_budget, timeout);
    match mapped {
        WasmPluginError::RuntimeError(msg) => WasmPluginError::InstantiationError(msg),
        other => other,
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pack_unpack_ptr_len() {
        let cases = [
            (0u32, 0u32),
            (1024u32, 53u32),
            (65_536u32, 262_144u32),
            (u32::MAX, 0u32),
            (0u32, u32::MAX),
            (u32::MAX, u32::MAX),
        ];
        for (ptr, len) in cases {
            let packed = pack_ptr_len(ptr, len);
            assert_eq!(unpack_ptr_len(packed), (ptr, len));
        }
    }

    #[test]
    fn test_config_validation() {
        assert!(WasmSandboxConfig::default().validate().is_ok());

        let mut bad_mem = WasmSandboxConfig::default();
        bad_mem.max_memory_bytes = 1024;
        assert!(matches!(
            bad_mem.validate(),
            Err(WasmPluginError::InvalidConfig(_))
        ));

        let mut bad_fuel = WasmSandboxConfig::default();
        bad_fuel.default_fuel_budget = 0;
        assert!(matches!(
            bad_fuel.validate(),
            Err(WasmPluginError::InvalidConfig(_))
        ));

        let mut bad_timeout = WasmSandboxConfig::default();
        bad_timeout.default_timeout = Duration::ZERO;
        assert!(matches!(
            bad_timeout.validate(),
            Err(WasmPluginError::InvalidConfig(_))
        ));

        let mut bad_concurrency = WasmSandboxConfig::default();
        bad_concurrency.max_concurrency = 0;
        assert!(matches!(
            bad_concurrency.validate(),
            Err(WasmPluginError::InvalidConfig(_))
        ));

        let mut bad_tables_zero = WasmSandboxConfig::default();
        bad_tables_zero.max_tables = 0;
        assert!(matches!(
            bad_tables_zero.validate(),
            Err(WasmPluginError::InvalidConfig(_))
        ));

        let mut bad_tables_high = WasmSandboxConfig::default();
        bad_tables_high.max_tables = MAX_TABLES_CAP + 1;
        assert!(matches!(
            bad_tables_high.validate(),
            Err(WasmPluginError::InvalidConfig(_))
        ));

        let mut bad_table_elems_zero = WasmSandboxConfig::default();
        bad_table_elems_zero.max_table_elements = 0;
        assert!(matches!(
            bad_table_elems_zero.validate(),
            Err(WasmPluginError::InvalidConfig(_))
        ));

        let mut bad_table_elems_high = WasmSandboxConfig::default();
        bad_table_elems_high.max_table_elements = MAX_TABLE_ELEMENTS_CAP + 1;
        assert!(matches!(
            bad_table_elems_high.validate(),
            Err(WasmPluginError::InvalidConfig(_))
        ));

        let mut bad_module_zero = WasmSandboxConfig::default();
        bad_module_zero.max_module_bytes = 0;
        assert!(matches!(
            bad_module_zero.validate(),
            Err(WasmPluginError::InvalidConfig(_))
        ));

        let mut bad_module_high = WasmSandboxConfig::default();
        bad_module_high.max_module_bytes = MAX_MODULE_BYTES_CAP + 1;
        assert!(matches!(
            bad_module_high.validate(),
            Err(WasmPluginError::InvalidConfig(_))
        ));

        let mut bad_epoch_low = WasmSandboxConfig::default();
        bad_epoch_low.epoch_tick_interval = Duration::from_micros(10);
        assert!(matches!(
            bad_epoch_low.validate(),
            Err(WasmPluginError::InvalidConfig(_))
        ));

        let mut bad_epoch_high = WasmSandboxConfig::default();
        bad_epoch_high.default_timeout = Duration::from_secs(10);
        bad_epoch_high.epoch_tick_interval = MAX_EPOCH_TICK_INTERVAL + Duration::from_millis(1);
        assert!(matches!(
            bad_epoch_high.validate(),
            Err(WasmPluginError::InvalidConfig(_))
        ));

        let mut bad_epoch_gt_timeout = WasmSandboxConfig::default();
        bad_epoch_gt_timeout.default_timeout = Duration::from_millis(5);
        bad_epoch_gt_timeout.epoch_tick_interval = Duration::from_millis(10);
        assert!(matches!(
            bad_epoch_gt_timeout.validate(),
            Err(WasmPluginError::InvalidConfig(_))
        ));
    }

    #[test]
    fn test_resolve_limits_tighten_only() {
        let cfg = WasmSandboxConfig::default();

        // Attempting to relax any budget above config ceilings must clamp via min.
        let relaxed = InvocationLimits {
            fuel_budget: Some(cfg.default_fuel_budget.saturating_mul(10)),
            timeout: Some(cfg.default_timeout * 10),
            max_input_bytes: Some(cfg.max_input_bytes * 4),
            max_output_bytes: Some(cfg.max_output_bytes * 4),
        };
        let eff = resolve_limits(&cfg, Some(&relaxed)).expect("clamped limits valid");
        assert_eq!(eff.fuel_budget, cfg.default_fuel_budget);
        assert_eq!(eff.timeout, cfg.default_timeout);
        assert_eq!(eff.max_input_bytes, cfg.max_input_bytes);
        assert_eq!(eff.max_output_bytes, cfg.max_output_bytes);

        // Tightening below config ceilings must take effect.
        let tightened = InvocationLimits {
            fuel_budget: Some(50_000),
            timeout: Some(Duration::from_millis(3)),
            max_input_bytes: Some(1024),
            max_output_bytes: Some(512),
        };
        let eff = resolve_limits(&cfg, Some(&tightened)).expect("tightened limits valid");
        assert_eq!(eff.fuel_budget, 50_000);
        assert_eq!(eff.timeout, Duration::from_millis(3));
        assert_eq!(eff.max_input_bytes, 1024);
        assert_eq!(eff.max_output_bytes, 512);

        // Zero overrides must still be rejected.
        assert!(matches!(
            resolve_limits(
                &cfg,
                Some(&InvocationLimits {
                    fuel_budget: Some(0),
                    ..Default::default()
                })
            ),
            Err(WasmPluginError::InvalidConfig(_))
        ));
        assert!(matches!(
            resolve_limits(
                &cfg,
                Some(&InvocationLimits {
                    timeout: Some(Duration::ZERO),
                    ..Default::default()
                })
            ),
            Err(WasmPluginError::InvalidConfig(_))
        ));
    }

    #[test]
    fn test_timeout_to_epoch_ticks() {
        assert_eq!(
            timeout_to_epoch_ticks(Duration::from_millis(10), Duration::from_millis(1)),
            11
        );
        assert_eq!(
            timeout_to_epoch_ticks(Duration::from_millis(1), Duration::from_millis(5)),
            2
        );
        assert_eq!(
            timeout_to_epoch_ticks(Duration::from_millis(11), Duration::from_millis(5)),
            4
        );
    }

    #[test]
    fn test_hook_envelope_serde_roundtrip() {
        let req = HookRequest::new(
            "model.resolve",
            "req_123",
            Duration::from_millis(5),
            serde_json::json!({ "model": "gpt-4o" }),
        );
        let serialized = serde_json::to_string(&req).expect("serialize HookRequest");
        let parsed: HookRequest = serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(parsed, req);

        let resp_json = r#"{"action":"reject","error":{"status":403,"code":"policy_denied","message":"blocked"}}"#;
        let resp: HookResponse = serde_json::from_str(resp_json).expect("deserialize HookResponse");
        assert_eq!(resp.action, HookAction::Reject);
        assert_eq!(resp.error.as_ref().and_then(|e| e.status), Some(403));
    }

    #[test]
    fn test_reject_invalid_binary_bytes() {
        let runtime = WasmRuntime::new(WasmSandboxConfig::default()).expect("runtime init");
        let err = runtime
            .compile_binary("broken.plugin", b"not-a-valid-wasm-binary")
            .expect_err("invalid binary must fail");
        assert!(matches!(err, WasmPluginError::CompileError(_)));
    }

    #[test]
    fn test_reject_oversized_module_before_compile() {
        let mut cfg = WasmSandboxConfig::default();
        cfg.max_module_bytes = 64;
        let runtime = WasmRuntime::new(cfg).expect("runtime init");
        let oversized = vec![0u8; 65];

        let err_bin = runtime
            .compile_binary("oversized.bin", &oversized)
            .expect_err("oversized binary must fail before compile");
        assert_eq!(
            err_bin,
            WasmPluginError::ModuleTooLarge {
                actual: 65,
                limit: 64,
            }
        );
        assert_eq!(err_bin.error_code(), "module_too_large");
        assert!(err_bin.is_resource_exhaustion());

        let err_wat = runtime
            .compile_wat_or_wasm("oversized.wat", &oversized)
            .expect_err("oversized source must fail before compile");
        assert_eq!(
            err_wat,
            WasmPluginError::ModuleTooLarge {
                actual: 65,
                limit: 64,
            }
        );
    }

    /// WAT-based sandbox verification tests.
    ///
    /// Note: Compiling `.wat` text via `compile_wat_or_wasm` requires `wasmtime`'s
    /// `wat` feature (enabled by default in `wasmtime` and documented in
    /// `docs/plugin-wasm.md`).
    mod wat_tests {
        use super::*;

        /// Minimal valid plugin: verifies the input starts with '{' (0x7B) and
        /// returns `{"action":"continue","patch":{"model":"gpt-4o-mini"}}` (53 bytes).
        const WAT_MODEL_REWRITE: &str = r#"
            (module
                (memory (export "memory") 1)
                (global $bump (mut i32) (i32.const 4096))
                (data (i32.const 1024) "{\"action\":\"continue\",\"patch\":{\"model\":\"gpt-4o-mini\"}}")

                (func (export "alloc") (param $len i32) (result i32)
                    (local $ptr i32)
                    (local.set $ptr (global.get $bump))
                    (global.set $bump (i32.add (local.get $ptr) (local.get $len)))
                    (local.get $ptr)
                )

                (func (export "dealloc") (param i32 i32))

                (func (export "on_hook") (param $ptr i32) (param $len i32) (result i64)
                    ;; Verify host wrote a JSON object starting with '{' (ASCII 123)
                    (if (i32.ne (i32.load8_u (local.get $ptr)) (i32.const 123))
                        (then (unreachable))
                    )
                    (i64.or
                        (i64.shl (i64.const 1024) (i64.const 32))
                        (i64.const 53)
                    )
                )
            )
        "#;

        /// Stateful-attempting plugin: increments a WASM global counter on each call
        /// and patches the digit at offset 1024 + 37 = 1061 in:
        /// `{"action":"observe","state":{"count":0}}` (40 bytes).
        const WAT_STATEFUL_COUNTER: &str = r#"
            (module
                (memory (export "memory") 1)
                (global $bump (mut i32) (i32.const 4096))
                (global $counter (mut i32) (i32.const 0))
                (data (i32.const 1024) "{\"action\":\"observe\",\"state\":{\"count\":0}}")

                (func (export "alloc") (param $len i32) (result i32)
                    (local $ptr i32)
                    (local.set $ptr (global.get $bump))
                    (global.set $bump (i32.add (local.get $ptr) (local.get $len)))
                    (local.get $ptr)
                )

                (func (export "dealloc") (param i32 i32))

                (func (export "on_hook") (param i32 i32) (result i64)
                    (global.set $counter (i32.add (global.get $counter) (i32.const 1)))
                    ;; Write ASCII '0' + counter at offset 1024 + 37 = 1061
                    (i32.store8 (i32.const 1061) (i32.add (i32.const 48) (global.get $counter)))
                    (i64.or
                        (i64.shl (i64.const 1024) (i64.const 32))
                        (i64.const 40)
                    )
                )
            )
        "#;

        /// Malicious plugin trying to import WASI `fd_write`.
        const WAT_WASI_IMPORT: &str = r#"
            (module
                (import "wasi_snapshot_preview1" "fd_write"
                    (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (func (export "alloc") (param i32) (result i32) (i32.const 1024))
                (func (export "dealloc") (param i32 i32))
                (func (export "on_hook") (param i32 i32) (result i64) (i64.const 0))
            )
        "#;

        /// Malicious plugin with an infinite loop in `on_hook`.
        const WAT_INFINITE_LOOP: &str = r#"
            (module
                (memory (export "memory") 1)
                (func (export "alloc") (param i32) (result i32) (i32.const 1024))
                (func (export "dealloc") (param i32 i32))
                (func (export "on_hook") (param i32 i32) (result i64)
                    (loop $forever
                        (br $forever)
                    )
                    (i64.const 0)
                )
            )
        "#;

        /// Malicious plugin attempting unbounded linear memory growth.
        const WAT_MEMORY_BOMB: &str = r#"
            (module
                (memory (export "memory") 1)
                (func (export "alloc") (param i32) (result i32) (i32.const 1024))
                (func (export "dealloc") (param i32 i32))
                (func (export "on_hook") (param i32 i32) (result i64)
                    (drop (memory.grow (i32.const 64)))
                    (i64.const 0)
                )
            )
        "#;

        /// Malicious plugin claiming a 10 MiB output buffer in the packed return value.
        const WAT_HUGE_OUTPUT_CLAIM: &str = r#"
            (module
                (memory (export "memory") 1)
                (func (export "alloc") (param i32) (result i32) (i32.const 1024))
                (func (export "dealloc") (param i32 i32))
                (func (export "on_hook") (param i32 i32) (result i64)
                    (i64.or
                        (i64.shl (i64.const 1024) (i64.const 32))
                        (i64.const 10485760)
                    )
                )
            )
        "#;

        /// Malicious plugin triggering deep recursion / stack overflow.
        const WAT_STACK_OVERFLOW: &str = r#"
            (module
                (memory (export "memory") 1)
                (func (export "alloc") (param i32) (result i32) (i32.const 1024))
                (func (export "dealloc") (param i32 i32))
                (func $recurse (param i32) (result i32)
                    (i32.add (i32.const 1) (call $recurse (local.get 0)))
                )
                (func (export "on_hook") (param i32 i32) (result i64)
                    (drop (call $recurse (i32.const 1)))
                    (i64.const 0)
                )
            )
        "#;

        #[test]
        fn test_wat_valid_json_hook_roundtrip() {
            let runtime = WasmRuntime::new(WasmSandboxConfig::default()).expect("runtime init");
            let plugin = runtime
                .compile_wat_or_wasm("com.test.model-rewrite", WAT_MODEL_REWRITE)
                .expect("compile valid wat");

            let req = HookRequest::new(
                "model.resolve",
                "req_001",
                Duration::from_millis(10),
                serde_json::json!({ "model": "gpt-4o" }),
            );
            let result = plugin.invoke_sync(&req, None).expect("invoke_sync");
            assert_eq!(result.response.action, HookAction::Continue);
            assert_eq!(
                result.response.patch,
                Some(serde_json::json!({ "model": "gpt-4o-mini" }))
            );
            assert!(result.fuel_consumed > 0);
            assert_eq!(result.raw_output_bytes, 53);
        }

        #[test]
        fn test_wat_instance_isolation_between_calls() {
            let runtime = WasmRuntime::new(WasmSandboxConfig::default()).expect("runtime init");
            let plugin = runtime
                .compile_wat_or_wasm("com.test.counter", WAT_STATEFUL_COUNTER)
                .expect("compile counter wat");

            let req = HookRequest::new(
                "request.normalized",
                "req_iso",
                Duration::from_millis(10),
                serde_json::json!({}),
            );

            let first = plugin.invoke_sync(&req, None).expect("first call");
            let second = plugin.invoke_sync(&req, None).expect("second call");

            assert_eq!(first.response.action, HookAction::Observe);
            assert_eq!(first.response.state, Some(serde_json::json!({ "count": 1 })));
            // Fresh Store + Instance per call guarantees global state does not leak.
            assert_eq!(
                second.response.state,
                Some(serde_json::json!({ "count": 1 }))
            );
        }

        #[test]
        fn test_wat_rejects_wasi_import() {
            let runtime = WasmRuntime::new(WasmSandboxConfig::default()).expect("runtime init");
            let err = runtime
                .compile_wat_or_wasm("com.evil.wasi", WAT_WASI_IMPORT)
                .expect_err("wasi import must be rejected");
            assert_eq!(
                err,
                WasmPluginError::DisallowedImport {
                    module: "wasi_snapshot_preview1".to_string(),
                    name: "fd_write".to_string(),
                }
            );
        }

        #[test]
        fn test_wat_fuel_exhaustion_infinite_loop() {
            let mut cfg = WasmSandboxConfig::default();
            cfg.default_timeout = Duration::from_secs(5);
            let runtime = WasmRuntime::new(cfg).expect("runtime init");
            let plugin = runtime
                .compile_wat_or_wasm("com.evil.loop-fuel", WAT_INFINITE_LOOP)
                .expect("compile loop wat");

            let req = HookRequest::new(
                "prompt.before",
                "req_fuel",
                Duration::from_secs(5),
                serde_json::json!({}),
            );
            let err = plugin
                .invoke_sync(
                    &req,
                    Some(InvocationLimits {
                        fuel_budget: Some(20_000),
                        timeout: Some(Duration::from_secs(5)),
                        ..Default::default()
                    }),
                )
                .expect_err("infinite loop must exhaust fuel");
            assert_eq!(err, WasmPluginError::FuelExhausted { budget: 20_000 });
            assert!(err.is_resource_exhaustion());
            assert!(err.counts_toward_circuit_breaker());
        }

        #[test]
        fn test_wat_epoch_timeout_interruption() {
            let mut cfg = WasmSandboxConfig::default();
            cfg.default_fuel_budget = u64::MAX / 4;
            cfg.default_timeout = Duration::from_millis(50);
            cfg.epoch_tick_interval = Duration::from_millis(1);
            let runtime = WasmRuntime::new(cfg).expect("runtime init");
            let plugin = runtime
                .compile_wat_or_wasm("com.evil.loop-timeout", WAT_INFINITE_LOOP)
                .expect("compile loop wat");

            let req = HookRequest::new(
                "prompt.before",
                "req_timeout",
                Duration::from_millis(15),
                serde_json::json!({}),
            );
            let started = Instant::now();
            let err = plugin
                .invoke_sync(
                    &req,
                    Some(InvocationLimits {
                        // Tightened timeout with large runtime fuel ceiling ensures epoch triggers first.
                        timeout: Some(Duration::from_millis(15)),
                        ..Default::default()
                    }),
                )
                .expect_err("infinite loop must time out via epoch interruption");

            assert!(matches!(err, WasmPluginError::Timeout { .. }), "got {err:?}");
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "epoch interruption took too long: {:?}",
                started.elapsed()
            );
        }

        #[test]
        fn test_wat_memory_limit_exceeded() {
            let mut cfg = WasmSandboxConfig::default();
            cfg.max_memory_bytes = 2 * WASM_PAGE_SIZE; // 128 KiB
            cfg.trap_on_grow_failure = true;
            let runtime = WasmRuntime::new(cfg).expect("runtime init");

            // Dynamic grow exceeding 2 pages must fail with MemoryLimitExceeded.
            let plugin = runtime
                .compile_wat_or_wasm("com.evil.mem-bomb", WAT_MEMORY_BOMB)
                .expect("compile mem bomb");
            let req = HookRequest::new(
                "prompt.before",
                "req_mem",
                Duration::from_millis(50),
                serde_json::json!({}),
            );
            let err = plugin
                .invoke_sync(&req, None)
                .expect_err("memory.grow past limit must fail");
            assert!(
                matches!(err, WasmPluginError::MemoryLimitExceeded(_)),
                "expected MemoryLimitExceeded, got {err:?}"
            );

            // Static initial memory exceeding 2 pages must be rejected at load time.
            let huge_initial_wat = r#"
                (module
                    (memory (export "memory") 16)
                    (func (export "alloc") (param i32) (result i32) (i32.const 1024))
                    (func (export "dealloc") (param i32 i32))
                    (func (export "on_hook") (param i32 i32) (result i64) (i64.const 0))
                )
            "#;
            let load_err = runtime
                .compile_wat_or_wasm("com.evil.static-mem", huge_initial_wat)
                .expect_err("static initial memory past limit must be rejected");
            assert!(matches!(load_err, WasmPluginError::MemoryLimitExceeded(_)));
        }

        #[test]
        fn test_wat_output_too_large_rejected_before_alloc() {
            let mut cfg = WasmSandboxConfig::default();
            cfg.max_output_bytes = 4096;
            let runtime = WasmRuntime::new(cfg).expect("runtime init");
            let plugin = runtime
                .compile_wat_or_wasm("com.evil.huge-out", WAT_HUGE_OUTPUT_CLAIM)
                .expect("compile huge output wat");

            let req = HookRequest::new(
                "response.final",
                "req_out",
                Duration::from_millis(20),
                serde_json::json!({}),
            );
            let err = plugin
                .invoke_sync(&req, None)
                .expect_err("oversized output claim must fail");
            assert_eq!(
                err,
                WasmPluginError::OutputTooLarge {
                    actual: 10_485_760,
                    limit: 4096,
                }
            );
        }

        #[test]
        fn test_wat_stack_overflow() {
            let mut cfg = WasmSandboxConfig::default();
            cfg.max_wasm_stack_bytes = 64 * 1024;
            cfg.default_fuel_budget = 100_000_000;
            cfg.default_timeout = Duration::from_secs(2);
            let runtime = WasmRuntime::new(cfg).expect("runtime init");
            let plugin = runtime
                .compile_wat_or_wasm("com.evil.stack", WAT_STACK_OVERFLOW)
                .expect("compile stack overflow wat");

            let req = HookRequest::new(
                "prompt.before",
                "req_stack",
                Duration::from_secs(2),
                serde_json::json!({}),
            );
            let err = plugin
                .invoke_sync(&req, None)
                .expect_err("infinite recursion must hit stack overflow");
            assert_eq!(err, WasmPluginError::StackOverflow);
        }

        #[tokio::test]
        async fn test_wat_async_invoke() {
            let runtime = WasmRuntime::new(WasmSandboxConfig::default()).expect("runtime init");
            let plugin = runtime
                .compile_wat_or_wasm("com.test.async-rewrite", WAT_MODEL_REWRITE)
                .expect("compile valid wat");

            let req = HookRequest::new(
                "model.resolve",
                "req_async_001",
                Duration::from_millis(20),
                serde_json::json!({ "model": "gpt-4o" }),
            );
            let result = plugin
                .invoke_async(&req, None)
                .await
                .expect("invoke_async");
            assert_eq!(result.response.action, HookAction::Continue);
            assert!(result.fuel_consumed > 0);
        }

        #[tokio::test]
        async fn test_wat_async_timeout_covers_blocking_execution() {
            let mut cfg = WasmSandboxConfig::default();
            cfg.default_fuel_budget = u64::MAX / 4;
            cfg.default_timeout = Duration::from_millis(200);
            // Deliberately coarse epoch tick (200ms -> ~400ms before epoch trap fires)
            // so only `tokio::time::timeout_at` around `spawn_blocking` can return at 20ms.
            cfg.epoch_tick_interval = Duration::from_millis(200);
            let runtime = WasmRuntime::new(cfg).expect("runtime init");
            let plugin = runtime
                .compile_wat_or_wasm("com.evil.async-loop", WAT_INFINITE_LOOP)
                .expect("compile loop wat");

            let req = HookRequest::new(
                "prompt.before",
                "req_async_timeout",
                Duration::from_millis(20),
                serde_json::json!({}),
            );
            let started = Instant::now();
            let err = plugin
                .invoke_async(
                    &req,
                    Some(InvocationLimits {
                        timeout: Some(Duration::from_millis(20)),
                        ..Default::default()
                    }),
                )
                .await
                .expect_err("async invocation must time out around spawn_blocking");

            assert_eq!(
                err,
                WasmPluginError::Timeout {
                    timeout: Duration::from_millis(20),
                }
            );
            assert!(
                started.elapsed() < Duration::from_millis(150),
                "async timeout did not cover spawn_blocking promptly: {:?}",
                started.elapsed()
            );
        }
    }
}
