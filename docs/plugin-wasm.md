# Wasmtime WASM 插件沙箱运行时（`plugin-wasm`）

本文档说明 `src/plugin_wasm.rs` 的架构评估、安全模型、JSON 字符串 ABI 约定、`Cargo.toml` 启用方式以及后续向 Wasmtime Component Model / WIT 演进的衔接策略。

对应总设计文档：`~/workspace/audit-briefs/CHAT2API_PLUGIN_DESIGN.md`。

---

## 1. 设计评估与定位

### 为什么先采用 Feature-Gated Core WASM + JSON 字符串 ABI

1. **零默认构建负担**：`wasmtime` 及其 Cranelift 编译后端依赖较重（显著增加首次编译时长与二进制体积）。通过 `plugin-wasm` Cargo feature 默认关闭，并使用文件级 `#![cfg(feature = "plugin-wasm")]`，默认构建完全不拉取、不编译 `wasmtime`。
2. **最小可信计算基（TCB）**：关闭 `wasmtime` 默认特性，仅开启 `std`、`runtime`、`cranelift`（测试/开发另含 `wat`），不引入 `wasmtime-wasi`、`component-model`、`wit-bindgen` 或 `wasm-tools`。
3. **平滑演进到 WIT**：`HookRequest` / `HookResponse` 的 JSON 信封字段（`api_version`、`hook`、`request_id`、`deadline_ms`、`payload`、`action`、`patch`、`state`、`error`）与总设计文档 §4.3 及 WIT `chat2api:plugin@1.0.0` 保持一致。未来在 M1/M2 升级到 Component Model 时，业务侧 Hook Dispatcher 与上层契约无需改动，仅替换底层运行时实现。

### Wasmtime 版本选型

本地环境工具链为 `rustc 1.100.1`（`cargo 1.100.1`），本地 cargo registry 缓存中尚未预置 `wasmtime` crate。

`src/plugin_wasm.rs` 仅使用 Wasmtime 跨版本稳定的核心 API（`Config`、`Engine`、`Module`、`Store`、`StoreLimitsBuilder`、`Linker`、`Instance`、`Memory`、`TypedFunc`、`Trap`、`wasmtime::Error`），且不假设 `wasmtime::Error == anyhow::Error`，因此同时兼容以下两个推荐稳定版本线：

| 版本线 | 定位 | MSRV | 说明 |
|---|---|---:|---|
| **`wasmtime = "36"`**（推荐保守生产） | 官方 LTS 分支 | Rust 1.85 | 长期安全补丁维护，生态稳定 |
| **`wasmtime = "51"`**（最新稳定版） | 最新稳定版（如 `51.0.1`） | Rust 1.97 | 完整支持独立 `wasmtime::Error`（OOM 安全），兼容本地 `rustc 1.100.1` |

---

## 2. Cargo.toml 依赖与启用方式

> 注意：当前阶段未修改 `Cargo.toml` 与 `src/main.rs`。正式接入时按如下步骤启用即可。

### 2.1 在 `Cargo.toml` 添加可选依赖与 Feature

推荐使用 **最小特性集**（避免拉入不必要的组件/GC/缓存依赖），并保留 `wat` 特性以支持单元测试中的 WAT 文本模块：

```toml
[features]
default = []
# 启用 Wasmtime WASM 插件沙箱运行时（默认关闭，不拖慢常规构建）
plugin-wasm = ["dep:wasmtime"]

[dependencies]
# 方案 A：LTS 稳定版（推荐生产保守基线）
wasmtime = { version = "36", optional = true, default-features = false, features = ["std", "runtime", "cranelift", "wat"] }

# 方案 B：最新稳定版（如需最新性能优化与 OOM-safe wasmtime::Error）
# wasmtime = { version = "51", optional = true, default-features = false, features = ["std", "runtime", "cranelift", "wat"] }
```

如果生产发布构建希望进一步裁剪掉 `wat` 文本解析依赖，可拆分为两个 feature：

```toml
[features]
default = []
plugin-wasm = ["dep:wasmtime"]
plugin-wasm-wat = ["plugin-wasm", "wasmtime/wat"]

[dependencies]
wasmtime = { version = "36", optional = true, default-features = false, features = ["std", "runtime", "cranelift"] }
```

（若采用拆分方案，运行 `wat_tests` 需附带 `--features plugin-wasm-wat`。）

### 2.2 在 `src/main.rs` 声明模块

在 `src/main.rs` 顶部添加：

```rust
#[cfg(feature = "plugin-wasm")]
mod plugin_wasm;
```

由于 `src/plugin_wasm.rs` 自身顶部已有 `#![cfg(feature = "plugin-wasm")]`，即使直接写 `mod plugin_wasm;`，在 feature 关闭时该模块也不会参与编译。

### 2.3 构建与测试命令

```bash
# 默认构建（不包含 wasmtime，零额外编译开销）
cargo check

# 启用 WASM 沙箱特性编译检查
cargo check --features plugin-wasm

# 运行包含最小 WAT 沙箱用例的单元测试
cargo test --features plugin-wasm plugin_wasm::tests
```

---

## 3. 沙箱安全模型与资源隔离

`src/plugin_wasm.rs` 落实总设计文档 §4.6 与 §8.1–§8.3 的多层隔离防线：

| 防线维度 | 实现机制 | 默认值 |
|---|---|---|
| **无 WASI / 无网络 / 无文件** | 不引入 `wasmtime-wasi`；加载期遍历 `module.imports()`，**拒绝任何 import**（返回 `DisallowedImport`）；实例化使用空 `Linker::new(&engine)` | 0 imports |
| **指令预算（确定性 CPU 限制）** | `Config::consume_fuel(true)` + 每次调用 `store.set_fuel(budget)`；耗尽触发 `Trap::OutOfFuel` -> `FuelExhausted` | `10_000_000` fuel |
| **壁钟超时中断** | `Config::epoch_interruption(true)` + 独立 `Condvar` 驱动后台线程 `chat2api-wasm-epoch` 周期 `engine.increment_epoch()` + `store.set_epoch_deadline(ticks)` + `store.epoch_deadline_trap()`；超时触发 `Trap::Interrupt` -> `Timeout` | `10 ms`（tick `1 ms`） |
| **线性内存与表限制** | `StoreLimitsBuilder` 限制 `memory_size`、`table_elements`、`instances`、`tables`、`memories`，开启 `trap_on_grow_failure(true)`；加载期额外静态检查 `MemoryType::minimum() * 64KiB <= max_memory_bytes` | 32 MiB 内存 / 1 instance / 1 memory / 2 tables / 10,000 table elements |
| **调用栈与危险提案禁用** | `max_wasm_stack(512 KiB)` 防止递归爆栈；最小特性集默认不启用 `wasmtime/threads` 特性（编译期禁用 Threads 提案，无需且不调用受 `threads` feature 门控的 `Config::wasm_threads`），并在加载期静态拒绝共享内存与 64-bit 内存；显式禁用 `wasm_multi_memory(false)`、`wasm_memory64(false)` | 512 KiB 栈 |
| **编译期模块大小上限** | 在调用 `Module::from_binary` / `Module::new` 前校验 `bytes.len() <= max_module_bytes`（超限返回 `ModuleTooLarge`），防止超大恶意模块在编译/解析期引发 CPU/内存 DoS | 16 MiB（校验区间 `1 B..=64 MiB`） |
| **调用级预算单向收紧** | `InvocationLimits` 中所有覆盖项（`fuel_budget`、`timeout`、`max_input_bytes`、`max_output_bytes`）统一通过 `min` 钳制到 `WasmSandboxConfig` 上限，调用方只能收紧、不得放宽 | Tighten-only (`min`) |
| **实例隔离** | 每次 `invoke` 新建独立 `Store` + `StoreLimits` + `Instance`（仅复用不可变已编译 `Module`），调用结束即销毁，无跨请求全局/堆状态残留，单次 Trap 不污染后续请求 | Per-invocation fresh Store |
| **并发与异步超时隔离** | 每插件 `tokio::sync::Semaphore` 限流；`invoke_async` 使用统一的 `deadline = now + effective.timeout` 配合 `tokio::time::timeout_at` 同时覆盖信号量获取与 `tokio::task::spawn_blocking` 执行阶段，叠加启动前取消标记与 Wasmtime Epoch 中断双重兜底 | 4 并发 / 插件 |
| **I/O 大小防护** | 输入先校验 `<= max_input_bytes` 再调用 `alloc`；输出先校验 `out_len <= max_output_bytes` 且范围在 guest 线性内存内，再在宿主分配 `Vec<u8>`，防止恶意插件返回超大 `out_len` 造成宿主 OOM | 输入 1 MiB / 输出 256 KiB |

### 关于 Epoch Ticker 生命周期与配置区间校验

- `WasmRuntime` 内部使用 `Arc<WasmRuntimeInner>`，每个 `WasmPlugin` 都持有其 `WasmRuntime` 克隆，确保只要仍有插件存活，epoch 计时线程不会提前退出。
- `EpochTicker::drop` 通过 `Mutex<bool>` + `Condvar::notify_all()` 立即唤醒并 `join()` 后台线程，无线程泄漏。
- Tick 换算采用 `ceil(timeout / tick_interval) + 1`（保底多 1 tick），避免调用恰好在下一 tick 到来前数微秒开始时被提前误杀。
- `WasmSandboxConfig::validate()` 在构建引擎前严格校验关键配置区间：
  - `max_tables`：`1..=64`（`MAX_TABLES_CAP`）
  - `max_table_elements`：`1..=1_000_000`（`MAX_TABLE_ELEMENTS_CAP`）
  - `max_module_bytes`：`1..=64 MiB`（`MAX_MODULE_BYTES_CAP`）
  - `epoch_tick_interval`：`100µs..=1s`（防止极小间隔导致后台线程空转占满 CPU 或过大间隔导致超时严重失真），且不得大于 `default_timeout`。

---

## 4. JSON 字符串 ABI 约定

### 4.1 必须导出的 WASM 符号

生产模式调用 `WasmRuntime::compile_binary`（严格要求 `.wasm` 二进制，拒绝 `.wat`）。模块必须**零导入**，且导出以下 4 个符号：

| 导出名 | WASM 类型签名 | 语义 |
|---|---|---|
| `memory` | `(memory ...)` | 32-bit 线性内存，初始页数不得超过 `max_memory_bytes` |
| `alloc` | `(param i32) (result i32)` | 分配 `len` 字节缓冲区，返回非零线性内存偏移 `ptr`；返回 `0` 视为分配失败 |
| `dealloc` | `(param i32 i32)` | 释放 `(ptr, len)` 缓冲区（宿主在读取输出后尽力调用；随后销毁整个 `Store`） |
| `on_hook` | `(param i32 i32) (result i64)` | 接收输入 JSON 的 `(in_ptr, in_len)`，返回打包的 `(out_ptr << 32) | out_len` |

### 4.2 调用时序

1. 宿主将 `HookRequest` 序列化为 UTF-8 JSON，校验 `input.len() <= max_input_bytes`。
2. 宿主调用 `alloc(input_len)` 获取 `in_ptr`，校验 `in_ptr != 0` 且 `in_ptr..in_ptr+input_len` 位于 `memory` 范围内，再调用 `memory.write` 写入输入 JSON。
3. 宿主调用 `on_hook(in_ptr, input_len) -> packed: i64`。
4. 宿主解包：
   - `out_ptr = ((packed as u64) >> 32) as u32`
   - `out_len = ((packed as u64) & 0xFFFF_FFFF) as u32`
5. 若 `packed == 0` 报 `AbiViolation`；若 `out_len > max_output_bytes` 立即报 `OutputTooLarge`（不分配宿主缓冲区）；校验 `out_ptr..out_ptr+out_len` 在 `memory` 边界内后读取 UTF-8 JSON 并反序列化为 `HookResponse`。
6. 宿主尽力调用 `dealloc(in_ptr, in_len)` 与 `dealloc(out_ptr, out_len)`（若插件原地复用输入缓冲区则跳过重复释放），记录 `fuel_consumed` 与 `elapsed`，最后释放 `Store`。

### 4.3 Hook JSON 信封示例

输入（`HookRequest`）：

```json
{
  "api_version": "1.0",
  "hook": "model.resolve",
  "request_id": "req_001",
  "deadline_ms": 10,
  "payload": {
    "model": "gpt-4o"
  }
}
```

输出（`HookResponse`）：

```json
{
  "action": "continue",
  "patch": {
    "model": "gpt-4o-mini"
  }
}
```

支持的 `action` 枚举：`continue`、`reject`、`respond`、`drop`、`terminate`、`observe`。

---

## 5. 错误映射与熔断判定

`WasmPluginError` 将 Wasmtime Trap、资源超限、ABI 违规和序列化错误统一映射为结构化枚举，并提供：

- `error_code(&self) -> &'static str`：用于审计日志与指标采集的稳定错误码。
- `is_resource_exhaustion(&self) -> bool`：标识 `FuelExhausted` / `Timeout` / `MemoryLimitExceeded` / `StackOverflow` / `ConcurrencyLimitExceeded` / `ModuleTooLarge` / `OutputTooLarge`。
- `counts_toward_circuit_breaker(&self) -> bool`：供上层 `HookDispatcher` 熔断器使用（调用方入参超限 `InputTooLarge` 与配置错误不计入插件故障）。

关键 Wasmtime Trap 映射关系：

| Wasmtime 信号 | 映射结果 |
|---|---|
| `Trap::OutOfFuel` | `WasmPluginError::FuelExhausted` |
| `Trap::Interrupt`（Epoch 到期） | `WasmPluginError::Timeout` |
| `Trap::StackOverflow` | `WasmPluginError::StackOverflow` |
| `Trap::MemoryOutOfBounds` | `WasmPluginError::MemoryOutOfBounds` |
| `Trap::AllocationTooLarge` / `StoreLimits` 增长失败 | `WasmPluginError::MemoryLimitExceeded` |
| 其他 `Trap`（如 `UnreachableCodeReached`） | `WasmPluginError::GuestTrap` |

---

## 6. 单元测试覆盖清单

`src/plugin_wasm.rs` 内置两类单元测试：

1. **纯逻辑测试**（不依赖 `wat`）：
   - `test_pack_unpack_ptr_len`：指针长度打包/解包边界值验证。
   - `test_config_validation`：非法配置拦截（内存不足 1 页、0 fuel、0 timeout、0 并发、`max_tables`/`max_table_elements`/`max_module_bytes` 越界、`epoch_tick_interval` 低于 `100µs`/高于 `1s`/大于 `default_timeout`）。
   - `test_resolve_limits_tighten_only`：验证 `InvocationLimits` 仅允许 `min` 收紧，无法放宽 `fuel_budget`、`timeout`、`max_input_bytes`、`max_output_bytes`，并拦截零值。
   - `test_timeout_to_epoch_ticks`：超时到 Epoch tick 的上取整与保护 tick 计算。
   - `test_hook_envelope_serde_roundtrip`：`HookRequest` / `HookResponse` 序列化与 `reject` 结构校验。
   - `test_reject_invalid_binary_bytes`：损坏的 `.wasm` 字节流返回 `CompileError`。
   - `test_reject_oversized_module_before_compile`：超出 `max_module_bytes` 的 `.wasm`/`.wat` 在编译前即返回 `ModuleTooLarge`。
2. **最小 WAT 沙箱集成测试**（`mod wat_tests`，需启用 `wasmtime/wat`）：
   - `test_wat_valid_json_hook_roundtrip`：完整 JSON ABI 往返与模型改写 Patch。
   - `test_wat_instance_isolation_between_calls`：带 mutable global 计数器的插件连续两次调用均返回 `count == 1`，证明无跨请求状态泄漏。
   - `test_wat_rejects_wasi_import`：声明 `wasi_snapshot_preview1::fd_write` 导入的模块在加载期即被拒绝。
   - `test_wat_fuel_exhaustion_infinite_loop`：死循环在低 fuel 预算下触发 `FuelExhausted`。
   - `test_wat_epoch_timeout_interruption`：死循环在极大 fuel 预算 + `15ms` 超时下被后台 Epoch Ticker 中断并返回 `Timeout`。
   - `test_wat_memory_limit_exceeded`：动态 `memory.grow` 与静态过大初始内存均触发 `MemoryLimitExceeded`。
   - `test_wat_output_too_large_rejected_before_alloc`：恶意声明 10 MiB 输出在宿主分配前被 `OutputTooLarge` 拦截。
   - `test_wat_stack_overflow`：无限递归触发 `StackOverflow`。
   - `test_wat_async_invoke`：通过 `tokio::test` 验证异步 `spawn_blocking` + 并发信号量调用链路。
   - `test_wat_async_timeout_covers_blocking_execution`：验证 `invoke_async` 的 `tokio::time::timeout_at` 覆盖 `spawn_blocking` 执行阶段，即使 Epoch tick 间隔较粗也能按调用超时及时返回 `Timeout`。

---

## 7. 后续集成建议

- **宿主内存 RSS 监控**：`StoreLimits` 仅约束 WASM 线性内存/表/实例，不含 Wasmtime 编译缓存与宿主对象，生产部署需配合进程级 RSS 监控（设计文档 §8.2）。
- **预编译缓存与热加载**：已编译的 `wasmtime::Module` 支持 `Module::serialize` / `Engine::deserialize` 落盘缓存，后续可在 `PluginRegistry` 中结合 `ArcSwap` 实现无锁热重载。
- **可控能力扩展（Phase 2）**：若后续需要受限日志或预定义 Service Connector，可在 `WasmRuntime` 中按显式授权白名单向 `Linker` 注入受限 Host Function，并保持默认零导入策略不变。
