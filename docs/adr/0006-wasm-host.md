# ADR 0006: Optional WASM host tier

Status: Partially implemented (dependency-free MVP-subset host). A wasmtime /
WASI 0.3 Component Model backend, AOT `.cwasm` cache and Proxy-Wasm adapter
remain deferred.

## Context

The planned T2 tier is a separate optional native module hosting WebAssembly
plugins with capability allowlists, resource limits and hot reload. It must
stay out of core so the default binary has no wasmtime dependency, and the
module must not gain ambient filesystem, network or environment access.
At the time of implementation no wasmtime C library or Rust crate cache is
available in the build environment, and builds must work offline.

## Decision

Ship `modules/wasm` as a pure-C optional native module with a compact,
dependency-free WebAssembly 1.0 MVP-subset interpreter (`wasm_exec.c/h`).
The module is built by `make modules` and can be built alone with
`make module-wasm`; core never links or loads it unless configured via
`module wasm { ... }`.

Sandbox and limits:

* Guest code executes in an interpreter with no JIT, no host pointers and no
  ambient syscalls. Supported value types are i32/i64; supported instructions
  cover structured control flow (block/loop/if/else/br/br_if/br_table/return),
  direct calls, locals/globals, integer arithmetic/comparisons/conversions,
  sign-extension ops, and bounded linear memory loads/stores/size/grow.
  Floats, tables/`call_indirect`, bulk memory, SIMD, threads, start functions
  and non-function imports are rejected at load time.
* Linear memory is capped by `memory_pages` (1..64 pages, default 16);
  every load/store and hostcall pointer access is bounds-checked.
* Each top-level guest call gets a fresh instruction budget (`fuel`, default
  200000). Call depth is capped at 32; stack and locals are bounded.
* Guest code can only call explicitly imported functions in the `minnow`
  namespace. Imports and their argument/result arity are validated against a
  fixed hostcall table at config-compile time; unknown imports fail the
  config compile with an error.
* Each hostcall is additionally gated by an `allow` capability (for example
  `request_headers`, `response_headers`, `request_body`, `response_body`,
  `respond`, `kv`, `log`, `time`). Denied hostcalls return `-1` to the guest
  rather than trapping; hostcall arguments/pointers are validated and length
  capped. No guest call can reach the filesystem, network, environment or
  raw host memory.
* Traps (unreachable, out-of-bounds, fuel exhaustion, hostcall failure) are
  contained as filter errors (HTTP 500) and logged at warn level; the worker
  stays alive. The `.wasm` file is loaded and validated per worker at compile
  time, and reloads go through the same two-phase all-worker transaction as
  native modules (old instances retire with the generation).
* `wasm_path`, `fuel`, `memory_pages`, `max_wasm_bytes` and `allow` are parsed
  from global/site `module wasm` blocks (site overrides scalars/path; `allow`
  is additive). `wasm_path` must be a regular file within the byte cap.

Guest ABI v0 (documented in `docs/MODULES.md`): optional exports
`on_request_headers() -> i32` and `on_response_headers() -> i32` return
`mf_flow` values; hostcalls cover request/response headers, request/response
bodies (buffered body read/write, bounded), path/method/query/host/client/TLS
metadata, `req_respond`, shared KV, logging and `mono_ms`.

## Deferred / non-goals for this iteration

* Full WASI 0.3 / Component Model WIT world, async streams/futures, Rust/JS
  SDK templates, wasmtime bring-up and `.cwasm` AOT cache. The existing
  `minnow` host ABI is intentionally small and can be mapped behind a future
  wasmtime-backed component host without changing core.
* Streaming guest body-chunk callbacks (`on_request_body_chunk`,
  `on_response_body_chunk`), async guest pause/resume and per-request instance
  pooling beyond one instance per worker/site.
* Proxy-Wasm ABI compatibility. A dedicated adapter can translate Proxy-Wasm
  exports/imports onto this module's host ABI later; it is not claimed now.
* Host metrics API (`metric` import) — the current public host API exposes
  logging and KV, not a metric counter interface.
