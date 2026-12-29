# ADR 0006: Optional WASM host tier

Status: Implemented — dependency-free MVP-subset interpreter plus optional
wasmtime / WASI 0.3 Component Model backend, `.cwasm` AOT cache, async and
streaming guest hooks, and a Proxy-Wasm compatibility adapter.

## Context

The T2 tier is a separate optional native module hosting WebAssembly plugins
with capability allowlists, resource limits and hot reload. It must stay out of
core so the default binary has no wasmtime dependency, and guests must not gain
ambient filesystem, network or environment access.

The default build and `make modules` must remain dependency-free and build
offline. Cargo/Rust and wasmtime are available only in an optional build/CI
lane, so the runtime and fixtures are built by a separate target
(`make module-wasmtime`) whose outputs are loaded dynamically by the T1 `wasm`
module only when a component or Proxy-Wasm filter is configured.

## Decision

### Host module and backends

`modules/wasm` remains a pure-C optional native module built by `make modules`
and `make module-wasm`. It supports three backend kinds selected by the
`backend auto|interpreter|component|proxy_wasm` directive (default `auto`):

* **`interpreter`** — the dependency-free WebAssembly 1.0 MVP-subset
  interpreter (`wasm_exec.c/h`) described in the original decision below. It
  remains the fallback for simple core `.wasm` filters and requires no external
  library. `auto` selects it for core modules that do not import Proxy-Wasm
  hostcalls.
* **`component`** — a WASI 0.3 / Component Model guest built against the WIT
  world `sdk/wit/minnow-filter.wit` (`minnow:filter@1.0.0`). `auto` selects it
  for component binaries or `.cwasm` paths. The native helper
  `libminnow_wasmtime.so` is loaded with `dlopen`; the core binary never links
  wasmtime.
* **`proxy_wasm`** — a core WebAssembly Proxy-Wasm ABI v0.2.x filter translated
  onto the same Minnow host callbacks. `auto` selects it when a core module
  contains the Proxy-Wasm filter exports/imports. A dedicated compatibility
  subset is documented below.

The optional helper crate lives in `modules/wasm/wasmtime/` and links
wasmtime `49.0.7` with the Component Model, async component model, WASI
preview 2/3 support and fuel accounting. `make module-wasmtime` builds it (and
the tiny Rust component/Proxy-Wasm test fixtures) with Cargo. Build artifacts
are emitted to `build/modules/libminnow_wasmtime.so` and `build/wasm/`; the
helper can also be provided through `MINNOW_WASMTIME_LIB`. If the helper is
missing, core and MVP interpreter builds/tests still work and component
filters fail config compile with an explicit install hint.

### Component ABI (`minnow:filter@1.0.0`)

`sdk/wit/minnow-filter.wit` defines:

* exports (`interface api`): async `on-request-headers`,
  `on-request-body-chunk(data, end-of-stream)`, `on-response-headers`,
  `on-response-body-chunk(data, end-of-stream)` and
  `on-response-end(status, bytes, latency-us)`. Every hook is a WASI 0.3
  `async func` returning `result<flow, string>` (body hooks return a
  `chunk-decision` with an optional length-preserving replacement);
* imports (`interface host`): capability-gated logging, metrics, shared KV,
  monotonic time, async `wait-ms`, request metadata/header enumeration and
  mutation, path rewrite, buffered request body read, synthetic response and
  response headers, response status/header/body access, and buffered response
  body replacement.

Each component is compiled once to `<sha256>.cwasm` in `cache_dir` (atomic
temporary-file rename) and reused; a `.cwasm` path is deserialized directly
after wasmtime's engine/config/version validation. Corrupt or incompatible
`.cwasm` input fails config compile; stale cache entries from a `.wasm` source
are transparently recompiled. Only a trusted path should be used for `.cwasm`
input because serialized native code is not sandbox-verifiable independently
of wasmtime.

The helper links the WASI p2/p3 interfaces against an empty `WasiCtx` (no
filesystem preopens, no environment variables, no arguments, no network
addresses allowed by default), plus the Minnow WIT imports. Guests are capped
by `memory_pages` (default 32 pages / 2 MiB, explicitly settable 1..64),
`StoreLimits` table/memory limits, per-call fuel (`fuel`), and wall-clock
`timeout_ms` (async calls). Traps, timeouts and fuel exhaustion are contained
as filter errors (HTTP 500) with a warning log; a poisoned pool slot is
discarded and the worker stays alive.

### Async and streaming hooks

Request header hooks run on the host worker/offload pool. The C module takes
a snapshot of request metadata, headers, body and identity, invokes the
component's async hook through the helper's runtime, then replays guest
mutations (headers/path/respond/response headers) on the event-loop thread
before `req_resume()`. Host imports such as async `wait-ms` therefore never
block the event loop; paused requests obey `module_timeout` and client
disconnect cleanup over HTTP/1.1, HTTP/2 and HTTP/3.

Streaming guest body hooks map to the existing non-buffered host phases:

* `on-request-body-chunk` runs on HTTP/2 and HTTP/3 `REQUEST_BODY` chunks
  (modify bytes in place with unchanged length, or deny with 403);
* `on-response-body-chunk` runs on streaming response bodies (`STREAM` phase,
  SSE/large/streamed proxy and FastCGI responses: in-place same-length
  transform);
* `on-response-headers` runs on buffered response headers and can inspect or
  replace the buffered body through host imports;
* `on-response-end` runs from the request log hook with status/bytes/latency.

Buffered response-body replacement and streaming response-body transforms are
mutually complementary: streaming responses do not pass through the buffered
response header hook in core today, so streaming guests transform headers only
when the core calls the response hook and use `on-response-body-chunk` for
streaming bytes. Component instance pools (`max_instances`, default 4) are
per-site/per-worker; one instance is validated at config compile.

### Proxy-Wasm adapter

The helper includes a Proxy-Wasm ABI v0.2.x core-module adapter that executes
exports such as `proxy_on_configure`, `proxy_on_vm_start`,
`proxy_on_context_create`, `proxy_on_request_headers`, `proxy_on_request_body`,
`proxy_on_response_headers`, `proxy_on_response_body`, `proxy_on_log` and
`proxy_on_delete`. Guest memory accesses are bounds-checked; host-to-guest
buffer results allocate through the guest's exported `malloc` /
`proxy_on_memory_allocate` allocator.

Supported imports: `proxy_log`, `proxy_get_log_level`,
`proxy_get_current_time_nanoseconds`, header map get/add/replace/remove
(request/response maps), `proxy_send_local_response`, streaming body
`proxy_get_buffer_bytes`/`proxy_set_buffer_bytes` (same-length transforms),
metric define/record/increment/get, stream continue/close stubs, `proxy_done`
and `proxy_set_effective_context`. Envoy-only calls (outbound HTTP/gRPC,
shared data/queues, properties, foreign functions, async `StopIteration`
states) are linked as fail-closed stubs returning an error status; asynchronous
Proxy-Wasm pause/resume is not claimed. Proxy exports run synchronously under
fuel accounting; components use the async/timeout path.

### Config, limits and capabilities

Global or site `module wasm { ... }` directives:

* `wasm_path <path>` (required; site overrides global);
* `backend auto|interpreter|component|proxy_wasm`;
* `fuel <instructions>` (default 200000; wasmtime fuel units differ from the
  interpreter but both trap on exhaustion);
* `memory_pages <1..64>` (default **32** pages = 2 MiB; raise for larger
  components);
* `max_wasm_bytes <64..4194304>` (default 1 MiB file cap);
* `cache_dir <dir>` (alias `aot_cache_dir`; component AOT cache);
* `timeout_ms <1..600000>` (default 5000; component hook wall timeout);
* `max_instances <1..64>` (default 4; per-site instance pool cap);
* `allow <cap>...` (additive across global/site; default none):
  `log request_headers request_body response_headers response_body kv time
  respond metrics async`.

Denied host imports return `-1`/`false`/`None` to the guest rather than
trapping; denied capability use never reaches the host. The `.wasm` source or
`.cwasm` artifact is loaded/viewed only inside workers after fork; hot reload
goes through the normal two-phase all-worker module/config transaction and
failed reloads keep the previous generation active.

### Metadata, metrics and SDK

Guest log calls go to the worker log; metric imports register/update shared
metrics rendered as `minnow_module_*`. The repo includes a working Rust
component template (`sdk/examples/rust-filter/`, built for
`wasm32-wasip2`), the WIT world, an example JS outline under
`sdk/examples/js-filter/` (jco/ComponentizeJS workflow, optional toolchain),
and test fixtures for components and Proxy-Wasm under `test/fixtures/` and
`build/wasm/`.

## Original dependency-free interpreter decision (retained)

Ship `modules/wasm` with a compact, dependency-free WebAssembly 1.0
MVP-subset interpreter (`wasm_exec.c/h`) so no wasmtime runtime is required
for basic core filters. Supported value types are i32/i64; supported
instructions cover structured control flow, direct calls, locals/globals,
integer arithmetic/comparisons/conversions, sign-extension ops, and bounded
linear memory loads/stores/size/grow. Floats, tables/`call_indirect`, bulk
memory, SIMD, threads, start functions and non-function imports are rejected at
load time. Linear memory is capped by `memory_pages` (default 32, 1..64);
every load/store and hostcall pointer access is bounds-checked. Each top-level
guest call gets a fresh instruction budget (`fuel`, default 200000); call
depth is capped at 32. Guest code can only call explicitly imported functions
in the `minnow` namespace validated against a fixed hostcall table at compile
time; each hostcall is gated by `allow`. The guest ABI v0 (optional exports
`on_request_headers() -> i32` and `on_response_headers() -> i32`, hostcalls for
headers/body/path/method/query/host/client/TLS, `req_respond`, shared KV,
logging and `mono_ms`) is preserved for backward compatibility with existing
fixtures/tests.

## Consequences and deferred items

* Core `make`/`make modules` stay free of Rust/wasmtime dependencies; optional
  builds add a ~24 MiB helper shared library and require Cargo/network or a
  populated crate cache. The helper is loaded per worker and pinned through
  module generations.
* Component guests can be authored in any language that builds WASI 0.3
  Component Model binaries; Rust is exercised in-tree. Python JS tooling
  (jco/ComponentizeJS) remains an optional external toolchain.
* Proxy-Wasm support targets common HTTP header/body filter modules; Envoy
  control-plane/async-call features are not implemented and fail closed.
* Additional P6 ecosystem modules (cache/session/geo/LB/upstream protocols)
  and incremental module hot-plug admin verbs remain separate backlog items.
