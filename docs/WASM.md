# WebAssembly Filter Host

The optional `wasm` module hosts sandboxed WebAssembly filters inside Arremon.
It is an optional native module: the core binary and `make modules` do not
link a WebAssembly runtime, and no WASM code runs unless a `module wasm { ... }`
block is configured.

The host supports three backend kinds, selected with
`backend auto|interpreter|component|proxy_wasm` (default `auto`):

| Backend | Runtime | Primary use |
|---|---|---|
| `interpreter` | Built-in dependency-free WebAssembly 1.0 MVP-subset interpreter | Small core `.wasm` filters with no external runtime |
| `component` | Optional `libarremon_wasmtime.so` helper using wasmtime 49 and WASI 0.3 / Component Model | Multi-language filter components built against `arremon:filter@1.0.0` |
| `proxy_wasm` | Proxy-Wasm ABI v0.2.x adapter in the optional helper | Existing Proxy-Wasm HTTP header/body filters |

`auto` selects the component backend for Component Model binaries or
`.cwasm` artifacts, the Proxy-Wasm backend for modules exporting the
Proxy-Wasm filter interface, and the built-in interpreter otherwise.

## Module configuration

The module is configured at global or site scope. Site blocks override
`wasm_path` and numeric limits and add to the capability allowlist.

```nginx
module wasm {
    wasm_path /etc/arremon/filters/filter.wasm
    backend auto
    fuel 200000
    memory_pages 32
    max_wasm_bytes 1048576
    timeout_ms 5000
    max_instances 4
    cache_dir /var/cache/arremon/wasm
    allow request_headers request_body response_headers response_body \
          respond kv log time metrics async
}
```

| Directive | Default | Description |
|---|---:|---|
| `wasm_path <path>` | required | Core `.wasm`, Component Model `.wasm`, or `.cwasm` artifact |
| `backend auto\|interpreter\|component\|proxy_wasm` | `auto` | Backend selection |
| `fuel <n>` | `200000` | Per-call instruction/fuel budget |
| `memory_pages <1..64>` | `32` | Linear memory cap in 64 KiB pages (2 MiB default) |
| `max_wasm_bytes <n>` | `1048576` | Input file size cap (`64..4194304`) |
| `timeout_ms <n>` | `5000` | Component hook wall-clock timeout (`1..600000`) |
| `max_instances <n>` | `4` | Per-site component instance pool cap (`1..64`) |
| `cache_dir <dir>` | unset | Component AOT cache directory (alias `aot_cache_dir`) |
| `allow <cap>...` | none | Additive capability allowlist |

Supported capabilities:

| Capability | Permits guest host calls |
|---|---|
| `request_headers` | Request metadata, header get/set/add/remove/enumeration, path rewrite |
| `request_body` | Bounded buffered request body read and streaming request-body chunk hooks |
| `respond` | Synthetic response and response header mutation |
| `response_headers` | Response status/header access and mutation |
| `response_body` | Buffered response body get/set and streaming response-body chunk hooks |
| `kv` | Shared cross-worker KV get/set/delete/incr |
| `log` | Host log messages |
| `time` | Monotonic time |
| `metrics` | Shared `arremon_module_*` metric updates |
| `async` | Async component `wait-ms` host import |

Capabilities are deny-by-default. Denied host calls return a failure value to
the guest rather than trapping. The `.wasm` or `.cwasm` artifact is loaded in
workers after fork; hot reload follows the normal generation transaction.

## Dependency-free interpreter

`interpreter` implements a compact WebAssembly 1.0 MVP subset so basic core
filters can run without a third-party runtime or toolchain.

- Supported value types: `i32`, `i64`.
- Supported instructions: structured control flow, direct calls,
  locals/globals, integer arithmetic/comparisons/conversions, sign-extension
  operations and bounded linear memory loads/stores/size/grow.
- Rejected at compile time: floating point, tables/`call_indirect`, bulk
  memory, SIMD, threads, start functions and non-function imports.
- Memory is capped by `memory_pages`; every load/store and host-call pointer is
  bounds-checked.
- Each top-level guest call receives a fresh `fuel` budget; call depth is
  bounded.
- Host imports are restricted to a fixed function table in the `arremon`
  namespace and are individually gated by `allow`.
- Guest ABI: optional exports `on_request_headers() -> i32` and
  `on_response_headers() -> i32` return flow values (`0` continue, `1`
  modified, `2` deny, `3` error). Host calls cover request metadata, headers,
  body access, path/method/query/host/client/TLS metadata, `req_respond`,
  shared KV, logging and monotonic time.

## Component Model backend

The optional helper library lives in `modules/wasm/wasmtime/` and links
wasmtime 49 with Component Model, WASI preview 2/3 and fuel accounting.
Build it and the Rust/Proxy-Wasm fixtures with:

```sh
rustup target add wasm32-wasip2 wasm32-unknown-unknown
make module-wasmtime
```

Outputs are written to `build/modules/libarremon_wasmtime.so` and
`build/wasm/`. `ARREMON_WASMTIME_LIB` can point to an alternate helper
location. If the helper is unavailable, interpreter-only configurations
continue to load; component and Proxy-Wasm configurations fail configuration
compile with an explicit diagnostic.

### WIT world (`arremon:filter@1.0.0`)

The authoritative interface is `sdk/wit/arremon-filter.wit`.

Exports (`interface api`) are WASI 0.3 async functions returning
`result<flow, string>`:

- `on-request-headers`
- `on-request-body-chunk(data, end-of-stream)`
- `on-response-headers`
- `on-response-body-chunk(data, end-of-stream)`
- `on-response-end(status, bytes, latency-us)`

Imports (`interface host`) are capability-gated and cover logging, metrics,
shared KV, monotonic time, async `wait-ms`, request metadata/header
enumeration and mutation, path rewrite, buffered request body read, synthetic
response and response headers, response status/header/body access, and
buffered response body replacement.

Requests and responses are bounded by WASI context isolation: no filesystem
preopens, environment variables, arguments or network access are granted by
default. Guests are limited by `memory_pages`, wasmtime store/memory/table
limits, `fuel`, wall-clock `timeout_ms` and the per-site instance pool. Trap,
timeout and fuel exhaustion are contained as filter errors (HTTP 500 or the
appropriate stream denial) with a warning log; poisoned pool instances are
discarded and the worker stays alive.

### Lifecycle and streaming behavior

- `on-request-headers` runs on the worker offload pool while the request is
  paused. The C module snapshots request metadata, headers, body and identity,
  invokes the async guest hook, then replays guest mutations on the
  event-loop thread before `req_resume()`. Slow `wait-ms` calls therefore do
  not block the event loop. The request is bounded by `timeout_ms` and
  `module_timeout`, and is cleaned up on disconnect.
- `on-request-body-chunk` maps to the non-buffered `REQUEST_BODY` phase on
  HTTP/2 and HTTP/3. Guests can replace bytes with an equal-length chunk,
  deny with 403, or abort the stream with an error.
- `on-response-body-chunk` maps to the `STREAM` phase for streaming response
  bodies (SSE, streamed proxy/FastCGI) and supports in-place equal-length
  transforms.
- `on-response-headers` runs on buffered responses and can inspect or replace
  the buffered body through host imports.
- `on-response-end` runs from the request log hook with status, byte count and
  latency.

Component instances are pooled per site and worker (`max_instances`);
one instance is validated at configuration compile.

### AOT cache

When `cache_dir` is set and a Component Model `.wasm` is loaded, the helper
compiles it once to `<sha256>.cwasm` using an atomic temporary-file rename and
reuses the artifact on later loads and reloads. A `.cwasm` path is
deserialized after wasmtime engine/version validation; corrupt or incompatible
artifacts fail configuration compile. Replacing the source `.wasm` produces a
new cache entry. Only trusted paths should be used for `.cwasm` inputs because
serialized native code is not independently sandbox-verifiable.

## Proxy-Wasm adapter

The optional helper includes a Proxy-Wasm ABI v0.2.x adapter for core
WebAssembly modules. It implements the common HTTP filter lifecycle:

`proxy_on_configure`, `proxy_on_vm_start`,
`proxy_on_context_create`, `proxy_on_request_headers`,
`proxy_on_request_body`, `proxy_on_response_headers`,
`proxy_on_response_body`, `proxy_on_log` and `proxy_on_delete`.

Supported host calls include:

- logging and log level;
- monotonic timestamps;
- request/response header map get/add/replace/remove;
- `proxy_send_local_response`;
- streaming body buffer get/set with equal-length transforms;
- metric define/record/increment/get;
- stream continue/close stubs, `proxy_done` and
  `proxy_set_effective_context`.

Guest memory accesses are bounds-checked; host-to-guest buffers allocate
through the guest allocator (`malloc` or `proxy_on_memory_allocate`).
Envoy-only outbound HTTP/gRPC, shared queues/data, properties, foreign
functions and asynchronous `StopIteration` states are linked as fail-closed
stubs. Proxy-Wasm execution is synchronous under fuel accounting; asynchronous
component hooks use the component timeout/offload path.

## SDK and examples

- `sdk/wit/arremon-filter.wit` — WIT world for components.
- `sdk/examples/rust-filter/` — Rust component template implementing all hooks,
  async wait, streaming body transforms, KV/log/metrics and response
  replacement.
- `sdk/examples/js-filter/` — optional jco/ComponentizeJS workflow outline.
- `test/fixtures/` — component and Proxy-Wasm test sources.
- `test/wasm_asm.py` — standard-library interpreter fixtures.

See [`MODULES.md`](MODULES.md) for module loading and trust-model details and
[`ABI.md`](ABI.md) for the native module API.
