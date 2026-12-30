---
title: "Extending Arremon: a stable C ABI and a sandboxed WebAssembly host"
date: 2026-12-15
summary: Native modules get an append-only C ABI and manifest verification, while untrusted request logic can run in a capability-limited WebAssembly filter host.
tags: [modules, abi, wasm, security]
---

Arremon keeps its core small by making extensions optional. There are three extension paths: native shared libraries, a WebAssembly filter module, and an external authorization sidecar (`extproc`). The interesting engineering is in the first two, because they sit at opposite ends of the trust and latency spectrum.

## Native modules: an append-only C ABI

Native modules compile only against public headers under `include/arremon/` and export one entry point:

```c
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t host_abi_major,
                                                   uint32_t host_abi_minor);
```

The current revision is `MF_ABI_MAJOR 1`, `MF_ABI_MINOR 14`. The host accepts a module when `abi_major == 1` and `abi_minor <= 14`. Minor revisions are append-only: new fields go at the end of structures, and structure and interface tables begin with `size` and `version` fields so either side can inspect the prefix it understands. Breaking layout or ownership changes require a new `mf_module_entry_v2` symbol. The build contract is intentionally boring:

```sh
cc -O2 -fPIC -fvisibility=hidden -Iinclude -shared \
   -Wl,-z,now -Wl,-z,relro -o libarremon_mod_foo.so foo.c
printf 'name=foo\nsha256=%s\n' \
   "$(sha256sum libarremon_mod_foo.so | cut -d' ' -f1)" \
   > libarremon_mod_foo.so.manifest
```

Modules register interfaces during `init()`: HTTP filters, codecs, crypto providers, load-balancer policies, cache stores and policies, secret providers, session stores, upstream protocol providers, or WebTransport handlers. Filter callbacks cover phases from `TLS_HELLO` through `REQUEST`, `AUTHN`, `AUTHZ`, `REQUEST_BODY`, `UPSTREAM`, `STREAM`, `RESPONSE`, and `LOG`. Request, authn, and authz hooks can pause (`MF_FLOW_PAUSE`), run work on the host offload pool, and resume via `req_resume`; `module_timeout` bounds the wait and returns 504 on expiry.

Ownership is explicit. Allocations crossing the boundary use host allocators or documented buffers. Request and response handles are valid only for the request or connection that created them, except while a paused request awaits `req_resume`. Modules must not retain request pointers after callbacks return, must not call `exit()`, and must catch C++ exceptions at the boundary.

Before loading, Arremon requires a sibling `.manifest` with matching `name=` and `sha256=` by default. An optional Ed25519 `sig=` field is verified against trust keys, and `require_signed_modules 1` rejects unsigned manifests. Libraries are copied to content-addressed paths before `dlopen` so overwriting the original file cannot alter an already-mapped generation. The tradeoff is clear: native modules are trusted code running with worker privileges. A crash takes down one worker, not the master, and the master restarts it.

## WebAssembly: containment for untrusted filters

The optional `wasm` module hosts sandboxed filters. Neither the core binary nor `make modules` links a WebAssembly runtime; no WASM runs unless a `module wasm { ... }` block is configured. Three backends are available:

- **`interpreter`** — a built-in, dependency-free WebAssembly 1.0 MVP subset. It supports `i32`/`i64`, structured control flow, direct calls, locals/globals, integer operations, and bounded linear memory. Floating point, tables and `call_indirect`, bulk memory, SIMD, threads, start functions, and non-function imports are rejected at compile time. Guest exports are `on_request_headers()` and `on_response_headers()` returning flow codes.
- **`component`** — an optional `libarremon_wasmtime.so` helper built with wasmtime 49 and WASI 0.3 / Component Model. Guests implement the `arremon:filter@1.0.0` world defined in `sdk/wit/arremon-filter.wit`, with async hooks such as `on-request-headers` and streaming body chunks.
- **`proxy_wasm`** — a Proxy-Wasm ABI v0.2.x adapter for existing core WASM HTTP filters. Common header/body/local-response/metrics hostcalls are implemented; Envoy-only outbound HTTP, queues, properties, foreign functions, and async stop states are fail-closed stubs.

Capabilities are deny-by-default. The `allow` list gates host calls: `request_headers`, `request_body`, `respond`, `response_headers`, `response_body`, `kv`, `log`, `time`, `metrics`, and `async`. Denied calls return a failure value to the guest rather than trapping. WASI contexts have no filesystem preopens, environment variables, arguments, or network access unless a host capability is explicitly granted.

```nginx
module wasm {
    wasm_path /etc/arremon/filters/filter.wasm
    backend auto
    fuel 200000
    memory_pages 32
    timeout_ms 5000
    max_instances 4
    allow request_headers response_headers log metrics
}
```

Resource limits are part of the contract: `fuel` (default 200,000 per call), `memory_pages` (32 × 64 KiB by default), `max_wasm_bytes` (1 MiB), `timeout_ms` (5,000), and a per-site instance pool (`max_instances`, default 4). Traps, out-of-bounds accesses, fuel exhaustion, and timeouts become filter errors (HTTP 500 or stream denial) with a warning log; poisoned pool slots are discarded and the worker stays alive. With `cache_dir`, Component Model modules are compiled once to `<sha256>.cwasm` and reused on reloads. A `.cwasm` path is deserialized after engine/version validation, so only trusted cache directories should be used: serialized native code is not re-validated as Wasm.

## Choosing between them

Use native modules when you need lowest-latency in-process logic, protocol providers, crypto integration, or direct event-loop access and you trust the code. Use WebAssembly for tenant-supplied or otherwise untrusted request/response logic, accepting the interpreter subset or the optional wasmtime helper and its limits. Use `extproc` when policy already lives in an external service and a separate failure domain is worth a per-request HTTP call. These choices map directly to the table in [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md).

The full contracts are in [`docs/ABI.md`](../ABI.md) and [`docs/WASM.md`](../WASM.md); module configuration and the first-party catalog are in [`docs/MODULES.md`](../MODULES.md), and the SDK templates live under [`sdk/`](../../sdk/README.md). For a concrete modular deployment, see [`examples/with-modules/`](../../examples/with-modules/README.md).
