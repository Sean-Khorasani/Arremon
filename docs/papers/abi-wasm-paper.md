---
title: "Extending Arremon: A Stable C Module ABI and Sandboxed WebAssembly Filter Host"
subtitle: "Technical Paper — Arremon 0.8.1"
date: "December 2026"
---

# Extending Arremon: A Stable C Module ABI and Sandboxed WebAssembly Filter Host

**Technical Paper — Arremon 0.8.1**  
Project: Arremon · Repository: <https://github.com/Sean-Khorasani/Arremon> · License: Apache-2.0

## Abstract

Arremon exposes two complementary extension mechanisms: a stable, append-only C ABI for trusted native libraries, and an optional native module hosting sandboxed WebAssembly filters through a dependency-free MVP interpreter, a WASI 0.3 Component Model backend and a Proxy-Wasm ABI v0.2.x adapter. This paper describes both interfaces, their request-pipeline integration, staged all-worker generations, host and observability services, WebAssembly capability controls, and trade-offs among native performance, ABI stability, isolation and portability.

## 1. Introduction and Design Goals

Arremon moves optional capabilities into modules: WAF inspection, LLM/MCP guardrails, ACME issuance, OIDC/LDAP authentication, PKCS#11 providers, Vault secrets, Redis sessions, upstream protocols, codecs, caching, load-balancing policies and WebAssembly filters. Two requirements shape the design: trusted native modules must implement low-latency filters and providers without linking internals or rebuilding core, and untrusted logic must run without worker privileges. The native ABI addresses the first; the optional `wasm` host addresses the second.

## 2. The Stable C ABI (v1)

### 2.1 Versioned Entry and Layout Rules

Modules include only public headers in `include/arremon/` and export one entry symbol:

```c
MF_EXPORT const mf_module_desc *
mf_module_entry_v1(uint32_t host_abi_major, uint32_t host_abi_minor);
```

The host passes its revision and the module returns `NULL` if it cannot serve it. Current revision: `MF_ABI_MAJOR 1`, `MF_ABI_MINOR 14`; the host accepts `desc->abi_major == MF_ABI_MAJOR` and `desc->abi_minor <= MF_ABI_MINOR`. Within major 1 revisions are append-only: new fields are appended, and existing fields, signatures and enum values are never reordered or changed. Structures and tables start with `size`/`version` fields so either side can inspect a known prefix. Breaking changes require a new entry symbol (`mf_module_entry_v2`).

The descriptor carries metadata (`id`, `name`, `version`, `description`, `license`, `flags`) and `init`, `shutdown` and optional `configure` callbacks. `init` receives the `mf_host_api` table and returns a module instance; `configure` receives a raw `module <name> { ... }` block and scope (`UINT32_MAX` for global), and filter `compile` builds per-site config from global and site blocks.

### 2.2 Ownership, Handles and Error Model

Opaque handles represent modules, sites, requests and responses. Memory crossing the boundary uses host allocators (`alloc`, `realloc`, `free`, `strdup`, `wipe`); host-allocated memory is freed by the host and module-returned memory uses matching host release functions. Accessor strings last until the next mutation on that request; request/response handles last for the request or connection lifetime, except while a paused request awaits `req_resume`. Modules must not retain request pointers after callbacks, call `exit()`, leak C++ exceptions across the boundary, or export symbols beyond the entry point and optional dependencies. The build uses `-fPIC -fvisibility=hidden`, `-Wl,-z,now` and `-Wl,-z,relro`.

Results use `mf_status` (`OK`, `ERR`, reserved `AGAIN`) and `mf_flow` (`CONTINUE`, `MODIFIED`, `DENY`, `ERROR`, `PAUSE`), with `mf_error { code; char message[256]; }` for errors. `DENY` means the request was answered via `req_respond` or the response replaced; `ERROR` produces a host 500. Request/authn/authz hooks can return `MF_FLOW_PAUSE` while work runs on the offload pool; completion calls `req_resume`. `module_timeout` bounds the wait (504 on expiry), and disconnect/stream reset cancels it. Paused requests work over HTTP/1.1, HTTP/2 and HTTP/3.

## 3. Filter Pipeline and Phases

A module registers filters via `register_filter`; within a phase they run in ascending `priority`. A filter declares a phase bitmask and optional flags such as requiring a buffered request body or permitting response modification.

| Phase | Timing | Representative uses |
|---|---|---|
| `TLS_HELLO` | During handshake after ClientHello parsing | SNI certificate/site selection, ALPN selection, HSM key lookup |
| `REQUEST` | After request parsing and gateway processing, before routing | Access policy, rewriting, WAF request inspection |
| `AUTHN` | Authentication stage | Basic, OIDC/JWT, LDAP, forward-auth |
| `AUTHZ` | After authentication | Claim/group policy, external authorization |
| `REQUEST_BODY` | Per DATA chunk on HTTP/2 and HTTP/3 | Streaming request inspection or equal-length rewrite |
| `UPSTREAM` | After route selection, before backend dispatch | Header mutation, path rewrite, upstream deny |
| `STREAM` | Streaming response bodies and decoded WebSocket frames | SSE/WebSocket policy and in-place transforms |
| `RESPONSE` | Buffered response headers/body | Response inspection, rewriting, DLP |
| `LOG` | Request completion | Access/audit sinks, metrics and telemetry |

Streaming semantics are constrained: `STREAM` HTTP chunks are rewritten in place with unchanged length; WebSocket payloads may change length and are re-encoded preserving FIN, opcode and masking. `REQUEST_BODY` operates on bounded chunks without forcing a buffered body. `TLS_HELLO` receives lowercased SNI and offered ALPN, can choose another loaded listener site on both TLS backends and select ALPN on OpenSSL. `LOG` receives status, bytes and latency.

## 4. Provider Interfaces

Beyond filters, modules register infrastructure providers during `init()`. Each interface is a versioned table with callbacks and follows the same append-only compatibility rules.

| Interface | Selection / registration | Role |
|---|---|---|
| Filter (`mf_filter_ops`) | `register_filter` | Request/response pipeline hooks |
| Load-balancer policy | `register_lb_policy`, `lb_policy` | Select a proxy upstream (`least_conn`, `hash`) |
| Cache store | `register_cache_store`, `cache_store` | Proxy response get/put/delete/purge (`memory`, `disk`) |
| Cache policy | `register_cache_policy`, `cache_policy` | Veto or override caching/TTL before storage |
| Secret provider | `register_secret_provider` | Resolve `scheme:rest` secrets (`vault:`, built-in `file:`, `env:`) |
| Session store | `register_session_store`, `session_store` | Asynchronous get/set/delete for browser sessions |
| Upstream protocol | `register_upstream_protocol`, `upstream <protocol>` | Encode/decode SCGI, uWSGI, AJP backend traffic |
| Codec | `register_codec` | Dynamic compression codecs (`br`, `zstd`) |
| Crypto provider | `register_crypto` | Generic key-URI sign/verify/random/public-key/keygen (PKCS#11) |
| WebTransport handler | `register_wt` | WebTransport stream and datagram callbacks |

Provider callbacks run on the event-loop thread unless their interface permits async/offload execution. Filters, cache and load-balancer policies must not block; session stores return immediately and complete on the event loop with the provider pinned. Crypto-provider callbacks and `TLS_HELLO` filters may run on the offload pool and must synchronise shared state. Module-owned threads start in `init`/`configure` and join in `shutdown`; the blocking HTTP helper is never valid in an event-loop hook.

## 5. Lifecycle and Reload Transactions

Loading is a per-generation all-worker transaction coordinated by the master, which never executes module code. A worker verifies each manifest (hash, optional Ed25519 signature), copies the library to a content-addressed path, opens it with `RTLD_NOW | RTLD_LOCAL`, checks ABI/descriptor, calls `init`, compiles global/per-site config, builds hook plans/TLS contexts and reports readiness in shared memory. If any worker fails, the transaction aborts and the previous generation stays active.

The transaction has three phases: **stage** (prepare and validate the generation in every worker), **commit** (publish at a safe event-loop point only if all acknowledge), and **drain/retire** (requests and connections pin their creating generation; retired generations run `shutdown` and unload after in-flight work completes). Admin verbs expose inventory, validation and lifecycle control (`module list/info/validate/load/unload/reload`, `reload`). Admin-loaded modules form an overlay committed by the same transaction and stay unconfigured until referenced. `arremon -t` validates before deployment (startup also forks a validation child), and `--dump-config` omits raw module blocks.

## 6. Host Services and Observability

Modules reach the host only through the versioned `mf_host_api` table, which provides request/response access and mutation plus:

- **Memory/buffers:** host allocators, reference-counted buffers, per-request state and `wipe`.
- **Async:** event-loop file/timer watchers, `async_submit`, `req_resume`, `req_is_alive` and a bounded offload pool.
- **HTTP clients:** blocking HTTP/1.1 and pooled HTTP/2 (`http_request_ex` supports `http://`, `https://`, `h2c://`, `h2://`, streaming callbacks, timeouts, cancellation) for background/offload contexts.
- **Crypto/secrets:** SHA-256, HMAC-SHA256, random bytes, base64url and `secret_resolve`.
- **Shared state:** a per-instance SHM arena (`module_shm_size`, default 8 MiB) with aligned allocation, offsets and spinlocks; a cross-worker KV store (256-byte values, optional TTL, atomic int64 increment) preserved across reloads.
- **Metrics:** counter, gauge and histogram series with static labels, aggregated across workers and exported as `arremon_module_<name>`.
- **Tracing/audit:** W3C `traceparent`/`tracestate` extraction or generation, upstream injection, request-queryable child spans, and JSONL `audit_event` records in `audit_log`.
- **Admin/logging:** structured log calls and admin command registration.

Modules such as `waf`, `llm_guard`, `ratelimit_shared`, `otel` and `log_http` use these for audit and metrics without private headers. Since SHM/KV span workers, authors must use the provided locks/atomics.

## 7. WebAssembly Host Model

The optional `wasm` module (itself native) hosts filters without adding a WebAssembly dependency to the core, selecting a backend via `backend auto|interpreter|component|proxy_wasm`:

| Backend | Runtime | Model and limits |
|---|---|---|
| `interpreter` | Built-in WebAssembly 1.0 MVP-subset interpreter | i32/i64, structured control flow, direct calls, locals/globals, integer arithmetic, bounded linear memory; rejects floats, tables/`call_indirect`, bulk memory, SIMD, threads, start functions and non-function imports at compile time. Exports `on_request_headers()`/`on_response_headers()` returning flow values. |
| `component` | Optional `libarremon_wasmtime.so` helper using wasmtime 49, WASI 0.3 / Component Model | Implements the `arremon:filter@1.0.0` WIT world with async exports `on-request-headers`, `on-request-body-chunk`, `on-response-headers`, `on-response-body-chunk` and `on-response-end`. `on-request-headers` runs on the offload pool while the request is paused; mutations replay on the event loop before resume. |
| `proxy_wasm` | Proxy-Wasm ABI v0.2.x adapter in the helper | Common HTTP filter lifecycle (configure/vm_start/context_create, request/response headers/body, log, delete) for core Wasm modules; Envoy-only calls are fail-closed stubs. |

`auto` detects Component Model binaries, `.cwasm` artifacts and Proxy-Wasm modules, otherwise using the interpreter. Component instances are pooled per site and worker (`max_instances`, default 4). The helper may cache AOT output under `cache_dir` as `<sha256>.cwasm` via atomic rename; corrupt artifacts fail compile and a changed source yields a new entry. Without the helper, interpreter configs load while component/Proxy-Wasm configs fail compile.

Component hooks map to the native pipeline: body-chunk hooks use `REQUEST_BODY`/`STREAM` for bounded in-place transforms, `on-response-headers` handles buffered responses and `on-response-end` runs from the log hook. Streaming replacements preserve chunk length; a guest can deny with 403 or abort with an error.

## 8. Security and Capability Controls

Native modules are trusted in-process code with worker privileges. Manifest hashes, optional Ed25519 signatures, content-addressed copies and the master/worker split provide integrity and supervision, not sandboxing; use signed manifests and restricted directories, and put untrusted logic in WebAssembly or a sidecar.

WebAssembly capabilities are deny-by-default in `allow`: `request_headers`, `request_body`, `respond`, `response_headers`, `response_body`, `kv`, `log`, `time`, `metrics` and `async`. Denied calls return failure values rather than trapping. Guests operate within `fuel`, `memory_pages` (1–64 pages of 64 KiB; default 32), `max_wasm_bytes`, `timeout_ms` and per-site instance limits. Memory accesses and host-call pointers are bounds-checked; traps, timeouts and fuel exhaustion become HTTP 500 or stream denial, and poisoned slots are discarded. WASI grants no filesystem preopens, environment, arguments or network by default. Pausing component hooks snapshot and replay request state. AOT `.cwasm` artifacts require trusted paths because serialized native code is not independently sandbox-verifiable.

## 9. Trade-offs and Limitations

The native C ABI prioritises low overhead and direct provider access at the cost of binary-compatibility discipline, manual ownership and the risk that a module bug corrupts worker memory. Append-only compatibility limits redesigns within major 1. Most callbacks are event-loop-threaded, so blocking work needs offload jobs or synchronised module threads. SHM and KV are bounded, and `module_shm_size` requires a restart.

The WebAssembly path trades peak performance and feature breadth for isolation and portability. The interpreter covers a strict MVP subset for small header/body filters; richer guests need the wasmtime helper and Rust/Cargo/target prerequisites. Component async hooks incur snapshot/replay overhead and face `timeout_ms` and `module_timeout`. Proxy-Wasm targets synchronous header/body filters and fails closed on Envoy-specific async/outbound features. Streaming hooks inspect bounded chunks, so cross-chunk state and JSON-aware rewriting are unavailable there. The `wasm` host is itself a native module needing the same trust as other signed modules.

## 10. Conclusion

Arremon's extension architecture separates trust and mechanism: a stable versioned C ABI gives trusted modules efficient access to filters, providers and host services, while deny-by-default WebAssembly capabilities contain untrusted request logic. The staged all-worker transaction ties configuration, verification and activation into one atomic, drain-aware lifecycle, keeping the core small while supporting a broad optional ecosystem.

## References

- [`docs/ABI.md`](../ABI.md), [`docs/WASM.md`](../WASM.md), [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md), [`docs/MODULES.md`](../MODULES.md)
- [`include/arremon/abi.h`](../../include/arremon/abi.h), [`include/arremon/host.h`](../../include/arremon/host.h), [`include/arremon/observability.h`](../../include/arremon/observability.h)
- [`sdk/wit/arremon-filter.wit`](../../sdk/wit/arremon-filter.wit), [`sdk/examples/rust-filter/`](../../sdk/examples/rust-filter/Cargo.toml)
- [`docs/TESTING.md`](../TESTING.md), [`test/module_probe.py`](../../test/module_probe.py)
- WebAssembly 1.0; WASI 0.3 and the Component Model; Proxy-Wasm ABI v0.2.x; WIT
