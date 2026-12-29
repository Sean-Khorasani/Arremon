# Minnow Modular Extension System — Architecture & Implementation Plan

**Status:** design + implementation plan; native module system implemented, see §11 for landed items and remaining backlog
**Target:** Minnow 0.7+ architecture, first-class modules through 1.0
**Goal:** turn Minnow into the fastest, most extensible small web server/proxy by adding hot-pluggable modules for WAF, full ACME/PKI, SSO/OIDC/LDAP, PKCS#11/HSM crypto offload, OpenTelemetry, WebTransport handlers, extended codecs, regex routing, WASM plugins and external sidecars — without slowing down the no-module fast path or bloating the core binary.

> **How a fresh session should use this file**
> 1. Read §0–§5 completely before writing code.
> 2. Work through §6 phases in order. Do not start a phase until the previous phase gate passes.
> 3. Every task has an ID (`P1-03`). Treat the `- [ ]` items as a checklist. Do not tick an item unless its tests, docs and benchmark checks pass.
> 4. Keep `make` (mbedTLS default) and `make TLS_BACKEND=openssl` both building and `make test` green at every commit.
> 5. Repository conventions: C11, Linux first, per-file commits, author/committer `Sean-Khorasani <shkhemail@gmail.com>`, no extra trailers. Never commit `local/`, `release/`, or build artifacts.
> 6. This document is normative for the ABI/interface sketches in the appendices; where an existing Minnow structure conflicts, the plan says what to refactor.

---

## 0. Mission, non-negotiable invariants, and why this wins

### 0.1 What Minnow becomes

A small core (~HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS backends, static cache, reverse proxy/FastCGI/WS/SSE primitives, config/runtime/admin) plus a **module kernel** that supports three extension tiers:

| Tier | Form | Trust | Performance | Primary uses |
|---|---|---|---|---|
| **T0 Core** | Compiled into `minnow` | Full | Fastest path, zero indirection when unused | Transports, parsers, routing, static/cache, proxy engine, TLS abstraction, config, SHM control, core logs/metrics |
| **T1 Native modules** | `.so` loaded at runtime (or built-in static) via versioned C ABI | Trusted (signed/allow-listed) | Near-core: in-process, zero-copy, precompiled hook chains | ACME/PKI, PKCS#11/HSM keys, WAF engine bridge, OIDC/LDAP, codecs, gateway extensions, regex, OTel exporter, WebTransport handlers, WASM host |
| **T2 Sandboxed plugins** | WebAssembly Component (WASI 0.3 / Component Model) inside optional `mod-wasm` | Untrusted-safe | AOT near-native but slower than native; outside static fast path | Customer/third-party request logic, multi-language plugins |
| **T3 Sidecars** | HTTP/HTTP2/gRPC over UDS/TCP/mTLS (`mod-extproc`, `mod-extauthz`) | Isolated, any language | Per-request IPC; batched/pooled | Coraza/ModSecurity WAF sidecars, OPA, Authelia/oauth2-proxy, corporate authz, DLP, any-language policy |

### 0.2 Invariants (MUST)

1. **Fastest (mandatory):** with no modules configured, request handling executes no module code, performs no extra allocations, and adds at most one predicted branch in the hot loop. Benchmark regression gate: `<= 1%` on all existing `docs/BENCHMARKS.md` workloads (see §4.10, §7.4).
2. **No module code in the master process.** The master process only binds sockets, supervises workers and reads core config. Workers `dlopen`/`init` modules after `fork()`. This keeps fork-safety, makes modules free to create threads, and limits crashes to workers.
3. **Core stays small and single-binary:** modules are optional; core must build and pass all tests with zero modules; optional libraries (libmodsecurity, libwasmtime, libp11, PKCS#11, libargon2, etc.) are `dlopen`/link-time dependencies of modules only, never mandatory core deps.
4. **Stable ABI:** modules include only `include/minnow/*.h`; no core structs, libc `FILE*`/`stat`, or OpenSSL/mbedTLS types cross the boundary. Major versions are never broken; minor versions only add fields/functions at the end via size-tagged tables.
5. **Non-blocking:** module callbacks run on the worker event-loop thread and MUST NOT block. Blocking work (HSM, LDAP, WAF scan, OTel export, disk, DNS) uses host async APIs (fd watchers, timers, thread pool, async HTTP client). Host enforces timeouts, cancellation and slow-hook detection.
6. **Hot plug = zero-downtime transaction:** load, unload, reload and config changes are staged across all workers with acks, committed at safe points, rolled back on any failure, and old generations are retired only after in-flight requests/streams drain.
7. **Config stays declarative and reproducible:** `minnow -t` validates core + all modules; `--dump-config` redacts secrets; module versions/hashes are recorded; config reload is atomic across modules.
8. **Safe unload:** never `dlclose` code that may still be referenced. Use generation pinning + in-flight counters + content-addressed copies + tombstone fallback. Modules that declare threads must join them in `shutdown`.
9. **Security fail-closed:** signed module manifests by default for admin-loaded modules; module directories must be root-owned and non-writable by others; secrets are never logged/dumped; TLS failures fail closed; untrusted logic goes to T2/T3.
10. **No regression to current protocol/security guarantees:** strict request parsing, bounds, request-smuggling defenses, HTTP/3/QUIC invariants, ACME/OCSP behavior and all existing tests must remain (moved code keeps its tests).

### 0.3 What commercial/enterprise servers get wrong that this design fixes

- **nginx:** dynamic modules are tied to the exact nginx build/ABI and loaded at startup only; no runtime unload/hot swap; njs/Lua/WASM are bolt-ons, not one coherent ABI. → Minnow: versioned stable C ABI, hot transaction, unified hook model, optional native/WASM/sidecar tiers.
- **Apache httpd:** powerful hooks but DSOs are tied to APR/httpd ABI, no safe runtime unload, no transaction; config and module lifecycle complex. → Minnow: versioned size-tagged vtables + generation/refcount unload.
- **Caddy:** compile-time Go plugin model (`xcaddy`); memory-safe but operators must rebuild a custom binary; no runtime loading. → Minnow: runtime .so + WASM + sidecar; no rebuilds for features.
- **IIS/LiteSpeed:** OS/closed/vendor-bound extension models (native modules / LSAPI / LSPHP); no cross-vendor portable plugin ABI.
- **Envoy:** closest prior art (dynamic modules + WASM + ext_proc/ext_authz) but heavy footprint/config and external processing can roughly double per-request CPU. → Minnow keeps the three tiers at tiny footprint and makes native zero-copy the fast path; sidecars are opt-in for isolation.
- **HAProxy:** excellent core, but extension is Lua/SPOE/Enterprise modules; SPOE adds per-request IPC overhead. → Minnow: in-process hooks + sidecar tier only where isolation matters.
- **Varnish:** VMODs are loadable `.so` with ABI major pinned to the exact Varnish version and no hot unload. → Minnow: semantic ABI versioning + capability negotiation + safe retire.
- **OpenResty:** LuaJIT is flexible but one-runtime/GC/FFI model; not a C ABI ecosystem. → Minnow: no mandatory scripting runtime; optional WASM tier.
- **Others' TLS/HSM story:** engines deprecated, provider integration and async handshake offload are hard, HSM keys block event loops, QUIC + external keys often unsupported. → Minnow: explicit key/cert provider API + async handshake offload pool + kTLS + PKCS#11 module.

---

## 1. Minnow 0.6 internals that constrain the design (verified facts)

Read these before coding: `README.md`, `docs/CONFIG.md`, `docs/TESTING.md`, `docs/BENCHMARKS.md`, `src/common.h`, `src/config.c`, `src/server.c` (dispatch/reload/admin), `src/runtime.c`, `src/runtime.h`, `src/tls_api.h`, `src/tls/*`, `src/acme_client.c`, `src/dyncomp.c`, `src/gateway.c`, `src/http3.c`, `Makefile`.

Key constraints to design around:

1. **Process model** (`src/server.c`): master binds listeners, preloads caching, forks worker processes; each worker runs one level-triggered epoll loop and shares listening fds (`EPOLLEXCLUSIVE`); workers also run an admin control thread that accepts on the shared admin Unix socket. Master supervises/restarts workers and watches certificate mtimes for reload. The admin thread lives in every worker.
2. **Shared control block** (`src/runtime.h`, `src/runtime.c`): `MfCtl` in SHM, created pre-fork, holds config generation, site state/stats, connection table, worker PIDs, gateway replay/rate-limit state, log overrides. Fixed-size structs + magic/version (`MF_CTL_MAGIC`). Any change to it must bump the magic/version and update tests.
3. **Config model** (`src/common.h`, `src/config.c`): fixed-size `Config` containing `Site sites[MF_MAX_SITES]` (32) and giant `Site` structs with embedded arrays (`MF_MAX_ROUTES` 64, listen[8], gateway arrays, TLS paths, etc.). Flat one-level `server { }` blocks; no nested blocks; `include` glob exists. Config struct is ~several MiB, allocated with `mmap` per reload.
4. **Reload semantics** (`mf_cfg_reload`, `cfg_reload_validate_locked`, `site_reload_safe` in `src/server.c`): each worker notices `config_gen` in SHM in its loop, parses the config, validates, builds a new refcounted TLS context, copies populated `Site` structs in place, re-derives live connection `site` pointers, swaps TLS context, calls `mf_tls_context_retire(old)`. Reload forbids: site-count change, listener changes, cache policy/timing/`max_header`/`max_body` changes, global workers/max_connections/admin/log_file/process settings, TLS policy changes (`tls_min_minor`, tickets, cert compression, ALPN). Per-site routes, root, names, strict_host, early hints, logging, cert/key files, gateway settings can change.
5. **TLS abstraction** (`src/tls_api.h`, `src/tls/`): `MfTlsContext` refcounted, per-site `MfTlsCertSource` file paths; nonblocking handshake/read/write pumps; capability struct; OpenSSL and mbedTLS adapters; no key-source abstraction, no handshake worker offload, no kTLS, OCSP staple refresh is internal (`tls_ocsp_staple auto`).
6. **Request path** (`src/server.c`, 14k lines): private `Conn`, `H2Stream`, H3 request structs; static fast path uses cache entries, response templates (`fast_valid`), `sendfile()`/direct file-backed H2 DATA; HTTP/1 proxy/FastCGI bodies stream after headers, **HTTP/2 and HTTP/3 request bodies are currently buffered before dispatch**; proxy/FastCGI response streaming threshold 256 KiB; WebSocket and SSE tunnels; gateway auth/HMAC/rate-limit/transforms in `src/gateway.c` (966 lines) with config in `Site`; Prometheus metrics + JSON logs in `server.c`/`logging.c`; `traceparent` generated outbound in `src/proxy.c`.
7. **Embedded features that are extraction candidates:**
   - ACME client: `src/acme_client.c` (906 lines) + `--acme-issue` CLI + challenge serving/config (`acme_challenge*` in `Site`/`config.c`/`server.c`) + `acme_renew_hook` + `scripts/acme_provision.sh` + `docs/ACME.md` + tests `test/acme_c_probe.py`, `test/acme_probe.sh`.
   - Dynamic Brotli/Zstd: `src/dyncomp.c` (146 lines) plus use in `src/deflate.c`/`src/server.c`; `precompressed` sidecar serving also in core.
   - WebTransport draft-17: protocol code in `src/http3.c` + `src/quic.c` + `src/server.c`; **demo hooks** `open-uni:` / `open-bidi:` in `src/server.c` (~8526), `webtransport-h3` dispatch (~9522), settings enable (~10069); no configurable backend.
   - Gateway: `src/gateway.c` + `Site` fields + tests `test/gateway_probe.py`, `test/session_features_probe.py`. **Decision in §3: stays core for now, exposed via hooks; optional future extraction.**
   - OCSP auto-refresh: core TLS lifecycle; **stays core**, extended with provider hooks.
   - Metrics endpoint/log formats: core registry; **stays core**; exporters are modules.
8. **Build/test:** `Makefile` globs `src/*.c`; default `TLS_BACKEND=mbedtls` (vendored static; no QUIC/ECH/ML-DSA/OCSP-auto/cert-compression), `make TLS_BACKEND=openssl`; `make test` currently 736 checks; Python probes under `test/`; `sh test/static_analysis.sh`; release scripts in `scripts/`; `-ldl` already linked.

**Consequences for this design:**
- ABI must expose opaque handles/accessors, never `Conn`/`Site`/`HttpRequest`.
- Module configuration and hook chains cannot be stored inline in the fixed `Site` copy; use separate generation-managed heap/SHM objects referenced by site index.
- Master must not parse module blocks by executing module code; split parsing into core syntax + opaque module blocks/manifests, validate module blocks in workers (with a startup/reload barrier).
- TLS context construction with module key/cert providers must happen in workers after fork (existing master pre-fork TLS context stays for pure-file configs, or is moved to worker startup).
- Request-body streaming must become protocol-uniform (H1/H2/H3) before body/auth/WAF/transform modules are usable.
- Existing reload mechanism is per-worker and copy-in-place; the module system needs an explicit staged/commit/drain transaction across workers.

---

## 2. Prior art — what to copy, what to avoid

| System | Extension model | Strengths to copy | Problems to avoid |
|---|---|---|---|
| **nginx** | Compile-time modules, dynamic `.so` via `load_module`, ABI tied to build; njs/Lua/WASM bolted on | Hook phases, named filters, dynamic module build option | Version-locked ABI, no live unload/hot swap, fragmented extension models |
| **Apache httpd** | `ap_hook_*` + DSOs via `LoadModule`, APR | Rich ordered hooks, per-directory config | ABI tied to httpd/APR build, no atomic unload, config complexity |
| **IIS** | Native C++/.NET modules, integrated pipeline | Clear pipeline stages + app-server integration | Windows-only, OS/vendor lock-in |
| **LiteSpeed** | Closed server, Apache-config compatibility, LSAPI/LSPHP; enterprise "modules" mostly vendor features | Zero-downtime upgrade, async handshake offload, LSCache/ESI | Closed, not a general third-party runtime plugin ABI |
| **Caddy** | Every feature is a Go module, compiled in with `xcaddy`; no runtime loading | Safe language, declarative config, module-per-feature design | Requires custom rebuild for any plugin; no operator-time hot plug |
| **Envoy** | C ABI "Dynamic Modules" (2025/26) + Wasm/Proxy-Wasm + ext_authz/ext_proc + xDS | Three-tier extensibility (native/WASM/sidecar), versioned C ABI, capability APIs | Heavy CPU/memory; ext_proc can ~2× per-request CPU; large control-plane complexity |
| **HAProxy** | Lua, SPOE (out-of-process stream processing), Enterprise dynamic updates/backends | Runtime map/backend updates, high-performance core | SPOE per-request IPC overhead; no general hot C ABI |
| **Varnish** | VMOD `.so` with version-specific ABI (`$ABI strict/vrt`) | Loadable C modules, tight VRT surface | ABI pinned to exact server version; no hot unload |
| **OpenResty** | LuaJIT ecosystem, FFI | Huge ecosystem, programmable | One scripting runtime; GC/FFI safety; not multi-language |
| **OpenSSL 3/4 providers** | Provider/OSSL_STORE/PKCS#11 provider replacing deprecated engines; async jobs | Standard HSM/key-provider integration; PKCS#11 URI style (`pkcs11:token=…;object=…`) | Engines deprecated; sync provider crypto can block event loop unless offloaded |
| **WASI 0.3 / Component Model (2026)** | Async streams/futures, WIT worlds, AOT (wasmtime/cranelift), capability sandbox | Safe multi-language plugins at near-native speed | Runtime size/versioning; per-call overhead; ecosystem still maturing |
| **Proxy-Wasm** | De facto filter ABI across Envoy/Kong/other hosts | Existing SDK ecosystem (Rust/Go/C++) | ABI limitations/overhead; compatibility surface large |

**Conclusion:** no mainstream small web server combines (a) stable runtime C ABI, (b) safe hot unload/reload with cross-worker transactions, (c) sandboxed WASM, and (d) external sidecar protocols. Minnow's differentiation is **one unified, versioned module kernel with explicit tiers, zero cost when unused, and hot plug without recompiling or restarting**.

---

## 3. Core vs module boundary

### 3.1 Decision table

| Capability | 0.6 location | Target | Reason |
|---|---|---|---|
| HTTP/1.1, HTTP/2, HTTP/3/QUIC, HPACK/QPACK | Core | **Core** | Protocol correctness/performance; hooks only |
| Request parsing/bounds/smuggling defenses | Core | **Core** | Security boundary; modules see validated data |
| Static cache, sendfile, precompressed sidecars, RFC 9842 | Core | **Core** | Hot path and existing perf; codecs plug in |
| Reverse proxy, FastCGI, WS, SSE, mirror | Core | **Core** | Core data plane; protocol/LB/matcher hooks added |
| TLS backends (OpenSSL/mbedTLS), SNI, mTLS, CRL, PQ | Core | **Core** | Transport primitives; key/cert providers via API |
| OCSP auto-fetch/refresh | Core TLS | **Core** (kept) + provider hooks for external OCSP signers | Tight TLS lifecycle coupling; small code |
| PROXY protocol / trusted real-IP | Missing | **Core** (add — prerequisite) | ACL/rate-limit/log/identity correctness for modules |
| Config parser/validation/runtime control/SHM | Core | **Core** + extension API | Reproducibility, transaction coordination |
| Logging/metrics registry/trace context | Core | **Core** + exporter hooks | Core observability; exporters are modules |
| API gateway (API keys, HMAC signing, rate limits, transforms) | Core `gateway.c` | **Core for now**, hook-compatible | Ship stability + hot-path/auth identity; optional future split into built-in modules after ABI proven |
| ACME client (orders, account, HTTP-01/TLS-ALPN-01/DNS-01, renewal) | Core `acme_client.c` + challenge code | **Move to `mod-acme`** (core keeps small challenge/cert-source hooks + `acme_renew_hook`/cert mtime reload support) | Network protocol + policy, natural module; core must provide HTTP client/key provider/CLI extension |
| OCSP/CRL cert lifecycle helpers | Core | Core for stapling; **module `mod-pki`** for optional cert/CRL distribution management | Separate optional automation |
| Dynamic Brotli/Zstd | Core `dyncomp.c` | **Move to `mod-codec-brotli`, `mod-codec-zstd`** | Validates content-codec hook; optional libs; gzip stays core |
| WebTransport transport/framing | Core `http3.c`/`quic.c` | **Core transport**, session/stream/datagram **hooks**; remove demo hooks | Transport coupled to QUIC; application policy must be modular |
| WebTransport application/demo/proxy | Demo hooks in `server.c` | **`modules/examples/wt-echo`**, later `mod-wt-proxy` | Feature policy should not live in core |
| Regex matching/rewrite engine | Missing | **`mod-regex-pcre2`** via matcher provider API | Keeps PCRE2 dependency optional; routing core remains fast prefix |
| Load-balancing policies / health checkers | Core basic round-robin | Core basic + **`mod-lb-*`** policy hooks | Advanced algorithms optional; base works without modules |
| Advanced cache stores/ESI | Core memory cache | Core memory + **`mod-cache-*`** hooks (later) | Optional disk/Redis/ESI without core bloat |
| OIDC/JWT, LDAP/AD, SAML, Basic auth | Missing | **`mod-auth-oidc`, `mod-auth-ldap`, `mod-auth-basic`**, SAML later | Heavy protocols/auth flows, optional deps |
| Forward-auth/ext_authz/ext_proc sidecar client | Missing | **`mod-extproc`** (or `mod-extauthz`) | Any-language WAF/SSO/OPA via HTTP; optional isolation |
| WAF (ModSecurity/OWASP CRS) | Missing (only deny_ip/deny_path) | **`mod-waf`** (native libmodsecurity bridge) + sidecar recipe via `mod-extproc` | Heavy rule engine optional; compliance requirement |
| PKCS#11 / HSM keys / external crypto | Missing | **`mod-pkcs11`** + core key-provider API + async handshake offload + kTLS | Security-critical optional dependency; async needed |
| OpenTelemetry export | Prometheus/metrics/logs core | **`mod-otel`** consumes core registry/trace API | Export dependency/batching belongs in module |
| WASM runtime + components | Missing | **`mod-wasm`** host module, WIT filter ABI, sandbox | Keeps core tiny; untrusted logic safe |
| Alternate upstream protocols (SCGI/uWSGI/AJP) | FastCGI only | Backend protocol hook + modules (later) | Niche; keep core focused |
| `.htaccess`, embedded PHP | Missing | **Do not build in core**; optional `mod-htaccess-compat` (very low priority) and core FastCGI | Shared-hosting territory; no strategic value |
| Scripting (Lua/JS) | Missing | No core scripting; via WASM components or sidecars | Avoid runtime/GC/security bloat |

### 3.2 Core additions needed *because* of modules (the "vice versa" list)

These are new core primitives that must be implemented embedded in core, because modules cannot safely or efficiently do them alone:

1. Module kernel: loader, ABI validation, registry, manifest/signature, lifecycle transaction, SHM arena, admin/CLI.
2. Hook pipeline + compiled per-site plan + per-request module state + cleanup on all paths.
3. Uniform streaming bodies for H1/H2/H3 requests and responses; trailers; backpressure; temp-file spool; zero-copy buffers.
4. Async runtime for modules: event-loop fd watch, timers, bounded thread pool, cancellation, submit-and-resume on loop thread.
5. Host HTTP(S) client: async, pooled, TLS/mTLS/UDS, redirects, timeouts, streaming; HTTP/2 client support for gRPC/OTLP/sidecars.
6. Crypto/utility host APIs: hash/HMAC/random, base64/url, JSON parse/build, key verify/sign, JWK/JWT helpers; secrets providers (`file:`, `env:`), DNS resolve, constant-time compare.
7. TLS/crypto provider API: external private keys (URI), cert sources/rotation notifications, OCSP provider, async handshake offload pool, kTLS option, optional client certs.
8. Config extension: `module` blocks, module-registered directives (manifest metadata for master), secrets, redaction, validation, generation compile/free; dynamic module config storage outside fixed `Site`.
9. Shared-memory module arena + KV/session store + shared metrics/atomically updated counters; module admin broadcast.
10. Routing/matcher provider hook; LB policy hook; codec hook; cache-store hook; backend-protocol hook; connection/TLS/WebTransport/protocol hooks.
11. Cross-worker staged module/config transaction + worker startup barrier; TLS context construction moved to workers for provider configs; worker restarts recover current committed module generation.
12. Observability APIs: module metrics/log fields/audit events/trace spans; access log hooks; slow-hook detection.
13. Core prerequisites independent of modules but needed by the product: PROXY protocol v1/v2 + trusted real-IP; HTTP/2-over-TLS upstream + streaming gRPC + H2/H3 request streaming; named upstream pools/advanced health checks (basic implemented core; policies pluggable).

### 3.3 Explicit extraction decisions (what moves and what does not)

**Move out of core (Phase 4):**
- `src/acme_client.c` + ACME CLI/challenge directives → `modules/acme/` (full ACME in module later adds DNS-01/TLS-ALPN-01/scheduler).
- `src/dyncomp.c` → `modules/codec-brotli/`, `modules/codec-zstd/`.
- WebTransport demo hooks (`open-uni:`, `open-bidi:`, settings always-on) → `modules/examples/wt-echo/`; core settings only advertised when a handler is registered.
- HTTP/2 server push: already obsolete; deprecate, remove from docs, do not modularize.

**Stay in core (documented decision):**
- API gateway (`gateway.c`): tested hot path/differentiator. Expose hooks + host capabilities so modules can replace/extend authn/authz/transforms. Optional later extraction into first-party built-in modules once ABI is mature; do not block module kernel on it.
- OCSP auto-refresh, static precompressed sidecar mapping, compression gzip, Prometheus endpoint, JSON/common logs, metrics registry, gateways' HMAC/replay SHM.
- FastCGI/WS/SSE/proxy core implementations; LB round-robin base; TLS backends.

**Move/keep rule:** if a feature (a) needs optional third-party libraries, (b) has security policy/compliance-specific behavior (WAF/auth/crypto), (c) is a network protocol against external services (ACME, OIDC, LDAP, OTel), or (d) is application-level protocol behavior (WebTransport handlers, regex, extra upstream protocols) → module. If it is in the per-byte/per-request critical path for every user or defines protocol/security correctness → core.

---

## 4. Architecture specification

### 4.1 Process/worker model and fork safety

- **Master:** binds listeners, parses *core* config + module manifests metadata (no `dlopen`), forks workers, waits for startup readiness, supervises/restarts workers, handles cert-mtime reload trigger. Never executes module code.
- **Worker startup sequence:**
  1. Master has already bound listeners and created SHM control block + module SHM arena (sizes from config; see 4.12).
  2. Worker process starts event loop, loads core config summary, then loads module libraries referenced by config in a **startup loader** step (before serving): verify manifest/signature/hash → `dlopen` copied content-addressed file with `RTLD_NOW|RTLD_LOCAL` → ABI check → entry init → module parses own config blocks → compile per-site config → build hook plans → TLS contexts (including external key/cert providers) → report ready/error in SHM.
  3. If any worker fails startup, it writes the error to SHM; master aborts all workers and exits nonzero with the worker's error message. Workers do not serve until all workers report ready.
- **Why after fork:** modules may create threads, thread pools, event loops, or hold locks; loading/initializing before fork deadlocks those runtimes in children. Not loading in master also means app languages with runtimes (if third-party) can work in workers (threads allowed; Go runtime fork concerns remain — prefer sidecar for such runtimes, document in SDK).
- **Workers:** one event loop thread (data plane) + admin thread + optional loader thread + optional module-created threads (via host thread pool or module-owned threads joined in `shutdown`). All callbacks except explicitly async completion run on loop thread.
- **Content-addressed module files:** loader copies verified `.so` into `/run/minnow/modules/<sha256>.so` (root-owned, `0700` dir) before `dlopen`, so overwriting a module path cannot affect a mapped library and `dlopen` caching by path/inode cannot return stale code. Keep loaded image pinned until unload.
- **Worker restart:** new worker reads committed module generation descriptors from SHM (name, path/hash, load order) and loads them; config comes from committed config generation/path. If a module file disappeared, worker logs error and fails startup; master reports.
- **Module threads:** allowed after fork; must be stopped/joined in `shutdown`; host provides a shared thread pool API for blocking jobs (`mf_thread_submit`) and per-module worker threads via pthreads if needed.
- **Signal handling:** modules must not install signal handlers that conflict; host forwards optional lifecycle signals? Keep no module signal API in v1; use host timers/admin.

### 4.2 Tiers in detail

#### Tier 1 — native modules

- One or more `.so` files built only against public headers (`include/minnow/*.h`), `-fPIC -fvisibility=hidden -Wl,-z,now -Wl,-z,relro`, version script exporting only `mf_module_entry_v1` (plus optional manifest section).
- Entry returns descriptor with ABI version, id/name/version, capability masks, module callbacks. Host registers interfaces during `init`.
- First-party modules live in `modules/<name>/`; default build compiles them dynamically with `make modules`; optional `make static-full` compiles a curated set as built-in modules using the same interface tables (registered at worker init; no dlopen; normal zero-config core build excludes them).
- Native modules are trusted: they run with worker privileges and can crash the worker. Signed + allowlist by default for runtime loads; document trust model.

#### Tier 2 — WASM components (`mod-wasm`)

- `mod-wasm` is itself a native T1 module (optional build, links/dlopens `libwasmtime`), implementing a filter host with a WIT world `minnow:filter@1.0.0` (header/body read/write, metadata, logs, metrics, KV, timer; **no ambient filesystem/network** unless explicitly granted capabilities in config).
- Supports `.wasm` (compiled/validated/cached to `.cwasm` in loader thread/CLI) and precompiled `.cwasm` (version-checked against runtime). Component instance pool per worker; epoch/fuel timeout + memory cap + concurrency cap; traps return hook error (never kill worker).
- Hot reload of `.wasm` config follows generation transaction; old instances drained.
- Optional later: Proxy-Wasm ABI compatibility layer (separate task; do not block T1/T2 core).
- Language SDKs/templates: Rust (`cargo component`/wasip3), JavaScript (`jco`), AssemblyScript/others via component toolchains. WIT files under `sdk/wit/`.

#### Tier 3 — sidecars (`mod-extproc`, `mod-extauthz`)

- Implemented as first-party native modules using host HTTP client + hooks, so core stays free of protocol specifics.
- Support: HTTP/1.1 and HTTP/2 (h2c/h2/TLS) over UDS/TCP/mTLS; persistent pooled connections per worker; streaming request/response chunks with backpressure; bounded body/header caps; fail-open/fail-closed; timeouts/retry/circuit breaker; optional response caching; metrics/tracing.
- Protocols:
  1. **Minnow native simple protocol** (JSON or minimal binary): easy authz/WAF sidecars. Request: method, scheme, target, host, headers, client IP, TLS info, optional body chunks; response: decision (allow/deny/redirect), headers to set/remove, optional body/status. Document in `docs/MODULES.md`.
  2. **Envoy-compatible `ext_authz` v3 gRPC** over HTTP/2 later (requires host HTTP/2 client + minimal protobuf encoder/decoder); `ext_proc` v3 streaming gRPC as stretch for WAF/DLP.
- Performance note: every request crossing IPC costs; native/WASM preferred on hot endpoints; sidecar is for isolation/compliance/any-language.

### 4.3 ABI v1 contract

#### Headers / build

```
include/minnow/abi.h          common types, mf_str, status, errors, version macros
include/minnow/module.h       entry symbol, descriptor, interfaces registration
include/minnow/host.h         mf_host_api table (versioned sub-tables)
include/minnow/http.h         request/response/connection accessors, filters, body API
include/minnow/config.h       parser callbacks, module block API, secrets
include/minnow/crypto.h       crypto primitives + key/cert/OCSP provider interfaces
include/minnow/protocol.h     matcher, codec, LB, cache-store, backend, WebTransport hooks
include/minnow/observability.h metrics/log/audit/trace/admin APIs
```

- All headers C11 + `extern "C"` guards; types fixed-width; no compiler-specific extensions outside `MF_EXPORT`; compile with `-std=c11 -Wall -Wextra -Werror`.
- Module source includes only `include/minnow` (+ its own deps). First-party modules must build via `make modules` with `-Iinclude` and link only allowed libraries.
- Public ABI symbol: `MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t host_major, uint32_t host_minor);` (name fixed for major 1; future major uses `mf_module_entry_v2`; host can support two majors during migration).
- `mf_module_desc`: `struct_size`, `abi_major`, `abi_minor`, `id` (reverse-DNS, e.g. `org.minnow.acme`), `name` (short unique), `version` (semver), `description`, `license`, `flags` (e.g., `MF_MOD_HAS_THREADS`, `MF_MOD_CANNOT_UNLOAD`), `init`, `shutdown`, optional `manifest_json`? (manifest is external; descriptor metadata checked against manifest).
- **Host API table**:
  - `mf_host_api` starts `{uint32_t size; uint32_t abi_major, abi_minor;}` followed by versioned sub-tables each `{uint32_t size; uint32_t version; function pointers...}`: `mem`, `buf`, `loop`, `async`, `http_client`, `config`, `crypto`, `tls`, `shm`, `metrics`, `log`, `trace`, `secrets`, `dns`, `json`, `admin`, `util`, `misc`.
  - Host fills every supported table; unsupported future table = NULL or version 0; module checks presence by `size`/`version`.
  - Host never exposes pointers to internal structs; handles validated by magic + generation + slot (e.g., `mf_request`, `mf_response`, `mf_connection`, `mf_filter_ctx`, `mf_module`).
- **Interfaces registration:** during `init(host, module_ctx, err)`, module calls `host->register_*` functions returning handles; host copies documented struct prefixes bounded by `ops->size`, validates `ops->version` and required fields. Examples:
  - `mf_http_filter_ops` (phases mask + callbacks)
  - `mf_matcher_ops`
  - `mf_codec_ops` (content coding)
  - `mf_lb_policy_ops`
  - `mf_cache_store_ops`
  - `mf_upstream_protocol_ops`
  - `mf_tls_key_provider_ops`, `mf_tls_cert_source_ops`, `mf_ocsp_provider_ops`
  - `mf_wt_handler_ops`
  - `mf_log_sink_ops`, `mf_metric_exporter_ops`
  - `mf_admin_command_ops`
  - `mf_config_directive_ops` (legacy/core-manifest directives; primary config is `module` blocks)
- **Versioning rules (normative):**
  - Major bump only for breaking layout/semantic changes. Host supports `MF_ABI_MAJOR` and optionally previous major. Module declares `abi_major` and `abi_minor` (minimum host minor it needs? use `min_host_minor`); host rejects mismatch before calling init. `mf_module_entry_v1(host_major, host_minor)` lets loader reject early.
  - Minor bump only appends fields to structs (size grows) or appends host functions to sub-tables after existing ones; never reorder/remove/change types. Modules must use `struct_size`/table `size` to access only their known portion.
  - Enums are `int32_t`/fixed width and append-only; reserved fields must be zero.
  - Host API includes `host_abi_major/minor`; module can adapt at init.
  - ABI layout CI: `test/module_abi_layout.c` static asserts `sizeof`/`offsetof`; generate ABI dump (`scripts/abi_dump.py`?) and compare against golden; run `abi-compliance-checker` if available (optional CI job).
- **Memory ownership (normative):**
  - Host-allocated data is freed only by host. Module-allocated data returned to host MUST be allocated via host `mf_buf_*`/`mf_alloc` with a registered destructor; host releases with the paired free/release. Never `free()` across libraries.
  - Modules must not retain pointers into request buffers after callback returns unless they take ownership (`mf_buf_ref`). Host buffers are refcounted; read-only by default.
  - Requests/connections opaque; valid only until `on_complete`/`on_abort`/connection close; async jobs hold host references automatically and may be cancelled.
  - Host provides `mf_arena_*` per request for temporary module allocations; freed automatically at request end.
- **Errors:** `mf_error { int32_t code; char message[256]; }`; functions return `mf_status`. Modules must not call `abort/exit`, and C++ modules must catch all exceptions at the ABI boundary (SDK wrapper). Host logs module error with module id + request id; modules sanitize data before including in error messages (no secrets).
- **Threading:** callbacks on loop thread; any other thread usage requires host async APIs or module-owned threads (declared via flag and joined in `shutdown`). Host functions are thread-safe only where documented (`thread_submit`, `shm_alloc`, atomics, metrics registration before use). Module state per worker unless in SHM.
- **Logging/debug:** compile-time `MF_MODULE_DEBUG` docs; `minnow --module-debug` logs hook timings/status; built-in ABI tracing ring in worker SHM for last N hook failures (optional). `MF_MODULE_HOOK_SLOW_US` warning via host timer measurement (configurable).

### 4.4 Configuration extension

#### Syntax

- New blocks allowed at global scope and inside `server { }`:

```nginx
module acme {
    # module-owned directives, parsed by mod-acme
    http01 on
    dns01 provider cloudflare
    renew_before 30d
}

module waf {
    library libmodsecurity3
    rules /etc/minnow/waf/crs
    mode detection
    body_limit 2m
}

server {
    module waf {
        rules /etc/minnow/waf/site-exceptions.conf
        mode on
    }
}
```

- Core parser handles `module <id> { ... }` generically: captures raw token list + starting line, stores as `MfRawBlock { module_name, scope, tokens[], line }` in a heap arena attached to the parsed config generation. It does not validate module semantics.
- Modules can also register **legacy or direct directives** (e.g., `acme_challenge`, `acme_challenge_dir`, `acme_renew_hook`, or extracted-codec config) via their manifest `directives` list and runtime registration. Master learns names/scopes from **manifest metadata only** (no code execution); workers hand the raw values to the module for parsing/validation. If a directive's module is not installed/loaded, config validation fails with a clear message: `directive 'acme_challenge' is provided by module 'acme' (install/load module)`.
- First-party extracted modules should prefer `module <id> { … }` blocks; core keeps core directives unchanged. For backward compatibility, extracted modules register their old directive names as aliases when the full bundle is installed.
- Reserved directive names cannot be registered by modules; namespacing recommended (`<module>_...`) except documented legacy aliases. Core rejects duplicate registration.
- Secrets: config values may use `file:<path>` or `env:<NAME>` via host secret resolver (`mf_secret_resolve`), plus optional future `secret_provider` modules. `--dump-config` prints `REDACTED`. Module config structs are opaque; host keeps raw config only for dump/validation, never logs secret values.

#### Module config lifecycle

- Module's directive/block parser receives a `mf_cfg_parser` with token iteration, line numbers, `error(...)`, and scope/site info; returns opaque `mf_module_config*` (global) and `mf_site_config*` per site (`compile(site_info, raw_blocks, err)`).
- `site_info` includes site index, server names, root, listen addresses, existing core route prefixes (read-only), TLS config (paths? no secrets), and module-visible global settings. Module may request host services during compile (HTTP? no network at config parse unless explicitly allowed async; block/exec provider lookups should be lazy or via loader thread).
- During reload, new configs are built and validated **before** commit; modules implement `validate()` cheaply (no blocking I/O; file reads allowed if bounded; network/DNS checks deferred to background refresh).
- Config refcount/generation: module returns a `mf_cfg_ref` handle; host calls `mf_cfg_retain/release` (or module `free_site_cfg`); free occurs after old generation retires.
- `minnow --dump-config [--module-details]`: prints normalized config with module blocks (secrets redacted); `minnow -t <conf>` validates everything including loading modules in the CLI process (safe: it is not the master; load in child process if paranoid).

#### Master/worker split for config

- Master reads config with core parser + manifest metadata: recognizes core directives/`module` blocks/module-registered legacy directives, extracts global process settings, workers, listeners. It skips module payloads without executing modules. Master rejects syntax errors and missing module declarations early if manifest scan finds no provider.
- Workers load required modules then validate module blocks and compile per-site config. Any failure reported via startup/reload transaction barrier; master/transaction aborts and keeps old config (or fails startup). `minnow -t` performs the full worker-equivalent validation.

### 4.5 Host services API (what modules can call)

All via `mf_host_api` sub-tables; all non-blocking unless explicitly async; all bounded.

| Service | Functions (representative) | Notes |
|---|---|---|
| **Memory/buffers** | `alloc/free/realloc`, `arena_alloc`, `buf_alloc/from/ref/unref/slice/append/data/len`, `bufq` chain, `buf_copy` | Host allocator; refcounted zero-copy; mutable buffer requires unshared/refcount 1 or copy-on-write; callbacks report byte counts/lengths |
| **Loop/I/O/timers** | `io_watch(fd, events, cb, arg)`, `io_update`, `io_close`, `timer_add(timeout_ms, cb)`, `timer_cancel` | Integrates with worker epoll loop; callbacks on loop thread; modules issue nonblocking sockets with CLOEXEC |
| **Async/threads** | `thread_submit(fn, arg, done_cb, done_arg, cancel_cb)`; `async_cancel`; `offload_submit` (shared crypto/HSM pool); `cpu_workers` config | Bounded queues; done callbacks marshalled to loop thread; cancellation/timeouts; submit returns handle |
| **HTTP client** | `http_request(client, req, resp_cb, arg)`; request fields method/url/headers/body(stream or buf)/timeout/follow_redirects/TLS verify/CA/mTLS cert+key/Unix socket; response streaming callbacks/status/headers/body; cancel | Per-worker connection pool (size/timeouts), async DNS, HTTP/1.1 first; HTTP/2 client added P2; proxy env unsupported; no blocking; caps headers/body; used by ACME/OIDC/OTel/ext-authz |
| **Crypto** | `rand`, `sha256`, `sha1`, `hmac_sha256`, `constant_time_eq`, `base64/base64url/url encode/decode`, `pkey_verify(alg, key, data, sig)`, `pkey_sign` (via key provider), `x509_parse` (minimal), `jwk_verify` | Uses TLS backend primitives (OpenSSL/mbedTLS) behind capability flags; e.g., ML-DSA verify only OpenSSL builds; JWK/JWT helper can be in module using host JSON+verify |
| **JSON** | `json_parse(text, max_depth, max_nodes, &doc)`, `json_get_*`, `json_new`, `json_add/encode` | Bounded DOM; module owns doc; avoids each module bundling a parser |
| **DNS** | `resolve(host, family, cb)` async cached lookups | Reuse core resolver/cache; no blocking getaddrinfo on loop thread |
| **Secrets** | `secret_resolve(ref, out, cap)` for `file:`, `env:`, future providers; `secret_free` / buffer wipe helper | Never logs; config compile can resolve at load time (worker) |
| **TLS** | `key_provider` registration; `cert_source` registration; `ocsp_provider` registration; `staple_update(site, der)`; `tls_context_schedule_reload()`; key URI resolve/sign/decrypt async APIs; capability query | See §4.7 |
| **SHM** | `shm_alloc(size, align)` returns offset/handle; `shm_free`; `shm_ptr`; `shm_kv_*` (bounded namespaced keys, lock-protected or per-key atomics); atomic helpers; spinlock | Arena mapped pre-fork; offsets not raw pointers in shared structs; failures return `MF_ENOMEM` |
| **Metrics** | `metric_counter_add(name, labels, value)`, `metric_gauge_set`, `metric_histogram_observe`, registration at init; shared aggregation across workers | Labels bounded/validated; appears in Prometheus output as `minnow_module_*`; exporter modules read registry |
| **Logs/audit** | `log(level, module, fmt...)` (structured key=value or JSON fields), `audit_event(type, fields)`, `request_log_add(req, key, value)`; log sink registration | Async/queued, bounded; audit events carry request id/client/action/rule id; never block |
| **Tracing** | `trace_extract(req)` (W3C traceparent/tracestate), `span_start/annotate/end`, `trace_inject` upstream automatically preserved | Core keeps `traceparent` generation; modules add spans; OTel module exports |
| **Admin** | `admin_register(name, help, cb)`; `admin_broadcast(op, payload, size, ack_cb)` (SHM all-worker command) | CLI `minnow <module-cmd>`; every worker executes; JSON/text output |
| **Config/util** | `site_info`, `route_list`, `server_name`, request id, time monotonic, URL/HTTP date parsing, HTML/JSON escape | Read-only helpers; no internal structs |
| **Subrequests (optional P2)** | `subrequest_start(req, method, uri, headers, body_cap, cb)` internal dispatch (no network) | Useful for auth_request/local routing; not required for first modules (sidecars use HTTP client) |

### 4.6 Request/response hook pipeline

#### Phase order (normative)

| # | Phase | When | Mutability | Module examples |
|---|---|---|---|---|
| 1 | `CONNECTION` | TCP/TLS accept, PROXY parsed | conn meta, close | connection limits, mTLS policy |
| 2 | `TLS_HELLO` | ClientHello/SNI/ALPN | select cert/key/cert source; ALPN handler | ACME TLS-ALPN-01, PKCS#11 key lookup, custom ALPN |
| 3 | `REQUEST_HEAD` | After strict parse & validation, before routing | mutate headers, short-circuit deny/redirect | IP/geo ACL, early auth/WAF header scan, header normalization |
| 4 | `ROUTE_MATCH` | During route resolution | provide matcher candidates/select route | regex-PCRE2 matcher, header-based routing |
| 5 | `AUTHN` | Before authz | verify credentials, set identity headers/state | API key, OIDC, LDAP, Basic, forward-auth |
| 6 | `AUTHZ` | After AUTHN | allow/deny | group/claim checks, ext_authz, WAF decisions, rate limits |
| 7 | `REQUEST_BODY` | Streamed as decoded body chunks arrive | inspect, transform, replace chunks, pause/resume, reject | WAF, JSON validation, HMAC body verify, transforms |
| 8 | `UPSTREAM_SELECT` | Before connecting | choose upstream/pool | LB policy modules, health-aware selection |
| 9 | `UPSTREAM_REQUEST` | Before sending headers/body upstream | mutate method/headers/body stream | sign requests, header transforms, trace inject |
| 10 | `RESPONSE_HEAD` | When response headers arrive | inspect/mutate status/headers | header security policy, WAF response headers, CORS |
| 11 | `RESPONSE_BODY` | Streamed/possibly buffered body chunks | inspect/transform/compress, pause/resume, replace | compressors, body replace, WAF response scan |
| 12 | `RESPONSE_END` | Complete | observe only | metrics, logging, audit |
| 13 | `STREAM_*` | Long-lived streams | WS/SSE/WebTransport stream frames, HTTP/3 datagrams | WT handlers, SSE transforms, WS frame policy |

Ordering rules:
- Fixed order of phases; within a phase, filters run in order determined by module metadata `priority` then `before`/`after` constraints (topological sort; cycle ⇒ config error). Core considers some core operations fixed anchors: strict validation before `REQUEST_HEAD`; routing between `REQUEST_HEAD` and `ROUTE_MATCH`; proxy dispatch after `UPSTREAM_REQUEST`; response framing/content-length handled by core after `RESPONSE_HEAD`/`RESPONSE_BODY` filters declare needs.
- Short-circuiting: `MF_FLOW_DENY`/`mf_response_deny()` ends pipeline and runs `on_complete`/cleanup on all registered filters (reverse order). `MF_FLOW_PAUSE` parks the request; host resumes at same point when module calls `mf_resume_req(req, result)` (from loop thread or async completion callback). Only one active async pause per request per filter; host enforces phase timeout.
- Authn/authz identity: modules set identity via `mf_req_set_identity(req, user, groups[])` / headers; core exposes `$client_ip`, identity fields to transforms/logs; core gateway API-key identity can be read by modules (host API) but modules don't get raw secrets.
- Body modes: a body-observing filter declares `MF_BODY_STREAM` (chunks, backpressure) or `MF_BODY_FULL` (host buffers up to `body_limit`, spools above to temp file, then delivers once). If any active filter needs full body, streaming stops for that request; otherwise streaming with bounded chunk queue. No body filters ⇒ existing zero-copy/sendfile/stream paths unchanged.
- Response filters similarly declare `MF_RESP_FILTER_HEADERS_ONLY`, `MF_RESP_FILTER_STREAM`, `MF_RESP_FILTER_FULL`; core buffers when needed, recomputes `Content-Length`/removes on streaming transforms, removes `ETag`/range semantics if body changed (document semantics), handles HEAD (`Content-Length` preserved), 204/304, ranges (disable buffering transforms on ranges or reject with config guidance).
- Trailers: request/response trailers exposed to filters with APIs; H1/H2/H3 trailers normalized (support upstream/downstream where already present).
- Long-lived streams/WebSockets/SSE: after upgrade, `STREAM_*` hooks receive frames/chunks with backpressure; connection context cleanup on close. WebTransport sessions: separate handler interface (§4.8).
- Error paths: every request with module state has cleanup (`on_complete`/`on_abort`) even on parse errors, client disconnect, upstream timeout, 100-continue paths, h2 reset/GOAWAY, h3 reset; fuzz these.
- Module state: per-request module slot state allocated lazily via `mf_req_state(req, module_slot, size, destructor)`; no per-request array proportional to modules when unused. Per-site compiled config is shared read-only in the module generation.
- Fast-path execution plan (§4.10): at config compile time, build per-site `MfPlan` arrays per phase. At dispatch, check `plan->hook_mask` (one integer). If zero → original code path with a single predicted branch. If nonzero, iterate precomputed `MfCall` entries (function pointer + bound site cfg + flags) with no hash lookups. Per-phase flags on request (`MF_RF_HAS_REQ_BODY_FILTERS`, etc.) gate body parsing paths.

#### Pipeline unification across protocols

- HTTP/1.1, HTTP/2 and HTTP/3 request bodies must use one streaming abstraction:
  - H1 chunked/CL decoded incrementally as today.
  - H2 DATA frames delivered in order with flow-control window updates gated on consumer backpressure; remove pre-dispatch buffering (`h2_pump_active_body`/`h2_fill_request` path refactor); max buffered bytes per stream + temp spool for `BODY_FULL`.
  - H3/QUIC DATA frames similarly use per-request stream consumption with flow-control credit held back for backpressure; 0-RTT early data still bounded/anti-replayed first.
- Upstream request streaming for proxy/FastCGI on H1/H2/H3; upstream HTTP/2 TLS transport added (needed for gRPC and h2 upstreams). Response streaming/chunking unified; trailers preserved.
- SSE/WebSocket/WebTransport remain streaming after upgrade; filters that need full body cannot attach to streams (config validation error).

### 4.7 TLS, crypto providers, PKCS#11/HSM, and SSL/crypto offload

#### Key/cert provider APIs (core)

Core adds a provider layer behind `src/tls_api.h`:

- **Key URI syntax:** `tls_key` / client-cert key accepts `pkcs11:` URIs and generic `provider:<name>:<opaque>`; providers are modules (or built-in file provider for paths).
  Example: `tls_key pkcs11:token=minnow;object=web-key;type=private`.
- **Interfaces modules register:**
  - `mf_tls_key_provider_ops`: `probe/load_key(uri, load_async_cb)`, `key_info` (algorithms, max sig size, async flag), `sign(key, alg, data, cb)`, `decrypt(key, alg, data, cb)`, `release_key`; all long operations async via host offload pool; key handle per worker (session pools).
  - `mf_tls_cert_source_ops`: resolve SNI/site → certificate chain + key handle (supports token certificates, Vault/secret stores, ACME-issued certs, hot rotation notifications). Core TLS context builds per-site certs in workers (master does not need provider code).
  - `mf_ocsp_provider_ops`: produce/refresh DER OCSP response for a cert chain; core exposes `mf_tls_staple_update(site, der)`; used by future HSM OCSP signer/`mod-pki`.
- **TLS backend changes:**
  - OpenSSL backend: construct SSL_CTX in worker; load cert chain from provider; private key via custom EVP_PKEY/provider or memory-backed key handle whose sign/decrypt callback calls host async job. For v1, implement handshake offload below; provider key integration can call provider via OpenSSL provider bridge or direct `EVP_PKEY` custom method (research spike P0-03 decides exact route; `pkcs11-provider` interop is an alternative when system OpenSSL+provider is used).
  - mbedTLS backend: PK callbacks (`mbedtls_pk_setup_opaque` / custom `mbedtls_pk_info_t`) calling host key provider; external-key + async offload support in P2/P5; document OpenSSL-first for QUIC/ECH anyway.
- **Async handshake offload (`tls_handshake_offload on|auto`):**
  - Problem: PKCS#11/HSM sign calls can take milliseconds; doing them on the event loop stalls all connections. OpenSSL/mbedTLS TLS handshakes are CPU+crypto; TLS 1.3 signatures happen in handshake.
  - Design: per-worker offload thread pool (`offload_threads`, default `min(2, workers? 1..4)` when any external key/HSM configured, else 0; configurable). For flagged sites/keys, core moves the handshake state machine computation to a pool job using memory BIOs (OpenSSL) / memory buffers; event loop continues with ciphertext buffering and nonblocking socket I/O. Job returns next handshake output/status; host resumes. Handshake timeout enforced in loop. Keep normal inline path for pure-software keys (zero copy/perf).
  - POST-handshake key updates/renegotiation (rare) can use the same async path for external keys; TLS 1.3 post-handshake auth disabled or async.
  - QUIC + external keys: QUIC stack drives TLS without sockets; add a similar async handshake job path using CRYPTO frame buffers; if not feasible in OpenSSL/mbedTLS adapters, mark as experimental/later task (document limitation honestly). Symmetric QUIC/TLS record crypto stays in-process (HSM only signs/decrypts; TLS 1.3 forward-secret keys derive in process).
- **kTLS (`tls_ktls on|off`):** core TLS adapter sets kernel TLS on supported Linux/OpenSSL; enables `sendfile`/`splice` with TLS sockets and kernel crypto offload; report via `--tls-features`; not available on mbedTLS/QUIC. This is an SSL offload optimization in core (not a module).
- **Crypto offload pool:** shared host thread pool API (`offload_submit`) used by TLS handshake, PKCS#11 sign/decrypt, WAF? (WAF scans CPU; consider per-request thread only for large bodies), OIDC JWKS verify? (small inline verify), ACME CSR key generation. Bounded queue; overload behavior fail/handoff/timeout config; metrics.
- **PKCS#11 module (`mod-pkcs11`):**
  - Own implementation via PKCS#11 C API (dlopen provider library path from config, e.g., SoftHSM2, YubiHSM, CloudHSM, Thales, Utimaco, tpm2-pkcs11) or optional delegation to system OpenSSL `pkcs11-provider`. No compile-time dependency on HSM libs in core.
  - Config: provider path, slot/token label/serial, PIN via secret ref (never argv/log), session pool size, max async ops, timeout; URI object selection (`token`, `object`, `id`, `type`, `label`; label/ID escaping rules); discover cert objects; key attributes; supported mechanisms map (RSA PKCS#1/PSS, ECDSA, EdDSA, ML-DSA if token); C_Login/SO pin handling; session recovery on `CKR_SESSION_HANDLE_INVALID`/token removal; fail-closed.
  - Key ops submitted to offload pool; per-worker session pools; metrics (latency histogram, errors, inflight); audit events (key id, not PIN).
  - TLS integration: `tls_key pkcs11:…`; mTLS client keys; ACME CSR/cert key can be HSM-backed via key provider (`mod-acme` generates key in HSM and emits CSR without exporting private key); ECH key or OCSP signing later.
  - Tests: SoftHSM2 (install in CI, create token/key/cert), RSA/ECDSA/EdDSA sign via TLS handshake (server + client mTLS), failure injection (wrong PIN, removed token, slow proxy HSM simulation), latency test proving loop isn't blocked, multi-worker session correctness.
- **FIPS / compliance:** future FIPS OpenSSL build + provider docs; module reports key origin and algorithm in startup/status; no claims of FIPS unless backend is validated.

### 4.8 WebTransport and protocol extension hooks

- Core keeps QUIC/HTTP/3/WebTransport draft-17 transport, capsule flow control, stream/datagram plumbing. Config/SETTINGS_WT_ENABLED only when a handler module is active for the site (or explicit core `webtransport on` when handler exists); otherwise no advertisement.
- New handler interface `mf_wt_handler_ops`:
  - `accept(session_info)` — headers, authority, path, origin, subprotocols, client info; returns accept/reject or async decision via HTTP-style filter phases on the CONNECT request first.
  - `on_stream_open(session, stream_id, kind bidi/uni, headers)`, `on_stream_data(stream, buf, fin)`, `on_datagram(session, buf)`, `on_closed(session, error_code)`; write/open/close stream APIs; backpressure + flow-control integration; per-session async jobs.
  - Configuration via module block; routing by existing route prefix? Handler can choose sessions by path/authority in `on_request_headers`/`accept`; multiple handlers priority-ordered.
- `modules/examples/wt-echo/` reproduces existing `open-uni:`/`open-bidi:` demo behavior and echo/datagram tests after removal from core.
- Future `mod-wt-proxy`: terminate WT at Minnow and bridge to backend (backend over WT/HTTP3 or a local stream protocol); not required for initial release; plan interface so it's possible.
- WebSocket over H2/H3 and SSE: expose `mf_stream_filter_ops` for frame/chunk transforms (WS frame payload, SSE events) with backpressure; optional, added P3; plain H1 WS tunnel stays core.
- Generic protocol/ALPN extension: modules can register ALPN identifiers in `TLS_HELLO` (e.g., `acme-tls/1`) to receive connections after TLS with an opaque connection stream; enables ACME TLS-ALPN-01 and future custom protocols. Keep scope minimal and documented.

### 4.9 Observability, audit, and logging

- Core keeps Prometheus text endpoint (`metrics_path`), metrics registry, common/JSON access logs, `traceparent` generation outbound.
- Module APIs:
  - Metrics registration with bounded label sets; shared SHM counters/histograms; `minnow_module_info{name,version,abi,hash}` series; hook latency/error counters per module.
  - `request_log_add` structured fields (JSON logs include `mod_<id>.<key>`; common format only documented extensions); per-site log level honored.
  - Audit event stream (`audit_log` config path/sink; JSON lines with timestamp, request_id, client, user/identity, module, action, rule_id, outcome, reason) for authn/authz/WAF/ACME/PKCS#11/admin; modules never write secrets.
  - Log sinks interface for modules (file/syslog/HTTP) if core log_file isn't enough; OTel module uses trace/metric/log APIs.
  - Trace context: extract incoming W3C `traceparent`/`tracestate` (if present and valid) and expose to modules; generate one if absent (existing behavior); preserve when proxying; module span API attaches request spans (name, attributes, status, child spans). Sampling decisions from module config/trace context.
- Slow-hook watchdog: host measures callback duration; logs warning + increments metric when > configured threshold (diagnostic only, no interruption except hard timeouts on async waits).

### 4.10 Performance engineering (mandatory)

Design rules:
1. **Compiled pipeline:** per site/route, at config commit, build `MfPlan` with phase arrays of bound calls only for active modules and configured site policies. No linked lists/hash lookups per request; no dynamic allocation for plans.
2. **Single flag fast path:** request/connection has `uint64_t hook_mask` / `plan->flags`. If `plan == NULL` (no module config for site), dispatch path is byte-for-byte equivalent to 0.6 apart from one predicted branch. If only headers filters, body paths untouched (no body buffering callbacks registered).
3. **Zero-copy buffers:** refcounted `mf_buf` chains; read-only slices for inspection; copy only when modified. Static fast path cache/sendfile remains when no body/response filters are active. Compression modules operate on streaming buffer chains.
4. **Streaming by default:** `BODY_FULL` is opt-in per module/policy with explicit byte caps/spool; otherwise chunked streaming with backpressure. One chunk path for H1/H2/H3.
5. **No locks on loop thread:** per-worker read-mostly state and immutable site config; SHM atomics for cross-worker counters; locks only around rare registration/allocation/admin operations.
6. **Async offload:** thread pools sized lazily and bounded; cancellable jobs; queue caps; backpressure; slow ops never block loop. Modules must use host async APIs.
7. **Benchmark gates (CI):**
   - No-module regression: all scenarios in `docs/BENCHMARKS.md` / `test/bench_regression.py` within ±1% (median of ≥5 runs, quiet host; use baseline JSON captured in P0). If host noise makes this flaky, compare with threshold ±2% and document, but target is ±1%.
   - Header-only test module at c=20 1 KiB: ≥95% of baseline req/s (≤5% overhead) single worker; publish numbers in `docs/BENCHMARKS.md`.
   - Body streaming test module: throughput ≈ line rate / no full-body memory growth; RSS bounded (e.g., large upload/download with 64 KiB chunks; assert max RSS below cap).
   - Hot reload/load/unload: zero error responses during 100 reload/filter cycles under `wrk`/`h2load`; no FD/memory growth beyond configured bounds.
   - WASM/sidecar overhead documented separately; not applied to fast path.
   - Add microbenchmark for hook dispatch (`test/module_bench.c`) and store results.
8. **Memory:** module SHM arena fixed/bounded; per-request state lazily allocated; config module objects freed with generation; no leaking on reload; ASan/valgrind runs.

### 4.11 Security, trust, and failure handling

- **Native module trust:** full code execution in worker with dropped privileges (`user`/`group`/`chroot` apply). Trusted-by-signature + directory permissions; optional `allow_unsigned_modules on` for development logs warning. Runtime `module load` verifies manifest hash + Ed25519 signature (keys under `/etc/minnow/trusted-keys.d/`, multiple key IDs; rotation). Refuse world-writable module files/dirs (stat check) and symlinks outside configured dirs.
- **Master isolation:** no module code/constructors in master; loader operates in workers; `minnow -t` loads modules in the CLI process intentionally.
- **Worker crash containment:** module bug/crash kills at most one worker; master restarts it; other workers/connections continue. Document blast radius: in-flight connections/streams on that worker drop; use N workers for HA; WASM/sidecar for untrusted/risky logic. Test with `mod_test_crash`.
- **Unload/quiescence:** per-module per-worker `inflight` counter incremented before any callback, decremented after (including async ops); generation pin per request/connection; after config commit old gen receives no new work; once inflight zero and no retained buffers/async jobs: call `free_site_cfg`, `shutdown`, then `dlclose` (or tombstone if module sets `CANNOT_UNLOAD` or `dlclose` is unsafe / threads remain). Content-addressed copy paths prevent stale dlopen. Limit tombstones (config `module_max_tombstones`, default 16); if exceeded, refuse further reloads with clear error until worker restart.
- **Async cancellation/timeouts:** host cancels jobs on request abort; module must tolerate late completion (host discards if request dead); phase timeouts (`module_timeout` global/per-site, default e.g., 10s, configurable) close request with 504/502 and metric; never leak.
- **Resource caps:** per-module memory accounting via host allocator? (best-effort per-request arena + body caps; SHM arena caps); body limits; max concurrent async jobs per module/worker; header/body sizes; WAF spool limits; OTel queue caps.
- **Input validation at boundary:** handle magic/generation checks; NULL/zero-length checks; buffer lengths; module return status validation; fuzz mock modules (malicious ABI sequences) and configs; ASan/UBSan/TSan on core + fixture modules.
- **Supply chain:** signed release modules + manifests; SBOM (core + each module + third-party libs); reproducible builds where possible; CVE process/`SECURITY.md`; module ABI CI. Native third-party modules must state license/source; loader records hash.
- **Sandbox interactions:** worker seccomp/Landlock hardening must allow module loading/threads/file/network access as needed; do not apply a seccomp profile that blocks `dlopen`/`mmap PROT_EXEC` unless modules are preloaded before sealing; plan: apply optional seccomp after module startup? Hot load later would fail; provide `modules.seccomp_allow_dlopen on/off` documented; WASM/sidecar path for restricted workers. Run hardening tests both with/without modules.
- **Secrets:** config secrets via file/env; cleared from memory on free (best-effort `explicit_bzero`); never dumped/logged; PKCS#11 PIN only file/env; module error messages sanitized.
- **TLS correctness:** fail closed on unknown key URI/provider failure; no fallback to software key; OCSP/CRL behavior unchanged; external key errors map to handshake failure with audit/metrics (no key data); verify no timing leaks in auth modules (constant-time password/token compare where applicable).

### 4.12 SHM, cross-worker transactions, admin/CLI

#### SHM module arena
- Reserve a separate SHM segment at startup (`module_shm_size`, default e.g., 8 MiB; config global) mapped in master before fork; include it in the worker control block or map via shared fd. Contains:
  - module registry descriptors for current committed generation (module count fixed max e.g., 64; each: name, id, version, path hash, load order, flags, manifest digest);
  - module SHM allocator free lists/blocks (bump + free list; simple mutex/spinlock; no pointer values stored in shared structures — offsets only);
  - metrics slots/labels; module command/transaction state; per-worker ack arrays (`MF_CTL_MAX_WORKERS` = 256).
- Exhaustion is a config/load error, never undefined behavior. Include `minnow module status` showing bytes used.
- Bump `MF_CTL_MAGIC`/version when embedded control fields added; update tests.

#### Hot transaction state machine (config reload, module load/unload, module config reload)

States (in SHM, initiated by admin command in a worker; polled by every worker loop/admin tick):

```
IDLE -> PREPARE(seq, action, raw_config_gen, staged libs) -> STAGE_ACK(all workers loaded+validated+compiled)
     -> COMMIT(seq) -> workers publish new generation at loop safe boundary -> COMMIT_ACK(all)
     -> DRAIN old generation (no new refs; wait inflight == 0) -> RETIRE old module/cfg -> IDLE
     any failure/timeout before COMMIT -> ABORT (workers unload staged, keep old gen) -> IDLE
```

Details:
- Sequence counter `txn_seq` + state + action + payload (config path/gen, module name/path/hash/order, admin origin) in SHM.
- Every worker observes changes at loop safe points (also admin thread wakes loop via eventfd? Use existing poll interval/config_gen style; wake via eventfd in MfCtl if using shared wake pipe; simplest: bounded epoll wait e.g. existing ticks). Workers execute prepare in **loader thread** for dlopen/init, then loop thread parses/compiles config and reports result in per-worker ack slot (`ack_seq`, `result`, `error[256]`).
- Initiator (admin worker thread) waits for all live registered workers' `ack_seq == txn_seq` (timeout configurable, e.g., 30s) → writes `COMMIT(seq)`; workers publish new `MfModuleSet` + core Config/TLS at loop safe boundary and ack; initiator waits commit acks, then marks DRAIN. If any error/timeout → `ABORT(seq)`; workers discard staged state and unload staged libs; initiator returns error message including worker index/error.
- **Worker crash/restart during transaction:** master restarts worker; new worker loads last committed generation/config from SHM and participates in future transactions. Initiator detects dead worker via PID/registration and aborts if in PREPARE (unless it was never part of committed state); define behavior and tests. Master supervision shouldn’t block waiting for module loads.
- **Startup:** master binds/listens; workers start, load modules/config, set `startup_ready` per worker; master waits all ready or error → abort process. No requests served until ready.
- **Deferred commit semantics:** a worker commits when it reaches loop safe boundary (between requests or nonblocking poll iteration); in-flight requests that started before commit use old generation pinned by refcount; new requests use new generation. Long-lived connections/streams keep old gen until closed; unload waits (admin reports `pending drain: N streams`); `module unload` defaults to wait with timeout; can `--no-wait` leave retired after drain.
- **Module load without config** (`minnow module load path`): stage+init library into every worker registry as available (not referenced by config); optional config reload then uses it. `module unload` refuses if referenced by current config; `module reload <name>` stages new file version, commits new gen, swaps references for sites via a config-less internal recompile? Simplest: `module reload` requires module not referenced OR triggers re-validation/recompile of current config referencing it (implement as reload of current config path with new lib version, atomic). Document.
- **Admin verbs (extend `runtime.c` line protocol; CLI in `server.c`/new `module_cli.c`):**
  - `module list [--json]` — loaded, version, hash, tier, active sites, in-flight, SHM bytes, status (`active`, `staged`, `retired`, `tombstone`).
  - `module info <name>` — capabilities, interfaces, directives, config summary, metrics.
  - `module validate <path> [--manifest <path>]` — ABI/signature/manifest check in a short-lived child process; print capabilities/directives.
  - `module load <path> [manifest]` — stage/init (signature checked); all-worker ack.
  - `module unload <name> [--wait|--no-wait]` — only if unreferenced; drain/retire.
  - `module reload <name> <path>` — stage new version, recompile current config atomically.
  - `module trust list|add|remove` (or trust files only; document; maybe no write via admin, file-based).
  - `reload [path]` — extended atomic transaction covering core config + module libs + site configs; errors roll back.
  - `status`/`metrics` include module info; `--dump-config` module blocks.
- **CLI additions:** `minnow module ...`; `minnow --modules` list compiled-in/loaded; `minnow -t` validates modules; `minnow --tls-features` includes provider/offload capabilities; `minnow module doc <name>` prints directives (from manifest/module metadata) if feasible.
- **Packaging paths:** default module dir `/usr/lib/minnow/modules`; config dir `/etc/minnow/modules.d/*.conf` (`include`); trust keys `/etc/minnow/trusted-keys.d/`; runtime loaded copies `/run/minnow/modules/`; docs `/usr/share/doc/minnow/modules/`; headers `/usr/include/minnow`, `pkg-config` file `minnow-module.pc`.

#### Manifest (external file next to `.so` or registry package)

```json
{
  "schema": 1,
  "id": "org.minnow.waf",
  "name": "waf",
  "version": "1.0.0",
  "abi": { "major": 1, "min_minor": 0 },
  "binary": "libminnow_mod_waf.so",
  "sha256": "<hex>",
  "tier": "native",
  "license": "Apache-2.0",
  "directives": [
    { "name": "waf_rule", "scope": ["server"], "repeatable": true }
  ],
  "dependencies": [],
  "signature": { "alg": "ed25519", "key_id": "minnow-release-2026", "value": "<base64>" }
}
```
- Manifest is scanned by master for directive/name metadata; must not require code execution. Signature covers canonical manifest fields + binary hash.
- `minnow module validate` verifies structure/hash; workers verify again before load (defense in depth).

### 4.13 Module packaging / distribution layout (repo and install)

Repo:
```
include/minnow/                 public ABI headers
src/module/                     kernel: registry, loader, abi, manifest, sig, shm, pipeline, admin, sdk support
modules/                        first-party modules
  acme/ pki/ pkcs11/ auth-oidc/ auth-ldap/ auth-basic/ extproc/ waf/ otel/ codec-brotli/ codec-zstd/
  regex-pcre2/ lb-policy/ wasm/ examples/wt-echo/ ...
modules/common/                 optional shared module helpers (only via host API; no core internals)
sdk/                            Rust crate + C++ wrapper + module template + WIT definitions
scripts/                        build modules, sign manifests, new-module scaffold, release packaging
test/modules/                   fixture/native test modules
test/                           probes (module_probe.py, module_hot_reload_probe.py, etc.)
docs/MODULES.md                 user + module developer guide
docs/ABI.md (or generated)     ABI versioning/compat policy
```

Install:
```
/usr/bin/minnow
/usr/lib/minnow/modules/<name>-<version>/{binary,manifest.json,LICENSE,README}
/usr/include/minnow/*.h
/usr/lib/pkgconfig/minnow-module.pc
/etc/minnow/trusted-keys.d/*.pub
/run/minnow/modules/<sha256>.so (runtime)
```

Build:
- `make` builds core only (no third-party module deps).
- `make modules` builds first-party modules into `build/modules/` + manifests/signatures (if `MF_SIGN_KEY` env provided; unsigned dev manifests flagged).
- `make modules-static` builds selected modules into a `minnow-full` binary using the same interface tables.
- Optional targets: `make module-waf`, `make module-pkcs11`, `make module-wasm` with dependency checks; failures for missing optional libs don't break plain `make`.
- `make test` runs core tests; `make test-modules` builds fixture modules and runs probes (included in `make test` when modules built; document a combined `make test-all`).

---

## 5. Module catalog and extraction plan

### 5.1 Catalog summary

| Module | Tier | Interfaces / hooks | New or moved | Depends on host APIs | Priority |
|---|---|---|---|---|---|
| `mod-acme` | T1 | HTTP filter (challenge), TLS cert/key source, TLS-ALPN, admin/CLI, metrics, HTTP client, key provider | Move core ACME + add full ACME | http_client, crypto, tls cert source, secrets, admin, config | P4/P5 |
| `mod-pki` | T1 | cert rotation/OCSP/CRL discovery, metrics | New (optional; core stapling stays) | http_client, tls staple update, admin | P5+ |
| `mod-pkcs11` | T1 | TLS key provider, crypto ops, async offload | New | tls provider, async/offload, secrets, metrics, audit | P5 |
| `mod-waf` | T1 | request/response headers+body filters, config, metrics, audit | New | streaming body, headers, config, audit | P5 |
| `mod-auth-oidc` | T1 | HTTP filters (authn/authz/response), session store, metrics | New | http_client, crypto/JWT verify, JSON, secrets, SHM/KV, timers, cookies/header APIs | P5 |
| `mod-auth-ldap` | T1 | authn filter | New | async TCP/TLS client host API, config, SHM | P5 |
| `mod-auth-basic` | T1 | authn filter | New | crypto/util, config | P5 |
| `mod-auth-saml` | T1 | authn/authz filters (SP) | New, optional/later | XML signature/canonicalization library isolated in module, config, SHM sessions | P6/later |
| `mod-auth-kerberos` | T1 | authn filter (SPNEGO/GSSAPI) | New, optional/later | system GSSAPI/libsasl isolated in module; AD SSO | P6/later |
| `mod-extproc` | T1 | HTTP filters, HTTP client, async | New | http_client, body streaming, config | P5 |
| `mod-otel` | T1 | metric/log/trace exporter, log sink | New | metrics/trace/log APIs, http_client, async, SHM queue | P5 |
| `mod-codec-brotli` | T1 | response codec | Move `dyncomp.c` brotli | codec hook, buf, dlopen | P4 |
| `mod-codec-zstd` | T1 | response codec | Move `dyncomp.c` zstd | codec hook, buf, dlopen | P4 |
| `mod-regex-pcre2` | T1 | matcher provider, config | New | matcher API, config, optional PCRE2 dlopen | P6 |
| `mod-wasm` | T1 host + T2 plugins | HTTP filters, config, component loader | New | everything (filters, async, buf, JSON, metrics/log) + wasmtime | P6 |
| `mod-wt-echo`/`mod-wt-proxy` | T1 | WebTransport handler | Move demo / new | WebTransport API | P4/P6 |
| `mod-lb-policy` | T1 | LB selection hook | New/extract later | upstream/LB API | P6 |
| `mod-cache-disk`/`cache-policy` | T1 | cache store/policy hook | New | cache API, fs async | P6 |
| `mod-session-redis` | T1 | KV/session store provider | New | http/TCP/TLS client, config | P6 |
| `mod-dns-exec`/`mod-dns-rfc2136`/provider | T1 | ACME DNS-01 provider hook | New | http_client, exec/async, secrets | P5/P6 |
| `mod-geoip` | T1 | access/matcher hook | New | mmap file API? host file map + matcher | P6 |
| `mod-log-sink` | T1 | log sink | New | log API, http/syslog | P6 |
| `mod-upstream-*` | T1 | backend protocol hook | New | backend API | P6+ |
| `mod-htaccess-compat` | T1 | request phase rewrite/matcher | Optional/new | matcher/config | Later |
| `mod-extauthz` (or same `mod-extproc`) | T1 | ext_authz protocol client | New | http_client + HTTP/2 client | P5/P6 |

### 5.2 Flagship module specifications

#### `mod-acme` (full ACME)
- Config block: `module acme { directory <url>; account_key <file|pkcs11:...>; certs <dir>; challenge http01|tls-alpn01|dns01; dns_provider <name> {...}; renew_before 30d; hooks... }`; legacy directives (`acme_challenge`, `acme_challenge_dir`, `acme_renew_hook`, `--acme-issue` CLI) register for compatibility when module is installed.
- Cancellation: none; module owns order/account state, safe atomic file writes, account key reuse.
- HTTP-01: register token/key-auth and serve `/.well-known/acme-challenge/<token>` via early request filter (bounded token map, expiry).
- TLS-ALPN-01: ALPN `acme-tls/1` handler at TLS_HELLO returning ephemeral self-signed cert with acmeIdentifier extension (needs host cert-source API and TLS handshake hook/ALPN dispatch).
- DNS-01: provider interface/config; concrete providers: `exec` (run hook command with env `MF_ACME_DOMAIN/TXT_VALUE/TOKEN`), `rfc2136` (TSIG update), HTTP providers (Cloudflare etc. later); wildcard support; propagation checks via host DNS client; TTLs.
- Scheduler: host timers with jitter/backoff, renewal before expiry, `acme_renew_hook`/cert deployment, notify core TLS reload/cert source rotation; state persistence with atomic rename + fsync; metrics `acme_renew_*`, `acme_cert_expiry_seconds`; audit logs.
- HSM keys: CSR generation via host key provider when URI `pkcs11:` configured (coordinate with mod-pkcs11).
- Tests: existing `test/acme_c_probe.py` adapted to module; mock ACME server (existing test CA/pebble?); HTTP-01/TLS-ALPN-01/DNS-01 with fake provider/hook; renewal scheduler expiry; failure/rollback; multi-worker (one worker/txn runs issuance via SHM lock to avoid duplicate orders).

#### `mod-pkcs11`
- Config: providers, token, PIN (secret ref), sessions, async timeout, metrics; support multiple PKCS#11 modules/tokens; per-site key URIs via `tls_key`.
- Implementation: dlopen PKCS#11 library, C_Initialize per worker/process (fork-safety: after fork in worker; provider may require init in child; ensure no pre-fork init), slot/token enumeration, session pool, login, find keys/certs by URI attrs, mechanisms; sign/decrypt/verify; key handle caching; retry/re-login; thread-safe handoff to offload threads (PKCS#11 sessions may not be thread-safe; pool sessions per worker, one op at a time per session; or C_Login RO sessions per thread).
- Core integration: key provider registry; `tls_key pkcs11:...`; `tls_cert` can remain PEM file or token cert object; mTLS client cert key; handshake offload; optional cert object fetch; rotation notification via host reload.
- Tests: SoftHSM2 CI job; deterministic failure-injection provider (mock PKCS#11 library with delays/errors) to prove nonblocking + timeouts; RSA/EC/EdDSA handshake matrix; multi-worker sessions; memory/key-never-exported checks; benchmark handshakes/sec and event-loop stall (no >X ms stall).

#### `mod-auth-oidc` (OIDC + JWT)
- Modes: browser OIDC Authorization Code + PKCE (`authorization_request`, callback endpoint served via filter/route interception; module-owned handlers), and bearer JWT verification (stateless API).
- Config: providers (issuer, discovery URL, client_id, client_secret secret ref, scopes, redirect_uri, cookie/session settings, claim/group mapping to headers, required groups/claims, logout), multiple providers/sites, session store (`shm` or `session_store` module), JWKS refresh interval/backoff, clock skew, algorithms allowlist, access token introspection optional (OIDC userinfo/introspection).
- Security: state+nonce+PKCE, encrypted/signed session cookie (host crypto or libsodium? use host AES-GCM/ChaCha? host crypto API needs AEAD; add to host crypto or module links OpenSSL? prefer host AEAD API), `HttpOnly/Secure/SameSite`, rotation, CSRF logout, open-redirect validation, token signature verify (RS256/384/512, ES256/384/512, EdDSA; ML-DSA optional), `iss`/`aud`/`exp`/`nbf`/`azp`, JWKS caching/retry, no `alg=none`, key rotation.
- Flow: `authn` filter checks session; if absent redirect to IdP; callback handler exchanges code via host HTTP client (TLS verify); validate ID token; create session; set identity/headers; refresh token handling (optional) on expiry; logout clears session & optional RP-initiated logout.
- Tests: Python mock OIDC provider (HTTP on localhost with generated keys via OpenSSL/Python cryptography); flows (login/callback/session/expiry/refresh/logout), invalid tokens, wrong signature/alg/nonce/state, JWKS rotation, Claim mapping, concurrent requests, session store multi-worker, cookie flags; benchmark filter overhead (token cached session).

#### `mod-auth-ldap`
- Config: server URI `ldap://`/`ldaps://`, StartTLS, CA/cert verify, bind DN template / search-bind, base DN, filter template with escaping, attributes (uid, mail, memberOf), groups (nested `memberOf:1.2.840.113556.1.4.1941` AD matching), timeouts, pool size, cache.
- Implementation needs TLS client sockets: extend host with generic async TCP/TLS client or use host `net` API (recommended: `mf_net_connect(host, port, tls_opts, cb)` + nonblocking read/write hooks) so OIDC/OTel/LDAP all share. BER/LDAP encoding in module; StartTLS upgrade via host TLS client; connection pool per worker.
- Security: LDAP injection escaping, credential compare only via bind, no password logging, empty-password anonymous bind rejection, TLS verification default on, timeouts/circuit breaker, fail closed.
- Tests: `slapd` integration (install in CI or skip gracefully with explicit skip message) or local LDAP test server fixture; group mapping, StartTLS, invalid creds, timeouts, pooling, multi-worker.

#### `mod-extproc` (forward-auth / ext_authz / ext_proc)
- Config: endpoint(s) UDS/TCP/TLS/mTLS, protocol `native-http` (HTTP/1.1 JSON/chunked), `envoy-ext-authz-grpc` later, timeout, `failure_mode: open|closed`, body forwarding limit, copy-allow headers, request header allowlist/denylist, cache TTL, retry/circuit breaker, max in-flight, streaming response processing.
- Native simple protocol documented: request JSON/chunked with method/scheme/authority/path/headers/client IP/TLS metadata/identity/body chunks; response JSON decision/status/headers/body; streaming frames for ext_proc.
- Used for: Authelia/Authentik/oauth2-proxy (HTTP forward-auth), OPA, Coraza sidecar, DLP/antivirus, custom auth.
- Tests: mock auth/WAF server verifying allow/deny/redirect/header copy/body streaming/timeouts/failure modes/circuit breaker/metrics; benchmark overhead; pooled connection reuse; TLS/UDS.

#### `mod-waf`
- Native C++ module wrapping libmodsecurity3 via `dlopen` (optional build; no hard link in core). Config: rules file/dir (CRS), mode `detection|on`, body limit/spool, response inspection, per-site policies, audit log destination (host audit), rule reload (`minnow waf reload` via admin broadcast or file mtime), score thresholds/paranoia level.
- Hooks: request headers (phase 1/2), request body streaming chunks (phase 2/3 with `mcr_ProcessRequestBody`), response headers/body (phase 4/5 if enabled), interruption → 403 with configurable body/rule id, DetectionOnly logs only; per-request ModSecurity transaction cleanup on abort; body caps enforce `SecRequestBodyLimit` style; temp files via host spool API or module's own restricted tmp (prefer host spool).
- Performance: skip module when no WAF config; only inspect bodies/routes configured; record hook duration; benchmark with CRS rules on 1 KiB/64 KiB; compare to sidecar.
- Tests: install libmodsecurity3 in CI (optional job; if missing, skip tests with marker); OWASP CRS fixtures for SQLi/XSS/path traversal/header injection; false-positive sanity on normal requests; DetectionOnly vs On; audit/metrics; rules reload; streaming bodies; large body limits.
- Sidecar alternative: `mod-extproc` + `examples/sidecars/coraza-waf` (Go using Coraza + OWASP CRS, HTTP native protocol) documented; satisfies PCI DSS 4.0 6.4.2 options.

#### SSO / AD / LDAP coverage strategy (normative)
- **Direct modules:** OIDC/JWT (`mod-auth-oidc`), LDAP/Active Directory (`mod-auth-ldap` with AD `memberOf`/LDAP_MATCHING_RULE_IN_CHAIN group support, StartTLS/LDAPS), HTTP Basic (`mod-auth-basic`).
- **Delegated SSO (recommended for SAML, MFA, social IdPs, heterogeneous estates):** `mod-extproc` forward-auth to Authelia/Authentik/oauth2-proxy/Keycloak; this covers SAML, Kerberos/SPNEGO, WebAuthn/MFA, and any enterprise IdP without bloating Minnow or duplicating IdP logic. Native `mod-auth-saml` and `mod-auth-kerberos` are optional later modules for environments that cannot run a gateway IdP; isolate their heavy XML/GSSAPI dependencies inside modules and never link them into core.
- **Windows/AD:** LDAP is the default cross-platform path; Kerberos/SPNEGO can be delegated to an IdP/forward-auth or added by `mod-auth-kerberos` later. IIS-only Windows integrated auth (NTLM/Kerberos negotiate) is not a core goal; document this boundary.

#### `mod-otel`
- Config: endpoint(s), protocol `http/json` first (OTLP/HTTP JSON; supports protobuf later), headers/auth, TLS/CA/mTLS, resource attributes (service.name, etc.), batching (queue capacity, batch size, flush interval, retry/backoff, drop policy), metrics selection/interval, traces sampling (parent-based/ratio/always), logs/audit export, timeout.
- Implementation: consumes core metrics registry + trace API + log/audit hooks; background worker thread (module-owned) with bounded ring queue in SHM or per-worker; encode OTLP JSON; async HTTP client; retry with backoff; metrics for drops/queue depth; never blocks loop. Traces: request root span from incoming/generated traceparent, spans for proxy upstream, auth/WAF hooks via host span API; metrics names mapping; logs/audit events.
- Tests: mock collector HTTP server asserts payload schema fields/trace IDs/metrics/logs; collector down → bounded queue/drop; graceful shutdown flush; benchmark overhead (should be tiny; sampling).

#### `mod-regex-pcre2`
- Matcher/rewrite provider using PCRE2 via `dlopen` (optional dependency) or built-in compile option; host matcher API provides request target/headers/host/method variables; regex limits (pattern length, match limit, depth, timeout via host? PCRE2 match limit/depth; precompile at config; reject catastrophic patterns? document/benchmark); return capture groups into host variable slots for rewrites/headers/logging.
- Core must extend routing to consult matcher providers or expose rewrite/header rules from module; design in P2-08; ensure prefix fast path unchanged when module unused.

#### `mod-wt-echo` / `mod-wt-proxy`
- `wt-echo`: registers WebTransport handler on configured path; accepts CONNECT; echoes datagrams/streams; supports `open-uni:`/`open-bidi:` behavior for tests; proves WIT/handler API.
- `wt-proxy` (later): bridges WT streams/datagrams to backend (e.g., local UDS length-prefixed framing or HTTP/3 WebTransport upstream); define protocol; no core changes.

#### `mod-wasm`
- Native host module: optional link/dlfopen `libwasmtime`; config: `component <path.wasm|.cwasm> <route/policy>`, capabilities allowlist (request headers/body, response headers/body, KV store, logs), limits (fuel/epoch timeout, memory, table, max instances), AOT cache dir, threads per worker.
- WIT world `minnow:filter@1.0.0` with phase functions (on-request-headers, on-request-body-chunk, on-response-headers, on-response-body-chunk, on-complete) + host imports (log, metric, get/set KV, time); async support via WASI 0.3 streams/futures bridged to host; component instances pooled per worker; component load/validate happens in loader thread/CLI (`minnow module wasm compile`?); hot reload via config generation.
- Sandbox: no WASI filesystem/network/env unless explicitly granted; traps become errors/logs, never crash; caps; memory accounting; tests with fixture Rust component (CI optional if toolchain absent; ship prebuilt small fixture? avoid binary artifacts; build in CI job).
- Proxy-Wasm compatibility layer: optional future task (needs ABI/SDK mapping; not v1).

### 5.3 Extraction details / compatibility plan

- **ACME:** Move source to `modules/acme/`; core changes:
  - Remove `src/acme_client.c` from core build; expose host HTTP client/crypto/JSON/CLI admin registration.
  - Move challenge serving/config directives to module registration; keep `include`d example configs? Update examples/tests to load module bundle (`modules.d/acme.conf` or automatic built-in module static?).
  - Keep `tls_cert` mtime watcher + `acme_renew_hook` behavior: keep `acme_renew_hook` directive in module (registered); core's cert watcher triggers reload when `tls_cert` changes as today; module deploys file then core watcher reloads. For cert source providers (ACME can install direct via provider), use host TLS reload API.
  - `scripts/acme_provision.sh` still works (external certbot); `--acme-issue` CLI becomes module-provided command: `minnow acme-issue ...`? Keep exact flag `--acme-issue` supported when module loaded (CLI dispatch to module admin command with module loaded in CLI process? CLI invocation may need standalone mode: implement CLI as module command executed in a short-lived process loading module or via admin socket; document). Simplest: `minnow acme issue ...` admin/CLI when module active, keep alias `--acme-issue` routing to module; if module not installed, clear error.
  - Tests: transform `test/acme_c_probe.py` to run with module bundle; `make test` default core-only should keep non-ACME tests; `make test-all` runs module tests; release configs include modules.
- **Brotli/Zstd:** `modules/codec-brotli/module.c` wraps dlopen `libbrotlienc`; registers codec `br`; same for zstd `zst`; host negotiator asks registered codecs; levels from config/global; `precompressed` sidecar selection stays core. Keep `test/gzip_probe.py` features; add module tests; default core without codecs still supports gzip; example config updates.
- **WebTransport demo:** remove hooks from `server.c`; add handler API + `modules/examples/wt-echo`; update `test/http3_probe.py`/WT tests to load module; README wording updated (protocol core + module handlers).
- **Backward compatibility:** release bundles ship modules + manifests; legacy directives recognized via manifest metadata + module registration; examples updated; docs migration table; no core API break for users not using extracted features. If a core-only build is desired, core rejects legacy directives with install hint.

---

## 6. Implementation plan (pure actions, no time estimates)

Dependencies: P0 → P1 → P2 → P3 → P4 → P5/P6 → P7. P5 modules can run partly in parallel once P3/P4 land. Each phase ends with a **Gate**; do not merge broken gates.

### Phase 0 — Baselines, ADRs, and de-risking spikes

- [ ] **P0-01** Capture baseline measurements on the current tree before any change:
  - Run `make -j$(nproc)`, `make TLS_BACKEND=openssl -j$(nproc)`, `make test`, `sh test/static_analysis.sh`.
  - Run the benchmark suite from `docs/BENCHMARKS.md` (`python3 test/bench_matrix.py ...`, `test/bench_regression.py`, `wrk`/`h2load` scenarios) and save raw results + host details under `local/baseline-0.6/` (not committed). Record: 1 KiB c=1/20/100/200, churn, 64 KiB cached, 1 MiB streamed, 404/304/206, gzip, TLS 1.3, HTTP/2, HTTP/3, RSS, binary sizes for all four release variants.
  - Add a checked-in benchmark threshold config file `test/module_bench_gates.json` (scenario names + allowed regression) to be used by P1/P2 CI script.
- [ ] **P0-02** Write ADRs (concise, committed under `docs/adr/` or appended to `docs/MODULARITY_PLAN.md` if preferred — use separate files to keep this plan stable):
  - `0001-module-tiers.md` (T0–T3, trust model)
  - `0002-abi-v1.md` (entry, tables, memory, versioning)
  - `0003-hot-transaction.md` (SHM barrier/states, worker restart)
  - `0004-tls-key-provider-offload.md` (OpenSSL/mbedTLS strategy, kTLS)
  - `0005-config-extension.md` (module blocks, manifest directives, master/worker split)
  - `0006-wasm-host.md` (WIT world, limits, wasmtime optional)
- [ ] **P0-03** Run risky spikes in `local/spikes/` (prototype code not committed) and document outcomes/decisions:
  - **S1 dlopen/unload:** tiny module with thread + `dlopen` in forked child, unload after quiescence; verify no crash/leak; test `dlclose` limits; decide tombstone policy numbers.
  - **S2 OpenSSL memory-BIO handshake offload:** run `SSL_do_handshake` in a worker thread on memory BIOs with a simulated 50 ms key-sign delay; verify event loop serves other connections with <1 ms stall; measure handshake overhead vs inline. Check QUIC handshake offload feasibility later.
  - **S3 PKCS#11:** SoftHSM2 key + OpenSSL custom key/`pkcs11-provider` path; decide v1 integration (provider vs custom async) and how sign callbacks cross threads.
  - **S4 wasmtime emb:** build/run a component via wasmtime C API; measure `.so` size, instance latency, AOT; verify optional build integration; check licenses.
  - **S5 HTTP client:** prototype HTTP/1.1 async client against local TLS server and UDS; estimate work for HTTP/2 client.
  - **S6 SHM barrier:** prototype multi-worker two-phase ack using `MfCtl`-like segment; test worker death during prepare.
- [ ] **P0-04** Inventory current tests/directives tied to extraction candidates; produce migration/compat matrix in `local/` for use in P4.
- [ ] **P0-05** Decide open questions with ADR updates: `tls_key` URI grammar, PKCS#11 provider approach, whether static built-in modules ship by default, `module_shm_size` default, max module count (suggest 64), ABI dump tooling.

**Gate 0:** baseline recorded; ADRs committed; spikes answered (or fallback decisions recorded); working tree otherwise clean; `make test` unchanged green.

---

### Phase 1 — Module kernel, ABI v1, loader, config skeleton, hot transaction

- [ ] **P1-01** Create public ABI headers under `include/minnow/`:
  - `abi.h`, `module.h`, `host.h`, `http.h`, `config.h`, `crypto.h`, `protocol.h`, `observability.h` with size-tagged tables (`uint32_t size; uint32_t version;`), opaque handles, status/error/flow enums, `mf_str`, `mf_buf` declarations, `mf_module_entry_v1` declaration, version macros. Document every symbol with comments; keep append-only discipline.
  - Add `include/minnow/README` or header comments stating ABI rules and forbidden includes.
- [ ] **P1-02** Implement kernel sources under `src/module/` (split files; add to build via existing `src/*.c` glob or adjust Makefile):
  - `module_abi.c` — table validation, version checks, handle registry (magic/generation), error formatting.
  - `module_registry.c` — per-worker module instances, interface registration/unregistration, dependency ordering.
  - `module_loader.c` — manifest parser, hash/signature verification, content-addressed copy to `/run/minnow/modules/`, `dlopen(RTLD_NOW|RTLD_LOCAL|RTLD_NODELETE?)`, entry lookup/ABI check, `init`/`shutdown`; loader thread; tombstone tracking.
  - `module_sig.c` — Ed25519 verify via host crypto backend (add hash/Ed25519 host primitives to `src/tls` adapters or a small verified implementation); SHA-256 manifest hashing.
  - `module_state.c` — per-worker module instances, inflight counters, generation refs, retire/drain bookkeeping.
  - `module_admin.c` — admin command handlers + CLI output formatting (or in `runtime.c`/`server.c` with hooks).
  - `module_mem.c` — host allocator/buffer/arena API used by modules (zero-copy refcounted buffers over existing Buffer/sendfile paths where feasible; if existing `Buffer` is not refcounted, add a refcounted `mf_buf` layer and adapt as needed without regressing static path).
  - Make `src/module/` included by Makefile (`SRCS` wildcard only `src/*.c`, so either add `$(wildcard src/module/*.c)` or place files; choose and document).
- [ ] **P1-03** Extend build: `CFLAGS_MODULE` / `make modules` compiling `modules/*` shared objects with `-fPIC -shared -fvisibility=hidden -Wl,-z,now -Wl,-z,relro`, public headers only; `make modules-static` for a chosen set; `make test-modules`; ensure default `make` unaffected.
- [ ] **P1-04** Config parsing foundation:
  - Extend `src/config.c` to scan `module <id> { ... }` blocks into raw token arenas (heap/mmap) attached to parsed config; store in a separate per-generation structure (do not inflate fixed `Site`).
  - Manifest scanner: locate module dirs from core config (`module_dir` global default outside config? add core global directives `module_dir`, `module_trust_dir`, `allow_unsigned_modules`, `module_shm_size` with safe defaults) and read `manifest.json` metadata for names/directives; no code execution. Master uses this to parse; workers validate.
  - Module config parser host API: token iteration, line numbers, errors; module `compile` callbacks; opaque per-site handles; refcount/free hooks; legacy directive registration table.
  - Core config directives for modules: `module_dir <path>` (repeatable), `module_trust_dir <path>`, `allow_unsigned_modules <0|1>`, `module_shm_size <bytes>`, `module_timeout <ms>`, `module_max_tombstones <n>`, `tls_handshake_offload <0|1|auto>`, `offload_threads <n>`.
  - Extend `--dump-config` and `-t` behavior; secrets redaction placeholders; document config in `docs/CONFIG.md` (as part of P1 doc updates).
- [ ] **P1-05** SHM & startup/reload transaction:
  - Extend `MfCtl` (`src/runtime.h`) with module SHM arena metadata, `MfModTxn` fields, per-worker ack arrays, module registry snapshot for current committed generation, startup ready/error slots; bump `MF_CTL_MAGIC`/layout version; keep size growth modest.
  - Master: do not load modules; parse core config + manifest metadata; fork workers; wait for startup readiness barrier (with timeout); on any worker startup error print error and exit nonzero (kill workers cleanly); handle restart of a dead worker by loading committed state (config path/gen + module set).
  - Worker: startup sequence (§4.1); loader thread for dlopen/init; compile module configs; build TLS contexts (move provider-dependent TLS setup to worker; keep file-only fast path); signal ready/error.
  - Hot transaction state machine in SHM (§4.12) for `reload` (core+modules atomic) and `module load/unload/reload`; per-worker polls/txn handling; commit at safe loop boundary; rollback on error/timeout; old generation refcount/drain/retire; tests for all paths.
- [ ] **P1-06** Hook pipeline skeleton and fast path:
  - `src/module/pipeline.c/.h`: define phases/flags (`MF_PHASE_*`, `MF_FLOW_*`, `MF_RF_*`), `MfPlan`/`MfCall`, per-site compile from module config, per-request state slots, cleanup callbacks, hook invocation macros with `MF_LIKELY` branch; request/connection opaque handle implementation bound to `Conn`/request lifecycle.
  - Integrate only `REQUEST_HEAD` hook + `REQUEST_END` cleanup for Phase 1 to validate; ensure `plan == NULL` path untouched; include slow-hook timing hooks (off by default or lightweight).
  - Add `mf_request`/`mf_response` minimal accessors (method, target, headers get/set, status, deny/redirect response, client IP) + per-request state API.
  - Hook cleanup called on every request termination path; add tests.
- [ ] **P1-07** Test infrastructure & fixtures:
  - `test/modules/mod_test_headers.c` (header add/deny/redirect), `mod_test_config.c` (parse module block, validate, site handle), `mod_test_async.c` (timer + thread job pause/resume), `mod_test_abi_mismatch.c`, `mod_test_sig.c`, `mod_test_unload.c`.
  - `test/module_abi_layout.c` static asserts; `test/module_probe.py` (CLI/run/config/hot load/reject cases, `--dump-config`, `-t`); `test/module_hot_reload_probe.py` (multi-worker reload/load/unload under concurrent requests); test signature verification failure, unsigned rejection, path checks, worker crash/restart during transaction.
  - Add to `make test`/`test-all`; update `docs/TESTING.md` probe table.
- [ ] **P1-08** Documentation & gates:
  - Draft `docs/MODULES.md` (concepts, CLI, config, trust model, developer quickstart) and `docs/ABI.md` (versioning, memory rules, ABI changelog).
  - Implement benchmark gate script `test/module_perf_gate.py` using `test/module_bench_gates.json`; run no-module baseline + header-filter fixture; record results.
- [ ] **P1-09** Security baseline for loader: file ownership/mode checks, symlink policy, signature required by default, content-addressed copy, `RTLD_NOW|RTLD_LOCAL`, exported symbol check (optional `nm` test), log module load/version/hash; audit events for module load/unload.

**Gate 1:** `make` (mbedTLS) + `make TLS_BACKEND=openssl` clean; `make test` all previous + new module tests pass; header fixture loads/reloads/unloads under multi-worker load with zero errors; unsigned/ABI-mismatch/rollback tests pass; no-module benchmark within ±1%; static analysis clean; docs drafted; SHM/module transaction works on worker restart.

---

### Phase 2 — Host runtime primitives (async, HTTP client, TLS providers, config/TLS worker refactor)

- [ ] **P2-01** Async/fd/timer/thread pool core (`src/async.c/.h` or integrate with event loop):
  - Per-worker event loop registration API (`mf_io_watch` etc.) usable from modules; wakeups; multiple watchers per fd not needed; integrate with epoll loop and timer list; remove on close; tests.
  - Bounded per-worker thread pool with submit/done/cancel, job accounting, queue caps, metrics; `offload_pool` dedicated for TLS/HSM/crypto; API for modules.
  - Request cancellation/timeouts: module async wait state machine; pause/resume (§4.6); phase timeout config `module_timeout`; client disconnect cancels; tests (delayed module, client abort, timeout).
- [ ] **P2-02** Uniform streaming bodies:
  - Refactor HTTP/2 (`h2_pump_active_body`, `h2_fill_request`, stream states/timers) to stream request body chunks to dispatch instead of pre-buffering; implement flow-control credit hold/backpressure; H3 equivalent in `http3.c`/QUIC H3 request paths; H1 existing streaming retained.
  - Define host body API (`mf_req_body_read`/callback/`mf_buf` chunks, `end`, trailers; backpressure returns; full-body mode with `body_limit` and temp spool; spool lifecycle/cleanup).
  - Response body filter plumbing: core response emission understands filter chain, streaming vs full buffering, content-length recompute, HEAD/204/304/range semantics, trailers; integrate with static `sendfile`/cache fast path only when filters active.
  - Upstream request streaming for proxy/FastCGI across H1/H2/H3; ensure existing tests (`http_semantics_probe`, h2/h3 probes, streaming tests) pass; add new tests for large H2/H3 uploads/downloads, slow client/backpressure, reset mid-body, trailers.
- [ ] **P2-03** Host utilities:
  - JSON parser/builder (`src/module/json.c` or `src/json.c`) bounded depth/size, exposed via host API; tests (malformed, deep, huge).
  - Base64/base64url/URL encode/decode; HTTP date/URL parsing helpers; constant-time compare; random; SHA-256/HMAC reuse; AEAD (AES-256-GCM/ChaCha20-Poly1305) API for session cookies (OpenSSL/mbedTLS capability); JWK/JWS verify helpers (`pkey_verify` for RSA/ECDSA/EdDSA via backend; document ML-DSA OpenSSL-only).
  - Secrets resolver (`file:` / `env:`), wipe helper; config/CLI tests; redaction in dump/log.
  - DNS async resolve API reusing existing resolver/cache or thread pool fallback.
- [ ] **P2-04** Host async HTTP(S) client:
  - Implement in core (`src/http_client.c/.h`) using event loop, connection pool per worker, timeouts, redirect policy, header/body limits, streaming request/response body API, cancellation, TLS verification/CA/mTLS, Unix sockets, HTTP/1.1 first. Reuse TLS client adapter (proxy TLS client code exists) and DNS resolver.
  - Add module API; expose to modules; tests against local HTTP/HTTPS/UDS test servers (Python) covering pooling, redirects, chunked, timeouts, TLS verify fail, mTLS, cancellation, large bodies/backpressure.
  - **HTTP/2 client** (`http_client_h2.c` or extend): cleartext h2c + TLS ALPN h2, HPACK client encoder/decoder (reuse/extend HPACK code; separate client-specific functions if needed), multiplexing/pooling, flow control, GOAWAY handling, streaming request/response; expose `http2: true` option. Required for Envoy ext_authz/ext_proc gRPC, OTLP/gRPC later, gRPC backends; schedule in this phase or before P6. Add tests with a Go/Python h2 server (Python `h2` available in environment/tests).
- [ ] **P2-05** TLS key/cert/OCSP provider + offload/kTLS (core):
  - Extend `src/tls_api.h`: key provider registry and `tls_key` URI resolution; cert sources with rotation notifications; OCSP provider hook and `mf_tls_staple_update(site, der)`; move provider-dependent TLS context setup into workers (master should not need module code); refcount/retire unchanged.
  - OpenSSL backend: external key handle sign/decrypt bridging; memory-BIO handshake offload pool (`tls_handshake_offload auto` active when external key/provider flagged); verify event loop stays unblocked; measure overhead.
  - mbedTLS backend: PK callbacks for external keys (synchronous path initially; async offload if feasible; document capability flags in `--tls-features`/host capability). Keep default build compiling/tests.
  - kTLS option (`tls_ktls on|off`) in OpenSSL backend: enable `SSL_OP_ENABLE_KTLS` where available; test with supported kernel; fallback cleanly when unavailable; expose feature flag.
  - Add fixture key provider module in `test/modules/` with simulated latency to verify async handshake; benchmarks (no-key path unchanged ±1%; external key path loop not blocked).
  - Handle QUIC/external keys honestly: research/implement in P5 if feasible; otherwise fail closed with clear config error ("external key not supported with QUIC") in v1 and document roadmap.
- [ ] **P2-06** SHM/KV/metrics/log/trace APIs:
  - Module SHM allocator (`src/module/shm.c`), offsets API, free lists, atomic/spinlock helpers, namespaced KV store with caps; tests multi-worker (shared counters, session-like store, exhaustion handling).
  - Metrics API: registration/counter/gauge/histogram with static label sets, SHM aggregation across workers, expose in Prometheus endpoint with `minnow_module_*` names; test multi-worker sums, label escaping.
  - Logging/audit API: module log calls, request log fields, audit log file/sink config (`audit_log <path>` global), JSON lines, rotation interaction (`log_rotate_*`? separate file with reopen), trace context extract/inject + span API; tests.
  - Admin extension API + CLI parsing for module commands; `--json` where useful.
- [ ] **P2-07** Protocol/provider interfaces:
  - Matcher provider API + integration point in routing/rewrite pipeline (no implementation yet).
  - LB policy hook, codec hook (content-coding negotiation + encode/decode interface), cache store hook (interface + dispatch), backend protocol hook (interface for future), log sink/metric exporter hooks (or via filters), TLS cert/key/OCSP hooks from P2-05.
  - Each interface documented in headers; include capability query.
- [ ] **P2-08** Core prerequisite fixes needed for modules and market (can be separate commits):
  - PROXY protocol v1/v2 listeners + trusted real-IP (`trusted_proxy`, `real_ip_header`) applied to client IP used by logs, ACLs, gateway, modules; tests. (Essential before auth/rate-limit modules.)
  - Named upstream pools with weights/least-conn/hash/retry/HTTP health checks + hook; streaming gRPC over HTTP/2 TLS upstream can share P2-04 client or proxy upstream work; coordinate scope with P3/P4.
  - Dynamic/site module config handling done in P1; if `Site` copy issues surface, refactor module data to parallel generation structures rather than enlarging `Site`.

**Gate 2:** all previous tests green; H2/H3 upload streaming tests pass with bounded memory; HTTP/1+2 client tests pass; async module fixture passes timeout/cancel tests; external-key handshake offload fixture keeps loop responsive (stalled HSM simulation doesn't block other requests); no-module benchmark ±1%; TLS provider API documented; default mbedTLS build green.

---

### Phase 3 — Full hook pipeline, protocol hooks, and reference filter coverage

- [ ] **P3-01** Implement all filter phases from §4.6 (REQUEST_HEAD, ROUTE_MATCH, AUTHN, AUTHZ, REQUEST_BODY, UPSTREAM_SELECT, UPSTREAM_REQUEST, RESPONSE_HEAD, RESPONSE_BODY, RESPONSE_END) with ordering/dependencies (priority/before/after, cycle errors), deny/redirect/header mutation/body transform, identity APIs, trailers, error/cleanup paths. Provide `mf_response_*` APIs (send headers/body, deny, redirect, set cookies/headers, trailers).
- [ ] **P3-02** Body filter modes + test fixture modules:
  - Streaming uppercase/transform body module; full-body inspect module; large-file spool test; response compressor-like test; async body pause/resume; slow client backpressure; abort mid-stream. Verify no memory growth and correct framing (H1/H2/H3, HEAD/204/304/range). Benchmarks.
- [ ] **P3-03** Connection/TLS hooks:
  - `CONNECTION` metadata/access, `TLS_HELLO` SNI/ALPN/cert selection hooks (needed ACME TLS-ALPN-01, PKCS#11 cert/key discovery, custom ALPN handlers); TLS handshake completion hook (mTLS identity info read APIs: subject, SAN, fingerprint, verified chain summary); test fixture module selecting cert/ALPN and rejecting client.
  - Module stream/ALPN handler dispatch for `acme-tls/1` (minimal opaque stream API after handshake).
- [ ] **P3-04** Upgrade/stream hooks:
  - WS/SSE stream filter API (chunk/frame data, backpressure, close reasons), WebSocket HTTP/2 RFC8441/HTTP/3 RFC9220 metadata access; SSE event chunk API; tests.
  - WebTransport handler API (§4.8): integrate with `http3.c`/`server.c`/QUIC flow control; remove demo hooks; `mod-wt-echo` fixture; tests update.
- [ ] **P3-05** Config reload with module schema changes: ensure per-site recompile, validation failures roll back, removed module blocks free configs, changed filter ordering recompiles plan atomically; test reload matrix.
- [ ] **P3-06** Admin/observability polish: `minnow module list/info`, `stats` includes module metrics; error messages with module/line; slow-hook warnings; trace span test.
- [ ] **P3-07** Performance validation: run full benchmark matrix with no modules, headers-only fixture, body-stream fixture; compare to Gate 0; publish initial module benchmark section in `docs/BENCHMARKS.md` (or keep until release).

**Gate 3:** complete hook pipeline test coverage (every phase exercised, all protocols, all abort paths); H1/H2/H3 fairness; WebTransport tests pass using `mod-wt-echo`; no-module ±1%; docs updated for hook API.

---

### Phase 4 — Extract embedded features into first-party modules

- [ ] **P4-01** ACME extraction:
  - Create `modules/acme/` with code moved from `src/acme_client.c` + challenge/config/CLI glue; implement using host HTTP client, crypto, JSON, config, admin/timers; register legacy directives (`acme_challenge`, `acme_challenge_dir`, `acme_renew_hook`) + module block; manifest `org.minnow.acme`; `--acme-issue` CLI alias → module command; keep cert mtime reload core watcher/hook semantics.
  - Remove core ACME source and challenge code from `src/` after module parity; adjust build (core builds without module).
  - Update examples/configs (`minnow.conf`? check usage; `examples/` with ACME), docs (`docs/ACME.md` describes module), `scripts/acme_provision.sh` compatibility, tests: move/adapt `test/acme_c_probe.py`/`acme_probe.sh` to module bundle tests; ensure core-only `make test` skips/relocates appropriately with clear test matrix (`make test` core, `make test-modules` or combined `make test-all` includes module tests — choose and update `docs/TESTING.md`; do not silently lose coverage).
  - Add `modules.d/` default config snippet for module dirs if needed; release packaging includes module.
- [ ] **P4-02** Dynamic codecs:
  - Create `modules/codec-brotli/` and `modules/codec-zstd/` wrapping dlopen logic from `dyncomp.c` into codec interface; core content-coding negotiation consults registered codecs; remove `dyncomp.c` from core or keep only generic codec registry; `precompressed` sidecars remain core.
  - Config/docs: module blocks / auto config; update `README.md`, `docs/CONFIG.md`; tests `gzip_probe.py`/`compression_bench.py` adapted; add missing-library behavior test (module loads, reports unavailable codec or fail-closed per config); benchmark dynamic br/zst throughput equal to current.
- [ ] **P4-03** WebTransport demo extraction:
  - Remove demo hooks and hard-coded settings enable from `src/server.c`; add handler registration requirement for SETTINGS_WT_ENABLED; create `modules/examples/wt-echo/`; update WT tests (`http3_probe` or dedicated) to load module; update README limitations/features wording.
- [ ] **P4-04** Compatibility/build/package:
  - Manifest directive scanning in master verified with extracted modules; legacy config error message when module missing; release scripts build modules, sign manifests (dev key/real key workflow), include in archives/deb/rpm; Dockerfile copies modules; `make install` layout; `minnow --modules`/packaging docs.
  - Run full test suite with dynamic modules and with `make modules-static` `minnow-full`; compare behavior and perf; document core-only vs full bundle differences.
- [ ] **P4-05** Remove dead code/docs from core (e.g., acme client references, README layout/line counts) and update architecture/source layout docs; keep CHANGELOG local-only rules (do not commit CHANGELOG).

**Gate 4:** extracted features behave identically when modules loaded; core-only binary builds/tests pass; release packaging includes modules; no benchmark regression (codec/ACME idle paths); docs/examples updated.

---

### Phase 5 — Flagship security, auth, crypto, WAF, observability modules

Each module: implement, tests, security review checklist (Appendix I), performance measurement, docs + example config, manifest/signing, release packaging. Suggested order (dependencies first):

- [ ] **P5-01 `mod-extproc` / forward-auth/ext_authz (T1)**
  - Host HTTP client + body streaming; native protocol (request JSON/chunked + response decisions/header copy); config (endpoints, UDS/TLS/mTLS, failure mode, body limit, allowlist/copy headers, cache TTL, circuit breaker, retries, max in-flight); metrics/audit/trace; async; tests with mock auth service; benchmark.
  - Later task in same module: Envoy ext_authz v3 gRPC over HTTP/2 (after P2-04 h2 client) with minimal protobuf encoding; compatibility tests against a reference ext_authz server if available; document protocol support matrix. Ext_proc v3 streaming as follow-up.
- [ ] **P5-02 `mod-auth-basic` (T1)**
  - `htpasswd` file parser (`$apr1$`, bcrypt `$2y$`; argon2 via optional libargon2 dlopen; crypt fallback), file watch/reload, realms, timing-safe compare, tests; tiny module useful for smoke tests and simple deployments.
- [ ] **P5-03 `mod-auth-oidc` (T1)**
  - JWKS discovery/refresh, JWT verify algorithms, OIDC Authorization Code + PKCE flow, session cookies (AEAD host API), SHM session store + future session-store provider, claims/group mapping to headers/identity, logout, bearer JWT mode, provider configs; mock IdP tests + security matrix; docs/examples; benchmark session-cached path.
- [ ] **P5-04 `mod-auth-ldap` (T1)**
  - Async TCP/TLS client host API if not yet present (add to host: `mf_net_connect/read/write/upgrade_tls`), LDAP encode/decode, bind/search/group mapping/StartTLS/LDAPS, pool, timeouts, escaping; tests with slapd or fixture server; docs; AD group filter docs.
- [ ] **P5-05 `mod-pkcs11` (T1)**
  - PKCS#11 provider load, slots/tokens/sessions/PIN secrets, URI parser, key/cert lookup, RSA/ECDSA/EdDSA (ML-DSA capability check), sign/decrypt async via offload pool, TLS provider registration, mTLS + CSR/keygen API for ACME, error recovery/metrics/audit; SoftHSM + mock slow/error provider tests; event-loop stall test; docs with softHSM/CloudHSM examples.
  - Complete TLS handshake external-key path in OpenSSL (and mbedTLS if feasible); optional kTLS test; document QUIC external-key status.
- [ ] **P5-06 `mod-waf` (T1)**
  - C++ module bridge with libmodsecurity3 via dlopen; config rules/mode/limits/per-site; request header+body streaming inspection, response inspection; DetectionOnly/block; audit/metrics; rule reload admin; body spool limits; tests with OWASP CRS fixtures and benign traffic; performance benchmark; docs plus `examples/sidecars/coraza-waf` reference sidecar for `mod-extproc`; PCI DSS mapping note.
- [ ] **P5-07 `mod-otel` (T1)**
  - OTLP/HTTP JSON exporter for metrics/traces/logs (protobuf optional later); trace context/spans; batching queue/retry/drop policy; resource attrs; sampling; config; mock collector tests; shutdown flush; perf overhead test; docs.
- [ ] **P5-08 ACME/PKI completion (standalone + enterprise)**
  - Harden `mod-acme` with DNS-01 (`exec`, `rfc2136`, HTTP provider interface/config), TLS-ALPN-01, renewal scheduler/jitter/backoff, EAB, wildcard, atomic storage, SHM lock across workers, metrics/audit, HSM CSR via host key provider; adapt docs/tests. Optional `mod-pki` for cert/OCSP/CRL automation if needed; clarify core OCSP stapling stays.

**Gate 5:** each module has passing tests (including failure/security cases), docs, example config, manifest/signing, benchmark entry; `make test-all` green; security checklist signed off in PR notes; no core fast-path regression; release artifacts build.

---

### Phase 6 — Sandboxed WASM, advanced protocols/matchers/ecosystem modules

- [ ] **P6-01 `mod-wasm` (T1 host + T2 components)**
  - Optional build (`make module-wasm`), dynamic dependency on wasmtime (pkg-config/vendored path documented); WIT world `sdk/wit/minnow-filter.wit` (sync/async request/response header/body phases, capabilities, host imports: log/metric/kv/time, async streams/futures); component loader/compile/cache (`.wasm` → `.cwasm` in loader thread/CLI), instance pools, fuel/epoch timeouts, memory/table caps, capability allowlists (no ambient FS/net/env), trap handling, hot reload, metrics/logs; config syntax; tests with a small Rust/JS fixture component built in CI (skip gracefully if toolchain absent; add CI job with Rust wasm32-wasip2/`cargo component`); benchmark.
  - Provide SDK docs/templates for Rust/JS; document when to choose native vs WASM vs sidecar.
  - Optional later: Proxy-Wasm compatibility layer (separate ADR; do not block).
- [ ] **P6-02 `mod-regex-pcre2` (T1)**
  - Matcher/rewrite provider with PCRE2 via dlopen (or optional build); config syntax for regex locations/rewrites/variables; capture groups into host vars/headers/logs; ReDoS limits (pattern size, match/depth limits, maybe timeout via thread pool for pathological matches); tests/benchmark; ensure prefix fast path unaffected. Requires routing/matcher integration from P2-07/P3.
- [ ] **P6-03 LB/cache/session/ACL ecosystem modules (pick per demand; keep interfaces stable):**
  - `mod-lb-policy` (least-conn/EWMA/consistent hash), `mod-health-http` if not core; `mod-cache-disk` (shared store via host cache API), `mod-session-redis` (session store provider using net client), `mod-geoip` (matcher/access; host file mmap API), `mod-ratelimit-shared`/quota if needed (gateway core covers basic), `mod-dns-*` ACME providers, `mod-log-syslog`/`mod-log-http`, `mod-upstream-scgi/uwsgi/ajp` later.
  - Define host APIs needed (file mmap for GeoIP, TCP/TLS client for Redis, cache store interface) in earlier phases; avoid core changes late.
- [ ] **P6-04 `mod-wt-proxy` + WebTransport polish** (if demand): bridge WebTransport sessions/streams/datagrams to backend; docs. Also cert-source modules (Vault/secret stores) if not built.
- [ ] **P6-05 SDK release & module ecosystem:**
  - C SDK (headers + `sdk/c/module_template` + helper macros), Rust crate (safe bindings + filter trait + async support; `cargo` examples; build with `cargo build --release` produces cdylib), C++ wrapper header (catch exceptions, RAII), module scaffold script `scripts/new-module.sh`; `pkg-config` file; ABI/version docs; example modules; module acceptance CI template.
  - Document dynamic loading/trust/ABI policy publicly; keep ABI change log updated.

**Gate 6:** WASM fixture component runs header/body filter with limits verified (timeout/trap/memory cap), hot reload works, benchmark documented; regex module passes security/ReDoS tests and config reload; SDKs build sample modules from a clean checkout; docs complete.

---

### Phase 7 — Hardening, packaging, release readiness

- [ ] **P7-01** Fuzz/asan/ubsan/tsan:
  - Extend fuzz targets to module config parser, ABI boundary (mock malicious module returning bad pointers/lengths/statuses), body streaming pipeline, JSON parser, auth parsers (JWT/JWK/LDAP BER/h2 client HPACK).
  - CI jobs: ASan/UBSan on core + fixture modules, TSan on async/hot-reload tests (where supported), valgrind leak checks for reload cycles, `test/static_analysis.sh` includes module/kernel/headers.
- [ ] **P7-02** Hot-plug soak/test matrix: 1000 reload cycles with modules under load; worker kill/restart during load/config commit; SHM exhaustion; tombstone limits; unload while long-lived stream open; signature/trust failures; module dir permission tests; seccomp/Landlock compatibility tests.
- [ ] **P7-03** Security review & supply chain:
  - Threat model doc for modules; review all first-party modules (secrets/PIN, TLS verification defaults, header injection, SSRF via module HTTP client? restrict? config-controlled only; request smuggling via body transforms; cache poisoning; session crypto; path traversal in ACME/challenge; file perms/atomic writes; log injection escaping).
  - `SECURITY.md` disclosure/CVE process; signing tool `scripts/sign-module.sh` (Ed25519) and trust-key docs; SBOM generation (core + modules + linked libs); reproducible build guidance; dependency pinning for optional libs; license audit.
- [ ] **P7-04** Packaging/install:
  - Update `scripts/build_releases.sh`, `build_deb.sh`, `build_rpm.sh`, Dockerfile: build modules + manifests/signatures; include module dirs/docs/headers/pkg-config; multi-arch (arm64) where feasible; default config includes module examples/comments; provide `minnow` minimal vs `minnow-full` package/image variants; install targets in Makefile; man page updated (`minnow module ...`, config blocks, `--module-*` flags).
- [ ] **P7-05** Documentation finalization:
  - `docs/MODULES.md` (users, operators, developers), `docs/ABI.md`, `docs/CONFIG.md` module sections, `docs/TESTING.md` module test matrix/commands, `docs/BENCHMARKS.md` module overhead section, `README.md` architecture/source layout/features (module mentions, build targets), migration guide for extracted features (ACME/codecs/WT), example configs in `examples/` (WAF, OIDC, PKCS#11, OTel, wasm, extproc), ADR index; update `local`-only docs? no.
- [ ] **P7-06** Performance report & regression gate:
  - Run final benchmark matrix; ensure no-module ±1% (or documented acceptable target with approval), header/body module overhead numbers published, WASM/sidecar numbers published; include memory/binary sizes for core vs full bundle; fix regressions before release.
- [ ] **P7-07** Release checklist: version bump (per existing process), test all builds/targets, run `make test-all`, static analysis, fuzz smoke, packaging smoke install in clean dir/container, CLI/help/man checks, docs links, git per-file commits conventional messages, tag/release assets (only when requested by user per repo release flow).

**Gate 7 (definition of done for the program):** All phases/gates passed; ABI v1 frozen with documented compatibility policy; first-party module catalog in §5 either implemented or explicitly deferred with ADR; a third-party developer can build/load/sign/hot-reload a native module and a WASM component using only committed docs/SDK; WAF/OIDC/LDAP/PKCS#11/OTel/WebTransport handler/ACME modules work in examples with tests; performance gates met; security/supply-chain artifacts present; release package includes modules.

---

## 7. Testing, benchmarking, and CI matrix

### 7.1 Test categories
- **ABI conformance:** struct sizes/offsets/frozen enums; version rejection; host table size/version negotiation; symbol visibility; public headers compile standalone in C and C++/Rust; negative tests (wrong major, too-new minor, missing required ops, oversized name).
- **Loader/lifecycle:** signature valid/invalid/missing, manifest hash mismatch, path/symlink/permission rejection, duplicate module name/id, missing dependency, init failure rollback, load/unload/reload under load, multi-worker ack/timeout/abort, worker crash/restart during prepare/commit, old-gen drain with long-lived stream/WS/WT, tombstone limit, content-addressed reload with same path overwritten.
- **Hook pipeline:** each phase callback; ordering priority/before/after; cycles; deny/redirect/header mutation; request/response body modes; async pause/resume/timeout/disconnect; state cleanup on all paths; H1/H2/H3 parity; trailers; ranges/HEAD/304; backpressure; slow client/large upload; upstream timeout/reset; streaming SSE/WS/WT; fuzz edge cases.
- **Core enablers:** H2/H3 streaming (memory bounded), HTTP/1+2 client (TLS verify, UDS, mTLS, redirects, pooling, cancellation, chunked, GOAWAY), TLS key provider/offload (stalled sign doesn't block loop), kTLS fallback, PROXY/real-IP, config parser/dump/secrets redaction.
- **Module-specific suites:** as listed in Phase 5/6 (ACME with local CA/ACME test server, SoftHSM2 + mock slow/faulty PKCS#11, mock OIDC IdP with key rotation/attack matrix, slapd/fixture LDAP, ModSecurity CRS attack corpus + benign corpus, OTLP mock collector, wasm fixtures traps/timeouts, PCRE ReDoS tests, compression parity).
- **Performance/soak:** benchmark gates; reload soak; SHM exhaustion; FD/threads/leaks; valgrind/ASan; multi-worker correctness.
- **Security:** injection (header/log/config), path traversal, auth bypass, JWT attacks, cert verification defaults, secret leak checks (logs/dump/errors/metrics), SSRF boundaries for module HTTP client, DoS caps/timeouts, module privilege/process checks.

### 7.2 Test harness conventions
- Fixture native modules in `test/modules/*.c` built by `make test-modules`; each exports manifest for test dir; tests use `--allow-unsigned-modules` or test signing key.
- Python probes use `test/` existing `check/bad` style; start `./minnow` on free ports, use `tempfile`, admin socket under `/tmp` (drvfs restriction: Unix sockets in `/tmp`, not `/mnt/d`).
- Optional-dependency tests skip with explicit message and are run in dedicated CI jobs: `modules-acme`, `modules-waf`, `modules-pkcs11`, `modules-oidc-ldap`, `modules-otel`, `modules-wasm`.
- Every module has `test/<module>_probe.py` or shell and an entry in `docs/TESTING.md`.
- Deterministic timing: avoid flaky sleeps; use polling/retries with timeouts; perf tests isolated from CI unless dedicated runner; CI uses thresholds with noise allowance and archives raw results.

### 7.3 CI matrix (minimum)
- Builds: gcc & clang, `TLS_BACKEND=mbedtls` and `openssl`, `make modules`, `make modules-static`, sanitizer builds, `-Werror`.
- Jobs: core tests; module kernel tests; each optional module job with system deps (softhsm2, libmodsecurity3, slapd/ldap-utils, wasmtime/rust wasm toolchain, Python `h2`/`cryptography` as needed); static analysis; fuzz smoke; benchmark gate (dedicated/self-hosted runner or manual before release); packaging smoke (deb/rpm/zip/container install and run).
- Architecture: x86_64 required; arm64 build/test job added (also needed for product reach).

### 7.4 Performance gate table (minimum scenarios)
| Scenario | Baseline | Gate |
|---|---|---|
| Static 1 KiB keep-alive c=20, 1 worker | Gate 0 | within 1% (no modules) |
| Static 1 KiB c=1 / c=100 / c=200 | Gate 0 | within 1% |
| 64 KiB cached, 1 MiB streamed, 404, 304, 206 | Gate 0 | within 1% |
| TLS 1.3 c=20, HTTP/2, HTTP/3 | Gate 0 | within 1% |
| Header-only fixture filter c=20 | Gate 0 | ≥95% req/s (≤5% overhead) |
| Async pause/resume fixture (timer resolved) | — | no event-loop stall >1 ms for unrelated requests (configurable test) |
| Body streaming fixture 64 KiB chunks large transfer | — | bounded RSS (define cap), throughput recorded |
| Reload/load/unload 100 cycles under load | — | 0 failed requests, bounded RSS/FDS |
| External key handshake with simulated 50 ms HSM sign | — | other connections' latency unaffected (<1 ms p99 added); handshake completes |
| WASM/sidecar fixtures | — | documented overhead only (not gated vs core) |

---

## 8. Risk register and mitigations

| Risk | Mitigation |
|---|---|
| ABI drift / modules break on upgrade | Public headers only; size-tagged tables; append-only minor; static asserts + ABI dump CI; golden ABI contract; major version coexistence; no internal types |
| Native module crash/security | Trusted/signed model; workers only; master supervision; WASM/sidecar tiers for untrusted; sandbox/seccomp caveats documented; fuzz/ASan |
| `dlclose` unsafe with threads/TLS/held pointers | Inflight counters + generation refs; loader/joiner rules; content-addressed copies; tombstone fallback; `CANNOT_UNLOAD`; tests under load |
| Fork + module threads/runtimes deadlock | Load/init only after fork in workers; never in master; document Go/JVM/threading caveats; prefer sidecar for foreign runtimes |
| Performance regression | Compiled plans + flags; zero-copy; benchmark gates; no module code/alloc when unused; profiling; own thread pools only for blocking APIs |
| Fixed `Config`/`Site` structure copied/reloaded | Module state in separate generation structures; raw module blocks in heap arena; master parses only core + manifest metadata; worker validates and commits; avoid growing Site |
| Reload atomicity across workers | SHM two-phase transaction, acks/timeouts, rollback, worker restart recovery, startup barrier; tests including crash during transaction |
| HSM latency blocks event loop | Async offload pool + memory-BIO handshake; timeouts; metrics; test with slow mock HSM; kTLS optional; QUIC external-key limitation documented |
| WAF false positives/rule semantics | ModSecurity engine + CRS; DetectionOnly mode, tuning docs, audit; sidecar option; don't implement own regex WAF |
| Auth security bugs (OIDC/LDAP) | Reuse vetted protocols/libraries where practical; strict claim/alg/nonce/state checks; escaping; test attack matrix; security review; constant-time comparisons |
| Dependency bloat/build breakage | Optional modules built separately; dlopen optional libs; core `make` never links module deps; CI lanes |
| WASM runtime size/versioning | Separate optional module `.so`; AOT cache; capability limits; version check; avoid core dependency |
| Sidecar overhead/availability | Pooled persistent connections; only for isolation/compliance; timeouts/fail modes/circuit breakers; native/WASM recommended for hot paths |
| Module config complexity/duplication | One canonical `module` block syntax + parser API; host utilities (JSON/crypto/HTTP/DNS); clear docs/templates; avoid directives in core |
| Test matrix explosion | Fixture modules, parameterized probes, optional CI jobs with clear skips; core tests remain fast/default |
| SHM exhaustion/cross-worker state bugs | Fixed arena with explicit allocation errors; offsets not pointers; atomics/locks; exhaustion/soak tests; metrics for usage |
| Compatibility break when moving ACME/codecs | Manifest legacy directives; release bundle includes modules; migration docs; test old configs against full bundle; `minnow -t` clear missing-module error |
| TLS backend divergence (mbedTLS vs OpenSSL) | Host capability flags; explicit errors for unsupported features (e.g., external key/QUIC); OpenSSL recommended for PKCS#11/ECH/QUIC; test both backends |
| Packaging/trust complexity | Signed manifests + trust dirs; build scripts generate; docs; default dev mode opt-in clearly warned |

---

## 9. Appendices

### Appendix A — Normative ABI sketch (representative; full headers in code)

```c
/* include/minnow/abi.h */
#ifndef MINNOW_ABI_H
#define MINNOW_ABI_H
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif

#define MF_ABI_MAJOR 1u
#define MF_ABI_MINOR 0u
#if defined(__GNUC__) || defined(__clang__)
#define MF_EXPORT __attribute__((visibility("default")))
#else
#define MF_EXPORT
#endif

typedef struct mf_str { const char *ptr; size_t len; } mf_str;
typedef struct mf_buf mf_buf;               /* refcounted byte buffer */
typedef struct mf_request mf_request;       /* opaque, valid during request */
typedef struct mf_response mf_response;     /* opaque, valid during request */
typedef struct mf_connection mf_connection; /* opaque, valid during connection */
typedef struct mf_filter_ctx mf_filter_ctx; /* request-layer filter context */
typedef struct mf_module_ctx mf_module_ctx; /* module instance (per worker) */
typedef struct mf_site_cfg mf_site_cfg;     /* module per-site compiled config */
typedef struct mf_host_api mf_host_api;

typedef enum {
    MF_OK = 0,
    MF_AGAIN = 1,       /* async pause; host resumes later */
    MF_DENY = 2,        /* short-circuit with response */
    MF_ERROR = -1
} mf_status;

typedef enum {
    MF_FLOW_CONTINUE = 0,
    MF_FLOW_PAUSE = 1,
    MF_FLOW_DROP = 2,
    MF_FLOW_ERROR = 3
} mf_flow;

typedef struct { int32_t code; char message[256]; } mf_error;

typedef struct {
    uint32_t size;       /* set to sizeof(this) by host or module */
    uint32_t version;    /* interface/table version */
} mf_header;

/* Each sub-table: starts with size + version, host fills pointers, module
 * checks size/version and only reads known prefix. */
typedef struct mf_host_api {
    uint32_t size;
    uint32_t abi_major;
    uint32_t abi_minor;
    const struct mf_host_mem_v1       *mem;
    const struct mf_host_loop_v1      *loop;
    const struct mf_host_async_v1     *async;
    const struct mf_host_http_client_v1 *http;
    const struct mf_host_config_v1    *config;
    const struct mf_host_crypto_v1    *crypto;
    const struct mf_host_tls_v1       *tls;
    const struct mf_host_shm_v1       *shm;
    const struct mf_host_metrics_v1   *metrics;
    const struct mf_host_log_v1       *log;
    const struct mf_host_trace_v1     *trace;
    const struct mf_host_secrets_v1   *secrets;
    const struct mf_host_dns_v1       *dns;
    const struct mf_host_json_v1      *json;
    const struct mf_host_admin_v1     *admin;
    const struct mf_host_util_v1      *util;
} mf_host_api;

/* Phase mask (uint64_t) */
#define MF_PHASE_CONNECTION    (1ull << 0)
#define MF_PHASE_TLS_HELLO     (1ull << 1)
#define MF_PHASE_REQUEST_HEAD  (1ull << 2)
#define MF_PHASE_ROUTE_MATCH   (1ull << 3)
#define MF_PHASE_AUTHN         (1ull << 4)
#define MF_PHASE_AUTHZ         (1ull << 5)
#define MF_PHASE_REQUEST_BODY  (1ull << 6)
#define MF_PHASE_UPSTREAM_SELECT (1ull << 7)
#define MF_PHASE_UPSTREAM_REQUEST (1ull << 8)
#define MF_PHASE_RESPONSE_HEAD (1ull << 9)
#define MF_PHASE_RESPONSE_BODY (1ull << 10)
#define MF_PHASE_RESPONSE_END  (1ull << 11)
#define MF_PHASE_STREAM        (1ull << 12)

typedef struct mf_http_filter_ops {
    uint32_t size;            /* sizeof(mf_http_filter_ops) known to module */
    uint32_t version;
    const char *name;         /* unique within module */
    uint64_t phases;          /* mask of phases module wants */
    int32_t priority;         /* lower runs earlier within a phase */
    const char *before;       /* optional module id/name ordering constraint */
    const char *after;
    uint32_t flags;           /* e.g. MF_FILTER_NEEDS_FULL_REQUEST_BODY */
    /* config: called per site during config compile; returns site cfg or NULL */
    mf_status (*compile)(mf_module_ctx *m, const mf_site_info *site,
                         const mf_raw_block *blocks, size_t nblocks,
                         mf_site_cfg **out, mf_error *err);
    void (*free_site_cfg)(mf_module_ctx *m, mf_site_cfg *cfg);
    /* callbacks: called only for phases in mask */
    mf_flow (*on_request_headers)(mf_filter_ctx *f, mf_request *req);
    mf_flow (*on_request_body)(mf_filter_ctx *f, mf_request *req,
                               mf_buf **chunk, int end);
    mf_flow (*on_response_headers)(mf_filter_ctx *f, mf_request *req,
                                   mf_response *resp);
    mf_flow (*on_response_body)(mf_filter_ctx *f, mf_request *req,
                                mf_buf **chunk, int end);
    void (*on_complete)(mf_filter_ctx *f, mf_request *req, const mf_result *r);
    void (*on_abort)(mf_filter_ctx *f, mf_request *req, mf_error *why);
} mf_http_filter_ops;

typedef struct mf_module_desc {
    uint32_t size;
    uint32_t abi_major;
    uint32_t abi_minor;
    const char *id;          /* "org.minnow.waf" */
    const char *name;        /* "waf" (unique short name) */
    const char *version;     /* "1.0.0" */
    const char *description;
    const char *license;
    uint32_t flags;          /* MF_MOD_HAS_THREADS | MF_MOD_CANNOT_UNLOAD ... */
    mf_status (*init)(const mf_host_api *host, mf_module_ctx **out, mf_error *err);
    void (*shutdown)(mf_module_ctx *m);
} mf_module_desc;

MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t host_abi_major,
                                                   uint32_t host_abi_minor);
#ifdef __cplusplus
}
#endif
#endif
```

Host functions referenced via sub-tables (names illustrative; freeze in P1): `mf_alloc/mf_free/mf_arena_alloc`, `mf_buf_*`, `mf_io_watch/mf_timer_add`, `mf_thread_submit/mf_offload_submit`, `mf_http_request`, `mf_req_header_get/set/remove`, `mf_req_body_*`, `mf_resp_send/deny/redirect`, `mf_req_state`, `mf_resume_req`, `mf_cfg_*`, `mf_secret_resolve`, `mf_shm_alloc`, `mf_metric_*`, `mf_log/mf_audit`, `mf_trace_*`, `mf_admin_register`, `mf_register_filter`, `mf_register_*`.

### Appendix B — Module manifest schema (JSON)

Fields: `schema`, `id`, `name`, `version`, `abi {major,min_minor}`, `binary`, `sha256`, `tier`, `license`, `directives[] {name, scope[], repeatable}`, `dependencies[]`, `capabilities[]` (documentation), `signature {alg,key_id,value}`. Canonicalization/signature procedure documented in `docs/ABI.md`; `scripts/sign-module.sh` generates/verifies. Master reads manifest metadata only; workers verify signature/hash before `dlopen`.

### Appendix C — Shared-memory transaction layout (sketch)

```c
#define MF_MAX_MODULES 64
typedef struct {
    uint64_t magic; uint32_t version;
    /* module shm arena */
    uint64_t arena_size; uint64_t arena_used; uint32_t arena_lock;
    /* committed module set (for worker restart) */
    uint32_t module_count;
    struct {
        char name[64]; char id[128]; char version[32];
        uint8_t sha256[32]; char path[512];
        uint32_t flags;
    } modules[MF_MAX_MODULES];
    /* transaction */
    uint64_t txn_seq;
    uint32_t txn_state;      /* IDLE/PREPARE/COMMIT/ABORT */
    uint32_t txn_action;     /* RELOAD/LOAD/UNLOAD/MODULE_RELOAD */
    uint32_t txn_op;
    uint64_t txn_config_gen;
    char txn_path[MF_PATH_LEN];
    uint32_t txn_state_worker[MF_CTL_MAX_WORKERS];
    uint64_t txn_ack_seq[MF_CTL_MAX_WORKERS];
    int32_t  txn_result[MF_CTL_MAX_WORKERS];
    char     txn_error[MF_CTL_MAX_WORKERS][256];
    uint64_t txn_deadline_ms;
} MfModCtl;
```

Workers poll txn state at safe points / admin wake; prepare in loader thread then ack; commit at loop boundary; initiator waits all registered live workers; timeout/abort; old generation retirement tracked per worker outside SHM (local counters) with pending counts exposed via admin.

### Appendix D — Repo/install layout and build targets

See §4.13. Commands:
```
make                                   # core (mbedTLS default)
make TLS_BACKEND=openssl
make modules                           # dynamic first-party modules
make modules-static                    # minnow-full (curated)
make test                              # core + required module-kernel tests
make test-all                          # includes optional module tests (skip missing deps clearly)
sh test/static_analysis.sh
```

### Appendix E — Extraction map (start points)

| Feature | Current files/symbols | Target |
|---|---|---|
| ACME HTTP-01 client/CLI | `src/acme_client.c`, `--acme-issue` path in `src/server.c`, `acme_challenge*` in `src/config.c`, `Site`, server dispatch; `scripts/acme_provision.sh`, `docs/ACME.md`, `test/acme_c_probe.py`, `test/acme_probe.sh` | `modules/acme/` + host hooks |
| Dynamic Brotli/Zstd | `src/dyncomp.c`, calls in `src/deflate.c`/`src/server.c`, Makefile `-ldl` | `modules/codec-brotli/`, `modules/codec-zstd/` |
| WebTransport demo | `src/server.c` (`quic_h3_wt_stream_cb`, `quic_h3_wt_datagram_cb`, `quic_h3_wt_open_stream`, `webtransport-h3` dispatch, `ls.enable_webtransport = 1` near line 10069), `src/http3.c` WT helpers (`h3_conn_wt_*`), `src/http3.h` | keep transport in core, remove demo; `modules/examples/wt-echo/` |
| Config/reload | `src/common.h` (`Site`, `Config`), `src/config.c` (`config_load`, directive checks), `src/server.c` (`mf_cfg_reload`, `cfg_load_alloc`, `site_reload_safe`, worker loop config check, `setup_tls_for`), `src/runtime.c` (`mf_admin_command`, `MfCtl`) | extend with module blocks/generation/SHM txn; no module code in master |
| TLS lifecycle | `src/tls_api.h`, `src/tls/tls_openssl.c`, `src/tls/tls_mbedtls.c`, `src/tls/tls_quic*.c`, server TLS pumps | key/cert/OCSP provider APIs, async handshake offload, kTLS |
| Gateway (stay core) | `src/gateway.c`, `Site` gateway fields, `test/gateway_probe.py`, `test/session_features_probe.py` | hooks + identity APIs; optional future extraction |
| Metrics/logs/trace | `src/server.c` metrics endpoint, `src/logging.c`, `src/proxy.c` traceparent generation | host observability APIs; OTel module |

### Appendix F — Example configs

```nginx
# Core config with modules
module_dir /usr/lib/minnow/modules
module_trust_dir /etc/minnow/trusted-keys.d
allow_unsigned_modules 0
module_shm_size 16m
module_timeout 5000

module acme {
    directory https://acme-v02.api.letsencrypt.org/directory
    account_key file:/etc/minnow/acme-account.pem
    challenge http01
    renew_before 30d
}
module waf {
    library libmodsecurity3
    rules /etc/minnow/waf/crs
    mode detection
    body_limit 2m
}
module oidc {
    provider corp {
        issuer https://sso.example.com/realms/main
        client_id minnow
        client_secret file:/run/secrets/oidc-client-secret
        scopes "openid profile email"
        redirect_uri https://app.example.com/oauth2/callback
        claim_header email X-Auth-Email
    }
}
module pkcs11 {
    provider /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
    token minnow
    pin file:/run/secrets/hsm-pin
    sessions 4
}
module otel {
    endpoint http://127.0.0.1:4318
    traces on
    metrics on
    logs on
}

server {
    tls_listen 0.0.0.0:443
    server_name app.example.com
    tls_cert /etc/minnow/app-chain.pem
    tls_key pkcs11:token=minnow;object=web-key;type=private
    tls_handshake_offload auto
    root /srv/app
    module oidc { provider corp }
    module waf { mode on; rules /etc/minnow/waf/app-exceptions.conf }
    proxy /api 127.0.0.1:8080
    proxy /auth 127.0.0.1:4180
}
```

### Appendix G — Module acceptance checklist (per module)

- [ ] Public headers only; builds standalone with `make modules`; no core internal symbols/headers; `-Werror`, visibility hidden, version script.
- [ ] Manifest + signature + semver + `docs/MODULES.md` section + example config.
- [ ] Config validation errors with module/line; `-t` covers; `--dump-config` redacts secrets; hot reload works; unload safe.
- [ ] All callbacks non-blocking; async via host; cancellations/timeouts/disconnect handled; no leaks (ASan/valgrind/soak).
- [ ] Tests: functional, failure, security/attack matrix, multi-worker, streaming/backpressure (where relevant); optional dependency CI job; docs/TESTING.md entry.
- [ ] Metrics/logs/audit/trace fields where relevant; no secret leakage in logs/errors/metrics.
- [ ] Performance measured and documented; no core fast-path regression; body limits/caps enforced.
- [ ] No new mandatory core dependencies; licenses/SBOM noted.

### Appendix H — Fresh-session quick start commands

```sh
cd /mnt/d/src/minimal_fast_webserver
git status --short && git log --oneline -3
make -j"$(nproc)"                      # default mbedTLS core
make TLS_BACKEND=openssl -j"$(nproc)"  # OpenSSL features
make test
sh test/static_analysis.sh

# After Phase 1+:
make modules
make test-modules                       # or make test-all
python3 test/module_probe.py ./minnow
python3 test/module_hot_reload_probe.py ./minnow
python3 test/module_perf_gate.py ./minnow --gates test/module_bench_gates.json
```

Notes:
- Tests that need Unix sockets must use `/tmp` (the `/mnt/d` drvfs mount cannot host Unix sockets).
- Use `/usr/bin/openssl` for test cert generation if the default `openssl` in PATH needs special config.
- Keep test counts/docs updated (`docs/TESTING.md`, README test count) when adding probes; keep `local/` and `release/` untracked.
- Do not silently drop existing coverage when moving ACME/codecs/WebTransport: move tests with the feature and keep a full-bundle test target.

---

## 10. Deferred items (deliberately out of initial scope)

- Proxy-Wasm compatibility adapter (only after WIT ABI proves sufficient).
- Kubernetes Gateway API/Ingress controller, xDS/SRV discovery, cluster-wide rate limits (future control-plane ecosystem).
- QUIC external-key/HSM handshake offload (research after TCP TLS offload works; fail-closed config if unsupported).
- QUIC connection migration/BPF steering (separate transport roadmap; does not block module system).
- FIPS 140-3 validated build (depends on OpenSSL FIPS provider + module signing/ops).
- Native module extraction of API gateway/Prometheus/log formatters (kept core; revisit after ABI stable).
- `.htaccess` compatibility and embedded PHP (non-goals; optional module at most).
- HTTP/2 server push (deprecated; remove from docs).

---

## 11. Implementation status (module-system iteration, December 2026)

This section records what has actually landed against the phases above. It is
the authoritative status snapshot for this iteration.

### Landed

| Phase | Items |
|---|---|
| **P0** | ADRs under `docs/adr/` (tiers, ABI, hot reload, crypto provider, config, WASM deferral); benchmark gate contract `test/module_bench_gates.json`; baseline host/platform constraints recorded in tests/docs. Full BLAKE2 benchmark re-run is still a release-gate task. |
| **P1** | Public headers `include/minnow/{abi,module,host,http,config,crypto,protocol,observability}.h`; ABI v1.1 entry/descriptors/filters/codecs/crypto/WT/async interfaces; module kernel in `src/module.c` + `src/module_sys.h`; manifest `name`/`sha256` verification with `allow_unsigned_modules`; **Ed25519-signed manifests** (pure-C RFC 8032 verifier `src/ed25519.c`, `sig=ed25519:`/`key_id=`, `module_trust_dir`, `require_signed_modules`, `scripts/sign_module_manifest.sh`, raw/hex/base64/PEM trust keys); content-addressed copy to `/tmp/minnow-modules-<uid>/<sha>.so`; `dlopen` in workers only; forked startup validation; **all-worker two-phase reload** in SHM (`MF_RELOAD_STAGE/COMMIT/ABORT`, per-worker ack/done arrays, master coordinator that never executes module code, staged Config+modules+TLS context, atomic swap or full abort) with generation refcount/drain/retire and pinned request handles; admin `module list`; `minnow -t` module validation; config parser support for global/server `module <name> { raw }` blocks with implicit-site scope remapping; module dirs search; tests `test/module_probe.py`. |
| **P2 (partial)** | Host memory/string/log/request/response/state/cleanup APIs; utility crypto (SHA-256/HMAC/random/base64url); blocking HTTP client for module background threads; external crypto provider dispatch (`crypto_sign`/`crypto_verify`); request path rewrite (`req_set_path`) with upstream request-line/query updates; request header mutation; response header/body mutation with Content-Length recomputation; HTTP/2 module hooks verified; HTTP/3 bridge hooks wired for request/response/cleanup; **async request hook pause/resume** (`MF_FLOW_PAUSE`, host worker thread pool, eventfd wake, `req_resume`, `req_is_alive`, `module_timeout` 504, client-disconnect cleanup, HTTP/1.1+HTTP/2+HTTP/3); `extproc` now non-blocking via `async_submit`/`req_resume`; **HTTP/3 async module pause/resume**: buffered H3 requests paused in REQUEST/AUTHN/AUTHZ filter phases keep H3 request state alive across a heap/resumed context, resume dispatches routing/backends or sends module denial/response through `h3_conn_respond*()`, `module_timeout` tick answers 504, QUIC stream reset/connection close cancels the paused request and marks it dead for late async completions, and module async drain flushes queued H3 TX packets; module deny resume notifications work uniformly across H1/H2/H3; **external TLS keys** on OpenSSL builds for EC (`ECDSA-RAW`) and RSA (`RSA-RAW`, TLS 1.2 PKCS#1/PSS + TLS 1.3 PSS) through generic crypto-provider API; **async external-key handshake offload + kTLS**: shared per-worker offload pool (`src/offload.c`, configurable `offload_threads`) used by module async hooks and OpenSSL memory-BIO handshakes for external-key listeners/sites (`tls_handshake_offload auto|1|0`, header-timeout enforced, late completions discarded, module generation pinned across jobs, inline fallback when offload is disabled/unavailable), `tls_ktls 1` socket-BIO mode with kernel TX activation and `SSL_sendfile` large static-file streaming plus clean userspace fallback on unsupported OpenSSL builds/kernels/mbedTLS; `--tls-features` reports `ktls`/`offload`; `modules/test_crypto` fixture with injectable latency verifies event-loop responsiveness, TLS 1.2/1.3, keep-alive, timeout cleanup, inline fallback, kTLS `/proc/net/tls_stat` TX activation and large-file integrity. **SHM KV host APIs** (`kv_get`/`kv_set`/`kv_delete`/`kv_incr` in shared memory with TTL and atomic int64 counter); **AUTHN/AUTHZ/UPSTREAM filter phases** (`auth_basic`/`oidc`/`auth_ldap` register on AUTHN, UPSTREAM deny/header hooks); **H2/H3 streamed request-body relay** to proxy/FastCGI backends without core buffering: common `upload_feed_decoded`/`upload_finish_decoded` backend hooks (HTTP/1.1 proxy uses chunked framing with trailers for streams without Content-Length, announced trailers via `te: trailers`/`trailer`, or small declared bodies, and preserves Content-Length for large fixed-length uploads; FastCGI uses STDIN records with CONTENT_LENGTH), early dispatch after request headers, per-stream pending bounds with deferred HTTP/2 stream WINDOW_UPDATE and HTTP/3 QUIC MAX_STREAM_DATA/MAX_DATA credit released as the backend accepts bytes, END_STREAM/content-length validation, sites with active request-phase/auth/upstream filter modules or full-body filters (`MF_MODCAP_REQUEST` / `MF_MODCAP_REQUEST_BODY_FULL`) fall back to buffered dispatch while REQUEST_BODY chunk filters run on streamed chunks; integration tests for incremental proxy/FastCGI uploads, trailers, 512 KiB flow-control uploads and FastCGI no-Content-Length fallback. **HTTP/2 module client** (`http_request_ex`; h2c prior knowledge and TLS ALPN h2 with CA/verify options, HPACK client including dynamic table size updates, request/response flow control, per-worker connection pooling/reuse, GOAWAY retirement and stale-connection fresh retry, streaming status/header/body/trailer callbacks, timeout and cancel_flag/RST_STREAM cancellation; fixture `modules/test_http_client` + local Python `h2` server tests including TLS ALPN and untrusted-CA rejection). **Host observability/SHM APIs**: shared SHM arena (`module_shm_size`, alloc/free/reuse/coalesce/exhaustion, offset/pointer and spinlock helpers), shared metrics registry (counter/gauge/histogram, static labels, cross-worker aggregation, Prometheus `minnow_module_*` export), W3C trace context extract/generate/inject + child span API, and global `audit_log` JSONL events via `audit_event`; fixture `modules/test_obs` covers multi-worker SHM counters, metrics aggregation, trace/tracestate propagation, audit JSONL and reload persistence. **Not done:** incremental module hot-plug admin verbs and extra ecosystem modules. |
| **P3 (core hooks)** | Request, response and log hooks; ordered priority; deny/redirect/header/body/path mutation; generation pinning; WebTransport handler interface + adapter bridging QUIC callbacks; `mod-wt-echo` handler. **AUTHN/AUTHZ/UPSTREAM phases implemented** (see P2); **STREAM phase** implemented for SSE/streamed HTTP response bodies (HTTP/1.1, HTTP/2, HTTP/3; in-place length-preserving rewrites) and decoded WebSocket frames (HTTP/1.1 upgrade + HTTP/2 extended CONNECT + HTTP/3 extended CONNECT; length-changing re-encode, masking/opcode/FIN preserved), with WAF streaming `on_stream` support and `test_stream` integration checks; **TLS_HELLO phase** implemented (SNI site/cert selection on mbedTLS+OpenSSL; offered-ALPN override on OpenSSL; `test_tls_hello` checks); **REQUEST_BODY phase** implemented as a non-buffered chunk API for HTTP/2 and HTTP/3 DATA frames (in-place rewrite or deny 403; WAF incremental request-body scanning + `test_request_body` integration checks); **streamed request-body relay** for H1/H2/H3 to proxy/FastCGI backends without core buffering (see P2), with REQUEST_BODY filtering applied per chunk on streamed H2/H3 uploads. |
| **P4** | `src/dyncomp.c` removed from core; dynamic Brotli/Zstd are now `modules/codec_brotli` + `modules/codec_zstd` (core cache compresses through registered codec modules); ACME HTTP-01 issuance/challenge serving implemented as `modules/acme` with background thread (legacy core `--acme-issue` retained for compatibility tests); WebTransport demo logic moved to `modules/wt_echo` (core keeps a fallback echo when no handler module is loaded). |
| **P5** | `modules/waf` (inline request/response inspection, blocking/detection modes, presets, custom patterns/PCRE, response body rewriting/blocking, request header injection, TLS-terminating reverse proxy with HTTPS upstream verified in tests); `modules/auth_oidc` (JWKS file/URL, RS*/ES* JWT validation, iss/aud/exp/nbf/required_claim, claim headers); `modules/auth_basic`; `modules/auth_ldap` (libldap via dlopen, service bind → search → user bind → group check, mock BER LDAP tested); `modules/extproc` (forward-auth sidecar client, header copy, deny response forwarding, fail-open/closed); `modules/pkcs11` (generic crypto provider via dlopen, SoftHSM tested); `modules/otel` (OTLP/HTTP JSON metrics from background thread); `modules/acme`; `modules/regex` (PCRE2 rewrite/deny via `req_set_path`). `modules/auth_oidc` also implements browser Authorization Code + PKCE login with state/nonce/PKCE validation, AEAD (AES-256-GCM) session/state cookies, server-side sessions through the ABI v1.11 session store (tested with `session_redis` + mock IdP), claim headers, logout and replay/tamper/nonce rejection (10 integration checks). `modules/modsecurity` implements the optional native `libmodsecurity3` dlopen bridge (rules-file loading per worker, request header/body and buffered response inspection via filter ABI, block/detect modes, allow_path, redirect Location support, audit and Prometheus metrics; mock-library tests cover URI/request-body/response-body blocking, detect mode, allow_path, metrics and missing library/rules diagnostics, 10 integration checks; real libmodsecurity3 remains an optional runtime dependency). |
| **P6** | `modules/regex` with PCRE2 rewrite/deny (including capture substitution and query preservation), `modules/wt_echo`, **`modules/wasm` host** (`make module-wasm`; dependency-free WebAssembly 1.0 MVP-subset interpreter with i32/i64 control flow/calls/locals/globals/linear memory, compile-time import/export validation, no ambient FS/net/env, trap containment, binary hot reload/rollback), plus **optional wasmtime 49 / WASI 0.3 Component Model backend** (`make module-wasmtime`, `dlopen` helper `libminnow_wasmtime.so`, WIT world `sdk/wit/minnow-filter.wit`, async request hook offloaded through request snapshots with `wait-ms`, streaming request/response body hooks on H2/H3/STREAM, response-end hook, capability-gated imports for headers/body/path/respond/KV/log/time/metrics/async, empty WASI context with no FS/net/env, instance pools, fuel/timeout/memory/table limits, trap/timeout containment, `.wasm`→`.cwasm` AOT cache with direct `.cwasm` load/version validation, two-phase hot reload/rollback, Rust component template `sdk/examples/rust-filter` and JS jco outline `sdk/examples/js-filter`) and **Proxy-Wasm ABI v0.2.x adapter** (sync header/body filtering, header-map get/add/replace/remove, `send_local_response`, streaming buffer get/set, metrics/time/log/continue/done, fail-closed stubs for Envoy-only async/callout hostcalls; Rust fixture under `test/fixtures/proxy-wasm-filter`). **Additional P6 modules:** `modules/geoip` (IPv4/IPv6 longest-prefix CIDR/geo-label policy, deny lists/default deny, request header tagging, bounded policy file/hot reload, 5 integration checks), `modules/log_http` (asynchronous HTTP webhook log sink on the LOG phase with bounded ring queue, background host HTTP client, custom headers, graceful flush/shutdown, 3 integration checks), and **`modules/lb_policy` + LB hook** (ABI v1.9 `register_lb_policy`/`mf_lb_policy_ops`/`mf_lb_candidate`/`mf_lb_request`, global `lb_policy <name>` selection in proxy pools, per-worker active request counts, health flags, `least_conn` and sticky `hash` policies, round-robin fallback, config validation, 5 integration checks). **Cache/session/upstream ecosystem (ABI v1.10–v1.12):** `modules/cache_disk` + `modules/cache_policy` with ABI v1.10 `register_cache_store`/`register_cache_policy` (memory-indexed disk persistence with async writer/restart load, `respect_headers`/`no_set_cookie` policies, 16 integration checks); `modules/session_redis` with ABI v1.11 `register_session_store`/`mf_session_store_ops` + host `session_get/set/delete` (RESP over TCP/OpenSSL TLS on offload pool, AUTH, TTL, generation-pinned async callbacks, `test_session` fixture, 10 integration checks); `modules/scgi`, `modules/uwsgi`, `modules/ajp` with ABI v1.12 `register_upstream_protocol` + `upstream <protocol> <prefix> <addr>` route + `src/upstream.c` backend (CGI/AJP response normalization, 12 integration checks). **Additional P6 modules (ABI v1.13):** `modules/secret_vault` + host `secret_resolve(m, scheme:ref, ...)` built-in `file:`/`env:` and provider registry (`register_secret_provider`, 9 integration checks), `modules/ratelimit_shared` using `kv_incr_ttl` for atomic cross-worker fixed-window limits (7 integration checks), and `modules/wt_proxy` WebTransport stream/datagram UDP upstream proxy (2 module checks plus WebTransport stream checks in `http3_probe.py`). All P6 catalog modules/provider hooks are now implemented; no phase-scope deferrals remain (ADR 0008). |
| **P7** | `docs/MODULES.md`, `docs/ABI.md` (v1.13 secret providers/TTL KV incr + v1.12 upstream/session/cache/LB hooks + v1.8 request-header enumeration), `docs/CONFIG.md` module section, `docs/TESTING.md`, README, man page; `make modules` (optional signing via `MODULE_SIGNING_KEY`); install target installs modules/manifests/headers/docs; `make test` builds modules and runs 257 active module checks on the default mbedTLS build with the optional wasmtime helper built (1,009 checks total including 16 example-project checks; 983/231 without optional helper; OpenSSL builds: 266 module checks); full suite 1,009 passed, 0 failed; static analyzer 0 warnings (79 files core+modules); manifest hash requirement enforced by default plus Ed25519 signature verification/trust store; optional wasm-backend CI job (`.github/workflows/ci.yml`). **SBOM generator** (`scripts/generate_sbom.sh`, integrated into `scripts/build_releases.sh`); **full release verification completed** (`scripts/build_releases.sh`: 4 stripped executable variants + 6 smoke-tested example bundles (`core-only`, `modular-static`, `static-site`, `web-app`, `api-gateway`, `reverse-proxy`) + full and minimal `.deb`/`.rpm` packages + 10 zip archives, all checksummed in `SHA256SUMS`); default `make` strips the binary (~1.24 MB); **module gate script** `test/module_bench_gate.py` ran 3/3 (median header-filter ratio ~0.94 vs gate min 0.90; 100 live reload cycles, ~149k client requests, 0 failures); **Admin module verbs:** `module list --json`, `module info <name|id>`, `module validate <path>` (manifest/hash/Ed25519/ABI/descriptor + init metadata), `module load <path>` / `module unload <name>` (SHM admin-module overlay, all-worker STAGE/COMMIT/ABORT transaction, persistent across config reloads and worker restarts, config blocks resolve admin-loaded modules by name, configured modules refuse unload), `module reload [config]` alias and `module reload <name> <path>` (atomic binary replacement + recompile/rollback); 18 integration checks. **Status:** every P0–P7 catalog module/provider is implemented (including native libmodsecurity3 bridge, browser OIDC, all ADR 0007 P6 hooks, secret providers, shared rate limiter and WebTransport UDP proxy); only optional nightly long-duration fuzz/soak expansion beyond `make test-hardening` remains operational future work. |

### Verification snapshot

* `make test` → `passed: 983  failed: 0` without the optional wasmtime helper (1,009 passed with `make module-wasmtime`; includes 16 example-project checks in `test/examples_probe.py` plus 231/257 active module/system checks: 18 WASM interpreter checks, 26 wasmtime component/Proxy-Wasm checks, 18 admin module-verb/overlay/worker-restart checks, 5 geoip checks, 3 log_http checks, 5 lb_policy checks, 16 cache_disk/cache_policy checks, 10 session_redis/test_session checks, 10 OIDC browser PKCE flow checks, 10 ModSecurity dlopen-bridge checks, 9 secret-provider checks, 7 ratelimit_shared checks, 2 wt_proxy config/handler checks, 12 scgi/uwsgi/ajp upstream-protocol checks, 6 H2 streaming request-body relay checks, kTLS fallback checks, 16 HTTP/2 module-client checks, 9 SHM/metrics/trace/audit checks and external-key offload skips on mbedTLS; without the optional helper it runs 983 checks with 231 module checks)
* `python3 test/module_probe.py ./minnow` → `257 passed, 0 failed, 3 skipped` on default mbedTLS with optional wasmtime helper (external EC/RSA TLS keys, external-key offload and OpenSSL ALPN override need OpenSSL); OpenSSL 3.0.13 and 4.1.1 builds `266 passed, 0 failed, 0 skipped` (including all previous checks, 26 wasmtime/Proxy-Wasm component checks, admin/geoip/log_http/lb_policy/cache/session/upstream/browser-OIDC/ModSecurity-bridge/secret-provider/ratelimit/wt_proxy checks, h2c/TLS-ALPN-h2 HTTP/2 module client and multi-worker SHM arena/metrics/trace/audit tests)
* `sh test/static_analysis.sh` → `1 passed, 0 failed` (clang-analyzer 0 warnings, 79 files core+modules)
* `python3 test/module_bench_gate.py ./minnow --duration 2` → `3 passed, 0 failed` (header-filter ratio 0.946 ≥ 0.90; 100 reload cycles, 0 failed requests)
* `scripts/build_releases.sh` → rc 0; 4 stripped variants (mbedTLS static 2,170,704 B; OpenSSL 3.0.13 715,416 B; OpenSSL 4.1.1 / zlib 752,280 B) + 6 tested example bundles + full/minimal `.deb`/`.rpm` packages + 10 zips; `SHA256SUMS` includes all archives and packages
* `python3 test/examples_probe.py ./minnow` → `16 passed, 0 failed` (core-only static/health/metrics/404/stop, with-modules auth/WAF/shared-rate-limit/stop, proxy-pool-cache disk cache/least_conn/stop)
* `RELEASE_DIR=/tmp/opencode/release-check SKIP_BUNDLES=1 SKIP_PACKAGES=1 scripts/build_releases.sh` → rc 0; variant-only packaging with modules/manifests/SHA256SUMS/SBOM.json verified earlier
* `MF_OPENSSL_PREFIX=~/.local/openssl-4.1.1 python3 test/http3_probe.py /tmp/opencode/minnow-ossl11` → `101 passed, 0 failed` (includes incremental H3 proxy/FastCGI upload, chunked+trailers, 512 KiB flow-control upload, and H3 async module pause/resume, deny, 504 timeout/health, disconnect cleanup; OpenSSL 4.1.1 build)
* ASan/UBSan OpenSSL 4.1.1 build + `test/http3_probe.py` → `101 passed, 0 failed` with no sanitizer reports (H3 async pause/resume/deny/timeout flows exercised under ASan)
* ASan OpenSSL 3.0.13 build + `test_tls_offload_ktls()` → `10 passed, 0 failed` with no sanitizer reports (memory-BIO offload, timeout cleanup deferred free, kTLS sendfile exercised under ASan)
* ASan OpenSSL 3.0.13 build + `test_http2_module_client()` + `test_observability_apis()` → `25 passed, 0 failed` with no sanitizer reports (h2c/TLS client pooling, flow-control uploads/downloads, cancel/timeout/RST cleanup, multi-worker SHM arena/metrics/trace/audit exercised under ASan)
* `make test-hardening` → fuzz-lite 5000 inputs/target (HTTP/1, HPACK, HTTP/2, QPACK, HTTP/3, QUIC, recovery, gateway, modcfg) PASS; `sh test/static_analysis.sh` 0 warnings (79 files core+modules); valgrind module load/reload/unload `8 passed, 0 failed` (0 errors, 0 definite leaks); TSan async/admin module smoke `3 passed, 0 failed` (0 ThreadSanitizer reports)
* `make fuzz-libfuzzer FUZZ_SECONDS=5` → 15,056 runs, rc 0
* `python3 test/module_bench_gate.py ./minnow --cycles 1000 --duration 1` → 3 passed, 0 failed (header-filter ratio 0.941 ≥ 0.90; 1000 reload cycles, 1,441,975 client requests, 0 failures)
* `sh test/asan_probe.sh` → 5 passed, 0 failed (core ASan/UBSan build, live server + stability soak, no sanitizer reports)
* WAF TLS MITM and HTTP/2 checks are in `test/module_probe.py`; SoftHSM and
  Pebble ACME module checks skip gracefully only when optional tools are
  absent (both ran in this environment).

### Remaining backlog (optional operational work; no phase deliverables deferred)

1. Optional nightly long-duration fuzz/soak expansion beyond the reproducible
   `make test-hardening` smoke. Every P0–P7 module/provider and scope item in
   the catalog is implemented and tested; there are no deferred phase items
   requiring user acceptance.
