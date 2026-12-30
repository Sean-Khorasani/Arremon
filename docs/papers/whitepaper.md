---
title: "Arremon: A Compact Event-Driven Web Server and Reverse Proxy for Modern Protocols"
subtitle: "Technical Whitepaper — Arremon 0.8.1"
date: "December 2026"
---

# Arremon: A Compact Event-Driven Web Server and Reverse Proxy for Modern Protocols

**Technical Whitepaper — Arremon 0.8.1**  
Project: Arremon (formerly Minnow) · Repository: <https://github.com/Sean-Khorasani/Arremon> · License: Apache-2.0

## Abstract

Arremon is a compact, event-driven web server and reverse proxy written in C11 for Linux. It combines bounded HTTP/1.1, HTTP/2 and HTTP/3/QUIC processing, TLS 1.2/1.3, static delivery, reverse proxy and FastCGI offload, WebSocket and SSE streaming, an API gateway, runtime control, zero-downtime reloads and an optional module system in one native binary with no application runtime dependency. The core stays small: WAF inspection, ACME issuance, OpenID Connect, LDAP, external secrets, third-party WAF bridges and WebAssembly filters are separately loaded modules. Native modules compile against a versioned, append-only C ABI under `include/arremon/`, while untrusted request logic can run in a capability-restricted WebAssembly host or an external authorization sidecar. An all-worker staged transaction coordinates configuration and module reloads without interrupting active connections, and a shared-memory control block supports cross-worker limits, metrics, rate limits and module state. This whitepaper describes the architecture, trust boundaries, operational model and verification methodology at version 0.8.1, and summarises [`docs/BENCHMARKS.md`](../BENCHMARKS.md) without introducing new measurements.

## 1. Introduction and Scope

Web-facing infrastructure commonly combines a reverse proxy, TLS termination point, static file server, API gateway and policy enforcement layer. Deployments that need several of these functions often assemble multiple processes or link large plugin ecosystems into one server. Arremon explores a different point in the design space: one small C11 process family with a bounded core, explicit optional extension points and fail-closed configuration, targeting Linux systems that need low-overhead protocol handling with a practical operational surface.

This report covers the Arremon 0.8.1 tree and its documented behaviour, with details in [`README.md`](../../README.md), [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md), [`docs/ABI.md`](../ABI.md), [`docs/WASM.md`](../WASM.md), [`docs/MODULES.md`](../MODULES.md), [`docs/OPERATIONS.md`](../OPERATIONS.md), [`docs/TESTING.md`](../TESTING.md) and [`docs/BENCHMARKS.md`](../BENCHMARKS.md). Companion papers examine security and the extension architecture. Arremon is not a general-purpose application server, a Kubernetes control plane, or a complete replacement for specialised security products; the limitations section makes these boundaries explicit.

## 2. System Overview

### 2.1 Design Goals

Design goals are a small, predictable core; optional extensibility; isolation between supervision and request handling; stable module interfaces; and fail-closed operation for configuration, TLS material, manifests and privileged settings. A core-only build executes no module code and does no per-request work for unconfigured modules. Protocol code does not depend on TLS-library types: vendored mbedTLS and OpenSSL sit behind [`src/tls_api.h`](../../src/tls_api.h).

### 2.2 Source Layout

The repository separates `src/` (core server, protocols, TLS adapters, crypto, gateway, module kernel), `include/arremon/` (public ABI headers), `modules/` (first-party optional modules and fixtures), `sdk/` (WASM WIT world, Rust/JavaScript templates and SDK docs), `docs/`, `examples/` (22 runnable examples and release-bundle sources), `scripts/` (build, packaging, signing, SBOM and certificate helpers), `test/` (suites, probes, fuzzers and fixtures) and `third-party/` (vendored mbedTLS and ACME test tooling).

Builds produce a stripped core binary by default (`make`), an optional OpenSSL backend (`make TLS_BACKEND=openssl`), first-party modules and manifests (`make modules`), and release bundles and packages (`make release`).

## 3. Process and Worker Model

Arremon uses a supervising master process and one or more forked worker processes. The master parses core configuration, binds HTTP, HTTPS, QUIC and admin sockets, preloads the startup document root into the static cache before forking when multiple workers are configured, supervises workers and coordinates reload transactions without loading or executing module code. Workers share the bound listening sockets (using `EPOLLEXCLUSIVE` for accept distribution where available) and each run a non-blocking event loop for network I/O, protocol state machines, timers, backend connections and filter callbacks. Workers also run a control thread for the Unix admin socket and an optional loader/offload worker pool for module work and external-key TLS handshakes.

A shared-memory control block created before `fork()` coordinates configuration and module generations, site and connection accounting, metrics aggregation, API gateway rate-limit buckets and signing replay state, and the module shared-memory arena, metrics, key-value store and transaction acknowledgements. Its fixed-layout, versioned structures use offsets rather than raw pointers. Optional `user`/`group` privilege drop and `chroot` confinement apply to workers after listeners are bound and startup material loaded; the master remains outside the jail for supervision.

## 4. Protocol and Data Plane

Request parsing is incremental and bounded. The core validates HTTP framing, header limits, chunked bodies, trailers and request-smuggling conditions before dispatch. Key capabilities include:

- **HTTP/1.1:** keep-alive, pipelining, chunked uploads, `Expect: 100-continue`, byte ranges, conditional requests and streaming proxy/FastCGI bodies.
- **HTTP/2:** HPACK, multiplexed streams, flow control, RFC 8441 WebSocket extended CONNECT, RFC 9218 priorities and `PRIORITY_UPDATE`, h2c prior knowledge and TLS ALPN `h2`.
- **HTTP/3 / QUIC:** QUIC v1 transport, QPACK dynamic table support, TLS 1.3 integration, 0-RTT admission control, response trailers, RFC 9220 WebSocket extended CONNECT and WebTransport draft-17 sessions.
- **Static delivery:** a bounded in-memory cache, `sendfile()`, HTTP/2/3 file streaming, precompressed `.br`/`.zst`/`.gz` sidecars and RFC 9842 dictionary transport.
- **Compression:** built-in gzip/DEFLATE, optional dynamic Brotli/Zstandard through native codec modules, and precompressed sidecars.
- **Application offload:** HTTP/HTTPS reverse proxy, h2c upstreams, FastCGI, module-provided SCGI/uWSGI/AJP, WebSocket tunnels, SSE passthrough and route mirroring. Upstream connections are pooled per worker; response headers are capped at 64 KiB, and responses above the streaming threshold are streamed rather than buffered or compressed.
- **Scanning:** runtime-dispatched SIMD paths (AVX-512, AVX2, SSE2 and scalar) for header and URL scanning.

The **API gateway** implements API-key authentication, per-IP/API-key/client token-bucket rate limits with bounded tables, HMAC-SHA256 request signing with a bounded replay cache keyed by a configurable clock-skew window, and request/response header and body transforms. Secrets are read from configuration or secret providers and are not written to logs; `--dump-config` omits raw module blocks. The optional `llm_guard` module is an example of in-process application-layer policy: heuristic OWASP LLM01 prompt-injection and LLM02 sensitive-data rules, JSON-aware response redaction, MCP method/tool/header policy, enforce and observe modes, audit events and Prometheus counters. Its own documentation describes it as a heuristic layer rather than an ML classifier or complete LLM security suite.

## 5. Extension Architecture

Arremon offers three extension models, which can be combined:

| Model | Isolation | Intended use |
|---|---|---|
| Native module | In-process, worker privileges; trusted code | Low-latency filters, codecs, crypto providers and protocol integrations |
| WebAssembly filter | Guest sandbox with capability allowlists and resource limits | Untrusted or tenant-supplied request/response logic |
| Sidecar (`extproc`) | Separate process/runtime over HTTP | Existing authorization or policy services, or a separate failure domain |

Native modules compile only against public headers in `include/arremon/` and export `mf_module_entry_v1`; the current ABI revision is major 1, minor 14. Minor revisions are append-only, and structures/interface tables begin with `size` and `version` fields. Modules register filter phases (`REQUEST`, `AUTHN`, `AUTHZ`, `REQUEST_BODY`, `UPSTREAM`, `STREAM`, `TLS_HELLO`, `RESPONSE`, `LOG`) and provider interfaces (codecs, load-balancer policies, cache stores/policies, secret providers, session stores, upstream protocols, crypto providers and WebTransport handlers). Host services cover bounded memory, request/response access, async/offload helpers, HTTP/1.1 and HTTP/2 clients, crypto and secrets, shared memory, cross-worker KV and metrics, W3C tracing, audit events and admin commands.

Libraries are located via `module_dir` and defaults, verified against a manifest (`name`, `sha256`, optional Ed25519 signature), copied to a content-addressed path and opened with `RTLD_NOW | RTLD_LOCAL`. The master never loads module code. Reloads use an all-worker transaction: every worker stages and validates a complete new configuration and module generation, commit occurs only if all acknowledge, and retired generations drain before `shutdown`.

The optional `wasm` module hosts filters via a dependency-free WebAssembly 1.0 MVP-subset interpreter, a WASI 0.3 Component Model backend using the optional `libarremon_wasmtime.so` helper and `arremon:filter@1.0.0` WIT world, and a Proxy-Wasm ABI v0.2.x layer. Capabilities are deny-by-default; limits include fuel, memory pages, input size, wall-clock timeout and per-site instance pools, and WASI contexts grant no filesystem, environment, argument or network access by default. The companion ABI/WASM paper covers this in more detail.

## 6. TLS, PKI and External Key Custody

Arremon supports two TLS backends behind a common internal interface:

| Backend | ML-KEM | ML-DSA | OCSP stapling | mTLS/CRL | QUIC/HTTP3 | ECH | kTLS |
|---|---|---|---|---|---|---|---|
| Vendored mbedTLS 3.6.5 | Yes | No | No | Yes | No | No | No |
| System OpenSSL 3.x | No | No | Yes | Yes | No | No | Kernel-dependent |
| OpenSSL 3.5+ / 4.x | Yes | Yes | Yes | Yes | Yes | OpenSSL 4+ | Kernel-dependent |

The TLS layer provides SNI, ALPN, session resumption, mTLS, CRL enforcement, OCSP stapling and post-quantum algorithms according to backend capability. Certificate, key, CRL and OCSP failures fail closed. ACME HTTP-01 challenge serving, certificate mtime watching, automatic certificate-change reloads and an optional `acme_renew_hook` support rotation without restarts; OpenSSL builds include an ACME client, and the optional `acme` module supports HTTP-01 issuance with provider-held keys.

External private keys use a consumer-neutral crypto-provider interface. A provider supplies sign, verify, random, optional public-key export and key generation over generic key URIs; the `pkcs11` module is only a provider, while TLS listeners (`tls_key pkcs11:...` or `provider:<name>:<uri>`), ACME and administrative `crypto` commands are consumers. On OpenSSL builds, external-key TLS handshakes can run on the per-worker offload pool using memory BIOs, keeping slow HSM signatures off the event loop; generation pinning prevents module unload during a provider call, and provider callbacks may therefore run off-thread and must synchronise shared state. External-key QUIC handshakes remain synchronous, and kTLS is not used for memory-BIO offloaded handshakes. The [`examples/pkcs11-hsm/`](../../examples/pkcs11-hsm/README.md) lab uses SoftHSM, a PKCS#11 crypto simulator rather than hardware, to exercise ECDSA and ML-DSA keys, manual CA issuance and local ACME; production deployments can use market HSMs exposing PKCS#11 shared libraries, such as SafeNet/Gemalto Luna, Bull/Eviden and Utimaco devices.

## 7. Operations and Zero-Downtime Reloads

Arremon exposes a mode-0600 Unix control socket, optionally protected by `admin_token` with constant-time comparison. The binary doubles as its control client (`status`, `list`, `stats`, `conns`, `pause`, `resume`, `drain`, `undrain`, `log_level`, `log_format`, `cache flush`, `acme`, `reload`, `quit`, `crypto`, `module`). `pause` returns 503 for new requests while established keep-alive connections, cached responses and WebSocket tunnels remain active; `quit` triggers graceful shutdown within `shutdown_grace`. The provided systemd unit uses `READY=1`, `RELOADING=1`/`READY=1` and `STOPPING=1` notifications without linking `libsystemd`.

Reloads validate and apply a new generation at a safe event-loop point without dropping active connections. Process-wide settings (listener layout, worker count, cache/timing limits, TLS policy and similar) are preserved; routes, roots, server names, host policy, HTTP/2 settings, logging, certificate/key/CRL/client-CA paths and verification policy can change live. With modules, reload is the staged all-worker transaction: any compile or load error keeps the previous configuration active everywhere. New certificate material applies to new connections while existing connections finish with the previous TLS context. Logging supports `common` and JSON formats, bounded asynchronous file writes, rotation, `SIGHUP` reopen, JSONL module audit events and optional Prometheus health/metrics endpoints (`health_path`, `metrics_path`). W3C trace context is accepted, generated and propagated to proxy/FastCGI upstreams.

## 8. Engineering Methodology and Testing

Verification is treated as part of the artifact. `make test` starts temporary loopback servers and covers static delivery, caching, ranges, conditional requests, `Expect: 100-continue`, chunked uploads, request-smuggling rejection, proxying, FastCGI, SSE, WebSocket, TLS 1.2/1.3 and post-quantum paths, API gateway behaviour, logging, runtime control, privilege drop, chroot, configuration validation and modules. Protocol probes cover HTTP/2 framing, HTTP semantics, QUIC/HTTP/3, TLS/SNI/ALPN, mTLS/CRL, OCSP, ECH, certificate compression, gateway, SSE/WebSocket, compression, cache, privilege handling, operations, ACME and stability. The stack also includes standalone codec/data-structure tests (`make test-codecs`), ML-KEM and ML-DSA known-answer tests against NIST ACVP vectors (`make test-pq`, `make test-dsa`), deterministic and libFuzzer/AFL++ harnesses over HTTP/1, HPACK, HTTP/2, QPACK, HTTP/3, QUIC, recovery, config parsing, WebSocket handshakes, DEFLATE, address parsing and gateway logic, Hypothesis property tests, Clang Static Analyzer, ASan/UBSan live probes, Valgrind module lifecycle checks, ThreadSanitizer smoke tests and optional `h2spec`/OSV scans through the QA runner. GitHub Actions exercises mbedTLS and OpenSSL builds, static analysis, sanitizers, fuzzing and a wasmtime job; unavailable optional tools report explicit skips.

Release engineering is scripted: [`scripts/build_releases.sh`](../../scripts/build_releases.sh) builds four stripped binary variants and thirteen self-contained example bundles, creates zip archives, builds full and minimal `.deb`/`.rpm` packages when tools exist, and writes `SHA256SUMS`. A CycloneDX-style SBOM is generated by [`scripts/generate_sbom.sh`](../../scripts/generate_sbom.sh), and module manifests can be signed with [`scripts/sign_module_manifest.sh`](../../scripts/sign_module_manifest.sh). The full matrix is in [`docs/TESTING.md`](../TESTING.md).

## 9. Evaluation Summary

This whitepaper does not report new measurements. The project's benchmark methodology, workload matrix, results, environment (a virtualised WSL2 x86_64 host over loopback with an OpenSSL 4.1.1 zlib release build) and limitations are documented in [`docs/BENCHMARKS.md`](../BENCHMARKS.md). Representative documented figures are reproduced below for orientation only; readers should consult the source document for full tables and caveats.

| Documented scenario | Reported result |
|---|---:|
| Static 1 KiB, HTTP/1.1 keep-alive, c=20 | 351,865 req/s |
| TLS 1.3 keep-alive, c=20 | 107,181 req/s |
| HTTP/2 over TLS (ALPN h2), 1 KiB, c=20 | 237,658 req/s |
| HTTP/3 over QUIC, four workers, eight connections | 147,718 req/s (1 KiB) |
| Header-only test filter overhead at 1 KiB, c=20 | approximately 0.94x baseline |
| 1,000 live config/module reload cycles under load | 1,441,975 requests, 0 failed responses |

The benchmark document explicitly limits these results to a single virtualised loopback environment, notes that `ab` and `wrk` are closed-loop tools, distinguishes client-bound from non-client-bound large-file comparisons, and explains backend/TLS-backend dependencies. They are not predictions of WAN, multi-tenant or hardware-accelerated performance.

## 10. Limitations and Future Work

Arremon is Linux-focused. Request headers and bodies are bounded by configuration and protocol limits; streaming or long-lived responses are not buffered for full-body inspection, and modules must use streaming phases where applicable. HTTP/3 requires an OpenSSL build with QUIC support; mbedTLS builds omit ML-DSA, OCSP stapling, QUIC/HTTP/3, ECH and server certificate compression, while ECH/certificate compression require OpenSSL 4.x and ML-DSA requires OpenSSL 3.5+. Backend addresses accept IPv4/IPv6 literals, `unix:` paths or DNS hostnames; SRV discovery is not in the core resolver. Native modules are trusted code with worker privileges; signed manifests and restricted directories are deployment controls, not a sandbox. External-key QUIC handshakes are synchronous, kTLS is not used for memory-BIO offloaded handshakes, and `chroot` applies to workers only with required paths inside the jail.

Future work includes broader backend parity for newer TLS features, further hardening of optional module ecosystems, additional conformance coverage, and independent performance and security evaluation outside the current single-host virtualised setting. These are directions, not commitments.

## 11. Conclusion

Arremon 0.8.1 packages a modern protocol and proxy data plane into a small C11 core while keeping policy-heavy and third-party capabilities behind explicit optional boundaries. Master/worker supervision, staged all-worker reloads, a stable append-only ABI, a deny-by-default WebAssembly host, an external-key provider model and scripted verification/release tooling form a coherent design aimed at predictable operation, with scope, assumptions and measured limits documented for inspection.

## References and Further Reading

- Arremon repository: <https://github.com/Sean-Khorasani/Arremon>; [README](../../README.md), [Licence](../../LICENSE), [Changelog](../../CHANGELOG.md)
- [Architecture](../ARCHITECTURE.md), [Configuration](../CONFIG.md), [Operations](../OPERATIONS.md), [ACME and PKI](../ACME.md)
- [Module ABI](../ABI.md), [Modules](../MODULES.md), [WebAssembly host](../WASM.md), [Testing](../TESTING.md), [Benchmarks](../BENCHMARKS.md)
- [LLM/MCP guardrail example](../../examples/llm-guard/README.md), [PKCS#11/HSM example](../../examples/pkcs11-hsm/README.md)
- IETF RFC 9112, 9113, 9114, 9000, 8446, 8555 and 9842; NIST FIPS 203/204 and ACVP vectors; OASIS PKCS#11; OWASP Top 10 for LLM Applications
