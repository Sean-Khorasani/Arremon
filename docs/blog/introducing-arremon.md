---
title: "Introducing Arremon"
date: 2026-12-30
summary: Arremon 0.8.1 is a compact C11 web server and reverse proxy for HTTP/1.1, HTTP/2, HTTP/3, TLS, and optional native or WebAssembly modules—and the first release under its new name.
tags: [arremon, release, architecture, overview]
---

Arremon is a compact, event-driven web server and reverse proxy written in C11 for Linux. Version 0.8.1 is the first release published under the Arremon name, following the rename from Minnow. It combines static delivery, modern protocols, TLS, reverse proxy and FastCGI, API gateway features, runtime control, and optional modules in one binary with no application runtime dependency.

This post tours what 0.8.1 contains, why the pieces are arranged this way, and where the boundaries are.

## A small core with optional extensions

The core binary runs without modules. It implements HTTP/1.1, HTTP/2 (including h2c, RFC 9218 priorities, and RFC 8441 WebSocket extended CONNECT), HTTP/3 over QUIC v1 on capable OpenSSL builds, WebSocket, SSE, WebTransport draft-17, static caching, `sendfile()`, ranges, conditional requests, precompressed sidecars, gzip, reverse proxying, FastCGI, API keys/rate limits/HMAC request signing, and an admin socket.

Features that need third-party libraries or policy logic live in modules loaded from `module_dir` when referenced by a `module <name> { ... }` block. First-party modules include `waf`, `llm_guard`, `modsecurity`, `coraza`, `acme`, `pkcs11`, `oidc`, `auth_basic`, `auth_ldap`, `extproc`, `otel`, `ratelimit_shared`, `cache_disk`, `session_redis`, `scgi`/`uwsgi`/`ajp`, `codec_brotli`/`codec_zstd`, and the `wasm` filter host. A core-only deployment performs no per-request work for unconfigured modules.

Three extension mechanisms cover different trust levels: native C modules for trusted, low-latency logic; sandboxed WebAssembly filters with deny-by-default capabilities for untrusted request/response logic; and `extproc` for external authorization services that want a process boundary. Native modules are verified with SHA-256 manifests and optional Ed25519 signatures, copied to content-addressed paths before loading, and never executed in the master.

## Process model and data plane

Arremon uses a supervising master and one or more worker processes. The master parses configuration, binds listeners, preloads the startup document root into the static cache before forking when multiple workers are configured, supervises workers, and coordinates all-worker transactions. It never loads or executes module code.

Workers share listening sockets and run a nonblocking event loop for network I/O, protocol state machines, timers, backend connections, and filter callbacks. They also run an admin control thread and an optional loader/offload pool for module work and external-key TLS handshakes. Shared memory holds configuration generations, site state, metrics, gateway rate-limit buckets and replay state, module shared arena/KV, and transaction acknowledgements using fixed-layout structures and offsets rather than shared pointers.

The request pipeline is bounded and incremental: headers and bodies are parsed with limits, framing and smuggling checks run before routing, and modules can attach to phases from `TLS_HELLO` through `REQUEST`, `AUTHN`, `AUTHZ`, `REQUEST_BODY`, `UPSTREAM`, `STREAM`, `RESPONSE`, and `LOG`. Request hooks can pause for asynchronous work on the host worker pool, with `module_timeout` bounding the wait.

## Operations and TLS

Reloads use an all-worker staged transaction: workers validate and prepare a new configuration and module generation, then commit together or discard it if any worker fails. In-flight requests pin the generation that created them, and retired generations are drained before shutdown. Per-site settings, certificates, and module blocks can change live; process-wide settings such as listener layout, worker count, cache/timing limits, and TLS policy require a restart. The admin socket provides status, pause/resume, drain, logging overrides, cache flush, module management, and graceful shutdown; it is mode `0600` and can require a token.

TLS supports two backends behind a common internal interface. Vendored mbedTLS 3.6.5 provides ML-KEM and mTLS/CRL but not ML-DSA, OCSP stapling, QUIC/HTTP3, ECH, or certificate compression. System OpenSSL 3.x adds OCSP stapling; OpenSSL 3.5+ adds ML-DSA and QUIC/HTTP3; OpenSSL 4.x adds ECH and certificate compression. External private keys can live in PKCS#11 tokens via the generic `pkcs11` provider on OpenSSL builds, with handshake offload so slow HSM signatures do not stall the event loop. Arremon works with market PKCS#11 HSMs such as SafeNet/Gemalto Luna, Bull/Eviden, Utimaco, etc.; for local tests, SoftHSM is a PKCS#11 crypto simulator, not hardware.

## Evidence and honest limits

The repository documents its verification and benchmark methodology rather than relying on slogans. [`docs/TESTING.md`](../TESTING.md) lists integration, protocol, module, fuzzing, sanitizer, static-analysis, Valgrind, TSan, and release-verification suites. [`docs/BENCHMARKS.md`](../BENCHMARKS.md) reports static, TLS, HTTP/2, HTTP/3, compression, and footprint measurements from a single WSL2 loopback host, including the client-bound single-`ab` 1 MiB case and binary-size differences between TLS backends.

The limits matter as much as the features. Linux is the primary platform. Native modules are trusted code with worker privileges. HTTP/3 requires an OpenSSL build with QUIC support; several TLS features depend on OpenSSL versions. Streaming/long-lived responses are not buffered for full-body inspection. Backend protocols like SCGI/uWSGI/AJP buffer request bodies and responses, and external-key QUIC handshakes remain synchronous. The project is pre-1.0, and its configuration and module ecosystem are narrower than nginx's.

## Start here

- [`README.md`](../../README.md) — quick start, build targets, and feature summary.
- [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md) — runtime, request pipeline, and extension model.
- [`docs/CONFIG.md`](../CONFIG.md) and [`docs/OPERATIONS.md`](../OPERATIONS.md) — directive reference and production operations.
- [`docs/MODULES.md`](../MODULES.md), [`docs/ABI.md`](../ABI.md), and [`docs/WASM.md`](../WASM.md) — module catalog and extension contracts.
- [`examples/README.md`](../../examples/README.md) — runnable labs, from core-only static sites to PKCS#11/ACME, WAF, LLM/MCP guardrails, and zero-downtime reloads.

The rename and migration details are covered in [From Minnow to Arremon](minnow-to-arremon.md), and the release notes are in [`CHANGELOG.md`](../../CHANGELOG.md).
