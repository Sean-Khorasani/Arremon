---
title: "Hardening an HTTP server in C: bounds, framing and failure modes"
date: 2026-12-03
summary: How Arremon bounds parsing, validates configuration fail-closed, and limits the blast radius of modules and TLS mistakes.
tags: [security, http, hardening, c11]
---

Arremon is a C11 web server and reverse proxy, which means most of its security work happens in explicit checks rather than in a managed runtime. The design goal is not "no bugs"; it is that malformed input, bad configuration, and failed dependencies produce a bounded, predictable result. This post walks through the main mechanisms and where they stop.

## Parse with limits, not optimism

HTTP request parsing is incremental and bounded. The core enforces `max_header` (default `16k`) and `max_body` (default `1m`), along with protocol-specific limits, while validating framing as bytes arrive. It checks chunked encoding, trailers, `Content-Length`/`Transfer-Encoding` conflicts, and request-smuggling conditions before routing. Header and URL scanning uses runtime-dispatched SIMD paths (AVX-512, AVX2, SSE2, scalar) without changing the validation rules.

Timeouts are part of the parser's resource budget:

```nginx
header_timeout 15
body_timeout 60
keepalive_timeout 75
send_timeout 60
backend_timeout 30
max_requests_per_conn 1000
```

If you expose a site publicly, also set a global connection cap with `max_connections`, and consider `strict_host 1` to reject requests whose `Host` matches no configured site. `deny_ip` accepts IPv4/IPv6 CIDRs, and `deny_path` blocks decoded path prefixes.

## Configuration fails closed

Configuration is line-oriented and validated before activation. Errors report `path:line`; process-wide directives are rejected inside `server { ... }` blocks instead of being silently ignored. Invalid sizes, unknown directives, bad CIDR prefixes, unreadable TLS material, and broken module blocks stop startup or reload. `arremon -t <config>` runs validation without serving traffic, and `--dump-config` prints effective core configuration while omitting raw module blocks so module secrets are not exposed.

Reloads preserve the previous generation if any worker cannot stage the new one, a point covered in more detail in [the reload post](zero-downtime-reloads.md).

## Drop privileges, but keep the supervisor small

The master process binds listeners, preloads the static cache, and supervises workers, but it never loads or executes module code. Workers load modules after `fork()`. With `user` and `group`, workers call `initgroups`, `setgid`, and `setuid`, set `PR_SET_NO_NEW_PRIVS`, and disable core dumps after binding listeners and loading startup TLS material. `chroot` applies to workers after `initgroups` and before dropping to the target user.

That split has limits worth stating plainly: the master remains outside the chroot for supervision, and any path a worker still needs (document roots, TLS files, ACME webroot, HSM library, cache directories) must remain reachable inside the jail. A misconfigured chroot fails rather than silently serving a partial filesystem.

The admin socket is mode `0600` by default (`/tmp/mfws-admin-<uid>.sock`), can be moved to a stable path, or disabled with `admin_listen none`. If `admin_token` is set, every command must carry a constant-time-checked token; the CLI also reads `MF_ADMIN_TOKEN` so it does not have to appear in process arguments. This protects the control plane from other local users, not from a compromised worker.

## Trust boundaries for extensions and keys

Native modules are trusted code. They run with worker privileges, so Arremon verifies a sibling `.manifest` containing `name=` and `sha256=` by default, optionally requires an Ed25519 signature with `require_signed_modules 1`, and copies libraries to content-addressed paths before `dlopen`. A replaced file therefore cannot change an already loaded generation.

Untrusted logic should go through the optional WebAssembly host or an `extproc` sidecar instead. See [the module ABI and WASM post](module-abi-and-wasm.md) for that boundary.

TLS material is validated fail-closed. Certificate, key, CRL, and OCSP failures prevent configuration compile or abort the handshake. When TLS private keys live in a PKCS#11 provider, a provider failure aborts the handshake rather than falling back to a software key. External-key handshake offload can run provider callbacks on worker threads, so modules must synchronize shared state. Provider-backed QUIC handshakes remain synchronous. For the full capability matrix and provider example, see [the PKCS#11 post](pkcs11-hsm-and-pqc.md).

## Prove it with tests, not adjectives

The repository includes multiple layers of verification. `make test-hardening` runs sanitizer fuzz-lite, static analysis, Valgrind module lifecycle checks, and ThreadSanitizer smoke tests where the tools are installed; unavailable stages report skips. `test/fuzz_lite.c` exercises HTTP/1, HPACK, HTTP/2, QPACK, HTTP/3, QUIC, recovery, configuration parsing, handshakes, DEFLATE, address parsing, and gateway paths under ASan/UBSan. A persistent libFuzzer/AFL++ harness and Hypothesis property tests cover URL decoding, traversal safety, response framing, and signing. The QA runner adds `h2spec` when present. The exact commands and prerequisites are in [`docs/TESTING.md`](../TESTING.md).

## Honest limits

- Streaming and long-lived responses are not buffered for full-body inspection; the WAF modules have explicit streaming hooks, but cross-chunk buffering is a module choice.
- Async module hooks are bounded by `module_timeout` (default 5000 ms) and return `504` on expiry; a blocked event loop cannot be saved by a timeout.
- Native modules can crash their worker. The master restarts it, but code running in that worker is inside the trust boundary.
- Linux is the primary platform; privilege features assume Linux syscalls.

The complete directive list is in [`docs/CONFIG.md`](../CONFIG.md), with deployment details in [`docs/OPERATIONS.md`](../OPERATIONS.md) and the process model in [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md).
