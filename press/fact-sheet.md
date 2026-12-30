# Arremon Fact Sheet

This fact sheet summarizes Arremon; see [GitHub Releases](https://github.com/Sean-Khorasani/Arremon/releases),
[`CHANGELOG.md`](../CHANGELOG.md) and `src/common.h` for current version details.
For the canonical reference, see [`README.md`](../README.md) and [`docs/`](../docs).

## Project

| Field | Detail |
|---|---|
| Name | Arremon |
| Former name | Minnow (see [`docs/MIGRATION-MINNOW.md`](../docs/MIGRATION-MINNOW.md) and CHANGELOG) |
| License | Apache License 2.0 (`LICENSE`); vendored mbedTLS 3.6.5 is also Apache-2.0 |
| Language | C11 |
| Primary platform | Linux (epoll, nonblocking sockets, `sendfile`) |
| Repository | <https://github.com/Sean-Khorasani/Arremon> |
| Website | <https://sean-khorasani.github.io/Arremon/> (source in `website/`) |
| Contact | GitHub issues/discussions (see [`SUPPORT.md`](../SUPPORT.md)); private security reports via [`SECURITY.md`](../SECURITY.md) |

Arremon is a compact, event-driven web server and reverse proxy. It is built
as a small single binary with no application runtime dependency, plus optional
modules loaded at runtime.

## Core capabilities

- **Protocols:** HTTP/1.1, HTTP/2 (h2/h2c, RFC 9218 priorities), HTTP/3 over
  QUIC v1, WebSocket (HTTP/1.1 and RFC 8441), SSE, WebTransport draft-17.
- **Static delivery:** bounded in-memory cache, `sendfile()` and HTTP/2/3 file
  streaming, byte ranges, conditional requests, precompressed `.br`/`.zst`/`.gz`
  sidecars, RFC 9842 dictionary transport.
- **Compression:** built-in gzip/DEFLATE; optional dynamic Brotli/Zstandard
  via modules.
- **Application offload:** HTTP/HTTPS reverse proxy, `h2c` upstreams, FastCGI,
  module-provided SCGI/uWSGI/AJP, WebSocket tunnels, SSE passthrough, route
  mirroring.
- **API gateway:** API keys, per-IP/API-key/client rate limits, HMAC-SHA256
  request signing with replay protection, request/response header and body
  transforms.
- **TLS and PKI:** vendored mbedTLS or system OpenSSL backends, SNI, ALPN,
  mTLS/CRL, OCSP stapling, ML-KEM and ML-DSA, ECH, certificate compression,
  ACME HTTP-01, and PKCS#11 external TLS keys on OpenSSL builds.
- **Operations:** multi-site virtual hosting, mode-0600 Unix control socket,
  pause/drain/resume, live log-level changes, atomic config/certificate/module
  reloads, systemd notifications, graceful shutdown, privilege drop/chroot.
- **Extensibility:** native C modules using the public ABI in
  `include/arremon/`, signed/hashed manifests, optional sandboxed WebAssembly
  filters (MVP interpreter, WASI 0.3 component backend, Proxy-Wasm), external
  authorization sidecars.
- **Reliability:** bounded request parsing, fail-closed configuration
  validation, request-smuggling defenses, resource limits.

## Release highlights

- **Rename:** the project, binary, default configuration (`arremon.conf`),
  install paths, packages, modules and examples now use the Arremon name
  instead of Minnow. See [`docs/MIGRATION-MINNOW.md`](../docs/MIGRATION-MINNOW.md)
  for the rename map.
- **`llm_guard` module:** native C module (`modules/llm_guard/module.c`) for
  LLM/MCP API guardrails. It targets selected OWASP LLM01 (Prompt Injection)
  and LLM02 (Sensitive Information Disclosure) risks with a built-in preset of
  8 LLM01 rules and 11 LLM02 rules, JSON-aware request/response inspection,
  enforce and observe modes, JSON-preserving response redaction, MCP method and
  tool policy, `Mcp-Method`/`Mcp-Name` header/body validation, JSONL audit
  events and Prometheus counters. It depends only on libc/regex.
- **LLM/MCP guardrail example:** `examples/llm-guard/` provides enforce,
  observe and direct listeners in front of a deterministic mock
  OpenAI-compatible chat API and MCP Streamable HTTP endpoint, with an
  18-case matrix (54 expectation checks), browser dashboard, manual
  playgrounds and an automated `probe.sh`. It does not call a real model or
  execute real shell commands.
- **Release artifacts:** self-contained example bundles, stripped Linux x86_64
  binary variants, full and minimal `.deb`/`.rpm` packages, `SHA256SUMS`, and
  a combined CycloneDX SBOM with its `.sha256` sidecar.

## Additional capabilities

The project also includes WAF integration (`waf` module, `modsecurity` and
`coraza` bridges), PKCS#11/HSM and ACME support, ML-DSA signing workflows, and
additional example bundles. See [`CHANGELOG.md`](../CHANGELOG.md) and
[`docs/MODULES.md`](../docs/MODULES.md).

## Examples and releases

There are 22 runnable examples under `examples/`, each with its own README and
start/stop scripts (see [`examples/README.md`](../examples/README.md)).

Self-contained example bundles include: `static-site`, `core-only`,
`modular-static`, `embedded-waf`, `llm-guard`, `third-party-waf`,
`pkcs11-hsm`, `tls-pq-demo`, `dict-delta-demo`, `zero-downtime-reload`,
`web-app`, `api-gateway` and `reverse-proxy`.

Binary variants include static mbedTLS, dynamic OpenSSL 3.x, and dynamic
OpenSSL 4.x with and without zlib. The release build also produces full and
minimal Debian and RPM packages when packaging tools are available, plus
`SHA256SUMS` covering archives and packages, and a combined CycloneDX SBOM
with its checksum sidecar. `make release` writes artifacts to the git-ignored
`release/` directory; published downloads and checksums are on the GitHub
Releases page. Release verification is documented in
[`docs/TESTING.md`](../docs/TESTING.md#release-verification).

## Testing and benchmarks

- Test suites, probes, fuzzing, sanitizers and QA runner:
  [`docs/TESTING.md`](../docs/TESTING.md).
- Benchmark methodology, workload matrix, measured results and limitations:
  [`docs/BENCHMARKS.md`](../docs/BENCHMARKS.md). Do not quote isolated numbers
  without the methodology and caveats.

## Honest limitations

- **Platform:** Linux is the primary platform; the event loop and static
  delivery rely on Linux facilities such as epoll and `sendfile`.
- **TLS backend matrix:** mbedTLS builds do not provide ML-DSA, OCSP stapling,
  QUIC/HTTP/3, ECH or server certificate compression. ML-DSA requires OpenSSL
  3.5+; ECH and certificate compression require OpenSSL 4.x; QUIC/HTTP/3
  requires an OpenSSL build with QUIC support.
- **`llm_guard` scope:** rule-based heuristic detection, not an ML classifier
  or guarantee. It covers selected LLM01/LLM02 risks, not the full OWASP Top
  10 for LLM Applications. MCP policy is not an OAuth/authorization server.
  Streaming inspection is best-effort per chunk; buffered responses get full
  inspection. PII/secret patterns are illustrative and need tuning. See
  [`examples/llm-guard/README.md`](../examples/llm-guard/README.md) and
  [`docs/MODULES.md`](../docs/MODULES.md).
- **Modules:** native modules run with worker privileges and are trusted
  code; use signed manifests/restricted directories or WebAssembly/sidecars
  for untrusted logic. WASM streaming/long-lived responses are not buffered
  for full-body inspection.
- **External keys/HSM:** SoftHSM used in examples is a PKCS#11 crypto
  simulator (software), not hardware. For hardware key custody, Arremon's
  OpenSSL PKCS#11 path targets market HSMs exposing a PKCS#11 shared library,
  such as Thales/SafeNet Luna, Bull/Eviden and Utimaco. External-key QUIC
  handshakes are synchronous, and kTLS is not used for memory-BIO offloaded
  handshakes.
- **Hardening/audit:** the repository documents its tests and security model
  but does not claim a third-party security audit or commercial support.

## Links

- Source and issues: <https://github.com/Sean-Khorasani/Arremon>
- Configuration reference: [`docs/CONFIG.md`](../docs/CONFIG.md)
- Operations and reloads: [`docs/OPERATIONS.md`](../docs/OPERATIONS.md)
- Architecture: [`docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md)
- Module catalog and ABI: [`docs/MODULES.md`](../docs/MODULES.md),
  [`docs/ABI.md`](../docs/ABI.md), [`sdk/README.md`](../sdk/README.md)
- WebAssembly host: [`docs/WASM.md`](../docs/WASM.md)
- ACME and PKI: [`docs/ACME.md`](../docs/ACME.md)
- Containers: [`docs/DOCKER.md`](../docs/DOCKER.md)
