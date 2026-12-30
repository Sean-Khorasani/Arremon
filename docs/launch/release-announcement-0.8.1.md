# Arremon 0.8.1 Released: New Name, LLM/MCP Guardrails, and Example Bundles

*2026-12-30*

Arremon 0.8.1 is available now. This release renames the project from Minnow
to Arremon and adds `llm_guard`, a native C module and runnable example for
adding rule-based guardrails in front of OpenAI-compatible chat APIs and MCP
Streamable HTTP endpoints.

Arremon is a compact, event-driven web server and reverse proxy written in
C11 for Linux. It runs as a small single binary with optional runtime modules
and combines static file delivery with HTTP/1.1, HTTP/2, HTTP/3 over QUIC,
TLS 1.2/1.3 (vendored mbedTLS or system OpenSSL), FastCGI, WebSocket/SSE,
reverse proxying, API gateway features, runtime control, staged zero-downtime
reloads, native C modules and optional sandboxed WebAssembly filters.

## Why the rename?

"Arremon" replaces "Minnow" across the binary and default configuration
(`arremon` / `arremon.conf`), install paths, packages, module libraries and
examples. The repository is now at
<https://github.com/Sean-Khorasani/Arremon>.

If you are upgrading from Minnow, rename your configuration file, update
systemd `ExecStart`/config paths, module directories and scripts that refer
to `minnow`. Some internal `MF_` C identifiers and the default admin socket
`/tmp/mfws-admin-<uid>.sock` remain for compatibility; review your
`admin_listen` setting. The full rename map and notes on rebuilding native
modules and updating metric prefixes are in
[`docs/MIGRATION-MINNOW.md`](../MIGRATION-MINNOW.md).

## New in 0.8.1

### `llm_guard` module

`llm_guard` (`modules/llm_guard/module.c`) is an in-process reverse-proxy
guardrail with no dependency beyond libc/regex. It targets selected risks from
two OWASP Top 10 for LLM Applications categories:

- **LLM01: Prompt Injection** — 8 built-in rules covering instruction
  override, role hijack/jailbreak personas, system-prompt extraction, prompt
  delimiters/role spoofing, safety-filter bypass, data-exfiltration/tool-abuse
  instructions, hidden/bidirectional Unicode controls and base64-obfuscated
  injection.
- **LLM02: Sensitive Information Disclosure** — 11 built-in rules covering PEM
  private keys, `sk-` API keys, AWS access key IDs, GitHub/GitLab/Slack
  tokens, Google API keys, JWTs, credential assignments, email addresses,
  US SSN-like identifiers, payment-card-like numbers and credentials embedded
  in URLs/connection strings.
- **MCP policy** — method and tool deny/allow rules plus validation of
  `Mcp-Method`/`Mcp-Name` headers against the JSON-RPC body (including MCP
  base64 header values).

The module supports **enforce** mode (block unsafe requests before the backend
is called; redact or block responses) and **observe** mode (audit only,
traffic unchanged). Request inspection decodes JSON string values and scans a
normalized view that strips invisible Unicode; response redaction masks LLM02
spans or replaces blocking LLM01 strings while keeping JSON valid. Findings
emit `X-LLM-Guard-*` evidence headers, JSONL audit events without matched
text/secrets, and Prometheus counters.

### Deterministic LLM/MCP guardrail lab

The new example at [`examples/llm-guard/`](../../examples/llm-guard/README.md)
runs enforce (`:8100`), observe (`:8101`) and direct (`:8102`) Arremon
listeners in front of a Python-stdlib mock OpenAI-compatible backend and MCP
endpoint (`:9220`). It includes:

- an 18-case matrix (54 expectation checks) covering benign traffic, LLM01,
  LLM02 and MCP policy;
- a browser dashboard and manual chat/MCP playgrounds;
- JSONL audit logs, Prometheus metrics and backend call counters proving
  blocked requests never reach the mock backend;
- an automated end-to-end probe (`sh examples/llm-guard/scripts/probe.sh`).

Everything in the lab is synthetic and deterministic. It never calls a real
model and never executes real shell commands.

```sh
make
make modules
sh examples/llm-guard/scripts/start.sh
# open http://localhost:8100/
sh examples/llm-guard/scripts/probe.sh
```

### Release bundles and packages

The 0.8.1 GitHub release carries 24 assets:

- **4 stripped Linux x86_64 binary variants:** static mbedTLS 3.6.5, dynamic
  OpenSSL 3.0.13, dynamic OpenSSL 4.1.1, and dynamic OpenSSL 4.1.1 with zlib;
- **13 self-contained example bundles:** `static-site`, `core-only`,
  `modular-static`, `embedded-waf`, `llm-guard`, `third-party-waf`,
  `pkcs11-hsm`, `tls-pq-demo`, `dict-delta-demo`, `zero-downtime-reload`,
  `web-app`, `api-gateway` and `reverse-proxy`;
- **full and minimal `.deb`/`.rpm` packages** (when packaging tools are
  available);
- **`SHA256SUMS`** covering archives and packages;
- **`arremon-0.8.1-SBOM.json` + `.sha256`** — combined CycloneDX SBOM for the
  release assets and its SHA-256 sidecar.

Each bundle ships a bundled `arremon` binary, preconfigured `arremon.conf` and
start/stop scripts. `make release` writes them to the git-ignored `release/`
directory; verify `SHA256SUMS` after downloading.

## Core capabilities recap

- Protocols: HTTP/1.1, HTTP/2 (h2/h2c), HTTP/3 over QUIC v1, WebSocket
  (HTTP/1.1 and RFC 8441), SSE, WebTransport draft-17.
- Static delivery: bounded in-memory cache, `sendfile()` and HTTP/2/3 file
  streaming, ranges, conditional requests, precompressed sidecars, RFC 9842
  dictionary transport.
- Application offload: HTTP/HTTPS reverse proxy, `h2c` upstreams, FastCGI,
  module SCGI/uWSGI/AJP, WebSocket tunnels, SSE passthrough, route mirroring.
- API gateway: API keys, per-IP/API-key/client rate limits, HMAC-SHA256
  request signing with replay protection, header/body transforms.
- TLS/PKI: mbedTLS or OpenSSL, SNI/ALPN, mTLS/CRL, OCSP stapling, ML-KEM and
  ML-DSA, ECH, certificate compression, ACME HTTP-01, PKCS#11 external keys on
  OpenSSL builds.
- Operations: control socket, pause/drain/resume, live log levels, atomic
  config/certificate/module reloads, systemd notifications, grace
  shutdown, privilege drop/chroot.
- Extensibility: native C modules with signed manifests, WebAssembly filters
  (MVP interpreter, WASI 0.3 component backend, Proxy-Wasm), external authz
  sidecars.

## Honest limitations

- `llm_guard` is a deterministic heuristic rule engine, not an ML classifier,
  not a complete OWASP LLM Top 10 implementation, not an MCP OAuth/
  authorization server, and not a multi-provider AI gateway router. It works
  best as one layer alongside model safety, least-privilege tools,
  authorization, output validation and tuned rules.
- Buffered, non-streaming JSON responses receive full JSON-aware inspection.
  Streaming responses use best-effort per-chunk regex scanning (same-length
  `*` masking or abort), without cross-chunk buffering, JSON rewriting,
  hidden-Unicode or base64 checks.
- mbedTLS builds do not provide HTTP/3/QUIC, ML-DSA, OCSP stapling, ECH or
  server certificate compression. ML-DSA requires OpenSSL 3.5+; ECH and
  certificate compression require OpenSSL 4.x.
- Examples that mention SoftHSM use it as a PKCS#11 crypto simulator
  (software), not hardware. Arremon's OpenSSL PKCS#11 path targets market HSMs
  exposing a PKCS#11 shared library, such as Thales/SafeNet Luna, Bull/Eviden
  and Utimaco.
- The repository claims no third-party security audit, commercial support,
  awards or user metrics. See [`docs/TESTING.md`](../TESTING.md) and
  [`docs/BENCHMARKS.md`](../BENCHMARKS.md) for methodology and caveats.

## Get involved

- Repository: <https://github.com/Sean-Khorasani/Arremon>
- Release notes: [`press/release-notes-0.8.1.md`](../../press/release-notes-0.8.1.md)
- llm_guard example: [`examples/llm-guard/README.md`](../../examples/llm-guard/README.md)
- Documentation: [`README.md`](../../README.md#documentation),
  [`docs/CONFIG.md`](../CONFIG.md), [`docs/OPERATIONS.md`](../OPERATIONS.md),
  [`docs/MODULES.md`](../MODULES.md), [`docs/DOCKER.md`](../DOCKER.md)
- Website: <https://sean-khorasani.github.io/Arremon/> (source in `website/`)

Try it, open issues with reproducible details, and share feedback on the
module ABI, docs and default guardrail rules.
