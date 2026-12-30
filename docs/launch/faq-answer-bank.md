# Arremon FAQ and Answer Bank

Factual answers for launch threads, issues and press questions. Verify
version/backend details before answering a specific report; link docs instead
of pasting long explanations. Do not invent benchmarks, users, awards, audits
or testimonials.

## General

**What is Arremon?**
A compact, event-driven web server and reverse proxy written in C11 for Linux.
It runs as a small single binary with optional runtime modules and covers
static delivery, HTTP/1.1, HTTP/2, HTTP/3 over QUIC, TLS, FastCGI,
WebSocket/SSE, reverse proxying, API gateway features, native C modules,
sandboxed WebAssembly filters and zero-downtime reloads.

**Why the name change from Minnow?**
The project was renamed to Arremon in the 0.8.1 release cycle. The binary,
default config (`arremon.conf`), install paths, packages, module libraries and
examples use the new name. Some internal `MF_` C prefixes and the default
admin socket `/tmp/mfws-admin-<uid>.sock` remain.

**What license?**
Apache License 2.0 (`LICENSE`). Vendored mbedTLS 3.6.5 is also Apache-2.0.

**Is it production-ready?**
It is an early-stage open-source project (0.8.1). The repo has integration,
protocol, module, example, fuzz/sanitizer and QA tooling (`docs/TESTING.md`),
but the repository does not claim a third-party security audit or commercial
support. Evaluate it against your own risk model and deploy with normal
testing/rollback practices.

**What platforms are supported?**
Linux is the primary platform (epoll, nonblocking sockets, `sendfile`).
Windows/macOS are not supported targets in the docs.

**How does Arremon compare to nginx/Caddy/Envoy?**
Arremon is a compact C11 single binary with its own protocol stack, runtime
control socket, native module ABI, optional WASM filters and built-in
`llm_guard`/WAF modules. nginx, Caddy and Envoy are mature projects with much
larger ecosystems and operational track records. Choose based on requirements;
Arremon does not claim to replace them everywhere. Honest tradeoff notes live
in `docs/comparisons/` when published.

## Performance and benchmarks

**How fast is it? Are there benchmarks?**
The repository has [`docs/BENCHMARKS.md`](../BENCHMARKS.md) with the machine,
workload matrix, tools and limitations (loopback, closed-loop generators,
virtualized host, etc.). Treat those as project measurements, not independent
validation, and benchmark your own workload. Do not quote isolated numbers
without the methodology and caveats.

**Is it faster than nginx/Caddy?**
There is no claim here that Arremon is "the fastest" or universally faster.
Performance depends on workload, TLS backend, configuration and hardware. The
benchmark document describes measured scenarios and limitations.

## Protocols and TLS

**Which protocols does it support?**
HTTP/1.1, HTTP/2 (h2/h2c, RFC 9218 priorities), HTTP/3 over QUIC v1,
WebSocket (HTTP/1.1 and RFC 8441), SSE and WebTransport draft-17. HTTP/3
serves static, proxy/FastCGI and RFC 9220 WebSocket extended CONNECT routes;
plain WebSocket upgrade over HTTP/3 returns 501.

**mbedTLS vs OpenSSL — what differs?**

| Backend | ML-KEM | ML-DSA | OCSP stapling | mTLS/CRL | QUIC/HTTP/3 | ECH | kTLS |
|---|---|---|---|---|---|---|---|
| Vendored mbedTLS 3.6.5 | Yes | No | No | Yes | No | No | No |
| System OpenSSL 3.x | No | No | Yes | Yes | No | No | Kernel-dependent |
| OpenSSL 3.5+ / 4.x | Yes | Yes | Yes | Yes | Yes | OpenSSL 4+ | Kernel-dependent |

ECH and certificate compression require OpenSSL 4.x; ML-DSA requires OpenSSL
3.5+. See `README.md` for the full matrix.

**Does HTTP/3 need OpenSSL?**
Yes. HTTP/3/QUIC requires an OpenSSL build with QUIC support; the mbedTLS
backend does not provide it. See `docs/CONFIG.md`, `docs/OPERATIONS.md` and
the TLS backend matrix in `README.md`.

**How do zero-downtime reloads work?**
Reloads are staged and applied at safe points; live connections are re-pointed
at the new site table. Configuration, TLS certificate/key/CRL/OCSP material
and module generations can update live. Process-wide settings such as listener
layout, worker count, cache/timing limits and TLS policy require a restart.
See [`docs/OPERATIONS.md`](../OPERATIONS.md).

**What about PKCS#11/HSM?**
OpenSSL builds support external TLS private keys through the generic
PKCS#11 crypto-provider interface (`tls_key pkcs11:...`), with handshake
offload for slow HSM signatures. SoftHSM is a PKCS#11 crypto simulator
(software), not an HSM, and is used in examples for local development/tests.
For production key custody, use market HSMs exposing a PKCS#11 shared library,
such as Thales/SafeNet Luna, Bull/Eviden, Utimaco, etc. External-key QUIC
handshakes are synchronous, and kTLS is not used for memory-BIO offloaded
handshakes.

**Is ACME supported?**
Yes: ACME HTTP-01 challenge serving, certificate-change reload,
`acme_renew_hook`, and a built-in ACME client on OpenSSL builds; there is also
an ACME module. See [`docs/ACME.md`](../ACME.md).

## Modules and WASM

**What is the module model?**
Optional modules are shared libraries loaded from `module_dir` and configured
with `module <name> { ... }` blocks. Native modules use the public C ABI in
`include/arremon/`; signed/hashed manifests are verified before loading in
workers, and config/module reloads use an all-worker staged transaction.
Native modules run with worker privileges and are trusted code.

**What are WebAssembly filters?**
An optional `wasm` module provides a dependency-free MVP interpreter, a WASI
0.3 Component Model backend (`arremon:filter@1.0.0`, via optional wasmtime
helper) and a Proxy-Wasm compatibility layer, with capability allowlists and
resource limits. Untrusted logic is better placed in WASM or an authz sidecar
than in a native module. See [`docs/WASM.md`](../WASM.md) and
[`sdk/README.md`](../../sdk/README.md).

**Can modules inspect streaming responses?**
Modules have streaming filter phases; `llm_guard` uses best-effort per-chunk
inspection for streaming responses (regex only, same-length `*` masking or
stream abort). Bodies above buffering/streaming thresholds or long-lived
streams are not buffered for full-body inspection.

## `llm_guard` and the example

**What does `llm_guard` cover?**
Selected OWASP LLM01 (Prompt Injection) and LLM02 (Sensitive Information
Disclosure) risks via built-in rules: 8 LLM01 rules and 11 LLM02 rules, plus
MCP method/tool policy and `Mcp-Method`/`Mcp-Name` header/body validation. It
has enforce and observe modes, JSON-aware scanning/redaction, `X-LLM-Guard-*`
headers, JSONL audit events (no matched text/secrets) and Prometheus counters.
It is implemented in C with only libc/regex dependencies.

**Is it a complete OWASP LLM Top 10 solution?**
No. It partially covers LLM01 and LLM02 only. Other risks (insecure output
handling, excessive agency, supply chain, data/model poisoning, vector-store
weaknesses, unbounded consumption, etc.) need other controls.

**Is it an ML classifier or a guarantee?**
No. It is a deterministic heuristic rule engine (POSIX ERE regexes,
normalization, hidden-Unicode checks, base64 decoding). Novel phrasing,
multi-language attacks, multi-turn grooming, custom encodings, media payloads
and determined adversaries can evade it. Use it as one layer alongside model
safety, least-privilege tools, authorization, output validation and human
review; tune rules in observe mode first.

**Is it an AI gateway router or an MCP authorization server?**
No. The example fronts one OpenAI-compatible backend and one MCP endpoint.
Multi-provider routing, fallbacks, semantic caching and model-key brokering
are out of scope (Arremon's proxy pools/lb/cache/gateway features can be
combined separately). MCP policy is method/tool/header validation, not OAuth
resource-server/token verification or full session authorization; add
Arremon auth modules or an external authz sidecar for identity-aware policy.
It targets MCP paths (`/mcp`) and reads the buffered JSON body.

**How does response redaction work? Does JSON stay valid?**
For buffered, non-streaming JSON, the module decodes and scans string values.
Blocking LLM02 matches are masked span-by-span (default `[REDACTED]`) so
context and unrelated fields survive; blocking LLM01 matches replace the whole
offending JSON string. Modified JSON is re-encoded and valid; Arremon updates
`Content-Length` and removes `Content-Encoding`/`ETag`/`Content-MD5`. If a
blocking finding cannot be redacted, enforcement fails closed with a block.

**What are the limits?**
`max_scan` defaults to 1 MiB (range 1024–8388608 bytes); larger bodies are
scanned only up to the prefix cap. JSON object keys are not scanned. Compressed
or binary payloads are not decompressed by the module. Base64 decoding only
handles contiguous runs of at least 16 chars and printable results up to
8 KiB. PII rules (email, SSN-like, card-like) are illustrative and need
localization/tuning. Streaming responses get per-chunk best-effort scanning
with no cross-chunk buffering, JSON rewriting, hidden-Unicode or base64
checks; don't rely on streaming redaction for strict DLP.

**Does the example call a real model or run shell commands?**
No. The mock backend is Python stdlib and deterministic; prompts, keys and PII
are synthetic. One denied-tool case simulates a `shell_exec` tool but never
executes a command. The lab is local and has no auth by default; do not expose
its `/lab/*`, `/v1/*` or `/mcp` mock endpoints publicly.

**How do I try the example?**
`make && make modules`, then `sh examples/llm-guard/scripts/start.sh`, open
<http://localhost:8100/> (enforce), `:8101` (observe) or `:8102` (direct), and
run `sh examples/llm-guard/scripts/probe.sh`. See
[`examples/llm-guard/README.md`](../../examples/llm-guard/README.md).

## Releases and packaging

**What is in the 0.8.1 release?**
24 assets: 4 stripped Linux x86_64 binary variants (static mbedTLS 3.6.5,
dynamic OpenSSL 3.0.13, dynamic OpenSSL 4.1.1, dynamic OpenSSL 4.1.1 with
zlib), 13 self-contained example bundle zips, full and minimal `.deb`/`.rpm`
packages, `SHA256SUMS`, and the combined CycloneDX SBOM
(`arremon-0.8.1-SBOM.json`) with its `.sha256` sidecar. `make release` builds
them into the git-ignored `release/` directory.

**Which example bundles are included?**
`static-site`, `core-only`, `modular-static`, `embedded-waf`, `llm-guard`,
`third-party-waf`, `pkcs11-hsm`, `tls-pq-demo`, `dict-delta-demo`,
`zero-downtime-reload`, `web-app`, `api-gateway` and `reverse-proxy`.

**How do I verify downloads?**
Check `SHA256SUMS` from the release and compare with `sha256sum -c`, and do
the same for `arremon-0.8.1-SBOM.json.sha256`. Use `unzip -t` for archive
integrity. Do not trust checksums from unofficial mirrors.

**Where are the Docker docs?**
See [`docs/DOCKER.md`](../DOCKER.md) (location for container guidance). The
repo includes `Dockerfile` and `Dockerfile.full`.

**Does the release fix/validate everything?**
`docs/TESTING.md` and `docs/TESTING.md#release-verification` describe what is
tested: integration/protocol/module probes, example labs, package contents,
archive integrity and checksums. Unavailable optional dependencies report
skips. There is no claim that every environment/workload is covered.

**Where do I report bugs or security issues?**
Bugs: <https://github.com/Sean-Khorasani/Arremon/issues> with version, TLS
backend, config snippet, repro steps and logs (remove secrets). Security:
follow [`SECURITY.md`](../../SECURITY.md) — do not open a public issue for
suspected vulnerabilities; use GitHub private vulnerability reporting at
<https://github.com/Sean-Khorasani/Arremon/security/advisories/new> (or the
alternate channel in `SECURITY.md` if updated). Do not publish exploit details
or sensitive data publicly.
