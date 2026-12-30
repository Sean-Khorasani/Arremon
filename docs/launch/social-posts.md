# Social Posts

Drafts for owner-owned social accounts. Replace `[OWNER: ...]` placeholders,
verify links load, and follow each platform's current rules. Do not buy
engagement, use fake accounts or bots, or ask people to upvote/boost in
exchange for anything. Include image assets from `press/assets/` only once the
files exist (for example `press/assets/social-preview.png` and a screenshot
under `press/assets/screenshots/`; see `docs/BRAND.md`).

## X / Twitter

### Single post

```text
Arremon 0.8.1 is out (formerly Minnow): a compact, event-driven C11 web server
and reverse proxy for Linux. HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS, FastCGI,
WebSocket/SSE, API gateway, native modules, zero-downtime reloads — plus a new
llm_guard module and local LLM/MCP guardrail example.

Apache-2.0: https://github.com/Sean-Khorasani/Arremon
```

### Thread

```text
1/ Arremon 0.8.1 is out. Arremon (formerly Minnow) is a compact, event-driven
C11 web server and reverse proxy for Linux, built as a small single binary
with optional runtime modules. Apache-2.0.
https://github.com/Sean-Khorasani/Arremon

2/ Core pieces: HTTP/1.1, HTTP/2, HTTP/3/QUIC (OpenSSL builds), TLS 1.2/1.3 via
mbedTLS or OpenSSL, FastCGI, WebSocket/SSE, static caching/compression, API
keys/rate limits/HMAC signing, and staged zero-downtime config/cert/module
reloads.

3/ New in 0.8.1: the rename from Minnow to Arremon, plus llm_guard — a native
module (libc/regex only) for guardrails in front of OpenAI-compatible chat APIs
and MCP endpoints. Selected OWASP LLM01/LLM02 patterns, JSON-preserving
redaction, enforce/observe modes, MCP method/tool/header policy, audit JSONL
and Prometheus metrics.

4/ There's a deterministic local lab: enforce/observe/direct listeners, mock
OpenAI + MCP backend (no real model calls or shell exec), 18-case matrix,
dashboard, audit logs and an automated probe.
https://github.com/Sean-Khorasani/Arremon/tree/main/examples/llm-guard

5/ Honest limits: llm_guard is a heuristic rule layer, not an ML classifier or
complete OWASP LLM Top 10 solution, and MCP policy is not authorization.
Streaming inspection is best-effort per chunk; buffered JSON gets full
inspection. mbedTLS builds omit HTTP/3/QUIC, ML-DSA, ECH and OCSP stapling.

6/ Release build: 13 self-contained example bundles, 4 binary variants,
packages, SHA256SUMS and combined SBOM — 24 assets total. Release notes:
https://github.com/Sean-Khorasani/Arremon/blob/main/press/release-notes-0.8.1.md
Feedback welcome on the module ABI, docs and guardrail defaults.
```

## Mastodon / Fediverse

```text
Arremon 0.8.1 is out (formerly Minnow): a compact, event-driven C11 web server
and reverse proxy for Linux. HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS
(mbedTLS/OpenSSL), FastCGI, WebSocket/SSE, API gateway, native C modules,
WebAssembly filters, zero-downtime reloads.

New: llm_guard, a native module + deterministic local lab for selected OWASP
LLM01/LLM02 risks and MCP policy in front of OpenAI-compatible chat and MCP
endpoints. It's a heuristic rule layer, not an ML classifier or complete
security suite.

Source (Apache-2.0): https://github.com/Sean-Khorasani/Arremon
Example: https://github.com/Sean-Khorasani/Arremon/tree/main/examples/llm-guard

#C #Linux #OpenSource #WebDev #LLMSecurity
```

## Bluesky

```text
Arremon 0.8.1 (formerly Minnow) — a compact C11 web server/reverse proxy for
Linux: HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS, FastCGI, WebSocket/SSE, API
gateway, native modules, zero-downtime reloads. New: llm_guard module + local
LLM/MCP guardrail lab (heuristic rule layer, not an ML classifier).
https://github.com/Sean-Khorasani/Arremon
```

## LinkedIn

```text
Arremon 0.8.1 is released. Arremon (formerly Minnow) is an open-source
(Apache-2.0) event-driven web server and reverse proxy written in C11 for
Linux.

What it does: HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS 1.2/1.3 via mbedTLS or
OpenSSL, FastCGI, WebSocket/SSE, static caching/compression, API gateway
features, native C modules, optional WebAssembly filters, a Unix control socket
with staged zero-downtime reloads, and systemd/packaging support.

New in 0.8.1:
- Rename from Minnow to Arremon (binary, config, install paths, packages).
- llm_guard: a native module and runnable local lab for guardrails in front of
  OpenAI-compatible chat APIs and MCP endpoints, targeting selected OWASP
  LLM01/LLM02 risks with JSON-aware scanning/redaction, enforce/observe modes,
  MCP method/tool/header policy, audit logs and Prometheus metrics. The lab is
  deterministic and uses synthetic data; it does not call real models or run
  shell commands.
- Release build with 13 self-contained example bundles and 24 assets total
  (4 binary variants, 13 bundles, packages, SHA256SUMS, combined SBOM).

Limits worth knowing: llm_guard is a heuristic rule layer, not an ML classifier
or complete OWASP LLM Top 10 solution; MCP policy is not an authorization
server. mbedTLS builds do not include HTTP/3/QUIC, ML-DSA, ECH or OCSP
stapling. No third-party security audit or commercial support is claimed.

Repository: https://github.com/Sean-Khorasani/Arremon
Release notes: https://github.com/Sean-Khorasani/Arremon/blob/main/press/release-notes-0.8.1.md
LLM/MCP lab: https://github.com/Sean-Khorasani/Arremon/tree/main/examples/llm-guard
```

## GitHub Discussions announcement (short)

```markdown
# Arremon 0.8.1 released (formerly Minnow)

Arremon 0.8.1 is out. This release renames the project from Minnow to Arremon
(binary, default config, install paths, packages and examples) and adds the
new `llm_guard` module and runnable LLM/MCP guardrail example.

Highlights:
- `llm_guard`: rule-based guardrail for OpenAI-compatible chat APIs and MCP
  endpoints, targeting selected OWASP LLM01/LLM02 risks, with enforce/observe
  modes, JSON-preserving redaction, MCP policy, audit JSONL and Prometheus
  metrics. Heuristic rule layer, not an ML classifier or complete OWASP LLM
  Top 10 suite.
- `examples/llm-guard/`: deterministic local lab with enforce/observe/direct
  listeners, mock backend, 18-case matrix, dashboard and automated probe.
- Release build: 13 self-contained example bundles, 4 binary variants,
  packages, SHA256SUMS and combined SBOM (24 assets total).

Links:
- Release notes: https://github.com/Sean-Khorasani/Arremon/blob/main/press/release-notes-0.8.1.md
- LLM/MCP example: https://github.com/Sean-Khorasani/Arremon/tree/main/examples/llm-guard
- Testing: https://github.com/Sean-Khorasani/Arremon/blob/main/docs/TESTING.md

Please use this thread for feedback and questions. For bugs, prefer opening an
issue with repro steps and version/backend details.
```
