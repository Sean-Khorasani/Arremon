---
title: "Guardrails for LLM and MCP traffic inside the proxy"
date: 2026-12-21
summary: The llm_guard module adds heuristic prompt-injection checks, JSON-aware secret redaction, and MCP tool policy at the reverse-proxy boundary.
tags: [llm, mcp, security, modules]
---

Most LLM and MCP deployments already terminate TLS and authenticate at a reverse proxy. Arremon's optional `llm_guard` module adds a policy layer at the same point: it inspects buffered JSON requests and responses in process, blocks or redacts them, and records decisions without copying matched secrets into logs. It is a heuristic rule engine, not a classifier, and the docs are explicit about that boundary.

## What it inspects

The module targets selected parts of OWASP LLM01 (Prompt Injection) and LLM02 (Sensitive Information Disclosure), plus MCP-specific policy:

- **LLM01 presets** cover instruction override, role hijack/jailbreak phrases, system-prompt extraction, prompt delimiter/role spoofing, safety-filter bypass, exfiltration/tool-abuse instructions, hidden/bidi Unicode controls, and base64-obfuscated payloads that decode to printable injection text.
- **LLM02 presets** cover PEM private-key blocks, API keys and cloud tokens, JWTs, credential assignments, URL/connection-string credentials, and common PII patterns such as email addresses, SSN-like IDs, and payment-card-like numbers.
- **MCP policy** applies to `/mcp` paths: method deny lists, tool deny lists, optional tool allowlists, and header/body consistency checks.

For JSON bodies, the module decodes JSON string values (including escapes), skips object keys, and scans both the decoded text and a normalized view with whitespace collapsed and invisible Unicode removed. Non-JSON bodies are scanned as raw text. Base64 runs of 16+ characters are decoded (up to 8 KiB of printable text) and checked against LLM01 rules. Scanning is capped by `max_scan` (default 1 MiB, range 1024–8388608 bytes).

## Configuration

A representative block:

```nginx
module llm_guard {
    mode enforce
    request_action block
    response_action redact
    preset on
    protect_path /v1/
    protect_path /mcp
    allow_path /health
    max_scan 1048576
    redact_mask "[REDACTED]"
    mcp_validate_headers on
    mcp_deny_method sampling/createMessage
    mcp_deny_tool shell_exec
    # mcp_allow_tool search_docs
    rule LLM02-X1 llm02 high request block \
         "(confidential board memo)" "Custom confidential-business rule"
}
```

`mode enforce` blocks unsafe requests with a JSON error envelope and `X-LLM-Guard-*` headers before the backend is called. For buffered responses, `response_action redact` replaces a JSON string containing a blocking LLM01 match as a whole with the mask; LLM02 matches are masked span by span so surrounding context survives. Re-encoded JSON remains valid, `Content-Length` is updated, and `Content-Encoding`/`ETag`/`Content-MD5` are removed. If redaction cannot be applied for a blocking finding, enforcement fails closed with a block. `response_action block` replaces the response instead.

`mode observe` never blocks or modifies traffic; it adds evidence headers, writes audit events, and increments finding counters so rules can be tuned before enforcement. `protect_path` limits inspection to matching prefixes; `allow_path` skips matching prefixes.

## MCP policy details

MCP rules produce distinct findings and JSON-RPC errors:

| Rule | Trigger | Enforce response |
|---|---|---|
| `MCP-001` | Denied JSON-RPC method | HTTP 403, JSON-RPC `-32001` |
| `MCP-002` | Denied `tools/call` name | HTTP 403, JSON-RPC `-32001` |
| `MCP-003` | Name not in non-empty `mcp_allow_tool` list | HTTP 403, JSON-RPC `-32001` |
| `MCP-004` | `Mcp-Method`/`Mcp-Name` header differs from body | HTTP 400, JSON-RPC `-32020` |

`Mcp-Name` values using the MCP base64 `=?base64?...?...=?` form are decoded before comparison. If a header is absent, only present headers are checked—so header presence itself should be enforced by a client or edge if required.

## Observability without data leakage

Each unique finding per phase emits one JSONL audit event through `audit_log`: `llm_guard_block`, `llm_guard_redact`, or `llm_guard_alert` for observe/alert-only findings. Details carry rule ID, category, severity, scope, action, path, and the static rule message, never matched text or secrets. Response headers include `X-LLM-Guard-Engine`, `X-LLM-Guard-Mode`, `X-LLM-Guard-Action`, and rule/category lists when findings exist. Prometheus counters are exported as `arremon_module_llm_guard_*`: requests, findings, blocked, redacted, LLM01, and LLM02. In observe mode, blocked and redacted stay zero while findings increment.

## Try the 18-case lab

[`examples/llm-guard/`](../../examples/llm-guard/README.md) runs three listeners against a deterministic mock OpenAI-compatible chat API and MCP Streamable HTTP endpoint: enforce on `:8100`, observe on `:8101`, and an unguarded direct baseline on `:8102`. The 18-case matrix covers benign prompts, injection variants, indirect MCP injection, secret-bearing requests, redaction, denied tools/methods, and header mismatch. The probe checks that enforce-blocked requests never reach the mock backend, observe bodies stay byte-identical to direct, audit logs contain no synthetic secrets, and counters move as expected. Run it with `sh examples/llm-guard/scripts/start.sh`, then `sh examples/llm-guard/scripts/probe.sh`.

## Honest limitations

- Regex and normalization rules catch common patterns but not novel phrasing, multi-turn grooming, other languages, custom encodings, or image/audio payloads. Combine with model safety, least-privilege tools, authorization, output validation, and review.
- Coverage is partial LLM01/LLM02 plus MCP method/tool/header policy. It is not a full OWASP LLM Top 10 implementation, an OAuth resource server, or a multi-provider AI gateway.
- Streaming responses use the `STREAM` hook for best-effort per-chunk scanning and same-length `*` masking (or stream abort). Cross-chunk buffering, JSON-aware rewriting, hidden-Unicode checks, and base64 decoding are not applied to streamed chunks. Disable model streaming for strict DLP or add an egress DLP layer.
- Compressed or binary payloads are not decompressed. `max_scan` truncates larger bodies to the inspected prefix.
- PII/secret patterns need local tuning; expect false positives and false negatives.
- The module is native, trusted code. Use signed manifests where possible, put auth/rate-limit modules in front, and restrict `/metrics` and admin paths.

See [`docs/MODULES.md`](../MODULES.md) for directives and metrics, [`docs/CONFIG.md`](../CONFIG.md) for listeners and proxy routes, and [`examples/llm-guard/README.md`](../../examples/llm-guard/README.md) for the matrix and deployment notes.
