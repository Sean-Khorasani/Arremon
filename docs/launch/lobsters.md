# Lobsters Playbook

Lobsters is a small, technical community with account/invitation and
self-promotion norms. Read the current guidelines and FAQ before submitting:
<https://lobste.rs/about>. Only the owner should submit, from the owner's own
account.

## Preflight checklist

- [ ] Confirm you have an account and meet any invitation or new-user
      requirements currently in force. Do not create duplicate/sockpuppet
      accounts.
- [ ] Read the current submission guidelines and self-promotion rules
      (including any limits on submitting your own project or repeated
      submissions).
- [ ] Search for an existing Arremon/Minnow submission to avoid duplicates.
- [ ] Choose only tags that currently exist on the site and fit the story
      (see below). Tag privileges/availability can vary by account.
- [ ] Disclose authorship in the first comment; stay to answer questions.
- [ ] Never ask for upvotes or coordinate voting; no vote rings or alt
      accounts.
- [ ] Do not submit the same story multiple times or post and delete to retry
      repeatedly.
- [ ] Check that the URL is the actual project/release, not a redirect or
      aggregator.

## Submission draft

**Title (recommended):**

```text
Arremon 0.8.1: compact C11 web server and reverse proxy with LLM/MCP guardrails
```

**Alternate titles:**

```text
Arremon (formerly Minnow): C11 web server and reverse proxy with LLM guardrails
Arremon 0.8.1 – C11 web server, reverse proxy, and LLM/MCP guardrail module
```

**URL:** <https://github.com/Sean-Khorasani/Arremon> (or the live website
<https://sean-khorasani.github.io/Arremon/> once verified; do not link a
third-party post).

**Tags:** Candidate tags to check against the site's current tag list:
`c`, `web`, `linux`, `security`, `ai`, `release`, `show`. Tag meanings and
availability change and some tags may require privileges; pick only the
relevant tags that actually exist (typically `c`, `web`, `linux`; add
`security`/`ai` only if the tag fits the story). Do not invent tags or overload
with every candidate.

**First comment draft:**

> I'm `[OWNER: name]`, the author/maintainer of Arremon (formerly Minnow).
> Arremon is a compact, event-driven web server and reverse proxy written in
> C11 for Linux, built as a small single binary with optional runtime modules.
>
> It covers HTTP/1.1, HTTP/2, HTTP/3 over QUIC (OpenSSL builds), TLS 1.2/1.3
> via mbedTLS or OpenSSL, FastCGI, WebSocket/SSE, static caching/compression,
> API gateway features, a Unix control socket, staged zero-downtime reloads
> and native module / WebAssembly filter extension points.
>
> Version 0.8.1 renames the project from Minnow to Arremon and adds
> `llm_guard`, a native C module with libc/regex-only dependencies. It sits in
> front of OpenAI-compatible chat APIs and MCP Streamable HTTP endpoints and
> applies rule-based checks for selected OWASP LLM01 (prompt injection) and
> LLM02 (sensitive data disclosure) patterns, JSON-preserving response
> redaction, enforce/observe modes, MCP method/tool/header policy, JSONL audit
> events and Prometheus counters. There's a deterministic local example
> (`examples/llm-guard/`) with enforce/observe/direct listeners, a mock backend,
> an 18-case matrix and an automated probe.
>
> Honest caveats: `llm_guard` is a heuristic rule layer — not an ML classifier,
> not a complete OWASP LLM Top 10 solution, and MCP policy is not an
> authorization/OAuth server. Streaming response inspection is best-effort per
> chunk; buffered JSON gets full inspection. mbedTLS builds don't include
> HTTP/3/QUIC, ML-DSA, OCSP stapling, ECH or cert compression (see the backend
> matrix in the README). Tests and benchmarks methodology are in
> `docs/TESTING.md` and `docs/BENCHMARKS.md`; no independent audit is claimed.
>
> Repo: https://github.com/Sean-Khorasani/Arremon
> Example: https://github.com/Sean-Khorasani/Arremon/tree/main/examples/llm-guard
>
> Feedback on the C design, module ABI or the guardrail defaults is welcome.
> I'll be around in the thread.

## After submitting

- Monitor the thread and answer questions about design, limits and tests.
- Do not ask anyone to upvote or comment, and do not mention ranking.
- If the submission is removed or flagged, read the stated reason and do not
  immediately resubmit. Ask a moderator only if the rule is unclear.
- Do not repost the same link later without a substantive reason and only
  after checking current guidelines.
