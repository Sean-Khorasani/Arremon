# Show HN Playbook

For Hacker News "Show HN" submission of Arremon 0.8.1. Only the owner should
submit, from the owner's own HN account. Read HN's current guidelines and Show
HN rules immediately before posting: <https://news.ycombinator.com/newsguidelines.html>
and <https://news.ycombinator.com/showhn.html>.

## Rules checklist

- [ ] Submit the actual project (repository or live website), not a blog post,
      landing-page-only teaser or third-party article.
- [ ] Be the author/maintainer and disclose that in the first comment.
- [ ] Be present for several hours after posting to answer questions.
- [ ] Never ask for upvotes/votes anywhere (HN, social, chat, friends,
      mailing lists). Do not coordinate voting or use alt accounts.
- [ ] Do not delete and repost too soon. If there is no traction, wait a
      meaningful period and only repost with a substantive update; check
      current HN rules.
- [ ] No link shorteners, tracking redirects, or misleading titles.
- [ ] Keep the title factual and under HN's 80-character title limit.
- [ ] Do not argue about rank/flags; answer technical criticism with facts.
- [ ] Do not fabricate benchmarks or claim "fastest"; point to
      [`docs/BENCHMARKS.md`](../BENCHMARKS.md) with its methodology and limits.

## Submission fields

**Title (recommended, 79 characters):**

```text
Show HN: Arremon – Compact C11 web server and reverse proxy with LLM guardrails
```

**Alternate titles:**

```text
Show HN: Arremon – Compact C11 web server and reverse proxy
Show HN: Arremon – C11 web server, reverse proxy, and LLM/MCP guardrails
```

**URL:** Prefer the live project URL once verified:

- Website: <https://sean-khorasani.github.io/Arremon/> (published from
  `website/`; only use once it loads and contains accurate info)
- Repository fallback: <https://github.com/Sean-Khorasani/Arremon>
- Do not point the URL at Reddit, Product Hunt, a press page, or a URL
  shortener.

**Text field:** Show HN posts can submit a URL with an empty text field; put
the explanation in the first comment. If HN's form requires text because of a
URL issue, use a short version of the first comment.

## First comment draft

Post immediately after submitting (as the author, from the same account):

> Hi HN, I'm `[OWNER: name]`, the author/maintainer of Arremon (formerly
> Minnow). Arremon is a compact, event-driven web server and reverse proxy
> written in C11 for Linux, built as a small single binary with optional
> runtime modules.
>
> It started from wanting a small server/proxy that combined static file
> delivery, HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS, FastCGI, WebSocket/SSE and API
> gateway features without an application runtime, while remaining extensible
> through a native C module ABI and optional WebAssembly filters.
>
> Version 0.8.1 is out today. The two main changes:
>
> 1. The project was renamed from Minnow to Arremon. The binary, default
>    config (`arremon.conf`), install paths, packages and examples all use the
>    new name.
> 2. I added `llm_guard`, a native module for reverse-proxying OpenAI-compatible
>    chat APIs and MCP Streamable HTTP endpoints. It targets selected OWASP
>    LLM01 (prompt injection) and LLM02 (sensitive data disclosure) risks with
>    a built-in regex preset, JSON-aware scanning and redaction, enforce/observe
>    modes, and MCP method/tool/header policy. There's a runnable local example
>    with enforce, observe and direct listeners, a deterministic mock backend
>    (no real model or shell execution), an 18-case matrix and an automated
>    probe:
>    <https://github.com/Sean-Khorasani/Arremon/tree/main/examples/llm-guard>
>
> To try the core server: `make` then `./arremon` (or use the 0.8.1 release
> bundles: 13 self-contained examples, 4 binary variants, packages and
> SHA256SUMS and SBOM, 24 release assets in total).
>
> Honest notes: `llm_guard` is a heuristic rule layer, not an ML classifier,
> not a complete OWASP LLM Top 10 solution and not an MCP authorization server.
> MCP policy is method/tool/header validation only. Streaming inspection is
> best-effort per chunk; buffered JSON gets full inspection. mbedTLS builds
> don't include HTTP/3/QUIC, ML-DSA, ECH or OCSP stapling — those depend on the
> OpenSSL backend/version. Tests and methodology are in `docs/TESTING.md` and
> `docs/BENCHMARKS.md`; I haven't quoted benchmark numbers here because context
> matters.
>
> I'd appreciate feedback on the architecture, module API, and especially
> whether the LLM/MCP guardrail defaults are useful or too noisy. I'll be here
> to answer questions.

## Conduct after posting

- Stay in the thread and refresh for at least a few hours; answer substantive
  questions first.
- Never post "please upvote", "we're on the front page", or ask anyone to
  vote/comment. Do not share vote counts or ask for rank help.
- If someone reports a bug or mistake, acknowledge it, verify, and link the
  fix or issue. If wrong, say so plainly.
- Do not post duplicate Show HN submissions the same day. If the first gets no
  response, wait several days/weeks and repost only with a meaningful update
  and after checking current HN rules.
- Do not create counter-accounts or ask colleagues to jump in. If co-maintainers
  reply, they should disclose their involvement.

## Answer bank

### "Is this production-ready?"

It's an early-stage open-source project (0.8.1). The repo has broad integration,
protocol and example tests (`make test`, `docs/TESTING.md`), but there is no
third-party security audit or commercial support claim. Evaluate it against
your threat model and deploy behind your normal testing/rollback process.

### "How is this different from nginx/Caddy/Envoy?"

Arremon is a small C11 single binary with its own built-in protocol stack,
runtime control socket, native module ABI and optional WASM filters. nginx,
Caddy and Envoy have much larger ecosystems and operational track records.
Arremon's differentiators are the compact codebase/binary, combined
server+proxy+gateway features and the in-process `llm_guard`/WAF module model.
Pick based on your requirements; I'm not claiming it replaces mature servers
everywhere.

### "Benchmarks?"

I'm not quoting numbers in this thread. The repo has
[`docs/BENCHMARKS.md`](https://github.com/Sean-Khorasani/Arremon/blob/main/docs/BENCHMARKS.md)
with the machine, workloads, tools and caveats (closed-loop load generators,
loopback, virtualized host, etc.). Treat them as project measurements, not
independent validation, and benchmark your own workload.

### "Is `llm_guard` a real security control or just regex?"

It's a deterministic rule engine and one layer of defense-in-depth. It catches
common prompt-injection phrasing, delimiter spoofing, hidden Unicode, some
base64-obfuscated payloads, common secret/PII patterns and MCP policy
violations. It won't stop novel phrasing, multi-turn grooming, other languages
or encodings, or determined adversaries. It's not an ML classifier, not a
complete OWASP LLM Top 10 implementation, and not an MCP OAuth/authorization
server. Start in observe mode, measure on your traffic, then tune and enforce.

### "Why C11? Why not Rust/Go?"

The goal was a small, dependency-light single binary with direct control over
the event loop, memory and protocol code. That's a tradeoff: more manual
memory-safety risk, so there are bounded parsers, sanitizers/fuzzing/QA scripts
in `test/` and `docs/TESTING.md`. Rust/Go are good choices for many projects;
this is a different point in the design space.

### "Does it support Windows/macOS?"

Linux is the primary platform — the event loop uses epoll and static delivery
uses `sendfile()`. Windows/macOS are not supported targets in the docs.

### "Why HTTP/3 needs OpenSSL?"

HTTP/3/QUIC requires an OpenSSL build with QUIC support. The vendored mbedTLS
backend doesn't provide QUIC/HTTP3, ML-DSA, OCSP stapling, ECH or cert
compression. OpenSSL 3.5+ is needed for ML-DSA; ECH and certificate compression
require OpenSSL 4.x. The README has the full backend matrix.

### "Is SoftHSM real hardware?"

No. SoftHSM is a PKCS#11 crypto simulator (software), not an HSM; examples use
it for local development and testing. For real key custody, Arremon's OpenSSL
PKCS#11 support is aimed at market HSMs exposing a PKCS#11 shared library,
such as Thales/SafeNet Luna, Bull/Eviden, Utimaco, etc.

### "How does zero-downtime reload work?"

Reloads are staged and applied at safe points; live connections are re-pointed
at the new config/site table without dropping active connections. Config,
TLS material (cert/key/CRL/OCSP) and module generations can reload live.
Process-wide settings such as listener layout, worker count, cache/timing
limits and TLS policy require a restart. Details in
[`docs/OPERATIONS.md`](https://github.com/Sean-Khorasani/Arremon/blob/main/docs/OPERATIONS.md).

### "What about the rename? Did APIs change?"

The binary is now `arremon`, the default config is `arremon.conf`, and install
paths/packages/modules use Arremon naming. If upgrading from Minnow, rename
your config file and update service units/scripts/module paths. Some internal
`MF_` C prefixes and the default admin socket `mfws-admin-<uid>.sock` remain;
check your configured `admin_listen`.

### "Can I use the llm_guard example with a real model?"

The example intentionally ships a deterministic mock backend so tests are
reproducible and never send data to a real model or execute commands. You can
point Arremon's proxy route at a real OpenAI-compatible backend and use the
module config as a starting point, but tune rules in observe mode first and
review the limitations in `examples/llm-guard/README.md`.

### "What is the license?"

Apache-2.0. Vendored mbedTLS 3.6.5 is also Apache-2.0 (see `LICENSE` and
`third-party/mbedTLS/LICENSE`).
