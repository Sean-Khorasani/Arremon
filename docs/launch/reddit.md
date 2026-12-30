# Reddit Playbook

Reddit is rule-sensitive and each subreddit enforces its own self-promotion
policy. **Re-check the subreddit's current rules, wiki, pinned posts and
account requirements immediately before posting.** Rules change; do not rely
on this table as current policy. Only the owner should post, from the owner's
own account.

## Universal rules

- **No vote manipulation.** Never ask for upvotes, never buy votes or
  accounts, never use alt accounts, never coordinate upvoting in chats or
  other communities. Do not ask friends to upvote.
- **Prefer value-first text posts.** Write a useful post with context,
  tradeoffs and a link inside; avoid link-only drops and marketing copy.
- **Disclose authorship.** Start with "I'm the author/maintainer of Arremon."
- **Check account requirements.** Many subreddits require minimum account age,
  karma, or prior participation, and some restrict promotional posts to
  specific days or weekly threads. Build genuine participation first; do not
  karma-farm.
- **One sub at a time, staggered.** Do not crosspost the same text to all
  subreddits on the same day. Tailor each post to the audience and space them
  2–4 days apart.
- **Respect removals and mods.** If a post is removed, do not repost it
  repeatedly. Ask mods politely once if you are unsure which rule applied.
- **Facts only.** No invented benchmarks, users, awards or testimonials.
  `llm_guard` is a heuristic rule layer for selected OWASP LLM01/LLM02 risks,
  not an ML classifier, complete OWASP suite or MCP auth server. If mentioning
  SoftHSM, write it in plain text (never bold) as a PKCS#11 crypto simulator
  and mention market HSMs exposing PKCS#11 shared libraries (SafeNet/Gemalto
  Luna, Bull/Eviden, Utimaco, etc.).

## Per-subreddit caution matrix

| Subreddit | Best angle | Rule / self-promotion caution (verify current rules) | Account requirements (verify) | Suggested format |
|---|---|---|---|---|
| r/selfhosted | Self-hosted reverse proxy + local llm_guard lab | Project posts often restricted; may require open-source, detailed writeup, no pure promotion, or use a weekly promo thread. Check sidebar/wiki and mod policy before posting. | May require account age/karma and prior community participation | Detailed text post with screenshots/architecture, link in body; consider weekly thread |
| r/linux | Linux/C11 systems project and packaging | Strict topicality and low tolerance for drive-by promotion; link posts need substance. Check rules; be ready to skip if self-promo is disallowed. | Check age/karma and subreddit-specific restrictions | Technical discussion post about design, packaging, systemd/reloads; link in body |
| r/C_Programming | Implementation details: event loop, module ABI, WASM interpreter, regex engine | Project/showcase posts may be allowed with code and technical detail; low-effort promo often removed. Check rules and any "show your project" requirements. | Check account requirements and whether text-only/self posts are required | Technical text post with code pointers, build/test commands and specific feedback questions |
| r/webdev | Reverse proxy/TLS/HTTP3/API gateway patterns | Often strict on self-promotion and link drops; promotion may be limited to weekly threads or disallowed. Verify before posting; skip rather than risk removal. | Often requires account age/karma and active participation | Discussion/technical post or allowed weekly thread; avoid direct ad copy |
| r/homelab | Homelab reverse proxy, TLS/ACME, local guardrail lab, release bundles | Promo rules vary; detailed project posts with setup/use cases usually fare better than link-only posts. Check rules/pinned threads first. | Check age/karma and account history | Text post with homelab use case, simple quickstart, honest resource/limits notes |
| r/opensource | Open-source C project, Apache-2.0, docs/tests, module SDK | Self-promotion policies vary; some require established participation or restrict launch posts. Disclose affiliation; no star-begging or vote asks. | Check account age/karma and subreddit rules | Text post focused on open-source design, docs/tests, contribution paths; ask for feedback |
| r/devops | Ops features: zero-downtime reloads, control socket, systemd, metrics, ACME/PKCS#11 | Often strict about promotional content and vendor-like posts. Check rules; technical discussion or allowed promoted-project threads only. | Check account requirements and prior participation | Technical ops-focused post (reloads, observability, packaging, honest limits) |

If any subreddit's current rules prohibit project promotion, do not post there
or ask mods for the correct channel (e.g., weekly thread, discussion thread).
The list above is a caution map, not permission or legal advice.

## Draft posts

All drafts are text posts. Replace `[OWNER: name]` before posting. Keep links
to the repository, release notes and llm_guard example. Do not add "please
upvote" or vote requests.

### r/selfhosted

**Title:** Arremon 0.8.1 – compact C11 web server/reverse proxy with HTTP/3, zero-downtime reloads, and a local LLM/MCP guardrail lab

**Body:**

> I'm the author/maintainer of Arremon (formerly Minnow), an open-source
> (Apache-2.0) event-driven web server and reverse proxy written in C11 for
> Linux. It runs as a small single binary with optional runtime modules, and
> supports HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS via mbedTLS or OpenSSL,
> FastCGI, WebSocket/SSE, API gateway features, static caching/compression and
> zero-downtime reloads.
>
> Version 0.8.1 is out:
> - The project was renamed from Minnow to Arremon (binary `arremon`, config
>   `arremon.conf`, packages/paths updated).
> - New `llm_guard` native module + runnable example for putting a guardrail
>   in front of OpenAI-compatible chat APIs and MCP endpoints. It targets
>   selected OWASP LLM01 (prompt injection) and LLM02 (sensitive data) patterns
>   with enforce/observe modes, JSON-preserving redaction, MCP method/tool/header
>   policy, audit logs and Prometheus metrics.
> - 13 self-contained example bundles are included in the release build
>   (24 assets total: 4 binary variants, 13 bundles, packages, checksums and
>   combined SBOM).
>
> The llm_guard example is a deterministic local lab: it uses a mock backend,
> synthetic prompts/keys/PII, an 18-case matrix and an automated probe; it never
> calls a real model or executes real shell commands. It's a rule-based
> heuristic layer, not an ML classifier or complete OWASP LLM Top 10 solution,
> and MCP policy is not OAuth/authorization.
>
> Repo: https://github.com/Sean-Khorasani/Arremon
> llm-guard example: https://github.com/Sean-Khorasani/Arremon/tree/main/examples/llm-guard
> Release notes: https://github.com/Sean-Khorasani/Arremon/blob/main/press/release-notes-0.8.1.md
>
> For self-hosters: what would make this more useful in your setup — packaging
> examples (Docker/Compose, systemd hardening), ACME/PKI workflows, or
> observability integration? I'm here to answer questions. (Please follow the
> subreddit rules on project posts; happy to move this to the weekly thread if
> that's preferred.)

### r/linux

**Title:** Arremon 0.8.1: a compact C11 web server/reverse proxy for Linux (renamed from Minnow, adds LLM/MCP guardrails)

**Body:**

> I maintain Arremon, a compact event-driven web server and reverse proxy
> written in C11 for Linux (epoll, nonblocking sockets, sendfile). It is a
> single binary with optional runtime modules and supports HTTP/1.1, HTTP/2,
> HTTP/3/QUIC (OpenSSL builds), TLS 1.2/1.3 with mbedTLS or OpenSSL, FastCGI,
> WebSocket/SSE, API gateway features, static caching, gzip/precompressed
> sidecars, a Unix control socket, systemd notifications and staged
> zero-downtime config/certificate/module reloads.
>
> 0.8.1 renames the project from Minnow to Arremon (binary, config,
> packages and paths) and adds a native `llm_guard` module plus a deterministic
> local LLM/MCP guardrail example covering selected OWASP LLM01/LLM02 patterns
> and MCP method/tool/header policy. The release build produces Debian/RPM
> packages when packaging tools are available, 4 stripped binary variants
> (mbedTLS/OpenSSL), 13 example bundles, SHA256SUMS and combined SBOM
> (24 assets total).
>
> Build/test instructions and the TLS backend matrix are in the README:
> https://github.com/Sean-Khorasani/Arremon
> Docs: https://github.com/Sean-Khorasani/Arremon/tree/main/docs
>
> Honest caveats: mbedTLS builds omit HTTP/3/QUIC, ML-DSA, OCSP stapling, ECH
> and cert compression; OpenSSL 3.5+ is needed for ML-DSA and OpenSSL 4.x for
> ECH/cert compression. `llm_guard` is a heuristic regex/rule layer, not an ML
> classifier or complete OWASP LLM Top 10 suite. There is no third-party
> security audit claim.
>
> Feedback on Linux packaging, systemd integration and the reload model is
> welcome.

### r/C_Programming

**Title:** Arremon 0.8.1 – C11 event-driven web server/proxy with a native module ABI, WASM interpreter, and LLM/MCP guardrail module

**Body:**

> I'm the author of Arremon (formerly Minnow), a C11 web server and reverse
> proxy for Linux. The core is a supervisor + worker-process model with an
> epoll event loop, bounded buffers, runtime-dispatched SIMD header scanning,
> and protocol code for HTTP/1.1, HTTP/2, HTTP/3/QUIC and TLS adapters for
> mbedTLS/OpenSSL. Optional modules are shared libraries loaded against a
> public C ABI (`include/arremon/`) with manifest/signature verification and
> staged reload transactions.
>
> New in 0.8.1: the rename from Minnow to Arremon, and a native `llm_guard`
> module (~libc/regex only) that scans JSON request/response strings with POSIX
> ERE rules, hidden-Unicode checks and base64 decoding, supports enforce and
> observe modes, JSON-preserving redaction, MCP header/body checks, audit JSONL
> and Prometheus counters. The example under `examples/llm-guard/` has a
> deterministic Python mock backend and an 18-case matrix; `docs/ARCHITECTURE.md`
> and `docs/ABI.md` cover the internals.
>
> Repo: https://github.com/Sean-Khorasani/Arremon
> Tests: `make test`, `make test-hardening`, `make test-codecs`, fuzz targets
> in `test/` (`docs/TESTING.md`).
>
> I'd value C-specific feedback: memory/ownership patterns in the module ABI,
> buffer bounds in protocol parsing, the WASM MVP interpreter design, and test
> gaps. I'm here to answer questions. (If project posts need a different
> format/flair here, let me know and I'll adjust.)

### r/webdev

**Title:** Arremon 0.8.1 – compact C11 reverse proxy/server with HTTP/3, API gateway, and an LLM/MCP guardrail module/example

**Body:**

> I'm the maintainer of Arremon (formerly Minnow), an open-source (Apache-2.0)
> event-driven web server and reverse proxy for Linux. I'm sharing it for
> feedback from people running web/API infrastructure.
>
> What it covers: static delivery with caching/compression, HTTP/1.1, HTTP/2,
> HTTP/3 over QUIC (OpenSSL builds), TLS/mTLS, FastCGI, reverse proxy with
> load-balanced upstream pools, WebSocket/SSE, API keys/rate limits/HMAC
> request signing/transforms, and a Unix control socket with zero-downtime
> config/cert/module reloads. Extensions are native C modules or sandboxed
> WebAssembly filters.
>
> 0.8.1 adds `llm_guard`, a native module for guardrails in front of
> OpenAI-compatible chat APIs and MCP endpoints. It blocks/redacts selected
> OWASP LLM01 prompt-injection and LLM02 sensitive-data patterns, supports
> observe mode for tuning, and validates MCP method/tool/header policy. The
> runnable example uses a deterministic mock backend and synthetic data (no
> real model calls). It's a heuristic rule layer, not an ML classifier or a
> complete security suite, and not an MCP auth server.
>
> Repo: https://github.com/Sean-Khorasani/Arremon
> Example: https://github.com/Sean-Khorasani/Arremon/tree/main/examples/llm-guard
>
> If you've deployed reverse proxies for API/LLM traffic: what guardrail or
> routing features would you expect to see next? I'll answer questions here.
> (If self-promotion isn't allowed outside a weekly thread, please point me to
> the right place.)

### r/homelab

**Title:** Arremon 0.8.1 – single-binary C11 web server/reverse proxy with TLS/ACME, reloads, and a local LLM/MCP guardrail lab

**Body:**

> I'm the author of Arremon (formerly Minnow), an open-source C11 web server
> and reverse proxy for Linux. It's a single binary with optional modules and
> supports static sites, reverse proxy/FastCGI, HTTP/1.1/2/3, TLS with
> mbedTLS or OpenSSL, ACME HTTP-01, WebSocket/SSE, API gateway features,
> gzip/precompressed assets, a local admin socket and staged zero-downtime
> reloads.
>
> 0.8.1 renames the project from Minnow to Arremon and adds an `llm_guard`
> module + local lab example: enforce, observe and direct listeners in front
> of a deterministic mock OpenAI-compatible and MCP backend, with an 18-case
> test matrix, dashboard, audit logs and Prometheus metrics. All data in the
> lab is synthetic; it doesn't call a real model or run shell commands. It's a
> rule-based layer for selected OWASP LLM01/LLM02 risks, not an ML classifier
> or full OWASP suite.
>
> The release build has 13 self-contained example bundles, 4 binary variants,
> packages, checksums and combined SBOM (24 assets total). Some examples use
> SoftHSM, which is
> a PKCS#11 crypto simulator (software), not hardware; for real HSM key custody,
> the PKCS#11 path targets market HSMs exposing a PKCS#11 shared library (e.g.,
> SafeNet/Gemalto Luna, Bull/Eviden, Utimaco, etc.).
>
> Repo: https://github.com/Sean-Khorasani/Arremon
> Example: https://github.com/Sean-Khorasani/Arremon/tree/main/examples/llm-guard
>
> For homelab use, what matters most: Compose/Docker examples, smaller default
> configs, ACME DNS/HTTP workflows, or metrics dashboards? Feedback welcome.

### r/opensource

**Title:** Arremon 0.8.1 (formerly Minnow): Apache-2.0 C11 web server/reverse proxy with native modules and an LLM/MCP guardrail example

**Body:**

> I'm the maintainer of Arremon, an open-source (Apache-2.0) project. It's a
> compact, event-driven C11 web server and reverse proxy for Linux with
> HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS (mbedTLS/OpenSSL), FastCGI, WebSocket/SSE,
> API gateway features, native C modules, optional WebAssembly filters and
> zero-downtime reloads.
>
> 0.8.1 renames the project from Minnow to Arremon and adds the `llm_guard`
> native module plus a runnable example for selected OWASP LLM01/LLM02 risks
> and MCP method/tool/header policy. The repo includes design/config/operations/
> module/testing docs, 22 runnable examples, a module SDK in `sdk/`, and
> fuzz/sanitizer/QA scripts in `test/`.
>
> Repo: https://github.com/Sean-Khorasani/Arremon
> Contributing/feedback: issues and PRs are welcome; running `make test`
> (`docs/TESTING.md`) before a PR helps. I haven't set up a separate CONTRIBUTING
> file yet, so please open an issue/discussion for anything substantial.
>
> Honest limits: early-stage project (0.8.1), no third-party security audit or
> commercial support claim; `llm_guard` is a heuristic rule layer, not an ML
> classifier or complete security suite. I'd appreciate feedback on docs,
> module SDK ergonomics and good first contribution areas. (No need to star —
> technical feedback is more useful.)

### r/devops

**Title:** Arremon 0.8.1 – C11 web server/reverse proxy with staged zero-downtime reloads, Unix control socket, ACME/PKCS#11 and Prometheus metrics

**Body:**

> I'm the author of Arremon (formerly Minnow), an open-source (Apache-2.0)
> event-driven web server and reverse proxy for Linux. I'm sharing it for
> feedback on its operational model.
>
> Ops-relevant pieces:
> - master/worker supervision, systemd `sd_notify`, pid file, privilege
>   drop/chroot for workers, graceful shutdown deadlines;
> - mode-0600 Unix control socket (`status`, `stats`, `pause`, `resume`,
>   `log_level`, `cache flush`, `reload`, `module list --json`, `quit`) and
>   optional admin token (`MF_ADMIN_TOKEN`);
> - staged config/certificate/CRL/OCSP/module reloads applied at safe points
>   without dropping active connections; process-wide settings still require a
>   restart;
> - ACME HTTP-01 serving/built-in client on OpenSSL builds, PKCS#11 external
>   TLS keys on OpenSSL builds, Prometheus metrics/health endpoints, JSON
>   logging, audit JSONL for modules;
> - `.deb`/`.rpm` full and minimal packages, Dockerfiles, and 13 self-contained
>   example bundles.
>
> 0.8.1 is the rename from Minnow to Arremon (check config/service/module
> paths when upgrading) plus a new `llm_guard` module/example for selected
> OWASP LLM01/LLM02 and MCP policy. It's a heuristic rule layer, not an ML
> classifier or complete security suite; SoftHSM in examples is a PKCS#11
> crypto simulator, not hardware (the PKCS#11 path targets market HSMs such as
> SafeNet/Gemalto Luna, Bull/Eviden, Utimaco, etc.).
>
> Repo: https://github.com/Sean-Khorasani/Arremon
> Operations docs: https://github.com/Sean-Khorasani/Arremon/blob/main/docs/OPERATIONS.md
> Docker docs: https://github.com/Sean-Khorasani/Arremon/blob/main/docs/DOCKER.md
>
> What would you need before evaluating this in a real deployment (hardening
> guide, config linting, packaging channels, integration examples)? I'm here
> to answer questions.

## Owner checklist before each Reddit post

- [ ] Re-read the target subreddit's current rules/wiki/pinned posts and
      self-promotion policy immediately before posting.
- [ ] Confirm account age/karma/participation requirements and whether flair
      or title tags are required.
- [ ] Check whether project posts are limited to a weekly thread or specific
      day; if so, use that instead.
- [ ] Adapt the draft (do not copy-paste identical text everywhere), replace
      `[OWNER: ...]`, and verify all links load (including `docs/DOCKER.md`).
- [ ] Ensure no vote requests, no alt accounts, no bought engagement.
- [ ] Block time to reply to comments; don't post and leave.
