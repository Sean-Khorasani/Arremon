# Directories, Newsletters and Podcasts

This covers outreach beyond HN/Lobsters/Reddit/Product Hunt/awesome lists.
Every submission or pitch requires the owner's own account/identity and email.
Verify each target's current policy and contact address; do not mass-spam,
invent relationships, or claim metrics/awards/users.

## Target tracker

Copy this table into an owner-owned spreadsheet or issue and fill only
verified entries:

| Target | Type | Audience | Submission/pitch channel | Current policy checked (date) | Account/identity needed | Status | Notes |
|---|---|---|---|---|---|---|---|
| `[OWNER: directory name]` | Directory | e.g. self-hosted/Linux/C | Web form | `[OWNER: YYYY-MM-DD + link]` | `[OWNER: yes/no]` | Not started | |
| `[OWNER: newsletter name]` | Newsletter | e.g. C/Linux/security | `[OWNER: email address from official site]` | `[OWNER]` | Owner email | Not started | |
| `[OWNER: podcast name]` | Podcast | e.g. open source/systems | `[OWNER: contact from official site]` | `[OWNER]` | Owner identity | Not started | |

Do not include private contact details in this repo; keep them in the owner's
tracker.

## Directories

Candidate categories (verify each site is active, accepts listings, and its
current submission terms before submitting):

- AlternativeTo (add Arremon as an alternative in relevant categories, if
  submission rules allow; don't spam unrelated categories)
- LibHunt / similar open-source directories (check whether they ingest GitHub
  automatically or require a submission)
- GitHub Topics / repository metadata (covered in
  [`github-repo-setup.md`](github-repo-setup.md))
- awesome lists (separate playbook: [`awesome-lists.md`](awesome-lists.md))
- Product Hunt (separate playbook: [`product-hunt.md`](product-hunt.md))
- HN, Lobsters, Reddit (separate playbooks)

Directory submission copy (adapt to field limits):

- **Name:** Arremon (formerly Minnow)
- **Tagline:** Compact C11 web server and reverse proxy for Linux
- **Short description:** Arremon is a compact, event-driven C11 web server and
  reverse proxy for Linux with HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS
  (mbedTLS/OpenSSL), FastCGI, WebSocket/SSE, API gateway features, native C
  modules, WebAssembly filters, zero-downtime reloads, and an `llm_guard`
  module/example for selected OWASP LLM01/LLM02 risks and MCP policy.
- **Website:** <https://sean-khorasani.github.io/Arremon/>
- **Source:** <https://github.com/Sean-Khorasani/Arremon>
- **License:** Apache-2.0
- **Platform:** Linux (C11)
- **Pricing:** Free / open source (no paid tier or commercial support unless
  the owner actually offers one)
- **Logo:** `press/assets/logo-*.svg` or `press/assets/icon-*.png` (see
  `docs/BRAND.md`; use the format required by the directory, and ensure the
  file exists)
- **Screenshots:** real screenshots only, e.g. llm_guard dashboard with
  synthetic data; no fake metrics/awards

Directory checklist:

- [ ] Re-check submission terms, field limits and whether the directory
      requires a backlink or account.
- [ ] Use only accurate facts; point performance questions to
      [`docs/BENCHMARKS.md`](../BENCHMARKS.md).
- [ ] Do not list Arremon as an "AI gateway" or "complete LLM security
      platform"; describe `llm_guard` as an optional rule-based module/example.
- [ ] If mentioning SoftHSM, write it in plain text (never bold) as a PKCS#11
      crypto simulator, not hardware, and mention market HSMs exposing
      PKCS#11 shared libraries (SafeNet/Gemalto Luna, Bull/Eviden, Utimaco,
      etc.).
- [ ] Verify the live listing after publication and correct mistakes.

## Newsletters

Find relevant newsletters by category (C/systems programming, Linux, web
infrastructure/reverse proxies, self-hosting, DevOps, application security and
LLM/AI security). For each, check the official site for submission policy,
recent issues, audience and contact. Do not guess email addresses or buy lists.

Newsletter outreach checklist:

- [ ] Verify the newsletter is active and accepts project/news tips.
- [ ] Read its current submission guidelines and send from the owner's email.
- [ ] Keep the pitch short, factual and tied to a specific reason it fits the
      audience (e.g., "a C11 server with a native module ABI" or "a local
      LLM/MCP guardrail lab").
- [ ] Include repo link, license, release link, and a short note on limits.
- [ ] Send one follow-up after a reasonable interval (about 1–2 weeks) only if
      the newsletter accepts follow-ups; do not repeatedly ping.
- [ ] Never claim coverage, awards, benchmarks or user counts that aren't
      true.

**Short pitch email template:**

```text
Subject: Story tip: Arremon 0.8.1 – compact C11 web server/proxy with LLM/MCP guardrails

Hi [NAME],

I'm [OWNER: name], maintainer of Arremon (formerly Minnow), an open-source
(Apache-2.0) event-driven C11 web server and reverse proxy for Linux:
https://github.com/Sean-Khorasani/Arremon

Version 0.8.1 was released on 2026-12-30 and includes:
- the rename from Minnow to Arremon;
- a native llm_guard module and runnable local example for selected OWASP
  LLM01/LLM02 risks and MCP method/tool/header policy (a heuristic rule layer,
  not an ML classifier or complete security suite);
- release build with 13 self-contained example bundles and 24 assets total
  (4 binary variants, 13 bundles, packages, SHA256SUMS, combined SBOM + checksum).

It might fit [NEWSLETTER] because [ONE SPECIFIC REASON tied to your audience].
Release notes: https://github.com/Sean-Khorasani/Arremon/blob/main/press/release-notes-0.8.1.md

Happy to answer questions or provide more detail. No pressure if it isn't a
fit.

Thanks,
[OWNER: name]
[OWNER: link/contact]
```

**Longer pitch (only if the newsletter asks for a paragraph or accepts
contributions):**

```text
Arremon is a compact, event-driven C11 web server and reverse proxy for Linux.
It runs as a small single binary with optional runtime modules and covers
HTTP/1.1, HTTP/2, HTTP/3/QUIC (OpenSSL builds), TLS 1.2/1.3 via mbedTLS or
OpenSSL, FastCGI, WebSocket/SSE, API gateway features, static caching and
compression, native C modules, optional WebAssembly filters, a Unix control
socket and staged zero-downtime reloads.

The 0.8.1 release renames the project from Minnow to Arremon and adds
llm_guard, a native module (libc/regex only) that targets selected OWASP LLM01
prompt-injection and LLM02 sensitive-data risks for OpenAI-compatible chat APIs
and MCP endpoints, with enforce/observe modes, JSON-preserving response
redaction, MCP policy validation, audit logs and Prometheus metrics. The
repository includes a deterministic local example with an 18-case matrix and
an automated probe. Honest limits: rule-based heuristic detection, not an ML
classifier or complete OWASP LLM Top 10 solution, and MCP policy is not
authorization. No third-party security audit or commercial support is claimed.

Links:
- Repo: https://github.com/Sean-Khorasani/Arremon
- Release notes: https://github.com/Sean-Khorasani/Arremon/blob/main/press/release-notes-0.8.1.md
- llm_guard example: https://github.com/Sean-Khorasani/Arremon/tree/main/examples/llm-guard
- Docs: https://github.com/Sean-Khorasani/Arremon#documentation
```

## Podcasts

Find podcasts covering C/systems programming, Linux, web infrastructure,
self-hosting, open source maintenance or application/LLM security. Check
recent episodes and the current guest pitch process on the official site.

Podcast outreach checklist:

- [ ] Verify the show is active, relevant and has a public pitch process.
- [ ] Pitch from the owner's email with a short bio
      ([`press/founder-bio.md`](../../press/founder-bio.md), filled in) and the
      project/release links.
- [ ] Propose concrete, non-promotional topics based on real implementation
      work (not marketing).
- [ ] Be clear about what you can and cannot claim (e.g., heuristic guardrail
      limits, no independent audit/benchmarks).
- [ ] Accept declines gracefully; one follow-up at most unless invited.
- [ ] Do not offer payment for coverage or misrepresent the project's status.

**Podcast pitch template:**

```text
Subject: Guest pitch: Arremon – a C11 web server/proxy and LLM/MCP guardrail lab

Hi [HOST NAME],

I'm [OWNER: name], maintainer of Arremon (https://github.com/Sean-Khorasani/Arremon),
an open-source C11 web server and reverse proxy for Linux. I listened to
[EPISODE/REASON] and thought a technical conversation on [TOPIC] might fit
your show.

Possible topics:
- Why build an event-driven HTTP/1.1 + HTTP/2 + HTTP/3/QUIC server/proxy in
  C11, and what the native module ABI/WASM extension model looks like.
- Implementing zero-downtime config/certificate/module reloads and a Unix
  control socket in a master/worker process model.
- The limits of rule-based LLM/MCP guardrails: OWASP LLM01/LLM02 patterns,
  JSON-preserving redaction, MCP header/body policy, and why it is not an ML
  classifier or authorization server.
- The Minnow -> Arremon rename and lessons from building a compact open-source
  systems project.

I can keep it technical and honest about what is and isn't tested, including
the TLS backend differences and the llm_guard limitations. Details:
https://github.com/Sean-Khorasani/Arremon/blob/main/press/fact-sheet.md

Thanks for considering,
[OWNER: name]
[OWNER: link/bio]
```

## Rules and etiquette

- External posting/pitching requires owner accounts and identity; do not
  impersonate anyone or create fake identities.
- No mass emails, no bought contact lists, no hidden tracking links, no
  fabricated metrics or testimonials, no claims of awards or paper acceptances.
- Check current policies immediately before sending; if a target doesn't
  accept self-promotion, don't pitch it.
- Record real outcomes honestly in the tracker; don't inflate coverage.
