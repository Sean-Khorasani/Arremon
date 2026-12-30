# Product Hunt Playbook

Product Hunt requires an owner account and owner identity. This file is a
preparation checklist and copy draft only; it does not create or publish a
listing. Read Product Hunt's current launch, maker and community guidelines
immediately before launching.

## Preflight (owner actions)

- [ ] Owner has an active Product Hunt account and maker profile.
- [ ] Website is live at <https://sean-khorasani.github.io/Arremon/> (published
      from `website/`) with accurate facts, no broken links, and a clear link
      to <https://github.com/Sean-Khorasani/Arremon>.
- [ ] Logo and gallery images exist under `press/assets/` (see
      [`press/brand-guide.md`](../../press/brand-guide.md) and
      [`docs/BRAND.md`](../BRAND.md): `logo-*.svg`, `icon-*.png`,
      `social-preview.png`, `screenshots/`); do not upload images with
      fabricated metrics, awards or testimonials.
- [ ] Prepare a 240×240 (or current recommended size) square thumbnail from
      the logo mark, a 1280×640 (or current recommended size) gallery cover,
      and 3–5 real screenshots (for example the llm_guard dashboard with
      synthetic data and an architecture diagram). Check current Product Hunt
      image guidance before uploading.
- [ ] GitHub Release 0.8.1 is published with assets and checksums; repo
      description/topics/homepage/discussions configured (see
      [`github-repo-setup.md`](github-repo-setup.md)).
- [ ] Pricing/promotion fields reflect reality: open source, Apache-2.0, no
      paid tier unless the owner creates one. Do not invent a pricing page.
- [ ] Decide the primary call to action: GitHub repository (not an email
      capture or nonexistent paid product).
- [ ] Never buy upvotes/comments, never create fake accounts, never coordinate
      vote rings. Follow Product Hunt's current rules on sharing and
      soliciting support; do not ask people to upvote.

## Listing fields

**Name:** Arremon

**Tagline (50 characters):**

```text
Compact C11 web server and reverse proxy for Linux
```

**Short description (under 260 characters):**

```text
Arremon is a compact, event-driven C11 web server and reverse proxy for Linux with HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS, FastCGI, native modules, zero-downtime reloads, and an llm_guard module/example for LLM/MCP guardrails.
```

**Topics/categories (choose from Product Hunt's current options):** Developer
Tools, Open Source, Web Development, Security, Linux (confirm available topics
during submission).

**Links:**

- Website: <https://sean-khorasani.github.io/Arremon/>
- GitHub: <https://github.com/Sean-Khorasani/Arremon>
- Release notes:
  <https://github.com/Sean-Khorasani/Arremon/blob/main/press/release-notes-0.8.1.md>
- LLM/MCP example:
  <https://github.com/Sean-Khorasani/Arremon/tree/main/examples/llm-guard>

**Pricing:** Open Source / Free (Apache-2.0). There is no commercial support
claim; do not add one unless the owner actually offers it.

## Maker comment draft

> Hi Product Hunt! I'm `[OWNER: name]`, the creator of Arremon.
>
> Arremon is a compact, event-driven C11 web server and reverse proxy for
> Linux. It runs as a small single binary with optional runtime modules and
> combines static file delivery, HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS via
> mbedTLS or OpenSSL, FastCGI, WebSocket/SSE, API gateway features,
> zero-downtime reloads, native C modules and sandboxed WebAssembly filters.
>
> Version 0.8.1 is the first release under the Arremon name (formerly Minnow).
> It also adds `llm_guard`, a native module and runnable example for placing
> guardrails in front of OpenAI-compatible chat APIs and MCP endpoints. It
> targets selected OWASP LLM01 prompt-injection and LLM02 sensitive-data risks
> with enforce/observe modes, JSON-preserving redaction, MCP method/tool/header
> policy, audit logs and Prometheus metrics. The example is deterministic and
> uses a mock backend and synthetic data—no real model calls or shell
> execution.
>
> Honest notes: `llm_guard` is a heuristic rule layer, not an ML classifier, a
> complete OWASP LLM Top 10 implementation, or an MCP authorization server.
> The mbedTLS build doesn't include HTTP/3/QUIC, ML-DSA, ECH or OCSP stapling;
> check the TLS backend matrix in the README. There is no third-party security
> audit or commercial support claim. SoftHSM, where used in examples, is a
> PKCS#11 crypto simulator (software), not hardware; the PKCS#11 path is aimed
> at market HSMs exposing a PKCS#11 shared library, such as Thales/SafeNet
> Luna, Bull/Eviden and Utimaco.
>
> The 0.8.1 release build includes 13 self-contained example bundles (22
> assets total with binary variants, packages and checksums). Source is
> Apache-2.0 on GitHub. I'd love feedback on the module API, docs and
> llm_guard defaults. Thanks for taking a look!

## First comment / FAQ follow-up

> Quick links for anyone trying it:
> - Repo: https://github.com/Sean-Khorasani/Arremon
> - Try the LLM/MCP lab: `make && make modules && sh examples/llm-guard/scripts/start.sh`
> - Docs: https://github.com/Sean-Khorasani/Arremon#documentation
> - Benchmarks methodology: docs/BENCHMARKS.md (project measurements, not an
>   independent benchmark; see caveats)
>
> Happy to answer questions about the C11 design, native module ABI, TLS
> backend differences, or the llm_guard limits.

## Launch-day conduct

- [ ] Owner is present to answer comments and correct errors.
- [ ] Reply to feedback with facts; never argue or ask for upvotes.
- [ ] Do not share vote counts or "please support us" messages; do not ask
      communities to mass-upvote.
- [ ] If a factual error is found, fix the listing/website/repo and say so.
- [ ] Confirm the listing and website links work after launch.
