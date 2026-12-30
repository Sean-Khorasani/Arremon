# Arremon 0.8.1 Launch and Handoff Plan

Prepared 2026-12-30 for Arremon 0.8.1. This is an internal coordination plan,
not a public announcement. External posting and account actions must be done
by the project owner from the owner's own accounts.

## Positioning

**One-line:** Arremon is a compact, event-driven C11 web server and reverse
proxy for Linux with HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS (mbedTLS/OpenSSL),
FastCGI, WebSocket/SSE, API gateway features, native C modules, sandboxed
WebAssembly filters, zero-downtime reloads, and an `llm_guard` module/example
for selected OWASP LLM01/LLM02 risks plus MCP policy.

**What is new in 0.8.1:**

1. The project was renamed from Minnow to Arremon (binary, default config
   `arremon.conf`, install paths, packages and examples).
2. New native `llm_guard` module (`modules/llm_guard/module.c`) with an
   8-rule LLM01 preset, 11-rule LLM02 preset, JSON-aware scanning/redaction,
   enforce/observe modes, MCP method/tool/header policy, audit and metrics.
3. New runnable example `examples/llm-guard/` with enforce, observe and direct
   listeners, a deterministic mock OpenAI-compatible + MCP backend, an
   18-case/54-check matrix, dashboard, playgrounds and `probe.sh`.
4. Release build with 13 self-contained example bundles and 24 assets total
   (4 binary variants, 13 bundle archives, 4 packages, `SHA256SUMS`, combined
   CycloneDX SBOM + `.sha256` sidecar).

**Audiences, in order of fit:**

- C/Linux systems engineers interested in a small single-binary server/proxy.
- Self-hosters and homelab users who want a reverse proxy with TLS/ACME,
  HTTP/2/3, FastCGI and observability.
- Platform/security engineers evaluating local LLM/MCP guardrail patterns
  (explicitly as a deterministic rule-based layer, not a complete product).
- DevOps/SRE evaluating zero-downtime reloads, runtime control and packaging.

**What not to claim:**

- No fabricated benchmarks, testimonials, users, customers, awards, paper
  acceptances, social metrics or "trending" claims. For performance, link
  [`docs/BENCHMARKS.md`](../BENCHMARKS.md) and its methodology/limitations.
- No "fastest", "production-ready", "enterprise-grade", "complete OWASP LLM
  Top 10", "full MCP auth", or "AI gateway router" claims.
- No claim that SoftHSM is hardware. If mentioned, write SoftHSM in plain text
  (never bold) as a PKCS#11 crypto simulator, and note that Arremon's PKCS#11
  path targets market HSMs exposing a PKCS#11 shared library (SafeNet/Gemalto
  Luna, Bull/Eviden, Utimaco, etc.).
- No claim of a third-party security audit or commercial support.

## Artifact inventory

| Artifact | Location | Status / owner action |
|---|---|---|
| Press kit | [`press/`](../../press/README.md) | Markdown plus generated brand assets/screenshots/GIF under `press/assets/`; owner fills `[OWNER: ...]` placeholders and uploads the social preview manually in GitHub settings |
| Brand and migration docs | [`docs/BRAND.md`](../BRAND.md), [`docs/MIGRATION-MINNOW.md`](../MIGRATION-MINNOW.md), [`TRADEMARKS.md`](../../TRADEMARKS.md) | Repo docs for brand, rename and usage rules; review before publishing |
| Website | `website/` | Static site generator + assets built and link-checked locally; `.github/workflows/pages.yml` deploys `website/dist/` to <https://sean-khorasani.github.io/Arremon/>; owner verifies the live URL (and optional custom domain) |
| Blog posts | `docs/blog/` | 10 posts written and rendered on the docs site (also under `website/dist/blog/`); no external republishing claimed |
| Tutorials | `docs/tutorials/` | 12 tested cookbook guides written and rendered on the docs site |
| Comparisons | `docs/comparisons/` | 9 comparison/migration pages written with tradeoffs and no invented numbers; rendered on the docs site |
| Papers/technical write-ups | `docs/papers/` | Whitepapers, ABI/WASM paper, artifact appendix, benchmark report and arXiv submission notes; HTML/PDF exports under `docs/papers/pdf/`; no peer review or acceptance claimed |
| Docker docs | [`docs/DOCKER.md`](../DOCKER.md) | Image variants, Compose, GHCR, read-only/module tmpfs notes; local Docker smoke tests passed |
| Release output | `release/` (git-ignored) + GitHub Release `v0.8.1` | GitHub Release created with 24 assets (4 binaries, 13 bundles, 4 packages, `SHA256SUMS`, combined SBOM + `.sha256`); owner verifies downloads/checksums |
| GitHub repo settings | See [`github-repo-setup.md`](github-repo-setup.md) | Description, homepage, 20 topics, Discussions and private vulnerability reporting applied via API; owner uploads social preview manually and reviews Discussions categories |
| Channel drafts | This directory (`docs/launch/`) | Ready for owner review/adaptation |

## Sequencing and schedule

Dates are recommendations only. Do not post to every channel on the same day.
Each channel has its own rules that can change; re-read them immediately
before posting.

| Phase | When (suggested) | Channel | Preconditions | Draft |
|---|---|---|---|---|
| 0 | Before any public post | Preflight | Fill owner placeholders; upload social preview; verify Pages site live; verify tests/checks and release checksums; check GHCR/discussions settings; review `docs/DOCKER.md` | [`owner-handoff.md`](owner-handoff.md), [`github-repo-setup.md`](github-repo-setup.md) |
| 1 | Day 0 | GitHub Release + Discussions announcement | Tests green; 0.8.1 assets uploaded with `SHA256SUMS`; repo metadata set | [`release-announcement-0.8.1.md`](release-announcement-0.8.1.md), [`community-templates.md`](community-templates.md) |
| 2 | Day 1–2 (weekday, owner available for several hours) | Show HN | Actual project ready; owner can stay present; no vote solicitation; first comment prepared | [`show-hn.md`](show-hn.md) |
| 3 | Day 2–4 | Lobsters | Account/invite eligibility confirmed; self-promo rules checked; tags chosen from available tags | [`lobsters.md`](lobsters.md) |
| 4 | Week 1–3, staggered 2–4 days apart | Reddit (only subs whose current rules allow it) | Re-check each subreddit's rules/account requirements; adapt text post; owner replies in comments | [`reddit.md`](reddit.md) |
| 5 | Week 1+ | Social posts, directories, newsletters, podcasts | Owner accounts/identity and verified contacts; no mass spam; follow each target's current policy | [`social-posts.md`](social-posts.md), [`directories-newsletters-podcasts.md`](directories-newsletters-podcasts.md), [`product-hunt.md`](product-hunt.md) |
| 6 | Around/after April 2027 | awesome-selfhosted PR | Repository public since Dec 2026; awesome-selfhosted 4-month repo-age rule met; confirm exact eligibility date before submitting | [`awesome-lists.md`](awesome-lists.md) |
| 7 | Ongoing | Follow-up content | Publish real tutorials/blog/comparison/technical write-ups as they are finished; update FAQ from actual questions | [`faq-answer-bank.md`](faq-answer-bank.md), [`community-templates.md`](community-templates.md) |

## Rules and guardrails

### Hacker News / Show HN

- Submit the actual project (repo or live website), not an unrelated page.
- Be present to answer questions after posting; prepare the first comment and
  answer bank in [`show-hn.md`](show-hn.md).
- Never solicit votes or upvotes directly or indirectly (no "please upvote",
  no asking friends/communities to vote, no vote rings or fake accounts).
- Do not delete and repost too quickly. If a submission gets no traction, wait
  a meaningful period and only repost if there is a substantive update; check
  current HN rules first.
- Disclose that you are the author/maintainer. Answer criticism technically;
  do not argue about ranking or flags.

### Reddit

- Re-check every subreddit's rules, wiki, pinned mod posts, self-promotion
  policy, account-age/karma requirements and allowed post days immediately
  before posting. Rules change; a subreddit that allowed project posts last
  month may not allow them today.
- Prefer value-first text posts (with the link inside) over link-only posts.
- No vote manipulation, no alt accounts, no asking friends/communities to
  upvote, no karma farming or bought accounts.
- Stagger posts across subreddits, participate in comments, disclose you are
  the author, and respect removals/flair requirements. Full matrix and drafts:
  [`reddit.md`](reddit.md).

### Lobsters

- Check whether you have an eligible account or invitation and read the
  current self-promotion/submission guidelines before submitting.
- Use available tags appropriate to the story; do not guess tags that do not
  exist. Stay to discuss. No vote solicitation. See
  [`lobsters.md`](lobsters.md).

### Awesome lists

- awesome-selfhosted has a 4-month repository-age rule. The project has been
  public since December 2026, so prepare the PR now and submit around/after
  April 2027, after verifying the current rule and exact first-public-commit
  date.
- Read each list's current `CONTRIBUTING.md`/entry format, search for existing
  entries, disclose affiliation and do not mass-open PRs. See
  [`awesome-lists.md`](awesome-lists.md).

### Product Hunt, directories, newsletters, podcasts

- These require owner accounts, identity and external communication. Follow
  each platform's current rules; never buy or coordinate fake engagement;
  never use fake accounts or testimonials. See [`product-hunt.md`](product-hunt.md)
  and [`directories-newsletters-podcasts.md`](directories-newsletters-podcasts.md).

### Facts and honesty

- Use [`press/boilerplate.md`](../../press/boilerplate.md),
  [`press/fact-sheet.md`](../../press/fact-sheet.md) and
  [`faq-answer-bank.md`](faq-answer-bank.md) as the source of truth.
- Keep the llm_guard description honest: heuristic rule engine, selected
  LLM01/LLM02 risks, not an ML classifier, not a complete OWASP LLM Top 10
  solution, not an MCP auth server, not an AI router; streaming inspection is
  best-effort per chunk; buffered responses get full JSON-aware inspection.
- If mentioning SoftHSM: plain text (never bold), call it a PKCS#11 crypto
  simulator, and mention market HSMs exposing PKCS#11 shared libraries
  (SafeNet/Gemalto Luna, Bull/Eviden, Utimaco, etc.).
- Correct errors publicly and promptly; update the FAQ when real questions
  surface.

## Measurement (honest only)

- Track real data only: GitHub release download counts, repository traffic
  referrers (if visible), stars/forks/watches as actual counts, issue and
  discussion volume/quality, inbound press/podcast requests, and any reported
  deployment feedback.
- Do not present or compare metrics without their source and date. Do not
  publish "trending", "#1" or growth claims unless a verifiable platform page
  supports it at that moment.
- Review at 48 hours and 1 week: what questions came up, what docs were
  missing, what rules caused friction, what honest criticism could become a
  fix or tutorial. Feed learnings into `docs/blog/`, `docs/tutorials/`,
  `docs/comparisons/`, `docs/papers/` and the FAQ.

## Post-launch content backlog

1. Tutorial: run the `examples/llm-guard/` lab and tune observe-to-enforce
   rules (`docs/tutorials/`).
2. Blog: why Arremon is a single C11 binary and what the module/WASM trust
   boundaries are (`docs/blog/`).
3. Comparison: tradeoffs versus nginx/Caddy/Envoy on deployment model,
   extension model and protocol support, without invented numbers
   (`docs/comparisons/`).
4. Technical write-up: HTTP/3/QUIC or zero-downtime reload design
   (`docs/papers/`, without claiming peer review or acceptance).
5. Docker deployment guide (`docs/DOCKER.md`).
