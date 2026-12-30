# Owner Handoff Checklist

This separates repository-side work that is complete in the post-release
commit on `main` from actions that require the project owner's accounts,
identity, decisions or external publishing. Nothing in this launch kit has
been posted to third-party channels, and no external accounts were created.
The GitHub repository metadata, Discussions toggle, private vulnerability
reporting and v0.8.1 release assets were updated through the repository API
with the owner's existing authorization.

## 1. Completed repository-side artifacts

- **Repository & community foundation:** tracked `.gitignore` and
  `CHANGELOG.md` (0.8.1 entry + history), `SECURITY.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, `SUPPORT.md`, `GOVERNANCE.md`, `MAINTAINERS.md`,
  `ROADMAP.md`, `NOTICE`, `TRADEMARKS.md`, `CITATION.cff`, issue/PR templates,
  CODEOWNERS, dependabot, `docs/BRAND.md`, `docs/COMMUNITY.md`,
  `docs/GOOD_FIRST_ISSUES.md`, `docs/POSITIONING.md`,
  `docs/MIGRATION-MINNOW.md`, `docs/COMPARISONS.md`.
- **Press kit content:** `press/README.md`, `boilerplate.md` (25/50/100 words),
  `fact-sheet.md`, `founder-bio.md` (owner placeholders only — no biography
  invented), `brand-guide.md`, `release-notes-0.8.1.md`, `contact.md`.
- **Generated brand assets (`press/assets/`):** `logo-mark.svg`,
  `logo-mark-dark.svg`, `logo-wordmark.svg`, `logo-wordmark-dark.svg`,
  `icon-16/32/64/192/512.png`, `favicon.ico`, `social-preview.png` (1280×640),
  `architecture.svg`, `guardrail-architecture.svg`, benchmark chart
  (`benchmark-throughput.svg` / `.png` from committed measured data), live
  screenshots under `screenshots/` and `demo.gif`. Reproduce with
  `python3 scripts/build_press_assets.py --check` and
  `sh scripts/capture_screenshots.sh`.
- **Website & docs site:** dependency-free `scripts/build_website.py`
  (117 pages, Markdown conversion, search index/UI, Atom feed, sitemap,
  robots, web manifest, JSON-LD, OG/Twitter meta, dark/light/print CSS),
  `scripts/check_site_links.py`, `scripts/check_docs_links.py`,
  `website/assets/site.css`, `website/assets/site.js`, `website/README.md`.
  Local build and link checks pass; `.github/workflows/pages.yml` builds and
  deploys `website/dist/` to GitHub Pages on pushes to `main`;
  `.github/workflows/docs.yml` validates docs/site on pushes and PRs.
- **Docker/Compose/GHCR:** production multi-stage `Dockerfile`,
  `Dockerfile.full` (all first-party modules + headers,
  `ARREMON_MODULE_TMPDIR=/var/lib/arremon/modules`), `Dockerfile.llm-guard`
  (self-contained guardrail lab), `.dockerignore`, `docker/llm-guard-entrypoint.sh`,
  `docker-compose.yml`, `docker-compose.full.yml`, `docker-compose.llm-guard.yml`,
  `scripts/docker_smoke.sh`, `.github/workflows/docker.yml` (multi-arch
  amd64/arm64 to `ghcr.io/sean-khorasani/arremon` with minimal/full/llm-guard
  tags, provenance and SBOM options), `docs/DOCKER.md`. Local smoke tests
  passed for all three images including real module loading (`waf`/`llm_guard`)
  and the llm-guard enforce/observe requests.
- **Packaging & release automation:** `packaging/README.md`,
  `packaging/homebrew/arremon.rb`, `packaging/aur/PKGBUILD` + `.SRCINFO`,
  `packaging/alpine/APKBUILD` (experimental), root `flake.nix` +
  `packaging/nix/default.nix`, `packaging/snap/snapcraft.yaml`,
  `packaging/flatpak/org.arremon.Arremon.yml`; `scripts/build_apt_repo.sh`,
  `scripts/build_rpm_repo.sh`, `scripts/verify_release.sh`,
  `scripts/build_sbom_release.sh`; `scripts/coverage.sh` +
  `docs/COVERAGE.md`; `scripts/build_papers.sh`, `scripts/build_handbook.sh`,
  `scripts/build_docs_package.sh` (+ generated `docs/papers/pdf/` exports);
  `.github/workflows/release-check.yml`; release usage/upgrade/uninstall,
  verification and reproducible-build notes in `docs/TESTING.md`.
- **Documentation content:** 10 positioning/comparison/migration docs and 9
  comparison pages under `docs/comparisons/`; 12 tutorials under
  `docs/tutorials/`; 10 blog posts under `docs/blog/`; technical whitepaper,
  security whitepaper, ABI/WASM paper, artifact appendix and arXiv submission
  notes under `docs/papers/`; benchmark methodology/results
  (`docs/papers/benchmark-report.md`), raw data/config/54 wrk outputs under
  `docs/papers/data/`, and measured chart. Caddy was unavailable on the
  measurement host and is recorded as absent; nginx comparison data is real
  and reproducible.
- **CI/security/community:** `.github/workflows/ci.yml` (existing),
  `docs.yml`, `pages.yml`, `docker.yml`, `security.yml` (CodeQL C/C++ +
  Python, OpenSSF Scorecard), `release-check.yml`, dependabot, templates,
  CODEOWNERS.
- **GitHub repository metadata (applied via API):** description updated;
  homepage set to `https://sean-khorasani.github.io/Arremon/`; 20 topics set;
  Discussions enabled (default categories; customize as desired); private
  vulnerability reporting enabled; release `v0.8.1` currently has **24
  assets** — 4 binary variants, 13 example bundles, 4 packages,
  `SHA256SUMS`, `arremon-0.8.1-SBOM.json` and its `.sha256` sidecar — with
  release body updated to mention the SBOM and website/source links.
- **Validation evidence:** `make` + `make modules` (39 modules), `make test`
  (`passed: 1010 failed: 0`), `sh examples/llm-guard/scripts/probe.sh`
  (43 checks passed), `python3 scripts/build_website.py --strict`,
  `python3 scripts/check_site_links.py website/dist`,
  `python3 scripts/check_docs_links.py`, Docker smoke (minimal/full/llm-guard),
  packaging syntax/checksum checks, PDF text extraction checks, and
  `sh scripts/build_docs_package.sh`.

## 2. Owner-only actions remaining

### Identity, contacts and social preview

- [ ] Fill every `[OWNER: ...]` placeholder in `press/founder-bio.md` and
  `press/contact.md` (and any launch draft you plan to send) with verified
  facts only. No biography has been invented.
- [ ] Optional: supply a headshot as `press/assets/founder-headshot.jpg` and
  link it from `press/founder-bio.md`; update `press/brand-guide.md`.
- [ ] Review the generated brand assets in `press/assets/` and the palette in
  `docs/BRAND.md` / `press/brand-guide.md`.
- [ ] Upload the social preview manually in GitHub **Settings → General →
  Social preview** using `press/assets/social-preview.png` (1280×640). The
  REST API used here does not expose a simple social-preview upload endpoint.
- [ ] Confirm the enabled private vulnerability reporting setting matches
  `SECURITY.md` and that the GitHub advisory URL loads for a signed-out user.
- [ ] Review Discussions categories (now enabled) and adjust permissions/labels
  if desired; post the announcement discussion yourself (template in
  `docs/launch/community-templates.md`). No Discussion was posted
  automatically.

### Website and public presence

- [ ] Verify the GitHub Pages deployment from the pushed workflow run and
  confirm <https://sean-khorasani.github.io/Arremon/> loads. If Pages is not
  yet configured for GitHub Actions, set **Settings → Pages → Source: GitHub
  Actions** (the workflow expects that source).
- [ ] Optionally configure a custom domain (update `BASE_URL` in
  `scripts/build_website.py`, `CITATION.cff`, repository homepage, README and
  launch copy consistently) and HTTPS.
- [ ] If a hosted public demo is desired, deploy one yourself; local examples
  (`examples/llm-guard`, WAF, HSM labs) are synthetic/teaching labs and must
  not be exposed to untrusted networks as-is.
- [ ] Optional privacy-friendly analytics: follow `docs/LAUNCH-ANALYTICS.md`
  (no trackers are enabled today).

### Releases and distribution channels

- [ ] Confirm release `v0.8.1` assets and checksums download correctly
  (`sha256sum -c SHA256SUMS`,
  `sha256sum -c arremon-0.8.1-SBOM.json.sha256`).
- [ ] Check the `docker` workflow run; confirm GHCR package
  `ghcr.io/sean-khorasani/arremon` visibility/tags
  (`0.8.1`, `0.8.1-full`, `0.8.1-llm-guard`, latest variants) and make the
  package public if desired. Docker Hub is not published by these workflows.
- [ ] Packaging recipes are provided but not published to third-party
  registries. Validate each in a clean environment before submitting:
  Homebrew tap/formula, AUR (`makepkg`), Alpine (`abuild`), Nix
  (`nix build .`), Snap/Flatpak (snapcraft/flatpak-builder), and local
  apt/yum repositories (`scripts/build_apt_repo.sh` / `build_rpm_repo.sh`).
  Publishing requires owner accounts and repository hosting.
- [ ] If you want a signed release, create/sign tags and checksums with your
  own GPG key; verify SBOM/signature distribution out of band.

### External launch and submissions (owner accounts/identity required)

- [ ] **Hacker News (Show HN):** post from owner account following current
  rules; draft/first comment/Q&A in `docs/launch/show-hn.md`; be present to
  answer; never solicit votes or coordinate voting.
- [ ] **Lobsters:** confirm account/invite eligibility and self-promo rules;
  draft in `docs/launch/lobsters.md`.
- [ ] **Reddit:** check each subreddit's current rules and account-age/karma
  requirements; use tailored drafts in `docs/launch/reddit.md`, staggered
  across days, no vote manipulation.
- [ ] **Product Hunt:** owner/maker profile, gallery from `press/assets/`,
  copy/FAQ in `docs/launch/product-hunt.md`; follow current platform rules.
- [ ] **Directories, newsletters, podcasts:** verify each target's current
  contact/policy and send personalised pitches from
  `docs/launch/directories-newsletters-podcasts.md`; record real responses.
- [ ] **Social posts:** post from owner-owned X/Twitter, Mastodon, Bluesky,
  LinkedIn, dev.to/Hashnode accounts using `docs/launch/social-posts.md`;
  no bought engagement or vote/star solicitation.
- [ ] **Awesome lists:** review `docs/launch/awesome-lists.md`. Prepare the
  awesome-selfhosted PR now but submit only when its 4-month repository-age
  rule is met (around/after April 2027; verify exact rule/first-public-commit
  date before opening). Do not mass-open PRs.
- [ ] **Release announcement:** adapt `docs/launch/release-announcement-0.8.1.md`
  or `press/release-notes-0.8.1.md`; publish only real outcomes.

### Research, legal and deferred items

- [ ] **Papers/preprints:** `docs/papers/arxiv-submission.md` contains title,
  abstract, categories and checklist for an owner submission to arXiv/Zenodo
  or a venue. No submission or peer review/acceptance is claimed. Submit only
  if you own the corresponding author identity and agree to the venue's
  policies; PDFs/HTML are in `docs/papers/pdf/`.
- [ ] **Trademark:** no registered trademark is claimed and no ™/® symbols are
  used. Decide whether to seek legal advice/filing; `TRADEMARKS.md` documents
  common-law brand usage expectations only.
- [ ] **Optional paid support/commercial offerings:** none exist; do not list
  them on Product Hunt/directories until genuinely offered.
- [ ] **Analytics/scorecard:** track real launch outcomes privately using the
  weekly template in `docs/LAUNCH-ANALYTICS.md`; report only measured data with
  caveats.

## 3. Ready-to-send launch materials (all under `docs/launch/`)

| Material | File |
|---|---|
| End-to-end launch timeline, roles, go/no-go | `launch-plan.md` |
| Show HN submission + first comment + answer bank | `show-hn.md` |
| Reddit rules matrix + tailored drafts | `reddit.md` |
| Lobsters draft + eligibility notes | `lobsters.md` |
| Awesome lists entries + timing notes | `awesome-lists.md` |
| Product Hunt listing copy + checklist | `product-hunt.md` |
| Directory/newsletter/podcast targets + pitches | `directories-newsletters-podcasts.md` |
| Social posts (X, Mastodon, Bluesky, LinkedIn, dev.to/Hashnode) | `social-posts.md` |
| Release announcement + release notes | `release-announcement-0.8.1.md`, `../press/release-notes-0.8.1.md` |
| FAQ answer bank | `faq-answer-bank.md` |
| Community/triage response templates | `community-templates.md` |
| GitHub repo settings checklist/API commands | `github-repo-setup.md` |

## 4. Time-gated / deferred

| Item | Gate | Notes |
|---|---|---|
| awesome-selfhosted PR | ~April 2027 or later | 4-month repo-age rule; verify current rules and first public commit date. |
| arXiv/Zenodo/conference submission | Owner decision/identity | Draft and PDFs prepared; no acceptance or peer review claimed. |
| Trademark filing / ™ ® symbols | Legal confirmation | Not claimed or used. |
| Third-party package registries | Owner accounts + clean-env validation | Recipes supplied; not published by this work. |
| Custom domain / hosted public demo / commercial support | Owner decision | Not configured/offered. |

## 5. Definition of done for launch day

- [ ] All `[OWNER: ...]` placeholders used externally are filled or removed.
- [ ] Social preview uploaded and website live/verified.
- [ ] v0.8.1 release assets/checksums verified; SBOM sidecar verified.
- [ ] Repository metadata, Discussions categories, and private vulnerability
  reporting confirmed.
- [ ] External posts follow channel rules, contain no fabricated
  benchmarks/endorsements/user counts, and never solicit votes.
- [ ] Owner is available to answer technical questions honestly and correct
  errors promptly.
