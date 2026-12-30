# Arremon Brand Guide (Press Edition)

This press-focused guide aligns with the canonical repository brand guide in
[`docs/BRAND.md`](../docs/BRAND.md) and the usage rules in
[`TRADEMARKS.md`](../TRADEMARKS.md). The paths below are populated under
`press/assets/` by `scripts/build_press_assets.py` and
`scripts/capture_screenshots.sh`; confirm regeneration after edits before
external use.

## Naming and pronunciation

- **Arremon** — capitalized "A" in running text; suggested pronunciation
  *uh-REM-on* (from the Neotropical sparrow genus *Arremon*). Use lowercase only
  for the executable `arremon`, config filename `arremon.conf` and module
  filenames such as `libarremon_mod_*.so`.
- The project was formerly named **Minnow**. Use "Arremon (formerly Minnow)"
  on first mention when relevant, then "Arremon". Historical Minnow references
  belong to releases ≤ 0.8.0 or migration/rename discussion; see
  [`docs/MIGRATION-MINNOW.md`](../docs/MIGRATION-MINNOW.md).
- No registered trademark status is claimed. Do not use "Arremon™" or
  "Arremon®" by default. See [`TRADEMARKS.md`](../TRADEMARKS.md).
- Product/component names: `llm_guard` (module name in code/config), "Arremon
  LLM Guard" (where existing headers/prose use it), and "LLM/MCP guardrail
  example" for `examples/llm-guard/`.

## Voice and tone

- **Clear, technical, honest and evidence-based.** State what Arremon does and
  under which constraints (Linux, TLS backend matrix, module trust model).
- **Concrete over hype.** "Compact", "event-driven" and "single binary" are
  accurate. Avoid superlatives such as "fastest", "blazing", "revolutionary"
  or "enterprise-grade" unless backed by a cited, reproducible measurement.
- **Open about limits.** `llm_guard` is a heuristic rule engine targeting
  selected OWASP LLM01/LLM02 risks, not an ML classifier or complete security
  suite. Say so when relevant.
- **No invented proof.** Never fabricate benchmarks, customers, testimonials,
  awards, user counts, social metrics, paper acceptances or endorsements. For
  performance, point to [`docs/BENCHMARKS.md`](../docs/BENCHMARKS.md) with its
  methodology and limitations.
- **No disparagement.** Compare with nginx, Caddy, Apache, Envoy, etc. by
  describing design tradeoffs, not by attacking other projects.
- **HSM wording:** if SoftHSM is mentioned, write SoftHSM in plain text (never
  bold) and call it a PKCS#11 crypto simulator (software), not hardware.
  Mention that Arremon's PKCS#11 path targets market HSMs exposing a PKCS#11
  shared library, such as Thales/SafeNet Luna, Bull/Eviden and Utimaco.

## Colors and typography

From `docs/BRAND.md`; use these values in website, diagrams, slides and social
images. Check contrast ratios for text/background pairings before publishing.

| Role | Hex | Usage |
|---|---|---|
| Primary dark background | `#0b1020` | Hero backgrounds, dark diagrams, social cards |
| Panel | `#121a2e` | Cards, code panels, secondary surfaces |
| Accent blue | `#6ea8fe` | Highlights, links on dark |
| Strong blue | `#3d7bf0` | Buttons, emphasized accents |
| Teal/cyan highlight | `#38bdf8` | Diagram highlights, secondary accents |
| Success green | `#38b26a` | Success states (diagrams/UI only) |
| Warning amber | `#d9a126` | Callouts, warning states |
| Alert red | `#e5534b` | Error/block states |
| Text | `#e7eef9` | Primary text on dark backgrounds |
| Muted text | `#94a7c8` | Captions and secondary labels on dark backgrounds |

Typography: system sans stack (`system-ui, -apple-system, "Segoe UI", sans-serif`)
for headings/body; system monospace stack for code and interface labels. Keep
diagrams to this palette plus neutral grays; do not rely on color alone to
convey meaning.

## Asset paths

These paths are present under `press/assets/` (regenerate with
`python3 scripts/build_press_assets.py`; screenshots/demo with
`sh scripts/capture_screenshots.sh`). Per `docs/BRAND.md`, web copies are
generated into `website/dist/assets/img/` by `scripts/build_website.py`.

| Path | Purpose | Notes |
|---|---|---|
| `press/assets/logo-*.svg` | Primary/horizontal/dark logo lockups | Unmodified mark for linking to the official project |
| `press/assets/icon-*.png` | Square icons / avatars / thumbnails | Check each platform's current size requirements |
| `press/assets/favicon.ico` | Favicon | For website/docs |
| `press/assets/social-preview.png` | GitHub/Open Graph social preview | 1280×640 recommended; verify GitHub's current guidance |
| `press/assets/architecture.svg` | Architecture diagram | Label protocols, TLS, modules and `llm_guard` accurately |
| `press/assets/guardrail-architecture.svg` | LLM/MCP guardrail diagram | Show enforce/observe/direct listeners and mock backend clearly |
| `press/assets/screenshots/` | Real screenshots (e.g. llm_guard dashboard) | Synthetic data only; never show real secrets/PII |
| `press/assets/demo.gif` | Short demo capture | Generated from local example screenshots; synthetic traffic only |
| `press/assets/founder-headshot.jpg` | Optional founder headshot | Only if the owner supplies one; update `founder-bio.md` |

Logo and usage basics: use the SVG/files unmodified, preserve aspect ratio,
keep clear space around the lockup (at least the height of the mark), do not
recolor, distort or add effects, and do not imply endorsement or sponsorship of
modified forks/distributions. See [`TRADEMARKS.md`](../TRADEMARKS.md).

## Social preview and screenshots

- Social preview card: dark `#0b1020` background, Arremon logo/wordmark, short
  factual line such as "Compact C11 web server and reverse proxy for Linux",
  optional protocol list. No badges, awards or fabricated benchmark numbers.
- Screenshots: use the deterministic `examples/llm-guard/` lab (all prompts,
  keys and PII are synthetic). Do not show real secrets, customer data or
  terminal output containing emails/keys.
- Diagrams: label HTTP/1.1, HTTP/2, HTTP/3, TLS, FastCGI, WebSocket/SSE,
  modules and `llm_guard` accurately; show the module as an optional layer.

## Boilerplate and links

Use [`boilerplate.md`](boilerplate.md) for standard descriptions and
[`fact-sheet.md`](fact-sheet.md) for detailed claims. Canonical links:

- Repository: <https://github.com/Sean-Khorasani/Arremon>
- Website: <https://sean-khorasani.github.io/Arremon/> (published from
  `website/`)
- Docs: `docs/` in the repository, plus the website
- Press assets: `press/assets/`
