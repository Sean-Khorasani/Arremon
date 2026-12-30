# Arremon Brand Guide

## Name and pronunciation

- **Arremon** (from the Neotropical sparrow genus *Arremon*; suggested
  pronunciation: *uh-REM-on*).
- Always capitalize the project name as **Arremon**. The executable, config
  filename and module filenames are lowercase: `arremon`, `arremon.conf`,
  `libarremon_mod_*.so`.
- Historical references to **Minnow** are acceptable only when discussing
  releases ≤ 0.8.0 or the rename/migration. See
  [MIGRATION-MINNOW.md](MIGRATION-MINNOW.md).

## Positioning in one line

**Arremon is a compact, high-performance C11 web server and reverse proxy for
modern protocols — HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS, FastCGI, WebSocket/SSE,
API gateway, native modules, WASM filters and zero-downtime reloads in a small
single binary.**

## Voice

- Clear, technical, honest and evidence-based.
- Lead with concrete capabilities and reproducible commands, not hype.
- State limitations and non-goals openly (pre-1.0, heuristic guardrails,
  scope vs mature ecosystems).
- Never claim benchmarks, endorsements, awards or security guarantees that are
  not documented and reproducible.

## Colors and typography

- Primary dark background: `#0b1020` / panel `#121a2e`
- Accent blue: `#6ea8fe` / strong `#3d7bf0`
- Teal/cyan highlight: `#38bdf8`
- Success green: `#38b26a`; warning amber `#d9a126`; alert red `#e5534b`
- Text: `#e7eef9`; muted `#94a7c8`
- Code/interface: system monospace stack; headings/body: system sans stack
  (`system-ui, -apple-system, "Segoe UI", sans-serif`).

## Assets

- Logos/icons: `press/assets/logo-*.svg`, `press/assets/icon-*.png`,
  `press/assets/favicon.ico`
- Social preview: `press/assets/social-preview.png` (1280×640)
- Diagrams: `press/assets/architecture.svg`, `press/assets/guardrail-architecture.svg`
- Screenshots/demo: `press/assets/screenshots/`, `press/assets/demo.gif`
- Web copies are generated into `website/dist/assets/img/` by `scripts/build_website.py` (source site CSS/JS live in `website/assets/`).

Use the unmodified mark when linking to the official project. Do not alter
colors/proportions or imply endorsement of modified forks. See
[TRADEMARKS.md](../TRADEMARKS.md).
