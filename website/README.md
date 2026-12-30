# Arremon Website

The website is a static documentation/promotion site generated from the
repository's Markdown sources by a dependency-free Python script. No Node.js
toolchain or third-party Python package is required.

## Build locally

```sh
python3 scripts/build_website.py            # -> website/dist/
python3 scripts/check_site_links.py website/dist
```

Preview the generated site:

```sh
python3 -m http.server 8000 --directory website/dist
# open http://localhost:8000/
```

For subpath/GitHub Pages parity, the site uses only relative links inside the
generated output, so it works both at `http://localhost:8000/` and at
`https://sean-khorasani.github.io/Arremon/`. Canonical URLs, `sitemap.xml`,
`feed.xml` and OpenGraph metadata use the published base URL defined at the
top of `scripts/build_website.py`.

## What is generated

- `index.html` — landing page with pitch, features, quickstart, guardrail lab,
  architecture, benchmark chart, tutorials/comparisons/blog highlights and
  distribution links.
- `docs/` — all `docs/*.md` reference pages, launch playbooks and collections.
- `tutorials/`, `comparisons/`, `blog/`, `papers/` — index and article pages
  from the corresponding `docs/` subdirectories.
- `examples/` — index and per-example pages from `examples/*/README.md`.
- `press/` — press kit content plus brand asset gallery and screenshots.
- `downloads/` — release asset tables, packages, Docker instructions and
  verification commands.
- `community/`, `security/`, `roadmap/`, `changelog/`, `license/` — project
  policies and community pages.
- `search-index.json`, `assets/site.js` — client-side search with `/` or
  `Ctrl/Cmd+K` shortcut.
- `feed.xml` (Atom), `sitemap.xml`, `robots.txt`, `site.webmanifest`,
  `.nojekyll`, JSON-LD, OpenGraph/Twitter meta, favicon and app icons.
- `assets/img/` — brand assets copied from `press/assets/` (logos, icons,
  social preview, diagrams, screenshots, demo GIF, benchmark charts) and
  PDFs from `docs/papers/pdf/` when built.

## Source layout

- `scripts/build_website.py` — generator and Markdown converter.
- `scripts/check_site_links.py` — validates internal links, anchors, assets,
  XML/JSON outputs and feeds.
- `website/assets/site.css` — responsive dark/light/print theme.
- `website/assets/site.js` — theme toggle, mobile nav, code copy, search.
- `website/dist/` — generated output (gitignored; do not edit by hand).
- `scripts/build_press_assets.py` — logos, icons, social preview, diagrams and
  benchmark chart from measured data.
- `scripts/capture_screenshots.sh` — captures live screenshots from local
  examples and rebuilds `press/assets/demo.gif`.

## Deployment (GitHub Pages)

`.github/workflows/pages.yml` builds `website/dist/` on pushes to `main` and
deploys it with the official GitHub Pages artifact/deploy actions. Repository
Pages should be configured to use **GitHub Actions** as the source.

Local preview does not require network access. External links in generated
pages are preserved and checked only structurally (the link checker skips
remote URL fetching to remain deterministic and offline-friendly).
