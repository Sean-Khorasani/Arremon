# Arremon Press Kit

This directory contains reusable, factual materials for writing about Arremon.
For version-specific details, see GitHub Releases, [`CHANGELOG.md`](../CHANGELOG.md)
and `src/common.h`. Brand assets are generated under `press/assets/` (see
[`brand-guide.md`](brand-guide.md)).

## Quick facts

| Item | Value |
|---|---|
| Name | Arremon (formerly Minnow) |
| Version | See [GitHub Releases](https://github.com/Sean-Khorasani/Arremon/releases) and `src/common.h` |
| What it is | Compact, event-driven C11 web server and reverse proxy for Linux |
| License | Apache License 2.0 |
| Repository | <https://github.com/Sean-Khorasani/Arremon> |
| Website | <https://sean-khorasani.github.io/Arremon/> (published from `website/`) |
| Contact | GitHub issues/discussions (see [`SUPPORT.md`](../SUPPORT.md)); private security reports via [`SECURITY.md`](../SECURITY.md) |

Core capabilities include HTTP/1.1, HTTP/2, HTTP/3 over QUIC, TLS 1.2/1.3
with mbedTLS or OpenSSL backends, FastCGI, WebSocket/SSE, API gateway
features, native C modules, sandboxed WebAssembly filters, zero-downtime
reloads, and the `llm_guard` module and example for selected OWASP LLM01 and
LLM02 risks plus MCP policy.

## Contents

| File | Use |
|---|---|
| [`boilerplate.md`](boilerplate.md) | 25-, 50- and 100-word descriptions |
| [`fact-sheet.md`](fact-sheet.md) | Detailed facts, features, release contents and limitations |
| [`brand-guide.md`](brand-guide.md) | Press edition of naming, voice, colors, logo and asset guidance (canonical: [`docs/BRAND.md`](../docs/BRAND.md)) |
| [`release-notes-0.8.1.md`](release-notes-0.8.1.md) | 0.8.1 release notes, including the Minnow rename (historical release document) |

## Assets

Generated brand assets live under `press/assets/` (see
[`brand-guide.md`](brand-guide.md)):

- logos/wordmarks: `logo-mark.svg`, `logo-mark-dark.svg`, `logo-wordmark.svg`,
  `logo-wordmark-dark.svg`; PNG icons and `favicon.ico`;
- `social-preview.png` (1280×640), `architecture.svg`,
  `guardrail-architecture.svg`;
- `benchmark-throughput.svg` / `.png` generated from the committed measured
  data in `docs/papers/data/bench.json`;
- live screenshots under `screenshots/` and `demo.gif` captured from local
  Arremon examples.

Regenerate deterministic assets with `python3 scripts/build_press_assets.py`
and recapture screenshots with `sh scripts/capture_screenshots.sh` (requires
Chrome and a built `./arremon` plus modules).

## Editorial notes

- Describe Arremon accurately as a compact, event-driven C11 web server and
  reverse proxy for Linux. Do not present it as the fastest server or claim
  benchmark results without citing [`docs/BENCHMARKS.md`](../docs/BENCHMARKS.md)
  and its methodology and limitations.
- The `llm_guard` module is a deterministic, rule-based heuristic layer that
  targets selected OWASP LLM01 and LLM02 risks and adds MCP method/tool/header
  policy. It is not an ML classifier, a complete OWASP LLM Top 10 solution, an
  MCP authorization server, or a multi-provider AI gateway router.
- SoftHSM, when mentioned, is a PKCS#11 crypto simulator (software), not
  hardware. Arremon's PKCS#11 path is intended for hardware security modules
  that expose a PKCS#11 shared library, such as Thales/SafeNet Luna,
  Bull/Eviden and Utimaco.
- The repository does not claim a third-party security audit, commercial
  support, awards, customers or user metrics. Do not invent them.
