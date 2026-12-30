# Contributing to Arremon

Thanks for helping improve Arremon. This project is a compact C11 Linux web
server/reverse proxy with optional native modules, a WebAssembly filter host,
examples and release bundles. Contributions of code, docs, tests, benchmarks,
examples, packaging and careful bug reports are welcome.

By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Quick development setup

Requirements: Linux with `gcc`/`clang`, `make`, Python 3, `curl`; optional:
OpenSSL dev headers, `libpcre2-dev`, Node.js, Rust/Cargo for WASM backends.

```sh
make                       # core binary ./arremon (vendored mbedTLS)
make modules               # build/modules/libarremon_mod_*.so + manifests
make test                  # core + module + example suites
sh examples/llm-guard/scripts/probe.sh   # 43-check LLM/MCP lab probe
```

Optional checks:

```sh
make test-codecs
sh test/static_analysis.sh
sh test/asan_probe.sh
python3 scripts/build_website.py --strict
python3 scripts/check_site_links.py website/dist
python3 scripts/check_docs_links.py
```

## Guidelines

- **Core stays small and dependency-light.** Do not add third-party runtime
  dependencies to the core binary. Optional libraries belong in modules.
- **C style:** C11, compile cleanly with the project's `-Wall -Wextra`, avoid
  unbounded allocations/recursion, handle partial I/O, preserve fail-closed
  configuration semantics and free resources on every error path.
- **Security:** parse untrusted input with bounds checks; never log secrets;
  add regression tests for parser/framing/security fixes. See
  [SECURITY.md](SECURITY.md).
- **Module ABI:** changes to `include/arremon/` must preserve the append-only
  ABI compatibility rules documented in [docs/ABI.md](docs/ABI.md); update
  `docs/MODULES.md` and add module probes when adding directives/features.
- **Docs and examples:** keep commands runnable from the repository root,
  use `arremon`/`arremon.conf` naming (except historical Minnow references in
  migration notes), verify relative links, and update examples/README counts
  when adding/removing examples.
- **Benchmarks:** only publish measured results from reproducible commands;
  record hardware, build flags, load generator and limitations. Do not
  fabricate competitor numbers.
- **Generated assets:** website/press/PDF generators live in `scripts/`;
  update the generator rather than hand-editing generated output when
  practical.

## Pull requests

1. Open an issue first for major features or ABI/behavior changes.
2. Keep PRs focused; add tests and docs in the same change.
3. Describe what changed, why, how it was tested, and platform/TLS backend.
4. Ensure `make test` passes (or explain environment-specific skips).
5. Do not include ignored caches, secrets, private keys or generated
   `local/`, `build/`, `release/` or `website/dist/` contents.

Small documentation fixes and new examples are great first contributions.
Good starting points are listed in
[docs/GOOD_FIRST_ISSUES.md](docs/GOOD_FIRST_ISSUES.md).

## Commit and licensing

By contributing, you agree your contributions are licensed under the
Apache License 2.0 (see [LICENSE](LICENSE)). Do not add code or assets without
compatible licensing. Include attribution in [NOTICE](NOTICE) or
`third-party/README.md` for new third-party components.
