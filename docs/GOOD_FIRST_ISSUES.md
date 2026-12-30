# Good First Issue Ideas

These are concrete, self-contained tasks suitable for new contributors. Before
starting, comment on or open the corresponding issue so work is not
duplicated. Follow [CONTRIBUTING.md](../CONTRIBUTING.md).

1. **Add HTTP/3 + TLS smoke test to `test/http3_probe.py`** — cover one simple
   static GET and one proxy route on an OpenSSL QUIC-capable build; document
   skipped backends clearly.
2. **Docker Compose recipe for static site + TLS termination** — add a tested
   example under `examples/` or `packaging/docker/` using the documented config
   syntax, with healthcheck and stop verification.
3. **Homebrew formula audit** — verify `packaging/homebrew/arremon.rb` builds
   from the tagged source tarball on Linuxbrew/macOS where supported; report
   any compatibility gaps honestly.
4. **AUR/Nix/Alpine packaging verification** — test one recipe in a clean
   container/env, document build dependencies and update
   `packaging/README.md`.
5. **Expand `llm_guard` benign regression cases** — add 10–20 harmless prompts
   (cooking, coding, security education) and verify zero false positives in
   `examples/llm-guard/scripts/probe.py` (keep matrix at 18 core cases; add a
   separate optional benign corpus test).
6. **Add a config linter mode/doc** — document common `arremon -t` error
   messages and fixes; add tests only if behavior changes.
7. **More module examples** — create a minimal external native module template
   under `sdk/` with a Makefile, manifest generation and test.
8. **WASM guest tutorial** — expand `sdk/examples/rust-filter` README with a
   step-by-step build/load/test walkthrough and expected output.
9. **Benchmark harness comparator plugin** — add support for an optional
   Caddy/H2O binary path in `scripts/bench_compare.py` while preserving
   no-fabrication behavior when absent.
10. **Accessibility audit of website** — keyboard navigation, contrast,
    focus states and screen-reader landmarks for `website/assets/`.
11. **Docs link/example CI** — add tests checking that every `examples/*`
    README port and script path exists, and all docs links resolve.
12. **Prometheus dashboard example** — add a Grafana dashboard JSON for
    Arremon metrics (`arremon_up`, module and gateway counters) under
    `examples/` or `docs/`.
13. **Migration recipe: nginx `location`/`proxy_pass` patterns** — add tested
    Arremon equivalents for common nginx snippets with caveats.
14. **Package/manpage consistency check** — script verifying installed binary
    version, `arremon.8` paths and config defaults stay in sync.
