---
title: "Arremon Artifact Appendix"
subtitle: "Build, Verification and Evidence Guide"
date: "December 2026"
---

# Arremon Artifact Appendix

**Version:** the Arremon release under test  
**Repository:** <https://github.com/Sean-Khorasani/Arremon> · **License:** Apache-2.0 ([`LICENSE`](../../LICENSE))

## Abstract

This appendix describes the Arremon software artifact: its contents, environment requirements, build and test commands, the mapping from report claims to executable evidence, and reproducibility caveats. It is intended for reviewers and operators who want to rebuild the core, exercise the optional modules and examples, or reproduce the documented verification results. The artifact is the source tree at the release under test; it is not a frozen virtual-machine image.

## 1. Artifact Contents

| Path | Contents |
|---|---|
| `src/` | Core server, HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS adapters, crypto (ML-KEM, ML-DSA, Keccak), gateway, proxy/FastCGI, logging, module kernel |
| `include/arremon/` | Public module ABI headers (`abi.h`, `module.h`, `host.h`, `http.h`, `config.h`, `crypto.h`, `protocol.h`, `observability.h`) |
| `modules/` | First-party optional modules: `waf`, `llm_guard`, `pkcs11`, `acme`, auth modules, WAF bridges, codecs, cache/session/upstream providers, WebAssembly host, and test fixtures |
| `sdk/` | `wit/arremon-filter.wit`, Rust component template, JavaScript workflow outline and SDK documentation |
| `docs/` | Architecture, configuration, module, ABI, WASM, operations, ACME, testing, benchmark documentation and these papers |
| `examples/` | Twenty-three runnable examples, including `core-only`, `with-modules`, `proxy-pool-cache`, `llm-guard`, `janus`, `pkcs11-hsm`, `third-party-waf` and `zero_downtime_reload` |
| `test/` | Integration/protocol probes, fuzzers, fixtures, property tests, sanitizer/static-analysis scripts and the QA runner |
| `scripts/` | Release builder, packaging, SBOM generator, manifest signer, ACME provisioning, systemd unit |
| `bench/`, `docs/BENCHMARKS.md` | Benchmark harnesses, baseline metadata and documented methodology/results |

Entry documentation: [`README.md`](../../README.md), [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md), [`docs/ABI.md`](../ABI.md), [`docs/WASM.md`](../WASM.md), [`docs/MODULES.md`](../MODULES.md), [`docs/OPERATIONS.md`](../OPERATIONS.md), [`docs/TESTING.md`](../TESTING.md), [`docs/BENCHMARKS.md`](../BENCHMARKS.md).

## 2. Environment Requirements

- **Core:** Linux (epoll, non-blocking sockets, `sendfile`), a C11 compiler (`gcc` or `clang`), `make` and standard build tools. The default build uses vendored mbedTLS 3.6.5; `TLS_BACKEND=openssl` builds against system OpenSSL or `OPENSSL_PREFIX`.
- **Main tests/examples:** Python 3, Node.js, `curl`, OpenSSL CLI, `fuser` and free loopback ports (the main suite starts at 18080); unavailable optional dependencies are detected and explicitly skipped.
- **Optional modules/WASM:** module libraries (for example `libpcre2-dev`, OpenSSL headers); Rust/Cargo plus `wasm32-wasip2`/`wasm32-unknown-unknown` targets for `make module-wasmtime`.
- **Optional hardening/release:** Clang, Valgrind, GCC ThreadSanitizer and OpenSSL headers; `dpkg-deb`/`rpmbuild` for packages.
- **Example-specific:** `examples/llm-guard` needs only Python 3 stdlib, `curl` and `fuser`; `examples/pkcs11-hsm` requires OpenSSL 3.5+ tooling, Go for local Pebble ACME, `pkcs11-tool` and the bundled SoftHSM 2.7.0 PKCS#11 simulator; `examples/third-party-waf` additionally needs or builds `libmodsecurity3` and `libcoraza`; `examples/janus` requires the separate Janus CryptoBOM checkout plus Go, Node.js/Docker (or PostgreSQL) and optional SoftHSM2 for its PKCS#11 mode. SoftHSM is a PKCS#11 crypto simulator, not hardware; operators may substitute a market HSM exposing a PKCS#11 shared library, such as SafeNet/Gemalto Luna, Bull/Eviden or Utimaco, after adapting paths, tokens and PINs.

## 3. Build and Test Commands

```sh
# Core build (stripped by default; KEEP_SYMBOLS=1 retains symbols)
make
make TLS_BACKEND=openssl
make modules
make module-wasm          # optional sandboxed WebAssembly host
make module-wasmtime      # optional wasmtime 49 component/Proxy-Wasm helper

# Primary verification
make test                 # integration + module/example probes + PQ KATs
make test-codecs          # standalone codec/data-structure/gateway/resolver/QUIC tests
make test-pq              # ML-KEM known-answer tests
make test-dsa             # ML-DSA known-answer tests
make test-hardening       # fuzz-lite, static analysis, Valgrind, TSan smoke

# Focused probes
python3 test/module_probe.py ./arremon
python3 test/examples_probe.py ./arremon
sh test/asan_probe.sh
sh test/static_analysis.sh
sh test/run_qa.sh ./arremon

# Example probes
sh examples/llm-guard/scripts/probe.sh
sh examples/pkcs11-hsm/scripts/probe.sh
sh examples/third-party-waf/scripts/probe.sh
```

The LLM/MCP guardrail probe (`examples/llm-guard/scripts/probe.sh`) runs a 43-check end-to-end verification over the 18-case matrix across direct, enforce and observe listeners (54 matrix expectation cells), checking configuration validation, startup/health/UI, JSON-aware redaction, MCP policy, backend call counters, audit JSONL secrecy/validity, Prometheus counters, custom rules and clean shutdown. It exits nonzero on any failed expectation. The PKCS#11/SoftHSM and third-party WAF probes are normally run explicitly rather than as part of `make test` because of their external prerequisites.

## 4. Claims-to-Evidence Map

| Claim in the papers | Evidence / command |
|---|---|
| Core binary runs without modules; core static/cache/health/metrics/admin work | `make`, `sh examples/core-only/start.sh`, `python3 test/examples_probe.py ./arremon` |
| Stable ABI v1.14 with manifest/signature verification and all-worker reload transactions | `include/arremon/abi.h`, `docs/ABI.md`, `python3 test/module_probe.py ./arremon`, `make test-hardening` |
| Hot-pluggable modules and provider interfaces (WAF, auth, PKCS#11, cache, codecs, etc.) | `make modules`, `sh examples/with-modules/start.sh`, `sh examples/proxy-pool-cache/start.sh`, `test/module_probe.py` |
| Sandboxed WebAssembly backends (MVP interpreter, WASI 0.3 component, Proxy-Wasm) with deny-by-default capabilities | `make module-wasm`, `make module-wasmtime`, WASM cases in `test/module_probe.py`, `docs/WASM.md`, `sdk/wit/arremon-filter.wit` |
| LLM01/LLM02 guardrails, MCP policy, enforce/observe modes, audit and metrics | `sh examples/llm-guard/scripts/probe.sh` (43 checks; 18-case × 3-listener matrix) |
| TLS/mTLS/CRL/OCSP, ACME HTTP-01, external PKCS#11 TLS keys and handshake offload | TLS/ACME probes and `test/module_probe.py`; `examples/pkcs11-hsm` (SoftHSM simulator lab); `docs/ACME.md` |
| Third-party WAF integration (ModSecurity, Coraza, OWASP CRS 4.32) with HSM TLS | `examples/third-party-waf` setup/start/probe; optional `test/module_probe.py` when libraries are installed |
| Zero-downtime reloads under load | `sh examples/zero_downtime_reload/reload-demo.sh`; `test/module_bench_gate.py` live reload cycles (see `docs/BENCHMARKS.md`) |
| Bounded parsing and request-smuggling rejection | `make test`; `test/upload_cache_probe.py`; `test/session_features_probe.py` backend framing checks |
| Hardening: fuzzing, sanitizers, static analysis, leaks/races | `make test-hardening`, `sh test/asan_probe.sh`, `sh test/static_analysis.sh`, `test/fuzz_lite.c`, `test/fuzz_target.c` |
| Documented benchmark figures (quoted with caveats) | `docs/BENCHMARKS.md`, `test/bench_matrix.py`, `test/bench_probe.py`, `test/module_bench_gate.py` |
| Release integrity: four binary variants, 13 example bundles, SHA256SUMS, SBOM, packages | `make release` / `scripts/build_releases.sh`, `scripts/generate_sbom.sh`, `scripts/sign_module_manifest.sh` |

## 5. Reproducibility Notes and Known Caveats

1. **Version and state:** results correspond to the release under test. Record the git commit, version from `src/common.h` and build environment when archiving; generated artifacts (`build/`, `release/`, example `runtime/`, logs) are not the source of truth.
2. **Ports and cleanup:** suites use fixed loopback ports and start/stop their own servers. Stop other instances first and do not run two suites concurrently; use example stop scripts to clean up interrupted runs.
3. **Optional dependencies:** missing tools/libraries cause explicit skips, not silent passes. `make test` prerequisites differ from the PKCS#11, third-party WAF, wasmtime and release suites; install them deliberately for full coverage.
4. **Benchmarks:** documented measurements came from one virtualised WSL2 x86_64 host over loopback with an OpenSSL 4.1.1 zlib build; absolute numbers are not portable, closed-loop tail latencies are not coordinated-omission corrected, and the single-client 1 MiB `ab` result is client-bound. Re-run the harnesses rather than treating quoted figures as guarantees.
5. **Examples vs. production:** `examples/llm-guard` uses synthetic secrets and a deterministic mock backend; its guard is heuristic. `examples/pkcs11-hsm` and the third-party WAF labs include deliberately vulnerable applications, demo CAs, local Pebble ACME, fixed test PINs and SoftHSM (a PKCS#11 crypto simulator, not hardware). Never expose these labs to untrusted networks. Production HSM deployments should use hardware exposing a PKCS#11 library with proper PIN/token management.
6. **WASM helper:** component and Proxy-Wasm cases need `make module-wasmtime` and the Rust targets; without the helper, interpreter-only configurations still work and other backends fail configuration compile with a diagnostic. `.cwasm` AOT artifacts must come from trusted paths.
7. **Network-dependent checks:** OSV dependency scanning and some optional QA stages require network access; unavailable stages skip. CI fuzz durations are short (for example 30 seconds of libFuzzer in the workflow), so passing CI is a regression signal rather than proof of absence of defects.
8. **License:** source is Apache-2.0; vendored mbedTLS is Apache-2.0. Individual examples or optional dependencies may carry their own licenses or require separate installations.

## References

- [`README.md`](../../README.md), [`CHANGELOG.md`](../../CHANGELOG.md), [`LICENSE`](../../LICENSE), [`SECURITY.md`](../../SECURITY.md)
- [`docs/TESTING.md`](../TESTING.md), [`docs/BENCHMARKS.md`](../BENCHMARKS.md), [`docs/OPERATIONS.md`](../OPERATIONS.md)
- [`examples/README.md`](../../examples/README.md), [`examples/llm-guard/README.md`](../../examples/llm-guard/README.md), [`examples/pkcs11-hsm/README.md`](../../examples/pkcs11-hsm/README.md), [`examples/third-party-waf/README.md`](../../examples/third-party-waf/README.md)
