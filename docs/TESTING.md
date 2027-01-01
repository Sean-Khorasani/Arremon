# Testing Arremon

Arremon includes unit, integration, protocol, module, example and release
verification suites. Tests start their own temporary server instances and use
loopback ports; stop any other Arremon or example servers before running them.

## Test commands

| Command | Scope | Requirements |
|---|---|---|
| `make test` | Main integration suite, module and example probes, PQ known-answer tests | Python 3, Node.js, `curl`, OpenSSL CLI, `fuser`, free loopback ports |
| `make modules` | Build first-party modules and manifests into `build/modules/`; set `MODULE_SIGNING_KEY` to sign manifests | C compiler and optional module libraries |
| `make module-wasm` | Build the optional sandboxed WebAssembly host module | C compiler |
| `make module-wasmtime` | Build optional wasmtime 49 / WASI 0.3 component and Proxy-Wasm helper plus test fixtures | Rust/Cargo and `wasm32-wasip2`/`wasm32-unknown-unknown` targets |
| `make test-hardening` | Sanitizer fuzz-lite, static analysis, Valgrind module lifecycle and ThreadSanitizer smoke tests | Clang, Valgrind, GCC/TSan, OpenSSL headers; unavailable stages report skips |
| `make test-codecs` | Standalone codec, data-structure, gateway, resolver and QUIC tests | C compiler |
| `make test-pq`, `make test-dsa` | ML-KEM and ML-DSA known-answer tests against NIST ACVP vectors | C compiler |
| `sh test/static_analysis.sh` | Clang Static Analyzer gate over core and modules | Clang |
| `sh test/asan_probe.sh` | ASan/UBSan build and live request probe | GCC and OpenSSL headers |
| `python3 test/examples_probe.py ./arremon` | Smoke tests for standalone and modular examples | Python 3, `curl`, `fuser` |
| `sh test/run_qa.sh ./arremon` | Extended QA runner (see below) | Tools for each stage; unavailable stages are skipped |
| `make check` | Build, `make test`, static analysis and ASan probe | Combined prerequisites |
| `make release` | Stripped release binaries, example bundles, packages and checksums | Build and packaging tools |
| `sh scripts/docker_smoke.sh all` | Builds and smoke-tests minimal, full, LLM-guard and OpenSSL production container images (`openssl` alone runs the OpenSSL capability, module and TLS 1.3 checks) | Docker Engine, `openssl` CLI, Python 3, `curl` |

`make test` uses fixed loopback ports starting at `18080` (plus backend and
example ports). Do not run two suites concurrently on the same host. Optional
dependencies are detected at runtime; tests that require unavailable tools
report explicit skip messages rather than failing silently.

## Main integration suite

`test/run_tests.sh` prepares temporary configuration, a Node.js backend and a
Python FastCGI responder, then runs checks covering:

- static files, cache revalidation, conditional requests, ranges,
  `Expect: 100-continue`, chunked uploads and request-smuggling rejection;
- reverse proxy, FastCGI, SSE and WebSocket routes;
- TLS 1.2/1.3, SNI virtual hosts, session resumption, mTLS/CRL, OCSP stapling,
  certificate compression, ECH, HTTP/2 and HTTP/3/QUIC (backend-gated);
- API gateway authentication, rate limits, HMAC signing and transforms;
- logging formats and rotation, runtime control, privilege drop, chroot and
  configuration validation;
- module system, request pipeline and protocol hook checks;
- ML-KEM and ML-DSA known-answer tests.

The suite prints a final `passed: N failed: 0` line and exits nonzero on any
failure.

## Module and protocol probes

| Command | Scope |
|---|---|
| `python3 test/module_probe.py ./arremon` | Module ABI, manifests/signatures, lifecycle and reload transactions, filter phases, async/timeout behavior, WAF and third-party WAF bridges, auth modules, PKCS#11/SoftHSM and external-key TLS, handshake offload, kTLS, HTTP/2 module client, shared memory/metrics/trace/audit APIs, codecs, regex, WebAssembly hosts and ACME module |
| `python3 test/session_features_probe.py ./arremon` | Access controls, error pages, keep-alive limits, route rate limits/mirror, admin token, log rotation, shutdown grace, config hardening, framing validation and HTTP/2 server push |
| `python3 test/grpc_proxy_probe.py ./arremon` | HTTP/2 upstream (`h2c://`/`h2s://`) gRPC-style streaming: incremental responses and trailers, bidirectional request streaming with flow control and request trailers, buffered fallback, TLS ALPN h2 and mTLS client certificates |
| `python3 test/core_audit_probe.py ./arremon` | Core control-plane audit: `core_audit 1` admin command and `config_reload` records, admin token redaction, hash-chain verification (`scripts/verify-audit-log.py`) and tamper detection, dump-config round-trip |
| `python3 test/endpoint_probe.py` | Built-in health and Prometheus metrics endpoints, including `arremon_build_info` |
| `python3 test/h2_probe.py` | Wire-level HTTP/2 multiplexing, flow control and abuse handling |
| `python3 test/http_semantics_probe.py` | HTTP preconditions and ranges over HTTP/1.1, h2c and h2 TLS |
| `python3 test/tls_probe.py`, `test/tls_reload_probe.py` | SNI, ALPN, resumption and live certificate/key/OCSP reload |
| `python3 test/mtls_probe.py` | Client-certificate policy, CRL revocation and per-SNI policy |
| `python3 test/cert_comp_probe.py`, `test/ech_probe.py` | RFC 8879 certificate compression and ECH (OpenSSL builds) |
| `python3 test/quic_udp_probe.py`, `test/quic_tls_probe.py` | QUIC UDP ingress and TLS interop |
| `python3 test/http3_probe.py`, `test/aioquic_probe.py` | HTTP/3, streaming uploads, trailers, WebSocket/WebTransport and aioquic interop |
| `python3 test/gateway_probe.py` | API keys, rate limits, HMAC signing and transforms over HTTP/1.1, HTTP/2 and HTTP/3 |
| `python3 test/logging_probe.py` | JSON logging, SIGHUP rotation and async queue backpressure |
| `python3 test/upload_cache_probe.py` | `100-continue`, chunked bodies, smuggling checks and cache controls |
| `python3 test/dns_probe.py` | Backend DNS resolution and fail-closed validation |
| `python3 test/sse_probe.py`, `test/ws_probe.py` | SSE passthrough and WebSocket tunnel behavior |
| `python3 test/gzip_probe.py`, `test/dict_probe.py` | Compression negotiation, sidecars and RFC 9842 dictionary transport |
| `python3 test/cache_probe.py`, `test/priv_probe.py` | Cache preload and privilege drop/chroot behavior |
| `python3 test/ops_probe.py`, `test/ops_pause_probe.py` | Service supervision, pid file, systemd notifications and pause/drain/resume |
| `python3 test/ocsp_probe.py`, `test/acme_c_probe.py` | OCSP stapling and built-in ACME client against local CAs |
| `python3 test/perf_suite.py`, `test/stability_probe.py` | Throughput snapshots, slowloris, timeouts, reload and resource-lease soak tests |

## Example verification

The examples have self-contained start/stop scripts and dedicated
verification probes:

```sh
# Standalone and modular examples
python3 test/examples_probe.py ./arremon

# Embedded Arremon WAF lab (browser matrix backend and active/passive modes)
sh examples/embedded-waf/scripts/start.sh
sh examples/embedded-waf/scripts/stop-all.sh

# LLM/MCP guardrail lab: OWASP LLM01/LLM02 + MCP policy matrix, audit, metrics
sh examples/llm-guard/scripts/probe.sh

# PKCS#11/SoftHSM lab: HSM TLS, manual CA, local ACME, active/passive WAF
sh examples/pkcs11-hsm/scripts/probe.sh

# Third-party WAF lab: ModSecurity + OWASP Coraza + CRS 4.32 + HSM TLS
sh examples/third-party-waf/scripts/probe.sh
```

The LLM/MCP guardrail probe uses only Python 3, `curl` and `fuser`; it starts
and stops the mock backend plus direct/enforce/observe listeners, runs the
18-case matrix (54 expectation checks), verifies blocked requests never reach
the backend, checks audit JSONL contains no synthetic secrets, verifies
Prometheus counters and confirms clean shutdown. It is also exercised by the
release bundle smoke test. CI's build-test jobs install SoftHSM2 and
`pkcs11-tool` so `test/module_probe.py` exercises the PKCS#11 provider and
external-key TLS handshakes (on the OpenSSL job) in addition to the standalone
HSM lab above. The PKCS#11 and third-party WAF probes require
OpenSSL 3.5+ tooling, Go for the local Pebble ACME CA, the bundled SoftHSM
runtime and `pkcs11-tool`; the third-party WAF probe also needs or builds
`libmodsecurity3` and `libcoraza`. These examples are normally run explicitly
rather than as part of `make test`.

## Standalone tests and property tests

`make test-codecs` builds and runs:

| Test | Scope |
|---|---|
| `test/test_hpack_h2` | RFC 7541 HPACK and RFC 9113 HTTP/2 frame codecs |
| `test/test_qpack` | QPACK encoder/decoder |
| `test/test_http3` | HTTP/3 framing and stream state |
| `test/test_deflate` | DEFLATE/zlib/gzip |
| `test/test_simd` | Runtime-dispatched header scanning |
| `test/test_memory` | Slab/pool allocators |
| `test/test_gateway` | Gateway HMAC signing and transforms |
| `test/test_resolver` | Backend hostname resolver |
| `test/test_quic_recovery` | QUIC loss recovery and CUBIC |
| `test/test_quic`, `test/test_quic_crypto` | QUIC transport and TLS integration |

`test/test_properties.py` uses Hypothesis to test URL percent-decoding,
traversal safety, response framing and HMAC signing against a live server.

## QA runner

```sh
sh test/run_qa.sh ./arremon
```

The QA runner executes, in order:

1. `make test-codecs`
2. deterministic fuzz-lite
3. short libFuzzer and AFL++ runs when installed
4. Hypothesis property tests
5. `h2spec` conformance checks when installed
6. performance and stability probes
7. benchmark matrix and regression checks
8. Valgrind leak check
9. ASan/UBSan probe
10. local ACME simulation
11. Clang Static Analyzer
12. dependency/OSV scan

Each stage prints `QA-PASS`, `QA-SKIP` or `QA-FAIL`; the runner exits nonzero
on failure. Relevant environment variables:

- `FUZZ_SECONDS` — libFuzzer duration (default 5 in the QA runner);
- `QA_BENCH_COUNT` — request count for benchmark regression checks;
- `OPENSSL_PREFIX` — OpenSSL installation used by ASan and ACME checks.

## Fuzzing

- `test/fuzz_lite.c` (`make fuzz`) runs deterministic and seed-mutated inputs
  through HTTP/1, HPACK, HTTP/2, QPACK, HTTP/3, QUIC, recovery, config parser,
  WebSocket handshake, DEFLATE, address parsing and gateway paths under
  ASan/UBSan. Usage: `./test/fuzz_lite [iterations]`.
- `test/fuzz_target.c` is the persistent libFuzzer/AFL++ harness. The first
  input byte selects the target (`byte % 12`): HTTP/1, HPACK, HTTP/2, QPACK,
  HTTP/3, QUIC, recovery, config parser, WebSocket handshake, DEFLATE,
  address parsing or gateway.
- `make fuzz-libfuzzer FUZZ_SECONDS=30` runs libFuzzer.
- `make fuzz-afl` builds `test/fuzz_target_afl`; run it with `afl-fuzz`.
- `test/fuzz-corpus/` contains seed inputs for the HTTP/1, chunked, HTTP/2,
  JSON and POST paths.

## ACME and PKI simulation

`bash test/acme_probe.sh` starts the vendored Pebble CA, an optional ML-DSA
CA, Arremon challenge and TLS serving instances, and an ACME client under
`test/acme-client`. It verifies issuance, renewal, negative cases, certificate
reload and post-quantum serving. See [`ACME.md`](ACME.md) for prerequisites,
ports and direct client usage.

## Release verification

`scripts/build_releases.sh` (or `make release`) builds four stripped binary
variants, creates and smoke-tests thirteen self-contained example bundles,
builds full and minimal `.deb`/`.rpm` packages when `dpkg-deb`/`rpmbuild` are
available, produces zip archives and writes checksums:

```sh
RELEASE_DIR=/tmp/arremon-release scripts/build_releases.sh
```

Covered release checks include:

- binary CLI, HTTP ranges, gzip, conditional requests, h2c, HTTPS, admin
  control and graceful shutdown for every variant;
- self-contained bundle start/stop, UI/API, WAF, LLM/MCP guardrail matrix,
  TLS/HSM/ACME and example lifecycle checks;
- full package contents (binary, modules, manifests, public headers) and
  minimal package contents (binary, config, man page);
- `unzip -t` archive integrity and `SHA256SUMS` checksums for archives and
  packages.

Package scripts can also run independently:

```sh
bash scripts/build_deb.sh mbedtls
ARREMON_VARIANT=minimal bash scripts/build_deb.sh mbedtls
bash scripts/build_rpm.sh mbedtls
ARREMON_VARIANT=minimal bash scripts/build_rpm.sh mbedtls
```

Both default to the version in `src/common.h` when no version argument is
given (an explicit version can still be passed as the second argument). The minimal packages install only the core binary, default
configuration and man page; the full packages also install modules, manifests
and public headers.

### Verifying a downloaded release

The GitHub release publishes the binary variants, example bundles,
`.deb`/`.rpm` packages, `SHA256SUMS`, and a combined CycloneDX SBOM
(`arremon-x.y.z-SBOM.json` + `.sha256`; replace `x.y.z` with the downloaded
release version). Download all assets into one directory and verify:

```sh
sha256sum -c SHA256SUMS
sha256sum -c arremon-x.y.z-SBOM.json.sha256
```

Inside a local `release/` tree produced by `scripts/build_releases.sh`:

```sh
sh scripts/verify_release.sh release
sh scripts/build_sbom_release.sh release   # combined SBOM + sidecar checksum
```

Each binary variant directory also contains `SBOM.json` generated by
`scripts/generate_sbom.sh`; `scripts/build_sbom_release.sh` combines assets
into the top-level `arremon-x.y.z-SBOM.json` with a `.sha256` sidecar, and
`scripts/build_releases.sh` emits/refreshes that SBOM at the end of a build.

`verify_release.sh` checks every `SHA256SUMS` entry (including packages under
`release/linux-x86_64/packages`), validates zip integrity, verifies the
binary variants report the source version, confirms both Debian and both RPM
packages carry the source version, checks release README/version text and confirms
the llm-guard bundle contains `app/lab_cases.py` and
`libarremon_mod_llm_guard.so`.

The docs exports can be rebuilt/revalidated with:

```sh
sh scripts/build_papers.sh                 # docs/papers/pdf/*.html|pdf (5 papers)
sh scripts/build_handbook.sh               # versioned handbook under build/docs-package/
sh scripts/build_docs_package.sh           # handbook + papers + zip bundle
```

PDF validation checks the `%PDF` header, minimum size and (via `pdftotext` or
`pypdf` when available) extractable text; the generated docs package is written
under the git-ignored `build/` directory.

### Package repository helpers

`scripts/build_apt_repo.sh [packages-dir] [out-dir]` builds a flat apt
repository (`dists/stable/main/binary-amd64/Packages[.gz]` and `Release`) from
release `.deb` files using `dpkg-scanpackages` and `gzip`. Set `APT_SIGN_KEY`
to a GPG key id to also create `Release.gpg`/`InRelease`. Example client
entry (for a local directory):

```text
deb [trusted=yes] file:///path/to/out stable main
```

`scripts/build_rpm_repo.sh [rpm-dir] [out-dir]` copies `.rpm` files and runs
`createrepo_c` (set `RPM_SIGN_KEY` to sign packages with `rpmsign` first).
Generated repository output is not committed.

Packaging recipes under [`packaging/`](../packaging/README.md) cover Homebrew
(Linux), AUR, Alpine (experimental), Nix (root `flake.nix` +
`packaging/nix/default.nix`), Snap and Flatpak manifests. Validate recipe
syntax with `ruby -c packaging/homebrew/arremon.rb`,
`bash -n packaging/aur/PKGBUILD`, `bash -n packaging/alpine/APKBUILD` and a
YAML parser for the Snap/Flatpak manifests before submitting to any registry;
only GitHub release assets and in-repo build scripts are published by the
project today.

### Upgrade, uninstall and reproducible builds

- **Debian/RPM:** upgrade with `dpkg -i arremon_<version>_amd64.deb` or
  `rpm -Uvh arremon-<version>-1.x86_64.rpm` (use the `arremon-minimal` package
  for core-only). Remove with `dpkg -r arremon` / `rpm -e arremon` (or the
  minimal package name). Review `/etc/arremon/arremon.conf` before restarting
  the service; package upgrades replace installed binaries/modules/man pages
  and leave operator configuration review to the administrator.
- **From source:** `make && make modules && sudo make install PREFIX=/usr/local`.
  There is no `make uninstall` target; remove the installed files listed by
  `make install` (`bin/arremon`, `etc/arremon/`, `lib/arremon/`,
  `include/arremon/`, docs and man page) or use a staging `DESTDIR` with
  `make install DESTDIR=/tmp/stage PREFIX=/usr` when packaging.
- **Reproducible builds:** pass `SOURCE_DATE_EPOCH` (the Makefile forwards it
  as `__SOURCE_DATE_EPOCH__`), pin compiler/toolchain and run
  `scripts/build_releases.sh` with fixed `JOBS` and inputs; release archives are
  built deterministically from the checked-out tree, while bundled third-party
  runtimes (Pebble/SoftHSM/ModSecurity/Coraza) depend on their cached sources
  and build tooling. Record tool versions and compare artifact hashes when
  reproducing; no bit-for-bit reproducibility guarantee is claimed across
  arbitrary toolchains or base images.
