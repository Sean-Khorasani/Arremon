# Testing Minnow

This document describes the test gates, what each one covers, and the
optional external tools used by the broader QA runner.

## Quick reference

| Command | Scope | Needs |
|---|---|---|
| `make test` | Full integration suite: HTTP/1.1, TLS, HTTP/2, HTTP/3, QUIC, gateway, logging, caching, ops, probes, module system probe, example smoke tests, ML-KEM/ML-DSA KATs | `python3`, `node`, `curl`, `openssl` CLI, `fuser`; ports `18080–18262`, `3000`/`9000` and example ports `8093`, `8097`, `8099`, `9111`, `9112` free |
| `make modules` | Build first-party modules + `.manifest` files into `build/modules/`; set `MODULE_SIGNING_KEY` to Ed25519-sign manifests (run automatically by `make test`); `make module-wasm` builds only the sandboxed wasm host | C compiler, optional libssl/libcrypto, libpcre2-8, libdl; OpenSSL >= 3 for optional signing |
| `make module-wasmtime` | Optional wasmtime 49 / WASI 0.3 component + Proxy-Wasm helper (`build/modules/libminnow_wasmtime.so`) and Rust component/Proxy-Wasm fixtures (`build/wasm/*.wasm`) | Rust/Cargo, targets `wasm32-wasip2` and `wasm32-unknown-unknown`, crates.io or populated cargo cache |
| `scripts/generate_sbom.sh out.json ./minnow build/modules` | Generate a CycloneDX-style SBOM covering the core binary, modules, signature metadata and linked shared libraries | `python3` |
| `python3 test/module_probe.py ./minnow` | Module ABI/loader/signed-manifest checks, LB/cache-disk/cache-policy/session-Redis/SCGI/uWSGI/AJP provider modules, OIDC browser Authorization Code + PKCE flow (PKCE, state/nonce, AEAD cookies, Redis sessions, logout, replay/tamper/error cases), optional ModSecurity dlopen bridge (mock libmodsecurity3 fixture: URI/request-body/response-body 403 rules, detect mode, allow_path, metrics, missing library/rules diagnostics), Vault/file/env secret providers, cross-worker shared rate limiter (limits, reset, detect mode, metrics, multi-worker), wt_proxy config/handler registration (WebTransport stream/data path exercised by `test/http3_probe.py`), two-phase multi-worker reload, async pause/resume/timeout, WAF HTTP + TLS MITM (legacy + structured active/passive rules, JSON deny/headers, JSONL audit and Prometheus metrics), HTTP/2, streamed H2 request-body relay to proxy/FastCGI (chunked/trailers, declared length, 512 KiB flow control, FastCGI incremental + fallback), Basic/OIDC/LDAP auth, non-blocking forward-auth, PKCS#11/SoftHSM (sign/verify, keygen, public-key export and external EC/RSA TLS keys on OpenSSL builds), external-key handshake offload (event-loop responsiveness, TLS 1.2/1.3, timeout cleanup, inline fallback), kTLS (kernel TX activation on supported build/kernel, large-file SSL_sendfile, userspace fallback), OTel, Brotli/Zstd codecs, regex, sandboxed WASM filter host (MVP interpreter guests, capability denial, traps, validation, binary reload; optional wasmtime component/WASI 0.3 async+streaming hooks, `.cwasm` AOT cache/direct load, hot reload/rollback, Proxy-Wasm adapter when `make module-wasmtime` was run), HTTP/2 module client (h2c/TLS ALPN h2, pooling, HPACK/dynamic-table updates, flow control, streaming/trailers, GOAWAY/retry, cancel/timeout, CA verification), SHM arena/metrics/trace/audit observability APIs, ACME module issuance | `python3`, `cryptography`, `PyJWT`, `h2`; optional `softhsm2-util`, `pkcs11-tool`, `openssl` CLI, Go/Pebble |
| `make test-hardening` | P7 hardening smoke: deterministic ASan/UBSan fuzz-lite (HTTP/2/3/QUIC/gateway/modcfg), clang static analysis across core + modules, valgrind module load/unload/reload leak check, ThreadSanitizer async/admin module smoke | `clang`, `valgrind`, `gcc`/TSan on x86_64, system OpenSSL headers; individual stages report skips when unavailable |
| `make test-codecs` | Standalone codec and data-structure unit tests (HPACK, HTTP/2, QPACK, HTTP/3, DEFLATE, SIMD, memory pools, gateway, resolver, QUIC recovery, QUIC) | C compiler |
| `make test-pq`, `make test-dsa` | ML-KEM / ML-DSA known-answer tests against the NIST ACVP vector subset | C compiler |
| `sh test/static_analysis.sh` | Clang Static Analyzer over all C sources (zero-warning gate) | `clang` |
| `sh test/asan_probe.sh` | Builds an ASan/UBSan server and exercises static + gateway paths | `gcc`, OpenSSL headers |
| `python3 test/examples_probe.py ./minnow` | Smoke-tests `examples/core-only` (static, `/healthz`, `/metrics`, 404, graceful stop), `examples/with-modules` (public allow_path, Basic auth 401/200, WAF 403, shared rate limit 429, stop) and `examples/proxy-pool-cache` (disk-cached GET, `.mfc` persistence, least_conn distribution, stop) | `python3`, `curl`, `fuser` (start/stop scripts also build modules on demand) |
| `sh examples/pkcs11-hsm/scripts/probe.sh` | End-to-end PKCS#11/SoftHSM lab (77 checks): copied Janus token store + 7 tokens on distinct slots, Minnow keygen for ECDSA/ML-DSA, manual CSR → demo CA → X.509 HSM import (same CKA_ID), ACME bootstrap/renewal from local Pebble with HSM keys, X.509 objects in HSM, webapp TLS on 8443–8446 (EC and ML-DSA), active/passive WAF blocking/alerting + ML-DSA WAF TLS, SOC JSONL logs, Prometheus metrics | OpenSSL ≥ 3.5 CLI, OpenSSL dev headers for Minnow, Go + `third-party/pebble`, `pkcs11-tool`, `curl`, Python 3; ports 8443–8446, 9443–9445, 9100, 14020, 15002, 15020, 15003, 18090 (does not run under `make test`; run explicitly) |
| `sh examples/third-party-waf/scripts/probe.sh` | Third-party WAF offload lab (156 checks): SoftHSM tokens/keys/certs + HSM public keys match X.509 certs, 5 HSM external-key TLS listeners serving expected certs, 15-case vulnerability matrix proving direct app vulnerabilities + both ModSecurity 3 and OWASP Coraza active block and detect-only allow/audit with CRS 4.32 + custom rules, benign flows through all listeners, built-in UI/test-console API, JSONL audit/access logs, SOC summary and Prometheus metrics | OpenSSL-backend Minnow build, OpenSSL CLI/dev headers, C/C++/CMake/autoconf + Go 1.26 for libmodsecurity/libcoraza build if cache absent (cached under `local/third-party-waf/`), shared `examples/pkcs11-hsm/hsm` SoftHSM runtime, `pkcs11-tool`, `curl`, Python 3; ports 9200, 10443–10447, 18092 (not run under `make test`; run explicitly) |
| `python3 test/session_features_probe.py ./minnow` | WAF, error pages, keep-alive cap, route rate limit/mirror, admin token, log rotation, shutdown grace, config hardening, framing validation, HTTP/2 push | `python3` |
| `sh test/run_qa.sh ./minnow` | Full QA catalog (see below) | `python3`, plus optional tools |
| `bash test/acme_probe.sh` | Local ACME/PKI simulation (Pebble + ML-DSA CA + certificate serving) | Go, OpenSSL ≥ 3.5 for PQ serving; see `docs/ACME.md` |
| `make fuzz` | Deterministic + seed-mutated parser stress harness with ASan/UBSan | `gcc` |
| `make fuzz-libfuzzer FUZZ_SECONDS=30` | libFuzzer target over parsers, config, WS, DEFLATE, addresses and gateway | `clang` |
| `make fuzz-afl` | Builds the AFL++ target (`fuzz_target_afl`; run with `afl-fuzz`) | AFL++ |
| `make check` | `make` + `make test` + static analysis + ASan/UBSan | All of the above except fuzzers |

Live tests start their own Minnow processes with temporary configurations and
stop them on exit. `make test` uses fixed ports (starting at `18080`, with
TLS on `18095`, `18098` and QUIC/HTTP/3 on higher ports); the
session-features, ACME and QA probes use ephemeral ports or their own fixed
ports. Stop any other Minnow instance before running the integration suite.

## Integration suite (`make test`)

`test/run_tests.sh` copies `minnow.conf` into a temporary directory, enables
a Node proxy backend and a Python FastCGI responder, and runs a long series
of curl/Python/OpenSSL checks covering:

- static files, caching and revalidation, conditional requests, ranges,
  `Expect: 100-continue`, chunked uploads and request-smuggling rejection;
- reverse proxy, FastCGI, SSE and WebSocket routes;
- TLS 1.2/1.3, SNI virtual hosts, session resumption, mTLS/CRL, OCSP stapling,
  certificate compression, ECH, HTTP/2 and HTTP/3/QUIC (backend-gated);
- API gateway authentication, rate limits, HMAC signing and transforms;
- logging formats, rotation, runtime control, privilege drop, chroot and
  config validation;
- the probes below, plus the ML-KEM and ML-DSA known-answer tests.

The final line is `passed: N failed: 0`; the suite exits nonzero on any
failure. The 0.8 tree runs 1,036 checks on this host (752 core/example + 284
module checks) when the optional wasmtime/Proxy-Wasm helper and fixtures are
built with `make module-wasmtime`; without that optional helper the suite runs
1,010 checks (752 core/example + 258 module checks, with one explicit skip for
the optional component/Proxy-Wasm checks). The 16 example-project checks come
from `test/examples_probe.py` (core-only, with-modules, proxy-pool-cache).

## Codec and property tests

`make test-codecs` builds and runs the standalone C unit tests:

| Test | Covers |
|---|---|
| `test/test_hpack_h2` | RFC 7541 HPACK and RFC 9113 HTTP/2 frame codecs |
| `test/test_qpack` | QPACK encoder/decoder |
| `test/test_http3` | HTTP/3 framing and stream state |
| `test/test_deflate` | DEFLATE/zlib/gzip implementation |
| `test/test_simd` | Runtime-dispatched header scanning |
| `test/test_memory` | Slab/pool allocators |
| `test/test_gateway` | Gateway HMAC signing and transforms |
| `test/test_resolver` | Backend hostname resolver |
| `test/test_quic_recovery` | QUIC loss recovery and CUBIC |
| `test/test_quic`, `test/test_quic_crypto` | QUIC transport and TLS integration |

`test/test_properties.py` (Hypothesis, run by the QA runner) checks URL
percent-decoding, traversal safety, response framing and HMAC signing against
a live server. `test/install_qa_tools.sh` installs Hypothesis and `h2spec`
into user locations.

## Probe scripts

Each probe is self-contained and prints `PASS`/`FAIL`-style lines:

| Script | Scope |
|---|---|
| `test/endpoint_probe.py` | Built-in `health_path` and Prometheus `metrics_path` endpoints (including `minnow_build_info{version="..."}`) |
| `python3 test/module_bench_gate.py ./minnow` | Module performance gate: static 1 KiB header-filter overhead ratio (median of alternating wrk runs) and 100 live config/module reload cycles with zero failed client requests against `test/module_bench_gates.json` | `wrk` (optional; hot-reload check runs without it) |
| `test/examples_probe.py` | Runs the standalone `core-only`, few-module `with-modules` and provider-module `proxy-pool-cache` examples through their start/stop scripts |
| `test/module_probe.py` | Hot-pluggable module system: manifest/signature/unsigned checks and Ed25519 trust store, admin `module list --json`/`info`/`validate`/`load`/`unload`/`reload` (all-worker SHM overlay, worker-kill restart recovery, config use of admin-loaded modules), `geoip` CIDR/geo-label policy + reload/deny/invalid-CIDR checks, `log_http` asynchronous JSON webhook log sink + header validation, `lb_policy` least-conn/active-count/hash/unknown-policy checks, `cache_disk` persistence/restart/flush and `cache_policy` Cache-Control/Set-Cookie/Vary checks, `session_redis` GET/SET/DEL/TTL/AUTH/offload non-blocking/error/TLS-verify checks through host `session_get/set/delete` (`test_session` fixture), OIDC browser Authorization Code + PKCE flow against a mock IdP (PKCE challenge exchange, ID-token validation, claim headers, state replay/tamper rejection, logout, nonce mismatch, Redis-backed sessions), optional ModSecurity `dlopen` bridge against a mock libmodsecurity3 fixture (URI/request-body/response-body blocking, detect mode, allow_path, Prometheus metrics, missing library/rules errors), optional real `libcoraza` module checks (URI/query/request-body/response-body blocking, allow_path, audit JSONL, Prometheus metrics, detect mode, missing library; gated on `local/third-party-waf/prefix/lib/libcoraza.so`), secret provider `file:`/`env:`/`vault:` resolution against a mock Vault server, `ratelimit_shared` fixed-window limits/reset/detect/allow_path/metrics/multi-worker checks, `wt_proxy` config and handler registration, `scgi`/`uwsgi`/`ajp` upstream protocol GET/POST header/query/body/status/config-validation checks (plus module list JSON metadata), header/response hooks, AUTHN registration and UPSTREAM phase deny, cross-worker shared KV incr/set/get/delete/reload persistence, STREAM phase HTTP/1.1+HTTP/2 SSE body rewriting and bidirectional WebSocket frame rewriting with payload resize (HTTP/1.1 and HTTP/2 extended CONNECT), REQUEST_BODY non-buffered HTTP/2 DATA-frame rewrite and deny, streamed HTTP/2 request-body relay to proxy (chunked+trailers, declared-length, 512 KiB flow control, module REQUEST_BODY filtering) and FastCGI (incremental STDIN + no-Content-Length fallback), TLS_HELLO SNI site/certificate selection and OpenSSL ALPN override, two-phase multi-worker config/module reload plus abort-on-stage-failure, async request pause/resume over HTTP/1.1 and HTTP/2 with event-loop responsiveness, deny and module_timeout 504 paths, WAF request/response rewriting and TLS-terminating HTTPS-upstream (MITM) reverse-proxy inspection, HTTP/2 WAF hooks, Basic/OIDC/JWT/LDAP auth, non-blocking forward-auth sidecar, PKCS#11 SoftHSM sign/verify and external EC/RSA TLS-key handshakes (OpenSSL builds), external-key handshake offload fixture (`modules/test_crypto`) covering event-loop responsiveness, TLS 1.2/1.3 handshakes, keep-alive, timeout cleanup and inline fallback, kTLS enabled/fallback plus large-file `SSL_sendfile`, OTel collector export, Brotli/Zstd codec modules, regex rewrite/deny, WASM filter host (assembled fixture modules covering i32/i64/memory self-test, request/response header/body/KV/respond hostcalls, capability allowlist denial, fuel-trap containment, compile-time unknown-import/memory-cap/malformed validation, binary hot reload and failed reload rollback), host HTTP/2 client (`http_request_ex` against a local Python `h2` server: h2c/TLS ALPN h2, connection pooling and stream-id reuse, 300 KiB upload/download flow control, SETTINGS header-table shrink/grow, GOAWAY/stale retry, RST recovery, streaming callbacks/trailers, cancellation/callback abort/timeout, CA verify and untrusted rejection), host observability (SHM arena alloc/free/reuse/exhaustion, multi-worker shared counter/spinlock, shared counter/gauge/histogram metrics on `/metrics`, W3C trace extract/generate/inject + spans, audit JSONL, reload persistence), ACME module HTTP-01 issuance |
| `test/session_features_probe.py` | `deny_ip`/`deny_path`, `error_page`, `strict_host`, `max_requests_per_conn`, `route_rate_limit`, `route_mirror`, `admin_token`, `log_rotate_*`, `shutdown_grace`, config hardening (negative sizes, unset `${ENV}` secrets, oversized unix paths), backend `Content-Length` framing, HTTP/2 push |
| `test/ops_probe.py` | `user`/`group`, `chroot`, `pid_file`, sd_notify readiness/reload/shutdown, fail-closed validation |
| `test/ops_pause_probe.py` | Manual smoke test for runtime control pause/drain/resume/quit against a server on port 18091 |
| `test/priv_probe.py` | Root-only privilege drop/chroot in a user namespace (skips without unshare) |
| `test/cache_probe.py` | Pre-fork cache preload and copy-on-write serving |
| `test/gzip_probe.py` | Dynamic gzip, `Accept-Encoding` negotiation, `.br`/`.zst`/`.gz` sidecars, variant ETags |
| `test/dict_probe.py` | RFC 9842 dictionary transport (`.dcb`/`.dcz`) |
| `test/h2_probe.py` | Wire-level HTTP/2 multiplexing, flow control, abuse cases |
| `test/http_semantics_probe.py` | RFC 9110 preconditions and ranges over HTTP/1.1, h2c and h2 TLS |
| `test/tls_probe.py`, `test/tls_reload_probe.py` | SNI, ALPN, resumption; live certificate/key/OCSP reload |
| `test/mtls_probe.py` | Client-certificate modes, CRL revocation, per-SNI policy |
| `test/cert_comp_probe.py` | RFC 8879 certificate compression (backend-gated) |
| `test/ech_probe.py` | ECH configuration and handshake (OpenSSL ≥ 4) |
| `test/quic_udp_probe.py`, `test/quic_tls_probe.py` | QUIC UDP ingress and QUIC TLS interop |
| `test/http3_probe.py`, `test/aioquic_probe.py` | HTTP/3 client suite (compiled `test/h3_client.c`; includes incremental streamed request-body uploads to proxy with chunked+trailers and 512 KiB flow control, FastCGI incremental STDIN, and async module pause/resume with event-loop responsiveness, deny response, `module_timeout` 504 plus health check, and paused-request cleanup on client disconnect) and aioquic interop |
| `test/gateway_probe.py` | API keys, rate limits, HMAC signing, transforms over HTTP/1.1, HTTP/2 and HTTP/3 |
| `test/logging_probe.py` | JSON logging, SIGHUP rotation, async queue under backpressure |
| `test/upload_cache_probe.py` | `100-continue`, chunked bodies, smuggling and cache-control overrides |
| `test/dns_probe.py` | Backend DNS resolution and fail-closed validation |
| `test/sse_probe.py`, `test/ws_probe.py` | SSE passthrough and WebSocket frame tunnels |
| `test/perf_suite.py`, `test/stability_probe.py` | Throughput snapshots; slowloris, timeouts, reloads, pause/drain and resource-lease soak |
| `test/bench_matrix.py`, `test/bench_regression.py`, `test/compare_probe.py` | Benchmark matrix, baseline regression gate, nginx/Caddy comparison |
| `test/leak_probe.py` | Valgrind leak check |
| `test/ocsp_probe.py` | Automatic OCSP stapling (OpenSSL build): local responder, `tls_ocsp_staple auto`, fail-closed startup |
| `test/acme_c_probe.py` | Built-in ACME client (OpenSSL build): issues a certificate against Pebble and verifies chain/SAN/key |
| `test/dependency_scan.py` | OSV lookup for vendored/system dependency versions |

## Full QA runner

```sh
sh test/run_qa.sh ./minnow
```

Runs, in order: `make test-codecs`, `fuzz_lite`, libFuzzer (short),
AFL++ (when installed), Hypothesis properties, h2spec conformance, perf
suite, stability probe, benchmark matrix, benchmark regression, nginx/Caddy
comparison, Valgrind leak check, ASan/UBSan probe, ACME simulation, Clang
Static Analyzer and the OSV dependency scan. A step whose prerequisite tool
is missing is reported as `QA-SKIP`; a failing step is `QA-FAIL` and the
runner exits nonzero.

Environment:

- `FUZZ_SECONDS` — libFuzzer duration (default 5 in QA);
- `QA_BENCH_COUNT` — request count for the benchmark regression gate
  (default 807);
- `OPENSSL_PREFIX` — OpenSSL install used by the ASan build and ACME probe.

The benchmark regression gate compares against `test/bench_baseline.json`,
which was recorded with a stripped OpenSSL-backend build. Run the gate with an
OpenSSL build (for example `make TLS_BACKEND=openssl`) for an apples-to-apples
result; an mbedTLS build lacks QUIC and differs in binary size. The ACME
simulation step needs Go and is skipped when the toolchain is absent.

## ACME and PKI simulation

`bash test/acme_probe.sh` starts the vendored Pebble CA, an optional ML-DSA
CA, a Minnow challenge server and TLS serving instances, and issues
classical and post-quantum certificates through `test/acme-client`. See
[`ACME.md`](ACME.md) for prerequisites, phases, ports and direct client
usage.

## Fuzzing

- `test/fuzz_lite.c` (`make fuzz`) runs random and seed-mutated inputs
  through the HTTP/1, HPACK, HTTP/2, QPACK, HTTP/3, QUIC and recovery codecs
  with ASan/UBSan. Usage: `./test/fuzz_lite [iterations]`.
- `test/fuzz_target.c` is the persistent harness for libFuzzer and AFL++. The
  first input byte selects the target (`byte % 12`): 0 HTTP/1, 1 HPACK,
  2 HTTP/2, 3 QPACK, 4 HTTP/3, 5 QUIC, 6 recovery, 7 config parser, 8
  WebSocket handshake, 9 DEFLATE, 10 address parsing, 11 gateway.
  - `make fuzz-libfuzzer FUZZ_SECONDS=30` runs libFuzzer.
  - `make fuzz-afl` builds `test/fuzz_target_afl`; run it under `afl-fuzz`
    (the QA runner does this for a few seconds when AFL++ is installed).
  - `test/fuzz-corpus/` holds small seed inputs for the HTTP/1, chunked,
    HTTP/2, JSON and POST paths; pass it to libFuzzer
    (`./test/fuzz_target -max_total_time=30 test/fuzz-corpus`).

## Release checks

`make release` builds the stripped release variants, example bundles, zip
archives and (when `dpkg-deb`/`rpmbuild` are installed) distribution packages
under `release/`, smoke-testing each binary. `scripts/build_deb.sh` and
`scripts/build_rpm.sh` produce the packages from the current tree (both
default to the version in `src/common.h`, or take an explicit second
argument) and write them to `release/<platform>/packages/`.
`release/SHA256SUMS` lists checksums for all archives and packages.

Release verification: `RELEASE_DIR=/tmp/out scripts/build_releases.sh` builds all variants, smoke-tests the twelve example bundles (`core-only`, `modular-static`, `embedded-waf`, `third-party-waf`, `pkcs11-hsm`, `tls-pq-demo`, `dict-delta-demo`, `zero-downtime-reload`, `static-site`, `web-app`, `api-gateway`, `reverse-proxy`), builds full `.deb`/`.rpm` packages (binary, modules, manifests and public headers) plus `minnow-minimal` packages (core binary, config and man page only), and writes zipped archives plus `SHA256SUMS` including package checksums. The modular-static bundle includes `auth_basic`/`waf`/`ratelimit_shared` libraries and manifests next to the fully static mbedTLS binary; its `start.sh` exports `MF_MODULE_DIR` to the bundled `modules/` directory. `make` strips the core binary by default (~1.24 MB on x86_64); `make KEEP_SYMBOLS=1` keeps symbols for debugging.

Individual package variants can also be built directly: `bash scripts/build_deb.sh mbedtls 0.8` (full) and `MINNOW_VARIANT=minimal bash scripts/build_deb.sh mbedtls 0.8` (minimal); the RPM script uses the same `MINNOW_VARIANT=minimal` switch. Container definitions are split the same way: `Dockerfile` is the minimal core image and `Dockerfile.full` copies `build/modules/` and `include/minnow/` and sets `MF_MODULE_DIR=/usr/local/lib/minnow/modules`.
