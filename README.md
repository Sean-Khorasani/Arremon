# Arremon

**A compact C11 web server and reverse proxy for modern protocols.**

[![Release](https://img.shields.io/github/v/release/Sean-Khorasani/Arremon)](https://github.com/Sean-Khorasani/Arremon/releases/latest)
[![License Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-38b26a)](LICENSE)
[![CI](https://github.com/Sean-Khorasani/Arremon/actions/workflows/ci.yml/badge.svg)](https://github.com/Sean-Khorasani/Arremon/actions/workflows/ci.yml)
[![Docs](https://github.com/Sean-Khorasani/Arremon/actions/workflows/docs.yml/badge.svg)](https://github.com/Sean-Khorasani/Arremon/actions/workflows/docs.yml)
[![Docker](https://github.com/Sean-Khorasani/Arremon/actions/workflows/docker.yml/badge.svg)](https://github.com/Sean-Khorasani/Arremon/actions/workflows/docker.yml)
[![Website](https://img.shields.io/badge/website-sean--khorasani.github.io%2FArremon-6ea8fe)](https://sean-khorasani.github.io/Arremon/)

Arremon is an event-driven web server and reverse proxy written in C11 for Linux.
One small binary provides HTTP/1.1, HTTP/2 (h2/h2c), HTTP/3 over QUIC (on
QUIC-capable OpenSSL builds), TLS 1.2/1.3 via vendored mbedTLS or OpenSSL,
static delivery with a bounded cache, reverse proxy, FastCGI, WebSocket/SSE,
API-gateway features, runtime control, zero-downtime reloads and optional
native modules, WebAssembly filters and sidecars.

Arremon was formerly named [Minnow](docs/MIGRATION-MINNOW.md); see the
migration notes and [CHANGELOG](CHANGELOG.md) for rename and release history.
The repository includes the `llm_guard` module and a runnable OWASP
LLM01/LLM02 + MCP guardrail lab.

**Website:** <https://sean-khorasani.github.io/Arremon/> ·
**Docs:** [docs/](docs/) · **Tutorials:** [docs/tutorials/](docs/tutorials/) ·
**Comparisons:** [docs/COMPARISONS.md](docs/COMPARISONS.md) ·
**Blog:** [docs/blog/](docs/blog/) · **Papers:** [docs/papers/](docs/papers/) ·
**Press kit:** [press/](press/README.md) ·
**Download:** [latest release](https://github.com/Sean-Khorasani/Arremon/releases/latest)

## Features

| Area | Capabilities |
|---|---|
| **Protocols** | HTTP/1.1, HTTP/2 (h2/h2c, RFC 9218 priorities, RFC 8441 WebSocket), HTTP/3 over QUIC v1, WebSocket, SSE streaming, WebTransport draft-17 |
| **Static delivery** | Bounded in-memory cache, `sendfile()` and HTTP/2/3 streaming, byte ranges, conditional requests, precompressed sidecars, RFC 9842 dictionary transport |
| **Compression** | Built-in gzip/DEFLATE; optional dynamic Brotli/Zstandard through modules; precompressed `.br`/`.zst`/`.gz` sidecars |
| **Application offload** | HTTP(S) reverse proxy with WebSocket/Upgrade pass-through, HTTP/2 (`h2c`) upstreams, FastCGI, module-provided SCGI/uWSGI/AJP, WebSocket tunnels, SSE passthrough, route mirroring |
| **API gateway** | API keys, per-IP/API-key/client rate limits, HMAC-SHA256 request signing with replay protection, request/response header and body transforms |
| **LLM/MCP guardrails** | Native `llm_guard` module: OWASP LLM01 prompt-injection rules, LLM02 sensitive-data redaction with valid JSON, MCP method/tool/header policy, enforce/observe modes, audit JSONL and metrics |
| **TLS and PKI** | Vendored mbedTLS or OpenSSL backends, SNI, ALPN, mTLS/CRL, OCSP stapling, ML-KEM and ML-DSA, ECH, certificate compression, ACME HTTP-01, HSM/PKCS#11 external keys |
| **Operations** | Multi-site virtual hosting, admin Unix socket, pause/drain, live log-level changes, atomic config/module reloads, certificate-change reloads, systemd notifications, graceful shutdown |
| **Extensibility** | Hot-pluggable native C modules with verified manifests/signatures, sandboxed WebAssembly filters (MVP interpreter, WASI 0.3 components, Proxy-Wasm), external authorization sidecars |
| **Reliability** | Bounded request parsing, fail-closed configuration validation, request-smuggling defenses, predictable resource limits |

## Quick start

Requirements: Linux (epoll, nonblocking sockets, `sendfile`), C11 compiler
(`gcc`/`clang`) and `make`. Python 3, Node.js, `curl` and OpenSSL CLI are
needed only for examples/tests.

```sh
# Core binary with vendored mbedTLS 3.6.5 (stripped by default)
make

# Optional first-party modules and manifests -> build/modules/
make modules

# Validate and run the default configuration (http://localhost:8080)
./arremon -t arremon.conf
./arremon arremon.conf
```

Other build variants:

```sh
make TLS_BACKEND=openssl                         # system OpenSSL (production TLS profile)
make TLS_BACKEND=openssl OPENSSL_PREFIX=/path    # custom OpenSSL (3.5+/4.x for QUIC/ECH/ML-KEM/HSM)
./arremon --tls-features                         # print actual backend capabilities
```

For internet-facing/production edge deployments (HTTP/3, OCSP stapling, ECH,
ML-KEM/ML-DSA, kTLS, PKCS#11/HSM keys), build the OpenSSL profile; the default
vendored mbedTLS build is the minimal self-contained option. See
[`docs/TLS_PROFILES.md`](docs/TLS_PROFILES.md) for the capability matrix,
OpenSSL 3.5+/4.x quick start, FIPS/HSM guidance and Docker caveats.

The core binary runs without modules. Optional native modules are loaded from
`module_dir` only when referenced by a `module <name> { ... }` configuration
block.

### Docker and Compose

```sh
# Minimal core-only image (multi-stage build, non-root UID 10001)
docker build -t arremon:x.y.z .
docker run --rm -p 8080:8080 --read-only --tmpfs /tmp arremon:x.y.z

# Full modules image
docker build -f Dockerfile.full -t arremon:x.y.z-full .
docker run --rm -p 8080:8080 --read-only --tmpfs /tmp \
  --tmpfs /var/lib/arremon/modules:rw,nosuid,nodev,size=16m,uid=10001,gid=10001,mode=0700 \
  arremon:x.y.z-full

# OpenSSL production image (OpenSSL 3.5+, QUIC/OCSP/ML-DSA/kTLS, HSM-ready modules)
docker build -f Dockerfile.openssl -t arremon:x.y.z-openssl .
docker run --rm -p 8080:8080 --read-only --tmpfs /tmp \
  --tmpfs /var/lib/arremon/modules:rw,exec,nosuid,nodev,size=16m,uid=10001,gid=10001,mode=0700 \
  arremon:x.y.z-openssl

# Compose recipes
docker compose up --build                                    # minimal :8080
docker compose -f docker-compose.full.yml up --build        # modules :8081
docker compose -f docker-compose.llm-guard.yml up --build   # guardrail lab :8100-8102
docker compose -f docker-compose.openssl.yml up --build     # OpenSSL production :8082
```

GHCR images are built by [`.github/workflows/docker.yml`](.github/workflows/docker.yml)
for `ghcr.io/sean-khorasani/arremon` (`x.y.z`, `x.y.z-full`,
`x.y.z-llm-guard`, `x.y.z-openssl` and `latest` variants) once the workflow has run on GitHub.
Replace `x.y.z` in the examples with the release version you want to build or pull.
See [`docs/DOCKER.md`](docs/DOCKER.md) for mounting configs, read-only
deployments, healthchecks, multi-arch notes and publishing details, and
[`scripts/docker_smoke.sh`](scripts/docker_smoke.sh) for local build/smoke
checks.

### LLM/MCP guardrail lab in one minute

```sh
make modules
sh examples/llm-guard/scripts/start.sh
# dashboard: enforce http://localhost:8100 · observe :8101 · direct :8102
sh examples/llm-guard/scripts/probe.sh     # 43 checks, 18-case matrix
sh examples/llm-guard/scripts/stop-all.sh
```

The module detects selected prompt-injection and sensitive-data patterns,
redacts JSON responses while keeping valid JSON, enforces MCP method/tool
policy and emits audit/metrics. It is a transparent heuristic
defense-in-depth layer, not a guarantee against every attack. See
[`examples/llm-guard/README.md`](examples/llm-guard/README.md) and
[`docs/tutorials/llm-mcp-guardrail.md`](docs/tutorials/llm-mcp-guardrail.md).

### Download binaries and packages

The [latest release](https://github.com/Sean-Khorasani/Arremon/releases/latest)
publishes Linux x86_64 and arm64 binary variants (vendored mbedTLS and OpenSSL
builds), self-contained example bundles (including `llm-guard`), `.deb`/`.rpm`
packages, `SHA256SUMS`, a keyless-signed `SHA256SUMS.sigstore.json` bundle and
BuildKit/SLSA provenance attestations, plus a combined CycloneDX SBOM
(`arremon-x.y.z-SBOM.json`) with a `.sha256` sidecar. Tag pushes run the
`.github/workflows/release.yml` workflow (build, smoke-test, attest, checksum,
cosign-sign and publish). Verify downloads with
`sha256sum -c SHA256SUMS` and `sha256sum -c arremon-x.y.z-SBOM.json.sha256`
(replace `x.y.z` with the downloaded release version); see
[`docs/TESTING.md`](docs/TESTING.md) for release verification and
`scripts/verify_release.sh`. Packaging recipes for Homebrew, AUR, Alpine, Nix,
Snap/Flatpak and local apt/yum repositories live under
[`packaging/`](packaging/README.md). A combined CycloneDX SBOM is built by
`scripts/build_sbom_release.sh` and attached to the release.

## Configuration

Configuration is line-oriented text with `#` comments. Global directives set
defaults; `server { ... }` blocks define virtual hosts. `include <path|glob>`
loads additional files. Relative paths resolve against the config file
directory.

```nginx
workers 2
max_connections 1024
admin_listen /run/arremon/admin.sock
log_file /var/log/arremon/access.log

server {
    listen 0.0.0.0:8080
    server_name example.com
    root /var/www/example
    index index.html
    health_path /healthz
    metrics_path /metrics
}
```

Process-wide directives (`workers`, `max_connections`, `shutdown_grace`,
`admin_listen`, `admin_token`, logging, privilege, module search paths and TLS
offload settings) are global-only. Configuration and module errors fail closed
with `path:line` diagnostics; `./arremon -t` validates config and TLS material
before deployment, and `--dump-config` prints effective core configuration
without module secrets. Complete directive reference:
[`docs/CONFIG.md`](docs/CONFIG.md).

## Operations

The server binary is also the admin control client for the mode-0600 Unix
socket:

```sh
./arremon status example.com
./arremon stats
./arremon pause example.com        # new requests return 503
./arremon resume example.com
./arremon log_level debug
./arremon cache flush [site]
./arremon reload [path]
./arremon module list --json
./arremon quit
```

Reloads are staged and applied at safe points without dropping active
connections; configuration, certificate/key/CRL/OCSP material and module
generations update live, while process-wide settings (listeners, worker count,
cache/timing limits, TLS policy) require a restart. See
[`docs/OPERATIONS.md`](docs/OPERATIONS.md) for runtime control, logging, audit
events, health/metrics, systemd, privilege drop/chroot, graceful shutdown and
capacity planning.

## TLS, PKI and ACME

Arremon supports two TLS backends behind a common interface:

| Backend | ML-KEM | ML-DSA | OCSP stapling | mTLS/CRL | QUIC/HTTP/3 | ECH | kTLS |
|---|---|---|---|---|---|---|---|
| Vendored mbedTLS 3.6.5 | Yes | No | No | Yes | No | No | No |
| System OpenSSL 3.x | No | No | Yes | Yes | No | No | Kernel-dependent |
| OpenSSL 3.5+ / 4.x | Yes | Yes | Yes | Yes | Yes | OpenSSL 4+ | Kernel-dependent |

External private keys can live in PKCS#11 tokens through the generic
crypto-provider interface (`tls_key pkcs11:...` on OpenSSL builds), with
external-key handshake offload on a per-worker offload pool and kTLS where
supported. The repository examples use SoftHSM, a PKCS#11 crypto simulator,
not hardware; production deployments can use market HSMs exposing PKCS#11
shared libraries such as SafeNet/Gemalto Luna, Bull/Eviden or Utimaco after
adapting paths, tokens and PINs.

ACME HTTP-01 serving, automatic certificate reload, renewal hooks and the
built-in ACME client are documented in [`docs/ACME.md`](docs/ACME.md).
[`examples/pkcs11-hsm/`](examples/pkcs11-hsm/README.md) provides a complete
local PKCS#11/ACME/WAF lab.

## Modules and extensions

Native modules compile against the public C ABI in
[`include/arremon/`](include/arremon/) (ABI v1.14, append-only within major
version 1). Signed/hashed manifests are verified before loading in workers;
config and module reloads use an all-worker staged transaction. The optional
`wasm` module provides a dependency-free MVP interpreter, a WASI 0.3 Component
Model backend and Proxy-Wasm compatibility with capability allowlists;
`extproc` forwards authorization decisions to an external HTTP service.

First-party modules include: `waf`, `llm_guard`, `modsecurity`, `coraza`,
`acme`, `pkcs11`, `oidc`, `auth_basic`, `auth_ldap`, `extproc`, `otel`,
`secret_vault`, `ratelimit_shared`, `regex`, `geoip`, `log_http`, `lb_policy`,
`cache_disk`, `cache_policy`, `session_redis`, `scgi`, `uwsgi`, `ajp`,
`wt_echo`, `wt_proxy`, `codec_brotli`, `codec_zstd` and `wasm`.

References: [`docs/MODULES.md`](docs/MODULES.md),
[`docs/ABI.md`](docs/ABI.md), [`docs/WASM.md`](docs/WASM.md),
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`sdk/README.md`](sdk/README.md).

## Examples and tutorials

Twenty-three runnable examples live under [`examples/`](examples/README.md), each
with a README, configuration and start/stop scripts. Recommended entry points:
[`core-only`](examples/core-only/README.md),
[`with-modules`](examples/with-modules/README.md),
[`proxy-pool-cache`](examples/proxy-pool-cache/README.md),
[`embedded-waf`](examples/embedded-waf/README.md),
[`llm-guard`](examples/llm-guard/README.md),
[`janus`](examples/janus/README.md),
[`third-party-waf`](examples/third-party-waf/README.md),
[`pkcs11-hsm`](examples/pkcs11-hsm/README.md) and
[`tls_pq_demo`](examples/tls_pq_demo/README.md).

The 14 tested cookbook guides under [`docs/tutorials/`](docs/tutorials/)
cover static VPS deployment, fronting Python/Go/Node apps, reverse proxy for
Node/Python/Ruby/PHP, Docker Compose, TLS/ACME, PKCS#11 HSMs, WAF
(ModSecurity/Coraza), WebSocket/SSE/HTTP3, WASM filters, LLM/MCP guardrails,
systemd operations, Kubernetes basics, fronting Janus CryptoBOM with Arremon
and an nginx migration cheatsheet. For enterprise/multi-tenant topology,
TLS/HSM and operations guidance see [`docs/ENTERPRISE.md`](docs/ENTERPRISE.md).
Examples and some lab apps are intentionally synthetic/vulnerable teaching
material — never expose them to untrusted networks.

## Comparisons and migration

Honest engineering notes compare Arremon with nginx, Caddy, HAProxy and
Envoy/Traefik, including when not to use Arremon:
[`docs/COMPARISONS.md`](docs/COMPARISONS.md),
[`docs/comparisons/`](docs/comparisons/), and the migration guides
[`docs/comparisons/migration-nginx.md`](docs/comparisons/migration-nginx.md)
and [`docs/comparisons/migration-caddy.md`](docs/comparisons/migration-caddy.md).
Historical Minnow → Arremon rename notes are in
[`docs/MIGRATION-MINNOW.md`](docs/MIGRATION-MINNOW.md).

## Testing, benchmarks and papers

```sh
make test                                   # integration + module/example probes
make test-hardening                         # sanitizers/static analysis where available
sh examples/llm-guard/scripts/probe.sh      # 43-check guardrail lab probe
sh scripts/verify_release.sh release        # release archive/checksum/SBOM check
python3 scripts/build_website.py --strict   # build static site
python3 scripts/check_site_links.py website/dist
python3 scripts/check_docs_links.py
```

- [`docs/TESTING.md`](docs/TESTING.md) — suites, probes, fuzzing, release
  verification and prerequisites.
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) — methodology, workload matrix
  and results; the reproducible benchmark harness is
  [`scripts/bench_compare.py`](scripts/bench_compare.py) with raw measured data
  in [`docs/papers/data/`](docs/papers/data/) and the report at
  [`docs/papers/benchmark-report.md`](docs/papers/benchmark-report.md).
- Papers: [`whitepaper`](docs/papers/whitepaper.md),
  [`security whitepaper`](docs/papers/security-whitepaper.md),
  [`ABI/WASM paper`](docs/papers/abi-wasm-paper.md) and
  [`artifact appendix`](docs/papers/artifact-appendix.md). No peer review,
  publication or acceptance is claimed. PDF/HTML exports are built by
  `scripts/build_papers.sh`; `scripts/build_handbook.sh` and
  `scripts/build_docs_package.sh` assemble handbook artifacts.

## Architecture and source layout

A supervising master binds listeners, preloads the startup static cache,
supervises workers and coordinates all-worker transactions without executing
module code. Workers run a nonblocking event loop for network I/O, protocol
state machines, filters and timers, plus an admin control thread and optional
loader/offload pool. Shared memory holds configuration generations, site
state, metrics, rate-limit/replay state, module arena/KV and transaction
acknowledgements using fixed-layout offsets rather than shared pointers.

```text
include/arremon/   Public module ABI headers
modules/           First-party modules and test fixtures
src/               Core server, protocols, TLS adapters, crypto and module kernel
sdk/               WASM WIT world, Rust/JS templates and SDK documentation
docs/              Architecture, config, operations, modules, tutorials, comparisons, papers
examples/          Runnable examples and release-bundle sources
scripts/           Build, release, packaging, website, press, docs and benchmark tools
test/              Integration suites, probes, fuzzers and fixtures
packaging/         Homebrew, AUR, Alpine, Nix, Snap/Flatpak recipes and repo notes
website/           Static site generator assets/README (generated dist is ignored)
press/             Press kit materials and generated brand assets/screenshots
third-party/       Vendored mbedTLS and ACME test/reference tooling
```

## Releases and packaging

`scripts/build_releases.sh` (or `make release`) produces stripped Linux
x86_64 variants (mbedTLS static; OpenSSL 3.x; OpenSSL 4.x; OpenSSL 4.x with
zlib), 13 example bundles, `.deb`/`.rpm` packages and `SHA256SUMS`, plus
per-variant SBOMs. `scripts/verify_release.sh` validates checksums, zip
integrity, version strings, packages and the llm-guard bundle;
`scripts/build_sbom_release.sh` creates a combined CycloneDX SBOM;
`scripts/build_apt_repo.sh`/`build_rpm_repo.sh` build local repository
metadata. Package recipes and tool prerequisites are documented in
[`packaging/README.md`](packaging/README.md); dual-arch GHCR publishing happens
in [`.github/workflows/docker.yml`](.github/workflows/docker.yml) with
provenance/SBOM options. A systemd unit is provided in
[`scripts/arremon.service`](scripts/arremon.service).

## Documentation

| Document | Contents |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Runtime model, request pipeline, extension architecture and data plane |
| [`docs/CONFIG.md`](docs/CONFIG.md) | Complete configuration directive reference |
| [`docs/OPERATIONS.md`](docs/OPERATIONS.md) | Runtime control, reloads, logging, deployment, privilege drop and capacity |
| [`docs/MODULES.md`](docs/MODULES.md) | Module catalog, configuration, lifecycle, security model and limits |
| [`docs/ABI.md`](docs/ABI.md) | Public module ABI and compatibility contract |
| [`docs/WASM.md`](docs/WASM.md) | WebAssembly filter host, component ABI, limits and SDK |
| [`docs/ACME.md`](docs/ACME.md) | ACME serving, rotation, built-in client and local PKI |
| [`docs/DOCKER.md`](docs/DOCKER.md) | Dockerfile variants, Compose, GHCR publishing and security notes |
| [`docs/TESTING.md`](docs/TESTING.md) | Test suites, probes, fuzzing, hardening and release verification |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Benchmark methodology, results and limitations |
| [`docs/COVERAGE.md`](docs/COVERAGE.md) | Local gcov coverage helper and reporting notes |
| [`docs/POSITIONING.md`](docs/POSITIONING.md) | Positioning, audience, boilerplate and taglines |
| [`docs/BRAND.md`](docs/BRAND.md) | Naming, voice, colors and brand asset usage |
| [`docs/COMMUNITY.md`](docs/COMMUNITY.md) | Contribution paths, triage and release cadence |
| [`docs/GOOD_FIRST_ISSUES.md`](docs/GOOD_FIRST_ISSUES.md) | Concrete starter tasks for new contributors |
| [`examples/README.md`](examples/README.md) | Example catalog and port map |
| [`press/README.md`](press/README.md) | Press kit, boilerplate, fact sheet, brand guide and assets |
| [`man/arremon.8`](man/arremon.8) | Manual page installed by packages |
| [`arremon.conf`](arremon.conf) | Annotated default configuration |

## Community, security and roadmap

- [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) ·
  [Support](SUPPORT.md) · [Governance](GOVERNANCE.md) ·
  [Maintainers](MAINTAINERS.md)
- **Security:** do **not** open a public issue for suspected vulnerabilities;
  follow [`SECURITY.md`](SECURITY.md) and use GitHub private vulnerability
  reporting.
- [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) ·
  [Trademarks](TRADEMARKS.md) · [License](LICENSE) · [Notice](NOTICE) ·
  [Citation](CITATION.cff)

## Scope and constraints

- Linux is the primary platform. Request headers/bodies are bounded by
  `max_header`/`max_body` and protocol limits.
- Proxy/FastCGI connections are pooled per worker. Streaming responses above
  the threshold are not buffered or compressed; upstream response headers are
  capped at 64 KiB.
- HTTP/3 serves static, proxy/FastCGI and RFC 9220 WebSocket extended CONNECT
  routes; plain WebSocket upgrade over HTTP/3 returns `501`. HTTP/3 requires a
  QUIC-capable OpenSSL build.
- Backend addresses accept IPv4/IPv6 literals, `unix:` paths or DNS hostnames
  through the async resolver; SRV discovery is not built in.
- mbedTLS builds omit ML-DSA, OCSP stapling, QUIC/HTTP3, ECH and server
  certificate compression; ECH/certificate compression require OpenSSL 4.x,
  ML-DSA requires OpenSSL 3.5+.
- Native modules run with worker privileges and are trusted code; use signed
  manifests, restricted module directories, WebAssembly or sidecars for
  untrusted logic. Streaming responses are not fully buffered for inspection.
- External-key QUIC handshakes are synchronous; kTLS is not used for
  memory-BIO offloaded handshakes. `chroot` applies to workers only.
- Arremon is pre-1.0 software; heuristic guardrails and benchmark results have
  documented limitations. See [`ROADMAP.md`](ROADMAP.md) for non-goals.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE). Vendored Mbed TLS in
`third-party/mbedTLS/` is Apache-2.0 (see `third-party/mbedTLS/LICENSE`).
Third-party components and historical Minnow references are noted in
[`NOTICE`](NOTICE) and [`third-party/README.md`](third-party/README.md).
