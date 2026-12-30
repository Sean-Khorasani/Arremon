# Arremon

**A compact, high-performance web server and reverse proxy for modern protocols.**

Arremon is an event-driven web server written in C11 for Linux. It combines
low-overhead static file delivery with TLS 1.2/1.3, HTTP/2, HTTP/3/QUIC,
reverse proxy, FastCGI, WebSocket and SSE, response compression, API gateway
features, runtime control, zero-downtime configuration reloads and an optional
native module system — all in a small single binary with no application runtime
dependency.

[Features](#features) · [Quick start](#quick-start) · [Configuration](#configuration) · [Operations](#operations) · [Modules](#modules) · [Examples](#examples) · [Documentation](#documentation)

## Features

| Area | Capabilities |
|---|---|
| **Protocols** | HTTP/1.1, HTTP/2 (h2/h2c, RFC 9218 priorities), HTTP/3 over QUIC v1, WebSocket (HTTP/1.1 and RFC 8441), SSE streaming, WebTransport draft-17 |
| **Static delivery** | Bounded in-memory cache, `sendfile()` and HTTP/2/3 file streaming, byte ranges, conditional requests, precompressed sidecars, RFC 9842 dictionary transport |
| **Compression** | Built-in gzip/DEFLATE; optional dynamic Brotli/Zstandard through modules; precompressed `.br`/`.zst`/`.gz` sidecars |
| **Application offload** | HTTP/HTTPS reverse proxy, HTTP/2 (`h2c`) upstreams, FastCGI, module-provided SCGI/uWSGI/AJP, WebSocket tunnels, SSE passthrough, route mirroring |
| **API gateway** | API keys, per-IP/API-key/client rate limits, HMAC-SHA256 request signing with replay protection, request/response header and body transforms |
| **LLM/MCP guardrails** | Native `llm_guard` module: OWASP LLM01 prompt-injection detection, LLM02 sensitive-data redaction with valid JSON, MCP method/tool/header policy, enforce/observe modes and audit/metrics |
| **TLS and PKI** | Vendored mbedTLS or OpenSSL backends, SNI, ALPN, mTLS/CRL, OCSP stapling, ML-KEM and ML-DSA, ECH, certificate compression, ACME HTTP-01, HSM/PKCS#11 external TLS keys |
| **Operations** | Multi-site virtual hosting, runtime control socket, pause/drain, live log-level changes, atomic config/module reloads, certificate-change reloads, systemd notifications, graceful shutdown |
| **Extensibility** | Hot-pluggable native C modules, sandboxed WebAssembly filters (MVP interpreter, WASI 0.3 components, Proxy-Wasm), external authorization sidecars |
| **Reliability** | Bounded request parsing, fail-closed configuration validation, request-smuggling defenses, predictable resource limits |

## Quick start

### Requirements

- Linux (epoll, nonblocking sockets, `sendfile`)
- C11 compiler (`gcc` or `clang`) and `make`
- Optional for examples and tests: Python 3, Node.js, OpenSSL CLI

### Build

```sh
# Core binary with vendored mbedTLS 3.6.5 (stripped by default;
# use KEEP_SYMBOLS=1 to keep symbols)
make

# Build optional first-party modules and manifests into build/modules/
make modules

# OpenSSL backend using system libssl/libcrypto
make TLS_BACKEND=openssl

# OpenSSL from a custom installation prefix
make TLS_BACKEND=openssl OPENSSL_PREFIX=/path/to/openssl
```

The core binary runs without modules. Optional native modules are loaded at
runtime from `module_dir` when referenced by a configuration block.

`./arremon --tls-features` prints the selected backend and compile-time
capabilities:

```text
backend=OpenSSL cert_compression_zlib=1 mldsa=1 quic_tls=1 early_data=1 ech=1 mtls=1 ktls=1 offload=1
```

### Run

`./arremon` reads `./arremon.conf` when present or accepts an explicit path:

```sh
./arremon
./arremon /etc/arremon/arremon.conf
```

Command-line options:

| Option | Description |
|---|---|
| `-h`, `--help` | Show command-line and control-command help |
| `-V`, `-v`, `--version` | Print version and selected TLS backend |
| `-c`, `--config <file>` | Use an explicit configuration file |
| `-a`, `--admin <socket>` | Target a specific admin socket for control commands |
| `-t`, `--test-config` | Validate configuration and TLS material, then exit |
| `-T`, `--dump-config` | Print effective core configuration and exit |
| `--tls-features` | Print TLS backend capability flags and exit |
| `--` | End option processing |

Minimal configuration:

```nginx
workers 2
listen 0.0.0.0:8080
root /var/www/site
index index.html
```

### Common make targets

| Target | Description |
|---|---|
| `make` | Build `./arremon` with vendored mbedTLS (stripped by default) |
| `make TLS_BACKEND=openssl [OPENSSL_PREFIX=...]` | Build with OpenSSL |
| `make modules` | Build first-party modules and manifests in `build/modules/` |
| `make module-wasmtime` | Build optional wasmtime component/Proxy-Wasm helper |
| `make test` | Run the integration and probe suites |
| `make release` | Build stripped binaries, example bundles, packages and checksums |
| `make run` | Build and run with `arremon.conf` |
| `make install` | Install binary, modules, headers, docs and default config |
| `make clean` | Remove build artifacts |

## Configuration

Configuration is line-oriented text with `#` comments. Global directives set
defaults; `server { ... }` blocks define virtual hosts. One level of `server`
blocks is supported, and `include <path|glob>` loads additional files.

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

Key conventions:

- Relative paths resolve against the configuration file directory.
- Process-wide directives (`workers`, `max_connections`, `shutdown_grace`,
  `admin_listen`, `admin_token`, logging, privilege, module search paths and
  TLS offload settings) are global-only.
- Configuration and module errors fail closed with `path:line` diagnostics.
- `arremon -t` validates configuration and modules before deployment.
- `--dump-config` prints the effective core configuration and omits raw module
  blocks so module secrets are not exposed.

The complete directive reference with defaults, ranges and examples is in
[`docs/CONFIG.md`](docs/CONFIG.md).

## Operations

Arremon exposes a mode-0600 Unix control socket (`/tmp/mfws-admin-<uid>.sock`
by default). The server binary is also the control client:

```sh
./arremon status example.com
./arremon list
./arremon stats
./arremon pause example.com       # new requests return 503
./arremon resume example.com
./arremon log_level debug
./arremon cache flush [site]
./arremon reload [path]
./arremon module list --json
./arremon quit
```

When `admin_token` is configured, prefix commands with `token <secret>` or set
`MF_ADMIN_TOKEN` in the environment.

Reloads are staged and applied at safe points without dropping active
connections. Configuration, certificate/key/CRL/OCSP material and module
generations can be updated live; process-wide settings such as listener
layout, worker count, cache/timing limits and TLS policy require a restart.
TLS certificate changes can be detected automatically and trigger a reload
plus an optional `acme_renew_hook`.

Operational topics — runtime control, logging, audit events, health/metrics,
systemd, privilege drop/chroot, graceful shutdown, multi-worker behavior and
capacity planning — are documented in [`docs/OPERATIONS.md`](docs/OPERATIONS.md).

## TLS, PKI and ACME

Arremon supports two TLS backends behind a common internal interface:

| Backend | ML-KEM | ML-DSA | OCSP stapling | mTLS/CRL | QUIC/HTTP/3 | ECH | kTLS |
|---|---|---|---|---|---|---|---|
| Vendored mbedTLS 3.6.5 | Yes | No | No | Yes | No | No | No |
| System OpenSSL 3.x | No | No | Yes | Yes | No | No | Kernel-dependent |
| OpenSSL 3.5+ / 4.x | Yes | Yes | Yes | Yes | Yes | OpenSSL 4+ | Kernel-dependent |

External private keys can be held in PKCS#11/HSM tokens through the generic
crypto-provider interface (`tls_key pkcs11:...` on OpenSSL builds). External
TLS handshakes can run on the per-worker offload pool so slow HSM signatures
do not stall the event loop, and kTLS can be enabled where supported.

ACME HTTP-01 challenge serving, automatic certificate reload, renewal hooks
and the built-in ACME client are documented in [`docs/ACME.md`](docs/ACME.md).
The [`examples/pkcs11-hsm/`](examples/pkcs11-hsm/README.md) example provides
a complete SoftHSM, manual CA, local Pebble ACME and active/passive WAF lab.

## Modules

Arremon supports optional modules loaded from `module_dir` and configured with
`module <name> { ... }` blocks. Supported extension mechanisms:

- **Native modules** — shared libraries compiled against the stable C ABI in
  `include/arremon/`. Signed/hashed manifests are verified before loading in
  workers, and configuration/module reloads use an all-worker staged
  transaction.
- **WebAssembly filters** — optional `wasm` module with a dependency-free MVP
  interpreter, WASI 0.3 Component Model backend (`arremon:filter@1.0.0`) and
  Proxy-Wasm compatibility layer, with capability allowlists and resource
  limits.
- **Sidecars** — `extproc` forwards authorization/policy decisions to an
  external HTTP service asynchronously.

Available first-party modules include:

`waf`, `llm_guard`, `modsecurity`, `coraza`, `acme`, `pkcs11`, `oidc`, `auth_basic`,
`auth_ldap`, `extproc`, `otel`, `secret_vault`, `ratelimit_shared`,
`regex`, `geoip`, `log_http`, `lb_policy`, `cache_disk`, `cache_policy`,
`session_redis`, `scgi`, `uwsgi`, `ajp`, `wt_echo`, `wt_proxy`,
`codec_brotli`, `codec_zstd` and `wasm`.

Key references:

- [`docs/MODULES.md`](docs/MODULES.md) — module catalog, configuration,
  lifecycle, security model and limitations
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — runtime, request pipeline
  and extension architecture
- [`docs/ABI.md`](docs/ABI.md) — public module ABI reference
- [`docs/WASM.md`](docs/WASM.md) — WebAssembly host and component ABI
- [`sdk/README.md`](sdk/README.md) — module SDK and templates

## Examples

Twenty-two runnable examples live under [`examples/`](examples/README.md),
each with its own README, configuration and start/stop scripts. Recommended
starting points:

| Example | Demonstrates |
|---|---|
| [`examples/core-only/`](examples/core-only/README.md) | Arremon alone: static site, cache, `/healthz`, `/metrics`, admin socket |
| [`examples/with-modules/`](examples/with-modules/README.md) | `auth_basic`, `waf` and `ratelimit_shared` modules |
| [`examples/proxy-pool-cache/`](examples/proxy-pool-cache/README.md) | `lb_policy least_conn`, `cache_disk` and `cache_policy` |
| [`examples/embedded-waf/`](examples/embedded-waf/README.md) | In-tree WAF in active/passive modes with an interactive vulnerable app |
| [`examples/llm-guard/`](examples/llm-guard/README.md) | LLM/MCP guardrail gateway: OWASP LLM01/LLM02 rules, MCP policy and 18-case enforce/observe/direct lab |
| [`examples/third-party-waf/`](examples/third-party-waf/README.md) | ModSecurity + OWASP Coraza + OWASP CRS 4.32 with SoftHSM TLS and test console |
| [`examples/pkcs11-hsm/`](examples/pkcs11-hsm/README.md) | SoftHSM/PKCS#11 ECDSA and ML-DSA TLS, manual CA, local ACME and WAF |
| [`examples/tls_pq_demo/`](examples/tls_pq_demo/README.md) | TLS/SNI, HTTP→HTTPS redirect and ML-KEM/ML-DSA showcase |

Start scripts free only the ports they own, run processes detached and are
safe to re-run. Stop scripts use the admin socket for graceful shutdown before
falling back to port cleanup. See [`examples/README.md`](examples/README.md)
for the full catalog and port map.

## Releases and packages

`scripts/build_releases.sh` (or `make release`) produces:

- four stripped Linux x86_64 binary variants (static mbedTLS, system OpenSSL
  3.x, OpenSSL 4.x and OpenSSL 4.x with zlib);
- self-contained example bundles for `static-site`, `core-only`,
  `modular-static`, `embedded-waf`, `third-party-waf`, `llm-guard`,
  `pkcs11-hsm`, `tls-pq-demo`, `dict-delta-demo`, `zero-downtime-reload`,
  `web-app`, `api-gateway` and `reverse-proxy`;
- zip archives for every variant and bundle;
- full and minimal `.deb`/`.rpm` packages when packaging tools are available;
- `SHA256SUMS` covering archives and packages.

The full packages install `/usr/bin/arremon`, `/etc/arremon/arremon.conf`, the
manual page, modules, manifests and public headers. Minimal packages install
only the core binary, default configuration and manual page. Use
`RELEASE_DIR=/path` to choose an output directory, `ARREMON_VARIANT=minimal`
for standalone package builds and `JOBS=N` for build parallelism. A systemd
unit is provided in `scripts/arremon.service`; minimal and full container
definitions are in `Dockerfile` and `Dockerfile.full`.

## Testing and benchmarks

- [`docs/TESTING.md`](docs/TESTING.md) — integration suites, module and example
  probes, fuzzing, sanitizers, QA runner and release verification
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) — benchmark methodology, workload
  matrix, results and limitations

Common commands:

```sh
make test
make test-hardening
make test-codecs
bash test/acme_probe.sh
sh examples/llm-guard/scripts/probe.sh
bash examples/pkcs11-hsm/scripts/probe.sh
bash examples/third-party-waf/scripts/probe.sh
```

## Architecture and source layout

Arremon uses a supervising master process and one or more worker processes.
The master binds listeners, preloads the static cache, supervises workers and
coordinates transactions without executing module code. Workers run a
nonblocking event loop, module callbacks and optional offload/background
threads. Protocol code (HTTP/1.1, HTTP/2, HTTP/3/QUIC), TLS adapters, routing,
caching, gateway and module kernel are implemented in C11 with bounded
buffers and runtime-dispatched SIMD scanning.

```text
include/arremon/   Public module ABI headers
modules/          First-party modules and test fixtures
src/              Core server, protocols, TLS adapters, crypto and module kernel
sdk/              WASM WIT world, Rust/JS templates and SDK documentation
docs/             Architecture, configuration, operations, module, API and test docs
examples/         Runnable examples and release-bundle sources
scripts/          Build, packaging, signing and certificate helpers
test/             Integration suites, probes, fuzzers and fixtures
third-party/      Vendored mbedTLS and ACME test/reference tooling
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the detailed design.

## Scope and constraints

- Linux is the primary platform. Request headers and bodies are bounded by
  `max_header`/`max_body` and protocol-specific limits.
- Proxy/FastCGI connections are pooled per worker. Responses above the
  streaming threshold use streaming delivery and are not buffered or
  compressed; upstream response headers are capped at 64 KiB.
- HTTP/3 serves static, proxy/FastCGI and RFC 9220 WebSocket extended CONNECT
  routes; plain WebSocket upgrade over HTTP/3 returns `501`. HTTP/3 requires
  an OpenSSL build with QUIC support.
- Backend addresses accept IPv4/IPv6 literals, `unix:` paths or DNS hostnames
  resolved through the async resolver (IPv4 preferred). SRV/service discovery
  is not part of the core resolver.
- mbedTLS builds do not provide ML-DSA, OCSP stapling, QUIC/HTTP3, ECH or
  server certificate compression. ECH and certificate compression require
  OpenSSL 4.x; ML-DSA requires OpenSSL 3.5+.
- API gateway rate limits and signing replay state use bounded tables;
  secrets are read from configuration or referenced secret providers and are
  never written to logs.
- Native modules run with worker privileges and are trusted code. Use signed
  manifests and restricted module directories, or use WebAssembly/sidecars for
  untrusted logic.
- Streaming/long-lived responses are not buffered for full-body inspection;
  modules use streaming phases for in-place transforms where applicable.
- External-key QUIC handshakes are synchronous, and kTLS is not used for
  memory-BIO offloaded handshakes.
- `chroot` applies to workers only. Required paths must exist inside the jail;
  the master remains outside for supervision.

## Documentation

| Document | Contents |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Runtime model, request pipeline, module/extension architecture and data plane |
| [`docs/CONFIG.md`](docs/CONFIG.md) | Complete configuration directive reference |
| [`docs/OPERATIONS.md`](docs/OPERATIONS.md) | Runtime control, reloads, logging, deployment, privilege drop and capacity planning |
| [`docs/MODULES.md`](docs/MODULES.md) | Module catalog, configuration, lifecycle, security model and limitations |
| [`docs/ABI.md`](docs/ABI.md) | Public module ABI and compatibility contract |
| [`docs/WASM.md`](docs/WASM.md) | WebAssembly filter host, component ABI, limits and SDK |
| [`docs/ACME.md`](docs/ACME.md) | ACME serving, certificate rotation, built-in client and local PKI testing |
| [`docs/TESTING.md`](docs/TESTING.md) | Test suites, probes, fuzzing, hardening and release verification |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Benchmark methodology, results and limitations |
| [`examples/README.md`](examples/README.md) | Example catalog and port map |
| [`man/arremon.8`](man/arremon.8) | Manual page installed by packages |
| [`arremon.conf`](arremon.conf) | Annotated default configuration |

## License

Apache License 2.0 — see [`LICENSE`](LICENSE). Vendored Mbed TLS in
`third-party/mbedTLS/` is also Apache-2.0 (see
`third-party/mbedTLS/LICENSE`).
