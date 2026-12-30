# Arremon Architecture

This document describes the runtime architecture, request path and extension
model of Arremon. Configuration syntax is documented in
[`CONFIG.md`](CONFIG.md), the module catalog in [`MODULES.md`](MODULES.md), the
public module API in [`ABI.md`](ABI.md), and the WebAssembly filter host in
[`WASM.md`](WASM.md).

## Design goals

- **Small, predictable core.** HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS, static
  delivery, reverse proxy, FastCGI, WebSocket/SSE, API gateway and runtime
  control are implemented in one C11 binary with no application runtime
  dependency.
- **Optional extensibility.** Capabilities that require third-party libraries,
  external services or security policy plugins are provided as modules. A
  core-only build executes no module code and performs no per-request work for
  unconfigured modules.
- **Process isolation.** Listener binding and supervision happen in a master
  process. Request handling and module execution happen in forked worker
  processes.
- **Stable interfaces.** Native modules compile against public headers under
  `include/arremon/` and interact with Arremon through a versioned,
  append-only C ABI.
- **Fail-closed operation.** Configuration, TLS material, module manifests and
  privileged process settings are validated before activation. Failures leave
  the previous configuration active or prevent startup.

## Process model

Arremon uses a single master and one or more worker processes.

### Master

- Parses core configuration and binds HTTP, HTTPS, QUIC and admin sockets.
- Preloads the startup document root into the static cache before forking when
  multiple workers are configured, so inherited cache pages can be shared
  copy-on-write.
- Forks workers, supervises them and restarts failed workers.
- Coordinates all-worker configuration and module transactions without loading
  or executing module code.
- Watches TLS certificate metadata and triggers reload/renewal notifications.
- Remains outside `chroot` jails and retains supervision privileges.

### Workers

- Share the bound listening sockets; on Linux, accept readiness is distributed
  with `EPOLLEXCLUSIVE` where available.
- Run one nonblocking event loop for network I/O, protocol state machines,
  timers, backend connections and filter callbacks.
- Run an admin control thread for the runtime control socket and an optional
  loader/offload worker pool for module work and external-key TLS handshakes.
- Load, validate and initialize configured modules after `fork()`. Module
  constructors and threads therefore never run in the master.
- Apply optional `user`/`group` privilege drop and `chroot` confinement before
  serving traffic.

### Shared state

A shared-memory control block created before fork coordinates cross-worker
state:

- configuration and module generations;
- site state, connection accounting and metrics aggregation;
- API gateway rate-limit buckets and request-signing replay cache;
- module shared-memory arena, metrics, KV store and transaction
  acknowledgements.

The control block uses fixed-layout, versioned structures and offsets rather
than shared raw pointers. Changes to its layout require a version bump.

## Request processing

Request parsing is incremental and bounded. The core validates HTTP framing,
header limits, chunked bodies, trailers and request-smuggling conditions
before dispatching to routes or module callbacks.

### Protocol and data plane

- **HTTP/1.1:** keep-alive, pipelining, chunked uploads, `Expect:
  100-continue`, byte ranges, conditional requests and streaming proxy/FastCGI
  bodies.
- **HTTP/2:** HPACK, multiplexed streams, flow control, RFC 8441 WebSocket
  extended CONNECT, RFC 9218 priority and `PRIORITY_UPDATE`, h2c prior
  knowledge and TLS ALPN `h2`.
- **HTTP/3 / QUIC:** QUIC v1 transport, QPACK dynamic table support, TLS 1.3
  integration, 0-RTT admission control, response trailers, RFC 9220 WebSocket
  extended CONNECT and WebTransport draft-17 sessions.
- **TLS:** pluggable backends behind `src/tls_api.h` (vendored mbedTLS or
  OpenSSL). The TLS layer provides SNI, ALPN, mTLS, CRL, session resumption,
  OCSP stapling, ECH and post-quantum algorithms according to backend
  capability. Protocol code does not depend on TLS-library types.
- **Static delivery:** bounded in-memory cache, direct `sendfile()` and
  HTTP/2/3 file-to-frame streaming, precompressed sidecars and RFC 9842
  dictionary transport.
- **Backends:** nonblocking HTTP/1.1 reverse proxy, HTTPS upstreams, h2c
  upstreams, FastCGI, WebSocket tunnels, SSE passthrough, route mirroring and
  module-provided upstream protocols. Connections are pooled per worker.
- **Gateway:** API-key authentication, token-bucket rate limits, HMAC-SHA256
  request signing with a bounded replay cache, and request/response header
  and body transforms.
- **Compression:** built-in gzip/DEFLATE, optional dynamic Brotli/Zstd through
  modules, precompressed sidecars, and dictionary-compressed representations.
- **Scanning:** runtime-dispatched SIMD for header and URL scanning (AVX-512,
  AVX2, SSE2 and scalar paths).

### Module filter pipeline

Modules can register filters for one or more phases. Within a phase, filters
run in priority order. Request-phase callbacks execute after core parsing and
gateway processing and before routing; auth/authz callbacks run in phase and
priority order; upstream callbacks run after route selection and before the
backend request is built.

| Phase | Timing | Typical use |
|---|---|---|
| `TLS_HELLO` | During TLS handshake after ClientHello parsing | SNI certificate selection, ALPN selection, HSM key lookup |
| `REQUEST` | After request parsing and gateway processing, before routing | Access policy, rewriting, WAF request inspection |
| `AUTHN` | Authentication stage | Basic, OIDC/JWT, LDAP, forward-auth |
| `AUTHZ` | Authorization stage after authentication | Claim/group policy, external authorization |
| `REQUEST_BODY` | As request-body chunks arrive on HTTP/2 and HTTP/3 | Streaming body inspection or in-place transform |
| `UPSTREAM` | After route selection, before backend dispatch | Header mutation, upstream deny |
| `STREAM` | Streaming response bodies and decoded WebSocket frames | SSE/WebSocket policy and in-place transforms |
| `RESPONSE` | Buffered response headers/body | Response inspection, rewriting, DLP |
| `LOG` | Request completion | Access/audit sinks, metrics and telemetry |

Request, authentication and authorization callbacks may return
`MF_FLOW_PAUSE` to release the event loop while work runs on the host worker
pool. Completion resumes the request with `MF_FLOW_*`; `module_timeout`
bounds the wait and client disconnect/stream reset cancels the operation.
Streaming body hooks operate on bounded chunks and use the same backpressure
rules as the core data plane.

## Extension model

Arremon supports three extension models. They can be used independently or
together.

### Native modules

Native modules are shared objects compiled against `include/arremon/*.h` using
a stable C ABI. They are trusted code running in-process with worker
privileges and are suitable for high-throughput filters, codecs, crypto
providers and protocol integrations.

A module provides:

- an entry point returning its descriptor, ABI version, metadata and
  `init`/`shutdown` callbacks;
- one or more registered interfaces: HTTP filters, content codecs, external
  crypto providers, load-balancer policies, cache stores/policies, session
  stores, upstream protocol providers, secret providers or WebTransport
  handlers;
- raw module configuration parsed from `module <name> { ... }` blocks.

Native module libraries are located through `module_dir` and default search
paths, verified against a sibling `.manifest` containing name and SHA-256
hash, optionally signed with Ed25519 and validated against trusted keys, then
copied to a content-addressed runtime path before `dlopen`. See
[`ABI.md`](ABI.md) for the API contract and [`MODULES.md`](MODULES.md) for the
built-in module catalog.

### WebAssembly filters

The optional `wasm` module hosts sandboxed WebAssembly filters without adding
a WebAssembly dependency to the core binary. It supports:

- a dependency-free WebAssembly 1.0 MVP-subset interpreter;
- a WASI 0.3 Component Model backend using an optional `wasmtime` helper
  library and the `arremon:filter@1.0.0` WIT world;
- a Proxy-Wasm ABI v0.2.x compatibility layer for synchronous header/body
  filters.

Guests run with deny-by-default capabilities, bounded memory and execution
budgets, timeouts and per-site instance pools. WASI contexts have no
filesystem, environment, argument or network access unless a host capability
is explicitly granted. See [`WASM.md`](WASM.md).

### Sidecar modules

The `extproc` module performs forward-auth or external-authorization calls to
an HTTP service (for example an OPA, Authelia, oauth2-proxy or custom policy
service). Calls run asynchronously on the host worker pool and return an
allow/deny response or copied headers. Sidecars provide a process and runtime
boundary at the cost of per-request IPC; native or WebAssembly filters are
preferred on latency-critical paths when isolation is not required.

### Choosing an extension model

| Requirement | Recommended model |
|---|---|
| Trusted, lowest-latency in-process logic or protocol/crypto integration | Native module |
| Untrusted or tenant-supplied request/response logic | WebAssembly component |
| Existing external authorization/WAF/policy service or separate failure domain | Sidecar (`extproc`) |

## Module lifecycle and configuration

### Configuration model

The core parser understands core directives, `module <name> { ... }` blocks
and `include` statements. It stores module blocks as raw text without
interpreting module semantics. Workers pass global and site-scoped blocks to
the module's configuration compiler and build immutable per-site configuration
objects.

- `arremon -t <config>` validates core configuration and module compilation.
- `--dump-config` prints the effective core configuration and omits raw
  module blocks so module secrets are not exposed.
- Module configuration errors include the module name and configuration
  location.

### Module loading and activation

For each configuration generation, a worker:

1. Resolves and verifies each module manifest and signature.
2. Copies the library to a content-addressed path.
3. Opens it with `RTLD_NOW | RTLD_LOCAL` and checks the ABI and descriptor.
4. Calls module initialization, then global/per-site configuration compile.
5. Builds the site's hook plan and TLS contexts, including provider-backed
   keys and certificates.
6. Reports readiness or an error through the all-worker transaction.

Module code is never loaded in the master. Startup fails if any worker cannot
load and validate the active configuration; reload failures preserve the
previous generation everywhere.

### Atomic reload and retirement

Configuration reload and module load/unload/reload use an all-worker
transaction:

1. **Stage:** every worker prepares a complete new configuration and module
   generation and acknowledges success or reports an error.
2. **Commit:** if all workers stage successfully, workers publish the new
   generation at a safe point in the event loop. If any worker fails, the
   transaction aborts and staged resources are discarded.
3. **Drain and retire:** requests and connections pin the generation that
   created them. Retired generations remain available until their in-flight
   work completes, then module `shutdown` callbacks run and resources are
   released.

Reload keeps process-wide settings that cannot be changed safely in place
(listener layout, worker count, cache/timing limits, TLS policy and similar)
unchanged; certificate, CRL, OCSP and client-CA material can be refreshed
through the TLS context reload path. See [`CONFIG.md`](CONFIG.md) for the
current reload rules.

### Administrative control

`arremon module list`, `module info`, `module validate`, `module load`,
`module unload` and `module reload` expose module inventory, metadata,
validation and lifecycle operations. The `module list/info/validate/load/
unload/reload [config]` forms operate through the admin socket; validation is
also available locally before activation. Module libraries can also be
referenced directly by a configuration block.

## TLS and crypto providers

Arremon models external keys as consumer-neutral crypto providers. A provider
module exposes key operations (signing, verification, public-key export and
optional key generation) over generic key URIs. Consumers include:

- TLS listeners using `tls_key pkcs11:...` or `provider:<name>:<uri>`;
- ACME certificate issuance using provider-held keys for CSR signing;
- administrative `crypto` commands for key generation, public-key export,
  signing and verification.

External-key TLS handshakes on OpenSSL builds can run on the per-worker
offload pool using memory BIOs. The event loop owns socket I/O while a worker
job runs the handshake and provider signatures under `header_timeout`.
Generation pinning prevents module unload while a provider call is in flight.
Provider callbacks may therefore execute off the event-loop thread and must
synchronize shared state. `tls_ktls 1` enables Linux kTLS on supported OpenSSL
builds for kernel TLS transmission and large-file `SSL_sendfile`; unsupported
builds or kernels fall back to userspace TLS. External-key QUIC handshakes
remain synchronous.

## Host services for modules

Modules access host facilities only through the versioned `mf_host_api`
table. The surface includes:

- memory allocation, reference-counted buffers and per-request state;
- request/response/connection accessors and header, path and body mutation;
- event-loop file/timer watchers and a bounded async/offload worker pool;
- asynchronous HTTP/1.1 and HTTP/2 client support;
- crypto, hashing, encoding, JSON, DNS and secret-resolution helpers;
- shared-memory arena, cross-worker KV store and shared metrics;
- structured logs, audit events, traces and Prometheus metric export;
- admin command registration and module lifecycle metadata.

Callbacks run on the event-loop thread unless an interface explicitly permits
async/offload execution. Blocking operations use host async APIs or
module-owned background threads joined during `shutdown`.

## Security model

- **Trust boundary:** native modules are trusted code with worker
  privileges. The master isolates supervision and never executes module
  code. A native module crash affects one worker; the master restarts it.
- **Manifest verification:** every module library requires a matching hash
  manifest by default; Ed25519 signatures and trust directories can be
  required for production. Content-addressed copies prevent a replaced file
  from changing an already loaded generation.
- **Untrusted logic:** use the sandboxed WebAssembly host or an external
  sidecar for code that is not part of the trusted deployment.
- **Configuration:** module blocks are opaque to the core, secrets are
  redacted from `--dump-config`, and invalid configuration fails closed.
- **TLS:** certificate, key, CRL and OCSP failures fail closed; external key
  provider failures abort the handshake rather than falling back to software
  keys.
- **Privileges:** workers can drop to a non-privileged user/group and enter a
  chroot after binding listeners and loading startup material.

## Deployment layout

```text
include/arremon/    public module ABI headers
modules/           first-party modules and test fixtures
src/               core server, protocol, TLS and module kernel sources
src/tls/           mbedTLS and OpenSSL adapters
src/crypto/        ML-KEM, ML-DSA and Keccak primitives
sdk/               module/WASM SDK templates and WIT definitions
docs/              architecture, configuration, module, API and operations docs
examples/          runnable examples and release-bundle sources
scripts/           build, packaging, signing and certificate helpers
test/              integration suites, probes, fuzzers and fixtures
third-party/       vendored runtime/test dependencies
```

Build targets:

- `make` — core binary with the vendored mbedTLS backend (stripped by
  default; `KEEP_SYMBOLS=1` retains symbols);
- `make TLS_BACKEND=openssl` — system OpenSSL backend;
- `make modules` — first-party shared modules and manifests in
  `build/modules/`;
- `make module-wasmtime` — optional wasmtime component/Proxy-Wasm helper and
  fixtures;
- `make test`, `make test-hardening`, `make test-codecs`, `make release` —
  verification and release builds. See [`TESTING.md`](TESTING.md) and
  [`../README.md`](../README.md).
