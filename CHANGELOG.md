# Release Notes

## Unreleased

- Core audit reload/module lifecycle events: `core_audit 1` now emits
  separate `config_reload` (`result=ok` or sanitized failure reason) and
  `module_load`/`module_unload`/`module_reload` records alongside
  `admin_command`, using the same hash-chained JSONL log without secret
  material. `core_audit_probe.py` verifies the separate `config_reload`
  record (18 checks); CONFIG/OPERATIONS/TESTING docs updated.
- Per-site tenant labels for logs and metrics (JT-062 slice): new
  `tenant_label <label>` directive (chars `[A-Za-z0-9_.:-]`, ≤63 chars,
  validated, inheritable per-site default, dump-config round-trip) tags JSON
  access logs with `"tenant":"<label>"`, common logs with `tenant=<label>`, and
  all per-site Prometheus metric label sets with `tenant="<label>"` (omitted
  when unset). Core audit `auth_failure` and `tls_handshake_failure` details
  also append `tenant=<label>` (keeping suppression counters and request
  context unchanged). `session_features_probe` verifies both log formats,
  metrics labeling, dump/validate round-trip and invalid-label rejection (132
  passed); `core_audit_probe` verifies tenant-tagged auth/TLS failure events
  (17 passed); CONFIG/OPERATIONS docs updated.
- Weighted proxy upstream pools (JT-065 slice): `proxy <prefix> <address>
  [weight=N]` accepts an optional per-target `weight=1..1000` (default 1) on
  the primary and repeated pool lines. Built-in round-robin uses a per-route
  weighted cursor when any weight > 1 (falling back to healthy targets),
  module LB policies receive the configured weight in `mf_lb_candidate.weight`,
  and dump-config round-trips non-default weights while invalid weights are
  rejected at config validation. `session_features_probe` covers a 3:1 pool
  distribution, dump/validate round-trip and invalid weights (127 passed);
  CONFIG docs updated.
- Named Arremon admin identities for the runtime admin socket: repeatable
  global `admin_user <name> <token> [admin|readonly]` (max 8, validated/unique
  names, role defaults to `admin`) are authenticated in constant time before
  the legacy `admin_token` fallback. `readonly` identities are restricted to
  inspection commands (ping/list/status/stats/conns/help, module
  list/info/validate, acme list) and rejected with `ERR forbidden` otherwise.
  Core audit `admin_command` records append `actor=<name>` (`legacy`, `local`,
  or `unauthenticated` as appropriate) while still stripping the auth prefix
  and never persisting tokens; named admin config is validated, reloaded into
  workers and round-tripped by dump-config (like admin_token, `-T` output
  includes auth values and is sensitive). core_audit_probe covers named-token
  auth, readonly enforcement, actor attribution, secret redaction and invalid
  config rejection (16 checks); CONFIG/OPERATIONS docs updated.
- Dedicated internal metrics listener (JT-064 slice): new global
  `metrics_listen 127.0.0.1:PORT` / `[::1]:PORT` (or `off`/`none`) binds a
  loopback-only listener serving only `GET`/`HEAD /metrics` with the full
  Prometheus text exposition, independent of site API auth, gateway rules and
  site pause/drain state; other paths return 404 and other methods 405.
  Validation rejects non-loopback/hostname/unix specs and collisions with site
  `listen`/`tls_listen` addresses; dump-config round-trips the directive and
  reload rejects changes as restart-required. endpoint_probe adds 7 checks;
  CONFIG/OPERATIONS docs updated.
- Logging hardening (JT-064 slice): request-target query strings are redacted
  to `?<redacted>` by default (`log_redact_query 1`, reloadable, `0` disables)
  before logging in common and JSON formats; new `log_syslog
  unix:<path>|udp:<host>:<port>|off` global directive forwards every log line
  as non-blocking RFC3164-style syslog datagrams (`<134>arremon[pid]: ...`,
  including startup messages) to `/dev/log`/journald or a UDP collector,
  using a connected non-blocking datagram socket inherited by workers and
  requiring restart on change. Config validation/dump-config round-trip and
  logging_probe coverage (redaction default/off, UDP + Unix datagram delivery,
  bad directive rejection) added; CONFIG/OPERATIONS docs updated.
- OTLP traces in the `otel` module: `traces_endpoint` (or automatic
  `/v1/metrics` -> `/v1/traces` derivation, `off` to disable) exports
  OTLP/HTTP JSON `resourceSpans` from the module background thread. Sampled
  requests emit a server span from the W3C trace context with
  method/path/status/body-size attributes, and module-created child spans are
  exported as internal spans parented to the request span through a bounded
  per-worker span queue (64-span batches, failed exports retried). Module
  probe adds trace export assertions; MODULES/OPERATIONS docs updated.
- Observability expansion (JT-064 slice): added shared per-site metrics
  `arremon_rate_limited_total{scope}` (gateway `rate_limit` 429s),
  `arremon_auth_failures_total{reason}` (API-key/signature denial codes),
  `arremon_proxy_upstream_failures_total`, `arremon_proxy_upstream_retries_total`
  and `arremon_proxy_upstream_5xx_total` (failover/health accounting), plus
  `arremon_offload_jobs_total` and `arremon_offload_queue_depth` for the
  cross-worker offload pool. Core audit (`core_audit 1`) now records
  rate-limited `auth_failure` events with client IP/method/path (no secrets),
  `tls_handshake_failure` events, and master `tls_cert_reload` events on
  certificate mtime changes; `mf_audit_core_ex`/`mf_audit_core_enabled` added.
  Probe coverage extends core_audit_probe, gateway_probe and
  session_features_probe; a companion Grafana dashboard and Arremon alert
  rules ship in the Janus repository (`deploy/observability`). Docs updated.
- CI: added the `janus-example` job that builds Arremon and a fresh Janus
  CryptoBOM checkout, runs `examples/janus/scripts/setup.sh`/`start.sh` with a
  disposable PostgreSQL container, verifies `probe.py --failover` (TLS/SPA,
  API pool, WebSocket tickets, forged XFF audit handling, replica failover),
  and tears the stack down. Example README documents the CI coverage.
- Janus example edge: pass `JANUS_TRUSTED_PROXIES` (default loopback proxies)
  and re-enable Janus's per-client-IP API rate limit (`JANUS_API_RATE_LIMIT_PER_MIN`,
  default 600) now that Arremon overwrites forwarding headers with the
  effective client IP; `probe.py` adds a check that a forged
  `X-Forwarded-For` header is ignored and login audit records the edge client
  IP; README/tutorial notes updated for cross-replica WebSocket fan-out and
  trusted-proxy client IP handling.
- Refreshed the security whitepaper (January 2027) with the explicit
  mbedTLS-minimal vs OpenSSL-production profile split, `Dockerfile.openssl`
  and HSM/PKCS#11/FIPS container guidance, CI SoftHSM external-key TLS
  verification, and OpenSSL 3.5 vs 4.x capability limitations; regenerated
  its standalone HTML and PDF.
- Passive outlier ejection for proxy upstreams: global
  `proxy_passive_failures <n>` (default 0 disabled) and
  `proxy_passive_cooldown <seconds>` (default 30) count observed 5xx
  responses and exhausted connect failures per target; reaching the
  threshold marks the target down for the cooldown so pool selection and
  retries skip it until expiry. Directives are global-only, validated,
  copied on reload and round-tripped by dump-config; `session_features_probe`
  covers ejection/failover, skip behavior, cooldown recovery and config
  round-trip. Docs updated.
- Added `Dockerfile.openssl` and `docker-compose.openssl.yml` for the OpenSSL
  production profile: Debian trixie builder/runtime with OpenSSL 3.5.x, all
  first-party modules (including `pkcs11`) and headers, QUIC/ML-DSA/OCSP/kTLS
  capabilities asserted at build time, and a `-openssl` tag in the Docker
  workflow matrix. `scripts/docker_smoke.sh openssl` verifies `--tls-features`,
  the `pkcs11` module/manifest and a TLS 1.3 handshake in the read-only image;
  `docs/DOCKER.md` adds the HSM/PKCS#11/OCSP/CRL/kTLS container runbook and
  `docs/TLS_PROFILES.md`/README/tutorials link the production image.
  CI build-test jobs install SoftHSM2/`pkcs11-tool` so `module_probe.py` runs
  HSM provider and external-key TLS checks on both TLS backends.
- Proxy pools support up to 16 upstream targets per proxy prefix (previously
  5); repeated `proxy` lines round-robin across all targets, custom
  `lb_policy` modules receive the full candidate list, and retry failover
  tracks all 16 targets. Validation rejects a 17th target with a `max 16`
  error; config dump/round-trip and docs updated and `session_features_probe`
  covers 16-target round-robin plus rejection.
- gRPC proxy probe's mock HTTP/2 upstream now respects outbound flow-control
  windows when echoing request data and defers response trailers until pending
  echo data drains, removing intermittent timeouts under load; `h2_request`
  timeout diagnostics include partial response state.
- Proxy pools now retry idempotent fully-buffered requests (GET/HEAD/PUT/
  DELETE/OPTIONS/TRACE) once against the next untried healthy upstream when
  the selected target fails to connect or closes/errors before response
  headers; the failed target records a health failure, LB active counts move
  to the retry target, and streaming uploads/upgrades/non-idempotent methods
  are never replayed. `session_features_probe` covers dead-upstream failover
  and POST no-retry.
- Active upstream health checks support `health_check_path /path` (global
  directive): plaintext proxy upstreams are probed with
  `GET <path> HTTP/1.0` and require a 2xx/3xx status (5xx/connection failures
  count toward `health_check_failures` and eject the target for
  `health_check_cooldown`); TLS upstreams keep TCP-connect probes; dump-config
  round-trips the path and validation rejects non-absolute/control-char values.
  `session_features_probe` covers healthy/500 backend ejection, probe paths and
  dump-config round-trip.
- Built-in Prometheus metrics now include per-site `arremon_tls_handshakes_total`
  and `arremon_tls_handshake_failures_total` (TCP TLS handshake outcomes) and
  `arremon_proxy_cache_requests_total{result="hit"|"miss"}` for proxy response
  cache lookups; counters live in the shared control block, `session_features_probe`
  covers TLS metrics and cache hit/miss counters with purge refetch.
- Added hash-chained JSONL audit logging for module and core control-plane
  events: `audit_log` records now include `seq`, `prev_hash` and `hash`
  (`SHA-256(prev_hash + payload)`, exclusive-lock serialized across workers);
  new `core_audit 1` directive records sanitized admin socket commands
  (`admin_command` with `result=ok|error`, `token <secret>` prefix stripped)
  to the same chain; added `scripts/verify-audit-log.py` verifier and
  `test/core_audit_probe.py` (8 checks: token redaction, reload/pause/cache/
  module/error commands, chain verification, tamper detection, dump-config
  round-trip), wired into `test/run_tests.sh`; CONFIG/OPERATIONS docs updated.
  Audit settings are snapshotted under a mutex and refreshed on config commit
  so concurrent admin-thread auditing and reload are data-race free (TSan
  hardening smoke passes).
- `examples/janus` now routes agent gRPC through Arremon: a second TLS
  listener (`ARREMON_GRPC_PORT`, default `28444`) requires a client certificate
  (mTLS), serves HTTP/2 and streams to loopback-only Janus gRPC replicas over
  `h2c://`; `setup.sh` generates the agent-edge CA/server/client PKI, agent
  configs use `https://<host>:28444` with `tls_ca_cert`/`tls_client_cert`/
  `tls_client_key`, and the README/tutorial/enterprise docs describe the
  Windows/Linux flow. Verified end-to-end with the real Rust agent registering
  and uploading telemetry through Arremon (access log shows HTTP/2
  `RegisterAgent`/`StreamTelemetry` 200), `probe.py` 23/23 checks.
- HTTP/2 upstream proxy (`h2c://`) now supports gRPC-style streaming:
  incremental `application/grpc*`/`text/event-stream` responses with client
  backpressure and HTTP/2 trailers forwarded, streamed request bodies from
  HTTP/2/HTTP/3 clients with flow control and request trailers, `te: trailers`
  forwarding, and `http2` `Connection: close` close-delimited streaming for
  HTTP/1 clients; ordinary responses remain buffered. Added `h2s://` upstreams
  (HTTP/2 over TLS with required ALPN `h2`), mTLS client certificates via
  `proxy_tls_client_cert`/`proxy_tls_client_key` (new
  `mf_tls_client_set_client_cert` API for OpenSSL and mbedTLS profiles),
  `dump-config` scheme/client-cert round-trip and
  `test/grpc_proxy_probe.py` (16 checks, wired into `test/run_tests.sh`).
- Added tenant-aware trusted-proxy client IP resolution (`trusted_proxies`,
  `real_ip_header`) with upstream forwarding-header overwrite semantics,
  documented in `docs/CONFIG.md`.
- Added production TLS profile documentation (`docs/TLS_PROFILES.md`),
  enterprise/multi-tenant edge handbook (`docs/ENTERPRISE.md`) and the
  Janus CryptoBOM integration tutorial (`docs/tutorials/janus-crypto-bom-edge.md`).
- Added tag-driven multi-arch release workflow with provenance attestations
  and cosign-signed checksums; the Janus example renders the Linux agent config
  against a `command_signing_key_file` instead of embedding the shared key.
- Documented support/lifecycle policy and roadmap milestones/owners; added
  `scripts/trusted_proxy_probe.py` and wired it into the test suite.

## 0.8.1

### Project renamed to Arremon

- The project formerly named **Minnow** is now **Arremon**. The rename covers
  the binary (`arremon`), default configuration (`arremon.conf`), public module
  headers (`include/arremon/`), module libraries (`libarremon_mod_*.so`),
  systemd unit, packages, documentation, examples, tests and release bundles.
- GitHub links move to
  <https://github.com/Sean-Khorasani/Arremon>; GitHub redirects old repository
  URLs. The v0.8.1 release is the first release published under the Arremon
  name.
- See [`docs/MIGRATION-MINNOW.md`](docs/MIGRATION-MINNOW.md) for migration
  notes.

### New LLM/MCP guardrail module and example

- Added the native **`llm_guard`** module (`org.arremon.llm_guard`, library
  `libarremon_mod_llm_guard.so`):
  - OWASP **LLM01** prompt-injection rules, hidden/bidi Unicode checks,
    base64-obfuscated payload detection and system-prompt extraction rules;
  - OWASP **LLM02** sensitive-information rules for private keys, cloud/API
    tokens, JWTs, credential assignments, URL credentials and common PII;
  - JSON-aware response redaction that re-encodes valid JSON and preserves
    non-sensitive context;
  - MCP method/tool deny and allow policy plus `Mcp-Method`/`Mcp-Name`
    header/body validation with JSON-RPC `-32001`/`-32020` errors;
  - enforce/observe modes, custom regex rules, `X-LLM-Guard-*` headers,
    JSONL audit events, Prometheus counters and best-effort stream handling.
- Added `examples/llm-guard/`: deterministic mock OpenAI-compatible and MCP
  backend, direct/enforce/observe listeners, dashboard and manual playground,
  18-case matrix and 43-check end-to-end probe.
- Added the `arremon-0.8.1-llm-guard-linux-x86_64.zip` release bundle, bringing
  the release set to **13 example bundles** and **22 baseline release assets**
  (24 GitHub release assets including the combined CycloneDX SBOM and its
  `.sha256` sidecar).

### Development and examples

- Updated all examples, docs, tests, packaging and release scripts for the
  Arremon name and version 0.8.1.
- Added public documentation and release tooling including a static
  documentation website, Docker/Compose recipes, packaging recipes,
  technical papers and reproducible benchmarks.

## 0.8

### Platform and module API

- Version updated to **0.8** (historical Minnow release; superseded by 0.8.1).
- Native module ABI updated to **v1.14**, adding crypto-provider key
  generation, public-key export, key-creation host APIs and administrative
  `crypto keygen`, `public-key`, `sign-hex` and `verify-hex` commands.
- Module configuration, signed manifest verification, hot reload and optional
  ecosystem modules remain decoupled from the core binary.

### PKCS#11, HSM and ACME

- `pkcs11` module: multi-token/multi-slot key URIs (`token=`, `slot=`,
  `slot_id=`, `id=`, `label=`), ECDSA P-256/384/521, RSA-2048/3072/4096 and
  ML-DSA-44/65/87 key generation, DER SubjectPublicKeyInfo export and ML-DSA
  signing.
- OpenSSL TLS backend supports HSM-held EC, RSA and ML-DSA keys, PEM
  certificate chains, external-key handshake offload and kTLS fallback.
- ACME module supports multiple independent HTTP-01 jobs, HSM/provider CSR
  signing for ECDSA and ML-DSA, valid-authorization reuse on renewal and chain
  output.

### Web application firewall

- Embedded `waf` module: structured rule IDs, severities and actions, active
  blocking and passive/detect modes, configurable deny status/headers/body,
  JSONL audit events, Prometheus counters, URL-decoded request-body scanning
  and response data-loss-prevention rules.
- Added `coraza` module using the OWASP Coraza C ABI and enhanced
  `modsecurity` with matched-rule audit callbacks, intervention rule IDs,
  match metrics and block/detect modes. Both use runtime `dlopen` bridges with
  no core dependency.

### Examples and release bundles

- Added `embedded-waf`, `third-party-waf` (ModSecurity + OWASP Coraza + OWASP
  CRS 4.32.0 + SoftHSM TLS), `pkcs11-hsm` (SoftHSM 2.7.0 PKCS#11 simulator
  runtime, ECDSA/ML-DSA TLS, manual CA and local Pebble ACME) and `tls-pq-demo`,
  `dict-delta-demo` and `zero-downtime-reload` release bundles.
- Bundles include the required binaries, modules, OpenSSL runtime and CLI,
  SoftHSM runtime/tokens/tools, `pkcs11-tool` wrapper and dependencies,
  ModSecurity/Coraza libraries, rules, pre-generated certificates and keys,
  documentation and `HOWTO.md` quickstarts.

## 0.6

- **Configuration:** `include <path|glob>`, `try_files`, `alias`, `rewrite`,
  `return`, `expires`, `add_header`, CIDR prefixes in `deny_ip` and
  `MF_ADMIN_TOKEN`.
- **Proxy:** load-balanced upstream pools with health checks, HTTPS upstream
  verification and CA controls, proxy response caching with `cache flush`,
  streaming HTTP/1 request bodies and HTTP/2 (`h2c`) upstreams.
- **TLS/PKI:** automatic OCSP fetching (`tls_ocsp_staple auto`), built-in
  ACME HTTP-01 client (`arremon --acme-issue`, OpenSSL builds) and mbedTLS
  client TLS.
- **Performance and observability:** optional dynamic Brotli/Zstandard codecs,
  per-client route rate limiting with `Retry-After`, request-duration
  histogram and per-route Prometheus counters.
- **Fixes:** HTTP/2 push flow control and HEAD handling, `shutdown_grace`
  worker deadlines, shared keep-alive connection accounting, Priority header
  bounds, proxy health synchronization, CSPRNG trace IDs, `--dump-config`
  round-trip, certificate watcher coverage for all sites, atomic ACME state,
  bounded mirror worker pool, non-x86_64 assembly fallback and
  `log_rotate_count` validation.

## 0.5

- **ACME and PKI:** HTTP-01 challenge serving, certificate-change reload,
  `acme_renew_hook`, admin `acme [list|clear]`, `scripts/acme_provision.sh`
  and local ACME/PKI simulation with Pebble and ML-DSA CA support.
- **Directives and features:** `shutdown_grace`, `admin_token`,
  `max_requests_per_conn`, `error_page`, `deny_ip`, `deny_path`,
  `route_rate_limit`, `route_mirror`, log rotation, HTTP/2 server push,
  automatic worker-count detection (`workers 0`) and shared global connection
  limits.
- **Hardening:** global-only directive validation, fail-closed secret
  expansion, negative-size rejection, malformed upstream framing handling,
  WebSocket subprotocol/backlog controls, generated trace context, streamed
  gRPC/gRPC-Web responses, cache allocation fallbacks, HTTP/3 bounds and admin
  multi-word command handling.
- **Packaging:** Debian/RPM package scripts, systemd unit, Docker image,
  manual page and local ACME test dependencies.

## 0.4

- HTTP/1.1, HTTP/2, HTTP/3 over QUIC, TLS 1.2/1.3, reverse proxy, FastCGI,
  WebSocket/SSE, compression, API gateway, runtime control and zero-downtime
  reload.
- Post-quantum TLS support: ML-KEM key exchange and ML-DSA certificates on
  supporting backends.
- Reliability and configuration improvements: header-count limits, TCP Fast
  Open, global connection caps, worker auto-detection, `shutdown_grace`,
  environment expansion in gateway secrets and removal of unused io_uring
  support.
