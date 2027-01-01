# Operations Guide

This guide covers runtime control, reload behavior, logging, process
supervision and production deployment for Arremon. Configuration directives are
documented in [`CONFIG.md`](CONFIG.md); architecture and module lifecycle are
described in [`ARCHITECTURE.md`](ARCHITECTURE.md).

## Runtime control

Arremon exposes a mode-0600 Unix admin socket at
`/tmp/mfws-admin-<uid>.sock` by default. Configure a stable path in
production:

```nginx
admin_listen /run/arremon/admin.sock
# admin_listen none      # disable runtime control
```

The server binary is also the control client. Select a socket with
`--admin <path>`, the `MFWS_ADMIN` environment variable, or the configured
default:

```sh
./arremon ping
./arremon list
./arremon status example.com
./arremon stats
./arremon conns
./arremon pause example.com
./arremon resume example.com
./arremon drain example.com
./arremon undrain example.com
./arremon log_level debug
./arremon log_format json
./arremon cache flush [site]
./arremon acme list
./arremon acme clear
./arremon reload [path]
./arremon quit
```

Module administration is available through the same socket:

```sh
./arremon module list [--json]
./arremon module info <name|id>
./arremon module validate <path>
./arremon module load <path>
./arremon module unload <name>
./arremon module reload [config-path]
./arremon module reload <name> <path>
```

Admin authentication supports either the legacy `admin_token <secret>` or
named identities via repeatable `admin_user <name> <token> [admin|readonly]`
(up to 8; role defaults to `admin`). With named users configured, commands
authenticate as that name and core audit records include `actor=<name>`
(`admin_command` sanitized detail ends with `actor=...`; raw tokens are never
persisted; legacy token records `actor=legacy`, unauthenticated attempts
`actor=unauthenticated`). `readonly` identities are limited to inspection
commands (`ping`, `list`, `status`, `stats`, `conns`, `help`,
`module list/info/validate`, `acme [list]`); any mutating command is rejected
with `ERR forbidden` and recorded as an audited error. Prefix every command
with `token <secret> `, for example:

```sh
./arremon --admin /run/arremon/admin.sock token "$MF_ADMIN_TOKEN" stats
```

The CLI also reads `MF_ADMIN_TOKEN` from the environment so the secret does
not need to appear in process arguments.

`pause` returns 503 for new requests while established keep-alive
connections, cached responses and WebSocket tunnels remain active. `drain`
blocks new work while an undrain or reload is pending. `quit` asks the master
to perform a graceful shutdown. Runtime overrides of `log_level` and
`log_format` remain in effect until restart, including across configuration
reloads.

## Configuration and certificate reloads

### Zero-downtime configuration reload

```sh
./arremon reload
./arremon --admin /run/arremon/admin.sock reload /etc/arremon/arremon.conf
```

Workers validate and apply the new configuration at a safe point in the event
loop without dropping active connections. Cached response templates are
invalidated so new policy applies to subsequent requests on existing
connections.

Reload preserves the site count, listener layout, cache policy and timing
limits, global worker/connection limits and TLS policy (minimum version,
tickets, ALPN, certificate compression). Per-site routes, roots, server names,
strict-host policy, HTTP/2 settings, early hints, redirects, logging,
certificate/key/CRL/client-CA paths and verification policy can be changed
live.

For configurations with modules, `reload` performs a staged all-worker
transaction: every worker prepares and validates the new configuration and
module generation before any worker commits it. A compile or load error keeps
the previous configuration active across all workers.

### Certificate rotation

Point `tls_cert`, `tls_key`, `tls_crl`, `tls_client_ca` and related paths at
files that are replaced atomically (for example symlinks into a versioned
directory). Arremon replaces TLS contexts for new connections while existing
connections finish with the previous context.

The master periodically checks the certificate file metadata for the site
configured to trigger certificate-change handling. When the file changes it
triggers a zero-downtime configuration reload and runs the global
`acme_renew_hook` command, if configured. Explicit `reload` is also available
after external certificate deployment.

### OCSP and CRL

For OpenSSL builds, `tls_ocsp_staple auto` fetches the OCSP response from the
certificate's AIA responder at startup, verifies it against the issuer and
requires a `GOOD` status. Valid staples refresh periodically in the
background; failed refreshes keep the last valid staple. `tls_crl` enforces
revocation for client-certificate verification. Invalid or unavailable
certificate material fails closed.

## Logging and observability

### Access and error logs

Set `log_level` and `log_format` globally or per site (and optionally
`tenant_label <label>` to tag access logs and per-site Prometheus metrics with
a tenant identifier; JSON log `"tenant"` field, common `tenant=` suffix,
and `tenant="..."` metric label, plus `tenant=<label>` in core audit
auth/TLS failure details):

- `log_level`: `silent`, `error`, `warn`, `info`, `debug`
- `log_format`: `common` or `json`

Logs are written to stderr by default. `log_file <path>` appends to a file;
worker logs are queued to a bounded asynchronous writer so slow disks or full
pipes do not block the event loop. Overflow drops lines and emits a warning.

Use size-based rotation with `log_rotate_size` and `log_rotate_count`, or
rotate externally and signal the master with `SIGHUP` to reopen the file.
The `common` format is:

```text
client [local-time offset] "METHOD target proto" status bytes "referer" "user-agent" req_id=<id>
```

JSON logs include the same fields plus numeric `latency_us` and `latency_ms`
durations. Log escaping prevents header-injected lines; JSON output emits
valid UTF-8 with invalid bytes replaced. Request-target query strings are
redacted to `?<redacted>` by default (`log_redact_query 1`; set `0` to log the
raw target) so access tokens or passwords carried in URLs do not reach logs.

`log_syslog unix:/dev/log` (syslog or systemd-journald's `/dev/log` socket) or
`log_syslog udp:<host>:<port>` additionally forwards every emitted line as a
non-blocking RFC3164-style datagram (`<134>arremon[pid]: <line>`) from every
worker; each worker writes to the same file/stderr destination as before.
`log_syslog off` (default) disables forwarding. Syslog forwarding uses
datagrams only; for TLS-encrypted central logging (or journald native fields),
point `log_syslog` at a local relay (rsyslog/vector/syslog-ng) or capture
stderr via systemd and let the relay forward with TLS. Changing `log_syslog`
requires a restart; `log_redact_query` reloads live.

### Audit events

Set `audit_log <path>` to append structured JSONL records emitted by modules
through the host `audit_event` API. Records include a timestamp, module name,
event, detail, request client/method/path when available, and a tamper-evident
hash chain: `seq` (monotonic), `prev_hash` and `hash` =
`SHA-256(prev_hash + record_payload)`; appends are serialized with an
exclusive file lock so multiple workers share one chain. Module audit events
are used for authentication, WAF, rate limiting, ACME and PKCS#11 operations.

Add `core_audit 1` to also record core control-plane admin commands
(`kind:"core"`, `module:"arremon"`, `event:"admin_command"`) such as
`pause`/`resume`, `reload`, `cache flush`, `module` operations and rejected
admin authentication attempts. Each record carries `result=ok|error`
(non-`ERR` replies are `ok`), the sanitized command line and `actor=<identity>`;
the optional `token <secret>`
auth prefix is stripped and never written. Core auditing is opt-in so existing module-only audit
consumers keep receiving only module events; without `audit_log`, audit
writes are no-ops.

Broader core security events emitted when `core_audit 1` is enabled:

- `auth_failure` — gateway API-key or request-signature denials
  (`kind=api_key|signature`, `reason=<error code>`), with client IP, HTTP
  method and request path; raw keys/signatures are never written.
- `tls_handshake_failure` — failed frontend TLS handshakes
  (`stage=read|handshake`), with client IP.
- `tls_cert_reload` — the master detected a certificate file mtime change and
  triggered a zero-downtime reload/renewal hook.
- `config_reload` — config reload outcome (`result=ok` or
  `result=error reason=no_config_path|validation_failed|worker_abort`).
- `module_load` / `module_unload` / `module_reload` — admin module lifecycle
  outcomes with sanitized module name (`result=ok module=<name>` or
  `result=error`).

`auth_failure` and `tls_handshake_failure` are rate-limited to one record per
event kind per worker per second; burst counts are folded into the next
record's `suppressed=<n>` detail so attackers cannot force unbounded audit
fsyncs. The records share the same `seq`/`prev_hash`/`hash` chain and are
verified by `scripts/verify-audit-log.py`.

Verify the chain (and detect tampering, truncation-order errors or malformed
records) with:

```sh
python3 scripts/verify-audit-log.py /path/to/audit.jsonl
# -> AUDIT-LOG-OK: N records, hash chain intact   (exit 0)
```

### Health and metrics endpoints

Enable per-site built-in endpoints:

```nginx
health_path /healthz
metrics_path /metrics
```

- `health_path` returns JSON with `200` while running and `503` while paused
  or draining.
- `metrics_path` exposes Prometheus text metrics including `arremon_up`,
  `arremon_workers`, `arremon_build_info`, request/status/byte/connection
  counters, request-duration histograms, per-route counters,
  `arremon_tls_handshakes_total` / `arremon_tls_handshake_failures_total`
  (TCP TLS handshakes, site-labelled), `arremon_proxy_cache_requests_total`
  with `result="hit"|"miss"` for `proxy_cache` lookups,
  `arremon_rate_limited_total{scope="ip"|"api_key"|"client"}` for gateway
  `rate_limit` rejections, `arremon_auth_failures_total{reason=...}` for
  gateway API-key/signature denials (`missing_api_key`, `invalid_api_key`,
  `missing_signature`, `invalid_signature`, `unknown_signing_key`,
  `stale_timestamp`, `replay_detected`, `replay_cache_full`, `other`),
  `arremon_route_rate_limited_total{route=...}` for route limits,
  `arremon_proxy_upstream_failures_total`,
  `arremon_proxy_upstream_retries_total` and
  `arremon_proxy_upstream_5xx_total` for proxy pool health/failover,
  `arremon_offload_jobs_total` / `arremon_offload_queue_depth` for the shared
  worker offload pool, and `arremon_module_*` series registered by modules.

The endpoints bypass pause/redirect/response transforms and remain subject to
API gateway authentication and rate limits.

For scraping without exposing a public site path (and independent of site API
auth, gateway rate limits and pause/drain state), configure a loopback-only
internal metrics listener:

```nginx
metrics_listen 127.0.0.1:9163
```

It serves only `GET`/`HEAD /metrics` (other paths return 404, other methods 405)
using the same Prometheus text exposition, and cannot share an address with a
site `listen`/`tls_listen` listener. `metrics_listen off` disables it; changing
the directive requires a restart. Keep the listener loopback-only (enforced by
config validation) and scrape it from a local Prometheus/agent or via an SSH
tunnel/service mesh; it is never exposed on non-loopback interfaces.

### Tracing

Arremon accepts W3C `traceparent`/`tracestate` request headers, generates a
request trace context when absent and propagates it to proxy/FastCGI
upstreams. Modules can create child spans and attach attributes through the
host tracing API; the `otel` module exports metrics to OTLP/HTTP JSON and,
with `traces_endpoint` (or an endpoint ending in `/v1/metrics`, which derives
`/v1/traces`), exports sampled request server spans plus module child spans as
OTLP/HTTP JSON traces suitable for Tempo/Jaeger/OTel Collector ingestion.
Spans carry trace/span/parent IDs, kind, start/end Unix nanoseconds, HTTP
method/path/status/response-size attributes and OK/ERROR status; export runs
in the module background thread with a bounded span queue.

## Deployment and process supervision

### systemd

The repository includes `scripts/arremon.service` with readiness notification
and `SIGHUP` log reopen support. Set `NOTIFY_SOCKET` through systemd; Arremon
sends `READY=1` after startup, `RELOADING=1`/`READY=1` around reloads and
`STOPPING=1` during graceful shutdown without linking `libsystemd`.

Use `Type=notify`, a dedicated service user, and a writable state directory
for `admin_listen`/`log_file`. Grant access only to the runtime material
required by the selected modules (TLS files, HSM library, ACME webroot, cache
directories).

### Privilege drop and chroot

- `user <name|uid>` and `group <name|gid>` resolve at startup and fail closed
  if invalid. Workers call `initgroups`, `setgid`, `setuid`, set
  `PR_SET_NO_NEW_PRIVS` and disable core dumps after binding listeners and
  loading startup TLS material. The master retains supervision privileges.
- Running as non-root only allows matching the current user/group.
- `chroot <dir>` applies to workers after `initgroups` and before `setuid`.
  Document roots, backend Unix sockets, config reload paths and log rotation
  paths must be reachable inside the jail; startup TLS material is loaded
  before entering the chroot.
- `pid_file <path>` is written by the master after listeners are bound and
  removed on graceful exit.

### Graceful shutdown

`SIGTERM`, `SIGINT`, `SIGUSR1` and `arremon quit` initiate graceful shutdown.
Workers stop accepting new requests and drain in-flight work up to
`shutdown_grace` seconds (default `10`) before termination. `SIGHUP` reopens
log files and does not reload configuration.

### Multi-worker considerations

- With `workers > 1`, the master preloads the startup document root before
  fork so workers inherit cached responses copy-on-write. Files created or
  revalidated after startup remain per-worker; use `cache_revalidate` to bound
  staleness.
- Gateway rate-limit buckets, request-signing replay state, site state and
  module shared metrics/KV live in shared memory across workers.
- Use one `admin_listen` socket per concurrent instance; the shared control
  block is isolated by configuration path and unlinked on exit.
- Keep Unix sockets on a local filesystem rather than network or WSL-backed
  mounts if the platform restricts `bind(2)` on those paths.

## Capacity planning

- Keep `max_connections` at a value your file-descriptor limit and worker
  memory budget can sustain. The limit is global across workers.
- Bound request bodies with `max_body`, request headers with `max_header`, and
  backend response sizes with proxy/FastCGI streaming thresholds.
- Size module shared memory with `module_shm_size` when using module KV or
  shared metrics; it is fixed until restart.
- Bound module async calls with `module_timeout`, `offload_threads` and
  per-module timeouts/queue sizes.
- Use `tls_ktls 1` and handshake offload for TLS-heavy workloads where
  supported, and monitor CPU/memory and event-loop latency as part of normal
  capacity testing.
