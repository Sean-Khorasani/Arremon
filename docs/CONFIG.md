# Arremon Configuration Reference

See [`arremon.conf`](../arremon.conf) for an annotated example and
[`README.md`](../README.md) for an overview. Architecture and module lifecycle
are described in [`ARCHITECTURE.md`](ARCHITECTURE.md); module-specific
directives are documented in [`MODULES.md`](MODULES.md).
Directives are global or inside a `server { ... }` block (one nesting level).
A flat file without blocks configures the single implicit site.

Process-wide directives are **global-only**: they are rejected inside
`server { ... }` with a `path:line` error. These are `workers`,
`max_connections`, `shutdown_grace`, `admin_listen`, `admin_token`, `admin_user`,
`log_file`, `log_syslog`, `log_redact_query`, `metrics_listen`, `log_rotate_size`, `log_rotate_count`, `user`, `group`, `chroot`,
`pid_file`, `acme_renew_hook`, `module_dir`, `module_trust_dir`,
`require_signed_modules`, `allow_unsigned_modules`, `module_timeout`,
`module_shm_size`, `audit_log`, `tls_handshake_offload`, `offload_threads`
and `tls_ktls`. Provider selections such as `lb_policy`, `cache_store`,
`cache_policy` and `session_store` are also global. Everything else may be set
globally (as a default for every site) or inside a `server { }` block.

`include <path|glob>` loads another configuration file (or every match of a
shell glob) at global or block scope; relative paths resolve against the
including file's directory, include nesting is limited to 16 levels, and
relative *asset* paths inside included files still resolve against the main
configuration file's directory.

Sizes accept an optional `k`, `m` or `g` suffix (`16k`, `8m`, `1g`). Paths in
`root`, `acme_challenge_dir`, `tls_*`, `log_file`, `chroot`, `pid_file` and
route scripts/unix sockets are resolved relative to the configuration file’s
directory.

## Global directives

| Directive | Default | Description |
|---|---|---|
| `workers N` | `1` | Worker processes to fork, `1..256`; `0` auto-detects the online CPU count |
| `max_connections N` | `1024` | Connection limit (`1..1048576`); enforced across workers through the shared control block and shared by every listener |
| `shutdown_grace S` | `10` | Seconds (`0..3600`) the master waits for workers to drain in-flight requests on `SIGTERM`/`SIGINT`/`SIGUSR1`/`quit` before killing them |
| `admin_listen none\|path` | `/tmp/mfws-admin-<uid>.sock` | Runtime control Unix socket (mode 0600); `none` disables runtime control |
| `admin_token <secret>` | unset | When set, every admin command must be prefixed with `token <secret> ` (constant-time comparison); the CLI accepts the secret via `MF_ADMIN_TOKEN` instead of argv |
| `admin_user <name> <token> [admin\|readonly]` | unset | Repeatable named admin identity (max 8; name `[A-Za-z0-9_.-]`, unique; role defaults to `admin`, aliases `write`/`read` accepted). Named tokens are accepted with the same `token <secret>` prefix, checked before the legacy `admin_token`; authenticated commands are audited with `actor=<name>` (legacy token records `actor=legacy`, local/no-auth `actor=local`, failures `actor=unauthenticated`) and tokens are never written to logs or audit records (`-T`/dump-config round-trips auth directives like `admin_token`, so treat its output as sensitive). `readonly` identities may run only inspection commands (`ping`, `list`, `status`, `stats`, `conns`, `help`, `module list/info/validate`, `acme [list]`); mutating commands are rejected with `ERR forbidden` and audited as errors |
| `log_file path` | stderr | Append-only access/error log destination |
| `log_syslog spec` | off | Forward every log line as RFC3164-style syslog datagrams: `unix:/dev/log` (syslog/journald Unix datagram socket) or `udp:<host>:<port>`; `off`/`none` disables. Uses a non-blocking connected datagram socket; requires restart on change. For TLS syslog forwarding send to a local relay (rsyslog/vector/syslog-ng) |
| `log_redact_query 0\|1` | `1` | Redact request-target query strings in access logs to `?<redacted>` so tokens/passwords in URLs are not logged; set `0` to log raw targets (reloadable) |
| `metrics_listen <loopback-addr>` | off | Dedicated internal Prometheus listener (`127.0.0.1:PORT` or `[::1]:PORT`; loopback-only, cannot collide with site listen addresses). Serves only `GET`/`HEAD /metrics` without site auth, gateway transforms or site pause state; `off`/`none` disables. Requires restart on change |
| `log_rotate_size size` | `0` | Rotate `log_file` at this size (`0` disables built-in rotation) |
| `log_rotate_count N` | `5` | Number of rotated generations kept as `path.1` .. `path.N` (`1..100`) |
| `user name`, `group name` | unset | Drop worker privileges after binding listeners (names or numeric ids) |
| `chroot path` | unset | Chroot workers after startup (requires root; workers only) |
| `pid_file path` | unset | Write and remove the master PID file |
| `acme_renew_hook "command"` | unset | Shell command run by the master when the first site’s `tls_cert` mtime changes; quote multi-word commands (for example `"systemctl reload arremon"`) |
| `health_check_interval S` | `5` | Seconds between active health probes for proxy upstreams (`0` disables active probing) |
| `health_check_failures N` | `8` | Consecutive probe failures before an upstream is marked down (`1..100`) |
| `health_check_cooldown S` | `10` | Seconds a failed upstream stays marked down (`1..3600`) |
| `health_check_path /path` | unset | Optional plaintext HTTP probe path for active health checks (must start with `/`); requests `GET <path> HTTP/1.0` and requires a `2xx`/`3xx` status. Without it probes are TCP-connect only; TLS upstreams continue to use TCP-connect probes |
| `proxy_passive_failures N` | `0` | Passive outlier ejection threshold (`1..100`): consecutive observed `5xx` responses or exhausted connect failures mark an upstream down for `proxy_passive_cooldown`; `0` disables passive ejection |
| `proxy_passive_cooldown S` | `30` | Seconds a passively ejected upstream is skipped before being retried (`1..3600`) |
| `lb_policy <name>` | `round_robin` | Load-balancer policy for multi-upstream proxy route pools (built-in `round_robin`/`rr`, or a module policy registered via ABI v1.9 such as `least_conn`/`hash`) |
| `cache_store <name>` | `memory` | Proxy response cache store (built-in `memory`, or a module store registered via ABI v1.10 such as `disk` from `cache_disk`) |
| `cache_policy <name>` | unset | Proxy response cache policy (unset = core default; module policies via ABI v1.10 such as `respect_headers`/`no_set_cookie` from `cache_policy`) |
| `session_store <name>` | unset | Asynchronous module session store selected by global name (ABI v1.11; e.g. `redis` from `session_redis`) |
| `proxy_tls_verify 0|1` | `1` | Verify peer certificates and hostnames for `https://` and `h2s://` proxy upstreams |
| `proxy_tls_ca path` | system store | PEM CA bundle used for upstream TLS verification |
| `proxy_tls_client_cert path` | unset | Optional PEM client certificate chain presented on `https://`/`h2s://` upstream TLS connections (mTLS); must be set together with `proxy_tls_client_key` |
| `proxy_tls_client_key path` | unset | PEM private key matching `proxy_tls_client_cert` |
| `module_dir path` | search defaults | Directory searched for module libraries (repeatable, up to 8). Default search also includes `$MF_MODULE_DIR`, `build/modules`, `modules` and `/usr/lib/arremon/modules` |
| `module_trust_dir path` | `/etc/arremon/trusted-keys.d` | Directory of trusted Ed25519 module-signing keys for validating manifest signatures (repeatable, up to 8) |
| `require_signed_modules 0\|1` | `0` | Reject hash-only unsigned manifests (unless `allow_unsigned_modules 1`) |
| `allow_unsigned_modules 0\|1` | `0` | Permit modules without a manifest/unsigned manifests (development only); signed manifests are still verified and invalid signatures rejected |
| `module_timeout ms` | `5000` | Async module hook timeout for `MF_FLOW_PAUSE` requests; expired hooks answer 504 (`100..600000`) |
| `module_shm_size size` | `8m` | Shared-memory arena mapped before fork and shared by all workers for module `shm_alloc`/`shm_offset` APIs (`4k..256m`); fixed until restart (reload changing it is rejected). Arena state persists across reloads |
| `audit_log path` | unset | Append-only hash-chained JSONL audit file for module `audit_event` records (and core events when `core_audit 1`); paths resolve relative to the config file. Each line carries `seq`, `ts`, `kind` (`module`/`core`), `module`, `event`, `detail`, request `client_ip`/`method`/`path` when available, `prev_hash` and `hash` (`SHA-256(prev_hash + payload)`); writes are serialized with an exclusive file lock. Verify with `scripts/verify-audit-log.py <path>` |
| `core_audit 0\|1` | `0` | Also append core control-plane events (`kind:"core"`, `module:"arremon"`): `admin_command` (result + sanitized command + actor), `config_reload` (result ok/error with abort reason), `module_load`/`module_unload`/`module_reload` (result and module name), `auth_failure`, `tls_handshake_failure`, `tls_cert_reload`. Requires `audit_log`; admin `token <secret>` prefixes are stripped and never persisted |
| `tls_handshake_offload 0\|1\|auto` | `auto` | External-key TLS handshake offload. `auto` moves handshakes on listeners serving an external-key site to the per-worker offload pool using OpenSSL memory BIOs; `1`/`on` forces offload for every TLS handshake; `0`/`off` keeps synchronous inline handshakes. OpenSSL builds; mbedTLS accepts the option but uses inline TLS |
| `offload_threads N` | `0` (auto: 2) | Shared per-worker offload pool threads (`0..32`), used by module async hooks and TLS handshake offload. Fixed at worker startup when the pool starts |
| `tls_ktls 0\|1` | `0` | Enable Linux kernel TLS (kTLS) on OpenSSL builds where supported. Reports `ktls=1` in `--tls-features`; on unsupported builds/kernels or mbedTLS it falls back cleanly to userspace TLS. Large static files use `SSL_sendfile` when kTLS is active. Not available for QUIC or memory-BIO offloaded handshakes |

## Modules

Modules are optional shared libraries enabled with `module <name> { ... }`
blocks at global scope or inside a `server { ... }` block. The raw block text
is passed to the module; global and site blocks are both provided when a
module compiles per-site configuration. Module blocks may contain module
specific directives, comments and quoted values; they are not interpreted by
the core parser.

```nginx
module_dir /usr/lib/arremon/modules

module waf {
    mode block
    replace_response "hello world" "hello WAF"
}

server {
    listen 0.0.0.0:8080
    # site block merges over the global block
    module waf {
        mode detect
    }
}
```

Libraries are resolved as `libarremon_mod_<name>.so`, `<name>.so`,
`lib<name>.so`, or `<name>/<name>.so` inside each `module_dir`. With
`allow_unsigned_modules 0` each library needs a sibling `.manifest` file
generated by `make modules` containing `name=<name>` and `sha256=<hex>`.
Optional `sig=ed25519:<base64>` and `key_id=<id>` lines are verified against
trust keys in `module_trust_dir` (invalid signatures are always rejected).
Set `require_signed_modules 1` to require signatures; sign manifests with
`scripts/sign_module_manifest.sh`.

Runnable configurations showing the core-only baseline and optional modules
live in [`examples/core-only/`](../examples/core-only/README.md),
[`examples/with-modules/`](../examples/with-modules/README.md) and
[`examples/proxy-pool-cache/`](../examples/proxy-pool-cache/README.md), with a
full SoftHSM/PKCS#11 TLS + active/passive WAF deployment in
[`examples/pkcs11-hsm/`](../examples/pkcs11-hsm/README.md); see
[`MODULES.md`](MODULES.md) for every module directive. A real
third-party WAF deployment (ModSecurity + OWASP Coraza + CRS under Arremon
with HSM TLS) lives in
[`examples/third-party-waf/`](../examples/third-party-waf/README.md).

`arremon reload` stages configuration and modules per worker, then commits or
aborts the transaction across all workers as a unit. Failed module compilation
keeps the previous configuration active everywhere. `arremon module list
[--json]`, `module info <name>`, `module validate <path>` and `module reload
[config]` expose module metadata and validation; admin `module load`/`unload`
manages an unreferenced module overlay committed across workers, and
configured modules are activated or removed through their configuration block
plus reload. Module host APIs include async request hooks, a cross-worker
shared KV store, shared-memory arena, Prometheus metrics, W3C trace
context/spans and audit logs, an HTTP/1.1+HTTP/2 module client (h2c and TLS
ALPN h2 with pooling, streaming and cancellation), external crypto providers
and codecs, STREAM phase SSE/WebSocket frame hooks and TLS_HELLO SNI/ALPN
selection hooks.

See [`MODULES.md`](MODULES.md) for the module catalog, configuration
directives, security model and lifecycle. The optional `wasm` module hosts
sandboxed WebAssembly filters configured with `wasm_path`, `backend`
(`auto|interpreter|component|proxy_wasm`), `fuel`, `memory_pages`,
`max_wasm_bytes`, `timeout_ms`, `max_instances`, `cache_dir` and an `allow`
capability list (including `metrics` and `async`). Component/WASI 0.3 and
Proxy-Wasm backends use the optional `libarremon_wasmtime.so` helper built by
`make module-wasmtime`; interpreter-only builds remain dependency-free. See
[`WASM.md`](WASM.md) for the WebAssembly host reference.

## Server block

### Listeners and routing

- `listen host:port` — plaintext HTTP listener (repeatable per site)
- `tls_listen host:port` — HTTPS listener; requires `tls_cert` and `tls_key`
  in the same scope
- `quic_listen host:port` — HTTP/3 over QUIC; requires TLS material and a
  QUIC-capable backend
- `quic_idle_timeout S` — QUIC idle timeout, `1..600` seconds (default `30`)
- `server_name name` — exact or `*.example` wildcard virtual host (repeatable,
  up to 16)
- `default_server` — mark the block as the default site for its listeners
- `strict_host 0|1` — reject requests whose `Host` matches no site name
  (`421 Misdirected Request`)
- `redirect <url>` — answer every request with `301 Moved Permanently`
- `root path` (default `static`), `index file` (default `index.html`)
- `health_path /path` — built-in JSON health endpoint (opt-in)
- `metrics_path /path` — built-in Prometheus metrics endpoint (opt-in)

### Access control, errors and connection limits

- `max_requests_per_conn N` — HTTP/1 keep-alive request cap per connection
  (`0..1000000`, default `0` = unlimited); the final response carries
  `Connection: close`
- `error_page <status> <path>` — serve `<root><path>` (HTML, first 64 KiB) for
  a `4xx`/`5xx` status; repeatable, up to 8 entries. HEAD requests and
  unreadable files use the built-in text error
- `deny_ip <ip>[\/<prefix>]` — block an IPv4/IPv6 literal or CIDR prefix
  (for example `10.0.0.0/8`, `2001:db8::/32`) with `403`; repeatable, up to 8.
  Addresses are validated, canonicalized and range-checked at config load
- `deny_path <prefix>` - block a decoded path prefix with `403`; repeatable,
  up to 8 (plain string-prefix match, so `/admin` also blocks `/administrator`)
- `trusted_proxies <ip|cidr> [...]` - mark reverse proxies whose forwarding
  headers are trusted for the effective client IP (up to 16 IPv4/IPv6 entries,
  validated/canonicalized at config load). Requests from any other peer ignore
  and strip inbound forwarding headers. `real_ip_header x-forwarded-for` (default
  when trusted proxies are configured), `x-real-ip`, `forwarded` or `off` selects
  the header; X-Forwarded-For/Forwarded chains use the right-most untrusted hop.
  Upstream proxy requests receive only the effective client IP in `X-Real-IP`
  and `X-Forwarded-For` (attacker chains are never appended); gateway IP rate
  limits and access logs also use the resolved client IP
- `alias </url-prefix> <directory>` — serve static URLs starting with the
  prefix from `<directory>` instead of `root` (repeatable, up to 4, first
  match wins)
- `try_files <uri> ... <uri>|=NNN` — when a static file is missing, try the
  listed URIs (relative to `root`); intermediate candidates are used only if
  they exist, and the last value is either a URI fallback or a `=NNN` status
- `rewrite </prefix> </replacement>` — replace a decoded path prefix before
  routing (repeatable, up to 4, first match wins, applied once per request)
- `return <status> [url|text]` — answer every request directly (`200..599`);
  for 3xx the value is the `Location` (`$uri` and `$request_uri` are
  expanded), otherwise it is the response body
- `expires <duration>|off` — convenience form for static `cache_max_age`
  using `s`, `m`, `h`, `d` or `w` suffixes (for example `1h`, `30d`)

### Static files, caching and limits

- `cache_size size` (default `8m`), `cache_file_max size` (default `128k`),
  `cache_entries N` (default `512`), `cache_revalidate seconds`
  (default `1`), `cache_max_age seconds` (default `0`)
- `max_header size` (`>= 1024`, default `16k`), `max_body size` (default `1m`)
- `header_timeout S` (default `15`), `body_timeout S` (default `60`),
  `keepalive_timeout S` (default `75`), `send_timeout S` (default `60`),
  `backend_timeout S` (default `30`)

### HTTP/2

- `http2 0|1` (default `0`), `http2_max_streams N` (`1..8192`),
  `http2_max_header_list size`, `http2_prior_knowledge 0|1`
- `http2_push 0|1` — enable HTTP/2 server push (default `0`) for successful
  static responses
- `http2_push_resource /path` — resource to promise and push (repeatable, up
  to 8). The path is resolved under the site `root`; resources that do not
  exist are skipped without a `PUSH_PROMISE`. Pushes use new even-numbered
  streams and only happen when the client left push enabled

### Compression and early hints

- `gzip 0|1` (default `1`), `gzip_level 1..9` (default `6`),
  `gzip_min_size size` (default `256`), `gzip_max_size size` (default `4m`),
  `gzip_types <mime> ...` (alias: `mime_gzip_types`). The same toggle/settings
  enable dynamic Brotli and Zstd when the `codec_brotli`/`codec_zstd` modules are
  configured and the optional `libbrotlienc`/`libzstd` libraries are present
  at runtime (precompressed sidecars take precedence)
- `precompressed 0|1` (default `1`; alias: `gzip_static`),
  `prefer_precompressed 0|1` (default `1`)
- `early-hints 0|1` (default `0`), `early_hint "<Link header>"` (repeatable,
  up to 8)

### TLS and ACME

External private keys: on OpenSSL builds `tls_key` accepts a `pkcs11:` (or
generic `provider:<name>:<uri>`) URI resolved through a crypto-provider module
such as `modules/pkcs11`; the certificate chain remains a PEM file and the
private key never leaves the token. RSA and EC keys are supported; ML-DSA
external keys use the built-in OpenSSL provider on OpenSSL ≥ 3.5 builds
(mbedTLS rejects external key URIs with a clear error). `tls_cert` files may
contain a PEM leaf followed by issuer chain certificates (DER is leaf-only).
With the default `tls_handshake_offload auto`, handshakes on listeners serving an external-key
site run on the per-worker offload pool over memory BIOs, so a slow HSM/PKCS#11
signature does not stall the event loop; `header_timeout` bounds the handshake
and late completions after disconnect/timeout are discarded. `tls_handshake_offload 0`
forces synchronous inline provider calls. External-key QUIC handshakes remain
synchronous, and kTLS is not negotiated over offloaded memory-BIO handshakes
(they use userspace TLS records). Provider callbacks may run on worker threads
and must synchronize shared key/session state.

- `tls_cert path`, `tls_key path` — certificate chain and private key
- `tls_cert_pq path`, `tls_key_pq path` — optional ML-DSA dual-certificate
  pair (OpenSSL ≥ 3.5; rejected with a clear error by mbedTLS)
- `tls_min_version 1.2|1.3` (default `1.2`), `tls_alpn <list>`
  (default `http/1.1`), `tls_tickets 0|1` (default `1`)
- `tls_ocsp_staple <file|auto>` — path to a DER-encoded `OCSPResponse`
  file, or `auto` to fetch the response from the certificate's AIA OCSP URL
  at startup and refresh it every 30 minutes in a background thread (OpenSSL
  backend; fetched responses are verified against the issuer and must report
  GOOD; failed refreshes keep the last valid staple; rejected by mbedTLS)
- `tls_crl path` — CRL file enforced with client-certificate verification
- `tls_client_ca path` — CA bundle used to verify client certificates
- `tls_verify_client 0|1|optional|required` — client-certificate policy
  (aliases: `off` = `0`, `on` = `1` = `required`; default `0`). `optional`
  allows an absent certificate but rejects an invalid one; any non-`0` mode
  requires `tls_client_ca`
- `tls_early_data 0|1` — QUIC 0-RTT early data (requires `quic_listen`)
- `tls_cert_compression 0|1` — RFC 8879 zlib certificate compression
  (OpenSSL ≥ 4.0 built with zlib)
- `tls_ech_key path`, `tls_ech_config path` — server-side ECH config/key
  (OpenSSL ≥ 4.0; both may name the same PEM file)
- `tls_sct` — rejected with a clear error (certificate transparency is not
  supported)
- `acme_challenge <token> <keyauth>` — pre-register an HTTP-01 key
  authorization (repeatable, up to 8 per site). Served as `text/plain` at
  `/.well-known/acme-challenge/<token>`; `acme list` shows a `used` flag
- `acme_challenge_dir <path>` — serve `/.well-known/acme-challenge/<token>`
  from `<path>/<token>` files (for example a certbot webroot)
- `acme_renew_hook "command"` (global) — run when the first site’s `tls_cert`
  mtime changes; the same change also triggers a zero-downtime reload

The master checks the first site’s `tls_cert` mtime every 60 seconds. When it
changes (for example after a renewal), it triggers a config reload so workers
load the new certificate, and runs `acme_renew_hook` if configured. The admin
commands `acme list`, `acme clear` and `cache flush [site]` manage challenges
and the static cache at runtime. See [`ACME.md`](ACME.md) for a production workflow and the local
Pebble-based ACME/PKI simulation.

### API gateway

- `api_auth 0|1`, `api_key <id> <secret>` (up to 16; `$VAR` / `${VAR}`
  environment expansion supported), `api_key_header name` (default
  `X-API-Key`)
- `rate_limit <n> <window> <ip|api_key|client>` — up to 3 rules, one per
  scope; `window` is in seconds (≤ 86400)
- `request_signing 0|1`, `signing_max_skew seconds` (default `300`),
  `signing_key <id> <secret>` (up to 16; environment expansion supported)
- `request_header_set <name> <value>`, `request_header_remove <name>`,
  `response_header_set <name> <value>` (alias: `add_header <name> <value>`),
  `response_header_remove <name>` — up to 16 rules each
- `response_body_replace <from> <to>` — up to 4 rules

### Upstreams and routes

- Request bodies for `proxy` and `fastcgi` routes are streamed on HTTP/1 when
  the headers arrive before the body (Content-Length and chunked framing are
  relayed as-is with end-to-end backpressure; the total is still capped by
  `max_body`).
- `proxy <prefix> <address|https://address|h2c://address|h2s://address> [weight=N]` -
  repeat with the same prefix to add more upstreams to a round-robin pool (up
  to 16 targets); optional `weight=N` (`1..1000`, default `1`) sets the
  built-in weighted round-robin share for that target (and is passed to module
  LB policies as candidate weight); unhealthy targets are skipped using the
  global `health_check_*` settings. Idempotent fully-buffered requests (GET/HEAD/PUT/
  DELETE/OPTIONS/TRACE) are retried once against the next untried healthy
  target when the selected upstream fails to connect or closes/errors before
  response headers; the failed target records a health failure. Streaming
  uploads, `Upgrade` requests and non-idempotent methods are never replayed.
  Prefix the address with `https://` to use TLS
  (verified against the system trust store or `proxy_tls_ca`, controllable
  with `proxy_tls_verify`), with `h2c://` to speak HTTP/2 with prior knowledge,
  or with `h2s://` to speak HTTP/2 over TLS with ALPN `h2` (TLS verification,
  `proxy_tls_ca` and optional mTLS client certificates apply). HTTP/2
  upstreams support gRPC-style bidirectional streaming: request bodies from
  HTTP/2 or HTTP/3 clients stream as flow-controlled DATA frames (including
  request trailers), response `application/grpc*` and `text/event-stream`
  bodies stream incrementally to the client with flow control/backpressure,
  and HTTP/2 trailers (for example `grpc-status`) are forwarded to HTTP/2 and
  HTTP/3 clients; other responses are buffered and reframed as before. HTTP/1
  clients receive streamed bodies close-delimited. HTTP/1.1 `Upgrade` requests (for example WebSocket endpoints
  of Go/Python/Node applications) are proxied end-to-end: `Connection`/
  `Upgrade` are forwarded, a `101 Switching Protocols` response becomes a
  bidirectional raw tunnel with backpressure, and that upstream connection is
  not returned to the keep-alive pool. Works for plain and `https://` upstreams
  and pool targets. Non-101 responses are handled normally. HTTP/2 extended
  CONNECT (RFC 8441) WebSocket is handled by the `ws` route instead

- `proxy_cache <seconds>` — cache successful buffered GET proxy responses
  for this many seconds (`0` disables; default `0`); `cache flush` (admin)
  purges both the static and proxy caches
- `proxy_cache_max <size>` — largest proxy response that may be cached
  (default `256k`; up to 64 entries per worker with LRU eviction)
- `upstream <protocol> <prefix> <address>` — route to a module-registered
  upstream protocol (ABI v1.12; e.g. `scgi`, `uwsgi`, `ajp`). Request bodies
  are buffered for these routes; response decoding is buffered by the module.
- `fastcgi <prefix> <address> <script>`
- `ws <prefix> <address>` — terminate the WebSocket handshake at Arremon and
  tunnel raw frames to a backend that speaks the `MFWS/1` preamble (see
  `examples/ws-chat/`). To reverse-proxy a standard WebSocket application that
  performs its own handshake, use a `proxy` route instead
- `route_rate_limit <prefix> <limit> <window>` — per-client (client IP),
  per-route fixed-window limit (`limit 1..1000000`, `window 1..86400`
  seconds) for an already-declared route prefix; excess requests get `429`
  with a `Retry-After` header. Buckets use a bounded 1024-entry per-worker
  hash table and fail open if exhausted
- `route_mirror <prefix> <address>` — best-effort copy of each request for an
  already-declared route prefix (max 128 in-flight copies, ~500 ms connect
  timeout, dropped when saturated)
- `use_as_dictionary <url> <match> [id]` — RFC 9842 dictionary rule (up to 4
  per site)

`address` values accept `host:port`, `[ipv6]:port`, `unix:/path`, or DNS
hostnames.

### Logging

- `log_level silent|error|warn|info|debug` (default `info`)
- `log_format common|json` (default `common`)
- `tenant_label <label>` — optional sanitized tenant identifier (`[A-Za-z0-9_.:-]`,
  ≤63 chars, block scope with global default inheritance) added to JSON access
  logs as `"tenant"`, to common logs as `tenant=<label>`, and to per-site
  Prometheus metric label sets as `tenant="<label>"`; core audit `auth_failure`
  and `tls_handshake_failure` details append `tenant=<label>` (all omitted when
  unset)

Both may be set globally or per `server { }` block; runtime overrides set
through the admin socket take precedence until restart.
