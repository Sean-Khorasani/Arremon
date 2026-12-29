# Minnow

**A fast, compact web server for modern protocols and edge workloads.**

Minnow is an event-driven web server written in C11. It combines low-overhead
static file serving with TLS 1.2/1.3, HTTP/2, HTTP/3/QUIC, reverse proxy,
FastCGI, WebSocket and SSE offloading, response compression, an API gateway,
runtime control and zero-downtime configuration reloads — all in a small
single binary with no application framework or runtime dependencies beyond
the C library and the selected TLS implementation.

[Highlights](#highlights) · [Quick Start](#quick-start) · [Configuration](#configuration) · [Operations](#operations) · [ACME and PKI](#acme-and-local-pki-simulation) · [Testing](#testing) · [Benchmarks](#benchmarks) · [Releases](#releases-and-example-bundles) · [Examples](#examples) · [Limitations](#limitations-and-scope) · [Documentation](#documentation)

## Highlights

| | |
|---|---|
| **Modern protocols** | HTTP/1.1, HTTP/2 (h2/h2c with RFC 9218 priorities and `PRIORITY_UPDATE`), HTTP/3 over QUIC v1 (graceful GOAWAY, response trailers, QUIC CID management, 0-RTT anti-replay), TLS 1.2/1.3, WebSocket (HTTP/1.1 and RFC 8441), SSE streaming, WebTransport flow control and server-initiated streams |
| **Fast static delivery** | Bounded in-memory cache, direct `sendfile()` streaming, keep-alive response templates, byte ranges, conditional requests, 100-continue and bounded chunked uploads |
| **Compression** | Built-in gzip/DEFLATE, optional dynamic Brotli/Zstd via `codec_brotli`/`codec_zstd` modules (dlopen of system libraries), precompressed `.br`/`.zst`/`.gz` sidecars, plus RFC 9842 dictionary transport (`.dcb`/`.dcz`) |
| **Application offload** | HTTP reverse proxy, FastCGI (PHP-FPM, CGI wrappers), cached hostname DNS resolution, WebSocket frame tunnels and live SSE passthrough |
| **API gateway** | API keys, per-IP/API-key/client token-bucket rate limits, HMAC-SHA256 request signing with bounded replay cache, and request/response transformations |
| **TLS & post-quantum** | mbedTLS 3.6.5 or OpenSSL backends, SNI virtual hosts, ALPN, session tickets, OCSP stapling and live staple refresh, ML-KEM groups, ML-DSA dual certificates, ECH, TLS certificate compression, ACME HTTP-01 challenge serving and HSM/PKCS#11-held EC/RSA/ML-DSA TLS keys |
| **Operations** | Multi-site virtual hosting, runtime stats/connections, pause/drain, live log-level changes, zero-downtime config reloads, certificate-change reloads with renewal hooks, HTTP/2 server push and graceful shutdown |
| **Extensible modules** | Hot-pluggable native modules via a stable C ABI: WAF + optional ModSecurity/Coraza native bridges (structured active/passive rules, SOC JSONL audit + metrics, inline request/response inspection, TLS-terminating reverse-proxy rewriting), ACME HTTP-01 with HSM-key CSR/renewal, OIDC/JWT + browser PKCE login, LDAP/AD, Basic auth, forward-auth sidecar client, PKCS#11 crypto/keygen provider, Vault secrets, Redis sessions, upstream protocols (SCGI/uWSGI/AJP), LB policies, disk cache, shared rate limiter, OpenTelemetry export, regex rewriting, dynamic Brotli/Zstd codecs, WebTransport handlers/proxy |
| **Reliability** | Strict request and header bounds, fail-closed configuration validation, graceful timeout handling and predictable resource usage |

## Quick Start

### Requirements

- Linux (epoll, nonblocking sockets, `sendfile`)
- A C11 compiler (`gcc` or `clang`) and `make`
- Optional for examples and demos: Python 3, Node.js, OpenSSL CLI

### Build

```sh
# Default: vendored mbedTLS 3.6.5 linked statically (TLS only; `make release`
# builds fully static Linux executables). `make` strips the binary by default
# (~1.24 MB on x86_64); use KEEP_SYMBOLS=1 to keep the symbol table.
make

# Optional first-party modules (shared libraries under build/modules/)
make modules

# OpenSSL backend (system libssl/libcrypto) — dynamically linked release is
# about 0.72–0.75 MB stripped
make TLS_BACKEND=openssl

# OpenSSL from a custom prefix (adds include/library paths and RUNPATH)
make TLS_BACKEND=openssl OPENSSL_PREFIX=/path/to/openssl
```

The core binary works standalone with no modules. The three quickest
examples are `examples/core-only/` (Minnow alone), `examples/with-modules/`
(core + Basic auth/WAF/shared rate limiter) and
`examples/proxy-pool-cache/` (core + least-conn pool/disk cache/cache policy);
all three are smoke-tested by `python3 test/examples_probe.py ./minnow`.

`./minnow --tls-features` prints the selected backend and capability flags:

```text
backend=OpenSSL cert_compression_zlib=1 mldsa=1 quic_tls=1 early_data=1 ech=1 mtls=1 ktls=1 offload=1
```

### Run

`./minnow` reads `./minnow.conf` when present, or accepts a config path:

```sh
./minnow
./minnow /etc/minnow/minnow.conf
```

Command-line options:

| Option | Description |
|---|---|
| `-h`, `--help` | Show the full command-line and control-command reference |
| `-V`, `-v`, `--version` | Print the Minnow version and selected TLS library |
| `-c`, `--config <file>` | Use an explicit configuration file |
| `-a`, `--admin <socket>` | Target a specific admin socket for control commands |
| `-t`, `--test-config` | Validate the configuration and TLS material, then exit |
| `-T`, `--dump-config` | Print the effective configuration and exit |
| `--tls-features` | Print TLS backend capability flags and exit |
| `--` | End option processing |

A minimal configuration:

```nginx
workers 2
listen 0.0.0.0:8080
root /var/www/site
index index.html
```

Startup output goes to stderr and reports the listeners and admin socket:

```text
listening on 0.0.0.0:8080 (tls=0)
admin control socket: /tmp/mfws-admin-1000.sock
```

### Common Make Targets

| Target | Description |
|---|---|
| `make` | Build `./minnow` with the vendored mbedTLS backend |
| `make TLS_BACKEND=openssl` | Build with the system OpenSSL shared libraries |
| `make TLS_BACKEND=openssl OPENSSL_PREFIX=/path/to/openssl` | Build with a custom OpenSSL installation (adds include/library paths and RUNPATH) |
| `make release` | Build stripped release binaries, example bundles and zip archives under `release/` |
| `make run` | Build and run with `minnow.conf` |
| `make install` | Install `minnow` and `minnow.conf` under `PREFIX` |
| `make clean` | Remove build artifacts |

## Configuration

Configuration is a line-oriented text file. `#` starts a comment. Global
directives set defaults; `server { }` blocks are independent virtual hosts
inheriting those defaults:

```nginx
workers 2
max_connections 1024
admin_listen /run/minnow-admin.sock
log_file /var/log/minnow/access.log

server {
    listen 0.0.0.0:8080
    server_name example.com
    root /var/www/example
    index index.html
}
```

Rules and conventions:

- One level of `server { }` blocks is supported (no nesting). A flat file
  without blocks is one implicit site. `include <path|glob>` pulls in another
  config file or a set of snippets at global or block scope (relative paths
  resolve against the including file, nesting up to 16 levels).
- Relative paths in `root`, `acme_challenge_dir`, `tls_*`, `tls_crl`,
  `tls_ocsp_staple`, `tls_ech_*`, `tls_client_ca`, `log_file`, `chroot` and
  `pid_file` resolve against the config file’s directory.
- Process-wide directives (`workers`, `max_connections`, `shutdown_grace`,
  `admin_listen`, `admin_token`, `log_file`, `log_rotate_*`, `user`, `group`,
  `chroot`, `pid_file`, `acme_renew_hook`) are accepted only at global scope;
  placing one inside `server { }` is a configuration error.
- Invalid configs and conflicting directives fail closed at startup with
  `path:line` errors.
- `max_connections` is a global cap: the shared control block counts
  connections across all workers, so the limit is not multiplied by
  `workers`. For `workers > 1`, the master preloads the
  startup docroot into its cache before fork (bounded by cache limits and
  skipped when `user`/`group`/`chroot` change worker credentials), so workers
  inherit cached entries and share untouched body/header pages copy-on-write.
  Entries loaded after startup and runtime cache updates remain per worker;
  gateway rate-limit buckets and the bounded HMAC replay cache are shared in
  SHM across workers and persist across reloads.

### Listeners and virtual hosts

| Directive | Description |
|---|---|
| `workers <n>` | Worker processes to fork (`1..256`, default `1`; `0` auto-detects CPUs) |
| `max_connections <n>` | Connection limit (default `1024`), shared across workers through the control block and applied to every listener |
| `shutdown_grace <s>` | Seconds the master waits for workers to drain in-flight requests on graceful shutdown (default `10`) |
| `admin_listen <path>\|none` | Runtime control Unix socket; enabled by default at `/tmp/mfws-admin-<uid>.sock` |
| `admin_token <secret>` | Require every admin command to be prefixed with `token <secret> ` (constant-time check) |
| `acme_renew_hook "command"` | Shell command run by the master when the first site’s `tls_cert` mtime changes; quote multi-word commands |
| `health_check_interval <s>` | Seconds between TCP health probes for proxy upstreams (default `5`; `0` disables active probing) |
| `health_check_failures <n>` | Consecutive connect failures before an upstream is marked down (default `8`) |
| `health_check_cooldown <s>` | Seconds a failed upstream stays marked down before traffic is retried (default `10`) |
| `proxy_tls_verify <0\|1>` | Verify `https://` upstream certificates and hostnames (default `1`) |
| `proxy_tls_ca <file>` | PEM CA bundle for upstream TLS verification (default: system trust store) |
| `tls_handshake_offload <0\|1\|auto>` | External-key TLS handshake offload policy (default `auto`: offload listeners serving external-key sites; `1`/`on` forces all TLS handshakes; `0`/`off` inline) |
| `offload_threads <n>` | Shared per-worker offload pool threads for module async hooks and TLS handshake offload (`0..32`, `0` auto = 2) |
| `tls_ktls <0\|1>` | Request Linux kTLS on OpenSSL builds; falls back cleanly to userspace TLS when unsupported. Reports `ktls=1` in `--tls-features`; large static files use `SSL_sendfile` when active |
| `module_shm_size <size>` | Shared-memory arena for module `shm_*` APIs (default `8m`; fixed until restart) |
| `audit_log <path>` | Append-only JSONL audit log for module `audit_event` records |
| `log_file <path>` | Global append-only log destination (default stderr); `SIGHUP` reopens after rotation |
| `user <name\|uid>`, `group <name\|gid>` | Drop worker privileges after fork (master retains supervision) |
| `chroot <dir>` | Chroot workers to this directory (requires root; roots/TLS files must be visible inside) |
| `pid_file <path>` | Write and remove the master PID file (global, relative to config directory) |
| `listen <addr:port>` | Plaintext HTTP listener (repeatable per site) |
| `tls_listen <addr:port>` | HTTPS listener; requires `tls_cert` and `tls_key` in the same scope |
| `quic_listen <addr:port>` | HTTP/3 over UDP listener; requires TLS material and a QUIC-capable backend |
| `server_name <name>` | Exact or `*.example` wildcard virtual-host name (repeatable) |
| `default_server` | Marks the default site for a listener |
| `strict_host 1` | Return `421 Misdirected Request` when `Host` matches no site name |
| `root <dir>`, `index <file>` | Document root and directory index |
| `header_timeout <s>`, `body_timeout <s>`, `backend_timeout <s>` | Request-head, request-body and backend deadlines (defaults `15` / `60` / `30`) |
| `keepalive_timeout <s>` | Idle keep-alive timeout for HTTP/1.1 and HTTP/2 (default `75`) |
| `send_timeout <s>` | Slow-client response send timeout (default `60`) |
| `max_header <size>`, `max_body <size>` | Request limits (defaults `16k` / `1m`; `k`/`m` suffixes accepted) |

Multi-site routing prefers an exact `server_name`, then a single-label
wildcard, then `default_server`, then the first site on the listener.

### Static files, caching and request handling

| Directive | Description |
|---|---|
| `cache_size <size>` | Per-worker cache byte budget (default `8m`) |
| `cache_file_max <size>` | Largest file cached in memory; larger files stream via `sendfile()` (default `128k`) |
| `cache_entries <n>` | Maximum cached entries (default `512`) |
| `cache_revalidate <seconds>` | Entry freshness interval in seconds (default `1`; `0` serves cached entries until eviction unless a client requests revalidation) |
| `cache_max_age <seconds>` | Emits `Cache-Control: public, max-age=...` when non-zero |
| `health_path <path>` | Built-in JSON health endpoint (`/healthz`); `200` running, `503` paused/draining |
| `metrics_path <path>` | Built-in Prometheus text metrics endpoint (`/metrics`) |
| `max_requests_per_conn <n>` | HTTP/1 keep-alive request cap per connection (default `0` = unlimited); the last response sends `Connection: close` |
| `error_page <status> <path>` | Serve `<root><path>` (HTML, up to 64 KiB) for a `4xx`/`5xx` status; repeatable, up to 8 entries |
| `deny_ip <ip>[\/<prefix>]` | Return `403` for a client IPv4/IPv6 address or CIDR prefix (e.g. `10.0.0.0/8`); repeatable, up to 8 |
| `deny_path <prefix>` | Return `403` for a decoded path prefix; repeatable, up to 8 |
| `alias <url-prefix> <dir>` | Serve URLs matching the prefix from `<dir>` instead of `root` (up to 4) |
| `try_files <uri> ... <uri>\|=NNN` | When a static file is missing, try each candidate URI in order; the last value is a URI or a `=NNN` status |
| `rewrite <prefix> <replacement>` | Replace a decoded path prefix before routing (up to 4 rules, applied once per request) |
| `return <status> [url\|text]` | Answer every request directly: 3xx uses `url` as `Location` (with `$uri`/`$request_uri` expansion), others use `text` as the body |
| `expires <duration>\|off` | Set static `Cache-Control: public, max-age=N` from a duration (`1h`, `30d`, `3600`) |
| `proxy_cache <seconds>` | Cache successful proxy GET responses for this many seconds (`0` disables; default `0`) |
| `proxy_cache_max <size>` | Largest proxy response eligible for caching (default `256k`) |

Static responses include strong `ETag` and `Last-Modified` validators. Minnow
supports:

- `HEAD`, RFC 9110 conditional requests (`If-Match`, `If-None-Match`,
  `If-Modified-Since`, `If-Unmodified-Since`), `412`/`304`, strong/weak
  validator rules and `If-Range`;
- single, suffix, open-ended and multipart byte ranges with `206`/`416` and
  `Content-Range`, streaming large-file slices without buffering the file;
- `Expect: 100-continue`, chunked request bodies with trailer validation,
  request-smuggling rejection (`Transfer-Encoding` + `Content-Length`,
  malformed chunk framing, forbidden trailers);
- client cache overrides: `Cache-Control: no-cache`, `max-age=0`, `no-store`
  and `Pragma: no-cache` force disk revalidation even when `cache_revalidate 0`;
- `early-hints 1` (global or per site), repeatable `early_hint "<Link header>"`
  values and `redirect <url>` for `301` HTTP→HTTPS moves.

```nginx
early-hints 1
early_hint "</style.css>; rel=preload; as=style"
redirect https://example.com/
```

**Built-in health and metrics endpoints** are opt-in per site:
`health_path /healthz` returns `{"status":"ok","state":"running"}` with `200`
(or `503` with state `paused`/`draining`), and `metrics_path /metrics` exposes
Prometheus text metrics (`minnow_up`, `minnow_uptime_seconds`,
`minnow_workers`, `minnow_build_info`, and per-site `minnow_requests_total`,
`minnow_requests_4xx_total`, `minnow_requests_5xx_total`,
`minnow_bytes_sent_total`, `minnow_active_connections`, `minnow_site_state`,
a `minnow_request_duration_seconds` histogram (1 ms–5 s buckets plus sum and
count), and per-route `minnow_route_requests_total` /
`minnow_route_rate_limited_total` series labelled by `site`, `server_name`
and `route`). They work over HTTP/1.1, HTTP/2 and HTTP/3, bypass
pause/redirect/response transforms, and still pass through configured API
gateway auth/rate limits.

### Compression and precompressed assets

| Directive | Description |
|---|---|
| `gzip <0\|1>` | Enable dynamic gzip for eligible responses (default `1`) |
| `gzip_level <1..9>` | Deflate effort (default `6`) |
| `gzip_min_size <size>`, `gzip_max_size <size>` | Compression size window (defaults `256` / `4m`) |
| `gzip_types <mime ...>` | Space-separated MIME types eligible for gzip |
| `precompressed <0\|1>` (alias `gzip_static`) | Serve `.br`, `.zst` and `.gz` sidecars (default `1`) |
| `prefer_precompressed <0\|1>` | Prefer a `.gz` sidecar over dynamic gzip (default `1`) |
| `use_as_dictionary <url> <glob> [id]` | RFC 9842 dictionary rule (up to 4 per site) |

- Minnow includes its own DEFLATE/zlib/gzip implementation and links no
  external compression library. Dynamic Brotli and Zstd are available when
  `libbrotlienc.so.1` / `libzstd.so.1` exist on the host: they are resolved
  lazily with `dlopen()` (no link-time dependency or footprint cost when
  absent) and cached per file in the static cache. Precomputed `.br`/`.zst`
  sidecars still take precedence when `precompressed` is enabled. Benchmarks
  show sidecars serving the same payload about 1.5x faster than dynamic gzip,
  while allowing stronger offline compression settings.
- `Accept-Encoding` is negotiated with `q` weights, wildcard/`identity`
  handling and `406` when no acceptable representation exists.
- Encoded responses get distinct variant ETags and `Vary: Accept-Encoding`;
  byte ranges always apply to identity bytes.
- Sidecars are optional files placed next to the original (for example
  `app.js.gz`, `app.js.br`, `app.js.zst`) and served with the original MIME
  type; large sidecars stream from disk. Generate them ahead of time with
  standard tools (`gzip`, `brotli`, `zstd`). The server does not require
  `libbrotli` or `libzstd` at runtime.
- Fully buffered proxy and FastCGI responses are compressed under the same
  rules; streamed proxy/FastCGI responses, SSE and WebSocket traffic are not
  buffered or compressed.
- RFC 9842 Compression Dictionary Transport is supported with precomputed
  `.dcb` and `.dcz` sidecars, `Use-As-Dictionary`, `Link`/`Vary`, strict
  `Available-Dictionary`/`Dictionary-ID` validation and dictionary-qualified
  variant ETags. A delta is served only when the rule matches, the client
  accepts the coding, and the advertised dictionary hash (and optional ID)
  matches the sidecar header. See `examples/dict_delta_demo/make_sidecars.py`.

### TLS, HTTP/2, HTTP/3 and ECH

| Directive | Description |
|---|---|
| `tls_cert <file>`, `tls_key <file>` | Certificate chain and private key (PEM or DER) |
| `tls_min_version <1.2\|1.3>` | Minimum protocol version |
| `tls_alpn <list>` | ALPN protocols: `http/1.1` or `h2,http/1.1` |
| `tls_tickets <0\|1>` | Session tickets/resumption (default `1`) |
| `tls_crl <file>` | CRL for client-certificate verification (enforced when mTLS is active) |
| `tls_client_ca <file>` | CA bundle used to verify client certificates |
| `tls_verify_client <0\|1\|optional\|required>` | Client certificate policy: off, required, or optional (default `0`) |
| `tls_ocsp_staple <der\|auto>` | DER OCSP response file (reloaded when mtime/size changes) or `auto` to fetch/refresh the staple from the certificate's AIA OCSP URL (OpenSSL backend; invalid replacements keep the last valid staple) |
| `tls_cert_compression <0\|1>` | RFC 8879 zlib certificate compression (OpenSSL ≥ 4.0 built with zlib) |
| `tls_cert_pq`, `tls_key_pq` | Optional ML-DSA dual-certificate pair (OpenSSL ≥ 3.5) |
| `tls_ech_config`, `tls_ech_key` | Server-side ECH config and private key (OpenSSL ≥ 4.0) |
| `http2 <0\|1>` | Enable HTTP/2 on the site (default `0`) |
| `http2_max_streams <1..8192>` | Peer concurrent stream limit |
| `http2_max_header_list <size>` | Decoded header-list limit |
| `http2_prior_knowledge <0\|1>` | Cleartext h2c prior-knowledge preface (requires `http2 1`) |
| `http2_push <0\|1>`, `http2_push_resource </path>` | Opt-in HTTP/2 server push: up to 8 static resources promised and pushed for successful static responses when present under `root` |
| `quic_listen`, `quic_idle_timeout <1..600>` | HTTP/3 listener and idle timeout (default `30` s) |
| `tls_early_data <0\|1>` | QUIC 0-RTT early data (requires `quic_listen`); tickets older than 60 s or replayed tickets are rejected via a bounded shared anti-replay cache |
| `acme_challenge <token> <keyauth>` | Pre-register an HTTP-01 key authorization (up to 8 per site); served at `/.well-known/acme-challenge/<token>` |
| `acme_challenge_dir <path>` | Serve `/.well-known/acme-challenge/<token>` from `<path>/<token>` files (webroot mode) |

Example TLS + HTTP/2 + HTTP/3 site:

```nginx
server {
    listen 127.0.0.1:8080
    tls_listen 127.0.0.1:8443
    quic_listen 127.0.0.1:8443
    server_name example.local
    root /var/www/example
    tls_cert certs/server.crt
    tls_key certs/server.key
    http2 1
    tls_alpn h2,http/1.1
}
```

**TLS profile:** TLS 1.3 uses AES-256-GCM-SHA384, AES-128-GCM-SHA256 and
ChaCha20-Poly1305-SHA256. TLS 1.2 uses ECDHE-ECDSA/RSA with those AEAD suites
(no CBC, static RSA or DHE). Supported groups include `X25519MLKEM768`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`/`512`/`1024` where the
backend supports them, plus classical `X25519`, `P-256` and `P-384`.

**mTLS:** add `tls_client_ca` plus `tls_verify_client required` (numeric `1`
is an alias for required) or `tls_verify_client optional` to request client
certificates. Optional mode allows an absent certificate but rejects a
presented certificate that fails chain or CRL verification. `tls_crl` is
loaded per site and enforced as part of client-certificate verification.

| Backend | ML-KEM groups | ML-DSA auth | OCSP stapling | mTLS/CRL | QUIC/HTTP/3 | ECH | kTLS |
|---|---|---|---|---|---|---|---|
| mbedTLS 3.6.5 (vendored) | yes | no | no | yes | no | no | no |
| OpenSSL 3.0.13 | no | no | yes | yes | no | no | yes (kernel-dependent) |
| OpenSSL ≥ 3.5 (tested 4.1.1) | yes | yes | yes | yes | yes | OpenSSL ≥ 4 | if built with kTLS |

Unsupported directives fail closed with line-numbered configuration errors.
`tls_ocsp_staple` is validated as a DER `OCSPResponse` (or `auto` to fetch it
from the certificate's AIA OCSP responder, validating the signature against
the issuer and the GOOD status, then refreshing every 30 minutes in a
background thread); the OpenSSL backend
periodically checks the file (about every 500 ms) and swaps in a new response
without a config reload, retaining the previous valid response if a replacement
is invalid. mbedTLS has no server OCSP stapling API, so `tls_ocsp_staple`
fails closed there. RFC 8879 certificate compression requires OpenSSL ≥ 4.0
built with zlib; `tls_sct` (certificate transparency) is an explicit non-goal
and is rejected, and SLH-DSA is not implemented. ML-DSA dual certificates and
ECH require OpenSSL builds that provide them, as shown by
`./minnow --tls-features`.

**HTTP/2** is available over TLS ALPN `h2` and cleartext h2c (prior knowledge
or `Upgrade: h2c`). It supports HPACK, multiplexed streams with flow control,
RFC 8441 WebSocket Extended CONNECT, RFC 9218 Priority header parsing and
`PRIORITY_UPDATE` frames with urgency scheduling, Rapid Reset protection and
static/proxy/FastCGI/SSE dispatch. Requests map directly into the
HTTP/1-compatible request structure without reparsing a synthesized text
request; cached static responses emit HPACK headers and flow-controlled DATA
frames directly from the cache entry, and file-backed static bodies read
directly into outbound DATA frames. HTTP/2 server push is opt-in
(`http2_push 1` plus up to eight `http2_push_resource` entries): when a
static response completes, each configured resource that exists under the
site `root` is promised and pushed on a new even-numbered stream; missing
resources and clients that disabled push (`ENABLE_PUSH=0`) are skipped.

**HTTP/3** provides QUIC v1 with Retry, anti-amplification, loss recovery and
CUBIC, RFC 9001 key updates, graceful GOAWAY drain, `NEW_CONNECTION_ID`/
`RETIRE_CONNECTION_ID` management, per-CID stateless reset tokens, and
validated path handling (active migration is disabled and packets from a new
path are rejected until validated). QPACK includes a full dynamic-table decoder
and a bounded adaptive encoder with Section Acknowledgments and blocked-stream
limits. HTTP/3 serves static responses (GET/HEAD/Range/conditional/errors),
proxy/FastCGI dispatch (buffered and streamed, with request and response
trailers), and RFC 9220 WebSocket extended CONNECT tunnels. Stream resets,
STOP_SENDING and connection close are handled; QUIC DATAGRAM and WebTransport
draft-17 sessions are supported with capsule flow-control limits and
server-initiated streams. 0-RTT early data uses the bounded shared anti-replay
cache and ticket-age cap described above. Plain WebSocket upgrade requests
(not extended CONNECT) return `501` over HTTP/3.

**Post-quantum and ECH:** ML-KEM hybrid/raw key exchange and ML-DSA dual
certificates are enabled by backend capability. ECH uses both
`tls_ech_config` and `tls_ech_key` (malformed material fails startup);
non-ECH clients continue normally. Inspect the linked build with
`./minnow --tls-features`.

### ACME HTTP-01 and certificate reload

Minnow answers ACME HTTP-01 challenges, rotates certificates without a
restart, and (OpenSSL builds) includes a built-in ACME client:

```sh
# Issue a certificate via HTTP-01; the token is written into <webroot>
# (served by acme_challenge_dir) and the account key is reused on later runs.
./minnow --acme-issue https://acme-v02.api.letsencrypt.org/directory \
    example.com /var/www/acme /etc/minnow/cert.pem /etc/minnow/key.pem \
    /etc/minnow/account.pem
# Set MF_ACME_INSECURE=1 and/or MF_ACME_CA=<bundle.pem> for local test CAs.
```

External clients (certbot, lego, acme.sh) work equally well:

```nginx
acme_renew_hook "systemctl reload minnow"   # global, optional

server {
    listen 0.0.0.0:80
    server_name example.com
    root /var/www/example
    acme_challenge_dir /var/www/acme        # certbot webroot
    # or: acme_challenge <token> <key-authorization>   (repeatable, up to 8)
}
server {
    tls_listen 0.0.0.0:443
    server_name example.com
    root /var/www/example
    tls_cert /etc/letsencrypt/live/example.com/fullchain.pem
    tls_key  /etc/letsencrypt/live/example.com/privkey.pem
}
```

Requests for `/.well-known/acme-challenge/<token>` return registered
`acme_challenge` key authorizations as `text/plain`, or are served from
`<acme_challenge_dir>/<token>`. The master polls the first site’s `tls_cert`
mtime every 60 seconds; when it changes it triggers a zero-downtime reload
and runs `acme_renew_hook` (via `/bin/sh -c`). `./minnow acme list` and
`./minnow acme clear` inspect or reset registered challenges.
`scripts/acme_provision.sh` wraps a certbot webroot provisioning run. See
[`docs/ACME.md`](docs/ACME.md) for details.

### Reverse proxy, FastCGI, SSE and WebSockets

Routes use longest-prefix matching:

```nginx
proxy   /node 127.0.0.1:3000
proxy   /node 127.0.0.1:3001   # second upstream: round-robin pool
fastcgi /php  127.0.0.1:9000 /srv/app/index.php
ws      /ws   127.0.0.1:4000
route_rate_limit /node 100 60          # 100 requests per 60 s, then 429
route_mirror     /node 127.0.0.1:3002  # best-effort shadow copy of requests
```

- **`proxy`** forwards HTTP/1.1 requests (including POST bodies and trailers). Repeating a `proxy` directive with the same prefix adds another upstream target (up to 5 total) and requests are distributed round-robin, skipping upstreams currently marked down by the health tracker (`health_check_*` globals). An `https://host:port` upstream uses TLS (SNI/verification from the hostname) with the global `proxy_tls_verify`/`proxy_tls_ca` settings. An `h2c://host:port` upstream speaks HTTP/2 with prior knowledge (for gRPC and HTTP/2 backends); responses are buffered and translated for HTTP/1.1, HTTP/2 and HTTP/3 clients. With `proxy_cache <ttl-seconds>` enabled, successful GET responses up to `proxy_cache_max` bytes are cached per worker and replayed until the TTL expires or `cache flush` purges them.
  It rewrites `Host` to the upstream authority, preserves the client Host in
  `X-Forwarded-Host`, appends the client address to `X-Forwarded-For`, and sets
  `X-Real-IP` and `X-Forwarded-For-Server` (the local listener address).
  Upstream connections are pooled per worker (up to 32 idle connections, 30 s
  timeout). Responses larger than 256 KiB (known Content-Length, SSE, or
  chunked/until-EOF bodies that cross the threshold) are streamed
  close-delimited with client backpressure instead of growing memory.
- **`fastcgi`** emits standard CGI-style parameters (`REQUEST_METHOD`,
  `REQUEST_URI`, `QUERY_STRING`, `SCRIPT_NAME`, `SCRIPT_FILENAME`,
  `CONTENT_TYPE`, `CONTENT_LENGTH`, `REMOTE_ADDR`, `SERVER_PORT`). Upstream
  connections are pooled per worker (up to 32 idle, 30 s timeout, stale
  connections retried once). Responses above 256 KiB stream to the client
  (with Content-Length when the app supplies one, otherwise close-delimited);
  response header blocks over 64 KiB are rejected with `502`.
- **SSE** responses (`Content-Type: text/event-stream`) are de-chunked and
  streamed live with backpressure; the backend timeout is an idle deadline so
  long-lived generations are not cut off.
- **`ws`** validates RFC 6455 upgrades, computes `Sec-WebSocket-Accept`, sends
  `MFWS/1 <target> <client-ip>\n` to the backend and tunnels raw frames after
  the backend confirms. Established tunnels have no idle deadline; the backend
  owns framing, ping/pong and subprotocols.
- **`route_rate_limit <prefix> <limit> <window>`** applies a per-client
  fixed-window counter (keyed by route and client IP) to requests matching a
  previously declared route prefix (limit `1..1000000`, window `1..86400`
  seconds); over-limit requests receive `429` with `Retry-After`. Buckets live
  in a bounded 1024-entry hash table per worker (overflow fails open).
- **`route_mirror <prefix> <address>`** sends a best-effort copy of each
  matching request (headers and body) to a shadow backend over a detached
  thread. Up to 128 copies may be in flight, connects give up after about
  500 ms, and overflow is shed so mirroring never delays the primary path.

Backend addresses accept IPv4 `host:port`, bracketed IPv6
`[addr]:port`, Unix sockets `unix:/path`, or DNS hostnames. Hostnames are
resolved during config validation (unresolvable routes fail startup/reload),
cached per worker and refreshed asynchronously in the background with IPv4
preferred; a cache miss falls back to a synchronous lookup so routes stay
available. SRV/service-discovery records are not used. Proxy and FastCGI
upstream response trailers are parsed and forwarded to HTTP/2 and HTTP/3
clients.

### API gateway

Gateway directives are configured per `server { }` block:

```nginx
api_auth 1
api_key client-one secret-one
api_key_header X-API-Key          # default; Authorization: Bearer/ApiKey also accepted
rate_limit 100 60 ip              # up to 3 rules: ip | api_key | client
rate_limit 1000 60 api_key
request_signing 1
signing_key signer1 sign-secret
signing_max_skew 300
request_header_remove X-API-Key
request_header_set X-Gateway-Key $api_key_id
response_header_set X-Gateway-Key $api_key_id
add_header X-Frame-Options DENY   # alias of response_header_set
response_body_replace hello world
```

Processing order: API key auth → rate limits → request signature validation →
request header transforms → route/static dispatch → response transforms.

- **API keys:** constant-time secret comparison across all keys; missing,
  invalid, duplicate or oversized credentials return `401` JSON with
  `WWW-Authenticate: ApiKey`. The matched identity is `$api_key_id`.
- **Rate limits:** integer milli-token buckets (capacity `limit`, refill
  `limit` per `window` seconds, 1024-entry bounded table). With `workers > 1`
  the table is shared across workers through the control block; with a single
  worker it is process-local. Buckets persist across config reloads (tokens
  are clamped to new limits). Denials return `429` JSON with `Retry-After`,
  `X-RateLimit-Limit` and `X-RateLimit-Remaining: 0`.
- **Request signing (v1):** requires `X-MF-Key-Id`, `X-MF-Timestamp` (Unix
  seconds) and `X-MF-Signature: v1=<64 lowercase hex>`. Canonical string:

  ```text
  METHOD + "\n" + TARGET + "\n" + TIMESTAMP + "\n" +
  lowercase_hex(SHA-256(body)) + "\n" + KEY_ID
  ```

  Signature = `HMAC-SHA256(signing_key.secret, canonical_string)`.
  Timestamps outside `signing_max_skew` fail with `stale_timestamp`. Accepted
  signatures are recorded in a bounded 1024-entry replay cache (shared across
  workers when the shared control block is available, and preserved across
  reloads) for `2 * signing_max_skew + 1` seconds. Reusing the same signature
  within that window returns `401` with `replay_detected`; the oldest entry is
  evicted when the cache is full so distinct signed traffic continues to be
  accepted. Clients should use a fresh timestamp/target per request rather
  than replaying one signature for multiple calls.
- **Transform variables:** `$api_key_id`, `$client_ip`, `$request_id`,
  `$method`, `$path` (and `${...}` forms). CR/LF/NUL injection is rejected.
  `response_body_replace` updates `Content-Length` on buffered responses
  (bounded at 32 MiB; chunked/SSE streams are not body-rewritten).

### Logging

`log_level` (`silent|error|warn|info|debug`) and `log_format`
(`common|json`) can be set globally or per `server { }` block. Request logging
emits one line per completed request unless suppressed by `log_level`; request
IDs are 16 hex characters (a client `X-Request-Id` up to 16 characters is
echoed).

Logs go to stderr by default; set the global `log_file <path>` directive to
append to a file (relative paths resolve against the config directory). In
worker processes log lines are enqueued to a bounded asynchronous queue drained
by a dedicated writer thread, so a slow disk or full pipe never blocks the
event loop; sustained overflow drops lines and writes a warning. Global
`log_rotate_size <size>` and `log_rotate_count <n>` (default 5) enable built-in
size-based rotation keeping `path.1` .. `path.N`; rotation is coordinated
across workers so all processes follow the new active file. Send `SIGHUP` to
the master process (or process group) to reopen the log file after rotating
it externally (for example with `logrotate`).

```text
127.0.0.1 [24/Dec/2026:12:00:00 -0700] "GET / HTTP/1.1" 200 4375 "https://example.test/" "curl/8.5.0" req_id=3f2a9c01
{"ts":"[24/Dec/2026:12:00:00 -0700]","level":"info","req_id":"3f2a9c01","client":"127.0.0.1","method":"GET","target":"/","proto":"HTTP/1.1","status":200,"bytes":4375,"referer":"https://example.test/","ua":"curl/8.5.0","latency_us":1234,"latency_ms":1.234}
```

The `common` layout is
`client [local-time offset] "METHOD target proto" status bytes "referer" "user-agent" req_id=<id>`.
JSON logs carry the same fields plus numeric `latency_us`/`latency_ms` request
durations. Absent headers are logged as `""`; quoted fields are escaped and
bounded so headers cannot forge log lines, and JSON strings are emitted as
valid UTF-8 with invalid byte sequences replaced by U+FFFD.

## Operations

### Runtime control

Runtime control is enabled by default through a mode-0600 Unix socket
(`/tmp/mfws-admin-<uid>.sock`) and a shared-memory control block namespaced by
config path, so multiple instances on one host can run independently (give
each a distinct `admin_listen` path to separate their control sockets).
Configure it globally:

```nginx
admin_listen /run/minnow-admin.sock   # custom path
admin_listen none                     # disable runtime control
```

The server binary is also the CLI client:

```sh
./minnow ping
./minnow list
./minnow status example.com
./minnow stats
./minnow conns
./minnow pause example.com     # new requests get 503 + Retry-After
./minnow resume example.com    # alias: enable
./minnow drain example.com     # drain state (new requests get 503)
./minnow undrain example.com
./minnow log_level debug       # silent|error|warn|info|debug
./minnow log_format json       # common|json
./minnow cache flush [site]    # drop cached static entries
./minnow acme list             # registered HTTP-01 challenges and used flags
./minnow acme clear            # forget all registered challenges
./minnow crypto sign pkcs11 'pkcs11:object=web-key' RS256 hello
./minnow crypto keygen pkcs11 'pkcs11:token=hsm;id=01;label=web-key' EC-P256
./minnow crypto public-key pkcs11 'pkcs11:token=hsm;id=01'
./minnow reload [path]
./minnow quit                  # graceful shutdown
```

Socket selection: `--admin <path>` (or `-a`) overrides `MFWS_ADMIN`, which
overrides the default socket path. When `admin_listen` is customized, pass the
same path to CLI commands. When `admin_token <secret>` is configured, prefix
the command: `./minnow --admin /run/minnow-admin.sock token <secret> stats`,
or set `MF_ADMIN_TOKEN=<secret>` in the environment (keeps the secret out of
argv).
Multi-word commands (`cache flush example.com`) are joined into one admin
line by the CLI.

Pause/drain affects new requests while established keep-alive connections,
cached responses and WebSocket tunnels survive. Runtime `log_level` and
`log_format` overrides take precedence over config (including reloaded config)
until restart.

### Zero-downtime configuration reload

```sh
./minnow reload
./minnow --admin /run/minnow-admin.sock reload /etc/minnow/minnow.conf
```

Each worker validates and applies the new config in its event loop without
dropping connections. Response templates are invalidated so new policy takes
effect immediately on existing keep-alive connections. Gateway rate-limit
buckets and the bounded signing replay cache are preserved across reloads
(rules take effect from the new site config and tokens clamp to new caps);
OCSP staple files are also refreshed periodically without requiring a reload.

Reload keeps the site count, listener set, cache policy, timing limits,
global worker/connection limits and TLS policy (minimum version, tickets,
ALPN, certificate compression) unchanged; these require a restart. TLS
certificate, key, CRL, OCSP, client-CA files and client verification policy are
re-read into a fresh TLS context, so certificate rotation takes effect for new
connections without a restart (existing TLS connections finish with the
previous context). Other per-site settings (`root`, `index`, `server_name`,
`strict_host`, routes, HTTP/2 settings, early hints, redirects and logging) can
be changed live.

### Production notes

- For `workers > 1` the master preloads the startup docroot before fork so
  workers share cached static pages copy-on-write; files inserted or
  revalidated after startup remain per worker (use `cache_revalidate` to bound
  divergence). Rate limits, signing replay state and site state live in SHM
  across workers.
- Keep `log_level` at `info` or lower in hot paths. Use `log_file` plus
  `SIGHUP` rotation (rename the old file and signal the master) instead of
  piping through a blocking consumer; the async queue keeps the event loop
  responsive and drops lines when full.
- `admin_listen` should point to a protected runtime directory owned by the
  service account. Use one `admin_listen` socket per concurrent instance; the
  SHM control block itself is isolated per config path and unlinked on exit.
- Send `SIGTERM` or use `./minnow quit` for graceful shutdown: workers stop
  accepting and drain in-flight requests while the master waits up to
  `shutdown_grace` seconds (default `10`) before killing stragglers.
- For renewal automation, point `tls_cert`/`tls_key` at files that are
  replaced atomically (for example symlinks into a `live/` directory). The
  master notices the first site’s `tls_cert` mtime change within 60 seconds
  and reloads the config, running `acme_renew_hook` if set.

### Privilege drop, chroot, pid file and systemd

- `user <name|uid>` and `group <name|gid>` resolve at startup and fail closed
  with `path:line` errors. After binding listeners and loading TLS material,
  each worker calls `initgroups`/`setgid`/`setuid`, `PR_SET_NO_NEW_PRIVS` and
  disables core dumps; the master keeps supervision privileges. Running as
  non-root only permits matching the current uid/gid.
- `chroot <dir>` applies to workers before serving (after `initgroups` and
  before `setuid`). Static roots, backend Unix sockets, client-CA/CRL files
  needed on reload, and any re-read config path must be reachable inside the
  jail; TLS certificates/keys are loaded before the chroot.
- `pid_file <path>` is written by the master once listeners are bound and
  removed on graceful exit.
- When `NOTIFY_SOCKET` is set by systemd, Minnow sends `READY=1` after binding
  and spawning workers, `RELOADING=1`/`READY=1` around admin `reload`, and
  `STOPPING=1` on graceful shutdown. No libsystemd dependency is required.

## ACME and local PKI simulation

The ACME simulation runs against local CAs only — no public ACME server is
contacted — and exercises challenge serving, issuance, renewal, certificate
reload and post-quantum serving end to end:

```sh
# Prereqs: Go (GOTOOLCHAIN=go1.27.0 for the ML-DSA CA), OpenSSL >= 3.5
# (default $HOME/.local/openssl-4.1.1) for the PQ serving phase, and
# "127.0.0.1 acme.test" in /etc/hosts.
bash test/acme_probe.sh

# Faster run: skip the 64 s mtime-based auto-reload wait.
ACME_PROBE_SKIP_RELOAD_WAIT=1 bash test/acme_probe.sh
```

The probe starts the vendored Pebble CA (`127.0.0.1:14000` ACME,
`:15000` management) and, when built with Go 1.27, an ML-DSA CA (`:14001`,
`:15001`); Minnow serves HTTP-01 challenges from `acme_challenge_dir` on
`:5002` and issued certificates over TLS on `:8443` and `:9443`. The Go
client in `test/acme-client` issues `ec256`/`ec384`/`ec521`/`rsa2048`/
`rsa4096` and `mldsa44`/`mldsa65`/`mldsa87` certificates, checks the
negative paths (Ed25519 CSR rejected, blocklisted domain rejected) and
verifies the renewal/hook reload and ML-DSA serving through `tls_cert_pq`/
`tls_key_pq` with classical fallback. The mbedTLS build must reject the PQ
configuration cleanly. Full prerequisites, phase coverage and direct client
usage are in [`docs/ACME.md`](docs/ACME.md).

## Testing

| Command | What it verifies |
|---|---|
| `make test` | Full integration suite (1,036 checks with the optional wasmtime/Proxy-Wasm helper built; 1,010 without it, including 16 example-project smoke checks): static/cache/ranges/uploads, proxy/FastCGI/SSE/WebSocket, TLS/SNI/mTLS/ECH, HTTP/2, HTTP/3/QUIC, gateway, logging, runtime control, config validation, standalone/modular examples, and the module system including LB/cache/session/upstream-provider modules, browser OIDC PKCE login, optional ModSecurity/Coraza dlopen bridges (Coraza gated on local libcoraza build), shared rate limiter, Vault secret provider, WebTransport UDP proxy, WASM components/Proxy-Wasm |
| `sh examples/pkcs11-hsm/scripts/probe.sh` | 77-check PKCS#11/SoftHSM lab: 7 tokens/slots, ECDSA/ML-DSA keygen via Minnow, manual CSR → demo CA → X.509 HSM objects (same CKA_ID), local Pebble ACME issuance/renewal with HSM keys, live TLS on 8443–8446, active/passive WAF proxies on 9443–9445, SOC JSONL logs and metrics |
| `sh examples/third-party-waf/scripts/probe.sh` | 156-check third-party WAF lab: 5 SoftHSM tokens with HSM external-key TLS listeners, ModSecurity 3 + OWASP Coraza modules (active block + detect-only) running OWASP CRS 4.32.0, 15-case vulnerability matrix with audit/rule-ID checks, 9 benign flows, interactive app UI/test-console API, SOC JSONL logs and Prometheus metrics |
| `make modules` | Build first-party modules and hash manifests (or signed manifests with `MODULE_SIGNING_KEY`) into `build/modules/` |
| `make test-codecs` | Standalone HPACK/HTTP/2, QPACK, HTTP/3, DEFLATE, SIMD, memory, gateway, resolver and QUIC tests |
| `make test-pq`, `make test-dsa` | ML-KEM and ML-DSA known-answer tests (NIST ACVP vectors) |
| `sh test/static_analysis.sh` | Clang Static Analyzer zero-warning gate |
| `sh test/asan_probe.sh` | ASan/UBSan build and live request probe |
| `python3 test/session_features_probe.py ./minnow` | New directives: WAF deny rules, `error_page`, `max_requests_per_conn`, route rate limits/mirror, `admin_token`, log rotation, `shutdown_grace`, config hardening, framing validation, HTTP/2 push |
| `python3 test/module_probe.py ./minnow` | Hot-pluggable modules and protocol hooks: manifest/signature checks, header/body hooks, two-phase multi-worker hot reload, async pause/resume/timeout, WAF (including TLS-to-TLS MITM reverse proxy), HTTP/2 modules, streamed H2 request-body relay to proxy/FastCGI, Basic/OIDC/LDAP auth, forward-auth, PKCS#11/SoftHSM (EC/RSA TLS keys on OpenSSL builds), external-key handshake offload event-loop responsiveness/timeout/fallback, kTLS on/fallback + large-file sendfile, HTTP/2 module client (h2c/TLS ALPN h2, pooling, flow control, streaming, cancellation, GOAWAY), SHM arena/metrics/trace/audit APIs, OTel, Brotli/Zstd modules, regex, sandboxed WASM filter host and ACME module issuance |
| `sh test/run_qa.sh ./minnow` | Full QA catalog: fuzzers, property tests, h2spec, perf/stability/benchmark gates, Valgrind, ASan, ACME simulation, static analysis and dependency scan |
| `make fuzz`, `make fuzz-libfuzzer FUZZ_SECONDS=30`, `make fuzz-afl` | Deterministic parser stress, libFuzzer and AFL++ targets |
| `make check` | Build, `make test`, static analysis and ASan/UBSan |

`make test` needs `python3`, `node`, `curl`, `fuser` and the `openssl` CLI,
and uses fixed loopback ports starting at `18080` (plus `3000`/`9000` for the
demo backends and `8093`/`8097`/`8099`/`9111`/`9112` for the example smoke
tests). The QA runner skips steps whose tools are not installed and reports
`QA-PASS`/`QA-SKIP`/`QA-FAIL` per step. See
[`docs/TESTING.md`](docs/TESTING.md) for every probe, its requirements and
runner environment variables.

## Benchmarks

Representative results from a WSL2 x86_64 loopback host (Intel Core i9-12900K
class, 16 logical CPUs, OpenSSL 4.1.1 build, one worker unless noted,
logging disabled on all compared servers). Full methodology, scenario matrix,
worker-scaling data and limitations are in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

| Scenario | Minnow | nginx 1.24.0 | Caddy 2.11.9 |
|---|---:|---:|---:|
| Static 1 KiB keep-alive, c=1 | 31,566 req/s | 30,699 req/s (Minnow 1.03x) | 14,174 req/s (2.23x) |
| Static 1 KiB keep-alive, c=20 | 359,720 req/s | 172,686 req/s (2.08x) | 110,860 req/s (3.24x) |
| Static 1 KiB keep-alive, c=100 | 337,445 req/s | 207,015 req/s (1.63x) | 131,495 req/s (2.57x) |
| Connection churn, c=20 | 55,517 req/s | 45,421 req/s (1.22x) | 41,846 req/s (1.33x) |
| 64 KiB cached, c=20 | 123,141 req/s | 111,172 req/s (1.11x) | 62,802 req/s (1.96x) |
| 1 MiB streamed, 4×c8 (`ab`, non-client-bound) | 25,257 req/s | 21,682 req/s (1.16x) | 7,882 req/s (3.20x) |
| 404 / 206 range / 304, c=20 | 234,706 / 243,771 / 227,327 req/s | 175,123 / 155,743 / 143,749 req/s | 130,511 / 108,852 / 103,091 req/s |

A single-client `ab -c8` 1 MiB probe is CPU-bound in the load generator
(9,191–9,689 req/s range across servers) and is treated as a diagnostic;
the table uses four concurrent `ab -c8` clients. A multi-threaded
`wrk -t4 -c8 -d2s` 1 MiB comparison measured 26,151 req/s versus nginx
23,021 req/s (1.14x).

Additional Minnow measurements:

| Scenario | Result |
|---|---:|
| Static 1 KiB keep-alive, c=200 / c=100 | 321,561 / 361,511 req/s |
| API gateway auth + response transform, c=20 | 293,657 req/s |
| API gateway HMAC signing, c=20 | 140,360 req/s |
| TLS 1.3 keep-alive, c=20 (`ab` OpenSSL client) | 107,181 req/s |
| Dynamic gzip / gzip sidecar, c=20 | 194,099 / 251,678 req/s |
| HTTP/2 cleartext / TLS, 1 KiB, c=20 (`h2load`) | 282,172 / 237,658 req/s |
| HTTP/2 cleartext / TLS, 1 MiB, c=8 (`h2load`) | 5,402 / 1,976 req/s |
| HTTP/2 TLS vs nginx HTTP/2 TLS (`h2load`, 1 KiB / 64 KiB / 1 MiB) | 1.81x / 1.37x / 1.29x |
| HTTP/3 single connection, 1 KiB / 64 KiB / 1 MiB | 63,203 / 11,218 / 780 req/s (702.9 / 780.0 MiB/s at 64 KiB / 1 MiB) |
| HTTP/3 four workers, 8 connections, 1 KiB / 64 KiB / 1 MiB | 147,718 / 22,425 / 1,566 req/s (1,405.0 / 1,566.6 MiB/s at 64 KiB / 1 MiB) |
| HTTP/3 vs Caddy (1 KiB / 64 KiB / 1 MiB, single connection) | 1.96x / 1.31x / 1.14x |
| HTTP/3 vs Caddy (four workers, 8 connections) | 3.20x / 1.44x / 1.51x |
| Compression sidecar `.br` vs dynamic gzip (64 KiB) | 252,080 vs 170,753 req/s (1.48x) |
| wrk closed-loop, static 1 KiB c=20 | 298,458 req/s; p50 33 µs, p99 236 µs |
| Binary size (LTO stripped OpenSSL 4.1.1 zlib release) | 752,280 B |
| Binary size (LTO stripped OpenSSL 3.0.13 release) | 715,416 B |
| Binary size (default `make` mbedTLS, dynamic libc, stripped) | 1,235,608 B |
| Binary size (fully static mbedTLS release) | 2,170,704 B |
| Idle RSS (full TLS/QUIC configuration) | 9,800 KiB |

`wrk` and `ab` are closed-loop load generators; tail numbers are observed
percentiles, not coordinated-omission-corrected latency. Results vary with
host load, kernel and client tooling.

## Optional WASM filter host

`modules/wasm` provides an optional capability-limited WebAssembly filter
host (`make module-wasm` or `make modules`) with three backends: a
dependency-free WebAssembly 1.0 MVP-subset interpreter (default fallback), a
wasmtime 49 / WASI 0.3 Component Model backend (`minnow:filter@1.0.0` WIT
world in `sdk/wit/`), and a Proxy-Wasm ABI v0.2.x compatibility adapter.
Components have async request hooks with offloaded snapshots, streaming
request/response body hooks, `.cwasm` AOT caching (`cache_dir`), instance
pools, fuel/timeout/memory/table caps and deny-by-default capabilities;
WASI is linked with an empty context (no filesystem preopens, environment,
arguments or network). The wasmtime helper and Rust/Proxy-Wasm fixtures are
built optionally with `make module-wasmtime` (Rust/Cargo); interpreter-only
builds and `make modules` stay dependency-free. See `docs/MODULES.md`,
`sdk/README.md` and `docs/adr/0006-wasm-host.md`.

## Releases and Example Bundles

Release verification covers four Linux variants, twelve self-contained example
bundles, and full + minimal `.deb`/`.rpm` packages. The full package includes
the binary, modules, manifests and public module headers; the minimal package
installs only the core binary, default config and man page.

`make release` (or `scripts/build_releases.sh`) builds every release available
on the current host, strips each binary, creates self-contained example bundles
and writes zip archives:

```text
release/
├── linux-x86_64/
│   ├── minnow-0.8-linux-x86_64-mbedtls-3.6.5-static/
│   │   ├── minnow        # stripped, fully static executable
│   │   ├── minnow.conf
│   │   ├── README.md
│   │   └── SHA256SUMS
│   ├── minnow-0.8-linux-x86_64-openssl-3.0.13-dynamic/
│   ├── minnow-0.8-linux-x86_64-openssl-4.1.1-dynamic/
│   ├── minnow-0.8-linux-x86_64-openssl-4.1.1-zlib-dynamic/
│   └── packages/
│       ├── minnow_0.8_amd64.deb          # full (modules + headers)
│       ├── minnow-minimal_0.8_amd64.deb  # core only
│       └── minnow*.rpm
├── bundles/
│   ├── minnow-0.8-static-site-linux-x86_64/
│   ├── minnow-0.8-core-only-linux-x86_64/
│   ├── minnow-0.8-modular-static-linux-x86_64/
│   ├── minnow-0.8-embedded-waf-linux-x86_64/
│   ├── minnow-0.8-third-party-waf-linux-x86_64/
│   ├── minnow-0.8-pkcs11-hsm-linux-x86_64/
│   ├── minnow-0.8-tls-pq-demo-linux-x86_64/
│   ├── minnow-0.8-dict-delta-demo-linux-x86_64/
│   ├── minnow-0.8-zero-downtime-reload-linux-x86_64/
│   ├── minnow-0.8-web-app-linux-x86_64/
│   ├── minnow-0.8-api-gateway-linux-x86_64/
│   └── minnow-0.8-reverse-proxy-linux-x86_64/
├── *.zip                  # one archive per variant and per bundle
├── SHA256SUMS             # checksums for every archive and package
└── README.md
```

- The mbedTLS variant is a fully static ELF executable with no shared-library
  dependencies; it resolves local user/group names from `/etc/passwd` and
  `/etc/group`. OpenSSL variants use the system or installed OpenSSL shared
  libraries discovered on the host.
- Each example bundle includes its own `minnow` binary, preconfigured
  `minnow.conf`, `start.sh`, `stop.sh`, README and required application files.
- The twelve example bundles cover a **core-only static site**, a **modular
  static site** (`auth_basic`/`waf`/`ratelimit_shared`), an **embedded
  WAF lab** (in-tree `waf` active/passive + browser test matrix), a
  **third-party WAF lab** (ModSecurity + OWASP Coraza + CRS 4.32.0 + HSM
  TLS), a **PKCS#11/SoftHSM HSM lab** (SoftHSM runtime/tokens/tools,
  ECDSA/ML-DSA TLS, manual CA + local Pebble ACME + WAF), a **TLS/PQ
  showcase** (HTTP→HTTPS, SNI, ML-KEM/ML-DSA), an **RFC 9842 dictionary
  delta demo**, a **zero-downtime reload demo**, a **static showcase
  website**, a **web app** (React UI + Node.js backend), an **API gateway**
  (TLS SNI + API keys/rate limits/header transforms) and a **reverse proxy**
  with live SSE streaming. The HSM/WAF/PQ bundles are self-contained with
  pre-generated tokens/certs, bundled tools/libraries, rules, docs and
  `HOWTO.md` quickstarts.
- Set `RELEASE_DIR=/path`, `EXTRA_OPENSSL_PREFIXES="/opt/ssl ..."` or `JOBS=N`
  to customize a release build.
- `bash scripts/build_deb.sh [TLS_BACKEND] [VERSION]` and
  `bash scripts/build_rpm.sh [TLS_BACKEND] [VERSION]` build distribution
  packages (default version from `src/common.h`) that install
  `/usr/bin/minnow`, `/etc/minnow/minnow.conf` (marked as a configuration
  file) and `man/minnow.8`. By default they are the full `minnow` packages
  including modules/manifests/headers; set `MINNOW_VARIANT=minimal` to build
  the core-only `minnow-minimal` packages. They are written to
  `release/<platform>/packages/`; `make release` builds both variants
  automatically when `dpkg-deb`/`rpmbuild` are installed and includes them in
  `release/SHA256SUMS`. A systemd unit is provided in
  `scripts/minnow.service`, a minimal/core-only container image in
  `Dockerfile` (`docker build -t minnow:minimal .`), and a full
  modules+headers image in `Dockerfile.full`
  (`docker build -f Dockerfile.full -t minnow:full .`).

## Architecture

- One level-triggered `epoll` loop per worker process. The master process binds
  listening sockets once, supervises and restarts workers, and shares the
  descriptors with each worker (`EPOLLEXCLUSIVE` where available); every
  worker also runs the shared-memory admin control thread.
- Request parsing is incremental with bounded header/body buffers; pipelined
  requests are served on the same connection.
- Static responses use a bounded LRU cache: small files stay in memory, large
  files stream directly with nonblocking `sendfile()` on HTTP/1.1; HTTP/2
  reads file-backed bodies directly into DATA frames. Multi-worker startup
  preloads the docroot before fork for copy-on-write sharing across workers.
- HTTP/2 applies RFC 9218 urgency from Priority headers and `PRIORITY_UPDATE`
  frames; HTTP/3 batches UDP output with Linux UDP GSO (per-datagram
  fallback), prioritizes retransmissions ahead of flow-control-blocked new
  data, reuses per-thread crypto contexts and keeps bounded
  replay/connection-ID tables.
- Backends are nonblocking state machines driven by the same event loop;
  connection deadlines use a sorted timer list as the `epoll_wait` timeout.
- HTTP/2 (`src/http2.c`, `src/hpack.c`) and HTTP/3/QUIC
  (`src/quic.c`, `src/qpack.c`, `src/http3.c`) share the same dispatch,
  caching, compression and gateway layers.
- TLS backends live behind `src/tls_api.h` (`src/tls/`); protocol code does
  not depend on OpenSSL or mbedTLS types.
- Header-end and URL scanning use runtime-dispatched SIMD (`src/simd.c`):
  AVX-512 when CPUID/XCR0 allow, then AVX2, SSE2 and scalar fallbacks.

Source layout:

```text
include/minnow/ public module ABI headers (include only these from modules)
modules/        first-party modules (waf, acme, oidc, auth_ldap, auth_basic,
                extproc, pkcs11, otel, regex, codecs, wt_echo, test fixture)
src/            event loop, HTTP/1.1, HTTP/2, HTTP/3, QUIC, cache, gateway,
                config, logging, runtime control, module kernel, ACME client, compression
src/tls/        mbedTLS and OpenSSL backend adapters (server + client TLS)
src/crypto/     ML-KEM, ML-DSA and Keccak primitives
static/         small default document root used by minnow.conf and the tests
docs/           configuration, ACME/PKI, testing and benchmark documentation
man/            manual page (installed by the packages)
scripts/        release, packaging and certificate provisioning helpers
test/           integration suite, probes, fuzzers and test fixtures
examples/       runnable demos and sample applications
third-party/    vendored mbedTLS and ACME test/reference tooling
```

## Examples

Twenty-one runnable examples live under [`examples/`](examples/README.md), each
with its own README and start scripts. Start with the three standalone/module
stepping stones:

| Port | Example | Shows |
|---:|---|---|
| 8099 | `examples/core-only/` | **Minnow alone**: core binary, static site, `/healthz`, `/metrics`, no modules |
| 8097 | `examples/with-modules/` | **Core + few modules**: `auth_basic`, `waf`, `ratelimit_shared` |
| 8093 | `examples/proxy-pool-cache/` | `lb_policy least_conn`, `cache_disk`, `cache_policy` with two backends |
| 8080 | `examples/webui/` | React UI + Node backend, SSE streaming chat |
| 8081 | `examples/php-guestbook/` | PHP-FPM over FastCGI |
| 8082 | `examples/cgi-retro/` | CGI/1.1 via `fcgiwrap` |
| 8083 | `examples/ws-chat/` | WebSocket frame tunnel with a raw backend |
| 8084 | `examples/sse-dashboard/` | Live SSE dashboard |
| 8085 | `examples/static-gallery/` | Static caching, Canvas/WebGL/Wasm/PWA showcase |
| 8086 | `examples/fastapi-inventory/` | FastAPI/Uvicorn + SQLite behind reverse proxy |
| 8087 | `examples/sinatra-linkloom/` | Ruby Sinatra + SQLite behind reverse proxy |
| 8092 | `examples/zero_downtime_reload/` | Live config reload without dropped requests |
| 8443 | `examples/tls_demo/` | HTTPS + SNI certificate selection |
| 8094, 8444 | `examples/tls_pq_demo/` | TLS/SNI, HTTP→HTTPS redirect, ML-KEM/ML-DSA showcase |
| 8095, 8445 | `examples/microservices_gateway/` | TLS API gateway with SNI vhosts and live reload |
| 8096, 8446 | `examples/http2_demo/` | h2c + TLS ALPN HTTP/2, gzip and precompressed assets |
| 8098 | `examples/dict_delta_demo/` | RFC 9842 dictionary-compressed JS bundle delta |
| 8443–8446, 9443–9445 | `examples/pkcs11-hsm/` | SoftHSM/PKCS#11 HSM TLS (ECDSA + ML-DSA, manual CA + ACME) and active/passive WAF reverse proxy |
| 10443–10447 | `examples/third-party-waf/` | Two third-party WAF engines (ModSecurity + OWASP Coraza) offloaded by Minnow modules, OWASP CRS 4.32, interactive vulnerable app + test console, HSM TLS |
| 8086–8088 | `examples/embedded-waf/` | Minnow in-tree WAF module active/passive with the interactive 15-case app + test console |
| — | `examples/all-in-one/` | All sample front doors in one config |

See [`examples/README.md`](examples/README.md) for setup details.

## Modules

Minnow supports optional hot-pluggable modules loaded from `module_dir`:
`modules/waf`, `acme`, `oidc`, `auth_ldap`, `auth_basic`, `extproc`,
`pkcs11`, `otel`, `regex`, `geoip`, `log_http`, `lb_policy`, `cache_disk`, `cache_policy`, `session_redis`, `scgi`, `uwsgi`, `ajp`, `modsecurity`, `coraza`, `secret_vault`, `ratelimit_shared`, `wt_proxy`, `codec_brotli`, `codec_zstd`, `wt_echo`, `wasm`
(interpreter plus optional wasmtime component/Proxy-Wasm backend) and test
fixtures (`test_headers`, `test_async`, `test_kv`, `test_stream`,
`test_tls_hello`, `test_request_body`). Build them with `make modules` and
enable them with `module <name> { ... }` blocks. Request hooks may pause for
async completion on the host worker pool (used by `extproc` so slow auth
sidecars do not block the event loop), filter phases cover request/authn/authz/
upstream/response/log, STREAM phase SSE/WebSocket frame filters, non-buffered
REQUEST_BODY chunk filters and TLS_HELLO SNI/ALPN selection are available, a small cross-worker shared KV store is
available to modules, and config reloads use an all-worker stage/commit/abort transaction. Manifests support Ed25519 signatures and a
trust-key directory (`module_trust_dir`, `require_signed_modules`); the
PKCS#11 module is a generic crypto/keygen provider and can supply external
EC/RSA/ML-DSA TLS handshake keys and ACME CSRs on OpenSSL builds; those
handshakes are offloaded to the worker pool by default (memory-BIO handshake, bounded by `header_timeout`) and kTLS
can be enabled with `tls_ktls 1` when the OpenSSL build/kernel supports it. See
[`docs/MODULES.md`](docs/MODULES.md) for the catalog and configuration
reference, [`docs/ABI.md`](docs/ABI.md) for the module ABI, and
`docs/MODULARITY_PLAN.md` for the architecture and verification snapshot.
All P5–P7 catalog modules and provider hooks are implemented (ADR 0007 and
ADR 0008 record the implemented scope and hardening evidence).

## Limitations and Scope

- Linux is the primary platform; request bodies are bounded by `max_body`.
  HTTP/1 requests to proxy/FastCGI routes with a body still arriving are
  dispatched with headers only and the body is streamed to the upstream as it
  arrives (bounded 256 KiB upload buffer, backpressure from the backend socket
  and Content-Length/chunked framing relayed as received; `max_body` still
  caps the total). Other routes and HTTP/2/HTTP/3 bodies are buffered before
  dispatch, and requests over the cap are rejected with `413`. Proxy and FastCGI upstream
  connections are pooled per worker (up to 32 idle connections each, 30 s idle
  timeout, keep-alive reused). Upstream response header blocks are capped at
  64 KiB; responses above the 256 KiB streaming threshold use close-delimited
  streaming and are not buffered or compressed. Backend addresses may be
  literal IPv4/IPv6, `unix:` sockets or DNS hostnames resolved through a cached
  background resolver (IPv4 preferred, 30 s refresh, config validation fails
  closed on unresolvable hostnames); SRV/service-discovery records are out of
  scope.
- HTTP/3 serves static routes, proxy/FastCGI routes (including streamed
  responses, request trailers and response trailers) and RFC 9220 WebSocket
  extended CONNECT tunnels; plain WebSocket upgrade requests return `501`.
  QPACK supports the full dynamic-table decoder and a bounded adaptive dynamic
  encoder with reference tracking and Section Acknowledgments/Cancellations;
  optional Duplicate/post-base/draining-index encoder instructions are not
  emitted because the static table plus bounded inserts already cover repeated
  response fields, and omitting those optional instructions avoids extra
  encoder-stream/blocked-stream complexity without a measured throughput
  benefit. QUIC key updates follow RFC 9001 (header protection key retained),
  connection IDs use NEW_CONNECTION_ID/RETIRE_CONNECTION_ID with shared-secret
  stateless reset tokens, and active migration is disabled with path
  validation/rejection checks. Incoming RESET_STREAM/STOP_SENDING cancel
  per-stream backend work. WebTransport follows draft-17 with enforced capsule
  flow-control limits and server-initiated streams; native QUIC DATAGRAM
  support is bounded by OpenSSL's client API. 0-RTT is available with a 60 s
  ticket-age cap and a bounded fail-closed shared/worker anti-replay cache;
  tickets that cannot be recorded safely are not accepted for early data.
- HTTP/2 server push is opt-in and limited to up to eight static
  `http2_push_resource` paths per site; resources are resolved under the site
  `root` and pushed only for successful static responses when the client
  allows push. HTTP/2 priority uses RFC 9218 urgency scheduling from the
  `priority` header and `PRIORITY_UPDATE` frames (idle-stream updates are
  retained); the incremental flag is parsed and tracked, while scheduling
  orders ready streams by urgency and stream ID.
- Dynamic compression: built-in gzip always; dynamic Brotli/Zstd is provided
  by the `codec_brotli`/`codec_zstd` modules, which `dlopen` the system
  `libbrotlienc`/`libzstd` libraries at runtime (never linked). Enable them
  with `module codec_brotli { }` / `module codec_zstd { }` after `make
  modules`. `.br`/`.zst` sidecars are preferred when `precompressed` is on.
  Dictionary transport (`.dcb`/`.dcz`) is served from precomputed sidecars
  and validates the embedded dictionary hash and optional ID before serving a
  delta.
- API gateway rate limits use a bounded 1024-entry table (shared across
  workers when workers share the SHM control block) and persist across config
  reloads. Request signing uses a bounded 1024-entry FIFO replay cache shared
  across workers where applicable; duplicate signatures inside the skew window
  are rejected, and the oldest fingerprint is evicted when full so sustained
  distinct signed traffic continues. Secrets are plaintext in the config file
  and are never logged.
- TLS 1.2/1.3 suites and groups are fixed for predictable security. mbedTLS
  supports ML-KEM key exchange and client-certificate mTLS/CRL verification but
  not ML-DSA, OCSP stapling, QUIC/HTTP3, ECH or server certificate compression
  (its OCSP refresh hook returns unsupported and configuration fails closed).
  ECH requires OpenSSL ≥ 4.0; certificate compression requires OpenSSL ≥ 4.0
  built with zlib. `tls_client_ca` + `tls_verify_client` enforce client
  certificates per site, and `tls_crl` revocation is enforced when configured
  (no OCSP client-certificate revocation). SLH-DSA is not implemented.
- `tls_early_data` requires `quic_listen` and a backend with QUIC TLS support;
  `tls_sct` is rejected as an explicit non-goal. OpenSSL OCSP staple refresh
  runs without a reload and keeps the last valid DER response if a replacement
  is invalid.
- WebSocket support is an opaque frame tunnel: extensions, subprotocol
  negotiation and frame validation belong to the backend application.
- `chroot` applies to workers only and requires the worker-visible paths
  (document roots, backend sockets, config/TLS reload paths, rotated log
  paths) to exist inside the jail; config reloads and log rotation otherwise
  fail to reopen those paths. The master stays outside the jail to supervise
  workers and write the PID file.

## Documentation

- [`docs/CONFIG.md`](docs/CONFIG.md) — complete directive reference with defaults and ranges
- [`docs/ACME.md`](docs/ACME.md) — ACME HTTP-01 serving, certificate reload and the local PKI simulation
- [`docs/TESTING.md`](docs/TESTING.md) — test gates, probes, fuzzing and release checks
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) — benchmarking methodology, scenarios and results
- [`docs/MODULES.md`](docs/MODULES.md) — module system, built-in module catalog, configuration and security model
- [`docs/ABI.md`](docs/ABI.md) — public module ABI v1 and module development guide
- [`docs/MODULARITY_PLAN.md`](docs/MODULARITY_PLAN.md) — modular architecture design and phased implementation plan
- [`man/minnow.8`](man/minnow.8) — manual page (also installed by the packages)
- [`examples/README.md`](examples/README.md) — sample applications and demos
- [`minnow.conf`](minnow.conf) — annotated default configuration

## License

Apache License 2.0 — see [`LICENSE`](LICENSE). The vendored Mbed TLS copy in
`third-party/mbedTLS/` is also Apache-2.0 (see
`third-party/mbedTLS/LICENSE`).
