# Migrating from Caddy to Arremon

Arremon does not consume Caddyfiles, Caddy JSON configuration or Caddy Go
plugins. Migrating means rewriting sites for Arremon's file format and
replacing unsupported features, most notably automatic HTTPS. Test on a
staging listener and keep a rollback path; see the [Caddy comparison](caddy.md)
and [when not to use Arremon](when-not-to-use-arremon.md) first.

## Concept mapping

| Caddy | Arremon equivalent | Notes |
|---|---|---|
| `example.com { ... }` site block | `server { ... }` with `server_name example.com` | One server nesting level; listeners are explicit |
| Automatic HTTPS and HTTP→HTTPS redirect | Explicit `tls_listen`, `tls_cert`, `tls_key`; separate `listen` site with `redirect` or `return 301` | Arremon does not provision certificates automatically |
| ACME (HTTP-01, DNS-01, TLS-ALPN-01) | ACME HTTP-01 serving with `acme_challenge_dir` or `acme_challenge`; optional `acme` module or `arremon --acme-issue` | DNS-01 and TLS-ALPN-01 are not supported |
| `root * /var/www/example` | `root /var/www/example` | Relative paths resolve against the config file's directory |
| `file_server` | Default static serving with `index index.html` | Bounded in-memory cache; ranges, conditionals and precompressed sidecars |
| `try_files {path} /index.html` | `try_files /fallback.html =404` | No `{path}` placeholder; list up to 8 URIs, last is URI fallback or `=NNN` |
| `reverse_proxy /api/* 127.0.0.1:9001` | `proxy /api/ 127.0.0.1:9001` | Prefix routes; repeated `proxy` lines add targets (max 16) |
| `reverse_proxy` with multiple upstreams | Repeated `proxy` lines plus `lb_policy` | Round-robin built in; `least_conn`/`hash` need the `lb_policy` module; active TCP health checks use global `health_check_*` |
| `reverse_proxy` WebSocket upgrade | `ws /ws 127.0.0.1:4000` | Dedicated WebSocket tunnel route |
| `php_fastcgi` | `fastcgi /php/ 127.0.0.1:9000 /path/script.php` | Script path is explicit; no wrapper or parameter block |
| `tls cert.pem key.pem` | `tls_cert cert.pem`, `tls_key key.pem` | PEM chain and key; external PKCS#11 keys are available on OpenSSL builds |
| `tls internal` | Generate/install a local CA certificate and configure `tls_cert`/`tls_key` | No direct Caddy internal-CA equivalent |
| `encode zstd gzip` | `gzip 1` (built in); optional `codec_zstd`/`codec_brotli` modules; precompressed sidecars | Dynamic Zstd/Brotli loads system libraries through modules |
| `header` | `response_header_set` / `response_header_remove`, or `add_header` alias | Up to 16 rules; request-side `request_header_set`/`remove` also exist |
| `redir /old /new 301` | Site-wide `redirect <url>` or `return 301 <url>` | Path-specific redirect matchers are not directly equivalent; `rewrite` is an internal prefix rewrite |
| `rewrite` / `handle` / matchers | Prefix `rewrite` and `proxy` routes; `regex` module for PCRE2 patterns | No Caddy matcher expressions or named `@matcher` blocks |
| `basicauth` | `module auth_basic { user ...; user_sha256 ...; }` | Requires the `auth_basic` module and manifest |
| `forward_auth` | `module extproc { url http://...; ... }` | HTTP forward-auth model, not Envoy `ext_authz` gRPC |
| `rate_limit` | `rate_limit` or `route_rate_limit`; `ratelimit_shared` module for cross-worker quotas | Bounded gateway/route tables |
| `log { output file ... }` | `log_file`, `log_level`, `log_format` | `log_file` is global-only; `log_level`/`log_format` can be per site |
| `import` | `include <path|glob>` | Relative to the including file's directory |
| Caddy JSON admin API | Arremon admin Unix socket commands (`status`, `reload`, etc.) | No HTTP JSON API compatibility |

## Example

Caddyfile:

```text
example.com {
    root * /var/www/example
    file_server
    encode zstd gzip
    header Cache-Control "public, max-age=300"
    reverse_proxy /api/* 127.0.0.1:9001
}
```

Arremon configuration:

```nginx
workers 0
max_connections 4096
admin_listen /run/arremon/admin.sock
log_file /var/log/arremon/access.log
log_level info
log_format json

server {
    listen 0.0.0.0:80
    server_name example.com
    return 301 https://example.com$request_uri
}

server {
    tls_listen 0.0.0.0:443
    server_name example.com
    root /var/www/example
    index index.html
    tls_cert /etc/arremon/certs/example.com.crt
    tls_key  /etc/arremon/certs/example.com.key
    tls_min_version 1.2
    http2 1
    tls_alpn h2,http/1.1
    gzip 1
    response_header_set Cache-Control "public, max-age=300"
    proxy /api/ 127.0.0.1:9001
}
```

If dynamic Zstd is required, add the `codec_zstd` module and build/install its
runtime dependency; otherwise precompressed `.zst`/`.br`/`.gz` sidecars work
without dynamic codecs.

## Certificate handling and cutover

Caddy's automatic HTTPS is the largest operational change. With Arremon,
provision certificates with your ACME client (for example certbot webroot
serving through `acme_challenge_dir`), or use the `acme` module /
`arremon --acme-issue` on an OpenSSL build. Point `tls_cert`/`tls_key` at the
resulting files and use `acme_renew_hook` plus Arremon's certificate-change
reload for rotation; HTTP-01 only. See [ACME.md](../ACME.md).

1. Build the core and required modules; place manifests where `module_dir`
   can find them.
2. Translate sites and routes, run `arremon -t <config>` and inspect
   `--dump-config`, then start on staging ports.
3. Compare redirects, headers, compression, TLS, HTTP/2/HTTP/3, WebSocket/SSE
   and backend behavior. Rewrite any Caddy admin-API automation to Arremon's
   CLI/admin Unix socket.
4. Cut over behind your load balancer or DNS with a rollback path. Review
   [CONFIG.md](../CONFIG.md), [MODULES.md](../MODULES.md) and
   [OPERATIONS.md](../OPERATIONS.md) for reload limits: routes, certificates
   and logging can update live, while listener layout, worker count and some
   cache/timing/TLS policy settings require a restart.

Examples with complete working configurations are in
[`examples/`](../../examples/README.md); the annotated default is
[`arremon.conf`](../../arremon.conf).
