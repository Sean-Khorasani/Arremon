# Migrating from nginx to Arremon

Arremon is not a drop-in nginx replacement. It has its own configuration
parser, module ABI and runtime, and only a subset of nginx directives have
direct equivalents. Treat a migration as a re-configuration: inventory nginx
features, build and validate Arremon on staging, compare responses and logs,
and keep an nginx rollback until verified.

See the [nginx comparison](nginx.md) for capability differences and
[when not to use Arremon](when-not-to-use-arremon.md) before committing to a
large migration.

## Directive mapping

| nginx | Arremon equivalent | Notes |
|---|---|---|
| `worker_processes N` | `workers N` | Global; `workers 0` auto-detects CPUs |
| `events { worker_connections ...; }` | `max_connections N` | Global and shared across workers; `events` block does not exist |
| `http { ... }` | Top-level directives | Arremon has global directives plus one level of `server { ... }` blocks |
| `include path/glob` | `include path/glob` | Supported; relative paths resolve against the including file's directory |
| `listen 80;` | `listen host:port` | Repeatable per site |
| `listen 443 ssl;` | `tls_listen host:port` | Requires `tls_cert` and `tls_key` in the same scope |
| `server_name`, `root`, `index` | `server_name`, `root`, `index` | Same concepts; one server nesting level |
| `location /api/ { proxy_pass ...; }` | `proxy /api/ 127.0.0.1:9001` | Longest-prefix routes; no nested `location` blocks |
| `upstream` block | Repeated `proxy` lines | Up to 16 targets per prefix; global `health_check_*`; `least_conn`/`hash` via the `lb_policy` module |
| `fastcgi_pass` + params | `fastcgi /php/ 127.0.0.1:9000 /path/script.php` | Script path is a required route argument; no `fastcgi_params` include |
| `proxy_set_header` | `request_header_set` / `request_header_remove` | Bounded transform rules; no nginx `$variable` template language |
| `add_header` | `response_header_set` / `response_header_remove` | `add_header <name> <value>` is an alias for `response_header_set` |
| `ssl_certificate`, `ssl_certificate_key` | `tls_cert`, `tls_key` | PEM chain and key paths |
| `ssl_protocols` | `tls_min_version 1.2\|1.3` | TLS policy changes generally require restart |
| `ssl_client_certificate`, `ssl_verify_client`, `ssl_crl` | `tls_client_ca`, `tls_verify_client`, `tls_crl` | `tls_verify_client` supports `0`, `1`, `optional`, `required` |
| `ssl_stapling` | `tls_ocsp_staple file\|auto` | OpenSSL builds only |
| `client_max_body_size`, `client_header_buffer_size` | `max_body`, `max_header` | Bounded request parsing |
| `proxy_read_timeout`, `client_body_timeout` | `backend_timeout`, `body_timeout` | Also `header_timeout`, `send_timeout`, `keepalive_timeout` |
| `gzip`, `gzip_types`, `gzip_static` | `gzip`, `gzip_level`, `gzip_min_size`, `gzip_types`, `precompressed` | Built-in gzip; optional dynamic Brotli/Zstd modules |
| `rewrite`, regex `location` | Prefix `rewrite`, or `regex` module | Prefix rewrites are applied once; PCRE2 module supports regex rewrite/deny |
| `try_files` | `try_files` | Up to 8 candidates; last value is a URI fallback or `=NNN` |
| `return`, `error_page` | `return`, `error_page` | `return` 3xx expands `$uri`/`$request_uri`; error pages map to root files |
| `auth_basic` | `module auth_basic { ... }` | Requires the module and its manifest |
| `allow`/`deny` | `deny_ip` (CIDR), `deny_path` | Bounded entries; use `geoip` or modules for richer policy |
| `limit_req` | `rate_limit` or `route_rate_limit` | Gateway rules per IP/API key/client, or per-route limits; `ratelimit_shared` module for cross-worker quotas |
| `stub_status` | `health_path`, `metrics_path` | JSON health and Prometheus metrics |
| `http2 on;` | `http2 1` and `tls_alpn h2,http/1.1` | Required for HTTP/2 over TLS; h2c uses `http2_prior_knowledge` if needed |
| `listen 443 quic;` | `quic_listen host:port` | Requires an OpenSSL build with QUIC support |
| certbot webroot | `acme_challenge_dir /var/www/acme` | HTTP-01 only; no automatic DNS-01/TLS-ALPN-01 |
| `access_log`, `error_log` | `log_file`, `log_level`, `log_format` | `log_file` is global-only; `log_level`/`log_format` can be per site |

## Example: static site, TLS, API proxy and FastCGI

nginx:

```nginx
worker_processes auto;
events { worker_connections 4096; }
http {
    server {
        listen 80;
        server_name example.com;
        return 301 https://$host$request_uri;
    }
    server {
        listen 443 ssl;
        http2 on;
        server_name example.com;
        root /var/www/example;
        index index.html;
        ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
        ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
        location /api/ { proxy_pass http://127.0.0.1:9001; }
        location /php/ {
            include fastcgi_params;
            fastcgi_param SCRIPT_FILENAME /var/www/example/php/index.php;
            fastcgi_pass 127.0.0.1:9000;
        }
    }
}
```

Arremon:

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
    tls_cert /etc/letsencrypt/live/example.com/fullchain.pem
    tls_key  /etc/letsencrypt/live/example.com/privkey.pem
    tls_min_version 1.2
    http2 1
    tls_alpn h2,http/1.1
    health_path /healthz
    metrics_path /metrics
    proxy /api/ 127.0.0.1:9001
    fastcgi /php/ 127.0.0.1:9000 /var/www/example/php/index.php
}
```

Relative paths in Arremon resolve against the configuration file's directory;
the example uses absolute paths for clarity. `arremon -t` rejects invalid
configurations, TLS material and module blocks.

## Validation and cutover

1. Build the core with `make` (or `make TLS_BACKEND=openssl` for QUIC/OCSP/PQ
   features) and optional modules with `make modules`; ensure manifests are
   installed and `module_dir` points to them.
2. Translate one site at a time, then validate with
   `./arremon -t /path/to/arremon.conf` and inspect `--dump-config`. Start on
   staging ports and compare status codes, redirects, headers, ranges,
   compression, TLS/SNI/mTLS, WebSocket/SSE and FastCGI behavior.
3. Update logs, metrics and dashboards (`arremon_*` Prometheus series are not
   nginx metric names), then cut over behind your load balancer or DNS with a
   rollback path.
4. Review [CONFIG.md](../CONFIG.md), [MODULES.md](../MODULES.md) and
   [OPERATIONS.md](../OPERATIONS.md) for reload rules: per-site routes,
   certificates and logging can change live, while listener layout, worker
   count and some cache/timing/TLS policy settings require a restart.

Known gaps: nginx `map`/`if`/named locations, `$variable` templating, Lua/njs
and third-party nginx modules, `fastcgi_params`, upstream keepalive tuning,
and `proxy_cache_path` semantics (Arremon's proxy cache is bounded and
optionally disk-backed via `cache_disk`). Working configurations live in
[`examples/`](../../examples/README.md); defaults are in
[`arremon.conf`](../../arremon.conf).
