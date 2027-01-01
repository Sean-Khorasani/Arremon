# nginx Migration Cheatsheet

## Goal

Translate common nginx configuration into Arremon directives and spot
features with no direct equivalent before migrating.

## Prerequisites

- Built Arremon (`make`; add `make modules` for ACME, WAF, auth, shared rate
  limiting, codecs or other modules).
- Existing nginx config and a copy of the document root.
- `arremon -t <config>` for validation; `arremon --dump-config <config>` to
  inspect effective core settings.

## Directive mapping

| nginx | Arremon | Notes |
|---|---|---|
| `worker_processes auto;` | `workers 0` | Global-only; `workers N` for an explicit count. |
| `events { worker_connections N; }` | `max_connections N` | Global limit across listeners/workers. |
| `http { ... }` | globals + `server { ... }` blocks | One nesting level; `include <path\|glob>` supported. |
| `listen 80;` | `listen 0.0.0.0:80` | Inside `server { }`. |
| `listen 443 ssl http2;` | `tls_listen 0.0.0.0:443`, `http2 1`, `tls_alpn h2,http/1.1` | Add `tls_cert` and `tls_key`. |
| `http3 on;` | `quic_listen 0.0.0.0:443` | Needs a QUIC-capable OpenSSL build and TLS material. |
| `server_name a b;` | `server_name a` repeated | Exact names or `*.example`; `default_server` supported. |
| `location /api { proxy_pass http://127.0.0.1:3000; }` | `proxy /api 127.0.0.1:3000` | Prefix routing, longest match wins; prefix is forwarded. No regex locations. |
| `proxy_read_timeout 60s;` | `backend_timeout 60` | Seconds; no dedicated connect-timeout directive. |
| `client_max_body_size 8m;` | `max_body 8m` | Also caps proxied/FastCGI request bodies. |
| `fastcgi_pass 127.0.0.1:9001;` + `SCRIPT_FILENAME` | `fastcgi /prefix 127.0.0.1:9001 public/index.php` | Script path resolves against the config directory. |
| `return 301 https://example.com$request_uri;` | `return 301 https://example.com$request_uri` | `$request_uri`/`$uri` expand for 3xx; catch-all `redirect https://...` also exists. |
| `try_files $uri $uri/ =404;` | `try_files <uri> ... =404` | Candidate URIs relative to `root`; last is a URI fallback or `=NNN`. No `$uri` variables. |
| `rewrite ^/old/(.*) /new/$1;` | `rewrite /old /new` | Prefix replacement only, applied once; no regex rewrites. |
| `error_page 404 /404.html;` | `error_page 404 /404.html` | Served from `<root>`; up to 8 entries; no named locations. |
| `expires 1h;` | `expires 1h` or `cache_max_age 3600` | Applies to static responses. |
| `gzip on;` `gzip_types ...` | `gzip 1`, `gzip_level`, `gzip_min_size`, `gzip_types` | Brotli/Zstd via codec modules or precompressed sidecars (`precompressed 1`). |
| `ssl_certificate` / `ssl_certificate_key` | `tls_cert` / `tls_key` | `tls_key` accepts a `pkcs11:` URI on OpenSSL builds. |
| `ssl_protocols TLSv1.2 TLSv1.3;` | `tls_min_version 1.2` | Floor only (`1.2` or `1.3`); no per-cipher list. |
| `ssl_client_certificate` / `ssl_verify_client on` | `tls_client_ca` / `tls_verify_client required` | `optional` also available; requires client CA. |
| `ssl_crl` / `ssl_stapling on;` | `tls_crl` / `tls_ocsp_staple auto` | Stapling is OpenSSL-only or accepts a DER staple file. |
| `auth_basic` / `auth_basic_user_file` | `module auth_basic { ... }` | Requires module; users configured in the module block. |
| `allow` / `deny` | `deny_ip`, `deny_path` | Deny lists only, up to 8 each. |
| `limit_req_zone` / `limit_req` | `route_rate_limit <prefix> <limit> <window>` or `rate_limit` | Different semantics; per-client per-route fixed window. |
| `limit_conn` | `max_connections` | Global, not per-IP connection limiting. |
| `access_log` / `error_log` | `log_file`, `log_level`, `log_format common\|json` | One log destination; rotation via `log_rotate_*` or SIGHUP reopen. |
| `add_header` / `proxy_set_header` | `response_header_set`, `request_header_set` / `_remove` | Limited header rules; no arbitrary nginx variables. |
| `upstream backend { server ...; }` | Repeated `proxy /prefix host:port` | Up to 16 targets per prefix; `lb_policy` module for `least_conn`. |
| `proxy_cache` + `proxy_cache_path` | `proxy_cache <seconds>`, `module cache_disk` + `cache_store disk` | Optional modules and `cache_policy`. |

## No direct equivalent

- Regex/exact `location` blocks, `if`, `map`, named locations and nginx
  variable graphs. Arremon routes by longest matching prefix; use prefix
  `rewrite` or optional `regex`/`geoip`/`extproc` modules for policy.
- Arbitrary `log_format` strings and the full nginx module ecosystem. Some
  capabilities map to Arremon modules: `auth_basic`, `waf`, `modsecurity`,
  `coraza`, `extproc`, `ratelimit_shared`, `cache_disk`, codecs.
- `stream {}` TCP/UDP proxying and nginx-style ACME certificate plugins have
  no direct equivalent; ACME uses `arremon --acme-issue`, the `acme` module or
  `acme_challenge_dir` with an external client.

## Example

Converting nginx `listen 80; server_name example.com; root /var/www/site;`
plus `location /api/ { proxy_pass http://127.0.0.1:3000; }`:

```nginx
workers 2
max_connections 1024
admin_listen /run/arremon/admin.sock
log_file /var/log/arremon/access.log

server {
    listen 0.0.0.0:80
    server_name example.com
    root /var/www/site
    index index.html
    try_files /index.html =404
    proxy /api/ 127.0.0.1:3000
    error_page 404 /404.html
    health_path /healthz
    metrics_path /metrics
}
```

## Migration checklist

1. Inventory TLS, locations, auth, caching, rate limits, headers, pools and
   WAF needs.
2. Convert each `server { }`; keep `workers`, `max_connections`,
   `admin_listen`, `log_file`, `user`/`group` global-only.
3. Run `arremon -t` and `arremon --dump-config`, test beside nginx on alternate
   ports, and compare headers, redirects and proxied paths.
4. Move TLS/ACME, update firewall rules, start under
   [systemd](systemd-operations.md), and keep an nginx rollback path until
   validation passes.

## Related

- [Configuration reference](../CONFIG.md)
- [Modules reference](../MODULES.md)
- [TLS and ACME](tls-acme.md)
- [Reverse proxy tutorial](reverse-proxy-node-python-ruby-php.md)
- [systemd operations](systemd-operations.md)
