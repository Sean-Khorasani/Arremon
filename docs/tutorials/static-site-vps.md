# Static Site on a VPS with Arremon

## Goal

Serve a static website from a Linux VPS with `arremon` alone: no modules,
no backend process, bounded in-memory caching, `sendfile()`, compression,
health/metrics endpoints and an admin socket.

## Prerequisites

- Linux VPS with root or `sudo` access, ports 80/443 reachable in the firewall.
- C11 compiler (`gcc` or `clang`) and `make` to build on the host.
- A DNS record for your domain pointing at the VPS (needed for TLS/ACME later).
- Optional: `curl` for verification.

## 1. Build and install

```sh
make
./arremon --version
```

The default build uses vendored mbedTLS and needs no modules. Install the
binary and create the site/config/runtime directories:

```sh
sudo install -m 755 arremon /usr/local/bin/arremon
sudo install -d /var/www/example /etc/arremon /var/log/arremon /run/arremon
sudo install -d -o www-data -g www-data /var/log/arremon
```

Copy your site into `/var/www/example` (with an `index.html`; add
`404.html` if you use the error page below).

## 2. Write `/etc/arremon/arremon.conf`

```nginx
workers 2
max_connections 1024
shutdown_grace 10
admin_listen /run/arremon/admin.sock
pid_file /run/arremon/arremon.pid
log_file /var/log/arremon/access.log
log_rotate_size 50m
log_rotate_count 5
user www-data
group www-data

server {
    listen 0.0.0.0:80
    server_name example.com
    root /var/www/example
    index index.html

    cache_size 8m
    cache_file_max 128k
    cache_entries 512
    cache_revalidate 1
    cache_max_age 300

    gzip 1
    gzip_level 6
    precompressed 1
    prefer_precompressed 1

    deny_path /admin
    error_page 404 /404.html
    health_path /healthz
    metrics_path /metrics
}
```

Notes:

- Relative paths resolve against the config file’s directory; absolute paths
  are used above for clarity.
- `health_path` and `metrics_path` are opt-in. `/metrics` exposes traffic and
  runtime counters, so restrict it at the firewall or keep it on an internal
  listener; do not publish it casually on the public internet.
- `user`/`group` drop worker privileges after listeners are bound. The master
  remains privileged for supervision. Ensure `/var/log/arremon` is writable by
  `www-data`.

## 3. Validate and start

```sh
arremon -t /etc/arremon/arremon.conf
sudo arremon /etc/arremon/arremon.conf
```

`arremon -t` fails closed with `path:line` diagnostics on bad directives,
missing roots or TLS material. For a foreground smoke test, keep the process
in one terminal and use another terminal for the checks below.

## 4. Verify

```sh
curl -i http://example.com/
curl -i http://example.com/healthz
curl -s http://example.com/metrics | head
curl -i http://example.com/does-not-exist
curl -I -H 'Accept-Encoding: gzip' http://example.com/
```

Expected: `200` for `/` and `/healthz`, `404` (with your error page) for the
missing file, gzip encoding when the response is large enough and compressible,
and cache headers from `cache_max_age`.

Check live state and reload after editing config or content:

```sh
sudo arremon --admin /run/arremon/admin.sock status example.com
sudo arremon --admin /run/arremon/admin.sock stats
sudo arremon --admin /run/arremon/admin.sock reload /etc/arremon/arremon.conf
```

## Troubleshooting

- **Address already in use**: stop nginx/apache or another process on port 80;
  check with `ss -ltnp`.
- **Config rejected**: read the reported `path:line`; run `arremon -t` as the
  same user that starts the service so file permissions match.
- **Static edits not visible**: cached files revalidate after
  `cache_revalidate` seconds, or use `arremon cache flush example.com`.
- **Permission denied on logs/socket**: create `/var/log/arremon` and
  `/run/arremon` with the ownership/permissions your service user needs.
- **Connection refused from outside**: check the VPS firewall/security group,
  bind address (`0.0.0.0`) and `ss -ltnp`.

## Next steps

- TLS and certificates: [TLS and ACME](tls-acme.md).
- Run under systemd with graceful reload/drain: [systemd operations](systemd-operations.md).
- Full directive reference: [Configuration reference](../CONFIG.md).
- Runnable static example: [`examples/static-gallery/`](../../examples/static-gallery/README.md).
