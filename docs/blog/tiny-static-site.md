---
title: "A tiny static site with one binary and no modules"
date: 2026-12-06
summary: Building and deploying a static site on the core Arremon binary without loading any native modules.
tags: [static, quickstart, deployment, core-only]
---

Not every deployment needs a WAF, OIDC, or a WebAssembly filter. Arremon's core binary already handles HTTP/1.1, HTTP/2, HTTP/3/QUIC (on capable TLS builds), TLS 1.2/1.3, static delivery, compression, ranges, conditional requests, and an admin socket. A static site can run on that alone.

## Build the core

```sh
make
```

The default build uses vendored mbedTLS 3.6.5 and produces a stripped `./arremon` binary. The benchmark snapshot records it at 1,235,608 bytes on x86_64 (about 1.24 MB), with a fully static variant at 2,170,704 bytes. Those are measured snapshot values, not a promise for every compiler and configuration. The core build compiles no native modules and runs zero module code; optional modules are only loaded when a `module` block references them.

## A minimal configuration

This is the core-only example, valid without a module directory:

```nginx
workers 2
max_connections 256
admin_listen /tmp/arremon-core-only-admin.sock
log_level info

server {
    listen 127.0.0.1:8099
    server_name localhost
    root public
    index index.html

    cache_size 8m
    cache_file_max 256k
    cache_entries 128
    cache_revalidate 1
    cache_max_age 60

    health_path /healthz
    metrics_path /metrics
}
```

Paths in `root`, `log_file`, TLS material, and other asset locations resolve relative to the configuration file's directory. Global directives such as `workers`, `max_connections`, `admin_listen`, and logging are global-only and are rejected inside `server { ... }` blocks.

Static delivery is bounded in memory: `cache_size`, `cache_file_max`, and `cache_entries` cap the cached response set. Large files use `sendfile()` or HTTP/2 and HTTP/3 file-to-frame streaming instead of being buffered whole. The cache supports ETag/`If-None-Match`, `If-Modified-Since`/304, byte ranges/206, and precompressed `.br`, `.zst`, and `.gz` sidecars. With `workers > 1`, the master preloads the startup document root before forking so workers inherit cache pages copy-on-write; files added or revalidated later remain per-worker unless you tune `cache_revalidate`.

## Compression and sidecars

Built-in gzip works without modules. Dynamic Brotli and Zstandard require the optional `codec_brotli` and `codec_zstd` modules, which `dlopen` system codec libraries at runtime. Precompressed sidecars do not require those modules and are served directly; docs/BENCHMARKS.md reports a precompressed sidecar serving about 1.48x the request rate of dynamic gzip on the same 64 KiB payload because no per-request compression runs. Generate sidecars in your build pipeline if you want that tradeoff:

```sh
gzip -9 -k -c public/app.js > public/app.js.gz
brotli -q 9 -k -c public/app.js > public/app.js.br
zstd -19 -q -k -c public/app.js > public/app.js.zst
```

The server negotiates available representations; `precompressed` and `prefer_precompressed` control the behavior (both enabled by default).

## Validate, run, and supervise

Before restarting production, run the configuration check:

```sh
./arremon -t /etc/arremon/arremon.conf
./arremon /etc/arremon/arremon.conf
./arremon --admin /run/arremon/admin.sock status example.com
```

`arremon -t` validates core configuration, module blocks, and TLS material, then exits. On a real host, point `admin_listen` at a stable runtime directory writable by the service, set `log_file`, and use the provided systemd unit (`scripts/arremon.service`). It uses `Type=notify`; Arremon sends `READY=1` without linking `libsystemd`. `SIGHUP` reopens log files for external rotation.

For TLS, add `tls_listen`, `tls_cert`, and `tls_key`; the core supports both vendored mbedTLS and system OpenSSL builds. Certificate rotation can use atomically replaced files: the master checks certificate metadata and triggers a zero-downtime reload when it changes, with an optional `acme_renew_hook`. The optional ACME module provides HTTP-01 issuance and renewal; it is not needed if your certificates are deployed by another tool.

If you need privilege separation, set `user`/`group` and optionally `chroot`. Workers drop privileges after binding listeners and loading startup TLS material; the master stays outside the jail for supervision. Remember that document roots and any paths workers need at reload time must be reachable inside the chroot.

## Try the examples

The repository includes two runnable static demonstrations:

- [`examples/core-only/`](../../examples/core-only/README.md) runs the configuration above on `:8099`, with cache, ETag, health, metrics, and graceful admin stop.
- [`examples/static-gallery/`](../../examples/static-gallery/README.md) serves seven zero-dependency demo pages on `:8085` with no backend process.

Both start scripts free only their own port and use `ARREMON_BIN` when set.

## Where this is enough—and where it is not

A core-only static server is a good fit for documentation, downloads, release mirrors, and an SPA shell behind a CDN. It is not an application server: there is no PHP, Python, or Node runtime, and dynamic behavior needs a reverse proxy or FastCGI route. Auth, WAF, rate limiting, and session storage are optional modules, not built-in features. If you need only static files, the smaller dependency surface is the point; if you need a gateway, add modules explicitly. See [`docs/CONFIG.md`](../CONFIG.md), [`docs/OPERATIONS.md`](../OPERATIONS.md), and [`docs/BENCHMARKS.md`](../BENCHMARKS.md) for the full reference and measurement context.
