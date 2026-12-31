# Fronting Python, Go, Node and other self-serving web apps

## Goal

Put Arremon in front of an application that already speaks HTTP itself — a Go
`net/http` service, a FastAPI/Uvicorn or Django app, a Node/Express server, a
Rails/Sinatra app — without forking or rewriting the application. Arremon
terminates client TLS, serves the SPA or static assets, load-balances API
replicas, and passes WebSocket/SSE traffic through. The application stays fully
runnable standalone on its own port; Arremon is an optional front door, not a
hosting framework.

A complete, tested implementation of this pattern is the Janus CryptoBOM
example: [`examples/janus/`](../../examples/janus/README.md) fronts a Go server
+ React SPA + Rust agent with a two-replica pool, TLS, PKCS#11/HSM mode,
WebSocket pass-through and automated failover probes.

```
browser ──HTTPS──► Arremon :443
                     ├── static SPA root (sendfile, cache, ETag, gzip)
                     ├── proxy /api ──► pool of app replicas (health checks)
                     └── HTTP Upgrade / WebSocket and SSE pass-through
                                             │
                                      shared database / object store
```

## Prerequisites

- Built Arremon (`make`), or a release binary. Run `./arremon -t config.conf`
  before starting.
- The application running on a loopback port (preferably `127.0.0.1`, never
  exposed directly to the internet). Keep the app's own listener working for
  standalone development and debugging.
- A TLS certificate/key for real HTTPS, or a local self-signed certificate for
  development.

## Pattern 1: SPA + API + WebSocket (one app, one origin)

Use Arremon as the public origin. It serves the built frontend and proxies the
API path; relative fetches and WebSocket URLs in the SPA need no CORS setup.

```nginx
workers 2
max_connections 4096
health_check_interval 2
health_check_failures 1
health_check_cooldown 5
gzip 1

server {
    tls_listen 0.0.0.0:443
    server_name app.example.com
    root /srv/app/ui/dist
    index index.html
    try_files /index.html
    tls_cert /etc/arremon/tls/app.crt
    tls_key  /etc/arremon/tls/app.key
    tls_min_version 1.2
    tls_alpn http/1.1          # WebSocket pass-through uses HTTP/1.1

    # Janus-style dashboard API and its /api/ws WebSocket endpoint.
    proxy /api 127.0.0.1:8081
    proxy /api 127.0.0.1:8082
}
```

Why this works for Go/Python/Node apps:

- `proxy` forwards the full request target and headers, adds
  `X-Forwarded-For` / `X-Forwarded-Host`, and keeps upstream connections alive.
- HTTP/1.1 `Connection: Upgrade` / `Upgrade` handshakes are passed through
  end-to-end for `proxy` routes. A `101 Switching Protocols` response becomes a
  bidirectional tunnel; the connection is not returned to the keep-alive pool.
- SSE (`Content-Type: text/event-stream`) and large/chunked responses stream
  automatically; small JSON responses are buffered and framed with
  `Content-Length`.
- Static assets are served by Arremon, not the application, so the app can
  focus on API work and you can cache/compress/precompressed-serve the UI.
- The app still serves its own UI and API when run directly (for example
  `JANUS_UI_DIR` in Janus makes `janus-server` serve the same SPA by itself).

## Pattern 2: proxy the whole application

If the application already serves its own HTML, assets, API and WebSocket
endpoints on one port, proxy `/` to it and let Arremon handle public concerns:

```nginx
workers 2
server {
    tls_listen 0.0.0.0:443
    server_name app.example.com
    tls_cert /etc/arremon/tls/app.crt
    tls_key  /etc/arremon/tls/app.key
    proxy / 127.0.0.1:8080
}
```

The application remains runnable standalone (`http://127.0.0.1:8080` for
development, or behind another reverse proxy). Use `proxy / 127.0.0.1:8080`
rather than `ws` for apps that perform their own RFC 6455 handshake (Go
`gorilla/websocket`/`nhooyr`, FastAPI/Starlette, Node `ws`, Socket.IO HTTP
upgrade transports, Janus `/api/ws`). Reserve the `ws` route for raw
frame-speaking backends that expect Arremon's `MFWS/1` preamble (see
[`examples/ws-chat/`](../../examples/ws-chat/README.md)).

Framework notes:

- **Go (`net/http`, chi, Gin, Echo, Janus)**: proxy the listener address. Go
  handlers natively support HTTP upgrade; Arremon tunnels the connection.
- **Python (FastAPI/Uvicorn, Starlette, Flask/Gunicorn)**: run Uvicorn/Gunicorn
  on loopback with as many workers as appropriate for the app, and put an
  Arremon pool in front for TLS, static caching, retries/health and rate
  limiting. WebSocket endpoints work through `proxy`; ensure the app's
  WebSocket route is included in the proxied prefix.
- **Node.js (Express, Fastify, `ws`)**: Node's HTTP server handles upgrades
  itself; proxy `/` or the `/ws` prefix. Do not put a `ws` route in front of a
  `ws` server expecting a standard handshake unless it is designed for the
  `MFWS/1` preamble.
- **HTMX/server-rendered apps**: proxy `/`; enable `gzip 1` and use Arremon's
  static cache for assets. `try_files /index.html` is only for history-mode
  SPAs; for normal server-rendered sites leave it out so missing paths stay
  `404`.

## Pattern 3: TLS, ACME and HSM/PKCS#11

PEM keys are the simple default:

```nginx
server {
    tls_listen 0.0.0.0:443
    tls_cert /etc/arremon/tls/app.crt
    tls_key  /etc/arremon/tls/app.key
    tls_min_version 1.2
    proxy / 127.0.0.1:8080
}
```

For automated issuance/renewal use ACME HTTP-01
([`docs/ACME.md`](../ACME.md)). For keys that must never leave hardware or a
PKCS#11 token (SoftHSM for testing, or a network-attached HSM), build Arremon
with the OpenSSL backend and load the `pkcs11` module:

```nginx
module_dir /usr/lib/arremon/modules
module pkcs11 {
    library /usr/lib/softhsm/libsofthsm2.so
    token   app-tls
    pin_file /run/secrets/app-hsm-pin
}

server {
    tls_listen 0.0.0.0:443
    tls_cert /etc/arremon/tls/app.crt
    tls_key  pkcs11:token=app-tls;id=01
    proxy / 127.0.0.1:8080
}
```

The private key stays in the token; the certificate chain remains a PEM file.
mTLS, CRL and OCSP options are documented in [`docs/CONFIG.md`](../CONFIG.md)
and [`examples/pkcs11-hsm/`](../../examples/pkcs11-hsm/README.md). Applications
that also support server-side HSM signing (for example Janus with
`JANUS_HSM_MODE=pkcs11`) can independently keep their own signing keys in a
PKCS#11 token; see the Janus example's `--janus-hsm` setup.

## Pattern 4: high availability and failover

Repeat `proxy <prefix> <address>` to build a round-robin pool (up to five
targets per prefix):

```nginx
health_check_interval 2
health_check_failures 1
health_check_cooldown 5
server {
    listen 127.0.0.1:8080
    proxy /api 127.0.0.1:8081
    proxy /api 127.0.0.1:8082
}
```

Things to get right for real HA:

- **Shared state stays shared.** Replicas need the same PostgreSQL/session
  store and the same session/signing keys. Short-lived single-use WebSocket
  tickets belong in shared storage too; Janus stores them in PostgreSQL so a
  ticket issued by one replica can be redeemed on another behind Arremon.
- **Active health checks.** Arremon probes backends and skips unhealthy ones.
  There is a small window between a backend dying and the probe marking it
  down; tune `health_check_interval` / `health_check_failures` or use a
  platform L4 L7 LB for zero-gap requirements. Long-lived upgraded WebSocket
  tunnels stay pinned to the replica they connected to.
- **Per-client IP rate limits.** Behind a reverse proxy, all requests share the
  proxy's source IP. Disable/raise per-IP limits on the app (for example
  Janus's `JANUS_API_RATE_LIMIT_PER_MIN`) and apply client-aware limits at
  Arremon/WAF or preserve client addresses with your topology.
- **Config and certificate reloads.** `arremon reload` stages configuration and
  certificate changes without dropping established tunnels; test with your
  deployment tooling.

## Performance checklist

- Serve the frontend from Arremon's static root with `cache_size`/`cache_entries`
  sized for your bundle and `cache_max_age`/`expires` for hashed assets.
- Keep `gzip 1` (default) and, for large assets, ship precompressed `.br`/`.zst`
  sidecars when codec modules are available.
- Run multiple Arremon `workers` to use available cores; tune pool connections
  in the application to match.
- Prefer keep-alive proxy connections (default) and avoid proxy-caching
  authenticated endpoints. Do not enable proxy caching on `/api` unless your
  app's responses are explicitly cacheable and keyed safely.
- Measure with real load on your hardware (`wrk`, `h2load`, or the lightweight
  `examples/janus/scripts/bench.py`); TLS termination at Arremon versus
  cleartext loopback to the app naturally trades CPU for edge security.

## Operations

- Give Arremon its own liveness/readiness endpoints via `health_path` and
  `metrics_path`; keep `/api/health` as the application's own health check if
  it exposes one.
- Use `admin_listen` (mode-0600 Unix socket under `/tmp` if your workspace
  filesystem rejects `AF_UNIX`, as WSL `/mnt/*` can) for `status`, `stats`,
  `reload`, `cache flush` and `quit`.
- Add optional modules where needed: WAF (in-tree, ModSecurity, Coraza), rate
  limits, OIDC/basic auth, disk cache, Brotli/Zstd codecs, PKCS#11. See
  [`docs/MODULES.md`](../MODULES.md).
- Put backend listeners on loopback or a private network and firewall them;
  expose only Arremon (and any explicitly separate gRPC/agent port).

## Worked example

[`examples/janus/README.md`](../../examples/janus/README.md) sets up the whole
stack locally:

```sh
sh examples/janus/scripts/setup.sh --pem
sh examples/janus/scripts/start.sh
python3 examples/janus/scripts/probe.py
python3 examples/janus/scripts/bench.py
sh examples/janus/scripts/stop-all.sh
```

It includes a two-replica Janus pool sharing PostgreSQL and WebSocket tickets,
Arremon TLS (PEM or SoftHSM PKCS#11), SPA fallback, real WebSocket upgrade
testing, failover probing, and Windows agent instructions.
