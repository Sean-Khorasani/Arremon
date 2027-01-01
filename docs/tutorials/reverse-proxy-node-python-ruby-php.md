# Reverse Proxy for Node, Python, Ruby and PHP

## Goal

Put Arremon in front of four common application stacks, serving static assets
itself and forwarding API or dynamic routes to the local backend:

- Node.js (`webui`) on `127.0.0.1:3999`
- Python FastAPI/Uvicorn (`fastapi-inventory`) on `127.0.0.1:4002`
- Ruby Sinatra/WEBrick (`sinatra-linkloom`) on `127.0.0.1:4003`
- PHP-FPM/FastCGI (`php-guestbook`) on `127.0.0.1:9001`

## Prerequisites

- Built Arremon binary (`make`).
- Node.js 18+ for `webui`; Python 3 with `venv` for `fastapi-inventory`;
  Ruby 3.2 for `sinatra-linkloom`; `php-fpm8.3` (or set `PHP_FPM`) for
  `php-guestbook`.
- Each example installs its own dependencies on first run (virtualenv,
  Ruby gems under `/tmp/arremon/gems`, or php-fpm using the repo pool config).

## Route model

`proxy <prefix> <address>` forwards requests whose decoded path starts with
`<prefix>`; the longest matching prefix wins and the path is forwarded with
the prefix intact. `fastcgi <prefix> <address> <script>` forwards to a
FastCGI responder and resolves relative script paths against the config file’s
directory.

Backend addresses may be `host:port`, `[ipv6]:port`, `unix:/path` or DNS
hostnames. Prefix an upstream with `https://` for TLS verification (controlled
by `proxy_tls_verify`/`proxy_tls_ca`) or `h2c://` for cleartext HTTP/2.

## Node.js — `examples/webui/`

Backend listens on `:3999`; Arremon serves the built frontend on `:8080` and
proxies `/api` with a longer timeout for streaming chat responses.

```sh
sh examples/webui/start-backend.sh   # Node API :3999
sh examples/webui/start-frontend.sh  # Arremon :8080
curl -i http://127.0.0.1:8080/
curl -s http://127.0.0.1:3999/api/health
```

`examples/webui/arremon.conf`:

```nginx
listen 0.0.0.0:8080
workers 1
root frontend/dist
index index.html
backend_timeout 60
proxy /api 127.0.0.1:3999
```

## Python — `examples/fastapi-inventory/`

```sh
sh examples/fastapi-inventory/start-backend.sh   # FastAPI/Uvicorn :4002
sh examples/fastapi-inventory/start-frontend.sh  # Arremon :8086
curl -i http://127.0.0.1:8086/
curl -s http://127.0.0.1:8086/api/health
```

`examples/fastapi-inventory/arremon.conf`:

```nginx
listen 0.0.0.0:8086
workers 1
root public
index index.html
proxy /api 127.0.0.1:4002
```

## Ruby — `examples/sinatra-linkloom/`

```sh
sh examples/sinatra-linkloom/start-backend.sh   # Sinatra/WEBrick :4003
sh examples/sinatra-linkloom/start-frontend.sh  # Arremon :8087
curl -i http://127.0.0.1:8087/
curl -s http://127.0.0.1:8087/api/health
```

`examples/sinatra-linkloom/arremon.conf`:

```nginx
listen 0.0.0.0:8087
workers 1
root public
index index.html
proxy /api 127.0.0.1:4003
proxy /r/  127.0.0.1:4003
```

Repeat `proxy` with the same prefix to add more upstreams to a pool (up to 16),
with active health checks and `lb_policy` (for example `least_conn` from the
optional `lb_policy` module).

## PHP — `examples/php-guestbook/`

PHP uses FastCGI, not HTTP proxying:

```sh
sh examples/php-guestbook/start-backend.sh   # php-fpm :9001
sh examples/php-guestbook/start-frontend.sh  # Arremon :8081
curl -i http://127.0.0.1:8081/guestbook/
```

`examples/php-guestbook/arremon.conf`:

```nginx
listen 0.0.0.0:8081
workers 1
root public
index index.html
max_body 8m
fastcgi /guestbook 127.0.0.1:9001 public/index.php
```

The `<script>` argument is relative to the config file directory; Arremon
collapses `.`/`..` path components before passing `SCRIPT_FILENAME` to
php-fpm. Increase `max_body` if your application accepts large uploads.

## Verification checklist

1. `arremon -t examples/<name>/arremon.conf` succeeds.
2. `curl -i http://127.0.0.1:<front-port>/` returns the static page.
3. The proxied path returns JSON, a redirect, or rendered HTML as appropriate.
4. Backend logs show requests arriving only from the local Arremon connection.
5. Stop with the example scripts or `fuser -k <ports>/tcp`, e.g.
   `fuser -k 8086/tcp 4002/tcp`.

## Troubleshooting

- **5xx/connection errors from a proxied path**: confirm the backend listens on
  `127.0.0.1` at the configured port (`ss -ltnp`), and that the prefix matches
  the backend’s actual routes (the Python/Ruby examples serve `/api/...`).
- **PHP “File not found” / “Primary script unknown”**: check the `fastcgi`
  script path is relative to the config directory and readable by the php-fpm
  worker user; check the pool’s `listen` matches `127.0.0.1:9001`.
- **Long requests or streaming responses fail**: raise `backend_timeout`
  (and `send_timeout` if needed); SSE/`text/event-stream` responses are
  streamed through, not buffered.
- **Uploads rejected**: raise `max_body`; default is `1m`.
- **Do not expose backend ports publicly**: bind backends to `127.0.0.1` and
  firewall them; only Arremon should be public.

## Related

- [WebSocket, SSE and HTTP/3](websocket-sse-http3.md)
- [Configuration reference](../CONFIG.md)
- [Reverse proxy pool + disk cache example](../../examples/proxy-pool-cache/README.md)
- Example configs: [`webui`](../../examples/webui/README.md),
  [`fastapi-inventory`](../../examples/fastapi-inventory/README.md),
  [`sinatra-linkloom`](../../examples/sinatra-linkloom/README.md),
  [`php-guestbook`](../../examples/php-guestbook/README.md),
  [`cgi-retro`](../../examples/cgi-retro/README.md)
