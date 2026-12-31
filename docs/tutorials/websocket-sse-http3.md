# WebSocket, SSE and HTTP/3

## Goal

Serve real-time traffic through Arremon: WebSocket upgrades, Server-Sent
Events streaming, and HTTP/3 over QUIC alongside HTTP/1.1 and HTTP/2.

## Prerequisites

- Built Arremon (`make`).
- Node.js 18+ for the WebSocket and SSE examples.
- For HTTP/3: an **OpenSSL 3.5+** build with QUIC support, verified with
  `./arremon --tls-features` showing `quic_tls=1`:

  ```sh
  make clean && make TLS_BACKEND=openssl OPENSSL_PREFIX=/path/to/openssl
  ./arremon --tls-features
  ```

- Client with HTTP/3 support (a `curl` built with HTTP/3, or a browser) and
  UDP port 443 open in the firewall for production HTTP/3.

## WebSocket

Arremon supports two WebSocket patterns:

1. **Transparent upgrade on a `proxy` route** for standard WebSocket servers
   that perform their own RFC 6455 handshake (Go `net/http`, Python
   FastAPI/Starlette, Node `ws`, Janus CryptoBOM, etc.). Arremon forwards the
   `Connection: Upgrade` / `Upgrade` headers, passes the `101 Switching
   Protocols` response back, and moves bytes in both directions with
   backpressure. Plain and `https://` upstreams and multi-upstream pools are
   supported.
2. **The `ws` route** below, which terminates the handshake in Arremon and
   tunnels raw frames to a backend that speaks the `MFWS/1` preamble.

For the first pattern, point a route at the application's own WebSocket endpoint:

```nginx
proxy /ws 127.0.0.1:8080
proxy /api 127.0.0.1:8080
```

The Janus CryptoBOM example (`examples/janus/`) exercises this with a real
dashboard: its browser WebSocket (`/api/ws`) and REST API (`/api`) share one
proxied pool of two Janus replicas behind Arremon TLS.

The `ws <prefix> <address>` route terminates the HTTP/1.1 WebSocket upgrade
and tunnels frames to a raw TCP backend. Run the chat example:

```sh
sh examples/ws-chat/start-backend.sh   # raw frame backend 127.0.0.1:4000
sh examples/ws-chat/start-frontend.sh  # Arremon :8083
```

`examples/ws-chat/arremon.conf`:

```nginx
listen 0.0.0.0:8083
workers 1
root public
index index.html
ws /ws 127.0.0.1:4000
```

Open `http://127.0.0.1:8083/` and send messages; the browser upgrades on
`/ws`. Arremon supports HTTP/1.1 WebSocket upgrades and RFC 8441 extended
CONNECT; over HTTP/3, plain WebSocket upgrade returns `501`, while RFC 9220
extended CONNECT routes are supported.

## Server-Sent Events (SSE)

SSE uses ordinary `proxy` routes. When the upstream responds with
`Content-Type: text/event-stream`, Arremon switches to streaming passthrough:
chunked framing is removed and event bytes go straight to the client with
backpressure and idle deadlines.

```sh
sh examples/sse-dashboard/start-backend.sh   # Node SSE + JSON :4001
sh examples/sse-dashboard/start-frontend.sh  # Arremon :8084
curl -sN --max-time 1 http://127.0.0.1:8084/events
```

`examples/sse-dashboard/arremon.conf`:

```nginx
listen 0.0.0.0:8084
workers 1
root public
index index.html
proxy /events 127.0.0.1:4001
proxy /api    127.0.0.1:4001
```

Normal JSON responses on `/api` keep buffered `Content-Length` handling, while
`/events` streams. Streaming responses are not buffered for full-body
inspection or compression; WAF/transform rules that need the whole body will
not apply to them.

## HTTP/3 over QUIC

HTTP/3 requires TLS material and a QUIC-capable OpenSSL build. Add both a TCP
TLS listener and a UDP QUIC listener, typically on the same port number:

```nginx
workers 2
max_connections 1024

server {
    tls_listen 0.0.0.0:443
    quic_listen 0.0.0.0:443
    server_name example.com
    root /var/www/site
    index index.html

    tls_cert /etc/arremon/cert.pem
    tls_key  /etc/arremon/key.pem
    tls_min_version 1.3
    http2 1
    tls_alpn h2,http/1.1

    quic_idle_timeout 30
    tls_early_data 0   # set 1 to allow QUIC 0-RTT
}
```

Notes:

- TCP and UDP port spaces are independent, so `tls_listen :443` and
  `quic_listen :443` can share the number.
- `quic_listen` requires `tls_cert`/`tls_key`; an explicit `tls_min_version
  1.2` is rejected because QUIC uses TLS 1.3.
- Sites with `quic_listen` advertise `Alt-Svc: h3=":<port>"` on TCP responses.
- `tls_early_data 1` requires `quic_listen`; use it deliberately for replay
  tolerance.
- QUIC/HTTP/3 is unavailable with the default mbedTLS build. External-key
  handshakes (PKCS#11) on QUIC are synchronous.

Start the server, then verify:

```sh
arremon -t /etc/arremon/arremon.conf
sudo ./arremon /etc/arremon/arremon.conf

curl -sI https://example.com/ | grep -i alt-svc
curl --http3-only -i https://example.com/
curl --http2 -i https://example.com/
```

If your `curl` lacks HTTP/3, use a browser’s network panel or an HTTP/3-capable
client and confirm the response arrives over h3; check `Alt-Svc` on the TCP
request and that UDP 443 is reachable.

## Verification summary

```sh
# WebSocket
curl -i http://127.0.0.1:8083/          # UI; open in browser to test /ws
# SSE
curl -sN --max-time 1 http://127.0.0.1:8084/events
# HTTP/3
arremon --tls-features | grep quic_tls
```

## Troubleshooting

- **WebSocket fails immediately**: ensure the backend speaks the raw frame
  protocol expected by `ws` (the example backend does) and is listening on
  `127.0.0.1:4000`; check `ws` prefix matches the client path.
- **SSE appears buffered or idle-disconnects**: confirm the upstream sends
  `text/event-stream`, and tune `backend_timeout` if events are sparse.
- **HTTP/3 never negotiates**: verify `quic_tls=1`, UDP 443 firewall/NAT
  forwarding, certificate matches the hostname, and client HTTP/3 support.
  A server without QUIC TLS still serves TCP HTTP; do not assume h3 fallback
  works without backend support.
- **Config rejected**: `quic_listen` needs both cert and key; remove any
  explicit `tls_min_version 1.2` from that site.

## Related

- [WebSocket/SSE examples](../../examples/README.md)
- [WS chat example](../../examples/ws-chat/README.md)
- [SSE dashboard example](../../examples/sse-dashboard/README.md)
- [HTTP/2 demo](../../examples/http2_demo/README.md)
- [Configuration reference](../CONFIG.md)
- [Architecture](../ARCHITECTURE.md)
