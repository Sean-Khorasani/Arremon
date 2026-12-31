#ifndef MF_WS_H
#define MF_WS_H

#include "client.h"
#include "common.h"
#include "http.h"
#include "util.h"

/* Raw WebSocket tunnel (RFC 6455 upgrade terminated by the server).
 *
 * We validate the client's handshake, compute Sec-WebSocket-Accept with
 * SHA-1 + base64, open the route's backend, send it a one-line preamble
 * ("MFWS/1 <target> <client>\\n"), answer the client 101, then move bytes
 * in both directions opaquely with backpressure. Frame codecs live in the
 * backend application (zero-dependency Node app), so any language can host
 * a WebSocket app behind this route. */

#define WS_EV_READ 1
#define WS_EV_WRITE 2
#define WS_EV_ERROR 4

typedef struct WsTunnel WsTunnel;

/* Optional upstream TLS transport for adopted Upgrade tunnels. Kept as
 * callbacks so ws.c has no link-time dependency on a TLS backend (fuzz/unit
 * targets that link ws.c without TLS still build). */
typedef struct {
    void *ctx;
    ssize_t (*write)(void *ctx, const void *data, size_t len);
    ssize_t (*read)(void *ctx, void *buf, size_t len);
    int (*want_read)(const void *ctx);
    int (*want_write)(const void *ctx);
    void (*destroy)(void *ctx);
} WsTlsOps;

/* Returns NULL and sets *status on handshake/connect failure. client is
 * the server-owned plaintext sink/source (it encrypts TLS connections). */
WsTunnel *ws_create(const Route *route, const HttpRequest *request,
                    const char *raw_headers, const char *client_addr,
                    const MfClient *client, int *status);
/* Extended CONNECT over HTTP/2 (RFC 8441): no HTTP/1 Upgrade or
 * Sec-WebSocket-Key/Accept handshake — :protocol pseudo-header carries
 * protocol selection. Caller sends HTTP/2 :status 200 HEADERS once ws_ready.
 * Uses Slice target for MFWS/1 preamble and MfClient callbacks for client I/O. */
WsTunnel *ws_create_h2(const Route *route, Slice target,
                       const char *client_addr, const MfClient *client,
                       int *status);
/* Adopt an upstream connection that already completed an HTTP Upgrade (101)
 * handshake (used by proxy routes for WebSocket pass-through). Takes ownership
 * of fd and optional upstream TLS client on success; on failure ownership stays
 * with the caller. head is the raw 101 response to flush to the client and
 * pending is any bytes the upstream sent after the 101 headers. */
WsTunnel *ws_adopt_upgrade(int fd, const WsTlsOps *tls_ops, void *tls_ctx,
                           const MfClient *client, const char *head,
                           size_t head_len, const char *pending,
                           size_t pending_len);
int ws_fd(const WsTunnel *ws);
int ws_want_backend(const WsTunnel *ws);  /* WS_EV_READ | WS_EV_WRITE */
int ws_event(WsTunnel *ws, int events);    /* 1 = done, 0 = continue */
int ws_client_read(WsTunnel *ws);          /* -1 = close connection */
int ws_client_writable(WsTunnel *ws);      /* -1 = close connection */
int ws_client_feed(WsTunnel *ws, const char *data, size_t len);
int ws_wants_client_read(const WsTunnel *ws);
int ws_wants_client_write(const WsTunnel *ws);
int ws_ready(const WsTunnel *ws);          /* 101 fully flushed */
int ws_head_started(const WsTunnel *ws);   /* 101 partially written; too late for 502 */
void ws_destroy(WsTunnel *ws);

/* Optional STREAM phase WebSocket frame filter. direction is
 * 0=client->backend, 1=backend->client; opcode/fin are RFC 6455 values.
 * Return 0 to forward, 1 to drop the frame, -1 to abort the tunnel.
 * payload may be rewritten in place or replaced (length may change); the
 * tunnel re-encodes the frame header and preserves masking. */
typedef int (*WsFrameFilterFn)(void *ctx, int direction, int opcode, int fin,
                               Buffer *payload);
void ws_set_frame_filter(WsTunnel *ws, WsFrameFilterFn fn, void *ctx);

#endif
