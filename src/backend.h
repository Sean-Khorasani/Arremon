#ifndef MF_BACKEND_H
#define MF_BACKEND_H

#include "client.h"
#include "common.h"
#include "http.h"
#include "util.h"
#include "ws.h"

/* Events passed to backend_event(). */
#define BEV_READ 1
#define BEV_WRITE 2
#define BEV_TIMEOUT 3
#define BEV_FLUSH 4 /* client socket became writable; drain pending bytes */
#define BEV_RECONNECT 5 /* backend replaced its socket fd; reset epoll interest */

/* Every backend struct starts with this vtable pointer; the generic
 * accessors below dispatch through it. backend_dispatch.c implements the
 * per-type constructors and the generic backend_create(). */
typedef struct Backend Backend;

typedef struct BackendOps {
    int (*want)(const Backend *);
    int (*event)(Backend *, int);
    const Buffer *(*response)(const Backend *);
    int (*status)(const Backend *);
    int (*fd)(const Backend *);
    void (*destroy)(Backend *);
    /* Streaming backends (e.g. an SSE proxy hop) write the response body
     * to the client through the MfClient sink as it arrives. The server then
     * manages client-write backpressure through these three hooks. */
    int (*streams)(const Backend *);      /* 1 = body goes direct to client */
    int (*client_blocked)(const Backend *); /* 1 = bytes pending for client */
    int (*finished)(const Backend *);    /* 1 = response fully delivered */
    /* Raw HTTP/1-style response trailer lines ("name: value\r\n"...) from
     * the upstream, or NULL/empty when the protocol/response has none. */
    const Buffer *(*resp_trailers)(const Backend *);
    /* Streaming request uploads: feed body bytes into the backend's send
     * queue (returns bytes accepted, 0 = full/backpressure, -1 = error) and
     * signal end-of-body. Implemented by proxy and FastCGI. */
    ssize_t (*upload_feed)(Backend *, const char *data, size_t len);
    int (*upload_finish)(Backend *);
    /* Decoded request-body streaming (HTTP/2 and HTTP/3): data holds body
     * octets after framing removal. Backends add their own upstream framing
     * (chunked HTTP/1.1 when request->chunked, FastCGI STDIN records) and
     * upload_finish_decoded completes the body and forwards optional raw
     * HTTP/1-style trailer lines. */
    ssize_t (*upload_feed_decoded)(Backend *, const char *data, size_t len);
    int (*upload_finish_decoded)(Backend *, const char *trailers,
                                 size_t trailers_len);
    /* HTTP Upgrade (e.g. WebSocket) pass-through: upgrade_ready returns 1 once
     * the upstream 101 response head has been parsed and the backend is waiting
     * to be adopted as a raw tunnel. take_upgrade consumes the backend and
     * returns a WsTunnel taking ownership of the upstream fd/TLS connection, or
     * NULL if adoption failed (the backend is still consumed/freed). */
    int (*upgrade_ready)(const Backend *);
    WsTunnel *(*take_upgrade)(Backend *);
} BackendOps;

struct Backend { const BackendOps *ops; };

static inline int backend_want(const Backend *b) { return b->ops->want(b); }
static inline int backend_event(Backend *b, int event) { return b->ops->event(b, event); }
static inline const Buffer *backend_response(const Backend *b) { return b->ops->response(b); }
static inline int backend_status(const Backend *b) { return b->ops->status(b); }
static inline int backend_fd(const Backend *b) { return b->ops->fd(b); }
static inline void backend_destroy(Backend *b) { b->ops->destroy(b); }
static inline int backend_streams(const Backend *b) { return b->ops->streams(b); }
static inline int backend_client_blocked(const Backend *b) { return b->ops->client_blocked(b); }
static inline int backend_finished(const Backend *b) { return b->ops->finished(b); }
static inline const Buffer *backend_resp_trailers(const Backend *b) {
    return (b && b->ops->resp_trailers) ? b->ops->resp_trailers(b) : NULL;
}
static inline ssize_t backend_upload_feed(Backend *b, const char *data,
                                          size_t len) {
    return (b && b->ops->upload_feed) ? b->ops->upload_feed(b, data, len) : -1;
}
static inline int backend_upload_finish(Backend *b) {
    return (b && b->ops->upload_finish) ? b->ops->upload_finish(b) : 0;
}
static inline ssize_t backend_upload_feed_decoded(Backend *b,
                                                  const char *data,
                                                  size_t len) {
    if (b && b->ops->upload_feed_decoded)
        return b->ops->upload_feed_decoded(b, data, len);
    return (b && b->ops->upload_feed) ? b->ops->upload_feed(b, data, len) : -1;
}
static inline int backend_upload_finish_decoded(Backend *b,
                                                const char *trailers,
                                                size_t trailers_len) {
    if (b && b->ops->upload_finish_decoded)
        return b->ops->upload_finish_decoded(b, trailers, trailers_len);
    return (b && b->ops->upload_finish) ? b->ops->upload_finish(b) : 0;
}
static inline int backend_upgrade_ready(const Backend *b) {
    return (b && b->ops->upgrade_ready) ? b->ops->upgrade_ready(b) : 0;
}
static inline WsTunnel *backend_take_upgrade(Backend *b) {
    return (b && b->ops->take_upgrade) ? b->ops->take_upgrade(b) : NULL;
}

/* Creates a nonblocking connection to the route's backend and starts the
 * request pump. The server drives the backend with backend_event() and uses
 * backend_want() to decide which epoll events to watch. raw_headers points
 * at the client's complete header block (through the blank line);
 * decoded_path is the percent-decoded, traversal-checked request path.
 * client is the server-owned client sink/source: streaming backends write
 * response bodies through it as bytes arrive (the server keeps it
 * writable-managed and encrypts TLS connections). */
Backend *backend_create(RouteType type, const Route *route,
                        const HttpRequest *request, const char *raw_headers,
                        const char *client_addr, const char *server_addr,
                        uint16_t server_port,
                        const char *decoded_path,
                        const MfClient *client);

#endif
