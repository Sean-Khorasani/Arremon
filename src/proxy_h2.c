/* HTTP/2 upstream proxy backend (h2c prior knowledge).
 *
 * Speaks the client side of HTTP/2 to a single upstream (stream 1) for proxy
 * routes declared as `proxy /prefix h2c://host:port`. Request headers are
 * HPACK-encoded and the body sent in flow-controlled DATA frames (supports
 * incremental upload streaming from HTTP/2/HTTP/3 clients and request
 * trailers); response HEADERS/DATA (and trailers) are decoded.
 *
 * gRPC and Server-Sent Events responses (content-type application/grpc* or
 * text/event-stream) are streamed incrementally to the client through the
 * backend sink with backpressure and HTTP/2 trailers; ordinary responses are
 * buffered and returned as an HTTP/1.1-style response buffer. */
#include "proxy_h2.h"
#include "proxy_h2.h"
#include "hpack.h"
#include "http.h"
#include "http2.h"
#include "logging.h"
#include "resolver.h"
#include "tls_api.h"

/* Global runtime configuration (upstream TLS verification / mTLS material). */
extern Config cfg;

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#ifndef _WIN32
#include <sys/un.h>
#endif

static const char H2U_PREFACE[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

typedef struct H2Upstream {
    const BackendOps *ops;
    int fd;
    const MfClient *client;
    Address address;
    Hpack enc;             /* request HPACK encoder */
    Hpack dec;             /* response HPACK decoder */
    Buffer send;           /* outbound wire bytes */
    Buffer recv;           /* inbound wire bytes */
    size_t recv_off;
    Buffer hdr_block;      /* response header block being assembled */
    uint32_t hdr_stream;
    int hdr_wait;          /* 1 = accumulating CONTINUATION frames */
    Buffer head;           /* HTTP/1.1 response head (without final CRLF) */
    Buffer body;
    Buffer trailers;
    Buffer response;       /* head + body once complete */
    Buffer upload;         /* request DATA bytes queued for the upstream */
    size_t upload_off;
    int req_end;           /* request body complete (END_STREAM or trailers pending) */
    int req_end_sent;      /* END_STREAM emitted on the request stream */
    Buffer req_trailers;   /* HTTP/1-style request trailer lines */
    int resp_headers_done;
    int end_received;
    int settings_received;
    int streaming;         /* 1 = response head/body streamed via client sink */
    Buffer out;            /* streaming bytes pending for the client sink */
    size_t out_off;
    /* Upstream TLS (h2s:// routes, ALPN h2, optional mTLS client cert). */
    int tls;
    int tls_ready;
    int tls_verify;
    char tls_host[MF_NAME_LEN];
    char tls_ca[MF_PATH_LEN];
    char tls_cert[MF_PATH_LEN];
    char tls_key[MF_PATH_LEN];
    MfTlsClient *tc;
    int connected;
    int failed;
    int done;
    int status;
    int64_t conn_window;
    int64_t stream_window;
    int64_t initial_window;
    uint32_t peer_max_frame;
} H2Upstream;

static int h2u_connect(const Address *address) {
    Address resolved;
    const Address *a = address;
    int fd, one = 1;
    struct sockaddr_storage addr;
    socklen_t addrlen;
    if (!address) return -1;
    if (address->is_hostname) {
        if (resolver_lookup(address, &resolved) != 0) return -1;
        a = &resolved;
    }
    memset(&addr, 0, sizeof(addr));
#ifndef _WIN32
    if (a->is_unix) {
        struct sockaddr_un un;
        memset(&un, 0, sizeof(un));
        un.sun_family = AF_UNIX;
        {
            size_t pl = strlen(a->path);
            if (pl >= sizeof(un.sun_path)) pl = sizeof(un.sun_path) - 1;
            memcpy(un.sun_path, a->path, pl);
            un.sun_path[pl] = 0;
        }
        fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        if (connect(fd, (struct sockaddr *)&un, sizeof(un)) &&
            errno != EINPROGRESS && errno != EAGAIN) {
            close(fd);
            return -1;
        }
        return fd;
    }
#endif
    if (a->ipv6) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&addr;
        a6->sin6_family = AF_INET6;
        memcpy(a6->sin6_addr.s6_addr, a->v6, 16);
        a6->sin6_port = htons(a->port);
        addrlen = sizeof(*a6);
        fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    } else {
        struct sockaddr_in *a4 = (struct sockaddr_in *)&addr;
        a4->sin_family = AF_INET;
        memcpy(&a4->sin_addr, a->v4, 4);
        a4->sin_port = htons(a->port);
        addrlen = sizeof(*a4);
        fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    }
    if (fd < 0) return -1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (connect(fd, (struct sockaddr *)&addr, addrlen) && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    return fd;
}

static void h2u_destroy(Backend *b) {
    H2Upstream *u = (H2Upstream *)b;
    if (!u) return;
    if (u->tc) mf_tls_client_free(u->tc);
    if (u->fd >= 0) close(u->fd);
    hpack_destroy(&u->enc);
    hpack_destroy(&u->dec);
    buffer_free(&u->send);
    buffer_free(&u->recv);
    buffer_free(&u->hdr_block);
    buffer_free(&u->head);
    buffer_free(&u->body);
    buffer_free(&u->trailers);
    buffer_free(&u->response);
    buffer_free(&u->upload);
    buffer_free(&u->req_trailers);
    buffer_free(&u->out);
    free(u);
}

/* Drive the upstream TLS handshake (ALPN must negotiate h2). Returns
 * 0 = ready/continue, 1 = waiting for socket readiness, -1 = error. */
static int h2u_tls_advance(H2Upstream *u) {
    int hr;
    if (!u->tls || u->tls_ready) return 0;
    if (!u->tc) {
        char terr[160] = "";
        u->tc = mf_tls_client_new(u->fd,
                                  u->tls_host[0] ? u->tls_host : NULL,
                                  u->tls_verify,
                                  u->tls_ca[0] ? u->tls_ca : NULL,
                                  terr, sizeof(terr));
        if (!u->tc) {
            mf_log(MF_LOG_WARN, "h2 upstream TLS init failed: %s", terr);
            return -1;
        }
        if (u->tls_cert[0] && u->tls_key[0] &&
            mf_tls_client_set_client_cert(u->tc, u->tls_cert, u->tls_key,
                                          terr, sizeof(terr)) != 0) {
            mf_log(MF_LOG_WARN, "h2 upstream TLS client cert failed: %s",
                   terr);
            mf_tls_client_free(u->tc);
            u->tc = NULL;
            return -1;
        }
        if (mf_tls_client_set_alpn(u->tc, "h2") != 0) {
            mf_log(MF_LOG_WARN, "h2 upstream TLS ALPN init failed");
            mf_tls_client_free(u->tc);
            u->tc = NULL;
            return -1;
        }
    }
    hr = mf_tls_client_handshake(u->tc);
    if (hr > 0) return 1;
    if (hr < 0) {
        mf_log(MF_LOG_WARN, "h2 upstream TLS handshake failed for %s",
               u->tls_host[0] ? u->tls_host : "(no sni)");
        return -1;
    }
    {
        const char *alpn = mf_tls_client_alpn(u->tc);
        if (!alpn || strcmp(alpn, "h2") != 0) {
            mf_log(MF_LOG_WARN, "h2 upstream TLS ALPN mismatch: %s",
                   alpn ? alpn : "(none)");
            return -1;
        }
    }
    u->tls_ready = 1;
    return 0;
}

static ssize_t h2u_write_upstream(H2Upstream *u, const char *data,
                                  size_t len) {
    if (u->tls) return mf_tls_client_write(u->tc, data, len);
    return write(u->fd, data, len);
}

static ssize_t h2u_read_upstream(H2Upstream *u, void *buf, size_t cap) {
    if (u->tls) return mf_tls_client_read(u->tc, buf, cap);
    return read(u->fd, buf, cap);
}

static int h2u_out_blocked(const H2Upstream *u) {
    return u->streaming && u->out_off < u->out.len;
}

static int h2u_want(const Backend *b) {
    const H2Upstream *u = (const H2Upstream *)b;
    if (u->done || u->failed) return 0;
    if (u->tls && !u->tls_ready) {
        if (u->connected && u->tc) {
            int w = 0;
            if (mf_tls_client_want_read(u->tc)) w |= BEV_READ;
            if (mf_tls_client_want_write(u->tc)) w |= BEV_WRITE;
            if (w) return w;
        }
        return BEV_WRITE;
    }
    if (u->send.len || !u->connected) return BEV_WRITE;
    if (h2u_out_blocked(u)) return 0; /* client backpressure: stop reading */
    return BEV_READ;
}

static const Buffer *h2u_response(const Backend *b) {
    const H2Upstream *u = (const H2Upstream *)b;
    return (!u->streaming && u->done && !u->failed) ? &u->response : NULL;
}

static int h2u_status(const Backend *b) {
    const H2Upstream *u = (const H2Upstream *)b;
    if (u->streaming) return 0;
    return (u->failed || !u->done) ? (u->status ? u->status : 502) : 0;
}

static int h2u_fd(const Backend *b) { return ((const H2Upstream *)b)->fd; }
static int h2u_streams(const Backend *b) {
    return ((const H2Upstream *)b)->streaming;
}
static int h2u_client_blocked(const Backend *b) {
    return h2u_out_blocked((const H2Upstream *)b);
}
static int h2u_finished(const Backend *b) { return ((const H2Upstream *)b)->done; }
static const Buffer *h2u_trailers(const Backend *b) {
    const H2Upstream *u = (const H2Upstream *)b;
    return u->trailers.len ? &u->trailers : NULL;
}

static int h2u_event(Backend *b, int event);
static ssize_t h2u_upload_feed(Backend *b, const char *data, size_t len);
static int h2u_upload_finish(Backend *b, const char *trailers,
                             size_t trailers_len);

static const BackendOps h2u_ops = {
    h2u_want, h2u_event, h2u_response, h2u_status, h2u_fd, h2u_destroy,
    h2u_streams, h2u_client_blocked, h2u_finished, h2u_trailers, NULL, NULL,
    h2u_upload_feed, h2u_upload_finish, NULL, NULL
};

static const char *h2u_reason(int status) {
    switch (status) {
    case 200: return "OK";
    case 204: return "No Content";
    case 400: return "Bad Request";
    case 404: return "Not Found";
    case 500: return "Internal Server Error";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    default: return "Status";
    }
}

#define H2U_UPLOAD_HIGH_WATER (256u * 1024u)

static int h2u_append_out(H2Upstream *u, const char *data, size_t len) {
    if (!len) return 0;
    if (buffer_append(&u->out, data, len)) {
        u->failed = 1;
        return -1;
    }
    return 0;
}

/* Apply the optional STREAM-phase body filter to response body bytes before
 * queueing them for the client sink (head bytes bypass it). */
static int h2u_append_body(H2Upstream *u, const char *data, size_t len) {
    if (!len) return 0;
    if (u->client && u->client->stream_body) {
        unsigned char stack[4096];
        unsigned char *buf = len <= sizeof(stack) ? stack : malloc(len);
        if (!buf) {
            u->failed = 1;
            return -1;
        }
        memcpy(buf, data, len);
        if (u->client->stream_body(u->client->ctx, buf, len)) {
            if (buf != stack) free(buf);
            u->failed = 1;
            return -1;
        }
        if (buffer_append(&u->out, (const char *)buf, len)) {
            if (buf != stack) free(buf);
            u->failed = 1;
            return -1;
        }
        if (buf != stack) free(buf);
        return 0;
    }
    return h2u_append_out(u, data, len);
}

/* Drain streaming response bytes into the client sink. On backpressure the
 * remaining bytes stay queued in u->out and BEV_FLUSH retries after the
 * client socket becomes writable again. */
static int h2u_flush_out(H2Upstream *u) {
    if (!u->streaming) return 0;
    while (u->out_off < u->out.len) {
        ssize_t w;
        if (!u->client || !u->client->write) {
            u->failed = 1;
            return -1;
        }
        w = u->client->write(u->client->ctx, u->out.data + u->out_off,
                             u->out.len - u->out_off);
        if (w > 0) {
            u->out_off += (size_t)w;
            continue;
        }
        if (w == 0) break; /* backpressure */
        u->failed = 1;
        return -1;
    }
    if (u->out_off >= u->out.len) {
        u->out.len = 0;
        u->out_off = 0;
        if (u->out.data) u->out.data[0] = 0;
    } else if (u->out_off > 65536) {
        size_t rem = u->out.len - u->out_off;
        memmove(u->out.data, u->out.data + u->out_off, rem);
        u->out.len = rem;
        u->out_off = 0;
        if (u->out.data) u->out.data[rem] = 0;
    }
    if (u->streaming && u->end_received && !h2u_out_blocked(u)) u->done = 1;
    return 0;
}

/* Send request trailer lines as a trailing HEADERS frame with END_STREAM. */
static int h2u_send_trailers(H2Upstream *u) {
    HpackField tf[32];
    char names[32][72];
    size_t n = 0, off = 0;
    const char *data = u->req_trailers.data ? u->req_trailers.data : "";
    size_t len = u->req_trailers.len;
    while (off < len && n < 32) {
        const char *line = data + off;
        const char *nl = memchr(line, '\n', len - off);
        size_t ll = nl ? (size_t)(nl - line) : len - off;
        size_t nlen, vlen, k;
        const char *colon, *val;
        off += ll + (nl ? 1 : 0);
        if (ll && line[ll - 1] == '\r') ll--;
        if (!ll) break;
        colon = memchr(line, ':', ll);
        if (!colon || colon == line) continue;
        nlen = (size_t)(colon - line);
        val = colon + 1;
        vlen = ll - nlen - 1;
        while (nlen && (line[nlen - 1] == ' ' || line[nlen - 1] == '\t'))
            nlen--;
        while (nlen && (*line == ' ' || *line == '\t')) {
            line++;
            nlen--;
        }
        while (vlen && (*val == ' ' || *val == '\t')) {
            val++;
            vlen--;
        }
        while (vlen && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t')) vlen--;
        if (!nlen || nlen >= sizeof(names[0])) continue;
        for (k = 0; k < nlen; k++) {
            unsigned char c = (unsigned char)line[k];
            if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + 32);
            names[n][k] = (char)c;
        }
        names[n][nlen] = 0;
        tf[n] = (HpackField){ names[n], nlen, val, vlen, 0 };
        n++;
    }
    if (!n) return -1;
    if (http2_pack_headers(&u->enc, &u->send, 1, 1, tf, n,
                           u->peer_max_frame, 0))
        return -1;
    u->req_end_sent = 1;
    return 0;
}

/* Send request DATA frames as flow-control windows and the peer's max frame
 * size allow; queue trailing HEADERS or the final END_STREAM when the body is
 * exhausted. */
static void h2u_pump_request(H2Upstream *u) {
    if (u->req_end_sent || u->failed) return;
    while (u->upload_off < u->upload.len) {
        size_t chunk = u->upload.len - u->upload_off;
        if (chunk > u->peer_max_frame) chunk = u->peer_max_frame;
        if ((int64_t)chunk > u->conn_window) chunk = (size_t)u->conn_window;
        if ((int64_t)chunk > u->stream_window) chunk = (size_t)u->stream_window;
        if (chunk == 0) return; /* wait for WINDOW_UPDATE */
        if (http2_pack_frame(&u->send, H2_FRAME_DATA, 0, 1,
                             u->upload.data + u->upload_off, chunk)) {
            u->failed = 1;
            return;
        }
        u->upload_off += chunk;
        u->conn_window -= (int64_t)chunk;
        u->stream_window -= (int64_t)chunk;
    }
    if (u->upload_off >= u->upload.len) {
        u->upload.len = 0;
        u->upload_off = 0;
        if (u->upload.data) u->upload.data[0] = 0;
    }
    if (!u->req_end) return;
    if (u->req_trailers.len && h2u_send_trailers(u) == 0) return;
    if (http2_pack_frame(&u->send, H2_FRAME_DATA, H2_FLAG_END_STREAM, 1,
                         NULL, 0))
        u->failed = 1;
    else
        u->req_end_sent = 1;
}

/* Incremental request body streaming from HTTP/2/HTTP/3 clients (decoded
 * body octets become DATA frames). Backpressure at H2U_UPLOAD_HIGH_WATER. */
static ssize_t h2u_upload_feed(Backend *b, const char *data, size_t len) {
    H2Upstream *u = (H2Upstream *)b;
    size_t queued, room;
    if (!u || u->failed || u->done || u->req_end || u->req_end_sent) return -1;
    queued = u->upload.len - u->upload_off;
    if (queued >= H2U_UPLOAD_HIGH_WATER) return 0;
    room = H2U_UPLOAD_HIGH_WATER - queued;
    if (len > room) len = room;
    if (len && buffer_append(&u->upload, data, len)) {
        u->failed = 1;
        return -1;
    }
    h2u_pump_request(u);
    if (u->failed) return -1;
    return (ssize_t)len;
}

static int h2u_upload_finish(Backend *b, const char *trailers,
                             size_t trailers_len) {
    H2Upstream *u = (H2Upstream *)b;
    if (!u || u->failed || u->done) return -1;
    if (u->req_end) return 0;
    if (trailers && trailers_len &&
        buffer_append(&u->req_trailers, trailers, trailers_len)) {
        u->failed = 1;
        return -1;
    }
    u->req_end = 1;
    h2u_pump_request(u);
    return u->failed ? -1 : 0;
}

static void h2u_finish_response(H2Upstream *u) {
    if (u->failed || u->done) return;
    if (!u->resp_headers_done) {
        /* Stream ended without response headers. */
        u->status = 502;
        u->done = 1;
        return;
    }
    if (u->streaming) {
        /* Head/body went straight to the client; done once the queue drains. */
        if (!h2u_out_blocked(u)) u->done = 1;
        return;
    }
    if (buffer_append(&u->response, u->head.data ? u->head.data : "",
                      u->head.len)) {
        u->failed = 1;
        return;
    }
    if (buffer_append(&u->response, u->body.data ? u->body.data : "",
                      u->body.len)) {
        u->failed = 1;
        return;
    }
    u->done = 1;
}

/* Case-insensitive comma-separated token match for header values. */
static int h2u_has_token(Slice value, const char *token) {
    size_t tl = strlen(token), pos = 0;
    while (pos < value.n) {
        size_t start, end;
        while (pos < value.n &&
               (value.p[pos] == ' ' || value.p[pos] == '\t' ||
                value.p[pos] == ','))
            pos++;
        start = pos;
        while (pos < value.n && value.p[pos] != ',') pos++;
        end = pos;
        while (end > start &&
               (value.p[end - 1] == ' ' || value.p[end - 1] == '\t'))
            end--;
        if (end - start == tl && !strncasecmp(value.p + start, token, tl))
            return 1;
    }
    return 0;
}

/* Response content types that must stream incrementally instead of buffering
 * (gRPC/gRPC-Web and Server-Sent Events). */
static int h2u_ctype_streams(const char *v, size_t n) {
    while (n && (*v == ' ' || *v == '\t')) {
        v++;
        n--;
    }
    if (n >= 17 && !strncasecmp(v, "text/event-stream", 17)) return 1;
    if (n >= 16 && !strncasecmp(v, "application/grpc", 16)) return 1;
    return 0;
}

/* Decode a complete response header block (HEADERS or trailer section). */
static void h2u_decode_headers(H2Upstream *u, const unsigned char *block,
                               size_t len, int end_stream) {
    HHeader hdrs[64];
    size_t cnt = 0, i;
    int streamed_head = 0;
    if (hpack_decode(&u->dec, block, len, hdrs, 64, &cnt, 65536) != 0) {
        u->failed = 1;
        return;
    }
    if (u->resp_headers_done) {
        /* Trailers: collect as HTTP/1-style lines. */
        for (i = 0; i < cnt; i++) {
            if (hdrs[i].name[0] == ':') continue;
            buffer_append(&u->trailers, hdrs[i].name, hdrs[i].name_len);
            buffer_append(&u->trailers, ": ", 2);
            buffer_append(&u->trailers, hdrs[i].value, hdrs[i].value_len);
            buffer_append(&u->trailers, "\r\n", 2);
        }
    } else {
        int status = 502;
        int streaming = 0;
        for (i = 0; i < cnt; i++) {
            if (!strcmp(hdrs[i].name, ":status") && hdrs[i].value_len == 3) {
                status = (hdrs[i].value[0] - '0') * 100 +
                         (hdrs[i].value[1] - '0') * 10 +
                         (hdrs[i].value[2] - '0');
            } else if (!strcmp(hdrs[i].name, "content-type") &&
                       h2u_ctype_streams(hdrs[i].value, hdrs[i].value_len)) {
                streaming = 1;
            }
        }
        if (status < 100 || status > 599) status = 502;
        u->status = status;
        if (streaming) u->streaming = 1;
        buffer_printf(&u->head, "HTTP/1.1 %d %s\r\n", status,
                      h2u_reason(status));
        for (i = 0; i < cnt; i++) {
            if (hdrs[i].name[0] == ':') continue;
            if (!strcmp(hdrs[i].name, "connection") ||
                !strcmp(hdrs[i].name, "keep-alive") ||
                !strcmp(hdrs[i].name, "proxy-connection") ||
                !strcmp(hdrs[i].name, "transfer-encoding") ||
                !strcmp(hdrs[i].name, "upgrade"))
                continue;
            buffer_append(&u->head, hdrs[i].name, hdrs[i].name_len);
            buffer_append(&u->head, ": ", 2);
            buffer_append(&u->head, hdrs[i].value, hdrs[i].value_len);
            buffer_append(&u->head, "\r\n", 2);
        }
        if (streaming) {
            /* Streaming response body has no upfront length: close-delimited
             * for HTTP/1 clients; HTTP/2/3 clients get DATA + trailers. */
            buffer_append(&u->head, "Connection: close\r\n\r\n", 21);
        } else {
            /* No upstream Connection semantics: the generic path re-frames and
             * sets Content-Length from the body. */
            buffer_append(&u->head, "\r\n", 2);
        }
        u->resp_headers_done = 1;
        if (streaming) {
            if (h2u_append_out(u, u->head.data ? u->head.data : "",
                               u->head.len)) {
                hpack_headers_free(hdrs, cnt);
                return;
            }
            u->head.len = 0;
            if (u->head.data) u->head.data[0] = 0;
            streamed_head = 1;
        }
    }
    hpack_headers_free(hdrs, cnt);
    if (streamed_head) {
        h2u_flush_out(u);
        if (u->failed) return;
    }
    if (end_stream) {
        u->end_received = 1;
        h2u_finish_response(u);
    }
}

static void h2u_process(H2Upstream *u) {
    while (!u->failed && !u->done &&
           u->recv.len - u->recv_off >= 9) {
        const unsigned char *p;
        if (h2u_out_blocked(u)) break; /* resume after BEV_FLUSH */
        p = (const unsigned char *)u->recv.data + u->recv_off;
        uint32_t plen = ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
        uint8_t type = p[3], flags = p[4];
        uint32_t sid = ((uint32_t)(p[5] & 0x7f) << 24) |
                       ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 8) | p[8];
        const unsigned char *pl = p + 9;
        if (plen > (4u << 20)) { u->failed = 1; return; }
        if (u->recv.len - u->recv_off < (size_t)9 + plen) break;
        switch (type) {
        case H2_FRAME_SETTINGS:
            if (!(flags & H2_FLAG_ACK)) {
                size_t off;
                for (off = 0; off + 6 <= plen; off += 6) {
                    uint16_t id = (uint16_t)((pl[off] << 8) | pl[off + 1]);
                    uint32_t val = ((uint32_t)pl[off + 2] << 24) |
                                   ((uint32_t)pl[off + 3] << 16) |
                                   ((uint32_t)pl[off + 4] << 8) | pl[off + 5];
                    if (id == 0x4 && val <= 0x7fffffffu) { /* INITIAL_WINDOW_SIZE */
                        u->stream_window += (int64_t)val - u->initial_window;
                        u->initial_window = val;
                    } else if (id == 0x5 && val >= 16384 && val <= 0xffffffu) {
                        u->peer_max_frame = val;
                    }
                }
                u->settings_received = 1;
                http2_pack_frame(&u->send, H2_FRAME_SETTINGS, H2_FLAG_ACK,
                                 0, NULL, 0);
                h2u_pump_request(u);
            }
            break;
        case H2_FRAME_PING:
            if (!(flags & H2_FLAG_ACK) && plen == 8)
                http2_pack_ping(&u->send, 1, pl);
            break;
        case H2_FRAME_WINDOW_UPDATE:
            if (plen >= 4) {
                uint32_t inc = ((uint32_t)(pl[0] & 0x7f) << 24) |
                               ((uint32_t)pl[1] << 16) |
                               ((uint32_t)pl[2] << 8) | pl[3];
                if (sid == 0) u->conn_window += inc;
                else if (sid == 1) u->stream_window += inc;
                h2u_pump_request(u);
            }
            break;
        case H2_FRAME_HEADERS:
        case H2_FRAME_CONTINUATION: {
            const unsigned char *frag = pl;
            size_t flen = plen;
            int end_headers = (flags & H2_FLAG_END_HEADERS) != 0;
            int end_stream = (flags & H2_FLAG_END_STREAM) != 0;
            if (type == H2_FRAME_HEADERS) {
                size_t pad = 0, off = 0;
                if (sid != 1) break; /* only stream 1 exists */
                u->hdr_block.len = 0;
                u->hdr_stream = sid;
                if (flags & H2_FLAG_PADDED) {
                    if (plen < 1) { u->failed = 1; return; }
                    pad = pl[0];
                    off = 1;
                }
                if (flags & H2_FLAG_PRIORITY) off += 5;
                if (off + pad > plen) { u->failed = 1; return; }
                frag = pl + off;
                flen = plen - off - pad;
                if (end_headers && u->hdr_wait) { u->failed = 1; return; }
            } else {
                if (!u->hdr_wait) break;
                if (flags & H2_FLAG_PADDED) { /* not expected in continuation */
                    u->failed = 1;
                    return;
                }
            }
            if (buffer_append(&u->hdr_block, frag, flen)) { u->failed = 1; return; }
            if (end_headers) {
                u->hdr_wait = 0;
                h2u_decode_headers(u, (const unsigned char *)u->hdr_block.data,
                                   u->hdr_block.len, end_stream);
            } else {
                u->hdr_wait = 1;
            }
            break;
        }
        case H2_FRAME_DATA: {
            size_t off = 0, pad = 0;
            if (sid != 1) break;
            if (flags & H2_FLAG_PADDED) {
                if (plen < 1) { u->failed = 1; return; }
                pad = pl[0];
                off = 1;
            }
            if (off + pad > plen) { u->failed = 1; return; }
            {
                size_t dlen = plen - off - pad;
                if (dlen) {
                    if (u->streaming) {
                        if (h2u_append_body(u, (const char *)pl + off, dlen))
                            return;
                    } else if (buffer_append(&u->body,
                                             (const char *)pl + off, dlen)) {
                        u->failed = 1;
                        return;
                    }
                    http2_pack_window_update(&u->send, 0, (uint32_t)dlen);
                    http2_pack_window_update(&u->send, 1, (uint32_t)dlen);
                }
            }
            if (flags & H2_FLAG_END_STREAM) {
                u->end_received = 1;
                h2u_finish_response(u);
            }
            break;
        }
        case H2_FRAME_RST_STREAM:
            u->failed = 1;
            break;
        case H2_FRAME_GOAWAY:
            u->failed = 1;
            break;
        default:
            break; /* ignore unknown/priority frames */
        }
        u->recv_off += (size_t)9 + plen;
        if (u->streaming) {
            h2u_flush_out(u);
            if (u->failed) return;
            if (u->done || u->end_received) break;
        }
    }
    if (u->recv_off && u->recv_off <= u->recv.len) {
        size_t rem = u->recv.len - u->recv_off;
        if (rem) memmove(u->recv.data, u->recv.data + u->recv_off, rem);
        u->recv.len = rem;
        u->recv_off = 0;
        if (u->recv.data) u->recv.data[u->recv.len] = 0;
    }
}

static int h2u_event(Backend *b, int event) {
    H2Upstream *u = (H2Upstream *)b;
    if (event == BEV_TIMEOUT) {
        if (u->streaming) {
            u->failed = 1;
            u->done = 1;
            return 1; /* head already sent; close/drain */
        }
        u->status = 504;
        u->failed = 1;
        u->done = 1;
        return -1;
    }
    if (event == BEV_FLUSH) {
        if (!u->streaming) return 0;
        h2u_flush_out(u);
        if (u->failed) {
            u->done = 1;
            return 1;
        }
        if (h2u_out_blocked(u)) return 0;
        if (!u->done && u->recv.len - u->recv_off >= 9) {
            h2u_process(u);
            if (u->failed) {
                u->done = 1;
                return 1;
            }
        }
        if (u->done) return 1;
        if (u->send.len) return 0;
        return 0;
    }
    if (u->done || u->failed) {
        if (u->streaming) return 1;
        return u->failed ? -1 : 1;
    }
    if (event == BEV_WRITE) {
        if (!u->connected) {
            int error = 0;
            socklen_t elen = sizeof(error);
            getsockopt(u->fd, SOL_SOCKET, SO_ERROR, &error, &elen);
            if (error) {
                u->failed = 1;
                return u->streaming ? 1 : -1;
            }
            u->connected = 1;
        }
        if (u->tls && !u->tls_ready) {
            int tr = h2u_tls_advance(u);
            if (tr < 0) {
                u->failed = 1;
                return u->streaming ? 1 : -1;
            }
            if (tr > 0) return 0;
        }
        while (u->send.len) {
            ssize_t n = h2u_write_upstream(u, u->send.data, u->send.len);
            if (n > 0) {
                memmove(u->send.data, u->send.data + n,
                        u->send.len - (size_t)n);
                u->send.len -= (size_t)n;
            } else if (n == 0) {
                return 0; /* TLS wants I/O readiness */
            } else if (n < 0 && u->tls) {
                u->failed = 1;
                return u->streaming ? 1 : -1;
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return 0;
            } else {
                u->failed = 1;
                return u->streaming ? 1 : -1;
            }
        }
        return 0;
    }
    if (event == BEV_READ) {
        if (u->tls && !u->tls_ready) {
            int tr = h2u_tls_advance(u);
            if (tr < 0) {
                u->failed = 1;
                return u->streaming ? 1 : -1;
            }
            if (tr > 0) return 0;
        }
        for (;;) {
            ssize_t n;
            if (u->streaming && h2u_out_blocked(u)) return 0;
            if (buffer_reserve(&u->recv, 16384)) {
                u->failed = 1;
                return u->streaming ? 1 : -1;
            }
            n = h2u_read_upstream(u, u->recv.data + u->recv.len,
                                  u->recv.cap - u->recv.len - 1);
            if (n > 0) {
                u->recv.len += (size_t)n;
                u->recv.data[u->recv.len] = 0;
                h2u_process(u);
                if (u->streaming) {
                    h2u_flush_out(u);
                    if (u->failed) {
                        u->done = 1;
                        return 1;
                    }
                    if (u->done) return 1;
                    if (h2u_out_blocked(u)) return 0;
                    if (u->send.len) return 0; /* flush WINDOW_UPDATE/ACK */
                    continue;
                }
                if (u->failed) return -1;
                if (u->done) return 1;
                if (u->send.len) return 0; /* flush replies (ACK/WINDOW_UPDATE) */
                continue;
            }
            if (u->tls) {
                if (n == 0) {
                    if (mf_tls_client_want_write(u->tc)) return 0;
                    break; /* would block (read) */
                }
                if (n == -2) { /* clean EOF */
                    if (u->done) return 1;
                    u->failed = 1;
                    return u->streaming ? 1 : -1;
                }
                u->failed = 1;
                return u->streaming ? 1 : -1;
            }
            if (n == 0) {
                if (u->done) return 1;
                u->failed = 1;
                return u->streaming ? 1 : -1;
            }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            u->failed = 1;
            return u->streaming ? 1 : -1;
        }
        return 0;
    }
    return 0;
}

Backend *backend_create_proxy_h2(const Route *route, const HttpRequest *request,
                                 const char *raw_headers,
                                 const char *client_addr,
                                 const char *server_addr, uint16_t server_port,
                                 const char *decoded_path,
                                 const MfClient *client) {
    H2Upstream *u;
    HpackField fields[80];
    char lnames[80][72];
    char auth[300];
    size_t n = 0, i;
    Slice name, value;
    HttpHeaderIter it;
    int end_stream;
    (void)server_addr; (void)server_port; (void)decoded_path;
    u = calloc(1, sizeof(*u));
    if (!u) return NULL;
    u->ops = &h2u_ops;
    u->fd = -1;
    u->client = client;
    u->address = route->address;
    u->tls = route->upstream_tls;
    u->tls_verify = cfg.proxy_tls_verify;
    snprintf(u->tls_host, sizeof(u->tls_host), "%s", route->upstream_sni);
    snprintf(u->tls_ca, sizeof(u->tls_ca), "%s", cfg.proxy_tls_ca);
    snprintf(u->tls_cert, sizeof(u->tls_cert), "%s", cfg.proxy_tls_client_cert);
    snprintf(u->tls_key, sizeof(u->tls_key), "%s", cfg.proxy_tls_client_key);
    u->peer_max_frame = 16384;
    u->conn_window = 65535;
    u->stream_window = 65535;
    u->initial_window = 65535;
    hpack_init(&u->enc, 4096);
    hpack_init(&u->dec, 4096);
    /* Client connection preface + empty SETTINGS frame. */
    buffer_append(&u->send, H2U_PREFACE, sizeof(H2U_PREFACE) - 1);
    http2_pack_settings(&u->send, NULL, NULL, 0);
    fields[n++] = (HpackField){ ":method", 7, request->method.p,
                                request->method.n, 0 };
    fields[n++] = (HpackField){ ":scheme", 7, "http", 4, 0 };
    fields[n++] = (HpackField){ ":path", 5, request->target.p,
                                request->target.n, 0 };
    if (request->host.p && request->host.n) {
        snprintf(auth, sizeof(auth), "%.*s", (int)request->host.n,
                 request->host.p);
    } else {
        snprintf(auth, sizeof(auth), "%s", route->upstream_sni[0]
                     ? route->upstream_sni
                     : "localhost");
    }
    fields[n++] = (HpackField){ ":authority", 10, auth, strlen(auth), 0 };
    http_header_iter_init(request, raw_headers, &it);
    while (http_header_next(&it, &name, &value) && n < 78) {
        if (slice_ieq(name, "te")) {
            /* HTTP/2 permits only "trailers"; gRPC servers expect it. */
            if (!h2u_has_token(value, "trailers")) continue;
        } else if (slice_ieq(name, "host") || slice_ieq(name, "connection") ||
                   slice_ieq(name, "keep-alive") ||
                   slice_ieq(name, "proxy-connection") ||
                   slice_ieq(name, "transfer-encoding") ||
                   slice_ieq(name, "upgrade") || slice_ieq(name, "expect") ||
                   slice_ieq(name, "x-forwarded-for") ||
                   slice_ieq(name, "x-real-ip") ||
                   slice_ieq(name, "x-forwarded-host") ||
                   slice_ieq(name, "x-forwarded-for-server") ||
                   slice_ieq(name, "forwarded"))
            continue;
        if (name.n == 0 || name.n >= sizeof(lnames[0])) continue;
        for (i = 0; i < name.n; i++)
            lnames[n][i] = (char)tolower((unsigned char)name.p[i]);
        lnames[n][name.n] = 0;
        fields[n] = (HpackField){ lnames[n], name.n, value.p, value.n, 0 };
        n++;
    }
    if (client_addr && client_addr[0] && n < 78) {
        static const char xri[] = "x-real-ip";
        static const char xff[] = "x-forwarded-for";
        fields[n++] = (HpackField){ xri, sizeof(xri) - 1, client_addr, strlen(client_addr), 0 };
        if (n < 78)
            fields[n++] = (HpackField){ xff, sizeof(xff) - 1, client_addr, strlen(client_addr), 0 };
    }
    end_stream = (!request->body_incomplete && request->body_len == 0 &&
                  request->trailers.n == 0);
    if (http2_pack_headers(&u->enc, &u->send, 1, end_stream, fields, n,
                           u->peer_max_frame, 0)) {
        h2u_destroy((Backend *)u);
        return NULL;
    }
    if (!request->body_incomplete) {
        if (request->body_len &&
            buffer_append(&u->upload, request->body, request->body_len)) {
            h2u_destroy((Backend *)u);
            return NULL;
        }
        if (request->trailers.n &&
            buffer_append(&u->req_trailers, request->trailers.p,
                          request->trailers.n)) {
            h2u_destroy((Backend *)u);
            return NULL;
        }
        u->req_end = 1;
    }
    if (end_stream) {
        u->req_end_sent = 1;
    } else {
        h2u_pump_request(u);
        if (u->failed) {
            h2u_destroy((Backend *)u);
            return NULL;
        }
    }
    u->fd = h2u_connect(&u->address);
    if (u->fd < 0) {
        h2u_destroy((Backend *)u);
        return NULL;
    }
    return (Backend *)u;
}
