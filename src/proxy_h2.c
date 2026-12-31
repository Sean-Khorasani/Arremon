/* HTTP/2 upstream proxy backend (h2c prior knowledge).
 *
 * Speaks the client side of HTTP/2 to a single upstream (stream 1) for proxy
 * routes declared as `proxy /prefix h2c://host:port`. Request headers are
 * HPACK-encoded and the body sent in flow-controlled DATA frames; response
 * HEADERS/DATA (and trailers) are decoded and returned as an HTTP/1.1-style
 * response buffer. Responses are buffered (unary RPCs and normal HTTP/2
 * responses); streaming responses are not translated incrementally. */
#include "proxy_h2.h"
#include "proxy_h2.h"
#include "hpack.h"
#include "http.h"
#include "http2.h"
#include "resolver.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
    const char *req_body;
    size_t req_body_len;
    size_t req_body_off;
    int connected;
    int req_end_sent;
    int resp_headers_done;
    int end_received;
    int settings_received;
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
    free(u);
}

static int h2u_want(const Backend *b) {
    const H2Upstream *u = (const H2Upstream *)b;
    if (u->done || u->failed) return 0;
    if (u->send.len || !u->connected) return BEV_WRITE;
    return BEV_READ;
}

static const Buffer *h2u_response(const Backend *b) {
    const H2Upstream *u = (const H2Upstream *)b;
    return (u->done && !u->failed) ? &u->response : NULL;
}

static int h2u_status(const Backend *b) {
    const H2Upstream *u = (const H2Upstream *)b;
    return (u->failed || !u->done) ? (u->status ? u->status : 502) : 0;
}

static int h2u_fd(const Backend *b) { return ((const H2Upstream *)b)->fd; }
static int h2u_streams(const Backend *b) { (void)b; return 0; }
static int h2u_client_blocked(const Backend *b) { (void)b; return 0; }
static int h2u_finished(const Backend *b) { return ((const H2Upstream *)b)->done; }
static const Buffer *h2u_trailers(const Backend *b) {
    const H2Upstream *u = (const H2Upstream *)b;
    return u->trailers.len ? &u->trailers : NULL;
}

static int h2u_event(Backend *b, int event);

static const BackendOps h2u_ops = {
    h2u_want, h2u_event, h2u_response, h2u_status, h2u_fd, h2u_destroy,
    h2u_streams, h2u_client_blocked, h2u_finished, h2u_trailers, NULL, NULL,
    NULL, NULL, NULL, NULL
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

/* Send request DATA frames as flow-control windows and the peer's max frame
 * size allow; queue the final END_STREAM when the body is exhausted. */
static void h2u_pump_request(H2Upstream *u) {
    if (u->req_end_sent) return;
    while (u->req_body_off < u->req_body_len) {
        size_t chunk = u->req_body_len - u->req_body_off;
        if (chunk > u->peer_max_frame) chunk = u->peer_max_frame;
        if ((int64_t)chunk > u->conn_window) chunk = (size_t)u->conn_window;
        if ((int64_t)chunk > u->stream_window) chunk = (size_t)u->stream_window;
        if (chunk == 0) return; /* wait for WINDOW_UPDATE */
        if (http2_pack_frame(&u->send, H2_FRAME_DATA, 0, 1,
                             u->req_body + u->req_body_off, chunk)) {
            u->failed = 1;
            return;
        }
        u->req_body_off += chunk;
        u->conn_window -= (int64_t)chunk;
        u->stream_window -= (int64_t)chunk;
    }
    if (http2_pack_frame(&u->send, H2_FRAME_DATA, H2_FLAG_END_STREAM, 1,
                         NULL, 0))
        u->failed = 1;
    else
        u->req_end_sent = 1;
}

static void h2u_finish_response(H2Upstream *u) {
    if (u->failed || u->done) return;
    if (!u->resp_headers_done) {
        /* Stream ended without response headers. */
        u->status = 502;
        u->done = 1;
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

/* Decode a complete response header block (HEADERS or trailer section). */
static void h2u_decode_headers(H2Upstream *u, const unsigned char *block,
                               size_t len, int end_stream) {
    HHeader hdrs[64];
    size_t cnt = 0, i;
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
        for (i = 0; i < cnt; i++) {
            if (!strcmp(hdrs[i].name, ":status") && hdrs[i].value_len == 3) {
                status = (hdrs[i].value[0] - '0') * 100 +
                         (hdrs[i].value[1] - '0') * 10 +
                         (hdrs[i].value[2] - '0');
            }
        }
        if (status < 100 || status > 599) status = 502;
        u->status = status;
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
        /* No upstream Connection semantics: the generic path re-frames and
         * sets Content-Length from the body. */
        buffer_append(&u->head, "\r\n", 2);
        u->resp_headers_done = 1;
    }
    hpack_headers_free(hdrs, cnt);
    if (end_stream) {
        u->end_received = 1;
        h2u_finish_response(u);
    }
}

static void h2u_process(H2Upstream *u) {
    while (!u->failed && !u->done &&
           u->recv.len - u->recv_off >= 9) {
        const unsigned char *p = (const unsigned char *)u->recv.data +
                                 u->recv_off;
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
                if (dlen && buffer_append(&u->body,
                                          (const char *)pl + off, dlen)) {
                    u->failed = 1;
                    return;
                }
                if (dlen) {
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
        u->status = 504;
        u->failed = 1;
        u->done = 1;
        return -1;
    }
    if (u->done || u->failed) return u->failed ? -1 : 1;
    if (event == BEV_WRITE) {
        if (!u->connected) {
            int error = 0;
            socklen_t elen = sizeof(error);
            getsockopt(u->fd, SOL_SOCKET, SO_ERROR, &error, &elen);
            if (error) { u->failed = 1; return -1; }
            u->connected = 1;
        }
        while (u->send.len) {
            ssize_t n = write(u->fd, u->send.data, u->send.len);
            if (n > 0) {
                memmove(u->send.data, u->send.data + n,
                        u->send.len - (size_t)n);
                u->send.len -= (size_t)n;
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return 0;
            } else {
                u->failed = 1;
                return -1;
            }
        }
        return 0;
    }
    if (event == BEV_READ) {
        for (;;) {
            ssize_t n;
            if (buffer_reserve(&u->recv, 16384)) { u->failed = 1; return -1; }
            n = read(u->fd, u->recv.data + u->recv.len,
                     u->recv.cap - u->recv.len - 1);
            if (n > 0) {
                u->recv.len += (size_t)n;
                u->recv.data[u->recv.len] = 0;
                h2u_process(u);
                if (u->failed) return -1;
                if (u->done) return 1;
                if (u->send.len) return 0; /* flush replies (ACK/WINDOW_UPDATE) */
                continue;
            }
            if (n == 0) {
                if (u->done) return 1;
                u->failed = 1;
                return -1;
            }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            u->failed = 1;
            return -1;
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
        if (slice_ieq(name, "host") || slice_ieq(name, "connection") ||
            slice_ieq(name, "keep-alive") || slice_ieq(name, "proxy-connection") ||
            slice_ieq(name, "transfer-encoding") || slice_ieq(name, "upgrade") ||
            slice_ieq(name, "expect") || slice_ieq(name, "te") ||
            slice_ieq(name, "x-forwarded-for") || slice_ieq(name, "x-real-ip") ||
            slice_ieq(name, "x-forwarded-host") ||
            slice_ieq(name, "x-forwarded-for-server") || slice_ieq(name, "forwarded"))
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
    end_stream = (request->body_len == 0);
    if (http2_pack_headers(&u->enc, &u->send, 1, end_stream, fields, n,
                           u->peer_max_frame, 0)) {
        h2u_destroy((Backend *)u);
        return NULL;
    }
    if (!end_stream) {
        u->req_body = request->body;
        u->req_body_len = request->body_len;
        u->req_body_off = 0;
        h2u_pump_request(u);
        if (u->failed) { h2u_destroy((Backend *)u); return NULL; }
    } else {
        u->req_end_sent = 1;
    }
    u->fd = h2u_connect(&u->address);
    if (u->fd < 0) {
        h2u_destroy((Backend *)u);
        return NULL;
    }
    return (Backend *)u;
}
