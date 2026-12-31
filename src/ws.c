/* Raw WebSocket tunnel: terminate the RFC 6455 upgrade here, tunnel bytes
 * to a raw frame-speaking backend over TCP/unix. See ws.h. */
#include "ws.h"
#include "sha1.h"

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
#include "resolver.h"
#endif

#define WS_MAX_PENDING (1024u * 1024u)
#define WS_MAX_FRAME   (4u * 1024u * 1024u)
static const char ws_guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

struct WsTunnel {
    const MfClient *client; /* server-owned client sink/source (plain/TLS) */
    int bfd;
    const WsTlsOps *tls_ops; /* optional upstream TLS transport (adopted) */
    void *tls_ctx;
    int connected;  /* backend connect() completed */
    int head_started; /* some bytes of the 101 response reached the client */
    int ready;      /* 101 response flushed to the client */
    int finished;
    Buffer preamble; /* MFWS/1 line not yet written to the backend */
    Buffer head;     /* 101 response not yet written to the client */
    Buffer c2b;      /* client -> backend pending bytes */
    Buffer b2c;      /* backend -> client pending bytes */
    /* STREAM phase WebSocket frame filtering (active only when fn != NULL). */
    WsFrameFilterFn frame_filter;
    void *frame_ctx;
    int filtered;
    Buffer in_c2b;   /* raw client -> backend frame bytes awaiting parse */
    Buffer in_b2c;   /* raw backend -> client frame bytes awaiting parse */
};

/* ---------- handshake helpers ---------- */

static int b64_value(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* Strict RFC 4648 decode; returns decoded byte count or -1. */
static int b64_decode(const char *in, size_t len, unsigned char *out,
                      size_t out_cap) {
    size_t i = 0, o = 0;
    if (!len || len % 4) return -1;
    while (i < len) {
        int a = b64_value((unsigned char)in[i]);
        int b = b64_value((unsigned char)in[i + 1]);
        int c = in[i + 2] == '=' ? -2 : b64_value((unsigned char)in[i + 2]);
        int d = in[i + 3] == '=' ? -2 : b64_value((unsigned char)in[i + 3]);
        if (a < 0 || b < 0 || c == -1 || d == -1) return -1;
        if (c == -2 && d != -2) return -1;
        if (o >= out_cap) return -1;
        out[o++] = (unsigned char)((a << 2) | (b >> 4));
        if (c >= 0) {
            if (o >= out_cap) return -1;
            out[o++] = (unsigned char)((b << 4) | (c >> 2));
            if (d >= 0) {
                if (o >= out_cap) return -1;
                out[o++] = (unsigned char)((c << 6) | d);
            }
        }
        i += 4;
    }
    return (int)o;
}

static void b64_encode(const unsigned char *in, size_t len, char *out) {
    static const char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, o = 0;
    while (i + 3 <= len) {
        unsigned v = ((unsigned)in[i] << 16) | ((unsigned)in[i + 1] << 8) |
                     in[i + 2];
        out[o++] = table[(v >> 18) & 63];
        out[o++] = table[(v >> 12) & 63];
        out[o++] = table[(v >> 6) & 63];
        out[o++] = table[v & 63];
        i += 3;
    }
    if (i < len) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < len) v |= (unsigned)in[i + 1] << 8;
        out[o++] = table[(v >> 18) & 63];
        out[o++] = table[(v >> 12) & 63];
        out[o++] = i + 1 < len ? table[(v >> 6) & 63] : '=';
        out[o++] = '=';
    }
    out[o] = 0;
}

static int contains_token(Slice value, const char *token) {
    size_t i = 0;
    while (i < value.n) {
        size_t start, end;
        while (i < value.n && (value.p[i] == ' ' || value.p[i] == '\t' ||
                               value.p[i] == ','))
            i++;
        start = i;
        while (i < value.n && value.p[i] != ',') i++;
        end = i;
        while (end > start && (value.p[end - 1] == ' ' || value.p[end - 1] == '\t'))
            end--;
        if (slice_ieq((Slice){value.p + start, end - start}, token)) return 1;
    }
    return 0;
}

static int connect_backend(const Address *address) {
    Address resolved;
    const Address *a = address;
    if (!address) return -1;
    if (address->is_hostname) {
        if (resolver_lookup(address, &resolved) != 0) return -1;
        a = &resolved;
    }
    int fd, one = 1;
    struct sockaddr_storage addr;
    socklen_t addrlen;
    memset(&addr, 0, sizeof(addr));
#ifndef _WIN32
    if (a->is_unix) {
        struct sockaddr_un un;
        memset(&un, 0, sizeof(un));
        un.sun_family = AF_UNIX;
        memcpy(un.sun_path, a->path, strlen(a->path) + 1);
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
        memcpy(&a6->sin6_addr, a->v6, 16);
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
    if (connect(fd, (struct sockaddr *)&addr, addrlen) &&
        errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    return fd;
}

/* ---------- lifecycle ---------- */

WsTunnel *ws_create(const Route *route, const HttpRequest *request,
                    const char *raw_headers, const char *client_addr,
                    const MfClient *client, int *status) {
    WsTunnel *ws;
    HttpHeaderIter iter;
    Slice name, value, key = {0}, version = {0}, upgrade = {0},
                    connection = {0}, protocol = {0};
    unsigned char key_bytes[32], digest[20];
    char accept[40];
    char combined[256];
    int key_len, n;

    if (!request->minor || (!slice_ieq(request->method, "GET") && !slice_ieq(request->method, "CONNECT"))) {
        *status = 400;
        return NULL;
    }
    http_header_iter_init(request, raw_headers, &iter);
    while (http_header_next(&iter, &name, &value)) {
        if (slice_ieq(name, "sec-websocket-key")) key = value;
        else if (slice_ieq(name, "sec-websocket-version")) version = value;
        else if (slice_ieq(name, "upgrade")) upgrade = value;
        else if (slice_ieq(name, "connection")) connection = value;
        else if (slice_ieq(name, "sec-websocket-protocol")) protocol = value;
    }
    if (!contains_token(upgrade, "websocket") ||
        !contains_token(connection, "upgrade")) {
        *status = 426;
        return NULL;
    }
    if (!version.n || !slice_ieq(version, "13")) {
        *status = 426;
        return NULL;
    }
    if (!key.n || key.n + 1 > sizeof(combined) - sizeof(ws_guid)) {
        *status = 400;
        return NULL;
    }
    key_len = b64_decode(key.p, key.n, key_bytes, sizeof(key_bytes));
    if (key_len != 16) {
        *status = 400;
        return NULL;
    }

    /* accept = base64(sha1(key || GUID)) */
    n = snprintf(combined, sizeof(combined), "%.*s%s", (int)key.n, key.p,
                 ws_guid);
    if (n < 0 || (size_t)n >= sizeof(combined)) {
        *status = 400;
        return NULL;
    }
    {
        Sha1 sha;
        sha1_init(&sha);
        sha1_update(&sha, combined, (size_t)n);
        sha1_final(&sha, digest);
    }
    b64_encode(digest, sizeof(digest), accept);

    ws = calloc(1, sizeof(*ws));
    if (!ws || !client) {
        free(ws);
        *status = 500;
        return NULL;
    }
    ws->client = client;
    ws->bfd = connect_backend(&route->address);
    if (ws->bfd < 0) {
        free(ws);
        *status = 502;
        return NULL;
    }
    ws->connected = 0; /* first EPOLLOUT confirms connect() via SO_ERROR */
    buffer_printf(&ws->head,
                  "HTTP/1.1 101 Switching Protocols\r\n"
                  "Upgrade: websocket\r\n"
                  "Connection: Upgrade\r\n"
                  "Sec-WebSocket-Accept: %s\r\n",
                  accept);
    /* Never echo Sec-WebSocket-Extensions: this proxy does not implement any
     * extension (no permessage-deflate framing), so agreeing to one would
     * desynchronize frame parsing between client and backend. Offering
     * extensions is optional for the server per RFC 6455 §4.2.2. */
    if (protocol.n) {
        buffer_printf(&ws->head, "Sec-WebSocket-Protocol: %.*s\r\n",
                      (int)protocol.n, protocol.p);
    }
    buffer_puts(&ws->head, "\r\n");
    buffer_printf(&ws->preamble, "MFWS/1 %.*s %s\n",
                  (int)request->target.n, request->target.p,
                  client_addr ? client_addr : "-");
    if (!ws->head.data || !ws->preamble.data) {
        ws_destroy(ws);
        *status = 500;
        return NULL;
    }
    return ws;
}

/* RFC 8441 Extended CONNECT WebSocket tunnel (over HTTP/2 DATA byte stream).
 * Identical backend MFWS/1 preamble and raw WebSocket frame pipe as HTTP/1 ws
 * routes, but ws->head stays empty: the HTTP/2 server emits :status 200 HEADERS
 * once ws_ready() and treats END_STREAM / RST_STREAM(CANCEL) as tunnel close. */
WsTunnel *ws_create_h2(const Route *route, Slice target,
                       const char *client_addr, const MfClient *client,
                       int *status) {
    WsTunnel *ws;
    if (!route || !target.p || !target.n || !client) {
        *status = 400;
        return NULL;
    }
    ws = calloc(1, sizeof(*ws));
    if (!ws) {
        *status = 500;
        return NULL;
    }
    ws->client = client;
    ws->bfd = connect_backend(&route->address);
    if (ws->bfd < 0) {
        free(ws);
        *status = 502;
        return NULL;
    }
    ws->connected = 0;
    buffer_printf(&ws->preamble, "MFWS/1 %.*s %s\n",
                  (int)target.n, target.p, client_addr ? client_addr : "-");
    if (!ws->preamble.data) {
        ws_destroy(ws);
        *status = 500;
        return NULL;
    }
    return ws;
}

WsTunnel *ws_adopt_upgrade(int fd, const WsTlsOps *tls_ops, void *tls_ctx,
                           const MfClient *client, const char *head,
                           size_t head_len, const char *pending,
                           size_t pending_len) {
    WsTunnel *ws;
    if (fd < 0 || !client) return NULL;
    ws = calloc(1, sizeof(*ws));
    if (!ws) return NULL;
    ws->bfd = -1;
    if (head_len && buffer_append(&ws->head, head, head_len)) {
        ws_destroy(ws);
        return NULL;
    }
    if (pending_len && buffer_append(&ws->b2c, pending, pending_len)) {
        ws_destroy(ws);
        return NULL;
    }
    ws->client = client;
    ws->bfd = fd;
    ws->tls_ops = tls_ops;
    ws->tls_ctx = tls_ctx;
    ws->connected = 1;
    return ws;
}

void ws_destroy(WsTunnel *ws) {
    if (!ws) return;
    if (ws->tls_ops && ws->tls_ops->destroy)
        ws->tls_ops->destroy(ws->tls_ctx);
    ws->tls_ops = NULL;
    ws->tls_ctx = NULL;
    if (ws->bfd >= 0) close(ws->bfd);
    buffer_free(&ws->preamble);
    buffer_free(&ws->head);
    buffer_free(&ws->c2b);
    buffer_free(&ws->b2c);
    buffer_free(&ws->in_c2b);
    buffer_free(&ws->in_b2c);
    free(ws);
}

void ws_set_frame_filter(WsTunnel *ws, WsFrameFilterFn fn, void *ctx) {
    if (!ws) return;
    ws->frame_filter = fn;
    ws->frame_ctx = ctx;
    ws->filtered = fn != NULL;
}

/* Parse complete RFC 6455 frames from in, run the STREAM phase callback on
 * each payload, and re-encode accepted frames into out. */
static int ws_process_frames(WsTunnel *ws, Buffer *in, Buffer *out, int dir) {
    size_t off = 0;
    while (in->len - off >= 2 && out->len < WS_MAX_PENDING) {
        unsigned char *p = (unsigned char *)in->data + off;
        size_t avail = in->len - off;
        int fin = (p[0] & 0x80) != 0;
        int opcode = p[0] & 0x0f;
        int masked = (p[1] & 0x80) != 0;
        uint64_t plen = p[1] & 0x7f;
        size_t hdr = 2, payload_off;
        unsigned char mask[4] = {0, 0, 0, 0};
        Buffer payload = {0};
        unsigned char hbuf[14];
        size_t hlen = 0, i;
        int rc;
        if (p[0] & 0x70) return -1;
        if (plen == 126) {
            if (avail < 4) break;
            plen = ((uint64_t)p[2] << 8) | p[3];
            hdr = 4;
        } else if (plen == 127) {
            if (avail < 10) break;
            if (p[2] & 0x80) return -1;
            plen = 0;
            for (i = 2; i < 10; i++) plen = (plen << 8) | p[i];
            hdr = 10;
        }
        if (plen > WS_MAX_FRAME) return -1;
        if (masked) {
            if (avail < hdr + 4) break;
            memcpy(mask, p + hdr, 4);
        }
        payload_off = hdr + (masked ? 4 : 0);
        if (avail < payload_off + (size_t)plen) break;
        if (buffer_append(&payload, p + payload_off, (size_t)plen))
            return -1;
        if (masked) {
            unsigned char *d = (unsigned char *)payload.data;
            for (i = 0; i < (size_t)plen; i++) d[i] ^= mask[i & 3];
        }
        if (ws->frame_filter) {
            if (buffer_reserve(&payload, 1024)) {
                buffer_free(&payload);
                return -1;
            }
            rc = ws->frame_filter(ws->frame_ctx, dir, opcode, fin ? 1 : 0,
                                  &payload);
            if (rc < 0) {
                buffer_free(&payload);
                return -1;
            }
            if (rc == 1) {
                buffer_free(&payload);
                off += payload_off + (size_t)plen;
                continue;
            }
        }
        hbuf[0] = (unsigned char)((fin ? 0x80 : 0) | (opcode & 0x0f));
        if (payload.len < 126) {
            hbuf[1] = (unsigned char)((masked ? 0x80 : 0) | payload.len);
            hlen = 2;
        } else if (payload.len <= 65535) {
            hbuf[1] = (unsigned char)((masked ? 0x80 : 0) | 126);
            hbuf[2] = (unsigned char)(payload.len >> 8);
            hbuf[3] = (unsigned char)(payload.len & 0xff);
            hlen = 4;
        } else {
            uint64_t l = payload.len;
            hbuf[1] = (unsigned char)((masked ? 0x80 : 0) | 127);
            for (i = 0; i < 8; i++)
                hbuf[2 + i] = (unsigned char)(l >> (56 - i * 8));
            hlen = 10;
        }
        if (masked) {
            memcpy(hbuf + hlen, mask, 4);
            hlen += 4;
            for (i = 0; i < payload.len; i++)
                payload.data[i] ^= (char)mask[i & 3];
        }
        if (buffer_append(out, hbuf, hlen) ||
            (payload.len && buffer_append(out, payload.data, payload.len))) {
            buffer_free(&payload);
            return -1;
        }
        buffer_free(&payload);
        off += payload_off + (size_t)plen;
    }
    if (off) {
        memmove(in->data, in->data + off, in->len - off);
        in->len -= off;
        if (in->data) in->data[in->len] = 0;
    }
    return 0;
}

static int ws_process_c2b(WsTunnel *ws) {
    if (!ws->filtered || !ws->in_c2b.len) return 0;
    return ws_process_frames(ws, &ws->in_c2b, &ws->c2b, 0);
}

static int ws_process_b2c(WsTunnel *ws) {
    if (!ws->filtered || !ws->in_b2c.len) return 0;
    return ws_process_frames(ws, &ws->in_b2c, &ws->b2c, 1);
}

int ws_fd(const WsTunnel *ws) { return ws->bfd; }
int ws_ready(const WsTunnel *ws) { return ws->ready; }
int ws_head_started(const WsTunnel *ws) { return ws->head_started; }
int ws_wants_client_read(const WsTunnel *ws) {
    size_t pending = ws->c2b.len + (ws->filtered ? ws->in_c2b.len : 0);
    return ws->ready && !ws->finished && pending < WS_MAX_PENDING;
}
int ws_wants_client_write(const WsTunnel *ws) {
    /* Never expose the 101 head until the backend connection is confirmed:
     * if connect() fails the server must still be able to answer 502. */
    return !ws->finished &&
           (ws->b2c.len || (ws->connected && ws->head.len));
}
int ws_want_backend(const WsTunnel *ws) {
    int want = 0;
    size_t to_client = ws->in_b2c.len + ws->b2c.len;
    if (ws->finished) return 0;
    if (!ws->connected || ws->preamble.len) want |= WS_EV_WRITE;
    if (ws->ready && to_client < WS_MAX_PENDING) want |= WS_EV_READ;
    if (ws->ready &&
        (ws->c2b.len || (ws->filtered && ws->in_c2b.len >= 2)))
        want |= WS_EV_WRITE;
    if (ws->ready && ws->tls_ops) {
        if (ws->tls_ops->want_read && ws->tls_ops->want_read(ws->tls_ctx))
            want |= WS_EV_READ;
        if (ws->tls_ops->want_write && ws->tls_ops->want_write(ws->tls_ctx))
            want |= WS_EV_WRITE;
    }
    return want;
}

/* ---------- pumps ---------- */

static int write_to_client(WsTunnel *ws, const char *data, size_t len) {
    while (len) {
        ssize_t n = ws->client->write(ws->client->ctx, data, len);
        if (n > 0) {
            data += (size_t)n;
            len -= (size_t)n;
            continue;
        }
        if (n == 0) {
            return buffer_append(&ws->b2c, data, len);
        }
        return -1;
    }
    return 0;
}

static int flush_preamble(WsTunnel *ws) {
    while (ws->preamble.len) {
        ssize_t n = write(ws->bfd, ws->preamble.data, ws->preamble.len);
        if (n > 0) {
            memmove(ws->preamble.data, ws->preamble.data + n,
                    ws->preamble.len - (size_t)n);
            ws->preamble.len -= (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        return -1;
    }
    return 0;
}

static int flush_head(WsTunnel *ws) {
    while (ws->head.len) {
        ssize_t n = ws->client->write(ws->client->ctx, ws->head.data,
                                      ws->head.len);
        if (n > 0) {
            ws->head_started = 1;
            memmove(ws->head.data, ws->head.data + n,
                    ws->head.len - (size_t)n);
            ws->head.len -= (size_t)n;
            continue;
        }
        if (n == 0) return 0;
        return -1;
    }
    ws->ready = 1;
    return 0;
}

static ssize_t ws_write_backend(WsTunnel *ws, const char *data, size_t len) {
    if (ws->tls_ops) return ws->tls_ops->write(ws->tls_ctx, data, len);
    return write(ws->bfd, data, len);
}

static int flush_c2b(WsTunnel *ws) {
    for (;;) {
        while (ws->ready && ws->c2b.len) {
            ssize_t n = ws_write_backend(ws, ws->c2b.data, ws->c2b.len);
            if (n > 0) {
                memmove(ws->c2b.data, ws->c2b.data + n,
                        ws->c2b.len - (size_t)n);
                ws->c2b.len -= (size_t)n;
                continue;
            }
            if (n == 0 && ws->tls_ops) return 0;
            if (n < 0 && ws->tls_ops) return -1;
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
            return -1;
        }
        if (!ws->filtered || !ws->in_c2b.len ||
            ws->c2b.len >= WS_MAX_PENDING)
            return 0;
        {
            size_t before = ws->c2b.len;
            if (ws_process_c2b(ws)) return -1;
            if (ws->c2b.len == before) return 0;
        }
    }
}

static int flush_b2c(WsTunnel *ws) {
    for (;;) {
        while (ws->b2c.len) {
            ssize_t n = ws->client->write(ws->client->ctx, ws->b2c.data,
                                          ws->b2c.len);
            if (n > 0) {
                memmove(ws->b2c.data, ws->b2c.data + n,
                        ws->b2c.len - (size_t)n);
                ws->b2c.len -= (size_t)n;
                continue;
            }
            if (n == 0) return 0;
            return -1;
        }
        if (!ws->filtered || !ws->in_b2c.len ||
            ws->b2c.len >= WS_MAX_PENDING)
            return 0;
        {
            size_t before = ws->b2c.len;
            if (ws_process_b2c(ws)) return -1;
            if (ws->b2c.len == before) return 0;
        }
    }
}

static int read_backend(WsTunnel *ws) {
    char tmp[16384];
    while (!ws->finished) {
        size_t want = sizeof(tmp);
        ssize_t n;
        if (ws->filtered) {
            size_t pending = ws->b2c.len + ws->in_b2c.len;
            if (pending >= WS_MAX_PENDING) break;
            if (want > WS_MAX_PENDING - pending)
                want = WS_MAX_PENDING - pending;
        } else if (ws->b2c.len) {
            size_t room = WS_MAX_PENDING - ws->b2c.len;
            if (!room) break;
            if (want > room) want = room;
        }
        if (ws->tls_ops) {
            ssize_t r = ws->tls_ops->read(ws->tls_ctx, tmp, want);
            if (r == 0) break;        /* would block */
            if (r == -2) {            /* clean EOF */
                ws->finished = 1;
                break;
            }
            if (r < 0) {
                ws->finished = 1;
                break;
            }
            n = r;
        } else {
            n = read(ws->bfd, tmp, want);
        }
        if (n > 0) {
            if (ws->filtered) {
                if (buffer_append(&ws->in_b2c, tmp, (size_t)n) ||
                    ws_process_b2c(ws) || flush_b2c(ws)) {
                    ws->finished = 1;
                    break;
                }
            } else if (ws->b2c.len) {
                if (buffer_append(&ws->b2c, tmp, (size_t)n)) {
                    ws->finished = 1;
                    break;
                }
            } else if (write_to_client(ws, tmp, (size_t)n)) {
                ws->finished = 1;
                break;
            }
            continue;
        }
        if (n == 0) {
            ws->finished = 1;
            break;
        }
        if (ws->tls_ops) {
            ws->finished = 1;
            break;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        ws->finished = 1;
        break;
    }
    return 0;
}

int ws_event(WsTunnel *ws, int events) {
    if (ws->finished) return 1;
    if (events & WS_EV_ERROR) {
        ws->finished = 1;
        return 1;
    }
    if (events & WS_EV_WRITE) {
        if (!ws->connected) {
            int error = 0;
            socklen_t len = sizeof(error);
            getsockopt(ws->bfd, SOL_SOCKET, SO_ERROR, &error, &len);
            if (error) {
                ws->finished = 1;
                return 1;
            }
            ws->connected = 1;
        }
        if (flush_preamble(ws)) ws->finished = 1;
        if (!ws->finished && !ws->ready && flush_head(ws)) ws->finished = 1;
        if (!ws->finished && ws->ready && flush_c2b(ws)) ws->finished = 1;
    }
    if (!ws->finished && ws->ready && (events & WS_EV_READ))
        read_backend(ws);
    if (!ws->finished && ws->filtered) {
        if (ws_process_c2b(ws) || flush_c2b(ws)) ws->finished = 1;
        if (!ws->finished && (ws_process_b2c(ws) || flush_b2c(ws)))
            ws->finished = 1;
    }
    return ws->finished ? 1 : 0;
}

int ws_client_read(WsTunnel *ws) {
    char tmp[16384];
    if (ws->finished) return -1;
    for (;;) {
        size_t pending = ws->c2b.len + (ws->filtered ? ws->in_c2b.len : 0);
        ssize_t n;
        if (pending >= WS_MAX_PENDING) break;
        n = ws->client->read(ws->client->ctx, tmp, sizeof(tmp));
        if (n > 0) {
            if (ws->filtered) {
                if (buffer_append(&ws->in_c2b, tmp, (size_t)n) ||
                    ws_process_c2b(ws)) {
                    ws->finished = 1;
                    return -1;
                }
                if (flush_c2b(ws)) {
                    ws->finished = 1;
                    return -1;
                }
            } else if (buffer_append(&ws->c2b, tmp, (size_t)n)) {
                ws->finished = 1;
                return -1;
            }
            continue;
        }
        if (n == -2) break;
        ws->finished = 1;
        return -1;
    }
    if (ws_process_c2b(ws) || flush_c2b(ws)) {
        ws->finished = 1;
        return -1;
    }
    return 0;
}

int ws_client_writable(WsTunnel *ws) {
    if (ws->finished) return -1;
    if (ws->head.len) {
        if (!ws->connected) return 0; /* wait for backend connect result */
        if (flush_head(ws)) {
            ws->finished = 1;
            return -1;
        }
    }
    if (ws_process_b2c(ws) || flush_b2c(ws)) {
        ws->finished = 1;
        return -1;
    }
    return 0;
}

int ws_client_feed(WsTunnel *ws, const char *data, size_t len) {
    if (!len || ws->finished) return 0;
    if (ws->filtered) {
        if (buffer_append(&ws->in_c2b, data, len) ||
            ws_process_c2b(ws)) {
            ws->finished = 1;
            return -1;
        }
        if (ws->ready && flush_c2b(ws)) {
            ws->finished = 1;
            return -1;
        }
        return 0;
    }
    if (buffer_append(&ws->c2b, data, len)) {
        ws->finished = 1;
        return -1;
    }
    if (ws->ready && flush_c2b(ws)) {
        ws->finished = 1;
        return -1;
    }
    return 0;
}
