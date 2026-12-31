/* Module-registered upstream protocol backend.
 *
 * Connects to a route target, sends protocol bytes built by a module provider
 * (registered via ABI v1.12 register_upstream_protocol), feeds raw upstream
 * bytes into the provider's response decoder, and buffers the decoded
 * HTTP/1.x response for the core response pipeline. Used by optional
 * SCGI/uWSGI/AJP-style modules without adding protocol code to core.
 */
#include "backend.h"
#include "logging.h"
#include "module_sys.h"
#include "resolver.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/un.h>

#define UPSTREAM_MAX_RESPONSE (32u * 1024u * 1024u)

typedef struct Upstream {
    const BackendOps *ops;
    int fd;
    Buffer send;
    Buffer response;
    Address address;
    MfUpstreamProto *proto;
    void *decoder;
    int connected;
    int done;
    int status;
} Upstream;

static int upstream_connect(const Address *address) {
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
    if (a->is_unix) {
        struct sockaddr_un un;
        size_t plen = strlen(a->path);
        if (plen >= sizeof(un.sun_path)) return -1;
        memset(&un, 0, sizeof(un));
        un.sun_family = AF_UNIX;
        memcpy(un.sun_path, a->path, plen + 1);
        fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        if (connect(fd, (struct sockaddr *)&un, sizeof(un)) != 0 &&
            errno != EINPROGRESS && errno != EAGAIN) {
            close(fd);
            return -1;
        }
        return fd;
    }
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
    if (connect(fd, (struct sockaddr *)&addr, addrlen) != 0 &&
        errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    return fd;
}

static void upstream_finish(Upstream *u, int status) {
    if (u->done) return;
    u->done = 1;
    if (!status &&
        (!u->response.len || !u->response.data ||
         u->response.len < 5 || memcmp(u->response.data, "HTTP/", 5) != 0))
        status = 502;
    u->status = status;
    if (u->fd >= 0) {
        close(u->fd);
        u->fd = -1;
    }
}

static int upstream_result(const Upstream *u) {
    if (!u->done) return 0;
    return u->status ? -1 : 1;
}

static int upstream_append_out(Upstream *u, unsigned char *out, size_t out_len,
                               int rc) {
    if (rc != 0) {
        free(out);
        return -1;
    }
    if (out && out_len) {
        if (buffer_append(&u->response, out, out_len) ||
            u->response.len > UPSTREAM_MAX_RESPONSE) {
            free(out);
            return -1;
        }
    }
    free(out);
    return 0;
}

static int upstream_feed(Upstream *u, const unsigned char *in, size_t in_len,
                         int eof) {
    unsigned char *out = NULL;
    size_t out_len = 0;
    int done = 0, rc;
    if (in_len) {
        rc = mf_modules_upstream_response_feed(u->proto, u->decoder, in,
                                               in_len, &out, &out_len,
                                               &done);
        if (upstream_append_out(u, out, out_len, rc) != 0) {
            upstream_finish(u, 502);
            return -1;
        }
        if (done) {
            upstream_finish(u, 0);
            return upstream_result(u);
        }
    }
    if (!eof) return 0;
    out = NULL;
    out_len = 0;
    done = 0;
    rc = mf_modules_upstream_response_eof(u->proto, u->decoder, &out,
                                          &out_len, &done);
    if (upstream_append_out(u, out, out_len, rc) != 0) {
        upstream_finish(u, 502);
        return -1;
    }
    if (!done) {
        upstream_finish(u, 502);
        return -1;
    }
    upstream_finish(u, 0);
    return upstream_result(u);
}

static int upstream_want(const Backend *b) {
    const Upstream *u = (const Upstream *)b;
    if (u->done) return 0;
    if (!u->connected || u->send.len) return BEV_WRITE;
    return BEV_READ;
}

static int upstream_event(Backend *b, int event) {
    Upstream *u = (Upstream *)b;
    if (event == BEV_TIMEOUT) {
        if (u->done) return upstream_result(u);
        upstream_finish(u, 504);
        return upstream_result(u);
    }
    if (event == BEV_FLUSH || event == BEV_RECONNECT) return 0;
    if (u->done) return upstream_result(u);
    if (event == BEV_WRITE) {
        if (!u->connected) {
            int error = 0;
            socklen_t len = sizeof(error);
            getsockopt(u->fd, SOL_SOCKET, SO_ERROR, &error, &len);
            if (error) {
                upstream_finish(u, 502);
                return upstream_result(u);
            }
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
                upstream_finish(u, 502);
                return upstream_result(u);
            }
        }
        return 0;
    }
    if (event == BEV_READ) {
        for (;;) {
            unsigned char buf[16384];
            ssize_t n = read(u->fd, buf, sizeof(buf));
            if (n > 0) {
                int r = upstream_feed(u, buf, (size_t)n, 0);
                if (r != 0 || u->done) return upstream_result(u);
                continue;
            }
            if (n == 0) return upstream_feed(u, NULL, 0, 1);
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            upstream_finish(u, 502);
            return upstream_result(u);
        }
    }
    return 0;
}

static const Buffer *upstream_response(const Backend *b) {
    const Upstream *u = (const Upstream *)b;
    return (u->done && !u->status) ? &u->response : NULL;
}

static int upstream_status(const Backend *b) {
    const Upstream *u = (const Upstream *)b;
    return u->status ? u->status : 502;
}

static int upstream_fd(const Backend *b) {
    return ((const Upstream *)b)->fd;
}

static void upstream_free(Backend *b) {
    Upstream *u = (Upstream *)b;
    if (!u) return;
    if (u->decoder && u->proto)
        mf_modules_upstream_response_close(u->proto, u->decoder);
    if (u->proto) mf_modules_upstream_release(u->proto);
    if (u->fd >= 0) close(u->fd);
    buffer_free(&u->send);
    buffer_free(&u->response);
    free(u);
}

static int upstream_streams(const Backend *b) { (void)b; return 0; }
static int upstream_client_blocked(const Backend *b) { (void)b; return 0; }
static int upstream_finished(const Backend *b) {
    return ((const Upstream *)b)->done;
}

static const BackendOps upstream_ops = {
    .want = upstream_want,
    .event = upstream_event,
    .response = upstream_response,
    .status = upstream_status,
    .fd = upstream_fd,
    .destroy = upstream_free,
    .streams = upstream_streams,
    .client_blocked = upstream_client_blocked,
    .finished = upstream_finished,
    .resp_trailers = NULL,
    .upload_feed = NULL,
    .upload_finish = NULL,
    .upload_feed_decoded = NULL,
    .upload_finish_decoded = NULL,
    .upgrade_ready = NULL,
    .take_upgrade = NULL
};

static char *slice_copy(Slice s) {
    char *p;
    size_t n = (s.p && s.n) ? s.n : 0;
    p = malloc(n + 1);
    if (!p) return NULL;
    if (n) memcpy(p, s.p, n);
    p[n] = 0;
    return p;
}

Backend *backend_create_upstream(const Route *route,
                                 const HttpRequest *request,
                                 const char *raw_headers,
                                 const char *client_addr,
                                 const char *server_addr,
                                 uint16_t server_port,
                                 const char *decoded_path) {
    Upstream *u;
    MfUpstreamProto *proto = NULL;
    mf_upstream_request ureq;
    unsigned char *out = NULL;
    size_t out_len = 0;
    char *method = NULL, *target = NULL, *host = NULL, *query = NULL;
    char *raw_copy = NULL;
    char *qmark;
    int fd;
    memset(&ureq, 0, sizeof(ureq));
    if (!route || !route->upstream_protocol[0]) return NULL;
    if (request->body_incomplete) return NULL;
    u = calloc(1, sizeof(*u));
    if (!u) return NULL;
    u->ops = &upstream_ops;
    u->fd = -1;
    u->address = route->address;
    if (mf_modules_upstream_acquire(route->upstream_protocol, &proto) != 0) {
        free(u);
        return NULL;
    }
    u->proto = proto;
    method = slice_copy(request->method);
    target = slice_copy(request->target);
    host = slice_copy(request->host);
    if (!method || !target || !host) goto fail;
    qmark = strchr(target, '?');
    if (qmark) {
        query = strdup(qmark + 1);
        if (!query) goto fail;
        *qmark = 0;
    } else {
        query = strdup("");
        if (!query) goto fail;
    }
    if (raw_headers) {
        size_t rhl = request->header_len;
        if (!rhl) rhl = strlen(raw_headers);
        raw_copy = malloc(rhl + 1);
        if (!raw_copy) goto fail;
        if (rhl) memcpy(raw_copy, raw_headers, rhl);
        raw_copy[rhl] = 0;
    } else {
        raw_copy = strdup("");
        if (!raw_copy) goto fail;
    }
    ureq.size = sizeof(ureq);
    ureq.version = 1;
    ureq.method = method;
    ureq.target = target; /* target with query removed above */
    if (qmark) {
        size_t tl = strlen(target), ql = strlen(query);
        char *full = malloc(tl + ql + 2);
        if (!full) goto fail;
        memcpy(full, target, tl);
        full[tl] = '?';
        memcpy(full + tl + 1, query, ql + 1);
        free(target);
        target = full;
        ureq.target = target;
    }
    ureq.path = decoded_path ? decoded_path : "";
    ureq.query = query;
    ureq.host = host;
    ureq.client_ip = client_addr ? client_addr : "";
    ureq.server_addr = server_addr ? server_addr : "";
    ureq.server_port = server_port;
    ureq.client_keep_alive = request->keep_alive;
    ureq.raw_headers = raw_copy;
    ureq.raw_headers_len = strlen(raw_copy);
    ureq.body = request->body ? request->body : "";
    ureq.body_len = request->body_len;
    if (mf_modules_upstream_build(proto, &ureq, &out, &out_len) != 0 ||
        !out || !out_len) {
        free(out);
        goto fail;
    }
    if (buffer_append(&u->send, out, out_len)) {
        free(out);
        goto fail;
    }
    free(out);
    out = NULL;
    if (mf_modules_upstream_response_open(proto, &ureq, &u->decoder) != 0)
        goto fail;
    fd = upstream_connect(&route->address);
    if (fd < 0) goto fail;
    u->fd = fd;
    free(method);
    free(target);
    free(host);
    free(query);
    free(raw_copy);
    return (Backend *)u;
fail:
    free(method);
    free(target);
    free(host);
    free(query);
    free(raw_copy);
    upstream_free((Backend *)u);
    return NULL;
}
