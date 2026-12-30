#define _GNU_SOURCE
#include "http_client.h"
#include "hpack.h"
#include "http2.h"
#include "tls_api.h"
#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define HC_DEFAULT_TIMEOUT_MS 10000u
#define HC_IDLE_MAX 16
#define HC_IDLE_TIMEOUT_MS 30000u
#define HC_MAX_HEADER_FIELDS 256
#define HC_MAX_HEADER_LIST (128u * 1024u)
#define HC_MAX_FRAME_PAYLOAD (16u * 1024u * 1024u)

typedef struct HcConn {
    int fd;
    int is_tls;
    int verify;
    int is_h2;
    int no_pool;
    MfTlsClient *tls;
    char host[256];
    char port[16];
    char ca_file[MF_PATH_LEN];
    char key[MF_PATH_LEN + 320];
    uint64_t last_used_ms;
    struct HcConn *next;

    Hpack enc;
    Hpack dec;
    int enc_table_update;   /* peer changed HEADER_TABLE_SIZE: signal next block */
    uint32_t next_stream;
    uint32_t peer_max_frame;
    uint32_t peer_initial_window;
    int64_t conn_window;
    int64_t stream_window;
    Buffer send;
    Buffer recv;
    size_t recv_off;
    int goaway;
    uint32_t goaway_last;
    uint32_t goaway_error;

    /* Active request state (one request per pooled connection at a time). */
    int active;
    uint32_t active_sid;
    int req_end_sent;
    const unsigned char *body_src;
    size_t body_len;
    size_t body_off;
    int resp_headers_done;
    int resp_end;
    int failed;
    int retryable;
    int callback_abort;
    int status;
    char fail_msg[192];
    Buffer hdr_block;
    uint32_t hdr_sid;
    int hdr_wait;
    Buffer body;
    Buffer head;
    mf_http_response *resp;
    const mf_http_callbacks *cb;
} HcConn;

typedef struct {
    char scheme[8];
    int tls;
    int h2;
    int forced_h2;
    char host[256];
    char port[16];
    char authority[320];
    char path[4096];
    size_t path_len;
} ParsedUrl;

static pthread_mutex_t g_hc_mu = PTHREAD_MUTEX_INITIALIZER;
static HcConn *g_hc_idle;
static int g_hc_idle_count;

static uint64_t hc_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

static int hc_is_cancelled(const mf_http_options *opts) {
    if (!opts || !opts->cancel_flag) return 0;
    return __atomic_load_n(&opts->cancel_flag[0], __ATOMIC_ACQUIRE) != 0;
}

static void hc_error(mf_error *err, const char *fmt, ...) {
    va_list ap;
    if (!err) return;
    err->code = -1;
    va_start(ap, fmt);
    vsnprintf(err->message, sizeof(err->message), fmt, ap);
    va_end(ap);
}

static int hc_fail(HcConn *c, int retryable, const char *fmt, ...) {
    va_list ap;
    if (c) {
        c->failed = 1;
        c->retryable = retryable;
        va_start(ap, fmt);
        vsnprintf(c->fail_msg, sizeof(c->fail_msg), fmt, ap);
        va_end(ap);
    }
    return -1;
}

/* 1 = ready, 0 = timeout, -1 = cancelled/error */
static int hc_poll(int fd, int want_write, uint64_t deadline,
                   const mf_http_options *opts) {
    for (;;) {
        uint64_t now = hc_now_ms();
        int timeout;
        struct pollfd pfd;
        int r;
        if (hc_is_cancelled(opts)) return -1;
        if (now >= deadline) return 0;
        timeout = (int)(deadline - now);
        if (opts && opts->cancel_flag && timeout > 50) timeout = 50;
        pfd.fd = fd;
        pfd.events = (short)((want_write ? POLLOUT : POLLIN) | POLLERR | POLLHUP);
        pfd.revents = 0;
        r = poll(&pfd, 1, timeout);
        if (r > 0) return 1;
        if (r == 0) continue;
        if (errno == EINTR) continue;
        return -1;
    }
}

static int hc_connect(const ParsedUrl *pu, uint64_t deadline,
                      const mf_http_options *opts, char *err, size_t errlen) {
    struct addrinfo hints, *res = NULL, *ai;
    int fd = -1, rc;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    rc = getaddrinfo(pu->host, pu->port, &hints, &res);
    if (rc != 0) {
        snprintf(err, errlen, "resolve %.180s: %.60s", pu->host, gai_strerror(rc));
        return -1;
    }
    for (ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
        if (fd < 0) continue;
        {
            int fl = fcntl(fd, F_GETFL, 0);
            if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        }
        rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) break;
        if (errno == EINPROGRESS) {
            int wr = hc_poll(fd, 1, deadline, opts);
            if (wr == 1) {
                int soe = 0;
                socklen_t sl = sizeof(soe);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soe, &sl) == 0 && soe == 0)
                    break;
                errno = soe ? soe : ECONNREFUSED;
            } else if (wr == 0) {
                snprintf(err, errlen, "connect timeout");
                close(fd);
                fd = -1;
                break;
            } else {
                snprintf(err, errlen, hc_is_cancelled(opts) ? "cancelled" : "connect failed");
                close(fd);
                fd = -1;
                break;
            }
        } else {
            snprintf(err, errlen, "connect %.180s:%.12s failed", pu->host, pu->port);
            close(fd);
            fd = -1;
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0 && !err[0]) snprintf(err, errlen, "connect %.180s:%.12s failed", pu->host, pu->port);
    return fd;
}

static int hc_tls_handshake(MfTlsClient *tls, int fd, uint64_t deadline,
                            const mf_http_options *opts, char *err,
                            size_t errlen) {
    for (;;) {
        int r = mf_tls_client_handshake(tls);
        if (r == 0) return 0;
        if (r < 0) {
            snprintf(err, errlen, "TLS handshake failed");
            return -1;
        }
        {
            int wr = hc_poll(fd, mf_tls_client_want_write(tls), deadline, opts);
            if (wr == 1) continue;
            snprintf(err, errlen, wr == 0 ? "TLS handshake timeout" : "cancelled");
            return -1;
        }
    }
}

static int hc_tls_write(MfTlsClient *tls, int fd, const void *data, size_t len,
                        uint64_t deadline, const mf_http_options *opts, char *err,
                        size_t errlen) {
    const unsigned char *p = (const unsigned char *)data;
    size_t off = 0;
    while (off < len) {
        ssize_t n;
        if (hc_is_cancelled(opts)) {
            snprintf(err, errlen, "cancelled");
            return -1;
        }
        n = mf_tls_client_write(tls, p + off, len - off);
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0) {
            snprintf(err, errlen, "TLS write failed");
            return -1;
        }
        {
            int wr = hc_poll(fd, mf_tls_client_want_write(tls), deadline, opts);
            if (wr == 1) continue;
            snprintf(err, errlen, wr == 0 ? "write timeout" : "cancelled");
            return -1;
        }
    }
    return 0;
}

static int hc_tls_read(MfTlsClient *tls, int fd, void *buf, size_t cap,
                       uint64_t deadline, const mf_http_options *opts, char *err,
                       size_t errlen) {
    /* Returns >0 bytes, -2 EOF, -1 error/cancel/timeout (err set). */
    for (;;) {
        ssize_t n;
        if (hc_is_cancelled(opts)) {
            snprintf(err, errlen, "cancelled");
            return -1;
        }
        n = mf_tls_client_read(tls, buf, cap);
        if (n > 0) return (int)n;
        if (n == -2) return -2;
        if (n < 0) {
            snprintf(err, errlen, "TLS read failed");
            return -1;
        }
        {
            int wr = hc_poll(fd, mf_tls_client_want_write(tls), deadline, opts);
            if (wr == 1) continue;
            snprintf(err, errlen, wr == 0 ? "read timeout" : "cancelled");
            return -1;
        }
    }
}

static int hc_plain_write(int fd, const void *data, size_t len,
                          uint64_t deadline, const mf_http_options *opts,
                          char *err, size_t errlen) {
    const unsigned char *p = (const unsigned char *)data;
    size_t off = 0;
    while (off < len) {
        ssize_t n;
        if (hc_is_cancelled(opts)) {
            snprintf(err, errlen, "cancelled");
            return -1;
        }
        n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int wr = hc_poll(fd, 1, deadline, opts);
            if (wr == 1) continue;
            snprintf(err, errlen, wr == 0 ? "write timeout" : "cancelled");
            return -1;
        }
        snprintf(err, errlen, "write failed");
        return -1;
    }
    return 0;
}

static int hc_plain_read(int fd, void *buf, size_t cap, uint64_t deadline,
                         const mf_http_options *opts, char *err,
                         size_t errlen) {
    /* >0 bytes, -2 EOF, -1 error/cancel/timeout */
    for (;;) {
        ssize_t n;
        if (hc_is_cancelled(opts)) {
            snprintf(err, errlen, "cancelled");
            return -1;
        }
        n = recv(fd, buf, cap, 0);
        if (n > 0) return (int)n;
        if (n == 0) return -2;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            int wr = hc_poll(fd, 0, deadline, opts);
            if (wr == 1) continue;
            snprintf(err, errlen, wr == 0 ? "read timeout" : "cancelled");
            return -1;
        }
        snprintf(err, errlen, "read failed");
        return -1;
    }
}

static int hc_url_parse(const char *url, uint32_t flags, ParsedUrl *pu,
                        char *err, size_t errlen) {
    const char *sep, *p, *auth, *auth_end, *rest;
    size_t sl, al;
    int scheme_http2 = 0;
    memset(pu, 0, sizeof(*pu));
    if (!url) {
        snprintf(err, errlen, "missing URL");
        return -1;
    }
    sep = strstr(url, "://");
    if (!sep || sep == url) {
        snprintf(err, errlen, "unsupported URL");
        return -1;
    }
    sl = (size_t)(sep - url);
    if (sl >= sizeof(pu->scheme)) {
        snprintf(err, errlen, "unsupported URL scheme");
        return -1;
    }
    {
        size_t i;
        for (i = 0; i < sl; i++)
            pu->scheme[i] = (char)tolower((unsigned char)url[i]);
        pu->scheme[sl] = 0;
    }
    if (!strcmp(pu->scheme, "http")) {
        pu->tls = 0;
    } else if (!strcmp(pu->scheme, "https")) {
        pu->tls = 1;
    } else if (!strcmp(pu->scheme, "h2c")) {
        pu->tls = 0;
        pu->h2 = 1;
        pu->forced_h2 = 1;
        scheme_http2 = 1;
    } else if (!strcmp(pu->scheme, "h2")) {
        pu->tls = 1;
        pu->h2 = 1;
        pu->forced_h2 = 1;
        scheme_http2 = 1;
    } else {
        snprintf(err, errlen, "unsupported URL scheme");
        return -1;
    }
    if (!scheme_http2 && (flags & MF_HTTP_FLAG_HTTP2)) pu->h2 = 1;
    auth = sep + 3;
    p = auth;
    while (*p && *p != '/' && *p != '?' && *p != '#') p++;
    auth_end = p;
    al = (size_t)(auth_end - auth);
    if (al == 0 || al >= sizeof(pu->host)) {
        snprintf(err, errlen, "invalid URL authority");
        return -1;
    }
    if (al >= sizeof(pu->authority)) {
        snprintf(err, errlen, "URL authority too long");
        return -1;
    }
    memcpy(pu->authority, auth, al);
    pu->authority[al] = 0;
    memcpy(pu->host, auth, al);
    pu->host[al] = 0;
    if (pu->host[0] == '[') {
        char *rb = strchr(pu->host, ']');
        if (!rb) {
            snprintf(err, errlen, "invalid IPv6 authority");
            return -1;
        }
        if (rb[1] == ':') snprintf(pu->port, sizeof(pu->port), "%s", rb + 2);
        memmove(pu->host, pu->host + 1, (size_t)(rb - pu->host));
        pu->host[rb - pu->host - 1] = 0;
    } else {
        char *colon = strrchr(pu->host, ':');
        if (colon && strchr(pu->host, ':') == colon) {
            snprintf(pu->port, sizeof(pu->port), "%s", colon + 1);
            *colon = 0;
        }
    }
    if (!pu->host[0]) {
        snprintf(err, errlen, "empty URL host");
        return -1;
    }
    if (!pu->port[0]) snprintf(pu->port, sizeof(pu->port), pu->tls ? "443" : "80");
    rest = auth_end;
    {
        const char *frag = strchr(rest, '#');
        const char *end = frag ? frag : rest + strlen(rest);
        size_t rl = (size_t)(end - rest);
        if (rl == 0) {
            pu->path[0] = '/';
            pu->path[1] = 0;
            pu->path_len = 1;
        } else if (rest[0] == '?') {
            if (rl + 2 > sizeof(pu->path)) {
                snprintf(err, errlen, "URL path too long");
                return -1;
            }
            pu->path[0] = '/';
            memcpy(pu->path + 1, rest, rl);
            pu->path[rl + 1] = 0;
            pu->path_len = rl + 1;
        } else {
            if (rl + 1 > sizeof(pu->path)) {
                snprintf(err, errlen, "URL path too long");
                return -1;
            }
            memcpy(pu->path, rest, rl);
            pu->path[rl] = 0;
            pu->path_len = rl;
        }
    }
    return 0;
}

/* ---------- HTTP/2 connection lifecycle and pool ---------- */

static void hc_conn_free(HcConn *c) {
    if (!c) return;
    if (c->tls) mf_tls_client_free(c->tls);
    if (c->fd >= 0) close(c->fd);
    hpack_destroy(&c->enc);
    hpack_destroy(&c->dec);
    buffer_free(&c->send);
    buffer_free(&c->recv);
    buffer_free(&c->hdr_block);
    buffer_free(&c->body);
    buffer_free(&c->head);
    free(c);
}

static void hc_conn_make_key(HcConn *c) {
    snprintf(c->key, sizeof(c->key), "%s|%d|%s|%s|%s",
             c->is_tls ? "h2" : "h2c", c->verify, c->host, c->port,
             c->is_tls ? c->ca_file : "");
}

static HcConn *hc_pool_take(const char *key, uint64_t now, HcConn **to_free) {
    HcConn *found = NULL;
    HcConn **pp;
    *to_free = NULL;
    pthread_mutex_lock(&g_hc_mu);
    pp = &g_hc_idle;
    while (*pp) {
        HcConn *c = *pp;
        if (now - c->last_used_ms > HC_IDLE_TIMEOUT_MS) {
            *pp = c->next;
            c->next = *to_free;
            *to_free = c;
            g_hc_idle_count--;
            continue;
        }
        if (!strcmp(c->key, key)) {
            found = c;
            *pp = c->next;
            g_hc_idle_count--;
            found->next = NULL;
            break;
        }
        pp = &c->next;
    }
    pthread_mutex_unlock(&g_hc_mu);
    return found;
}

static void hc_pool_put(HcConn *c) {
    HcConn *to_free = NULL;
    c->last_used_ms = hc_now_ms();
    pthread_mutex_lock(&g_hc_mu);
    c->next = g_hc_idle;
    g_hc_idle = c;
    g_hc_idle_count++;
    while (g_hc_idle_count > HC_IDLE_MAX) {
        HcConn **pp = &g_hc_idle;
        while (*pp && (*pp)->next) pp = &(*pp)->next;
        if (*pp) {
            HcConn *tail = *pp;
            *pp = NULL;
            tail->next = to_free;
            to_free = tail;
            g_hc_idle_count--;
        } else break;
    }
    pthread_mutex_unlock(&g_hc_mu);
    while (to_free) {
        HcConn *n = to_free->next;
        hc_conn_free(to_free);
        to_free = n;
    }
}

void mf_http_client_cleanup(void) {
    HcConn *list;
    pthread_mutex_lock(&g_hc_mu);
    list = g_hc_idle;
    g_hc_idle = NULL;
    g_hc_idle_count = 0;
    pthread_mutex_unlock(&g_hc_mu);
    while (list) {
        HcConn *n = list->next;
        hc_conn_free(list);
        list = n;
    }
}

static int hc_conn_flush(HcConn *c, uint64_t deadline,
                         const mf_http_options *opts, char *err,
                         size_t errlen) {
    int rc;
    if (!c->send.len) return 0;
    if (c->is_tls)
        rc = hc_tls_write(c->tls, c->fd, c->send.data, c->send.len,
                          deadline, opts, err, errlen);
    else
        rc = hc_plain_write(c->fd, c->send.data, c->send.len,
                            deadline, opts, err, errlen);
    if (rc == 0) c->send.len = 0;
    return rc;
}

static HcConn *hc_conn_create(const ParsedUrl *pu, uint32_t flags,
                              const mf_http_options *opts, uint64_t deadline,
                              HcConn **free_list, char *err, size_t errlen) {
    HcConn *c = calloc(1, sizeof(*c));
    int fd;
    if (!c) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    c->fd = -1;
    c->verify = (flags & MF_HTTP_FLAG_INSECURE) ? 0 : 1;
    c->is_tls = pu->tls;
    c->is_h2 = 1;
    c->no_pool = (flags & MF_HTTP_FLAG_NO_POOL) ? 1 : 0;
    snprintf(c->host, sizeof(c->host), "%s", pu->host);
    snprintf(c->port, sizeof(c->port), "%s", pu->port);
    if (opts && opts->ca_file) snprintf(c->ca_file, sizeof(c->ca_file), "%s", opts->ca_file);
    hc_conn_make_key(c);
    fd = hc_connect(pu, deadline, opts, err, errlen);
    if (fd < 0) {
        free(c);
        return NULL;
    }
    c->fd = fd;
    if (pu->tls) {
        char terr[192] = "";
        c->tls = mf_tls_client_new(fd, pu->host, c->verify, c->ca_file,
                                   terr, sizeof(terr));
        if (!c->tls) {
            snprintf(err, errlen, "TLS init: %s", terr);
            hc_conn_free(c);
            return NULL;
        }
        if (mf_tls_client_set_alpn(c->tls, "h2") != 0) {
            snprintf(err, errlen, "TLS ALPN init failed");
            hc_conn_free(c);
            return NULL;
        }
        if (hc_tls_handshake(c->tls, fd, deadline, opts, err, errlen) != 0) {
            hc_conn_free(c);
            return NULL;
        }
        if (!mf_tls_client_alpn(c->tls) ||
            strcmp(mf_tls_client_alpn(c->tls), "h2") != 0) {
            snprintf(err, errlen, "server did not negotiate ALPN h2");
            hc_conn_free(c);
            return NULL;
        }
    }
    hpack_init(&c->enc, 4096);
    hpack_init(&c->dec, 4096);
    c->next_stream = 1;
    c->peer_max_frame = H2_DEFAULT_MAX_FRAME_SIZE;
    c->peer_initial_window = H2_DEFAULT_WINDOW_SIZE;
    c->conn_window = H2_DEFAULT_WINDOW_SIZE;
    c->stream_window = H2_DEFAULT_WINDOW_SIZE;
    if (buffer_append(&c->send, H2_PREFACE, H2_PREFACE_LEN)) {
        snprintf(err, errlen, "out of memory");
        hc_conn_free(c);
        return NULL;
    }
    {
        uint16_t ids[1] = { H2_SETTINGS_ENABLE_PUSH };
        uint32_t vals[1] = { 0 };
        if (http2_pack_settings(&c->send, ids, vals, 1) != 0 ||
            hc_conn_flush(c, deadline, opts, err, errlen) != 0) {
            if (!err[0]) snprintf(err, errlen, "failed to send HTTP/2 preface");
            hc_conn_free(c);
            return NULL;
        }
    }
    *free_list = NULL;
    return c;
}

/* ---------- HTTP/2 frame/response processing ---------- */

static const char *hc_reason(int status) {
    switch (status) {
    case 200: return "OK";
    case 201: return "Created";
    case 202: return "Accepted";
    case 204: return "No Content";
    case 206: return "Partial Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 303: return "See Other";
    case 304: return "Not Modified";
    case 307: return "Temporary Redirect";
    case 308: return "Permanent Redirect";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 408: return "Request Timeout";
    case 413: return "Payload Too Large";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    case 504: return "Gateway Timeout";
    default: return "Status";
    }
}

static int hc_decode_status(const HHeader *hdrs, size_t cnt, int *status) {
    size_t i;
    int st = -1;
    for (i = 0; i < cnt; i++) {
        if (!strcmp(hdrs[i].name, ":status") && hdrs[i].value_len == 3) {
            const char *v = hdrs[i].value;
            if (v[0] < '1' || v[0] > '5' ||
                v[1] < '0' || v[1] > '9' ||
                v[2] < '0' || v[2] > '9')
                return -1;
            st = (v[0] - '0') * 100 + (v[1] - '0') * 10 + (v[2] - '0');
        }
    }
    if (st < 0) return -1;
    *status = st;
    return 0;
}

static int hc_finish_headers(HcConn *c, const unsigned char *block, size_t len,
                             int end_stream) {
    HHeader hdrs[HC_MAX_HEADER_FIELDS];
    size_t cnt = 0, i;
    if (hpack_decode(&c->dec, block, len, hdrs, HC_MAX_HEADER_FIELDS, &cnt,
                     HC_MAX_HEADER_LIST) != 0) {
        hpack_headers_free(hdrs, cnt);
        return hc_fail(c, 0, "HPACK decode failed");
    }
    if (!c->resp_headers_done) {
        int status = 0;
        if (hc_decode_status(hdrs, cnt, &status) != 0) {
            hpack_headers_free(hdrs, cnt);
            return hc_fail(c, 0, "malformed HTTP/2 response status");
        }
        if (status >= 100 && status < 200) {
            hpack_headers_free(hdrs, cnt);
            if (end_stream) return hc_fail(c, 0, "informational response ended stream");
            return 0;
        }
        c->status = status;
        if (c->resp) c->resp->status = status;
        if (c->cb && c->cb->on_status && c->cb->on_status(c->cb->arg, status) != 0) {
            c->callback_abort = 1;
            hpack_headers_free(hdrs, cnt);
            return hc_fail(c, 0, "cancelled by callback");
        }
        buffer_clear(&c->head);
        if (buffer_printf(&c->head, "HTTP/1.1 %d %s\r\n", status,
                          hc_reason(status)) != 0) {
            hpack_headers_free(hdrs, cnt);
            return hc_fail(c, 0, "out of memory");
        }
        for (i = 0; i < cnt; i++) {
            if (hdrs[i].name[0] == ':') continue;
            if (buffer_append(&c->head, hdrs[i].name, hdrs[i].name_len) ||
                buffer_append(&c->head, ": ", 2) ||
                buffer_append(&c->head, hdrs[i].value, hdrs[i].value_len) ||
                buffer_append(&c->head, "\r\n", 2)) {
                hpack_headers_free(hdrs, cnt);
                return hc_fail(c, 0, "out of memory");
            }
            if (c->cb && c->cb->on_header &&
                c->cb->on_header(c->cb->arg, hdrs[i].name, hdrs[i].name_len,
                                 hdrs[i].value, hdrs[i].value_len) != 0) {
                c->callback_abort = 1;
                hpack_headers_free(hdrs, cnt);
                return hc_fail(c, 0, "cancelled by callback");
            }
        }
        if (buffer_append(&c->head, "\r\n", 2)) {
            hpack_headers_free(hdrs, cnt);
            return hc_fail(c, 0, "out of memory");
        }
        if (c->resp) {
            free(c->resp->headers);
            c->resp->headers = malloc(c->head.len + 1);
            if (!c->resp->headers) {
                hpack_headers_free(hdrs, cnt);
                return hc_fail(c, 0, "out of memory");
            }
            memcpy(c->resp->headers, c->head.data ? c->head.data : "",
                   c->head.len);
            c->resp->headers[c->head.len] = 0;
            c->resp->headers_len = c->head.len;
        }
        c->resp_headers_done = 1;
        if (end_stream) c->resp_end = 1;
    } else {
        /* Trailer section. */
        for (i = 0; i < cnt; i++) {
            if (hdrs[i].name[0] == ':') {
                hpack_headers_free(hdrs, cnt);
                return hc_fail(c, 0, "pseudo-header in trailers");
            }
            if (c->cb && c->cb->on_trailer &&
                c->cb->on_trailer(c->cb->arg, hdrs[i].name, hdrs[i].name_len,
                                  hdrs[i].value, hdrs[i].value_len) != 0) {
                c->callback_abort = 1;
                hpack_headers_free(hdrs, cnt);
                return hc_fail(c, 0, "cancelled by callback");
            }
        }
        if (end_stream) c->resp_end = 1;
    }
    hpack_headers_free(hdrs, cnt);
    return 0;
}

static int hc_handle_headers(HcConn *c, uint8_t type, uint8_t flags,
                             uint32_t sid, const unsigned char *pl,
                             size_t plen) {
    size_t off = 0, pad = 0;
    int end_headers = (flags & H2_FLAG_END_HEADERS) != 0;
    int end_stream = (flags & H2_FLAG_END_STREAM) != 0;
    if (sid != c->active_sid || sid == 0) return 0;
    if (type == H2_FRAME_HEADERS) {
        if (c->hdr_wait) return hc_fail(c, 0, "HEADERS while expecting CONTINUATION");
        buffer_clear(&c->hdr_block);
        c->hdr_sid = sid;
        if (flags & H2_FLAG_PADDED) {
            if (plen < 1) return hc_fail(c, 0, "bad HEADERS padding");
            pad = pl[0];
            off = 1;
        }
        if (flags & H2_FLAG_PRIORITY) {
            if (plen - off < 5) return hc_fail(c, 0, "bad HEADERS priority");
            off += 5;
        }
        if (off + pad > plen) return hc_fail(c, 0, "bad HEADERS length");
        pl += off;
        plen -= off + pad;
    } else {
        if (!c->hdr_wait || c->hdr_sid != sid)
            return hc_fail(c, 0, "unexpected CONTINUATION");
        if (flags & H2_FLAG_PADDED) return hc_fail(c, 0, "padded CONTINUATION");
    }
    if (buffer_append(&c->hdr_block, pl, plen)) return hc_fail(c, 0, "out of memory");
    if (!end_headers) {
        c->hdr_wait = 1;
        return 0;
    }
    c->hdr_wait = 0;
    if (hc_finish_headers(c, (const unsigned char *)c->hdr_block.data,
                          c->hdr_block.len, end_stream) != 0)
        return -1;
    return 0;
}

static int hc_handle_data(HcConn *c, uint8_t flags, uint32_t sid,
                          const unsigned char *pl, size_t plen) {
    size_t off = 0, pad = 0, dlen;
    const unsigned char *data;
    if (sid == 0) return hc_fail(c, 0, "DATA on stream 0");
    if (sid != c->active_sid) return 0;
    if (!c->resp_headers_done) return hc_fail(c, 0, "DATA before response HEADERS");
    if (flags & H2_FLAG_PADDED) {
        if (plen < 1) return hc_fail(c, 0, "bad DATA padding");
        pad = pl[0];
        off = 1;
    }
    if (off + pad > plen) return hc_fail(c, 0, "bad DATA length");
    data = pl + off;
    dlen = plen - off - pad;
    if (dlen) {
        if (c->cb && c->cb->on_body) {
            if (c->cb->on_body(c->cb->arg, data, dlen) != 0) {
                c->callback_abort = 1;
                return hc_fail(c, 0, "cancelled by callback");
            }
        } else if (buffer_append(&c->body, data, dlen)) {
            return hc_fail(c, 0, "out of memory");
        }
    }
    /* We consumed the whole frame payload; replenish both windows. */
    if (plen > 0) {
        if (http2_pack_window_update(&c->send, 0, (uint32_t)plen) ||
            http2_pack_window_update(&c->send, c->active_sid, (uint32_t)plen))
            return hc_fail(c, 0, "out of memory");
    }
    if (flags & H2_FLAG_END_STREAM) c->resp_end = 1;
    return 0;
}

static int hc_handle_frame(HcConn *c, uint8_t type, uint8_t flags,
                           uint32_t sid, const unsigned char *pl, size_t plen) {
    switch (type) {
    case H2_FRAME_SETTINGS: {
        size_t off;
        if (sid != 0) return hc_fail(c, 0, "SETTINGS on nonzero stream");
        if (flags & H2_FLAG_ACK) return 0;
        if (plen % 6) return hc_fail(c, 0, "malformed SETTINGS");
        for (off = 0; off + 6 <= plen; off += 6) {
            uint16_t id = (uint16_t)((pl[off] << 8) | pl[off + 1]);
            uint32_t val = ((uint32_t)pl[off + 2] << 24) |
                           ((uint32_t)pl[off + 3] << 16) |
                           ((uint32_t)pl[off + 4] << 8) | pl[off + 5];
            switch (id) {
            case H2_SETTINGS_HEADER_TABLE_SIZE: {
                size_t lim = val > 4096 ? 4096 : val;
                if (lim != c->enc.max_size) {
                    hpack_set_max_table_size(&c->enc, lim);
                    c->enc.max_size = lim;
                    c->enc_table_update = 1;
                }
                break;
            }
            case H2_SETTINGS_INITIAL_WINDOW_SIZE: {
                int64_t delta;
                if (val > H2_MAX_WINDOW_SIZE)
                    return hc_fail(c, 0, "invalid SETTINGS window");
                delta = (int64_t)val - (int64_t)c->peer_initial_window;
                c->stream_window += delta;
                c->peer_initial_window = val;
                break;
            }
            case H2_SETTINGS_MAX_FRAME_SIZE:
                if (val < H2_DEFAULT_MAX_FRAME_SIZE || val > H2_MAX_FRAME_SIZE_LIMIT)
                    return hc_fail(c, 0, "invalid SETTINGS max frame");
                c->peer_max_frame = val;
                break;
            default:
                break;
            }
        }
        if (http2_pack_frame(&c->send, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0,
                             NULL, 0))
            return hc_fail(c, 0, "out of memory");
        return 0;
    }
    case H2_FRAME_PING:
        if (sid != 0 || plen != 8) return hc_fail(c, 0, "malformed PING");
        if (!(flags & H2_FLAG_ACK) && http2_pack_ping(&c->send, 1, pl))
            return hc_fail(c, 0, "out of memory");
        return 0;
    case H2_FRAME_WINDOW_UPDATE: {
        uint32_t inc;
        if (plen != 4) return hc_fail(c, 0, "malformed WINDOW_UPDATE");
        inc = ((uint32_t)(pl[0] & 0x7fu) << 24) |
              ((uint32_t)pl[1] << 16) | ((uint32_t)pl[2] << 8) | pl[3];
        if (inc == 0) return hc_fail(c, 0, "zero WINDOW_UPDATE");
        if (sid == 0) {
            if ((uint64_t)c->conn_window + inc > H2_MAX_WINDOW_SIZE)
                return hc_fail(c, 0, "connection window overflow");
            c->conn_window += inc;
        } else if (sid == c->active_sid) {
            if (c->stream_window + (int64_t)inc > H2_MAX_WINDOW_SIZE)
                return hc_fail(c, 0, "stream window overflow");
            c->stream_window += inc;
        }
        return 0;
    }
    case H2_FRAME_HEADERS:
    case H2_FRAME_CONTINUATION:
        return hc_handle_headers(c, type, flags, sid, pl, plen);
    case H2_FRAME_DATA:
        return hc_handle_data(c, flags, sid, pl, plen);
    case H2_FRAME_RST_STREAM: {
        uint32_t ec;
        if (plen != 4) return hc_fail(c, 0, "malformed RST_STREAM");
        ec = ((uint32_t)pl[0] << 24) | ((uint32_t)pl[1] << 16) |
             ((uint32_t)pl[2] << 8) | pl[3];
        if (sid == c->active_sid) {
            int retry = !c->resp_headers_done &&
                        !c->cb &&
                        (ec == H2_ERR_REFUSED_STREAM || ec == H2_ERR_CANCEL);
            return hc_fail(c, retry, "HTTP/2 stream reset (error %u)", ec);
        }
        return 0;
    }
    case H2_FRAME_GOAWAY: {
        uint32_t last, ec;
        if (plen < 8) return hc_fail(c, 0, "malformed GOAWAY");
        last = ((uint32_t)(pl[0] & 0x7fu) << 24) |
               ((uint32_t)pl[1] << 16) | ((uint32_t)pl[2] << 8) | pl[3];
        ec = ((uint32_t)pl[4] << 24) | ((uint32_t)pl[5] << 16) |
             ((uint32_t)pl[6] << 8) | pl[7];
        c->goaway = 1;
        c->goaway_last = last;
        c->goaway_error = ec;
        if (c->active) {
            if (c->active_sid > last) {
                int retry = !c->resp_headers_done && !c->cb;
                return hc_fail(c, retry,
                               "HTTP/2 GOAWAY before stream start (last=%u)", last);
            }
            if (ec != H2_ERR_NO_ERROR) {
                int retry = !c->resp_headers_done && !c->cb;
                return hc_fail(c, retry, "HTTP/2 GOAWAY error %u", ec);
            }
        }
        return 0;
    }
    case H2_FRAME_PUSH_PROMISE:
        return hc_fail(c, 0, "unexpected HTTP/2 PUSH_PROMISE");
    default:
        return 0;
    }
}

static int hc_process_frames(HcConn *c) {
    while (!c->failed && c->recv.len - c->recv_off >= H2_FRAME_HEADER_LEN) {
        const unsigned char *p = (const unsigned char *)c->recv.data +
                                 c->recv_off;
        uint32_t plen = ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
        uint8_t type = p[3], flags = p[4];
        uint32_t sid = ((uint32_t)(p[5] & 0x7fu) << 24) |
                       ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 8) | p[8];
        if (plen > HC_MAX_FRAME_PAYLOAD) {
            hc_fail(c, 0, "HTTP/2 frame too large");
            break;
        }
        if (c->recv.len - c->recv_off < (size_t)9 + plen) break;
        if (hc_handle_frame(c, type, flags, sid, p + 9, plen) != 0) break;
        c->recv_off += (size_t)9 + plen;
    }
    if (c->recv_off && c->recv_off <= c->recv.len) {
        size_t rem = c->recv.len - c->recv_off;
        if (rem) memmove(c->recv.data, c->recv.data + c->recv_off, rem);
        c->recv.len = rem;
        c->recv_off = 0;
        if (c->recv.data) c->recv.data[c->recv.len] = 0;
    }
    return c->failed ? -1 : 0;
}

static int hc_read_more(HcConn *c, uint64_t deadline,
                        const mf_http_options *opts, char *err,
                        size_t errlen) {
    int n;
    if (buffer_reserve(&c->recv, 16384)) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    {
        size_t cap = c->recv.cap - c->recv.len - 1;
        if (cap == 0) {
            if (buffer_reserve(&c->recv, 16384)) {
                snprintf(err, errlen, "out of memory");
                return -1;
            }
            cap = c->recv.cap - c->recv.len - 1;
        }
        if (c->is_tls)
            n = hc_tls_read(c->tls, c->fd, c->recv.data + c->recv.len, cap,
                            deadline, opts, err, errlen);
        else
            n = hc_plain_read(c->fd, c->recv.data + c->recv.len, cap,
                              deadline, opts, err, errlen);
    }
    if (n > 0) {
        c->recv.len += (size_t)n;
        c->recv.data[c->recv.len] = 0;
        return 1;
    }
    return n; /* -1, -2 EOF */
}

static int hc_pump_request_body(HcConn *c) {
    if (c->req_end_sent) return 0;
    while (c->body_off < c->body_len) {
        size_t chunk = c->body_len - c->body_off;
        if (c->conn_window <= 0 || c->stream_window <= 0)
            return 0; /* wait for WINDOW_UPDATE */
        if (chunk > c->peer_max_frame) chunk = c->peer_max_frame;
        if ((int64_t)chunk > c->conn_window) chunk = (size_t)c->conn_window;
        if ((int64_t)chunk > c->stream_window) chunk = (size_t)c->stream_window;
        if (chunk == 0) return 0;
        if (http2_pack_frame(&c->send, H2_FRAME_DATA, 0, c->active_sid,
                             c->body_src + c->body_off, chunk))
            return hc_fail(c, 0, "out of memory");
        c->body_off += chunk;
        c->conn_window -= (int64_t)chunk;
        c->stream_window -= (int64_t)chunk;
    }
    if (http2_pack_frame(&c->send, H2_FRAME_DATA, H2_FLAG_END_STREAM,
                         c->active_sid, NULL, 0))
        return hc_fail(c, 0, "out of memory");
    c->req_end_sent = 1;
    return 0;
}

static void hc_try_rst(HcConn *c, uint32_t sid, uint32_t code) {
    Buffer tmp = {0};
    if (!c || c->fd < 0 || sid == 0) return;
    if (http2_pack_rst_stream(&tmp, sid, code) == 0) {
        if (c->is_tls)
            (void)mf_tls_client_write(c->tls, tmp.data, tmp.len);
        else
            (void)send(c->fd, tmp.data, tmp.len, MSG_NOSIGNAL | MSG_DONTWAIT);
    }
    buffer_free(&tmp);
}

static int hc_pack_headers(HcConn *c, uint32_t sid, int end_stream,
                           const HpackField *fields, size_t nf) {
    Buffer block = {0};
    size_t off = 0;
    int first = 1, rc = -1;
    if (c->enc_table_update) {
        if (hpack_encode_table_size(&block, c->enc.max_size)) goto done;
        c->enc_table_update = 0;
    }
    if (hpack_encode(&block, &c->enc, fields, nf, 1)) goto done;
    while (first || off < block.len) {
        size_t n = block.len - off;
        uint8_t flags = 0;
        uint8_t type = first ? H2_FRAME_HEADERS : H2_FRAME_CONTINUATION;
        if (n > c->peer_max_frame) n = c->peer_max_frame;
        if (first && end_stream) flags |= H2_FLAG_END_STREAM;
        if (off + n == block.len) flags |= H2_FLAG_END_HEADERS;
        if (http2_pack_frame(&c->send, type, flags, sid,
                             block.data ? block.data + off : NULL, n))
            goto done;
        off += n;
        first = 0;
    }
    rc = 0;
done:
    buffer_free(&block);
    return rc;
}

static int hc_send_request_on_conn(HcConn *c, const char *method,
                                   const ParsedUrl *pu,
                                   const char **headers, size_t nheaders,
                                   const void *body, size_t body_len,
                                   const mf_http_options *opts,
                                   mf_http_response *resp, uint64_t deadline,
                                   char *err, size_t errlen) {
    HpackField fields[HC_MAX_HEADER_FIELDS];
    char *owned[HC_MAX_HEADER_FIELDS];
    size_t nf = 0, i, nh = 0;
    char clbuf[32];
    char uabuf[64];
    int has_cl = 0;
    uint32_t sid;
    int rc = -1;
    memset(owned, 0, sizeof(owned));
    c->resp = resp;
    c->cb = opts ? opts->callbacks : NULL;
    c->active = 1;
    c->resp_headers_done = 0;
    c->resp_end = 0;
    c->failed = 0;
    c->retryable = 0;
    c->callback_abort = 0;
    c->status = 0;
    c->fail_msg[0] = 0;
    c->hdr_block.len = 0;
    c->body.len = 0;
    c->head.len = 0;
    c->hdr_wait = 0;
    c->hdr_sid = 0;
    c->body_src = body ? (const unsigned char *)body : NULL;
    c->body_len = body_len;
    c->body_off = 0;
    c->req_end_sent = 0;
    c->stream_window = (int64_t)c->peer_initial_window;
    sid = c->next_stream;
    if (sid == 0 || sid > 0x7fffffffu) {
        snprintf(err, errlen, "HTTP/2 stream id exhausted");
        return -1;
    }
    c->active_sid = sid;
    c->next_stream += 2;

    fields[nf++] = (HpackField){ ":method", 7, method, strlen(method), 0 };
    fields[nf++] = (HpackField){ ":scheme", 7, pu->tls ? "https" : "http",
                                 pu->tls ? 5 : 4, 0 };
    fields[nf++] = (HpackField){ ":path", 5, pu->path, pu->path_len, 0 };
    fields[nf++] = (HpackField){ ":authority", 10, pu->authority,
                                 strlen(pu->authority), 0 };
    for (i = 0; i < nheaders && headers && headers[i]; i++) {
        const char *h = headers[i];
        const char *colon = strchr(h, ':');
        const char *ne, *vs, *ve;
        char *name;
        size_t nl, vl, k;
        if (!colon || colon == h) continue;
        ne = colon;
        while (ne > h && (ne[-1] == ' ' || ne[-1] == '\t')) ne--;
        vs = colon + 1;
        while (*vs == ' ' || *vs == '\t') vs++;
        ve = h + strlen(h);
        while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\r' ||
                           ve[-1] == '\n' || ve[-1] == '\t')) ve--;
        nl = (size_t)(ne - h);
        vl = (size_t)(ve - vs);
        if (nl == 0 || nl > 128) continue;
        name = malloc(nl + 1);
        if (!name) {
            snprintf(err, errlen, "out of memory encoding HTTP/2 headers");
            goto done;
        }
        for (k = 0; k < nl; k++) name[k] = (char)tolower((unsigned char)h[k]);
        name[nl] = 0;
        /* Reject or skip connection-specific fields. */
        if (!strcmp(name, "connection") || !strcmp(name, "keep-alive") ||
            !strcmp(name, "proxy-connection") || !strcmp(name, "transfer-encoding") ||
            !strcmp(name, "upgrade") || !strcmp(name, "host") ||
            name[0] == ':') {
            free(name);
            continue;
        }
        if (!strcmp(name, "te") &&
            !(vl == 8 && !strncasecmp(vs, "trailers", 8))) {
            free(name);
            continue;
        }
        if (!strcmp(name, "content-length")) has_cl = 1;
        if (nf >= HC_MAX_HEADER_FIELDS - 2) {
            free(name);
            snprintf(err, errlen, "too many headers");
            goto done;
        }
        owned[nh++] = name;
        fields[nf++] = (HpackField){ name, nl, vs, vl, 0 };
    }
    if (body_len > 0 && body && !has_cl) {
        snprintf(clbuf, sizeof(clbuf), "%zu", body_len);
        fields[nf++] = (HpackField){ "content-length", 14, clbuf,
                                     strlen(clbuf), 0 };
    }
    {
        const char ua[] = "arremon-module-http-client";
        snprintf(uabuf, sizeof(uabuf), "%s", ua);
        fields[nf++] = (HpackField){ "user-agent", 10, uabuf, strlen(uabuf), 0 };
    }

    if (hc_pack_headers(c, sid, body_len == 0 || !body, fields, nf) != 0) {
        snprintf(err, errlen, "out of memory encoding HTTP/2 headers");
        goto done;
    }
    if (body_len == 0 || !body) c->req_end_sent = 1;

    for (;;) {
        int mr;
        if (hc_is_cancelled(opts)) {
            snprintf(err, errlen, "cancelled");
            goto done;
        }
        if (hc_now_ms() >= deadline) {
            snprintf(err, errlen, "timeout");
            goto done;
        }
        if (c->send.len) {
            if (hc_conn_flush(c, deadline, opts, err, errlen) != 0) {
                c->failed = 1;
                if (!c->fail_msg[0] && err[0])
                    snprintf(c->fail_msg, sizeof(c->fail_msg), "%.*s",
                             (int)(sizeof(c->fail_msg) - 1), err);
                break;
            }
        }
        if (!c->req_end_sent) {
            if (hc_pump_request_body(c) != 0) break;
            if (c->send.len) continue;
        }
        if (c->failed || c->resp_end) break;
        if (hc_process_frames(c) != 0) break;
        if (c->failed || c->resp_end) break;
        if (c->send.len) continue;
        if (!c->req_end_sent) {
            if (hc_pump_request_body(c) != 0) break;
            if (c->send.len) continue;
        }
        mr = hc_read_more(c, deadline, opts, c->fail_msg,
                          sizeof(c->fail_msg));
        if (mr <= 0) {
            if (mr == -1) {
                if (!c->fail_msg[0])
                    snprintf(c->fail_msg, sizeof(c->fail_msg), "read error");
                c->failed = 1;
                c->retryable = !c->resp_headers_done && !c->cb &&
                               !strstr(c->fail_msg, "cancelled") &&
                               !strstr(c->fail_msg, "timeout");
            } else {
                c->failed = 1;
                c->retryable = !c->resp_headers_done && !c->cb;
                snprintf(c->fail_msg, sizeof(c->fail_msg), "connection closed");
            }
            break;
        }
    }
    if (!c->failed && c->resp_end && c->send.len) {
        /* Best-effort flush of final WINDOW_UPDATE/ACK frames; never lose a
         * completed response if the connection becomes non-reusable. */
        char ferr[96] = "";
        if (hc_conn_flush(c, hc_now_ms() + 100, NULL, ferr, sizeof(ferr)) != 0)
            c->goaway = 1;
    }
    if (!c->failed && c->resp_end) {
        if (!c->resp_headers_done) {
            hc_fail(c, 0, "stream ended without response headers");
        } else if (c->resp && !(c->cb && c->cb->on_body)) {
            if (c->body.len) {
                c->resp->body = malloc(c->body.len);
                if (!c->resp->body)
                    hc_fail(c, 0, "out of memory");
                else {
                    memcpy(c->resp->body, c->body.data, c->body.len);
                    c->resp->body_len = c->body.len;
                }
            }
        }
    }
    if (c->failed) rc = -1;
    else rc = 0;
    if (c->failed && err[0] == 0 && c->fail_msg[0])
        snprintf(err, errlen, "%s", c->fail_msg);
done:
    for (i = 0; i < nh; i++) free(owned[i]);
    if (rc != 0) {
        if (c->callback_abort || strstr(err, "cancelled") ||
            strstr(err, "timeout"))
            hc_try_rst(c, sid, H2_ERR_CANCEL);
        if (resp) {
            free(resp->headers);
            free(resp->body);
            memset(resp, 0, sizeof(*resp));
        }
    }
    c->active = 0;
    return rc;
}

/* ---------- public entry ---------- */

mf_status mf_http_client_request(const char *method, const char *url,
                                const char **headers, size_t nheaders,
                                const void *body, size_t body_len,
                                const mf_http_options *opts,
                                mf_http_response *resp, mf_error *err) {
    ParsedUrl pu;
    char errbuf[256] = "";
    uint64_t deadline, now;
    uint32_t flags = opts ? opts->flags : 0;
    uint32_t timeout_ms = opts && opts->timeout_ms ? opts->timeout_ms : HC_DEFAULT_TIMEOUT_MS;
    int was_pooled = 0, retried = 0;
    if (!method || !url || !resp) return MF_STATUS_ERR;
    memset(resp, 0, sizeof(*resp));
    if (err) { err->code = 0; err->message[0] = 0; }
    if (!strncasecmp(url, "http://", 7) || !strncasecmp(url, "https://", 8) ||
        !strncasecmp(url, "h2://", 5) || !strncasecmp(url, "h2c://", 6)) {
        /* supported schemes */
    } else {
        hc_error(err, "unsupported URL");
        return MF_STATUS_ERR;
    }
    if (hc_url_parse(url, flags, &pu, errbuf, sizeof(errbuf)) != 0) {
        hc_error(err, "%s", errbuf);
        return MF_STATUS_ERR;
    }
    deadline = hc_now_ms() + (uint64_t)timeout_ms;
    if (!pu.h2) {
        hc_error(err, "HTTP/1.1 URL routed to HTTP/2 client");
        return MF_STATUS_ERR;
    }
    for (;;) {
        HcConn *c = NULL, *to_free = NULL;
        char key[sizeof(((HcConn *)0)->key)];
        int no_pool = (flags & MF_HTTP_FLAG_NO_POOL) != 0;
        memset(key, 0, sizeof(key));
        snprintf(key, sizeof(key), "%s|%d|%s|%s|%s",
                 pu.tls ? "h2" : "h2c",
                 (flags & MF_HTTP_FLAG_INSECURE) ? 0 : 1,
                 pu.host, pu.port,
                 (opts && opts->ca_file) ? opts->ca_file : "");
        now = hc_now_ms();
        if (!no_pool) c = hc_pool_take(key, now, &to_free);
        while (to_free) {
            HcConn *n = to_free->next;
            hc_conn_free(to_free);
            to_free = n;
        }
        if (c) {
            was_pooled = 1;
        } else {
            was_pooled = 0;
            c = hc_conn_create(&pu, flags, opts, deadline, &to_free,
                               errbuf, sizeof(errbuf));
            if (!c) {
                hc_error(err, "%s", errbuf[0] ? errbuf : "HTTP/2 connect failed");
                return MF_STATUS_ERR;
            }
        }
        {
            uint64_t now_deadline = deadline;
            if (timeout_ms) {
                /* Keep total deadline across connection creation/retry. */
                now_deadline = deadline;
            }
            if (hc_send_request_on_conn(c, method, &pu, headers, nheaders,
                                        body, body_len, opts, resp,
                                        now_deadline, errbuf, sizeof(errbuf)) == 0) {
                int reusable = !c->goaway && !c->failed && !no_pool &&
                               !(opts && opts->callbacks && opts->callbacks->on_body &&
                                 c->resp_end == 0);
                if (c->goaway) reusable = 0;
                if (reusable) hc_pool_put(c);
                else hc_conn_free(c);
                return MF_STATUS_OK;
            }
            if (was_pooled && !retried && !c->callback_abort &&
                (c->retryable ||
                 (!c->resp_headers_done && errbuf[0] &&
                  !strstr(errbuf, "cancelled") && !strstr(errbuf, "timeout")))) {
                retried = 1;
                hc_conn_free(c);
                continue;
            }
            hc_error(err, "%s",
                     errbuf[0] ? errbuf :
                     (c->fail_msg[0] ? c->fail_msg : "HTTP/2 request failed"));
            hc_conn_free(c);
            return MF_STATUS_ERR;
        }
    }
}
