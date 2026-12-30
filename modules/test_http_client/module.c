/* Fixture module exercising the host HTTP/2 + streaming module client.
 *
 * Requests under `prefix` are forwarded asynchronously (host async_submit)
 * through host->http_request_ex to `url + suffix`. The result is returned as
 * a JSON summary containing status, headers, body hash/hex, streaming event
 * counts, trailers and errors so integration tests can inspect the client
 * behavior (h2c, TLS ALPN h2, pooling, flow control, GOAWAY, streaming and
 * cancellation).
 *
 * Config:
 *   url <origin url>       e.g. h2c://127.0.0.1:PORT or h2://...
 *   prefix /client         request path prefix to intercept
 *   http2 0|1              pass MF_HTTP_FLAG_HTTP2
 *   insecure 0|1           pass MF_HTTP_FLAG_INSECURE
 *   ca_file <path>         optional CA bundle
 *   timeout_ms N           request timeout (default 5000)
 *   streaming 0|1          install streaming callbacks
 *   cancel_ms N            set cancel_flag from a helper thread after N ms
 *   fail_after_bytes N     streaming on_body returns abort after N bytes
 *   no_pool 0|1            disable connection pooling
 */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include "../common/modcfg.h"

struct mf_site_cfg {
    char url[768];
    char prefix[128];
    int http2;
    int insecure;
    int no_pool;
    char ca_file[512];
    int timeout_ms;
    int streaming;
    int cancel_ms;
    int fail_after_bytes;
};

typedef struct {
    const mf_host_api *host;
} Ctx;

typedef struct {
    const mf_host_api *host;
    mf_request *req;
    char method[16];
    char target[1024];
    char hbuf[8][256];
    const char *hdrs[8];
    int nh;
    unsigned char *body;
    size_t body_len;
    uint32_t flags;
    char ca_file[512];
    uint32_t timeout_ms;
    int streaming;
    int cancel_ms;
    int fail_after_bytes;
    volatile int cancel;
    mf_http_callbacks cb;
    mf_http_response resp;
    mf_error err;
    mf_status st;
    char events[64];
    size_t nevents;
    int stream_chunks;
    size_t stream_bytes;
    unsigned char *stream_buf;
    size_t stream_cap;
    char trailer[2048];
    size_t trailer_len;
    int fail_hit;
    int headers_count;
} ClientJob;

static void set_err(mf_error *err, const char *fmt, const char *arg) {
    if (!err) return;
    err->code = -1;
    snprintf(err->message, sizeof(err->message), fmt, arg ? arg : "");
}

static int parse_one(const char *t, size_t len, struct mf_site_cfg *c,
                     mf_error *err) {
    ModCfg it;
    char line[1024];
    modcfg_init(&it, t, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[4];
        int n = modcfg_split(line, a, 4);
        if (n < 1) continue;
        if (!strcmp(a[0], "url") && n >= 2)
            snprintf(c->url, sizeof(c->url), "%s", a[1]);
        else if (!strcmp(a[0], "prefix") && n >= 2)
            snprintf(c->prefix, sizeof(c->prefix), "%s", a[1]);
        else if (!strcmp(a[0], "http2") && n >= 2)
            c->http2 = atoi(a[1]);
        else if (!strcmp(a[0], "insecure") && n >= 2)
            c->insecure = atoi(a[1]);
        else if (!strcmp(a[0], "no_pool") && n >= 2)
            c->no_pool = atoi(a[1]);
        else if (!strcmp(a[0], "ca_file") && n >= 2)
            snprintf(c->ca_file, sizeof(c->ca_file), "%s", a[1]);
        else if (!strcmp(a[0], "timeout_ms") && n >= 2)
            c->timeout_ms = atoi(a[1]);
        else if (!strcmp(a[0], "streaming") && n >= 2)
            c->streaming = atoi(a[1]);
        else if (!strcmp(a[0], "cancel_ms") && n >= 2)
            c->cancel_ms = atoi(a[1]);
        else if (!strcmp(a[0], "fail_after_bytes") && n >= 2)
            c->fail_after_bytes = atoi(a[1]);
        else if (err && !err->message[0]) {
            err->code = -1;
            snprintf(err->message, sizeof(err->message),
                     "test_http_client: unknown directive '%s'", a[0]);
        }
    }
    return err && err->message[0] ? -1 : 0;
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    struct mf_site_cfg *c = calloc(1, sizeof(*c));
    (void)m; (void)site;
    if (!c) return MF_STATUS_ERR;
    snprintf(c->prefix, sizeof(c->prefix), "/client");
    c->timeout_ms = 5000;
    if (g && gl && parse_one(g, gl, c, err) != 0) { free(c); return MF_STATUS_ERR; }
    if (s && sl && parse_one(s, sl, c, err) != 0) { free(c); return MF_STATUS_ERR; }
    if (!c->url[0]) {
        set_err(err, "test_http_client: url required%s", "");
        free(c);
        return MF_STATUS_ERR;
    }
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
}

static void free_cfg(mf_module *m, mf_site_cfg *c) { (void)m; free(c); }

static void event_add(ClientJob *j, char ev) {
    if (j->nevents + 1 < sizeof(j->events)) {
        j->events[j->nevents++] = ev;
        j->events[j->nevents] = 0;
    }
}

static int on_status(void *arg, int status) {
    ClientJob *j = (ClientJob *)arg;
    (void)status;
    event_add(j, 'S');
    return 0;
}

static int on_header(void *arg, const char *name, size_t nl,
                     const char *value, size_t vl) {
    ClientJob *j = (ClientJob *)arg;
    (void)name; (void)nl; (void)value; (void)vl;
    j->headers_count++;
    if (j->nevents > 0 && j->events[j->nevents - 1] == 'H') {
        /* coalesce repeated headers in event log; count remains exact */
    } else event_add(j, 'H');
    return 0;
}

static int on_body(void *arg, const void *data, size_t len) {
    ClientJob *j = (ClientJob *)arg;
    const unsigned char *p = (const unsigned char *)data;
    event_add(j, 'B');
    j->stream_chunks++;
    j->stream_bytes += len;
    if (j->fail_after_bytes > 0 &&
        j->stream_bytes >= (size_t)j->fail_after_bytes && !j->fail_hit) {
        j->fail_hit = 1;
        return 1;
    }
    if (len == 0) return 0;
    if (j->stream_bytes > j->stream_cap) {
        size_t ncap = j->stream_cap ? j->stream_cap : 4096;
        unsigned char *nb;
        while (ncap < j->stream_bytes) ncap *= 2;
        nb = realloc(j->stream_buf, ncap);
        if (!nb) return 1;
        j->stream_buf = nb;
        j->stream_cap = ncap;
    }
    memcpy(j->stream_buf + (j->stream_bytes - len), p, len);
    return 0;
}

static int on_trailer(void *arg, const char *name, size_t nl,
                      const char *value, size_t vl) {
    ClientJob *j = (ClientJob *)arg;
    size_t need = nl + 2 + vl + 2 + 1;
    event_add(j, 'T');
    if (j->trailer_len + need <= sizeof(j->trailer)) {
        char *p = j->trailer + j->trailer_len;
        memcpy(p, name, nl); p += nl;
        *p++ = ':'; *p++ = ' ';
        memcpy(p, value, vl); p += vl;
        *p++ = '\r'; *p++ = '\n';
        j->trailer_len = (size_t)(p - j->trailer);
        j->trailer[j->trailer_len] = 0;
    }
    return 0;
}

static void *cancel_thread(void *arg) {
    ClientJob *j = (ClientJob *)arg;
    struct timespec ts;
    ts.tv_sec = j->cancel_ms / 1000;
    ts.tv_nsec = (long)(j->cancel_ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) == -1) {}
    __atomic_store_n(&j->cancel, 1, __ATOMIC_RELEASE);
    return NULL;
}

static void client_work(void *arg) {
    ClientJob *j = (ClientJob *)arg;
    mf_http_options opts;
    pthread_t th;
    int started = 0;
    memset(&opts, 0, sizeof(opts));
    memset(&j->resp, 0, sizeof(j->resp));
    memset(&j->err, 0, sizeof(j->err));
    memset(&j->cb, 0, sizeof(j->cb));
    opts.size = sizeof(opts);
    opts.version = 1;
    opts.flags = j->flags;
    opts.timeout_ms = j->timeout_ms;
    opts.ca_file = j->ca_file[0] ? j->ca_file : NULL;
    if (j->cancel_ms > 0) {
        opts.cancel_flag = &j->cancel;
        if (pthread_create(&th, NULL, cancel_thread, j) == 0) started = 1;
    }
    if (j->streaming) {
        j->cb.size = sizeof(j->cb);
        j->cb.version = 1;
        j->cb.arg = j;
        j->cb.on_status = on_status;
        j->cb.on_header = on_header;
        j->cb.on_body = on_body;
        j->cb.on_trailer = on_trailer;
        opts.callbacks = &j->cb;
    }
    j->st = j->host->http_request_ex(j->method, j->target, j->hdrs,
                                     (size_t)j->nh, j->body, j->body_len,
                                     &opts, &j->resp, &j->err);
    if (started) pthread_join(th, NULL);
}

static void hex_str(const unsigned char *data, size_t len, char *out) {
    static const char hx[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        out[i * 2] = hx[data[i] >> 4];
        out[i * 2 + 1] = hx[data[i] & 15];
    }
    out[len * 2] = 0;
}

typedef struct {
    char *p;
    size_t len, cap;
} JBuf;

static void jb_printf(JBuf *b, const char *fmt, ...) {
    va_list ap;
    int n;
    if (b->len >= b->cap) return;
    va_start(ap, fmt);
    n = vsnprintf(b->p + b->len, b->cap - b->len, fmt, ap);
    va_end(ap);
    if (n > 0) {
        if (b->len + (size_t)n >= b->cap) b->len = b->cap - 1;
        else b->len += (size_t)n;
    }
}

static void jb_json_str(JBuf *b, const char *s, size_t len) {
    size_t i;
    jb_printf(b, "\"");
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') jb_printf(b, "\\%c", c);
        else if (c == '\n') jb_printf(b, "\\n");
        else if (c == '\r') jb_printf(b, "\\r");
        else if (c == '\t') jb_printf(b, "\\t");
        else if (c < 0x20) jb_printf(b, "\\u%04x", c);
        else jb_printf(b, "%c", c);
    }
    jb_printf(b, "\"");
}

static void client_done(void *arg) {
    ClientJob *j = (ClientJob *)arg;
    char *out;
    size_t ocap = 65536;
    JBuf b;
    unsigned char digest[32];
    char dhex[65] = "";
    const unsigned char *body = NULL;
    size_t body_len = 0;
    const unsigned char *stream = NULL;
    size_t stream_len = 0;
    if (!j) return;
    out = malloc(ocap);
    if (!out) {
        j->host->req_resume(j->req, MF_FLOW_CONTINUE);
        goto free_job;
    }
    b.p = out; b.len = 0; b.cap = ocap;
    if (j->st == MF_STATUS_OK) {
        body = j->resp.body;
        body_len = j->resp.body_len;
        if (j->streaming) {
            stream = j->stream_buf;
            stream_len = j->stream_bytes;
        }
        if (body_len && body) {
            j->host->sha256(body, body_len, digest);
            hex_str(digest, 32, dhex);
        } else if (stream_len && stream) {
            j->host->sha256(stream, stream_len, digest);
            hex_str(digest, 32, dhex);
        }
    } else if (j->stream_bytes && j->stream_buf) {
        stream = j->stream_buf;
        stream_len = j->stream_bytes;
        j->host->sha256(stream, stream_len, digest);
        hex_str(digest, 32, dhex);
    }
    jb_printf(&b, "{\"ok\":%d,\"status\":%d,\"error\":",
              j->st == MF_STATUS_OK ? 1 : 0,
              j->st == MF_STATUS_OK ? j->resp.status : 0);
    jb_json_str(&b, j->err.message, strlen(j->err.message));
    jb_printf(&b, ",\"events\":");
    jb_json_str(&b, j->events, j->nevents);
    jb_printf(&b, ",\"headers_count\":%d,\"stream_chunks\":%d,"
                  "\"stream_bytes\":%zu,\"cancel_triggered\":%d,"
                  "\"fail_hit\":%d,\"sha256\":\"%s\",\"headers\":",
              j->headers_count, j->stream_chunks, j->stream_bytes,
              __atomic_load_n(&j->cancel, __ATOMIC_ACQUIRE),
              j->fail_hit, dhex);
    if (j->st == MF_STATUS_OK && j->resp.headers)
        jb_json_str(&b, j->resp.headers, j->resp.headers_len);
    else
        jb_printf(&b, "\"\"");
    jb_printf(&b, ",\"trailers\":");
    jb_json_str(&b, j->trailer, j->trailer_len);
    jb_printf(&b, ",\"stream_hex\":\"");
    {
        size_t limit = stream_len < 4096 ? stream_len : 4096;
        size_t i;
        for (i = 0; i < limit && stream; i++)
            jb_printf(&b, "%02x", stream[i]);
    }
    jb_printf(&b, "\",\"body_hex\":\"");
    {
        size_t limit = body_len < 4096 ? body_len : 4096;
        size_t i;
        for (i = 0; i < limit && body; i++)
            jb_printf(&b, "%02x", body[i]);
    }
    jb_printf(&b, "\",\"body_len\":%zu}", body_len);
    if (j->host->req_is_alive(j->req)) {
        j->host->req_respond(j->req, 200, "application/json", out, b.len);
        j->host->req_resume(j->req, MF_FLOW_DENY);
    } else {
        j->host->req_resume(j->req, MF_FLOW_CONTINUE);
    }
    free(out);
free_job:
    j->host->http_response_free(&j->resp);
    free(j->body);
    free(j->stream_buf);
    free(j);
}

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    Ctx *ctx = (Ctx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    const char *path, *method, *bodyp;
    size_t blen = 0, plen, slen, ulen;
    ClientJob *j;
    const char *h;
    if (!c) return MF_FLOW_CONTINUE;
    path = ctx->host->req_path(req);
    if (!path) return MF_FLOW_CONTINUE;
    plen = strlen(c->prefix);
    if (strncmp(path, c->prefix, plen) != 0) return MF_FLOW_CONTINUE;
    j = calloc(1, sizeof(*j));
    if (!j) return MF_FLOW_ERROR;
    j->host = ctx->host;
    j->req = req;
    method = ctx->host->req_method(req);
    snprintf(j->method, sizeof(j->method), "%s", method ? method : "GET");
    slen = strlen(path + plen);
    ulen = strlen(c->url);
    if (slen && path[plen] != '/') {
        free(j);
        return MF_FLOW_ERROR;
    }
    if (ulen + slen + 1 >= sizeof(j->target)) {
        free(j);
        return MF_FLOW_ERROR;
    }
    memcpy(j->target, c->url, ulen);
    memcpy(j->target + ulen, path + plen, slen + 1);
    if (!slen) snprintf(j->target + ulen, sizeof(j->target) - ulen, "/");
    bodyp = (const char *)ctx->host->req_body(req, &blen);
    if (blen && bodyp) {
        j->body = malloc(blen);
        if (!j->body) { free(j); return MF_FLOW_ERROR; }
        memcpy(j->body, bodyp, blen);
        j->body_len = blen;
    }
    j->flags = (c->http2 ? MF_HTTP_FLAG_HTTP2 : 0) |
               (c->insecure ? MF_HTTP_FLAG_INSECURE : 0) |
               (c->no_pool ? MF_HTTP_FLAG_NO_POOL : 0);
    snprintf(j->ca_file, sizeof(j->ca_file), "%s", c->ca_file);
    j->timeout_ms = (uint32_t)(c->timeout_ms > 0 ? c->timeout_ms : 5000);
    j->streaming = c->streaming;
    j->cancel_ms = c->cancel_ms;
    j->fail_after_bytes = c->fail_after_bytes;
    h = ctx->host->req_header_get(req, "Content-Type", NULL);
    if (h && j->nh < 8) {
        snprintf(j->hbuf[j->nh], sizeof(j->hbuf[0]), "content-type: %s", h);
        j->hdrs[j->nh] = j->hbuf[j->nh];
        j->nh++;
    }
    h = ctx->host->req_header_get(req, "X-Test-Header", NULL);
    if (h && j->nh < 8) {
        snprintf(j->hbuf[j->nh], sizeof(j->hbuf[0]), "x-test-header: %s", h);
        j->hdrs[j->nh] = j->hbuf[j->nh];
        j->nh++;
    }
    h = ctx->host->req_header_get(req, "TE", NULL);
    if (h && !strcasecmp(h, "trailers") && j->nh < 8) {
        snprintf(j->hbuf[j->nh], sizeof(j->hbuf[0]), "te: trailers");
        j->hdrs[j->nh] = j->hbuf[j->nh];
        j->nh++;
    }
    if (ctx->host->async_submit(m, client_work, client_done, j) != 0) {
        free(j->body);
        free(j);
        return MF_FLOW_ERROR;
    }
    return MF_FLOW_PAUSE;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    Ctx *ctx = calloc(1, sizeof(*ctx));
    mf_filter_ops ops;
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "httpclient";
    ops.phases = MF_FILTER_PHASE_REQUEST;
    ops.priority = 5;
    ops.compile = compile_cfg;
    ops.free_site_cfg = free_cfg;
    ops.on_request = on_request;
    if (host->register_filter((mf_module *)ctx, &ops, err) != MF_STATUS_OK) {
        free(ctx);
        return MF_STATUS_ERR;
    }
    *out = (mf_module *)ctx;
    return MF_STATUS_OK;
}

static void mod_shutdown(mf_module *m) { free(m); }

static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.arremon.test.httpclient", .name = "test_http_client",
    .version = "1.0.0",
    .description = "fixture for host HTTP/2 streaming module client",
    .license = "MIT", .flags = 0, .init = mod_init, .shutdown = mod_shutdown,
    .configure = NULL
};

MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj,
                                                   uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
