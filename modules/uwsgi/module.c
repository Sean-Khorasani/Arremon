/* uWSGI upstream protocol module (P6 ecosystem, ABI v1.12).
 *
 * Config: module uwsgi { }  (global-only, no directives)
 * Route:  upstream uwsgi /app /path/to/uwsgi.sock  (or host:port)
 */
#define _GNU_SOURCE
#include <minnow/module.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../common/modcfg.h"
#include "../common/mf_cgi.h"

typedef struct {
    unsigned char *data;
    size_t len;
    size_t cap;
    int is_head;
    int keep_alive;
} UwsgiResp;

static int uw_append(UwsgiResp *r, const unsigned char *p, size_t n) {
    if (n > MF_CGI_MAX_RESPONSE || r->len > MF_CGI_MAX_RESPONSE - n)
        return -1;
    if (r->len + n > r->cap) {
        size_t cap = r->cap ? r->cap : 512;
        unsigned char *np;
        while (cap < r->len + n) cap *= 2;
        np = realloc(r->data, cap);
        if (!np) return -1;
        r->data = np;
        r->cap = cap;
    }
    if (n) memcpy(r->data + r->len, p, n);
    r->len += n;
    return 0;
}

static int uw_add_var(MfCgiBuf *b, const char *key, const char *val,
                      size_t vlen) {
    size_t klen = strlen(key);
    unsigned char hdr[4];
    if (klen > 65535 || vlen > 65535) return -1;
    hdr[0] = (unsigned char)(klen & 0xff);
    hdr[1] = (unsigned char)((klen >> 8) & 0xff);
    hdr[2] = (unsigned char)(vlen & 0xff);
    hdr[3] = (unsigned char)((vlen >> 8) & 0xff);
    if (mf_cgi_buf_append(b, hdr, 2) ||
        mf_cgi_buf_append(b, key, klen) ||
        mf_cgi_buf_append(b, hdr + 2, 2) ||
        (vlen && mf_cgi_buf_append(b, val, vlen)))
        return -1;
    if (b->len > 65535) return -1;
    return 0;
}

static int uwsgi_build(mf_module *m, const mf_upstream_request *req,
                       unsigned char **out, size_t *out_len) {
    MfCgiBuf vars = {0}, full = {0};
    char num[32];
    const char *ct = NULL;
    size_t ctn = 0;
    int rc = -1;
    unsigned char pkt[4];
    (void)m;
    if (!req || !out || !out_len) return -1;
    *out = NULL;
    *out_len = 0;
    mf_cgi_request_header_get(req->raw_headers ? req->raw_headers : "",
                              req->raw_headers_len, "content-type", &ct, &ctn);
#define ADD(k, v, vl) do { \
        const char *vv_ = (v); size_t vvl_ = (vl); \
        if (uw_add_var(&vars, (k), vv_ ? vv_ : "", vvl_)) goto done; \
    } while (0)
    ADD("REQUEST_METHOD", req->method, req->method ? strlen(req->method) : 0);
    ADD("REQUEST_URI", req->target, req->target ? strlen(req->target) : 0);
    ADD("PATH_INFO", req->path, req->path ? strlen(req->path) : 0);
    ADD("SCRIPT_NAME", "", 0);
    ADD("QUERY_STRING", req->query, req->query ? strlen(req->query) : 0);
    ADD("SERVER_PROTOCOL", "HTTP/1.1", 8);
    {
        const char *host = req->host ? req->host : "";
        size_t hn = strlen(host), k;
        char hbuf[256];
        for (k = 0; k < hn && k + 1 < sizeof(hbuf); k++) {
            if (host[k] == ':') break;
            hbuf[k] = host[k];
        }
        hbuf[k] = 0;
        ADD("SERVER_NAME", hbuf, k);
    }
    snprintf(num, sizeof(num), "%u", (unsigned)req->server_port);
    ADD("SERVER_PORT", num, strlen(num));
    ADD("REMOTE_ADDR", req->client_ip, req->client_ip ? strlen(req->client_ip) : 0);
    snprintf(num, sizeof(num), "%zu", req->body_len);
    ADD("CONTENT_LENGTH", num, strlen(num));
    ADD("CONTENT_TYPE", ct ? ct : "", ctn);
    {
        const char *raw = req->raw_headers ? req->raw_headers : "";
        size_t len = req->raw_headers_len, pos = 0;
        while (pos < len && raw[pos] != '\n') pos++;
        if (pos < len) pos++;
        while (pos < len) {
            size_t start = pos, end;
            const char *colon, *name, *val;
            size_t nlen, vlen, k;
            char uname[256];
            while (pos < len && raw[pos] != '\n') pos++;
            end = pos;
            if (end > start && raw[end - 1] == '\r') end--;
            if (pos < len) pos++;
            if (end == start) break;
            colon = memchr(raw + start, ':', end - start);
            if (!colon) continue;
            name = raw + start;
            nlen = (size_t)(colon - name);
            val = colon + 1;
            vlen = (size_t)((raw + end) - val);
            mf_cgi_trim(&name, &nlen);
            mf_cgi_trim(&val, &vlen);
            if (!nlen || nlen + 6 >= sizeof(uname)) continue;
            if (mf_cgi_ci_eq(name, nlen, "content-type") ||
                mf_cgi_ci_eq(name, nlen, "content-length") ||
                mf_cgi_ci_eq(name, nlen, "connection") ||
                mf_cgi_ci_eq(name, nlen, "keep-alive") ||
                mf_cgi_ci_eq(name, nlen, "transfer-encoding") ||
                mf_cgi_ci_eq(name, nlen, "upgrade") ||
                mf_cgi_ci_eq(name, nlen, "expect") ||
                mf_cgi_ci_eq(name, nlen, "te") ||
                mf_cgi_ci_eq(name, nlen, "trailer"))
                continue;
            memcpy(uname, "HTTP_", 5);
            for (k = 0; k < nlen; k++) {
                unsigned char c = (unsigned char)name[k];
                if (c >= 'a' && c <= 'z') c = (unsigned char)(c - 'a' + 'A');
                else if (c == '-') c = '_';
                uname[5 + k] = (char)c;
            }
            uname[5 + nlen] = 0;
            if (uw_add_var(&vars, uname, val, vlen)) goto done;
        }
    }
#undef ADD
    pkt[0] = 0;
    pkt[1] = (unsigned char)((vars.len >> 8) & 0xff);
    pkt[2] = (unsigned char)(vars.len & 0xff);
    pkt[3] = 0;
    if (mf_cgi_buf_append(&full, pkt, 4) ||
        (vars.len && mf_cgi_buf_append(&full, vars.p, vars.len)) ||
        (req->body_len && mf_cgi_buf_append(&full, req->body, req->body_len)))
        goto done;
    *out = full.p;
    *out_len = full.len;
    full.p = NULL;
    rc = 0;
done:
    mf_cgi_buf_free(&vars);
    mf_cgi_buf_free(&full);
    return rc;
}

static void *uwsgi_response_open(mf_module *m, const mf_upstream_request *req) {
    UwsgiResp *r = calloc(1, sizeof(*r));
    (void)m;
    if (!r) return NULL;
    r->is_head = req && req->method && !strcmp(req->method, "HEAD");
    r->keep_alive = req ? req->client_keep_alive : 0;
    return r;
}

static int uwsgi_response_feed(mf_module *m, void *state,
                               const unsigned char *in, size_t in_len,
                               unsigned char **out, size_t *out_len,
                               int *done) {
    UwsgiResp *r = (UwsgiResp *)state;
    (void)m;
    if (!r || !out || !out_len || !done) return -1;
    *out = NULL;
    *out_len = 0;
    *done = 0;
    if (in_len && uw_append(r, in, in_len) != 0) return -1;
    return 0;
}

static int uwsgi_response_eof(mf_module *m, void *state,
                              unsigned char **out, size_t *out_len, int *done) {
    UwsgiResp *r = (UwsgiResp *)state;
    (void)m;
    if (!r || !out || !out_len || !done) return -1;
    *out = NULL;
    *out_len = 0;
    if (mf_cgi_build_http_response(r->data, r->len, r->keep_alive,
                                   r->is_head, out, out_len) != 0)
        return -1;
    *done = 1;
    return 0;
}

static void uwsgi_response_close(mf_module *m, void *state) {
    UwsgiResp *r = (UwsgiResp *)state;
    (void)m;
    if (!r) return;
    free(r->data);
    free(r);
}

static mf_status mod_configure(mf_module *m, uint32_t scope_index,
                               const char *text, size_t len, mf_error *err) {
    ModCfg it;
    char line[512];
    (void)m;
    if (scope_index != UINT32_MAX) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "uwsgi: module block must be global");
        return MF_STATUS_ERR;
    }
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "uwsgi: unknown directive in module block");
        return MF_STATUS_ERR;
    }
    return MF_STATUS_OK;
}

typedef struct { const mf_host_api *host; } UwsgiCtx;

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    UwsgiCtx *ctx;
    mf_upstream_protocol_ops ops;
    if (!host || !host->register_upstream_protocol) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "uwsgi: host API too old (needs ABI v1.12)");
        return MF_STATUS_ERR;
    }
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "uwsgi";
    ops.build_request = uwsgi_build;
    ops.response_open = uwsgi_response_open;
    ops.response_feed = uwsgi_response_feed;
    ops.response_eof = uwsgi_response_eof;
    ops.response_close = uwsgi_response_close;
    if (host->register_upstream_protocol((mf_module *)ctx, &ops, err) !=
        MF_STATUS_OK) {
        free(ctx);
        return MF_STATUS_ERR;
    }
    *out = (mf_module *)ctx;
    return MF_STATUS_OK;
}

static void mod_shutdown(mf_module *m) { free(m); }

static const mf_module_desc desc = {
    .size = sizeof(desc),
    .abi_major = MF_ABI_MAJOR,
    .abi_minor = MF_ABI_MINOR,
    .id = "org.minnow.uwsgi",
    .name = "uwsgi",
    .version = "1.0.0",
    .description = "uWSGI upstream protocol provider",
    .license = "MIT",
    .flags = 0,
    .init = mod_init,
    .shutdown = mod_shutdown,
    .configure = mod_configure
};

MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj,
                                                   uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
