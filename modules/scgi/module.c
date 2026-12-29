/* SCGI upstream protocol module (P6 ecosystem, ABI v1.12).
 *
 * Config: module scgi { }  (global-only, no directives)
 * Route:  upstream scgi /app /path/to/scgi.sock  (or host:port)
 */
#define _GNU_SOURCE
#include <minnow/module.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "../common/modcfg.h"
#include "../common/mf_cgi.h"

typedef struct {
    unsigned char *data;
    size_t len;
    size_t cap;
    int is_head;
    int keep_alive;
} ScgiResp;

static int scgi_append(ScgiResp *r, const unsigned char *p, size_t n) {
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

static int scgi_build(mf_module *m, const mf_upstream_request *req,
                      unsigned char **out, size_t *out_len) {
    MfCgiBuf env = {0}, full = {0};
    char num[32];
    const char *ct = NULL;
    size_t ctn = 0;
    int rc = -1;
    (void)m;
    if (!req || !out || !out_len) return -1;
    *out = NULL;
    *out_len = 0;
    mf_cgi_request_header_get(req->raw_headers ? req->raw_headers : "",
                              req->raw_headers_len, "content-type", &ct, &ctn);
#define SET_PAIR(name_lit, val, vlen) do { \
        const char *n_ = (name_lit); size_t nl_ = sizeof(name_lit) - 1; \
        if (mf_cgi_buf_append(&env, n_, nl_ + 1) || \
            mf_cgi_buf_append(&env, (val), (vlen)) || \
            mf_cgi_buf_append(&env, "", 1)) goto done; \
    } while (0)
    SET_PAIR("SCGI", "1", 1);
    SET_PAIR("REQUEST_METHOD", req->method ? req->method : "GET",
             strlen(req->method ? req->method : "GET"));
    {
        const char *uri = req->target ? req->target : "/";
        SET_PAIR("REQUEST_URI", uri, strlen(uri));
    }
    SET_PAIR("SCRIPT_NAME", req->path ? req->path : "/",
             strlen(req->path ? req->path : "/"));
    SET_PAIR("PATH_INFO", req->path ? req->path : "/",
             strlen(req->path ? req->path : "/"));
    SET_PAIR("QUERY_STRING", req->query ? req->query : "",
             strlen(req->query ? req->query : ""));
    SET_PAIR("SERVER_PROTOCOL", "HTTP/1.1", 8);
    {
        const char *host = req->host ? req->host : "";
        size_t hn = strlen(host), k;
        char hbuf[256];
        for (k = 0; k < hn && k + 1 < sizeof(hbuf); k++) {
            if (host[k] == ':') break;
            hbuf[k] = host[k];
        }
        hbuf[k] = 0;
        SET_PAIR("SERVER_NAME", hbuf, k);
    }
    snprintf(num, sizeof(num), "%u", (unsigned)req->server_port);
    SET_PAIR("SERVER_PORT", num, strlen(num));
    SET_PAIR("REMOTE_ADDR", req->client_ip ? req->client_ip : "",
             strlen(req->client_ip ? req->client_ip : ""));
    if (req->server_addr && req->server_addr[0])
        SET_PAIR("SERVER_ADDR", req->server_addr, strlen(req->server_addr));
    snprintf(num, sizeof(num), "%zu", req->body_len);
    SET_PAIR("CONTENT_LENGTH", num, strlen(num));
    SET_PAIR("CONTENT_TYPE", ct ? ct : "", ctn);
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
            if (mf_cgi_buf_append(&env, uname, 5 + nlen + 1) ||
                mf_cgi_buf_append(&env, val, vlen) ||
                mf_cgi_buf_append(&env, "", 1))
                goto done;
        }
    }
#undef SET_PAIR
    {
        int ln = snprintf(num, sizeof(num), "%zu", env.len);
        if (ln <= 0 || (size_t)ln >= sizeof(num)) goto done;
        if (mf_cgi_buf_append(&full, num, (size_t)ln) ||
            mf_cgi_buf_puts(&full, ":") ||
            (env.len && mf_cgi_buf_append(&full, env.p, env.len)) ||
            mf_cgi_buf_puts(&full, ",") ||
            (req->body_len &&
             mf_cgi_buf_append(&full, req->body, req->body_len)))
            goto done;
    }
    *out = full.p;
    *out_len = full.len;
    full.p = NULL;
    rc = 0;
done:
    mf_cgi_buf_free(&env);
    mf_cgi_buf_free(&full);
    return rc;
}

static void *scgi_response_open(mf_module *m, const mf_upstream_request *req) {
    ScgiResp *r = calloc(1, sizeof(*r));
    (void)m;
    if (!r) return NULL;
    r->is_head = req && req->method && !strcmp(req->method, "HEAD");
    r->keep_alive = req ? req->client_keep_alive : 0;
    return r;
}

static int scgi_response_feed(mf_module *m, void *state,
                              const unsigned char *in, size_t in_len,
                              unsigned char **out, size_t *out_len, int *done) {
    ScgiResp *r = (ScgiResp *)state;
    (void)m;
    if (!r || !out || !out_len || !done) return -1;
    *out = NULL;
    *out_len = 0;
    *done = 0;
    if (in_len && scgi_append(r, in, in_len) != 0) return -1;
    return 0;
}

static int scgi_response_eof(mf_module *m, void *state,
                             unsigned char **out, size_t *out_len, int *done) {
    ScgiResp *r = (ScgiResp *)state;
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

static void scgi_response_close(mf_module *m, void *state) {
    ScgiResp *r = (ScgiResp *)state;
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
                          "scgi: module block must be global");
        return MF_STATUS_ERR;
    }
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "scgi: unknown directive in module block");
        return MF_STATUS_ERR;
    }
    return MF_STATUS_OK;
}

typedef struct { const mf_host_api *host; } ScgiCtx;

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    ScgiCtx *ctx;
    mf_upstream_protocol_ops ops;
    if (!host || !host->register_upstream_protocol) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "scgi: host API too old (needs ABI v1.12)");
        return MF_STATUS_ERR;
    }
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "scgi";
    ops.build_request = scgi_build;
    ops.response_open = scgi_response_open;
    ops.response_feed = scgi_response_feed;
    ops.response_eof = scgi_response_eof;
    ops.response_close = scgi_response_close;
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
    .id = "org.minnow.scgi",
    .name = "scgi",
    .version = "1.0.0",
    .description = "SCGI upstream protocol provider",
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
