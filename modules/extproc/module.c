/* External authorization / forward-auth module (T3 sidecar client).
 *
 * Calls an HTTP auth service (Authelia/Authentik/oauth2-proxy/OPA/custom)
 * with cloned request metadata, copies selected response headers on 2xx, or
 * returns the service's denial response (401/403/3xx) to the client.
 *
 * NOTE: v1 uses the host's blocking HTTP client inside the request hook.
 * Use it behind a local UDS/low-latency auth service; future core async
 * hooks will remove the event-loop wait.
 */
#define _GNU_SOURCE
#include <minnow/module.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "../common/modcfg.h"

#define MAX_COPY 8
struct mf_site_cfg {
    char url[768];
    char method[16];
    int timeout_ms;
    int fail_open;
    int send_body;
    char allow_path[8][192];
    int nallow;
    char copy[2][MAX_COPY][64]; /* [0]=client header to send, [1]=response header to copy */
    int ncopy;
};
typedef struct { const mf_host_api *host; } Ctx;

static void parse(const char *t, size_t len, struct mf_site_cfg *c, mf_error *err) {
    ModCfg it; char line[1024];
    modcfg_init(&it, t, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[6]; int n = modcfg_split(line, a, 6);
        if (n < 1) continue;
        if (!strcmp(a[0], "url") && n >= 2) snprintf(c->url, sizeof(c->url), "%s", a[1]);
        else if (!strcmp(a[0], "method") && n >= 2) snprintf(c->method, sizeof(c->method), "%s", a[1]);
        else if (!strcmp(a[0], "timeout_ms") && n >= 2) c->timeout_ms = atoi(a[1]);
        else if (!strcmp(a[0], "fail_open") && n >= 2) c->fail_open = atoi(a[1]);
        else if (!strcmp(a[0], "send_body") && n >= 2) c->send_body = atoi(a[1]);
        else if (!strcmp(a[0], "allow_path") && n >= 2 && c->nallow < 8)
            snprintf(c->allow_path[c->nallow++], 192, "%s", a[1]);
        else if (!strcmp(a[0], "copy_header") && n >= 3 && c->ncopy < MAX_COPY) {
            snprintf(c->copy[0][c->ncopy], 64, "%s", a[1]);
            snprintf(c->copy[1][c->ncopy], 64, "%s", a[2]);
            c->ncopy++;
        } else if (err && !err->message[0]) {
            snprintf(err->message, sizeof(err->message), "extproc: unknown directive %s", a[0]);
        }
    }
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    struct mf_site_cfg *c;
    mf_error e;
    (void)m; (void)site;
    memset(&e, 0, sizeof(e));
    c = calloc(1, sizeof(*c));
    if (!c) return MF_STATUS_ERR;
    snprintf(c->method, sizeof(c->method), "GET");
    c->timeout_ms = 2000;
    if (g && gl) parse(g, gl, c, &e);
    if (s && sl) parse(s, sl, c, &e);
    if (!c->url[0]) snprintf(e.message, sizeof(e.message), "extproc: url required");
    if (e.message[0]) { if (err) *err = e; free(c); return MF_STATUS_ERR; }
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
}
static void free_cfg(mf_module *m, mf_site_cfg *c) { (void)m; free(c); }

static const char *header_in_block(const char *raw, size_t len,
                                   const char *name, size_t *vlen) {
    char pat[80];
    size_t nl = strlen(name);
    const char *p = raw, *end = raw + len;
    snprintf(pat, sizeof(pat), "%.*s", (int)(sizeof(pat) - 2), name);
    while (p < end) {
        const char *nlp = memchr(p, '\n', (size_t)(end - p));
        const char *le = nlp ? nlp : end;
        if (le > p && le[-1] == '\r') le--;
        if ((size_t)(le - p) > nl && !strncasecmp(p, pat, nl) && p[nl] == ':') {
            const char *v = p + nl + 1, *ve = le;
            while (v < ve && (*v == ' ' || *v == '\t')) v++;
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
            *vlen = (size_t)(ve - v);
            return v;
        }
        if (!nlp) break;
        p = nlp + 1;
    }
    return NULL;
}

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    Ctx *ctx = (Ctx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    const char *path, *method, *target, *auth, *cookie, *ct;
    const char *hdrs[16];
    char hbuf[16][256];
    int hn = 0, i;
    size_t al = 0, cl = 0, tl = 0, bl = 0, ctl = 0;
    const unsigned char *body = NULL;
    mf_http_response resp;
    mf_error err;
    mf_status st;
    int allow = 0;
    if (!c) return MF_FLOW_CONTINUE;
    path = ctx->host->req_path(req);
    for (i = 0; i < c->nallow; i++)
        if (!strncmp(path, c->allow_path[i], strlen(c->allow_path[i]))) return MF_FLOW_CONTINUE;
    method = ctx->host->req_method(req);
    target = ctx->host->req_target(req);
    { int k = hn++; snprintf(hbuf[k], sizeof(hbuf[k]), "X-Original-Method: %s", method); hdrs[k] = hbuf[k]; }
    { int k = hn++; snprintf(hbuf[k], sizeof(hbuf[k]), "X-Original-URI: %s", target); hdrs[k] = hbuf[k]; }
    { int k = hn++; snprintf(hbuf[k], sizeof(hbuf[k]), "X-Original-Host: %s", ctx->host->req_host(req)); hdrs[k] = hbuf[k]; }
    auth = ctx->host->req_header_get(req, "Authorization", &al);
    if (auth) { int k = hn++; snprintf(hbuf[k], sizeof(hbuf[k]), "Authorization: %.*s", (int)al, auth); hdrs[k] = hbuf[k]; }
    cookie = ctx->host->req_header_get(req, "Cookie", &cl);
    if (cookie) { int k = hn++; snprintf(hbuf[k], sizeof(hbuf[k]), "Cookie: %.*s", (int)cl, cookie); hdrs[k] = hbuf[k]; }
    ct = ctx->host->req_header_get(req, "Content-Type", &ctl);
    if (ct) { int k = hn++; snprintf(hbuf[k], sizeof(hbuf[k]), "Content-Type: %.*s", (int)ctl, ct); hdrs[k] = hbuf[k]; }
    for (i = 0; i < c->ncopy && hn < 15; i++) {
        const char *v = ctx->host->req_header_get(req, c->copy[0][i], &tl);
        if (v) {
            int k = hn++;
            snprintf(hbuf[k], sizeof(hbuf[k]), "%s: %.*s", c->copy[0][i], (int)tl, v);
            hdrs[k] = hbuf[k];
        }
    }
    if (c->send_body) body = ctx->host->req_body(req, &bl);
    memset(&resp, 0, sizeof(resp)); memset(&err, 0, sizeof(err));
    st = ctx->host->http_request(c->method, c->url, hdrs, (size_t)hn,
                                 body, bl, (uint32_t)c->timeout_ms, &resp, &err);
    if (st != MF_STATUS_OK) {
        ctx->host->log(MF_LOGLEVEL_WARN, "extproc: auth service unavailable");
        ctx->host->http_response_free(&resp);
        if (c->fail_open) return MF_FLOW_CONTINUE;
        ctx->host->req_respond(req, 502, "text/plain; charset=utf-8", "Auth service unavailable\n", 25);
        return MF_FLOW_DENY;
    }
    allow = (resp.status >= 200 && resp.status < 300);
    if (allow) {
        for (i = 0; i < c->ncopy; i++) {
            size_t vl = 0;
            const char *v = header_in_block(resp.headers ? resp.headers : "", resp.headers_len,
                                            c->copy[0][i], &vl);
            if (!v) v = header_in_block(resp.headers ? resp.headers : "", resp.headers_len,
                                        c->copy[1][i], &vl);
            if (v) {
                char val[256];
                size_t n = vl < sizeof(val) - 1 ? vl : sizeof(val) - 1;
                memcpy(val, v, n); val[n] = 0;
                ctx->host->req_header_set(req, c->copy[1][i], val);
            }
        }
        ctx->host->http_response_free(&resp);
        return MF_FLOW_MODIFIED;
    }
    {
        size_t vl = 0;
        const char *ctv = header_in_block(resp.headers ? resp.headers : "", resp.headers_len,
                                          "Content-Type", &vl);
        char ctvb[128] = "text/plain; charset=utf-8";
        const char *wa, *loc, *retry;
        if (ctv && vl < sizeof(ctvb) - 1) {
            memcpy(ctvb, ctv, vl); ctvb[vl] = 0;
        }
        wa = header_in_block(resp.headers ? resp.headers : "", resp.headers_len, "WWW-Authenticate", &vl);
        if (wa) { char v[256]; size_t n = vl < sizeof(v)-1 ? vl : sizeof(v)-1; memcpy(v, wa, n); v[n]=0; ctx->host->req_response_header(req, "WWW-Authenticate", v); }
        loc = header_in_block(resp.headers ? resp.headers : "", resp.headers_len, "Location", &vl);
        if (loc) { char v[512]; size_t n = vl < sizeof(v)-1 ? vl : sizeof(v)-1; memcpy(v, loc, n); v[n]=0; ctx->host->req_response_header(req, "Location", v); }
        retry = header_in_block(resp.headers ? resp.headers : "", resp.headers_len, "Retry-After", &vl);
        if (retry) { char v[64]; size_t n = vl < sizeof(v)-1 ? vl : sizeof(v)-1; memcpy(v, retry, n); v[n]=0; ctx->host->req_response_header(req, "Retry-After", v); }
        ctx->host->req_respond(req, resp.status, ctvb,
                               resp.body ? (const char *)resp.body : "Forbidden\n",
                               resp.body ? resp.body_len : 10);
    }
    ctx->host->http_response_free(&resp);
    return MF_FLOW_DENY;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    Ctx *ctx = calloc(1, sizeof(*ctx));
    mf_filter_ops ops;
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops); ops.version = 1; ops.name = "extproc";
    ops.phases = MF_FILTER_PHASE_REQUEST; ops.priority = 40;
    ops.compile = compile_cfg; ops.free_site_cfg = free_cfg; ops.on_request = on_request;
    if (host->register_filter((mf_module *)ctx, &ops, err) != MF_STATUS_OK) { free(ctx); return MF_STATUS_ERR; }
    *out = (mf_module *)ctx;
    return MF_STATUS_OK;
}
static void mod_shutdown(mf_module *m) { free(m); }
static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.minnow.extproc", .name = "extproc", .version = "1.0.0",
    .description = "Forward-auth / external authorization HTTP sidecar client",
    .license = "Apache-2.0", .init = mod_init, .shutdown = mod_shutdown
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
