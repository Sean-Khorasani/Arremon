/* External authorization / forward-auth module (T3 sidecar client).
 *
 * Calls an HTTP auth service (Authelia/Authentik/oauth2-proxy/OPA/custom)
 * with cloned request metadata, copies selected response headers on 2xx, or
 * returns the service's denial response (401/403/3xx) to the client.
 *
 * Async: request metadata is snapshotted in the request hook, the blocking
 * HTTP client call runs on the host worker thread pool (host->async_submit),
 * and the response is applied on the event-loop thread before req_resume().
 * The event loop is never blocked by an auth service.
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

typedef struct {
    const mf_host_api *host;
    mf_request *req;
    const struct mf_site_cfg *cfg;
    char method[16];
    char url[768];
    char hbuf[16][256];
    const char *hdrs[16];
    int hn;
    unsigned char *body;
    size_t body_len;
    mf_http_response resp;
    mf_error err;
    mf_status st;
} ExtJob;

static void ext_work(void *arg) {
    ExtJob *j = (ExtJob *)arg;
    memset(&j->resp, 0, sizeof(j->resp));
    memset(&j->err, 0, sizeof(j->err));
    j->st = j->host->http_request(j->method, j->url, j->hdrs, (size_t)j->hn,
                                  j->body, j->body_len,
                                  (uint32_t)j->cfg->timeout_ms, &j->resp,
                                  &j->err);
}

static void ext_done(void *arg) {
    ExtJob *j = (ExtJob *)arg;
    const struct mf_site_cfg *c = j->cfg;
    if (!j->host->req_is_alive(j->req)) {
        j->host->http_response_free(&j->resp);
        j->host->req_resume(j->req, MF_FLOW_CONTINUE);
        free(j->body);
        free(j);
        return;
    }
    if (j->st != MF_STATUS_OK) {
        j->host->log(MF_LOGLEVEL_WARN, "extproc: auth service unavailable");
        j->host->http_response_free(&j->resp);
        if (c->fail_open) {
            j->host->req_resume(j->req, MF_FLOW_CONTINUE);
        } else {
            j->host->req_respond(j->req, 502, "text/plain; charset=utf-8",
                                 "Auth service unavailable\n", 25);
            j->host->req_resume(j->req, MF_FLOW_DENY);
        }
        free(j->body);
        free(j);
        return;
    }
    if (j->resp.status >= 200 && j->resp.status < 300) {
        int i;
        for (i = 0; i < c->ncopy; i++) {
            size_t vl = 0;
            const char *v = header_in_block(j->resp.headers ? j->resp.headers : "",
                                            j->resp.headers_len,
                                            c->copy[0][i], &vl);
            if (!v) v = header_in_block(j->resp.headers ? j->resp.headers : "",
                                        j->resp.headers_len,
                                        c->copy[1][i], &vl);
            if (v) {
                char val[256];
                size_t n = vl < sizeof(val) - 1 ? vl : sizeof(val) - 1;
                memcpy(val, v, n); val[n] = 0;
                j->host->req_header_set(j->req, c->copy[1][i], val);
            }
        }
        j->host->http_response_free(&j->resp);
        j->host->req_resume(j->req, MF_FLOW_MODIFIED);
    } else {
        size_t vl = 0;
        const char *ctv = header_in_block(j->resp.headers ? j->resp.headers : "",
                                          j->resp.headers_len,
                                          "Content-Type", &vl);
        char ctvb[128] = "text/plain; charset=utf-8";
        const char *wa, *loc, *retry;
        if (ctv && vl < sizeof(ctvb) - 1) {
            memcpy(ctvb, ctv, vl); ctvb[vl] = 0;
        }
        wa = header_in_block(j->resp.headers ? j->resp.headers : "",
                             j->resp.headers_len, "WWW-Authenticate", &vl);
        if (wa) { char v[256]; size_t n = vl < sizeof(v)-1 ? vl : sizeof(v)-1; memcpy(v, wa, n); v[n]=0; j->host->req_response_header(j->req, "WWW-Authenticate", v); }
        loc = header_in_block(j->resp.headers ? j->resp.headers : "",
                              j->resp.headers_len, "Location", &vl);
        if (loc) { char v[512]; size_t n = vl < sizeof(v)-1 ? vl : sizeof(v)-1; memcpy(v, loc, n); v[n]=0; j->host->req_response_header(j->req, "Location", v); }
        retry = header_in_block(j->resp.headers ? j->resp.headers : "",
                                j->resp.headers_len, "Retry-After", &vl);
        if (retry) { char v[64]; size_t n = vl < sizeof(v)-1 ? vl : sizeof(v)-1; memcpy(v, retry, n); v[n]=0; j->host->req_response_header(j->req, "Retry-After", v); }
        j->host->req_respond(j->req, j->resp.status, ctvb,
                             j->resp.body ? (const char *)j->resp.body : "Forbidden\n",
                             j->resp.body ? j->resp.body_len : 10);
        j->host->http_response_free(&j->resp);
        j->host->req_resume(j->req, MF_FLOW_DENY);
    }
    free(j->body);
    free(j);
}

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    Ctx *ctx = (Ctx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    const char *path, *method, *target, *auth, *cookie, *ct;
    size_t al = 0, cl = 0, tl = 0, bl = 0, ctl = 0;
    const unsigned char *body = NULL;
    ExtJob *j;
    int i;
    if (!c) return MF_FLOW_CONTINUE;
    path = ctx->host->req_path(req);
    for (i = 0; i < c->nallow; i++)
        if (!strncmp(path, c->allow_path[i], strlen(c->allow_path[i]))) return MF_FLOW_CONTINUE;
    j = calloc(1, sizeof(*j));
    if (!j) return MF_FLOW_ERROR;
    j->host = ctx->host;
    j->req = req;
    j->cfg = c;
    snprintf(j->method, sizeof(j->method), "%s", c->method);
    snprintf(j->url, sizeof(j->url), "%s", c->url);
#define EXT_ADD_HDR(...) do { \
        if (j->hn < 16) { \
            snprintf(j->hbuf[j->hn], sizeof(j->hbuf[0]), __VA_ARGS__); \
            j->hdrs[j->hn] = j->hbuf[j->hn]; \
            j->hn++; \
        } \
    } while (0)
    method = ctx->host->req_method(req);
    target = ctx->host->req_target(req);
    EXT_ADD_HDR("X-Original-Method: %s", method);
    EXT_ADD_HDR("X-Original-URI: %s", target);
    EXT_ADD_HDR("X-Original-Host: %s", ctx->host->req_host(req));
    auth = ctx->host->req_header_get(req, "Authorization", &al);
    if (auth) EXT_ADD_HDR("Authorization: %.*s", (int)al, auth);
    cookie = ctx->host->req_header_get(req, "Cookie", &cl);
    if (cookie) EXT_ADD_HDR("Cookie: %.*s", (int)cl, cookie);
    ct = ctx->host->req_header_get(req, "Content-Type", &ctl);
    if (ct) EXT_ADD_HDR("Content-Type: %.*s", (int)ctl, ct);
    for (i = 0; i < c->ncopy && j->hn < 15; i++) {
        const char *v = ctx->host->req_header_get(req, c->copy[0][i], &tl);
        if (v)
            EXT_ADD_HDR("%s: %.*s", c->copy[0][i], (int)tl, v);
    }
#undef EXT_ADD_HDR
    if (c->send_body) {
        body = ctx->host->req_body(req, &bl);
        if (body && bl) {
            j->body = malloc(bl);
            if (!j->body) { free(j); return MF_FLOW_ERROR; }
            memcpy(j->body, body, bl);
            j->body_len = bl;
        }
    }
    if (ctx->host->async_submit(m, ext_work, ext_done, j) != 0) {
        ctx->host->log(MF_LOGLEVEL_ERROR, "extproc: async_submit failed");
        free(j->body);
        free(j);
        return MF_FLOW_ERROR;
    }
    return MF_FLOW_PAUSE;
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
