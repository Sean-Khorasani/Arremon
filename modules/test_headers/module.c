/* Fixture module: request headers/deny, response headers/body replace.
 * Exercises the public ABI end-to-end in tests. */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_HDR 8

struct mf_site_cfg {
    char req_name[MAX_HDR][64], req_val[MAX_HDR][256];
    int nreq;
    char resp_name[MAX_HDR][64], resp_val[MAX_HDR][256];
    int nresp;
    char deny_path[256];
    char upstream_deny_path[256];
    char replace_from[256], replace_to[256];
    char block_response[256];
    int status_override;
};

typedef struct {
    const mf_host_api *host;
} ModCtx;

static void trim(char *s) {
    size_t n = strlen(s), i;
    while (n && (s[n-1] == ' ' || s[n-1] == '\t' || s[n-1] == '\r' || s[n-1] == '\n')) s[--n] = 0;
    for (i = 0; s[i] == ' ' || s[i] == '\t'; i++) {}
    if (i) memmove(s, s + i, strlen(s + i) + 1);
}

static int parse_cfg(const char *global_cfg, size_t glen,
                     const char *site_cfg, size_t slen,
                     struct mf_site_cfg *out, mf_error *err) {
    const char *parts[2] = { global_cfg, site_cfg };
    size_t lens[2] = { glen, slen };
    int pi;
    memset(out, 0, sizeof(*out));
    for (pi = 0; pi < 2; pi++) {
        const char *p = parts[pi];
        size_t left = lens[pi];
        if (!p) continue;
        while (left) {
            const char *nl = memchr(p, '\n', left);
            size_t ll = nl ? (size_t)(nl - p) : left;
            char line[1024], kw[64], a[256], b[512];
            size_t i = 0;
    (void)i;
            if (ll >= sizeof(line)) ll = sizeof(line) - 1;
            memcpy(line, p, ll); line[ll] = 0;
            trim(line);
            if (!line[0] || line[0] == '#') { p += nl ? (size_t)(nl - p) + 1 : left; left -= nl ? (size_t)(nl - p) + 1 : left; continue; }
            kw[0] = a[0] = b[0] = 0;
            if (sscanf(line, "%63s %255s %511[^\n]", kw, a, b) >= 2) {
                if (!strcmp(kw, "request_header")) {
                    char *v = strchr(line, ' ');
                    v = v ? v + 1 : NULL;
                    if (v) { char *sp = strchr(v, ' '); if (sp) { *sp = 0; v = sp + 1; while (*v == ' ') v++; } }
                    if (v && out->nreq < MAX_HDR) {
                        snprintf(out->req_name[out->nreq], sizeof(out->req_name[0]), "%s", a);
                        snprintf(out->req_val[out->nreq], sizeof(out->req_val[0]), "%s", v);
                        out->nreq++;
                    }
                } else if (!strcmp(kw, "response_header")) {
                    char *v = strchr(line, ' ');
                    v = v ? v + 1 : NULL;
                    if (v) { char *sp = strchr(v, ' '); if (sp) { *sp = 0; v = sp + 1; while (*v == ' ') v++; } }
                    if (v && out->nresp < MAX_HDR) {
                        snprintf(out->resp_name[out->nresp], sizeof(out->resp_name[0]), "%s", a);
                        snprintf(out->resp_val[out->nresp], sizeof(out->resp_val[0]), "%s", v);
                        out->nresp++;
                    }
                } else if (!strcmp(kw, "deny_path")) {
                    snprintf(out->deny_path, sizeof(out->deny_path), "%s", a);
                } else if (!strcmp(kw, "upstream_deny_path")) {
                    snprintf(out->upstream_deny_path, sizeof(out->upstream_deny_path), "%s", a);
                } else if (!strcmp(kw, "replace")) {
                    char *v = strchr(line, ' ');
                    if (v) while (*v == ' ') v++;
                    if (v) {
                        char *sp = strchr(v, ' ');
                        if (sp) {
                            *sp = 0;
                            while (sp[1] == ' ') sp++;
                            snprintf(out->replace_from, sizeof(out->replace_from), "%s", v);
                            snprintf(out->replace_to, sizeof(out->replace_to), "%s", sp + 1);
                        }
                    }
                } else if (!strcmp(kw, "block_response")) {
                    char *v = strchr(line, ' ');
                    v = v ? v + 1 : NULL;
                    if (v) snprintf(out->block_response, sizeof(out->block_response), "%s", v);
                } else if (!strcmp(kw, "status_override")) {
                    out->status_override = atoi(a);
                } else {
                    if (err) snprintf(err->message, sizeof(err->message), "unknown directive '%s'", kw);
                    return MF_STATUS_ERR;
                }
            } else if (line[0]) {
                if (err) snprintf(err->message, sizeof(err->message), "invalid line: %s", line);
                return MF_STATUS_ERR;
            }
            if (!nl) break;
            left -= (size_t)(nl - p) + 1;
            p = nl + 1;
        }
    }
    return MF_STATUS_OK;
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    (void)m; (void)site;
    struct mf_site_cfg *c = calloc(1, sizeof(*c));
    if (!c) return MF_STATUS_ERR;
    if (parse_cfg(g, gl, s, sl, c, err) != MF_STATUS_OK) { free(c); return MF_STATUS_ERR; }
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
}
static void free_cfg(mf_module *m, mf_site_cfg *cfg) { (void)m; free(cfg); }

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    ModCtx *ctx = (ModCtx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    const char *path;
    int i;
    if (!c) return MF_FLOW_CONTINUE;
    path = ctx->host->req_path(req);
    if (c->deny_path[0] && !strncmp(path, c->deny_path, strlen(c->deny_path))) {
        ctx->host->req_respond(req, 403, "text/plain", "module denied\n", 14);
        return MF_FLOW_DENY;
    }
    for (i = 0; i < c->nreq; i++)
        ctx->host->req_header_set(req, c->req_name[i], c->req_val[i]);
    return c->nreq ? MF_FLOW_MODIFIED : MF_FLOW_CONTINUE;
}

static mf_flow on_upstream(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    ModCtx *ctx = (ModCtx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    const char *path;
    if (!c || !c->upstream_deny_path[0]) return MF_FLOW_CONTINUE;
    path = ctx->host->req_path(req);
    if (!strncmp(path, c->upstream_deny_path, strlen(c->upstream_deny_path))) {
        ctx->host->req_respond(req, 403, "text/plain; charset=utf-8",
                               "upstream denied\n", 16);
        return MF_FLOW_DENY;
    }
    return MF_FLOW_CONTINUE;
}

static mf_flow on_response(mf_module *m, mf_site_cfg *cfgp, mf_request *req,
                           mf_response *resp) {
    (void)req;
    ModCtx *ctx = (ModCtx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    int i;
    if (!c) return MF_FLOW_CONTINUE;
    for (i = 0; i < c->nresp; i++)
        ctx->host->resp_header_set(resp, c->resp_name[i], c->resp_val[i]);
    if (c->status_override) return MF_FLOW_MODIFIED;
    if (c->replace_from[0]) {
        size_t blen = 0, fl = strlen(c->replace_from), tl = strlen(c->replace_to);
        const unsigned char *body = ctx->host->resp_body(resp, &blen);
        const char *pos = memmem(body, blen, c->replace_from, fl);
        if (pos) {
            size_t off = (size_t)(pos - (const char *)body);
            size_t nlen = blen - fl + tl;
            unsigned char *nb = malloc(nlen ? nlen : 1);
            if (nb) {
                memcpy(nb, body, off);
                memcpy(nb + off, c->replace_to, tl);
                memcpy(nb + off + tl, body + off + fl, blen - off - fl);
                ctx->host->resp_body_set(resp, nb, nlen);
                free(nb);
            }
        }
    }
    if (c->block_response[0]) {
        size_t blen = 0;
        const unsigned char *body = ctx->host->resp_body(resp, &blen);
        if (body && memmem(body, blen, c->block_response, strlen(c->block_response))) {
            ctx->host->resp_set_status(resp, 403);
            ctx->host->resp_body_set(resp, "blocked\n", 8);
            ctx->host->resp_header_set(resp, "Content-Type", "text/plain");
            ctx->host->resp_header_remove(resp, "Content-Encoding");
        }
    }
    return MF_FLOW_MODIFIED;
}
static void on_log(mf_module *m, mf_site_cfg *cfg, mf_request *req,
                   int status, size_t bytes, uint64_t latency_us) {
    (void)m; (void)cfg; (void)req; (void)status; (void)bytes; (void)latency_us;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    ModCtx *ctx = calloc(1, sizeof(*ctx));
    mf_filter_ops ops;
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "headers";
    ops.phases = MF_FILTER_PHASE_REQUEST | MF_FILTER_PHASE_RESPONSE |
                 MF_FILTER_PHASE_LOG | MF_FILTER_PHASE_UPSTREAM;
    ops.priority = 10;
    ops.compile = compile_cfg;
    ops.free_site_cfg = free_cfg;
    ops.on_request = on_request;
    ops.on_response = on_response;
    ops.on_log = on_log;
    ops.on_upstream = on_upstream;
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
    .id = "org.arremon.test.headers", .name = "test_headers",
    .version = "1.0.0", .description = "test header/response fixture module",
    .license = "MIT", .flags = 0, .init = mod_init, .shutdown = mod_shutdown,
    .configure = NULL
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
