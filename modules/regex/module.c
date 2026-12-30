/* Regex URL rewriting / denial module using PCRE2 (rewrites request path
 * before routing via the host req_set_path hook). */
#define _GNU_SOURCE
#include <arremon/module.h>
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../common/modcfg.h"

#define RX_RULES 8
typedef struct { pcre2_code *re; char rep[256]; int has_rep; } RxRule;
struct mf_site_cfg {
    RxRule deny[RX_RULES]; int ndeny;
    RxRule rewrite[RX_RULES]; int nrewrite;
    char allow_path[8][192]; int nallow;
};
typedef struct { const mf_host_api *host; } Ctx;

static int compile_rx(const char *pat, pcre2_code **out, mf_error *err) {
    int errcode; PCRE2_SIZE erroff;
    pcre2_code *re = pcre2_compile((PCRE2_SPTR)pat, PCRE2_ZERO_TERMINATED, 0,
                                   &errcode, &erroff, NULL);
    if (!re) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "regex: invalid pattern at offset %zu", (size_t)erroff);
        return -1;
    }
    pcre2_jit_compile(re, PCRE2_JIT_COMPLETE);
    *out = re;
    return 0;
}

static void parse_block(const char *t, size_t len, struct mf_site_cfg *c, mf_error *err) {
    ModCfg it; char line[1024];
    modcfg_init(&it, t, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[5]; int n = modcfg_split(line, a, 5);
        if (n < 1) continue;
        if (!strcmp(a[0], "deny") && n >= 2) {
            if (c->ndeny >= RX_RULES) continue;
            if (compile_rx(a[1], &c->deny[c->ndeny].re, err)) return;
            c->ndeny++;
        } else if (!strcmp(a[0], "rewrite") && n >= 3) {
            if (c->nrewrite >= RX_RULES) continue;
            if (compile_rx(a[1], &c->rewrite[c->nrewrite].re, err)) return;
            snprintf(c->rewrite[c->nrewrite].rep, 256, "%s", a[2]);
            c->rewrite[c->nrewrite].has_rep = 1;
            c->nrewrite++;
        } else if (!strcmp(a[0], "allow_path") && n >= 2 && c->nallow < 8) {
            snprintf(c->allow_path[c->nallow++], 192, "%s", a[1]);
        } else if (err && !err->message[0]) {
            snprintf(err->message, sizeof(err->message), "regex: unknown directive %s", a[0]);
        }
    }
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    struct mf_site_cfg *c; mf_error e;
    (void)m; (void)site;
    memset(&e, 0, sizeof(e));
    c = calloc(1, sizeof(*c));
    if (!c) return MF_STATUS_ERR;
    if (g && gl) parse_block(g, gl, c, &e);
    if (!e.message[0] && s && sl) parse_block(s, sl, c, &e);
    if (e.message[0]) { if (err) *err = e; free(c); return MF_STATUS_ERR; }
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
}
static void free_cfg(mf_module *m, mf_site_cfg *cfgp) {
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    int i;
    (void)m;
    if (!c) return;
    for (i = 0; i < c->ndeny; i++) pcre2_code_free(c->deny[i].re);
    for (i = 0; i < c->nrewrite; i++) pcre2_code_free(c->rewrite[i].re);
    free(c);
}

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    Ctx *ctx = (Ctx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    const char *path;
    int i, modified = 0;
    if (!c) return MF_FLOW_CONTINUE;
    path = ctx->host->req_path(req);
    for (i = 0; i < c->nallow; i++)
        if (!strncmp(path, c->allow_path[i], strlen(c->allow_path[i]))) return MF_FLOW_CONTINUE;
    for (i = 0; i < c->ndeny; i++) {
        pcre2_match_data *dmd = pcre2_match_data_create_from_pattern(c->deny[i].re, NULL);
        int m = dmd ? pcre2_match(c->deny[i].re, (PCRE2_SPTR)path, strlen(path), 0, 0, dmd, NULL) : -1;
        if (dmd) pcre2_match_data_free(dmd);
        if (m >= 0) {
            ctx->host->log(MF_LOGLEVEL_WARN, "regex: path denied by rule");
            ctx->host->req_respond(req, 403, "text/plain; charset=utf-8", "Forbidden\n", 10);
            return MF_FLOW_DENY;
        }
    }
    for (i = 0; i < c->nrewrite && !modified; i++) {
        pcre2_match_data *md = pcre2_match_data_create_from_pattern(c->rewrite[i].re, NULL);
        if (!md) continue;
        if (pcre2_match(c->rewrite[i].re, (PCRE2_SPTR)path, strlen(path), 0, 0, md, NULL) >= 0) {
            char out[1024];
            PCRE2_SIZE olen = sizeof(out) - 1;
            int rc = pcre2_substitute(c->rewrite[i].re, (PCRE2_SPTR)path, strlen(path),
                                      0, PCRE2_SUBSTITUTE_EXTENDED | PCRE2_SUBSTITUTE_OVERFLOW_LENGTH,
                                      md, NULL, (PCRE2_SPTR)c->rewrite[i].rep,
                                      strlen(c->rewrite[i].rep), (PCRE2_UCHAR *)out, &olen);
            if (rc >= 0 && olen < sizeof(out)) {
                out[olen] = 0;
                if (ctx->host->req_set_path(req, out) == 0) {
                    path = ctx->host->req_path(req);
                    modified = 1;
                }
            }
        }
        pcre2_match_data_free(md);
    }
    return modified ? MF_FLOW_MODIFIED : MF_FLOW_CONTINUE;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    Ctx *ctx = calloc(1, sizeof(*ctx));
    mf_filter_ops ops;
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops); ops.version = 1; ops.name = "regex";
    ops.phases = MF_FILTER_PHASE_REQUEST; ops.priority = 5;
    ops.compile = compile_cfg; ops.free_site_cfg = free_cfg; ops.on_request = on_request;
    if (host->register_filter((mf_module *)ctx, &ops, err) != MF_STATUS_OK) { free(ctx); return MF_STATUS_ERR; }
    *out = (mf_module *)ctx;
    return MF_STATUS_OK;
}
static void mod_shutdown(mf_module *m) { free(m); }
static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.arremon.regex", .name = "regex", .version = "1.0.0",
    .description = "PCRE2 regex URL rewrite and deny rules", .license = "MIT",
    .init = mod_init, .shutdown = mod_shutdown
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
