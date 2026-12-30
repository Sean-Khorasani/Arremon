/* Fixture module for the non-buffered REQUEST_BODY phase: applies a
 * same-length literal replacement to each incoming HTTP/2 or HTTP/3 DATA
 * frame chunk. Config:
 *   replace <from> <to>    (must be equal length)
 *   deny_chunk <text>      (return DENY when chunk contains text)
 */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct mf_site_cfg {
    char from[128], to[128];
    char deny[128];
};
typedef struct { const mf_host_api *host; } ModCtx;

static void trim(char *s) {
    size_t n = strlen(s), i;
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
                 s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = 0;
    for (i = 0; s[i] == ' ' || s[i] == '\t'; i++) {}
    if (i) memmove(s, s + i, strlen(s + i) + 1);
}

static int parse_cfg(const char *g, size_t gl, const char *site, size_t sl,
                     struct mf_site_cfg *c, mf_error *err) {
    const char *parts[2] = {g, site};
    size_t lens[2] = {gl, sl};
    int pi;
    memset(c, 0, sizeof(*c));
    for (pi = 0; pi < 2; pi++) {
        const char *p = parts[pi];
        size_t left = lens[pi];
        while (p && left) {
            const char *nl = memchr(p, '\n', left);
            size_t ll = nl ? (size_t)(nl - p) : left;
            char line[512], kw[64], a[128], b[128];
            if (ll >= sizeof(line)) ll = sizeof(line) - 1;
            memcpy(line, p, ll);
            line[ll] = 0;
            trim(line);
            if (line[0] && line[0] != '#') {
                a[0] = b[0] = 0;
                if (sscanf(line, "%63s %127s %127s", kw, a, b) >= 2) {
                    if (!strcmp(kw, "replace") && b[0]) {
                        if (strlen(a) != strlen(b)) {
                            if (err && !err->message[0])
                                snprintf(err->message, sizeof(err->message),
                                         "test_request_body: replace lengths must match");
                        } else {
                            snprintf(c->from, sizeof(c->from), "%s", a);
                            snprintf(c->to, sizeof(c->to), "%s", b);
                        }
                    } else if (!strcmp(kw, "deny_chunk")) {
                        snprintf(c->deny, sizeof(c->deny), "%s", a);
                    }
                }
            }
            if (!nl) break;
            left -= (size_t)(nl - p) + 1;
            p = nl + 1;
        }
    }
    if (err && err->message[0]) return MF_STATUS_ERR;
    return MF_STATUS_OK;
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    struct mf_site_cfg *c = calloc(1, sizeof(*c));
    (void)m; (void)site;
    if (!c) return MF_STATUS_ERR;
    if (parse_cfg(g, gl, s, sl, c, err) != MF_STATUS_OK) {
        free(c);
        return MF_STATUS_ERR;
    }
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
}
static void free_cfg(mf_module *m, mf_site_cfg *cfg) { (void)m; free(cfg); }

static mf_flow on_request_body(mf_module *m, mf_site_cfg *cfgp,
                               mf_request *req, mf_stream_chunk *chunk) {
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    (void)m; (void)req;
    if (!c || !chunk || !chunk->data) return MF_FLOW_CONTINUE;
    if (c->deny[0] && memmem(chunk->data, chunk->len, c->deny,
                             strlen(c->deny)))
        return MF_FLOW_DENY;
    if (c->from[0]) {
        size_t fl = strlen(c->from), tl = strlen(c->to), i;
        for (i = 0; i + fl <= chunk->len; i++) {
            if (!memcmp(chunk->data + i, c->from, fl)) {
                memcpy(chunk->data + i, c->to, tl);
                i += tl - 1;
            }
        }
    }
    return MF_FLOW_MODIFIED;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    ModCtx *ctx = calloc(1, sizeof(*ctx));
    mf_filter_ops ops;
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "request_body";
    ops.phases = MF_FILTER_PHASE_REQUEST_BODY;
    ops.priority = 15;
    ops.compile = compile_cfg;
    ops.free_site_cfg = free_cfg;
    ops.on_request_body = on_request_body;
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
    .id = "org.arremon.test.requestbody", .name = "test_request_body",
    .version = "1.0.0", .description = "test REQUEST_BODY fixture",
    .license = "MIT", .flags = 0, .init = mod_init, .shutdown = mod_shutdown,
    .configure = NULL
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
