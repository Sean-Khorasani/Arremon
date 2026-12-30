/* Test fixture for host secret_resolve (file:/env:/module providers). */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct mf_site_cfg { int active; };
typedef struct { const mf_host_api *host; } Ctx;

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    struct mf_site_cfg *c = calloc(1, sizeof(*c));
    (void)m; (void)site; (void)g; (void)gl; (void)s; (void)sl; (void)err;
    if (!c) return MF_STATUS_ERR;
    c->active = 1;
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
}
static void free_cfg(mf_module *m, mf_site_cfg *cfg) { (void)m; free(cfg); }

static mf_flow on_request(mf_module *m, mf_site_cfg *cfg, mf_request *req) {
    Ctx *c = (Ctx *)m;
    const mf_host_api *h = c->host;
    const char *ref;
    size_t rlen = 0, outlen = 0;
    char buf[1024];
    (void)cfg;
    ref = h->req_header_get(req, "X-Secret-Ref", &rlen);
    if (!ref || !rlen) return MF_FLOW_CONTINUE;
    if (rlen >= sizeof(buf)) {
        static const char msg[] = "ERR\n";
        h->req_respond(req, 400, "text/plain; charset=utf-8", msg,
                       sizeof(msg) - 1);
        return MF_FLOW_DENY;
    }
    {
        char refbuf[512];
        if (rlen >= sizeof(refbuf)) {
            static const char msg[] = "ERR\n";
            h->req_respond(req, 400, "text/plain; charset=utf-8", msg,
                           sizeof(msg) - 1);
            return MF_FLOW_DENY;
        }
        memcpy(refbuf, ref, rlen);
        refbuf[rlen] = 0;
        if (h->secret_resolve(m, refbuf, buf, sizeof(buf), &outlen) ==
            MF_STATUS_OK) {
            h->req_respond(req, 200, "text/plain; charset=utf-8", buf, outlen);
            h->wipe(buf, sizeof(buf));
            return MF_FLOW_DENY;
        }
    }
    {
        static const char msg[] = "ERR\n";
        h->req_respond(req, 404, "text/plain; charset=utf-8", msg,
                       sizeof(msg) - 1);
    }
    return MF_FLOW_DENY;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    Ctx *ctx;
    mf_filter_ops ops;
    if (!host || !host->secret_resolve || !host->wipe) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "test_secret: host API too old (needs ABI v1.13)");
        return MF_STATUS_ERR;
    }
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "test_secret";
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
    .id = "org.arremon.test.secret", .name = "test_secret", .version = "1.0.0",
    .description = "secret resolver fixture", .license = "MIT", .flags = 0,
    .init = mod_init, .shutdown = mod_shutdown, .configure = NULL
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
