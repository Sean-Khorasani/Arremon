/* Fixture module for async request pause/resume tests.
 *
 * Config directives:
 *   async_path <prefix>   paths that pause asynchronously (default /async)
 *   delay_ms <n>          worker-pool delay before resuming (default 50)
 *   deny <0|1>            after the delay, answer 403 and deny (default 0)
 *   header_name <name>    request header set on successful resume
 *   header_value <value>  value for header_name
 */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct mf_site_cfg {
    char path[128];
    int delay_ms;
    int deny;
    char header_name[64];
    char header_value[128];
};

typedef struct {
    const mf_host_api *host;
} ModCtx;

typedef struct {
    const mf_host_api *host;
    mf_request *req;
    int delay_ms;
    int deny;
    const char *header_name;
    const char *header_value;
} AsyncJob;

static void trim(char *s) {
    size_t n = strlen(s), i;
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
                 s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = 0;
    for (i = 0; s[i] == ' ' || s[i] == '\t'; i++) {}
    if (i) memmove(s, s + i, strlen(s + i) + 1);
}

static int parse_cfg(const char *global_cfg, size_t glen,
                     const char *site_cfg, size_t slen,
                     struct mf_site_cfg *out, mf_error *err) {
    const char *parts[2] = {global_cfg, site_cfg};
    size_t lens[2] = {glen, slen};
    int pi;
    memset(out, 0, sizeof(*out));
    snprintf(out->path, sizeof(out->path), "/async");
    out->delay_ms = 50;
    snprintf(out->header_name, sizeof(out->header_name), "X-Mod-Async");
    snprintf(out->header_value, sizeof(out->header_value), "resumed");
    for (pi = 0; pi < 2; pi++) {
        const char *p = parts[pi];
        size_t left = lens[pi];
        if (!p) continue;
        while (left) {
            const char *nl = memchr(p, '\n', left);
            size_t ll = nl ? (size_t)(nl - p) : left;
            char line[1024], kw[64], a[512];
            if (ll >= sizeof(line)) ll = sizeof(line) - 1;
            memcpy(line, p, ll);
            line[ll] = 0;
            trim(line);
            if (line[0] && line[0] != '#') {
                kw[0] = a[0] = 0;
                if (sscanf(line, "%63s %511[^\n]", kw, a) == 2) {
                    trim(a);
                    if (!strcmp(kw, "async_path"))
                        snprintf(out->path, sizeof(out->path), "%s", a);
                    else if (!strcmp(kw, "delay_ms"))
                        out->delay_ms = atoi(a);
                    else if (!strcmp(kw, "deny"))
                        out->deny = atoi(a);
                    else if (!strcmp(kw, "header_name"))
                        snprintf(out->header_name, sizeof(out->header_name), "%s", a);
                    else if (!strcmp(kw, "header_value"))
                        snprintf(out->header_value, sizeof(out->header_value), "%s", a);
                    else if (err && !err->message[0])
                        snprintf(err->message, sizeof(err->message),
                                 "test_async: unknown directive %s", kw);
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

static void async_work(void *arg) {
    AsyncJob *j = (AsyncJob *)arg;
    struct timespec ts;
    ts.tv_sec = j->delay_ms / 1000;
    ts.tv_nsec = (long)(j->delay_ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) == -1) {}
}

static void async_done(void *arg) {
    AsyncJob *j = (AsyncJob *)arg;
    if (j->host->req_is_alive(j->req)) {
        if (j->deny) {
            j->host->req_respond(j->req, 403, "text/plain; charset=utf-8",
                                 "async denied\n", 13);
            j->host->req_resume(j->req, MF_FLOW_DENY);
        } else {
            if (j->header_name[0])
                j->host->req_header_set(j->req, j->header_name,
                                        j->header_value);
            j->host->req_resume(j->req, MF_FLOW_MODIFIED);
        }
    } else {
        j->host->req_resume(j->req, MF_FLOW_CONTINUE);
    }
    free(j);
}

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    ModCtx *ctx = (ModCtx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    const char *path;
    AsyncJob *j;
    if (!c || !c->delay_ms) return MF_FLOW_CONTINUE;
    path = ctx->host->req_path(req);
    if (!path || strncmp(path, c->path, strlen(c->path))) return MF_FLOW_CONTINUE;
    j = calloc(1, sizeof(*j));
    if (!j) return MF_FLOW_ERROR;
    j->host = ctx->host;
    j->req = req;
    j->delay_ms = c->delay_ms;
    j->deny = c->deny;
    j->header_name = c->header_name;
    j->header_value = c->header_value;
    if (ctx->host->async_submit(m, async_work, async_done, j) != 0) {
        free(j);
        return MF_FLOW_ERROR;
    }
    return MF_FLOW_PAUSE;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    ModCtx *ctx = calloc(1, sizeof(*ctx));
    mf_filter_ops ops;
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "async";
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
    .id = "org.arremon.test.async", .name = "test_async", .version = "1.0.0",
    .description = "test async pause/resume fixture module", .license = "MIT",
    .flags = 0, .init = mod_init, .shutdown = mod_shutdown, .configure = NULL
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
