/* Fixture module for the cross-worker shared KV host API.
 *
 * Config:
 *   ns <namespace>     (default "testkv")
 *   key <key>          (default "counter")
 *   op incr|get|set|delete
 *   value <text>       (for set)
 *   ttl_ms <n>         (for set, 0 = no expiry)
 * Each request stores the resulting value (or "missing") in the request
 * header X-Kv-Value so a backend can echo it. */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct mf_site_cfg {
    char ns[32];
    char key[64];
    char op[16];
    char value[256];
    unsigned ttl_ms;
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

static int parse_line(struct mf_site_cfg *c, const char *line, mf_error *err) {
    char kw[64], val[512];
    val[0] = 0;
    if (sscanf(line, "%63s %511[^\n]", kw, val) < 1) return 0;
    trim(val);
    if (!strcmp(kw, "ns")) snprintf(c->ns, sizeof(c->ns), "%s", val);
    else if (!strcmp(kw, "key")) snprintf(c->key, sizeof(c->key), "%s", val);
    else if (!strcmp(kw, "op")) snprintf(c->op, sizeof(c->op), "%s", val);
    else if (!strcmp(kw, "value")) snprintf(c->value, sizeof(c->value), "%s", val);
    else if (!strcmp(kw, "ttl_ms")) c->ttl_ms = (unsigned)strtoul(val, NULL, 10);
    else if (err && !err->message[0]) {
        snprintf(err->message, sizeof(err->message), "test_kv: unknown directive %s", kw);
        return -1;
    }
    return 0;
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    struct mf_site_cfg *c = calloc(1, sizeof(*c));
    const char *parts[2] = {g, s};
    size_t lens[2] = {gl, sl};
    int pi;
    (void)m; (void)site;
    if (!c) return MF_STATUS_ERR;
    snprintf(c->ns, sizeof(c->ns), "testkv");
    snprintf(c->key, sizeof(c->key), "counter");
    snprintf(c->op, sizeof(c->op), "incr");
    for (pi = 0; pi < 2; pi++) {
        const char *p = parts[pi];
        size_t left = lens[pi];
        while (p && left) {
            const char *nl = memchr(p, '\n', left);
            size_t ll = nl ? (size_t)(nl - p) : left;
            char line[1024];
            if (ll >= sizeof(line)) ll = sizeof(line) - 1;
            memcpy(line, p, ll);
            line[ll] = 0;
            trim(line);
            if (line[0] && line[0] != '#') {
                if (parse_line(c, line, err) != 0) {
                    free(c);
                    return MF_STATUS_ERR;
                }
            }
            if (!nl) break;
            left -= (size_t)(nl - p) + 1;
            p = nl + 1;
        }
    }
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
}
static void free_cfg(mf_module *m, mf_site_cfg *cfg) { (void)m; free(cfg); }

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    ModCtx *ctx = (ModCtx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    char out[300] = "missing";
    if (!c) return MF_FLOW_CONTINUE;
    if (!strcmp(c->op, "incr")) {
        int64_t v = 0;
        if (ctx->host->kv_incr(m, c->ns, c->key, 1, &v) == MF_STATUS_OK)
            snprintf(out, sizeof(out), "%lld", (long long)v);
        else
            snprintf(out, sizeof(out), "err");
    } else if (!strcmp(c->op, "get")) {
        unsigned char buf[256];
        size_t len = 0;
        if (ctx->host->kv_get(m, c->ns, c->key, buf, sizeof(buf), &len) == MF_STATUS_OK) {
            size_t n = len < sizeof(out) - 1 ? len : sizeof(out) - 1;
            memcpy(out, buf, n);
            out[n] = 0;
        }
    } else if (!strcmp(c->op, "set")) {
        if (ctx->host->kv_set(m, c->ns, c->key, c->value, strlen(c->value),
                              c->ttl_ms) == MF_STATUS_OK)
            snprintf(out, sizeof(out), "ok");
        else
            snprintf(out, sizeof(out), "err");
    } else if (!strcmp(c->op, "delete")) {
        if (ctx->host->kv_delete(m, c->ns, c->key) == MF_STATUS_OK)
            snprintf(out, sizeof(out), "ok");
        else
            snprintf(out, sizeof(out), "err");
    }
    ctx->host->req_header_set(req, "X-Kv-Value", out);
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
    ops.name = "kv";
    ops.phases = MF_FILTER_PHASE_REQUEST;
    ops.priority = 1;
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
    .id = "org.arremon.test.kv", .name = "test_kv", .version = "1.0.0",
    .description = "test shared KV fixture module", .license = "MIT",
    .flags = 0, .init = mod_init, .shutdown = mod_shutdown, .configure = NULL
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
