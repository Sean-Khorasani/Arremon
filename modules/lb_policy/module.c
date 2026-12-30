/* Load-balancer policy module: registers named selection policies for global
 * `lb_policy <name>` proxy route pools.
 *
 * Policies:
 *   least_conn  choose the healthy upstream with the fewest active requests in
 *               this worker (ties go to the earliest candidate).
 *   hash        deterministic FNV-1a hash of client IP + host + path + target
 *               over healthy candidates (keeps the same client/route sticky).
 */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { const mf_host_api *host; } Ctx;

static int lb_least_conn(mf_module *m, const mf_lb_request *req,
                         const mf_lb_candidate *cands, uint32_t count,
                         uint32_t *out) {
    uint32_t i, best = 0;
    uint32_t best_active = UINT32_MAX;
    int found = 0;
    (void)m; (void)req;
    if (!cands || !out || !count) return -1;
    for (i = 0; i < count; i++) {
        if (!cands[i].healthy) continue;
        if (!found || cands[i].active < best_active) {
            best = i;
            best_active = cands[i].active;
            found = 1;
        }
    }
    if (!found) return -1;
    *out = best;
    return 0;
}

static uint64_t lb_hash_str(uint64_t h, const char *s) {
    const unsigned char *p = (const unsigned char *)(s ? s : "");
    while (*p) {
        h ^= (uint64_t)*p++;
        h *= 1099511628211ull;
    }
    h ^= 0xffu;
    h *= 1099511628211ull;
    return h;
}

static int lb_hash_select(mf_module *m, const mf_lb_request *req,
                          const mf_lb_candidate *cands, uint32_t count,
                          uint32_t *out) {
    uint64_t h = 1469598103934665603ull;
    uint32_t i, healthy = 0, pick;
    (void)m;
    if (!cands || !out || !count || !req) return -1;
    h = lb_hash_str(h, req->client_ip);
    h = lb_hash_str(h, req->host);
    h = lb_hash_str(h, req->path);
    h = lb_hash_str(h, req->target);
    for (i = 0; i < count; i++)
        if (cands[i].healthy) healthy++;
    if (!healthy) return -1;
    pick = (uint32_t)(h % healthy);
    for (i = 0; i < count; i++) {
        if (!cands[i].healthy) continue;
        if (pick-- == 0) {
            *out = i;
            return 0;
        }
    }
    return -1;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    Ctx *ctx;
    mf_lb_policy_ops lc, hs;
    if (!host || !host->register_lb_policy) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "lb_policy: host API too old (needs ABI v1.9)");
        return MF_STATUS_ERR;
    }
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&lc, 0, sizeof(lc));
    memset(&hs, 0, sizeof(hs));
    lc.size = sizeof(lc);
    lc.version = 1;
    lc.name = "least_conn";
    lc.select = lb_least_conn;
    hs.size = sizeof(hs);
    hs.version = 1;
    hs.name = "hash";
    hs.select = lb_hash_select;
    if (host->register_lb_policy((mf_module *)ctx, &lc, err) != MF_STATUS_OK ||
        host->register_lb_policy((mf_module *)ctx, &hs, err) != MF_STATUS_OK) {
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
    .id = "org.arremon.lb_policy",
    .name = "lb_policy",
    .version = "1.0.0",
    .description = "load-balancer policies (least_conn, consistent hash)",
    .license = "MIT",
    .flags = 0,
    .init = mod_init,
    .shutdown = mod_shutdown,
    .configure = NULL
};

MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj,
                                                   uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
