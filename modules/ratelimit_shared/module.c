/* Cross-worker shared fixed-window rate limiter module (P6 ecosystem).
 *
 * Uses host->kv_incr_ttl() (ABI v1.13) to atomically count requests per
 * window bucket in the shared-memory KV store, so all workers enforce one
 * global quota per client IP / API key / all requests.
 *
 * Config (global and/or site module block):
 *   limit <1..1000000>       requests allowed per window (required)
 *   window <1..86400>        window length in seconds (required)
 *   scope ip|api_key|global  keying scope (default ip)
 *   key_header <name>        header for api_key scope (default X-API-Key)
 *   action block|detect      default block (429) or log/audit only
 *   allow_path <prefix>      bypass prefix (repeatable, max 8)
 *   namespace <ns>           shared KV namespace (default ratelimit)
 */
#define _GNU_SOURCE
#include <minnow/module.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "../common/modcfg.h"

#define RL_MAX_ALLOW 8

struct mf_site_cfg {
    int active;
    unsigned limit;
    unsigned window;
    int scope; /* 0 ip, 1 api_key, 2 global */
    int detect;
    char key_header[64];
    char ns[32];
    char allow[RL_MAX_ALLOW][192];
    int nallow;
};

typedef struct {
    const mf_host_api *host;
    int m_req;
    int m_blocked;
} RlCtx;

static int parse_scope(const char *s, int *out) {
    if (!strcmp(s, "ip")) { *out = 0; return 0; }
    if (!strcmp(s, "api_key") || !strcmp(s, "key")) { *out = 1; return 0; }
    if (!strcmp(s, "global") || !strcmp(s, "all")) { *out = 2; return 0; }
    return -1;
}

static int parse_block(struct mf_site_cfg *c, const char *t, size_t len,
                       mf_error *err) {
    ModCfg it;
    char line[1024];
    if (!t || !len) return 0;
    modcfg_init(&it, t, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[4];
        int n = modcfg_split(line, a, 4);
        if (!n) continue;
        if (!strcmp(a[0], "limit") && n == 2) {
            char *end = NULL;
            long v = strtol(a[1], &end, 10);
            if (!end || *end || v < 1 || v > 1000000) goto bad;
            c->limit = (unsigned)v;
        } else if (!strcmp(a[0], "window") && n == 2) {
            char *end = NULL;
            long v = strtol(a[1], &end, 10);
            if (!end || *end || v < 1 || v > 86400) goto bad;
            c->window = (unsigned)v;
        } else if (!strcmp(a[0], "scope") && n == 2) {
            if (parse_scope(a[1], &c->scope)) goto bad;
        } else if (!strcmp(a[0], "key_header") && n == 2) {
            if (!a[1][0] || strlen(a[1]) >= sizeof(c->key_header) ||
                strpbrk(a[1], " \r\n:"))
                goto bad;
            snprintf(c->key_header, sizeof(c->key_header), "%s", a[1]);
        } else if (!strcmp(a[0], "action") && n == 2) {
            if (!strcmp(a[1], "block")) c->detect = 0;
            else if (!strcmp(a[1], "detect") || !strcmp(a[1], "detection"))
                c->detect = 1;
            else goto bad;
        } else if (!strcmp(a[0], "allow_path") && n == 2) {
            if (a[1][0] != '/' || strlen(a[1]) >= sizeof(c->allow[0]) ||
                c->nallow >= RL_MAX_ALLOW)
                goto bad;
            snprintf(c->allow[c->nallow++], sizeof(c->allow[0]), "%s", a[1]);
        } else if (!strcmp(a[0], "namespace") && n == 2) {
            size_t i, ln = strlen(a[1]);
            if (!ln || ln >= sizeof(c->ns)) goto bad;
            for (i = 0; i < ln; i++) {
                unsigned char ch = (unsigned char)a[1][i];
                if (!(isalnum(ch) || ch == '_' || ch == '-')) goto bad;
            }
            snprintf(c->ns, sizeof(c->ns), "%s", a[1]);
        } else {
            goto bad;
        }
    }
    return 0;
bad:
    if (err) snprintf(err->message, sizeof(err->message),
                      "ratelimit_shared: invalid directive or value");
    return -1;
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    struct mf_site_cfg *c = calloc(1, sizeof(*c));
    (void)m; (void)site;
    if (!c) return MF_STATUS_ERR;
    snprintf(c->key_header, sizeof(c->key_header), "X-API-Key");
    snprintf(c->ns, sizeof(c->ns), "ratelimit");
    if (parse_block(c, g, gl, err) || parse_block(c, s, sl, err)) {
        free(c);
        return MF_STATUS_ERR;
    }
    if (g || s) {
        if (!c->limit || !c->window) {
            if (err) snprintf(err->message, sizeof(err->message),
                              "ratelimit_shared: limit and window are required");
            free(c);
            return MF_STATUS_ERR;
        }
        c->active = 1;
    }
    *out = c;
    return MF_STATUS_OK;
}

static void free_cfg(mf_module *m, mf_site_cfg *cfg) { (void)m; free(cfg); }

static void rl_report(RlCtx *ctx, mf_request *req, struct mf_site_cfg *c,
                      int64_t count, unsigned retry) {
    char detail[192];
    const char *sc = c->scope == 0 ? "ip" : (c->scope == 1 ? "api_key" : "global");
    snprintf(detail, sizeof(detail),
             "scope=%s count=%lld limit=%u window=%u retry=%u",
             sc, (long long)count, c->limit, c->window, retry);
    if (ctx->host->log)
        ctx->host->log(MF_LOGLEVEL_WARN,
                       c->detect ? "ratelimit_shared: alert"
                                 : "ratelimit_shared: blocked");
    if (ctx->host->audit_event)
        ctx->host->audit_event((mf_module *)ctx, req, "ratelimit_shared",
                               detail);
    if (!c->detect && ctx->m_blocked >= 0 && ctx->host->metric_add)
        ctx->host->metric_add(ctx->m_blocked, 1.0);
}

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    RlCtx *ctx = (RlCtx *)m;
    const mf_host_api *h = ctx->host;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    char key[64], hdr_num[32];
    const char *path, *ident;
    time_t now;
    unsigned long long bucket;
    long long remain;
    uint32_t ttl_ms;
    int64_t count = 0;
    int i, klen;
    size_t kbase;
    if (!c || !c->active) return MF_FLOW_CONTINUE;
    path = h->req_path(req);
    for (i = 0; i < c->nallow; i++)
        if (path && !strncmp(path, c->allow[i], strlen(c->allow[i])))
            return MF_FLOW_CONTINUE;
    if (c->scope == 1) {
        size_t vl = 0;
        const char *v = h->req_header_get(req, c->key_header, &vl);
        if (v && vl) {
            unsigned char digest[32];
            if (h->sha256(v, vl, digest) == 0) {
                ident = NULL; /* handled below */
                snprintf(key, sizeof(key), "key:");
                for (i = 0; i < 8; i++)
                    snprintf(key + 4 + (size_t)i * 2,
                             sizeof(key) - 4 - (size_t)i * 2, "%02x",
                             digest[i]);
                /* bucket appended below */
            } else {
                ident = h->req_client_ip(req);
                snprintf(key, sizeof(key), "ip:%.40s", ident ? ident : "");
            }
        } else {
            ident = h->req_client_ip(req);
            snprintf(key, sizeof(key), "ip:%.40s", ident ? ident : "");
        }
    } else if (c->scope == 2) {
        snprintf(key, sizeof(key), "global");
    } else {
        ident = h->req_client_ip(req);
        snprintf(key, sizeof(key), "ip:%.48s", ident ? ident : "");
    }
    now = (time_t)time(NULL);
    bucket = (unsigned long long)now / (unsigned long long)c->window;
    remain = (long long)((bucket + 1) * (unsigned long long)c->window -
                         (unsigned long long)now);
    if (remain < 1) remain = 1;
    if (remain > 86400) remain = 86400;
    ttl_ms = (uint32_t)(remain * 1000);
    kbase = strlen(key);
    klen = snprintf(key + kbase, sizeof(key) - kbase, ":%llu", bucket);
    if (klen <= 0 || (size_t)klen >= sizeof(key) - kbase)
        return MF_FLOW_CONTINUE;
    if (ctx->m_req >= 0 && h->metric_add) h->metric_add(ctx->m_req, 1.0);
    if (h->kv_incr_ttl(m, c->ns, key, 1, ttl_ms, &count) != 0) {
        if (h->log)
            h->log(MF_LOGLEVEL_WARN,
                   "ratelimit_shared: shared KV unavailable (fail-open)");
        return MF_FLOW_CONTINUE;
    }
    if (count > (int64_t)c->limit) {
        rl_report(ctx, req, c, count, (unsigned)remain);
        if (c->detect) return MF_FLOW_CONTINUE;
        snprintf(hdr_num, sizeof(hdr_num), "%u", c->limit);
        h->req_response_header(req, "X-RateLimit-Limit", hdr_num);
        h->req_response_header(req, "X-RateLimit-Remaining", "0");
        snprintf(hdr_num, sizeof(hdr_num), "%u", (unsigned)remain);
        h->req_response_header(req, "Retry-After", hdr_num);
        {
            static const char msg[] = "Too Many Requests\n";
            h->req_respond(req, 429, "text/plain; charset=utf-8", msg,
                           sizeof(msg) - 1);
        }
        return MF_FLOW_DENY;
    }
    return MF_FLOW_CONTINUE;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    RlCtx *ctx;
    mf_filter_ops ops;
    if (!host || !host->kv_incr_ttl || !host->req_header_get ||
        !host->req_response_header || !host->req_respond || !host->sha256) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "ratelimit_shared: host API too old (needs ABI v1.13)");
        return MF_STATUS_ERR;
    }
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    ctx->m_req = ctx->m_blocked = -1;
    if (host->metric_register) {
        ctx->m_req = host->metric_register(
            "ratelimit_requests_total", MF_METRIC_COUNTER,
            "module=ratelimit_shared,kind=request",
            "Shared rate-limit inspected requests");
        ctx->m_blocked = host->metric_register(
            "ratelimit_blocked_total", MF_METRIC_COUNTER,
            "module=ratelimit_shared,kind=blocked",
            "Shared rate-limit rejected requests");
    }
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "ratelimit_shared";
    ops.phases = MF_FILTER_PHASE_REQUEST;
    ops.priority = 8;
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
    .size = sizeof(desc),
    .abi_major = MF_ABI_MAJOR,
    .abi_minor = MF_ABI_MINOR,
    .id = "org.minnow.ratelimit_shared",
    .name = "ratelimit_shared",
    .version = "1.0.0",
    .description = "cross-worker shared fixed-window rate limiter",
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
