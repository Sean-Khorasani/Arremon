/* Test fixture for the ABI v1.11 session store host API.
 *
 * Intercepts requests whose path starts with the configured prefix (default
 * /session) and have header X-Session-Op: set|get|del.
 *   X-Session-Key    session key (required)
 *   X-Session-Value  value for set
 *   X-Session-Ttl    TTL seconds for set (default 60)
 * Responses: "OK\n", "FOUND:<value>", "MISS\n", "ERR\n" / "ERR immediate\n".
 * Requests pause asynchronously until the session store callback resumes them.
 */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "../common/modcfg.h"

struct mf_site_cfg { char path[128]; };
typedef struct { const mf_host_api *host; } Ctx;

typedef struct {
    const mf_host_api *host;
    mf_request *req;
    int status;
    char resp[1200];
    size_t resp_len;
} Job;

static void job_finish(Job *j) {
    if (j->host->req_is_alive(j->req)) {
        j->host->req_respond(j->req, j->status, "text/plain; charset=utf-8",
                             j->resp, j->resp_len);
        j->host->req_resume(j->req, MF_FLOW_DENY);
    } else {
        j->host->req_resume(j->req, MF_FLOW_CONTINUE);
    }
    free(j);
}

static void get_done(void *ud, int found, const unsigned char *value,
                     size_t value_len) {
    Job *j = (Job *)ud;
    if (found == 1) {
        j->status = 200;
        j->resp_len = 6;
        memcpy(j->resp, "FOUND:", 6);
        if (value && value_len) {
            size_t take = value_len;
            if (take > sizeof(j->resp) - j->resp_len)
                take = sizeof(j->resp) - j->resp_len;
            memcpy(j->resp + j->resp_len, value, take);
            j->resp_len += take;
        }
    } else if (found == 0) {
        j->status = 200;
        memcpy(j->resp, "MISS\n", 5);
        j->resp_len = 5;
    } else {
        j->status = 502;
        memcpy(j->resp, "ERR\n", 4);
        j->resp_len = 4;
    }
    job_finish(j);
}

static void set_done(void *ud, int ok) {
    Job *j = (Job *)ud;
    j->status = ok ? 200 : 502;
    if (ok) {
        memcpy(j->resp, "OK\n", 3);
        j->resp_len = 3;
    } else {
        memcpy(j->resp, "ERR\n", 4);
        j->resp_len = 4;
    }
    job_finish(j);
}

static mf_status parse_cfg(const char *g, size_t gl, const char *s, size_t sl,
                           struct mf_site_cfg *c, mf_error *err) {
    const char *parts[2] = {g, s};
    size_t lens[2] = {gl, sl};
    int pi;
    snprintf(c->path, sizeof(c->path), "/session");
    for (pi = 0; pi < 2; pi++) {
        ModCfg it;
        char line[512];
        modcfg_init(&it, parts[pi], lens[pi]);
        while (modcfg_line(&it, line, sizeof(line))) {
            char *a[4];
            int n = modcfg_split(line, a, 4);
            if (!n) continue;
            if (!strcmp(a[0], "path") && n == 2 && a[1][0] == '/' &&
                strlen(a[1]) < sizeof(c->path)) {
                snprintf(c->path, sizeof(c->path), "%s", a[1]);
            } else {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "test_session: unknown directive '%s'", a[0]);
                return MF_STATUS_ERR;
            }
        }
    }
    return MF_STATUS_OK;
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    struct mf_site_cfg *c = calloc(1, sizeof(*c));
    (void)m;
    (void)site;
    if (!c) return MF_STATUS_ERR;
    if (parse_cfg(g, gl, s, sl, c, err) != MF_STATUS_OK) {
        free(c);
        return MF_STATUS_ERR;
    }
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
}

static void free_cfg(mf_module *m, mf_site_cfg *cfg) {
    (void)m;
    free(cfg);
}

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    Ctx *ctx = (Ctx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    const mf_host_api *h = ctx->host;
    const char *path, *op, *key, *val, *ttl_s;
    size_t op_len = 0, key_len = 0, val_len = 0, ttl_len = 0;
    unsigned ttl = 60;
    Job *j;
    int rc;
    if (!c || !h->req_path || !h->req_header_get) return MF_FLOW_CONTINUE;
    path = h->req_path(req);
    if (!path || strncmp(path, c->path, strlen(c->path))) return MF_FLOW_CONTINUE;
    op = h->req_header_get(req, "X-Session-Op", &op_len);
    if (!op || !op_len) return MF_FLOW_CONTINUE;
    key = h->req_header_get(req, "X-Session-Key", &key_len);
    if (!key || !key_len || key_len > 512) {
        static const char bad[] = "ERR bad request\n";
        h->req_respond(req, 400, "text/plain; charset=utf-8", bad,
                       sizeof(bad) - 1);
        return MF_FLOW_DENY;
    }
    op = h->req_header_get(req, "X-Session-Op", &op_len);
    j = calloc(1, sizeof(*j));
    if (!j) return MF_FLOW_ERROR;
    j->host = h;
    j->req = req;
    if (op_len == 3 && !strncasecmp(op, "set", 3)) {
        val = h->req_header_get(req, "X-Session-Value", &val_len);
        if (!val) {
            val = "";
            val_len = 0;
        }
        ttl_s = h->req_header_get(req, "X-Session-Ttl", &ttl_len);
        if (ttl_s && ttl_len) {
            char buf[32];
            size_t n = ttl_len < sizeof(buf) - 1 ? ttl_len : sizeof(buf) - 1;
            char *end = NULL;
            long v;
            memcpy(buf, ttl_s, n);
            buf[n] = 0;
            v = strtol(buf, &end, 10);
            if (!end || *end || v < 0) {
                free(j);
                static const char bad[] = "ERR bad ttl\n";
                h->req_respond(req, 400, "text/plain; charset=utf-8", bad,
                               sizeof(bad) - 1);
                return MF_FLOW_DENY;
            }
            ttl = (unsigned)v;
        }
        rc = h->session_set(m, key, key_len,
                            (const unsigned char *)val, val_len, ttl,
                            set_done, j);
    } else if (op_len == 3 && !strncasecmp(op, "get", 3)) {
        rc = h->session_get(m, key, key_len, get_done, j);
    } else if (op_len == 3 && !strncasecmp(op, "del", 3)) {
        rc = h->session_delete(m, key, key_len, set_done, j);
    } else {
        free(j);
        static const char bad[] = "ERR bad op\n";
        h->req_respond(req, 400, "text/plain; charset=utf-8", bad,
                       sizeof(bad) - 1);
        return MF_FLOW_DENY;
    }
    if (rc != 0) {
        static const char err[] = "ERR immediate\n";
        free(j);
        h->req_respond(req, 502, "text/plain; charset=utf-8", err,
                       sizeof(err) - 1);
        return MF_FLOW_DENY;
    }
    return MF_FLOW_PAUSE;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    Ctx *ctx;
    mf_filter_ops ops;
    if (!host || !host->session_get || !host->session_set ||
        !host->session_delete || !host->req_resume || !host->req_is_alive) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "test_session: host API too old (needs ABI v1.11)");
        return MF_STATUS_ERR;
    }
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "test_session";
    ops.phases = MF_FILTER_PHASE_REQUEST;
    ops.priority = 10;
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
    .id = "org.arremon.test.session",
    .name = "test_session",
    .version = "1.0.0",
    .description = "session store host API fixture module",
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
