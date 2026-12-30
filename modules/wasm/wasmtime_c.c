#define _GNU_SOURCE
#include "wasmtime_c.h"

#include <dlfcn.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define WASM_META_BODY_CAP (1024u * 1024u)
#define WASM_MAX_HDRS 1024u

/* ------------------------------------------------------- dynamic helper */

static void *load_one(const char *path, char *err, size_t errlen) {
    void *dl;
    if (!path || !*path) return NULL;
    dl = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!dl && err && errlen) {
        const char *de = dlerror();
        snprintf(err, errlen, "wasmtime helper '%s': %s", path,
                 de ? de : "load failed");
    }
    return dl;
}

WasmtimeApi *wasmtime_api_open(char *err, size_t errlen) {
    char tried[512] = "";
    char path[1024];
    void *dl = NULL;
    const char *env = getenv("ARREMON_WASMTIME_LIB");
    WasmtimeApi *a;
    if (err && errlen) err[0] = 0;
    if (env && *env) {
        dl = load_one(env, err, errlen);
        if (dl) goto resolved;
    }
    {
        Dl_info info;
        if (dladdr((void *)&wasmtime_api_open, &info) && info.dli_fname) {
            const char *slash = strrchr(info.dli_fname, '/');
            if (slash) {
                size_t dl_len = (size_t)(slash - info.dli_fname);
                if (dl_len + 1 + sizeof("libarremon_wasmtime.so") < sizeof(path)) {
                    memcpy(path, info.dli_fname, dl_len);
                    path[dl_len] = 0;
                    strncat(path, "/libarremon_wasmtime.so",
                            sizeof(path) - strlen(path) - 1);
                    dl = load_one(path, NULL, 0);
                    if (dl) goto resolved;
                    snprintf(tried + strlen(tried), sizeof(tried) - strlen(tried),
                             "%s%s", tried[0] ? ", " : "", path);
                }
            }
        }
    }
    if (!dl) {
        static const char *const candidates[] = {
            "libarremon_wasmtime.so",
            "./build/modules/libarremon_wasmtime.so",
            "./libarremon_wasmtime.so"
        };
        size_t i;
        for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
            dl = load_one(candidates[i], NULL, 0);
            if (dl) break;
        }
    }
    if (!dl) {
        if (err && errlen) {
            snprintf(err, errlen,
                     "wasmtime backend not installed (build with 'make module-wasmtime'; tried %s%s)",
                     tried[0] ? tried : "ARREMON_WASMTIME_LIB/module dir",
                     env && *env ? ", ARREMON_WASMTIME_LIB" : "");
        }
        return NULL;
    }
resolved:
    a = calloc(1, sizeof(*a));
    if (!a) {
        dlclose(dl);
        return NULL;
    }
    a->dl = dl;
    a->abi_version = (uint32_t (*)(void))dlsym(dl, "mw_abi_version");
    a->runtime_new = (MwRuntime *(*)(char *, size_t))dlsym(dl, "mw_runtime_new");
    a->runtime_free = (void (*)(MwRuntime *))dlsym(dl, "mw_runtime_free");
    a->module_load = (MwModule *(*)(MwRuntime *, const char *, const uint8_t *,
                                    size_t, uint32_t, uint32_t, uint32_t,
                                    const char *, char *, size_t))
        dlsym(dl, "mw_module_load");
    a->module_free = (void (*)(MwModule *))dlsym(dl, "mw_module_free");
    a->module_hooks = (uint32_t (*)(const MwModule *))dlsym(dl, "mw_module_hooks");
    a->instance_new = (MwInstance *(*)(MwModule *, uint32_t, uint32_t, uint32_t,
                                       char *, size_t))
        dlsym(dl, "mw_instance_new");
    a->instance_free = (void (*)(MwInstance *))dlsym(dl, "mw_instance_free");
    a->call_request_headers = (int (*)(MwInstance *, MwHost *, int *, char *,
                                       size_t))
        dlsym(dl, "mw_call_request_headers");
    a->call_request_body = (int (*)(MwInstance *, MwHost *, const uint8_t *,
                                    size_t, int, int *, uint8_t *, size_t,
                                    size_t *, char *, size_t))
        dlsym(dl, "mw_call_request_body");
    a->call_response_headers = (int (*)(MwInstance *, MwHost *, int *, char *,
                                        size_t))
        dlsym(dl, "mw_call_response_headers");
    a->call_response_body = (int (*)(MwInstance *, MwHost *, const uint8_t *,
                                     size_t, int, int *, uint8_t *, size_t,
                                     size_t *, char *, size_t))
        dlsym(dl, "mw_call_response_body");
    a->call_response_end = (int (*)(MwInstance *, MwHost *, int, uint64_t,
                                    uint64_t, int *, char *, size_t))
        dlsym(dl, "mw_call_response_end");
    if (!a->abi_version || !a->runtime_new || !a->runtime_free ||
        !a->module_load || !a->module_free || !a->module_hooks ||
        !a->instance_new || !a->instance_free || !a->call_request_headers ||
        !a->call_request_body || !a->call_response_headers ||
        !a->call_response_body || !a->call_response_end) {
        if (err && errlen)
            snprintf(err, errlen, "wasmtime helper missing required symbols");
        dlclose(dl);
        free(a);
        return NULL;
    }
    if (a->abi_version() != MW_ABI_VERSION) {
        if (err && errlen)
            snprintf(err, errlen,
                     "wasmtime helper ABI mismatch (got %u, want %u)",
                     a->abi_version(), MW_ABI_VERSION);
        dlclose(dl);
        free(a);
        return NULL;
    }
    return a;
}

void wasmtime_api_close(WasmtimeApi *api) {
    if (!api) return;
    if (api->dl) dlclose(api->dl);
    free(api);
}

/* ----------------------------------------------------- shared callbacks */

static const char *map_meta(const mf_host_api *h, mf_request *req,
                            const char *key) {
    if (!h || !req || !key) return "";
    if (!strcmp(key, "method")) return h->req_method ? h->req_method(req) : "";
    if (!strcmp(key, "target")) return h->req_target ? h->req_target(req) : "";
    if (!strcmp(key, "path")) return h->req_path ? h->req_path(req) : "";
    if (!strcmp(key, "query")) return h->req_query ? h->req_query(req) : "";
    if (!strcmp(key, "host")) return h->req_host ? h->req_host(req) : "";
    if (!strcmp(key, "client_ip"))
        return h->req_client_ip ? h->req_client_ip(req) : "";
    if (!strcmp(key, "local_addr"))
        return h->req_local_addr ? h->req_local_addr(req) : "";
    if (!strcmp(key, "protocol"))
        return h->req_protocol ? h->req_protocol(req) : "";
    if (!strcmp(key, "sni")) return h->req_sni ? h->req_sni(req) : "";
    return "";
}

static int copy_header_value(const mf_host_api *h, mf_request *req,
                             mf_response *resp, int is_resp, const char *name,
                             char *out, size_t cap, size_t *len) {
    const char *v = NULL;
    size_t vl = 0;
    if (!h || !name) return -1;
    if (is_resp) {
        if (!resp || !h->resp_header_get) return -1;
        v = h->resp_header_get(resp, name, &vl);
    } else {
        if (!req || !h->req_header_get) return -1;
        v = h->req_header_get(req, name, &vl);
    }
    if (!v) return 0;
    if (vl > cap) return -1;
    if (vl && out) memcpy(out, v, vl);
    if (len) *len = vl;
    return 1;
}

static void do_log(const mf_host_api *h, uint32_t level, const char *msg) {
    if (h && h->log && msg)
        h->log((mf_module_log_level)level, msg);
}

static int do_metric(const mf_host_api *h, int type, const char *name,
                     double value) {
    int id;
    if (!h || !h->metric_register || !name) return -1;
    id = h->metric_register(name, type, "", "wasm module metric");
    if (id < 0) return -1;
    switch (type) {
    case 1: return h->metric_add && h->metric_add(id, value) == 0 ? 0 : -1;
    case 2: return h->metric_set && h->metric_set(id, value) == 0 ? 0 : -1;
    case 3: return h->metric_observe && h->metric_observe(id, value) == 0 ? 0 : -1;
    default: return -1;
    }
}

/* ----------------------------------------------------------- live host */

static void live_log(void *user, uint32_t level, const char *msg) {
    WasmLive *l = (WasmLive *)user;
    do_log(l ? l->host : NULL, level, msg);
}

static int live_req_header_count(void *user) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->req_header_count || !l->req) return -1;
    return l->host->req_header_count(l->req);
}

static int live_req_header_at(void *user, unsigned idx, const char **name,
                              size_t *nlen, const char **value, size_t *vlen) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->req_header_at || !l->req) return -1;
    return l->host->req_header_at(l->req, idx, name, nlen, value, vlen);
}

static int live_req_header_get(void *user, const char *name, char *out,
                               size_t cap, size_t *len) {
    WasmLive *l = (WasmLive *)user;
    return copy_header_value(l ? l->host : NULL, l ? l->req : NULL, NULL, 0,
                             name, out, cap, len);
}

static int live_req_header_set(void *user, const char *name, const char *val) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->req_header_set || !l->req) return -1;
    return l->host->req_header_set(l->req, name, val);
}

static int live_req_header_add(void *user, const char *name, const char *val) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->req_header_add || !l->req) return -1;
    return l->host->req_header_add(l->req, name, val);
}

static int live_req_header_remove(void *user, const char *name) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->req_header_remove || !l->req) return -1;
    return l->host->req_header_remove(l->req, name);
}

static int live_req_set_path(void *user, const char *path) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->req_set_path || !l->req) return -1;
    return l->host->req_set_path(l->req, path);
}

static const char *live_req_meta(void *user, const char *key) {
    WasmLive *l = (WasmLive *)user;
    return map_meta(l ? l->host : NULL, l ? l->req : NULL, key);
}

static int live_req_is_tls(void *user) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->req_is_tls || !l->req) return 0;
    return l->host->req_is_tls(l->req);
}

static int live_req_body(void *user, const unsigned char **data, size_t *len) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->req_body || !l->req) return -1;
    if (len) *len = 0;
    if (data) *data = l->host->req_body(l->req, len);
    if (len && *len > WASM_META_BODY_CAP) *len = WASM_META_BODY_CAP;
    return 0;
}

static int live_req_respond(void *user, int status, const char *ctype,
                            const unsigned char *body, size_t len) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->req_respond || !l->req) return -1;
    return l->host->req_respond(l->req, status, ctype, body, len) == 0 ? 0 : -1;
}

static int live_req_response_header(void *user, const char *name,
                                    const char *value) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->req_response_header || !l->req) return -1;
    return l->host->req_response_header(l->req, name, value) == 0 ? 0 : -1;
}

static int live_resp_status(void *user) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->resp_status || !l->resp) return -1;
    return l->host->resp_status(l->resp);
}

static void live_resp_set_status(void *user, int status) {
    WasmLive *l = (WasmLive *)user;
    if (l && l->host && l->host->resp_set_status && l->resp)
        l->host->resp_set_status(l->resp, status);
}

static int live_resp_header_get(void *user, const char *name, char *out,
                                size_t cap, size_t *len) {
    WasmLive *l = (WasmLive *)user;
    return copy_header_value(l ? l->host : NULL, NULL, l ? l->resp : NULL, 1,
                             name, out, cap, len);
}

static int live_resp_header_set(void *user, const char *name,
                                const char *val) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->resp_header_set || !l->resp) return -1;
    return l->host->resp_header_set(l->resp, name, val);
}

static int live_resp_header_add(void *user, const char *name,
                                const char *val) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->resp_header_add || !l->resp) return -1;
    return l->host->resp_header_add(l->resp, name, val);
}

static int live_resp_header_remove(void *user, const char *name) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->resp_header_remove || !l->resp) return -1;
    return l->host->resp_header_remove(l->resp, name);
}

static int live_resp_body(void *user, const unsigned char **data, size_t *len) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->resp_body || !l->resp) return -1;
    if (len) *len = 0;
    if (data) *data = l->host->resp_body(l->resp, len);
    if (len && *len > WASM_META_BODY_CAP) *len = WASM_META_BODY_CAP;
    return 0;
}

static int live_resp_body_set(void *user, const unsigned char *data,
                              size_t len) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->resp_body_set || !l->resp) return -1;
    return l->host->resp_body_set(l->resp, data, len) == 0 ? 0 : -1;
}

static uint64_t live_mono_ms(void *user) {
    WasmLive *l = (WasmLive *)user;
    return l && l->host && l->host->mono_ms ? l->host->mono_ms() : 0;
}

static int live_kv_get(void *user, const char *ns, const char *key,
                       unsigned char *out, size_t cap, size_t *len) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->kv_get || !l->mod) return -1;
    return l->host->kv_get(l->mod, ns, key, out, cap, len) == MF_STATUS_OK
               ? 0
               : -1;
}

static int live_kv_set(void *user, const char *ns, const char *key,
                       const unsigned char *data, size_t len, uint32_t ttl) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->kv_set || !l->mod) return -1;
    return l->host->kv_set(l->mod, ns, key, data, len, ttl) == MF_STATUS_OK
               ? 0
               : -1;
}

static int live_kv_delete(void *user, const char *ns, const char *key) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->kv_delete || !l->mod) return -1;
    return l->host->kv_delete(l->mod, ns, key) == MF_STATUS_OK ? 0 : -1;
}

static int live_kv_incr(void *user, const char *ns, const char *key,
                        int64_t delta, int64_t *value) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->host || !l->host->kv_incr || !l->mod) return -1;
    return l->host->kv_incr(l->mod, ns, key, delta, value) == MF_STATUS_OK
               ? 0
               : -1;
}

static int live_metric_add(void *user, const char *name, double value) {
    WasmLive *l = (WasmLive *)user;
    return do_metric(l ? l->host : NULL, 1, name, value);
}
static int live_metric_set(void *user, const char *name, double value) {
    WasmLive *l = (WasmLive *)user;
    return do_metric(l ? l->host : NULL, 2, name, value);
}
static int live_metric_observe(void *user, const char *name, double value) {
    WasmLive *l = (WasmLive *)user;
    return do_metric(l ? l->host : NULL, 3, name, value);
}

static int live_chunk_get(void *user, const unsigned char **data, size_t *len) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->chunk || !l->chunk->data) return -1;
    if (data) *data = l->chunk->data;
    if (len) *len = l->chunk->len;
    return 0;
}

static int live_chunk_set(void *user, const unsigned char *data, size_t len) {
    WasmLive *l = (WasmLive *)user;
    if (!l || !l->chunk || !l->chunk->data) return -1;
    if (len != l->chunk->len) return -1;
    if (len) memcpy(l->chunk->data, data, len);
    return 0;
}

void wasm_live_host(WasmLive *live, MwHost *out) {
    memset(out, 0, sizeof(*out));
    out->size = sizeof(*out);
    out->version = 1;
    out->user = live;
    out->log = live_log;
    out->req_header_count = live_req_header_count;
    out->req_header_at = live_req_header_at;
    out->req_header_get = live_req_header_get;
    out->req_header_set = live_req_header_set;
    out->req_header_add = live_req_header_add;
    out->req_header_remove = live_req_header_remove;
    out->req_set_path = live_req_set_path;
    out->req_meta = live_req_meta;
    out->req_is_tls = live_req_is_tls;
    out->req_body = live_req_body;
    out->req_respond = live_req_respond;
    out->req_response_header = live_req_response_header;
    out->resp_status = live_resp_status;
    out->resp_set_status = live_resp_set_status;
    out->resp_header_get = live_resp_header_get;
    out->resp_header_set = live_resp_header_set;
    out->resp_header_add = live_resp_header_add;
    out->resp_header_remove = live_resp_header_remove;
    out->resp_body = live_resp_body;
    out->resp_body_set = live_resp_body_set;
    out->mono_ms = live_mono_ms;
    out->kv_get = live_kv_get;
    out->kv_set = live_kv_set;
    out->kv_delete = live_kv_delete;
    out->kv_incr = live_kv_incr;
    out->metric_add = live_metric_add;
    out->metric_set = live_metric_set;
    out->metric_observe = live_metric_observe;
    out->chunk_get = live_chunk_get;
    out->chunk_set = live_chunk_set;
}

/* ------------------------------------------------------- request snapshot */

typedef struct {
    char *name;
    char *value;
} SnapHeader;

typedef struct {
    int type; /* 0 set, 1 add, 2 remove, 3 path, 4 respond, 5 response header */
    char *a;
    char *b;
    unsigned char *body;
    size_t blen;
    int status;
} SnapOp;

struct WasmSnapshot {
    const mf_host_api *host;
    mf_module *mod;
    char *method, *target, *path, *query, *hostname, *client_ip;
    char *local_addr, *protocol, *sni;
    int is_tls;
    SnapHeader *headers;
    size_t nheaders, capheaders;
    unsigned char *body;
    size_t body_len;
    SnapOp *ops;
    size_t nops, capops;
    int responded;
};

static char *xdup(const char *s) {
    size_t n;
    char *p;
    if (!s) s = "";
    n = strlen(s);
    p = malloc(n + 1);
    if (p) memcpy(p, s, n + 1);
    return p;
}

static void snap_free_headers(WasmSnapshot *s) {
    size_t i;
    for (i = 0; i < s->nheaders; i++) {
        free(s->headers[i].name);
        free(s->headers[i].value);
    }
    free(s->headers);
    s->headers = NULL;
    s->nheaders = s->capheaders = 0;
}

static void snap_free_ops(WasmSnapshot *s) {
    size_t i;
    for (i = 0; i < s->nops; i++) {
        free(s->ops[i].a);
        free(s->ops[i].b);
        free(s->ops[i].body);
    }
    free(s->ops);
    s->ops = NULL;
    s->nops = s->capops = 0;
}

void wasm_snapshot_free(WasmSnapshot *s) {
    if (!s) return;
    free(s->method);
    free(s->target);
    free(s->path);
    free(s->query);
    free(s->hostname);
    free(s->client_ip);
    free(s->local_addr);
    free(s->protocol);
    free(s->sni);
    free(s->body);
    snap_free_headers(s);
    snap_free_ops(s);
    free(s);
}

static int snap_reserve_headers(WasmSnapshot *s) {
    SnapHeader *nh;
    size_t nc;
    if (s->nheaders + 1 <= s->capheaders) return 0;
    nc = s->capheaders ? s->capheaders * 2 : 16;
    if (nc > WASM_MAX_HDRS) nc = WASM_MAX_HDRS;
    if (s->nheaders + 1 > nc) return -1;
    nh = realloc(s->headers, nc * sizeof(*nh));
    if (!nh) return -1;
    s->headers = nh;
    s->capheaders = nc;
    return 0;
}

static int snap_add_header_raw(WasmSnapshot *s, const char *name,
                               const char *value) {
    if (snap_reserve_headers(s)) return -1;
    s->headers[s->nheaders].name = xdup(name);
    s->headers[s->nheaders].value = xdup(value ? value : "");
    if (!s->headers[s->nheaders].name || !s->headers[s->nheaders].value) {
        free(s->headers[s->nheaders].name);
        free(s->headers[s->nheaders].value);
        return -1;
    }
    s->nheaders++;
    return 0;
}

static int snap_remove_header_raw(WasmSnapshot *s, const char *name) {
    size_t i, out = 0, nl = strlen(name);
    for (i = 0; i < s->nheaders; i++) {
        if (strlen(s->headers[i].name) == nl &&
            !strncasecmp(s->headers[i].name, name, nl)) {
            free(s->headers[i].name);
            free(s->headers[i].value);
            continue;
        }
        if (out != i) s->headers[out] = s->headers[i];
        out++;
    }
    s->nheaders = out;
    return 0;
}

static const char *snap_get_header(WasmSnapshot *s, const char *name,
                                   size_t *len) {
    size_t i, nl = strlen(name);
    for (i = 0; i < s->nheaders; i++) {
        if (strlen(s->headers[i].name) == nl &&
            !strncasecmp(s->headers[i].name, name, nl)) {
            if (len) *len = strlen(s->headers[i].value);
            return s->headers[i].value;
        }
    }
    return NULL;
}

static int snap_record_op(WasmSnapshot *s, int type, const char *a,
                          const char *b, const unsigned char *body,
                          size_t blen, int status) {
    SnapOp *op;
    size_t nc;
    if (s->nops + 1 > s->capops) {
        nc = s->capops ? s->capops * 2 : 8;
        op = realloc(s->ops, nc * sizeof(*op));
        if (!op) return -1;
        s->ops = op;
        s->capops = nc;
    }
    op = &s->ops[s->nops];
    memset(op, 0, sizeof(*op));
    op->type = type;
    op->a = a ? xdup(a) : NULL;
    op->b = b ? xdup(b) : NULL;
    op->status = status;
    if (body && blen) {
        op->body = malloc(blen);
        if (!op->body) {
            free(op->a);
            free(op->b);
            return -1;
        }
        memcpy(op->body, body, blen);
        op->blen = blen;
    }
    if ((a && !op->a) || (b && !op->b)) {
        free(op->a);
        free(op->b);
        free(op->body);
        return -1;
    }
    s->nops++;
    return 0;
}

WasmSnapshot *wasm_snapshot_new(const mf_host_api *host, mf_module *mod,
                                mf_request *req) {
    WasmSnapshot *s;
    int n, i;
    size_t blen = 0;
    const unsigned char *body;
    if (!host || !req) return NULL;
    s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->host = host;
    s->mod = mod;
    s->method = xdup(host->req_method ? host->req_method(req) : "");
    s->target = xdup(host->req_target ? host->req_target(req) : "");
    s->path = xdup(host->req_path ? host->req_path(req) : "");
    s->query = xdup(host->req_query ? host->req_query(req) : "");
    s->hostname = xdup(host->req_host ? host->req_host(req) : "");
    s->client_ip = xdup(host->req_client_ip ? host->req_client_ip(req) : "");
    s->local_addr = xdup(host->req_local_addr ? host->req_local_addr(req) : "");
    s->protocol = xdup(host->req_protocol ? host->req_protocol(req) : "");
    s->sni = xdup(host->req_sni ? host->req_sni(req) : "");
    s->is_tls = host->req_is_tls ? host->req_is_tls(req) : 0;
    if (!s->method || !s->target || !s->path || !s->query || !s->hostname ||
        !s->client_ip || !s->local_addr || !s->protocol || !s->sni)
        goto fail;
    if (host->req_body) {
        body = host->req_body(req, &blen);
        if (body && blen) {
            if (blen > WASM_META_BODY_CAP) blen = WASM_META_BODY_CAP;
            s->body = malloc(blen);
            if (!s->body) goto fail;
            memcpy(s->body, body, blen);
            s->body_len = blen;
        }
    }
    if (host->req_header_count && host->req_header_at) {
        n = host->req_header_count(req);
        if (n < 0) goto fail;
        if ((unsigned)n > WASM_MAX_HDRS) n = (int)WASM_MAX_HDRS;
        for (i = 0; i < n; i++) {
            const char *nm = NULL, *vl = NULL;
            size_t nl = 0, vll = 0;
            if (host->req_header_at(req, (unsigned)i, &nm, &nl, &vl, &vll))
                goto fail;
            if (snap_add_header_raw(s, nm ? nm : "", vl ? vl : "")) goto fail;
        }
    }
    return s;
fail:
    wasm_snapshot_free(s);
    return NULL;
}

static void snap_log(void *user, uint32_t level, const char *msg) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    do_log(s ? s->host : NULL, level, msg);
}

static int snap_req_header_count(void *user) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    return s ? (int)s->nheaders : -1;
}

static int snap_req_header_at(void *user, unsigned idx, const char **name,
                              size_t *nlen, const char **value, size_t *vlen) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    if (!s || idx >= s->nheaders) return -1;
    if (name) *name = s->headers[idx].name;
    if (value) *value = s->headers[idx].value;
    if (nlen) *nlen = strlen(s->headers[idx].name);
    if (vlen) *vlen = strlen(s->headers[idx].value);
    return 0;
}

static int snap_req_header_get(void *user, const char *name, char *out,
                               size_t cap, size_t *len) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    const char *v;
    size_t vl = 0;
    if (!s || !name) return -1;
    v = snap_get_header(s, name, &vl);
    if (!v) return 0;
    if (vl > cap) return -1;
    if (vl && out) memcpy(out, v, vl);
    if (len) *len = vl;
    return 1;
}

static int snap_req_header_set(void *user, const char *name, const char *val) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    if (!s || !name || !val) return -1;
    snap_remove_header_raw(s, name);
    if (snap_add_header_raw(s, name, val)) return -1;
    return snap_record_op(s, 0, name, val, NULL, 0, 0) ? -1 : 0;
}

static int snap_req_header_add(void *user, const char *name, const char *val) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    if (!s || !name || !val) return -1;
    if (snap_add_header_raw(s, name, val)) return -1;
    return snap_record_op(s, 1, name, val, NULL, 0, 0) ? -1 : 0;
}

static int snap_req_header_remove(void *user, const char *name) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    if (!s || !name) return -1;
    snap_remove_header_raw(s, name);
    return snap_record_op(s, 2, name, NULL, NULL, 0, 0) ? -1 : 0;
}

static int snap_req_set_path(void *user, const char *path) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    char *np;
    if (!s || !path) return -1;
    np = xdup(path);
    if (!np) return -1;
    if (snap_record_op(s, 3, path, NULL, NULL, 0, 0)) {
        free(np);
        return -1;
    }
    free(s->path);
    s->path = np;
    return 0;
}

static const char *snap_req_meta(void *user, const char *key) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    if (!s || !key) return "";
    if (!strcmp(key, "method")) return s->method;
    if (!strcmp(key, "target")) return s->target;
    if (!strcmp(key, "path")) return s->path;
    if (!strcmp(key, "query")) return s->query;
    if (!strcmp(key, "host")) return s->hostname;
    if (!strcmp(key, "client_ip")) return s->client_ip;
    if (!strcmp(key, "local_addr")) return s->local_addr;
    if (!strcmp(key, "protocol")) return s->protocol;
    if (!strcmp(key, "sni")) return s->sni;
    return "";
}

static int snap_req_is_tls(void *user) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    return s ? s->is_tls : 0;
}

static int snap_req_body(void *user, const unsigned char **data, size_t *len) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    if (!s) return -1;
    if (data) *data = s->body;
    if (len) *len = s->body_len;
    return 0;
}

static int snap_req_respond(void *user, int status, const char *ctype,
                            const unsigned char *body, size_t len) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    if (!s) return -1;
    if (snap_record_op(s, 4, ctype, NULL, body, len, status)) return -1;
    s->responded = 1;
    return 0;
}

static int snap_req_response_header(void *user, const char *name,
                                    const char *value) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    if (!s || !name || !value) return -1;
    return snap_record_op(s, 5, name, value, NULL, 0, 0) ? -1 : 0;
}

static int snap_resp_status(void *user) { (void)user; return 0; }
static void snap_resp_set_status(void *user, int status) {
    (void)user; (void)status;
}
static int snap_resp_header_get(void *user, const char *name, char *out,
                                size_t cap, size_t *len) {
    (void)user; (void)name; (void)out; (void)cap;
    if (len) *len = 0;
    return 0;
}
static int snap_resp_header_set(void *user, const char *n, const char *v) {
    (void)user; (void)n; (void)v; return -1;
}
static int snap_resp_header_add(void *user, const char *n, const char *v) {
    (void)user; (void)n; (void)v; return -1;
}
static int snap_resp_header_remove(void *user, const char *n) {
    (void)user; (void)n; return -1;
}
static int snap_resp_body(void *user, const unsigned char **data, size_t *len) {
    (void)user;
    if (data) *data = NULL;
    if (len) *len = 0;
    return 0;
}
static int snap_resp_body_set(void *user, const unsigned char *d, size_t len) {
    (void)user; (void)d; (void)len; return -1;
}

static uint64_t snap_mono_ms(void *user) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    return s && s->host && s->host->mono_ms ? s->host->mono_ms() : 0;
}

static int snap_kv_get(void *user, const char *ns, const char *key,
                       unsigned char *out, size_t cap, size_t *len) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    if (!s || !s->host || !s->host->kv_get || !s->mod) return -1;
    return s->host->kv_get(s->mod, ns, key, out, cap, len) == MF_STATUS_OK
               ? 0
               : -1;
}

static int snap_kv_set(void *user, const char *ns, const char *key,
                       const unsigned char *data, size_t len, uint32_t ttl) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    if (!s || !s->host || !s->host->kv_set || !s->mod) return -1;
    return s->host->kv_set(s->mod, ns, key, data, len, ttl) == MF_STATUS_OK
               ? 0
               : -1;
}

static int snap_kv_delete(void *user, const char *ns, const char *key) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    if (!s || !s->host || !s->host->kv_delete || !s->mod) return -1;
    return s->host->kv_delete(s->mod, ns, key) == MF_STATUS_OK ? 0 : -1;
}

static int snap_kv_incr(void *user, const char *ns, const char *key,
                        int64_t delta, int64_t *value) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    if (!s || !s->host || !s->host->kv_incr || !s->mod) return -1;
    return s->host->kv_incr(s->mod, ns, key, delta, value) == MF_STATUS_OK
               ? 0
               : -1;
}

static int snap_metric_add(void *user, const char *name, double value) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    return do_metric(s ? s->host : NULL, 1, name, value);
}
static int snap_metric_set(void *user, const char *name, double value) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    return do_metric(s ? s->host : NULL, 2, name, value);
}
static int snap_metric_observe(void *user, const char *name, double value) {
    WasmSnapshot *s = (WasmSnapshot *)user;
    return do_metric(s ? s->host : NULL, 3, name, value);
}

static int snap_chunk_get(void *user, const unsigned char **data, size_t *len) {
    (void)user;
    if (data) *data = NULL;
    if (len) *len = 0;
    return -1;
}
static int snap_chunk_set(void *user, const unsigned char *data, size_t len) {
    (void)user; (void)data; (void)len; return -1;
}

void wasm_snapshot_host(WasmSnapshot *s, MwHost *out) {
    memset(out, 0, sizeof(*out));
    out->size = sizeof(*out);
    out->version = 1;
    out->user = s;
    out->log = snap_log;
    out->req_header_count = snap_req_header_count;
    out->req_header_at = snap_req_header_at;
    out->req_header_get = snap_req_header_get;
    out->req_header_set = snap_req_header_set;
    out->req_header_add = snap_req_header_add;
    out->req_header_remove = snap_req_header_remove;
    out->req_set_path = snap_req_set_path;
    out->req_meta = snap_req_meta;
    out->req_is_tls = snap_req_is_tls;
    out->req_body = snap_req_body;
    out->req_respond = snap_req_respond;
    out->req_response_header = snap_req_response_header;
    out->resp_status = snap_resp_status;
    out->resp_set_status = snap_resp_set_status;
    out->resp_header_get = snap_resp_header_get;
    out->resp_header_set = snap_resp_header_set;
    out->resp_header_add = snap_resp_header_add;
    out->resp_header_remove = snap_resp_header_remove;
    out->resp_body = snap_resp_body;
    out->resp_body_set = snap_resp_body_set;
    out->mono_ms = snap_mono_ms;
    out->kv_get = snap_kv_get;
    out->kv_set = snap_kv_set;
    out->kv_delete = snap_kv_delete;
    out->kv_incr = snap_kv_incr;
    out->metric_add = snap_metric_add;
    out->metric_set = snap_metric_set;
    out->metric_observe = snap_metric_observe;
    out->chunk_get = snap_chunk_get;
    out->chunk_set = snap_chunk_set;
}

int wasm_snapshot_responded(const WasmSnapshot *s) { return s ? s->responded : 0; }

int wasm_snapshot_replay(WasmSnapshot *s, mf_request *req) {
    const mf_host_api *h;
    size_t i;
    if (!s || !req || !s->host) return -1;
    h = s->host;
    for (i = 0; i < s->nops; i++) {
        SnapOp *op = &s->ops[i];
        int rc = 0;
        switch (op->type) {
        case 0:
            if (h->req_header_set) rc = h->req_header_set(req, op->a, op->b);
            break;
        case 1:
            if (h->req_header_add) rc = h->req_header_add(req, op->a, op->b);
            break;
        case 2:
            if (h->req_header_remove) rc = h->req_header_remove(req, op->a);
            break;
        case 3:
            if (h->req_set_path) rc = h->req_set_path(req, op->a);
            break;
        case 4:
            if (h->req_respond)
                rc = h->req_respond(req, op->status, op->a, op->body,
                                    op->blen);
            break;
        case 5:
            if (h->req_response_header)
                rc = h->req_response_header(req, op->a, op->b);
            break;
        default:
            rc = 0;
            break;
        }
        if (rc != 0) return -1;
    }
    return 0;
}
