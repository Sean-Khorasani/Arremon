/* Optional `wasm` module: sandboxed WebAssembly filter host.
 *
 * Guest modules are WebAssembly 1.0 MVP-subset binaries (i32/i64, structured
 * control flow, linear memory, function imports; see wasm_exec.h) with no
 * ambient filesystem, network or environment access. They interact with
 * Minnow only through imports in the `minnow` module namespace, each gated by
 * an explicit capability in the `allow` config directive and bounded by fuel,
 * memory and per-call size limits.
 *
 * Exported guest entry points (0 args, 1 i32 result = mf_flow):
 *   on_request_headers()   request filter (optional)
 *   on_response_headers()  response filter (optional)
 *
 * Config directives (global or per-site module block):
 *   wasm_path <file.wasm>      module path (required; site overrides global)
 *   fuel <instructions>        per-call instruction budget (default 200000)
 *   memory_pages <1..64>       guest linear-memory cap (default 16 => 1 MiB)
 *   max_wasm_bytes <64..4194304> maximum accepted .wasm file size (1 MiB)
 *   allow <cap>...             capabilities: log request_headers request_body
 *                              response_headers response_body kv time respond
 *                              (additive across global/site; default none) */
#define _GNU_SOURCE
#include <minnow/module.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "wasm_exec.h"
#include "../common/modcfg.h"

#define WASM_MAX_FILE      (4u * 1024u * 1024u)
#define WASM_MAX_BODY      (1024u * 1024u)
#define WASM_MAX_HDR_VALUE 16384u
#define WASM_MAX_PATH_LEN  512u
#define WASM_MAX_KV_KEY    128u
#define WASM_MAX_KV_VALUE  256u

enum {
    CAP_LOG          = 1u << 0,
    CAP_REQ_HDR      = 1u << 1,
    CAP_REQ_BODY     = 1u << 2,
    CAP_RESP_HDR     = 1u << 3,
    CAP_RESP_BODY    = 1u << 4,
    CAP_KV           = 1u << 5,
    CAP_TIME         = 1u << 6,
    CAP_RESPOND      = 1u << 7
};

typedef struct {
    const mf_host_api *host;
} WasmCtx;

typedef struct {
    WasmModule *mod;
    WasmInstance *inst;
    uint32_t fuel;
    uint32_t caps;
} WasmSiteCfg;

typedef struct {
    const char *name;
    uint8_t nargs;
    uint8_t nresults;
    uint32_t cap;
} ImportSpec;

static const ImportSpec import_specs[] = {
    { "log",              3, 1, CAP_LOG },
    { "req_header",       4, 1, CAP_REQ_HDR },
    { "req_header_set",   4, 1, CAP_REQ_HDR },
    { "req_header_remove", 2, 1, CAP_REQ_HDR },
    { "req_set_path",     2, 1, CAP_REQ_HDR },
    { "req_path",         2, 1, CAP_REQ_HDR },
    { "req_method",       2, 1, CAP_REQ_HDR },
    { "req_query",        2, 1, CAP_REQ_HDR },
    { "req_host",         2, 1, CAP_REQ_HDR },
    { "req_client_ip",    2, 1, CAP_REQ_HDR },
    { "req_protocol",     2, 1, CAP_REQ_HDR },
    { "req_sni",          2, 1, CAP_REQ_HDR },
    { "req_tls",          0, 1, CAP_REQ_HDR },
    { "req_body",         2, 1, CAP_REQ_BODY },
    { "req_respond",      5, 1, CAP_RESPOND },
    { "resp_status",      0, 1, CAP_RESP_HDR },
    { "resp_status_set",  1, 1, CAP_RESP_HDR },
    { "resp_header",      4, 1, CAP_RESP_HDR },
    { "resp_header_set",  4, 1, CAP_RESP_HDR },
    { "resp_header_add",  4, 1, CAP_RESP_HDR },
    { "resp_header_remove", 2, 1, CAP_RESP_HDR },
    { "resp_body",        2, 1, CAP_RESP_BODY },
    { "resp_body_set",    2, 1, CAP_RESP_BODY },
    { "kv_get",           6, 1, CAP_KV },
    { "kv_set",           7, 1, CAP_KV },
    { "kv_delete",        4, 1, CAP_KV },
    { "kv_incr",          6, 1, CAP_KV },
    { "mono_ms",          0, 1, CAP_TIME }
};

static const ImportSpec *find_import_spec(const char *module, const char *name) {
    size_t i;
    if (!module || !name || strcmp(module, "minnow") != 0) return NULL;
    for (i = 0; i < sizeof(import_specs) / sizeof(import_specs[0]); i++)
        if (!strcmp(import_specs[i].name, name)) return &import_specs[i];
    return NULL;
}

typedef struct {
    uint32_t fuel;
    uint32_t memory_pages;
    uint32_t max_wasm_bytes;
    uint32_t caps;
    int has_path;
    char path[WASM_MAX_PATH_LEN];
} WasmParse;

static int parse_u32(const char *s, uint32_t min, uint32_t max, uint32_t *out) {
    char *end = NULL;
    unsigned long v;
    if (!s || !*s) return -1;
    errno = 0;
    v = strtoul(s, &end, 10);
    if (errno || !end || *end || v < min || v > max) return -1;
    *out = (uint32_t)v;
    return 0;
}

static int parse_cap(const char *s, uint32_t *caps) {
    if (!strcmp(s, "log")) *caps |= CAP_LOG;
    else if (!strcmp(s, "request_headers")) *caps |= CAP_REQ_HDR;
    else if (!strcmp(s, "request_body")) *caps |= CAP_REQ_BODY;
    else if (!strcmp(s, "response_headers")) *caps |= CAP_RESP_HDR;
    else if (!strcmp(s, "response_body")) *caps |= CAP_RESP_BODY;
    else if (!strcmp(s, "kv")) *caps |= CAP_KV;
    else if (!strcmp(s, "time")) *caps |= CAP_TIME;
    else if (!strcmp(s, "respond")) *caps |= CAP_RESPOND;
    else return -1;
    return 0;
}

static int parse_cfg_text(const char *text, size_t len, WasmParse *pf,
                          mf_error *err) {
    ModCfg mc;
    char line[1024];
    if (!text || !len) return MF_STATUS_OK;
    modcfg_init(&mc, text, len);
    while (modcfg_line(&mc, line, sizeof(line))) {
        char *argv[24];
        int ac = modcfg_split(line, argv, 24);
        if (ac < 1) continue;
        if (!strcmp(argv[0], "wasm_path")) {
            if (ac != 2 || strlen(argv[1]) >= sizeof(pf->path)) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "wasm: wasm_path requires one path");
                return MF_STATUS_ERR;
            }
            snprintf(pf->path, sizeof(pf->path), "%s", argv[1]);
            pf->has_path = 1;
        } else if (!strcmp(argv[0], "fuel")) {
            if (ac != 2 ||
                parse_u32(argv[1], 1, 100000000u, &pf->fuel)) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "wasm: invalid fuel value");
                return MF_STATUS_ERR;
            }
        } else if (!strcmp(argv[0], "memory_pages")) {
            if (ac != 2 ||
                parse_u32(argv[1], 1, WASM_MAX_PAGES, &pf->memory_pages)) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "wasm: memory_pages must be 1..%u",
                                  WASM_MAX_PAGES);
                return MF_STATUS_ERR;
            }
        } else if (!strcmp(argv[0], "max_wasm_bytes")) {
            if (ac != 2 ||
                parse_u32(argv[1], 64, WASM_MAX_FILE, &pf->max_wasm_bytes)) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "wasm: max_wasm_bytes must be 64..%u",
                                  WASM_MAX_FILE);
                return MF_STATUS_ERR;
            }
        } else if (!strcmp(argv[0], "allow")) {
            int i;
            if (ac < 2) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "wasm: allow requires capability names");
                return MF_STATUS_ERR;
            }
            for (i = 1; i < ac; i++) {
                if (parse_cap(argv[i], &pf->caps)) {
                    if (err) snprintf(err->message, sizeof(err->message),
                                      "wasm: unknown capability '%s'", argv[i]);
                    return MF_STATUS_ERR;
                }
            }
        } else {
            if (err) snprintf(err->message, sizeof(err->message),
                              "wasm: unknown directive '%s'", argv[0]);
            return MF_STATUS_ERR;
        }
    }
    return MF_STATUS_OK;
}

/* ------------------------------------------------------- guest helpers */

static char *guest_str(WasmInstance *inst, uint32_t ptr, uint32_t len,
                       size_t maxlen) {
    char *s;
    if (len > maxlen) return NULL;
    if ((uint64_t)ptr + len > (uint64_t)wasm_mem_size(inst)) return NULL;
    s = malloc((size_t)len + 1);
    if (!s) return NULL;
    if (len && wasm_mem_read(inst, ptr, s, len)) {
        free(s);
        return NULL;
    }
    s[len] = 0;
    if (len && memchr(s, 0, len)) {
        free(s);
        return NULL;
    }
    return s;
}

static int guest_write(WasmInstance *inst, uint32_t ptr, uint32_t cap,
                       const void *src, size_t len) {
    if (len > cap || len > (size_t)INT32_MAX) return -1;
    if (len && !src) return -1;
    if (len && wasm_mem_write(inst, ptr, src, len)) return -1;
    return (int)len;
}

static int guest_read_buf(WasmInstance *inst, uint32_t ptr, uint32_t len,
                          const unsigned char **out) {
    unsigned char *p;
    if (len > WASM_MAX_BODY) return -1;
    if ((uint64_t)ptr + len > (uint64_t)wasm_mem_size(inst)) return -1;
    p = malloc(len ? len : 1);
    if (!p) return -1;
    if (len && wasm_mem_read(inst, ptr, p, len)) {
        free(p);
        return -1;
    }
    *out = p;
    return (int)len;
}

static void put_le64(unsigned char *p, uint64_t v) {
    int i;
    for (i = 0; i < 8; i++) p[i] = (unsigned char)(v >> (8 * i));
}

typedef struct {
    const mf_host_api *host;
    mf_module *m;
    WasmSiteCfg *cfg;
    mf_request *req;
    mf_response *resp;
    int modified;
    int denied;
} WasmExec;

#define RET_I32(v) do { *ret = (int64_t)(int64_t)(int32_t)(v); \
                        *has_ret = 1; return 0; } while (0)
#define RET_I64(v) do { *ret = (int64_t)(v); *has_ret = 1; return 0; } while (0)

static int copy_req_string(WasmExec *ex, WasmInstance *inst,
                           const char *(*fn)(mf_request *), const int64_t *args,
                           int64_t *ret, int *has_ret) {
    const char *s;
    size_t len;
    if (!ex->req || !fn) RET_I32(-1);
    s = fn(ex->req);
    if (!s) RET_I32(-1);
    len = strlen(s);
    if (len > WASM_MAX_HDR_VALUE) RET_I32(-1);
    RET_I32(guest_write(inst, (uint32_t)args[0], (uint32_t)args[1], s, len));
}

static int copy_resp_string(WasmExec *ex, WasmInstance *inst,
                            const char *name, uint32_t out_ptr,
                            uint32_t out_cap) {
    const char *v;
    size_t len = 0;
    if (!ex->resp || !ex->host) return -1;
    v = ex->host->resp_header_get(ex->resp, name, &len);
    if (!v) return -1;
    if (len > out_cap) return -1;
    if (len && wasm_mem_write(inst, out_ptr, v, len)) return -1;
    return (int)len;
}

static int wasm_hostcall(void *user, WasmInstance *inst, const char *module,
                         const char *name, const int64_t *args, uint32_t nargs,
                         int64_t *ret, int *has_ret) {
    WasmExec *ex = (WasmExec *)user;
    const ImportSpec *spec = find_import_spec(module, name);
    const mf_host_api *h = ex && ex->host ? ex->host : NULL;
    *has_ret = 0;
    *ret = 0;
    if (!ex || !h || !spec || nargs != spec->nargs) return -1;
    if (!(ex->cfg->caps & spec->cap)) {
        /* Capability denials are reported to the guest as an error return
         * value; they are not host traps. */
        *ret = -1;
        *has_ret = 1;
        return 0;
    }

    if (!strcmp(name, "log")) {
        char msg[2049];
        char *s;
        mf_module_log_level lvl;
        s = guest_str(inst, (uint32_t)args[1], (uint32_t)args[2], 2048);
        if (!s) RET_I32(-1);
        snprintf(msg, sizeof(msg), "%s", s);
        free(s);
        switch ((int32_t)args[0]) {
        case 0: lvl = MF_LOGLEVEL_ERROR; break;
        case 1: lvl = MF_LOGLEVEL_WARN; break;
        case 2: lvl = MF_LOGLEVEL_INFO; break;
        case 3: lvl = MF_LOGLEVEL_DEBUG; break;
        default: lvl = MF_LOGLEVEL_INFO; break;
        }
        h->log(lvl, msg);
        RET_I32(0);
    }
    if (!strcmp(name, "req_header")) {
        const char *v;
        size_t vlen = 0;
        char *key;
        if (!ex->req) RET_I32(-1);
        key = guest_str(inst, (uint32_t)args[0], (uint32_t)args[1], 256);
        if (!key) RET_I32(-1);
        v = h->req_header_get(ex->req, key, &vlen);
        free(key);
        if (!v) RET_I32(-1);
        if (vlen > (uint32_t)args[3]) RET_I32(-1);
        if (vlen && wasm_mem_write(inst, (uint32_t)args[2], v, vlen))
            RET_I32(-1);
        RET_I32((int32_t)vlen);
    }
    if (!strcmp(name, "req_header_set") ||
        !strcmp(name, "req_header_remove") ||
        !strcmp(name, "req_set_path")) {
        char *a = guest_str(inst, (uint32_t)args[0], (uint32_t)args[1], 16384);
        int rc;
        if (!ex->req || !a) { free(a); RET_I32(-1); }
        if (!strcmp(name, "req_header_remove")) {
            rc = h->req_header_remove(ex->req, a);
        } else if (!strcmp(name, "req_set_path")) {
            rc = h->req_set_path(ex->req, a);
        } else {
            char *b = guest_str(inst, (uint32_t)args[2], (uint32_t)args[3],
                                WASM_MAX_HDR_VALUE);
            rc = b ? h->req_header_set(ex->req, a, b) : -1;
            free(b);
        }
        free(a);
        if (rc == 0) ex->modified = 1;
        RET_I32(rc == 0 ? 0 : -1);
    }
    if (!strcmp(name, "req_path"))
        return copy_req_string(ex, inst, h->req_path, args, ret, has_ret);
    if (!strcmp(name, "req_method"))
        return copy_req_string(ex, inst, h->req_method, args, ret, has_ret);
    if (!strcmp(name, "req_query"))
        return copy_req_string(ex, inst, h->req_query, args, ret, has_ret);
    if (!strcmp(name, "req_host"))
        return copy_req_string(ex, inst, h->req_host, args, ret, has_ret);
    if (!strcmp(name, "req_client_ip"))
        return copy_req_string(ex, inst, h->req_client_ip, args, ret, has_ret);
    if (!strcmp(name, "req_protocol"))
        return copy_req_string(ex, inst, h->req_protocol, args, ret, has_ret);
    if (!strcmp(name, "req_sni"))
        return copy_req_string(ex, inst, h->req_sni, args, ret, has_ret);
    if (!strcmp(name, "req_tls")) {
        if (!ex->req) RET_I32(-1);
        RET_I32(h->req_is_tls(ex->req));
    }
    if (!strcmp(name, "req_body")) {
        size_t blen = 0;
        const unsigned char *body;
        if (!ex->req) RET_I32(-1);
        body = h->req_body(ex->req, &blen);
        if (blen > (uint32_t)args[1] || blen > WASM_MAX_BODY) RET_I32(-1);
        if (blen && wasm_mem_write(inst, (uint32_t)args[0], body, blen))
            RET_I32(-1);
        RET_I32((int32_t)blen);
    }
    if (!strcmp(name, "req_respond")) {
        int status = (int32_t)args[0];
        char *ctype = NULL;
        const unsigned char *body = NULL;
        int blen = 0, rc;
        if (!ex->req || status < 100 || status > 599) RET_I32(-1);
        if (args[2] > 0) {
            ctype = guest_str(inst, (uint32_t)args[1], (uint32_t)args[2], 256);
            if (!ctype) RET_I32(-1);
        }
        if (args[4] > 0) {
            if (guest_read_buf(inst, (uint32_t)args[3], (uint32_t)args[4],
                               &body) < 0) {
                free(ctype);
                RET_I32(-1);
            }
            blen = (int)args[4];
        }
        rc = h->req_respond(ex->req, status,
                            ctype ? ctype : "text/plain; charset=utf-8",
                            body, (size_t)blen);
        free(ctype);
        free((void *)body);
        if (rc == 0) {
            ex->denied = 1;
            ex->modified = 1;
        }
        RET_I32(rc == 0 ? 0 : -1);
    }
    if (!strcmp(name, "resp_status")) {
        if (!ex->resp) RET_I32(-1);
        RET_I32(h->resp_status(ex->resp));
    }
    if (!strcmp(name, "resp_status_set")) {
        int status = (int32_t)args[0];
        if (!ex->resp || status < 100 || status > 599) RET_I32(-1);
        h->resp_set_status(ex->resp, status);
        ex->modified = 1;
        RET_I32(0);
    }
    if (!strcmp(name, "resp_header") ||
        !strcmp(name, "resp_header_set") ||
        !strcmp(name, "resp_header_add") ||
        !strcmp(name, "resp_header_remove")) {
        char *a;
        int rc;
        if (!ex->resp) RET_I32(-1);
        a = guest_str(inst, (uint32_t)args[0], (uint32_t)args[1], 256);
        if (!a) RET_I32(-1);
        if (!strcmp(name, "resp_header")) {
            rc = copy_resp_string(ex, inst, a, (uint32_t)args[2],
                                  (uint32_t)args[3]);
            free(a);
            RET_I32(rc);
        }
        if (!strcmp(name, "resp_header_remove")) {
            rc = h->resp_header_remove(ex->resp, a);
        } else {
            char *b = guest_str(inst, (uint32_t)args[2], (uint32_t)args[3],
                                WASM_MAX_HDR_VALUE);
            if (!b) rc = -1;
            else if (!strcmp(name, "resp_header_add"))
                rc = h->resp_header_add(ex->resp, a, b);
            else
                rc = h->resp_header_set(ex->resp, a, b);
            free(b);
        }
        free(a);
        if (rc == 0) ex->modified = 1;
        RET_I32(rc == 0 ? 0 : -1);
    }
    if (!strcmp(name, "resp_body")) {
        size_t blen = 0;
        const unsigned char *body;
        if (!ex->resp) RET_I32(-1);
        body = h->resp_body(ex->resp, &blen);
        if (blen > (uint32_t)args[1]) RET_I32(-1);
        if (blen && wasm_mem_write(inst, (uint32_t)args[0], body, blen))
            RET_I32(-1);
        RET_I32((int32_t)blen);
    }
    if (!strcmp(name, "resp_body_set")) {
        const unsigned char *body = NULL;
        int blen, rc;
        if (!ex->resp) RET_I32(-1);
        blen = guest_read_buf(inst, (uint32_t)args[0], (uint32_t)args[1], &body);
        if (blen < 0) RET_I32(-1);
        rc = h->resp_body_set(ex->resp, body, (size_t)blen);
        free((void *)body);
        if (rc == 0) ex->modified = 1;
        RET_I32(rc == 0 ? 0 : -1);
    }
    if (!strcmp(name, "kv_get") || !strcmp(name, "kv_set") ||
        !strcmp(name, "kv_delete") || !strcmp(name, "kv_incr")) {
        char *ns, *key;
        int rc;
        if (!ex->m) RET_I32(-1);
        ns = guest_str(inst, (uint32_t)args[0], (uint32_t)args[1], 128);
        key = guest_str(inst, (uint32_t)args[2], (uint32_t)args[3],
                        WASM_MAX_KV_KEY);
        if (!ns || !*ns || !key || !*key) {
            free(ns); free(key);
            RET_I32(-1);
        }
        if (!strcmp(name, "kv_get")) {
            unsigned char buf[WASM_MAX_KV_VALUE];
            size_t outlen = 0;
            uint32_t cap = (uint32_t)args[5];
            if (cap > sizeof(buf)) cap = sizeof(buf);
            rc = h->kv_get(ex->m, ns, key, buf, cap, &outlen) == MF_STATUS_OK
                     ? 0 : -1;
            if (rc == 0 && outlen > (uint32_t)args[5]) rc = -1;
            if (rc == 0 && outlen &&
                wasm_mem_write(inst, (uint32_t)args[4], buf, outlen))
                rc = -1;
            free(ns); free(key);
            RET_I32(rc == 0 ? (int32_t)outlen : -1);
        }
        if (!strcmp(name, "kv_delete")) {
            rc = h->kv_delete(ex->m, ns, key) == MF_STATUS_OK ? 0 : -1;
            free(ns); free(key);
            RET_I32(rc);
        }
        if (!strcmp(name, "kv_set")) {
            char *val = guest_str(inst, (uint32_t)args[4], (uint32_t)args[5],
                                  WASM_MAX_KV_VALUE);
            if (!val) { free(ns); free(key); RET_I32(-1); }
            rc = h->kv_set(ex->m, ns, key, val, strlen(val),
                           (uint32_t)args[6]) == MF_STATUS_OK ? 0 : -1;
            free(val); free(ns); free(key);
            RET_I32(rc);
        }
        /* kv_incr */
        {
            int64_t v = 0;
            unsigned char raw[8];
            rc = h->kv_incr(ex->m, ns, key, (int64_t)args[4], &v) ==
                     MF_STATUS_OK ? 0 : -1;
            if (rc == 0) {
                put_le64(raw, (uint64_t)v);
                if (wasm_mem_write(inst, (uint32_t)args[5], raw, 8)) rc = -1;
            }
            free(ns); free(key);
            RET_I32(rc);
        }
    }
    if (!strcmp(name, "mono_ms")) {
        RET_I64((int64_t)h->mono_ms());
    }
    return -1;
}

/* ----------------------------------------------------------- filter */

static mf_flow run_hook(WasmCtx *ctx, WasmSiteCfg *cfg, const char *export_name,
                        mf_request *req, mf_response *resp) {
    WasmExec ex;
    int64_t ret = 0;
    int has_ret = 0;
    char werr[WASM_ERR_MAX] = {0};
    int32_t gflow;
    if (!cfg || !cfg->inst || !cfg->mod) return MF_FLOW_CONTINUE;
    if (!wasm_module_has_export(cfg->mod, export_name))
        return MF_FLOW_CONTINUE;
    memset(&ex, 0, sizeof(ex));
    ex.host = ctx->host;
    ex.m = (mf_module *)ctx;
    ex.cfg = cfg;
    ex.req = req;
    ex.resp = resp;
    wasm_instance_set_fuel(cfg->inst, cfg->fuel);
    if (wasm_call_export(cfg->inst, export_name, NULL, 0, &ret, &has_ret,
                         wasm_hostcall, &ex, werr, sizeof(werr)) != 0) {
        ctx->host->log(MF_LOGLEVEL_WARN, werr);
        return MF_FLOW_ERROR;
    }
    if (ex.denied) return MF_FLOW_DENY;
    gflow = has_ret ? (int32_t)ret : 0;
    if (gflow == MF_FLOW_DENY) return MF_FLOW_DENY;
    if (gflow == MF_FLOW_ERROR || gflow == MF_FLOW_PAUSE ||
        gflow < 0 || gflow > MF_FLOW_PAUSE)
        return MF_FLOW_ERROR;
    if (ex.modified || gflow == MF_FLOW_MODIFIED) return MF_FLOW_MODIFIED;
    return MF_FLOW_CONTINUE;
}

static mf_flow wasm_on_request(mf_module *m, mf_site_cfg *cfgp,
                               mf_request *req) {
    return run_hook((WasmCtx *)m, (WasmSiteCfg *)cfgp, "on_request_headers",
                    req, NULL);
}

static mf_flow wasm_on_response(mf_module *m, mf_site_cfg *cfgp,
                                mf_request *req, mf_response *resp) {
    return run_hook((WasmCtx *)m, (WasmSiteCfg *)cfgp, "on_response_headers",
                    req, resp);
}

/* ------------------------------------------------------------ config */

static int load_wasm_file(const char *path, uint32_t max_bytes,
                          uint8_t **out, size_t *out_len, mf_error *err) {
    struct stat st;
    FILE *f;
    uint8_t *buf;
    size_t got;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "wasm: cannot open module '%.200s'", path);
        return -1;
    }
    if (st.st_size <= 0 || (uint64_t)st.st_size > max_bytes) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "wasm: module '%.120s' size out of range (max %u)",
                          path, max_bytes);
        return -1;
    }
    f = fopen(path, "rb");
    if (!f) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "wasm: cannot open module '%.200s'", path);
        return -1;
    }
    buf = malloc((size_t)st.st_size);
    if (!buf) {
        fclose(f);
        return -1;
    }
    got = fread(buf, 1, (size_t)st.st_size, f);
    fclose(f);
    if (got != (size_t)st.st_size) {
        free(buf);
        if (err) snprintf(err->message, sizeof(err->message),
                          "wasm: short read on '%.200s'", path);
        return -1;
    }
    *out = buf;
    *out_len = got;
    return 0;
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s,
                             size_t sl, mf_site_cfg **out, mf_error *err) {
    WasmParse pf;
    WasmModule *wm = NULL;
    WasmInstance *inst = NULL;
    WasmSiteCfg *cfg = NULL;
    uint8_t *bytes = NULL;
    size_t blen = 0, i;
    char werr[WASM_ERR_MAX] = {0};
    int have_req = 0, have_resp = 0;
    (void)m; (void)site;
    memset(&pf, 0, sizeof(pf));
    pf.fuel = 200000;
    pf.memory_pages = 16;
    pf.max_wasm_bytes = 1024u * 1024u;
    if (parse_cfg_text(g, gl, &pf, err) != MF_STATUS_OK) return MF_STATUS_ERR;
    if (parse_cfg_text(s, sl, &pf, err) != MF_STATUS_OK) return MF_STATUS_ERR;
    if (!pf.has_path) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "wasm: wasm_path is required");
        return MF_STATUS_ERR;
    }
    if (load_wasm_file(pf.path, pf.max_wasm_bytes, &bytes, &blen, err))
        return MF_STATUS_ERR;
    wm = wasm_module_load(bytes, blen, pf.memory_pages, werr, sizeof(werr));
    free(bytes);
    if (!wm) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "%.170s [%.60s]", werr, pf.path);
        return MF_STATUS_ERR;
    }
    for (i = 0; i < wasm_module_import_count(wm); i++) {
        const WasmImportInfo *ii = wasm_module_import(wm, (unsigned)i);
        const ImportSpec *spec = ii ? find_import_spec(ii->module, ii->name) : NULL;
        if (!spec || spec->nargs != ii->nargs ||
            spec->nresults != ii->nresults) {
            if (err) snprintf(err->message, sizeof(err->message),
                              "wasm: unsupported import '%s.%s' signature",
                              ii ? ii->module : "?", ii ? ii->name : "?");
            wasm_module_free(wm);
            return MF_STATUS_ERR;
        }
    }
    if (wasm_module_has_export(wm, "on_request_headers")) {
        uint32_t na = 0, nr = 0;
        if (wasm_module_export_sig(wm, "on_request_headers", &na, &nr) ||
            na != 0 || nr != 1) {
            if (err) snprintf(err->message, sizeof(err->message),
                              "wasm: on_request_headers must be () -> i32");
            wasm_module_free(wm);
            return MF_STATUS_ERR;
        }
        have_req = 1;
    }
    if (wasm_module_has_export(wm, "on_response_headers")) {
        uint32_t na = 0, nr = 0;
        if (wasm_module_export_sig(wm, "on_response_headers", &na, &nr) ||
            na != 0 || nr != 1) {
            if (err) snprintf(err->message, sizeof(err->message),
                              "wasm: on_response_headers must be () -> i32");
            wasm_module_free(wm);
            return MF_STATUS_ERR;
        }
        have_resp = 1;
    }
    if (!have_req && !have_resp) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "wasm: module must export on_request_headers or "
                          "on_response_headers");
        wasm_module_free(wm);
        return MF_STATUS_ERR;
    }
    inst = wasm_instance_new(wm, werr, sizeof(werr));
    if (!inst) {
        if (err) snprintf(err->message, sizeof(err->message), "%s", werr);
        wasm_module_free(wm);
        return MF_STATUS_ERR;
    }
    cfg = calloc(1, sizeof(*cfg));
    if (!cfg) {
        wasm_instance_free(inst);
        wasm_module_free(wm);
        return MF_STATUS_ERR;
    }
    cfg->mod = wm;
    cfg->inst = inst;
    cfg->fuel = pf.fuel;
    cfg->caps = pf.caps;
    *out = (mf_site_cfg *)cfg;
    return MF_STATUS_OK;
}

static void free_site_cfg(mf_module *m, mf_site_cfg *cfgp) {
    WasmSiteCfg *cfg = (WasmSiteCfg *)cfgp;
    (void)m;
    if (!cfg) return;
    wasm_instance_free(cfg->inst);
    wasm_module_free(cfg->mod);
    free(cfg);
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    WasmCtx *ctx;
    mf_filter_ops ops;
    if (!host || !host->req_header_set || !host->resp_header_set ||
        !host->req_respond || !host->kv_get || !host->alloc) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "wasm: host API too old");
        return MF_STATUS_ERR;
    }
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "wasm";
    ops.phases = MF_FILTER_PHASE_REQUEST | MF_FILTER_PHASE_RESPONSE;
    ops.priority = 25;
    ops.flags = MF_FILTER_FLAG_BODY | MF_FILTER_FLAG_RESP_MODIFY;
    ops.compile = compile_cfg;
    ops.free_site_cfg = free_site_cfg;
    ops.on_request = wasm_on_request;
    ops.on_response = wasm_on_response;
    if (host->register_filter((mf_module *)ctx, &ops, err) != MF_STATUS_OK) {
        free(ctx);
        return MF_STATUS_ERR;
    }
    *out = (mf_module *)ctx;
    return MF_STATUS_OK;
}

static void mod_shutdown(mf_module *m) {
    free(m);
}

static const mf_module_desc desc = {
    .size = sizeof(desc),
    .abi_major = MF_ABI_MAJOR,
    .abi_minor = MF_ABI_MINOR,
    .id = "org.minnow.wasm",
    .name = "wasm",
    .version = "0.1.0",
    .description = "sandboxed WebAssembly filter host (MVP subset, capability-limited)",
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
