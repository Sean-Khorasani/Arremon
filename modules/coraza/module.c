/* Optional native OWASP Coraza WAF bridge module.
 *
 * Loads libcoraza (github.com/corazawaf/libcoraza, the C ABI of the OWASP
 * Coraza Go engine) at runtime with dlopen(). Rules are loaded from a
 * ModSecurity SecLang-compatible rules file in each worker during config
 * compile; request headers/body and buffered response headers/body are
 * inspected through the public Arremon filter ABI.
 *
 * Config (global module block):
 *   library <path>        optional libcoraza path (default searches
 *                         libcoraza.so, libcoraza.so.1, libcoraza.so.0)
 *   rules_file <path>     required Coraza/SecLang rules file (Include works)
 *   mode block|detect     default block (detect logs/audits but allows)
 *   allow_path <prefix>   skip inspection for path prefix (repeatable, max 8)
 *
 * Mode note: put `SecRuleEngine On` in the rules file for both block and
 * detect listeners. The module's `mode detect` suppresses disruptive
 * responses while still receiving matched-rule callbacks and interventions
 * for audit/SOC logging (equivalent to a passive sensor).
 *
 * Reload: config reload / `module reload coraza` builds a fresh WAF
 * instance; in-flight requests keep their pinned transaction. The Go runtime
 * library handle is kept loaded for process lifetime (Go shared libraries are
 * not safely unloadable).
 */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <dlfcn.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "../common/modcfg.h"

typedef uintptr_t CorazaWafConfig;
typedef uintptr_t CorazaWaf;
typedef uintptr_t CorazaTx;
typedef uintptr_t CorazaRule;
typedef uintptr_t CorazaDebugLevel;
typedef uintptr_t CorazaSeverity;

typedef struct {
    char *action;
    int status;
    int pause;
    int disruptive;
    char *data;
    int rule_id;
} CorazaIntervention;

typedef void (*CorazaDebugCb)(void *ctx, CorazaDebugLevel level,
                              const char *msg, const char *fields);
typedef void (*CorazaErrorCb)(void *ctx, CorazaRule rule);

typedef struct {
    CorazaWafConfig (*new_waf_config)(void);
    int (*rules_add_file)(CorazaWafConfig cfg, char *file);
    int (*rules_add)(CorazaWafConfig cfg, char *directives);
    int (*add_debug_log_callback)(CorazaWafConfig cfg, CorazaDebugCb cb,
                                  void *ctx);
    int (*add_error_callback)(CorazaWafConfig cfg, CorazaErrorCb cb, void *ctx);
    int (*free_waf_config)(CorazaWafConfig cfg);
    CorazaWaf (*new_waf)(CorazaWafConfig cfg, char **err);
    CorazaTx (*new_transaction)(CorazaWaf waf);
    int (*process_connection)(CorazaTx tx, char *src, int src_port,
                              char *host, int host_port);
    int (*process_uri)(CorazaTx tx, char *uri, char *method, char *proto);
    int (*add_request_header)(CorazaTx tx, char *name, int name_len,
                              char *value, int value_len);
    int (*process_request_headers)(CorazaTx tx);
    int (*is_request_body_accessible)(CorazaTx tx);
    int (*append_request_body)(CorazaTx tx, unsigned char *data, int len);
    int (*process_request_body)(CorazaTx tx);
    int (*add_response_header)(CorazaTx tx, char *name, int name_len,
                               char *value, int value_len);
    int (*process_response_headers)(CorazaTx tx, int status, char *proto);
    int (*is_response_body_processable)(CorazaTx tx);
    int (*append_response_body)(CorazaTx tx, unsigned char *data, int len);
    int (*process_response_body)(CorazaTx tx);
    CorazaIntervention *(*intervention)(CorazaTx tx);
    int (*free_intervention)(CorazaIntervention *it);
    int (*process_logging)(CorazaTx tx);
    int (*free_transaction)(CorazaTx tx);
    int (*free_waf)(CorazaWaf waf);
    int (*version_num)(void);
    int (*rules_count)(CorazaWaf waf);
    void (*free_string)(char *s);
    int (*matched_rule_get_id)(CorazaRule rule);
    CorazaSeverity (*matched_rule_get_severity)(CorazaRule rule);
    char *(*matched_rule_get_error_log)(CorazaRule rule);
} CorazaApi;

#define CZ_MAX_ALLOW 8
#define CZ_MAX_EVENTS 48
#define CZ_MSG_LEN 192

typedef struct {
    int id;
    int severity;
    char msg[CZ_MSG_LEN];
} CorazaEvent;

typedef struct {
    CorazaEvent ev[CZ_MAX_EVENTS];
    int n;
} CorazaEvents;

typedef struct {
    const mf_host_api *host;
    void *dl;
    CorazaApi api;
    CorazaWaf waf;
    int loaded;
    int configured;
    int mode_detect;
    char lib_path[512];
    char rules_file[512];
    char allow[CZ_MAX_ALLOW][192];
    int nallow;
    int metric_requests;
    int metric_matches;
    int metric_blocked;
    CorazaEvents *cur_events;
} CorazaCtx;

struct mf_site_cfg {
    int active;
};

typedef struct {
    CorazaCtx *ctx;
    CorazaTx tx;
} CorazaState;

static void coraza_cleanup_waf(CorazaCtx *ctx) {
    if (!ctx) return;
    if (ctx->waf && ctx->api.free_waf) {
        ctx->api.free_waf(ctx->waf);
        ctx->waf = 0;
    }
    /* Keep ctx->dl loaded: unloading a Go c-shared runtime is unsafe. */
    ctx->loaded = 0;
}

#define CZ_LOAD(field, sym) do { \
        *(void **)(&ctx->api.field) = dlsym(ctx->dl, sym); \
        if (!ctx->api.field) { \
            snprintf(err, errlen, "coraza: missing symbol %s", sym); \
            return -1; \
        } \
    } while (0)

#define CZ_LOAD_OPT(field, sym) \
    *(void **)(&ctx->api.field) = dlsym(ctx->dl, sym)

static int coraza_load_lib(CorazaCtx *ctx, const char *path, char *err,
                           size_t errlen) {
    static const char *const defaults[] = {
        "libcoraza.so", "libcoraza.so.1", "libcoraza.so.0", NULL
    };
    int i;
    if (ctx->loaded) return 0;
    if (path && path[0]) {
        ctx->dl = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    } else {
        for (i = 0; defaults[i]; i++) {
            ctx->dl = dlopen(defaults[i], RTLD_NOW | RTLD_LOCAL);
            if (ctx->dl) break;
        }
    }
    if (!ctx->dl) {
        const char *e = dlerror();
        snprintf(err, errlen, "coraza: cannot load library%s%.150s: %.120s",
                 path && path[0] ? " " : "", path && path[0] ? path : "",
                 e ? e : "not found");
        return -1;
    }
    CZ_LOAD(new_waf_config, "coraza_new_waf_config");
    CZ_LOAD(rules_add_file, "coraza_rules_add_file");
    CZ_LOAD_OPT(rules_add, "coraza_rules_add");
    CZ_LOAD_OPT(add_debug_log_callback, "coraza_add_debug_log_callback");
    CZ_LOAD(add_error_callback, "coraza_add_error_callback");
    CZ_LOAD(free_waf_config, "coraza_free_waf_config");
    CZ_LOAD(new_waf, "coraza_new_waf");
    CZ_LOAD(new_transaction, "coraza_new_transaction");
    CZ_LOAD(process_connection, "coraza_process_connection");
    CZ_LOAD(process_uri, "coraza_process_uri");
    CZ_LOAD(add_request_header, "coraza_add_request_header");
    CZ_LOAD(process_request_headers, "coraza_process_request_headers");
    CZ_LOAD_OPT(is_request_body_accessible, "coraza_is_request_body_accessible");
    CZ_LOAD(append_request_body, "coraza_append_request_body");
    CZ_LOAD(process_request_body, "coraza_process_request_body");
    CZ_LOAD(add_response_header, "coraza_add_response_header");
    CZ_LOAD(process_response_headers, "coraza_process_response_headers");
    CZ_LOAD_OPT(is_response_body_processable, "coraza_is_response_body_processable");
    CZ_LOAD(append_response_body, "coraza_append_response_body");
    CZ_LOAD(process_response_body, "coraza_process_response_body");
    CZ_LOAD(intervention, "coraza_intervention");
    CZ_LOAD(free_intervention, "coraza_free_intervention");
    CZ_LOAD(process_logging, "coraza_process_logging");
    CZ_LOAD(free_transaction, "coraza_free_transaction");
    CZ_LOAD(free_waf, "coraza_free_waf");
    CZ_LOAD_OPT(version_num, "coraza_version_num");
    CZ_LOAD_OPT(rules_count, "coraza_rules_count");
    CZ_LOAD_OPT(free_string, "coraza_free_string");
    CZ_LOAD(matched_rule_get_id, "coraza_matched_rule_get_id");
    CZ_LOAD(matched_rule_get_severity, "coraza_matched_rule_get_severity");
    CZ_LOAD(matched_rule_get_error_log, "coraza_matched_rule_get_error_log");
    ctx->loaded = 1;
    return 0;
}

#undef CZ_LOAD
#undef CZ_LOAD_OPT

static void coraza_sanitize(char *dst, size_t cap, const char *src) {
    size_t o = 0;
    if (!cap) return;
    if (!src) { dst[0] = 0; return; }
    for (; *src && o + 1 < cap; src++) {
        unsigned char c = (unsigned char)*src;
        if (c == '\r' || c == '\n' || c == '\t') c = ' ';
        if (c < 0x20 || c == '"' || c == '\\') c = ' ';
        dst[o++] = (char)c;
    }
    dst[o] = 0;
}

/* Coraza invokes this synchronously from inside the Go engine for every
 * matched rule with the `log` action (both block and DetectionOnly). */
static void coraza_match_cb(void *uctx, CorazaRule rule) {
    CorazaCtx *ctx = (CorazaCtx *)uctx;
    CorazaEvents *evs = ctx ? ctx->cur_events : NULL;
    CorazaEvent *ev;
    char *log;
    if (!ctx || !ctx->loaded || !evs || evs->n >= CZ_MAX_EVENTS) return;
    ev = &evs->ev[evs->n];
    ev->id = ctx->api.matched_rule_get_id ? (int)ctx->api.matched_rule_get_id(rule) : 0;
    ev->severity = ctx->api.matched_rule_get_severity ?
                   (int)ctx->api.matched_rule_get_severity(rule) : 0;
    log = ctx->api.matched_rule_get_error_log ?
          ctx->api.matched_rule_get_error_log(rule) : NULL;
    coraza_sanitize(ev->msg, sizeof(ev->msg), log ? log : "");
    if (log) {
        if (ctx->api.free_string) ctx->api.free_string(log);
        else free(log);
    }
    evs->n++;
}

static const char *severity_name(int sev) {
    switch (sev) {
    case 1: return "debug";
    case 2: return "info";
    case 3: return "notice";
    case 4: return "warning";
    case 5: return "error";
    case 6: return "critical";
    case 7: return "alert";
    case 8: return "emergency";
    default: return "unknown";
    }
}

static void coraza_flush_events(CorazaCtx *ctx, mf_request *req,
                                const char *phase, CorazaEvents *evs) {
    int i;
    if (!ctx || !evs) return;
    for (i = 0; i < evs->n; i++) {
        CorazaEvent *ev = &evs->ev[i];
        char detail[400];
        char logmsg[512];
        const char *sev = severity_name(ev->severity);
        snprintf(detail, sizeof(detail),
                 "id=%d severity=%s phase=%s msg=%.*s",
                 ev->id, sev, phase, (int)sizeof(ev->msg) - 1, ev->msg);
        snprintf(logmsg, sizeof(logmsg), "coraza: match %s", detail);
        if (ctx->host->log) ctx->host->log(MF_LOGLEVEL_WARN, logmsg);
        if (ctx->host->audit_event)
            ctx->host->audit_event((mf_module *)ctx, req, "coraza_match", detail);
        if (ctx->host->metric_add && ctx->metric_matches >= 0)
            ctx->host->metric_add(ctx->metric_matches, 1.0);
    }
    evs->n = 0;
}

static CorazaEvents *coraza_events_begin(CorazaCtx *ctx, CorazaEvents *evs) {
    evs->n = 0;
    ctx->cur_events = evs;
    return evs;
}
static void coraza_events_end(CorazaCtx *ctx) {
    ctx->cur_events = NULL;
}

static mf_status coraza_configure(mf_module *m, uint32_t scope_index,
                                  const char *text, size_t len, mf_error *err) {
    CorazaCtx *ctx = (CorazaCtx *)m;
    ModCfg it;
    char line[1024];
    char lib[512] = "", rules[512] = "";
    int detect = ctx->mode_detect;
    int nallow = ctx->nallow;
    char allow[CZ_MAX_ALLOW][192];
    CorazaWafConfig cfg;
    char *cerr = NULL;
    if (scope_index != UINT32_MAX) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "coraza: module block must be global");
        return MF_STATUS_ERR;
    }
    if (ctx->configured) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "coraza: duplicate module block");
        return MF_STATUS_ERR;
    }
    memcpy(allow, ctx->allow, sizeof(allow));
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[4];
        int n = modcfg_split(line, a, 4);
        if (!n) continue;
        if (!strcmp(a[0], "library") && n == 2) {
            if (strlen(a[1]) >= sizeof(lib)) goto bad;
            snprintf(lib, sizeof(lib), "%s", a[1]);
        } else if (!strcmp(a[0], "rules_file") && n == 2) {
            if (strlen(a[1]) >= sizeof(rules)) goto bad;
            snprintf(rules, sizeof(rules), "%s", a[1]);
        } else if (!strcmp(a[0], "mode") && n == 2) {
            if (!strcmp(a[1], "block")) detect = 0;
            else if (!strcmp(a[1], "detect") || !strcmp(a[1], "detection"))
                detect = 1;
            else goto bad;
        } else if (!strcmp(a[0], "allow_path") && n == 2) {
            if (a[1][0] != '/' || strlen(a[1]) >= sizeof(allow[0]) ||
                nallow >= CZ_MAX_ALLOW)
                goto bad;
            snprintf(allow[nallow++], sizeof(allow[0]), "%s", a[1]);
        } else {
            goto bad;
        }
    }
    if (!rules[0]) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "coraza: rules_file is required");
        return MF_STATUS_ERR;
    }
    {
        char e[256] = "";
        if (coraza_load_lib(ctx, lib[0] ? lib : NULL, e, sizeof(e)) != 0) {
            if (err) snprintf(err->message, sizeof(err->message), "%s", e);
            return MF_STATUS_ERR;
        }
    }
    snprintf(ctx->lib_path, sizeof(ctx->lib_path), "%s", lib);
    snprintf(ctx->rules_file, sizeof(ctx->rules_file), "%s", rules);
    cfg = ctx->api.new_waf_config();
    if (!cfg) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "coraza: coraza_new_waf_config failed");
        return MF_STATUS_ERR;
    }
    ctx->api.add_error_callback(cfg, coraza_match_cb, ctx);
    ctx->api.rules_add_file(cfg, ctx->rules_file);
    ctx->waf = ctx->api.new_waf(cfg, &cerr);
    if (!ctx->waf) {
        if (err) {
            if (cerr) snprintf(err->message, sizeof(err->message),
                               "coraza: rules error: %.180s", cerr);
            else snprintf(err->message, sizeof(err->message),
                          "coraza: cannot load rules_file %.180s", rules);
        }
        if (cerr) {
            if (ctx->api.free_string) ctx->api.free_string(cerr);
            else free(cerr);
        }
        ctx->api.free_waf_config(cfg);
        return MF_STATUS_ERR;
    }
    if (cerr) {
        if (ctx->api.free_string) ctx->api.free_string(cerr);
        else free(cerr);
    }
    ctx->api.free_waf_config(cfg);
    ctx->mode_detect = detect;
    ctx->nallow = nallow;
    memcpy(ctx->allow, allow, sizeof(allow));
    ctx->configured = 1;
    {
        char msg[160];
        int ver = ctx->api.version_num ? ctx->api.version_num() : 0;
        int nrules = ctx->api.rules_count ? ctx->api.rules_count(ctx->waf) : 0;
        snprintf(msg, sizeof(msg),
                 "coraza: loaded libcoraza %d rules=%d mode=%s",
                 ver, nrules, detect ? "detect" : "block");
        ctx->host->log(MF_LOGLEVEL_INFO, msg);
    }
    return MF_STATUS_OK;
bad:
    if (err) snprintf(err->message, sizeof(err->message),
                      "coraza: invalid module config directive/value");
    return MF_STATUS_ERR;
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    CorazaCtx *ctx = (CorazaCtx *)m;
    struct mf_site_cfg *c;
    (void)site; (void)g; (void)gl; (void)s; (void)sl;
    if (!ctx->loaded || !ctx->waf) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "coraza: module block not configured");
        return MF_STATUS_ERR;
    }
    c = calloc(1, sizeof(*c));
    if (!c) return MF_STATUS_ERR;
    c->active = 1;
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
}

static void free_cfg(mf_module *m, mf_site_cfg *cfg) {
    (void)m;
    free(cfg);
}

static void coraza_req_cleanup(void *arg) {
    CorazaState *st = (CorazaState *)arg;
    if (st && st->tx && st->ctx && st->ctx->api.free_transaction) {
        st->ctx->api.free_transaction(st->tx);
        st->tx = 0;
    }
}

static int coraza_check_intervention(CorazaCtx *ctx, CorazaTx tx,
                                     CorazaIntervention **out) {
    CorazaIntervention *it = ctx->api.intervention ? ctx->api.intervention(tx) : NULL;
    *out = it;
    if (!it) return 0;
    if (!it->disruptive && it->status <= 0) return 0;
    return 1;
}

static void coraza_free_it(CorazaCtx *ctx, CorazaIntervention *it) {
    if (it) ctx->api.free_intervention(it);
}

static void coraza_report_block(CorazaCtx *ctx, mf_request *req,
                                CorazaIntervention *it, int blocked,
                                const char *phase) {
    char detail[256];
    int status = it && it->status > 0 ? it->status : 403;
    snprintf(detail, sizeof(detail),
             "status=%d blocked=%d rule_id=%d action=%.24s phase=%s",
             status, blocked, it ? it->rule_id : 0,
             it && it->action ? it->action : "deny", phase);
    if (ctx->host->log)
        ctx->host->log(MF_LOGLEVEL_WARN, blocked ?
                       "coraza: request blocked" : "coraza: detection (passive)");
    if (ctx->host->audit_event)
        ctx->host->audit_event((mf_module *)ctx, req, "coraza", detail);
    if (ctx->host->metric_add && blocked && ctx->metric_blocked >= 0)
        ctx->host->metric_add(ctx->metric_blocked, 1.0);
}

static int coraza_block_request(CorazaCtx *ctx, mf_request *req,
                                CorazaIntervention *it, CorazaState *st) {
    static const char msg[] = "Blocked by Coraza\n";
    int status = it && it->status > 0 ? it->status : 403;
    char rid[32];
    coraza_report_block(ctx, req, it, 1, "request");
    snprintf(rid, sizeof(rid), "%d", it ? it->rule_id : 0);
    ctx->host->req_respond(req, status, "text/plain; charset=utf-8",
                           msg, sizeof(msg) - 1);
    ctx->host->req_response_header(req, "X-WAF-Engine", "Coraza");
    if (it && it->rule_id > 0)
        ctx->host->req_response_header(req, "X-WAF-Rule", rid);
    if (st && st->tx) {
        ctx->api.process_logging(st->tx);
        ctx->api.free_transaction(st->tx);
        st->tx = 0;
    }
    return MF_FLOW_DENY;
}

static const char *coraza_proto(const char *proto) {
    if (!proto || !proto[0]) return "HTTP/1.1";
    if (!strncasecmp(proto, "HTTP/", 5)) return proto;
    if (!strcmp(proto, "h2") || !strcasecmp(proto, "HTTP/2")) return "HTTP/2.0";
    if (!strcmp(proto, "h3") || !strcasecmp(proto, "HTTP/3")) return "HTTP/3.0";
    return "HTTP/1.1";
}

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    CorazaCtx *ctx = (CorazaCtx *)m;
    const mf_host_api *h = ctx->host;
    const char *path, *method, *target, *proto, *client, *local;
    CorazaState *st;
    CorazaIntervention *it = NULL;
    CorazaEvents evs;
    int rc, i;
    if (!cfgp || !ctx->loaded || !ctx->waf) return MF_FLOW_CONTINUE;
    path = h->req_path(req);
    for (i = 0; i < ctx->nallow; i++)
        if (path && !strncmp(path, ctx->allow[i], strlen(ctx->allow[i])))
            return MF_FLOW_CONTINUE;
    if (ctx->host->metric_add && ctx->metric_requests >= 0)
        ctx->host->metric_add(ctx->metric_requests, 1.0);
    st = (CorazaState *)h->req_state(req, sizeof(CorazaState));
    if (!st) return MF_FLOW_CONTINUE;
    if (st->tx) coraza_req_cleanup(st);
    st->ctx = ctx;
    st->tx = ctx->api.new_transaction(ctx->waf);
    if (!st->tx) return MF_FLOW_ERROR;
    h->req_cleanup(req, coraza_req_cleanup, st);

    client = h->req_client_ip(req);
    local = h->req_local_addr(req);
    ctx->api.process_connection(st->tx, (char *)(client ? client : "127.0.0.1"),
                                0, (char *)(local ? local : "127.0.0.1"), 0);
    method = h->req_method(req);
    target = h->req_target(req);
    proto = coraza_proto(h->req_protocol(req));
    ctx->api.process_uri(st->tx, (char *)(target ? target : "/"),
                         (char *)(method ? method : "GET"),
                         (char *)proto);
    {
        int n = h->req_header_count ? h->req_header_count(req) : -1;
        for (i = 0; i < n; i++) {
            const char *name = NULL, *val = NULL;
            size_t nl = 0, vl = 0;
            if (h->req_header_at(req, (unsigned)i, &name, &nl, &val, &vl) != 0)
                continue;
            if (nl > INT_MAX || vl > INT_MAX) continue;
            ctx->api.add_request_header(st->tx, (char *)(name ? name : ""),
                                        (int)nl,
                                        (char *)(val ? val : ""), (int)vl);
        }
    }
    coraza_events_begin(ctx, &evs);
    rc = ctx->api.process_request_headers(st->tx);
    coraza_events_end(ctx);
    coraza_flush_events(ctx, req, "request_headers", &evs);
    if (rc < 0) return MF_FLOW_ERROR;
    if (coraza_check_intervention(ctx, st->tx, &it)) {
        if (!ctx->mode_detect) {
            int fr = coraza_block_request(ctx, req, it, st);
            coraza_free_it(ctx, it);
            return fr;
        }
        coraza_report_block(ctx, req, it, 0, "request_headers");
        coraza_free_it(ctx, it);
        /* In passive mode continue inspecting body for complete logging. */
    }
    {
        size_t blen = 0;
        const unsigned char *body = h->req_body(req, &blen);
        int accessible = 1;
        if (ctx->api.is_request_body_accessible)
            accessible = ctx->api.is_request_body_accessible(st->tx);
        if (body && blen && accessible && blen <= (size_t)INT_MAX)
            ctx->api.append_request_body(st->tx, (unsigned char *)body,
                                         (int)blen);
    }
    coraza_events_begin(ctx, &evs);
    rc = ctx->api.process_request_body(st->tx);
    coraza_events_end(ctx);
    coraza_flush_events(ctx, req, "request_body", &evs);
    if (rc < 0) return MF_FLOW_ERROR;
    if (coraza_check_intervention(ctx, st->tx, &it)) {
        if (!ctx->mode_detect) {
            int fr = coraza_block_request(ctx, req, it, st);
            coraza_free_it(ctx, it);
            return fr;
        }
        coraza_report_block(ctx, req, it, 0, "request_body");
        coraza_free_it(ctx, it);
    }
    return MF_FLOW_CONTINUE;
}

static mf_flow on_response(mf_module *m, mf_site_cfg *cfgp, mf_request *req,
                           mf_response *resp) {
    CorazaCtx *ctx = (CorazaCtx *)m;
    const mf_host_api *h = ctx->host;
    CorazaState *st;
    CorazaIntervention *it = NULL;
    CorazaEvents evs;
    const unsigned char *body;
    size_t blen = 0;
    int status, rc, i, modified = 0;
    static const char *const hdr_names[] = {
        "Content-Type", "Content-Length", "Server", "Location",
        "Content-Encoding", "Set-Cookie", "X-Powered-By", NULL
    };
    if (!cfgp || !ctx->loaded) return MF_FLOW_CONTINUE;
    st = (CorazaState *)h->req_state(req, sizeof(CorazaState));
    if (!st || !st->tx) return MF_FLOW_CONTINUE;
    status = h->resp_status(resp);
    for (i = 0; hdr_names[i]; i++) {
        size_t vl = 0;
        const char *v = h->resp_header_get(resp, hdr_names[i], &vl);
        if (v && vl <= (size_t)INT_MAX)
            ctx->api.add_response_header(st->tx, (char *)hdr_names[i],
                                         (int)strlen(hdr_names[i]),
                                         (char *)v, (int)vl);
    }
    coraza_events_begin(ctx, &evs);
    rc = ctx->api.process_response_headers(st->tx, status, "HTTP/1.1");
    coraza_events_end(ctx);
    coraza_flush_events(ctx, req, "response_headers", &evs);
    if (rc < 0) return MF_FLOW_ERROR;
    if (coraza_check_intervention(ctx, st->tx, &it)) {
        if (!ctx->mode_detect) {
            int bstatus = it && it->status > 0 ? it->status : 403;
            coraza_report_block(ctx, req, it, 1, "response_headers");
            h->resp_set_status(resp, bstatus);
            h->resp_body_set(resp, "Blocked by Coraza\n", 18);
            h->resp_header_set(resp, "Content-Type",
                               "text/plain; charset=utf-8");
            h->resp_header_remove(resp, "Content-Encoding");
            h->resp_header_remove(resp, "ETag");
            h->resp_header_remove(resp, "Content-MD5");
            h->resp_header_set(resp, "X-WAF-Engine", "Coraza");
            if (it && it->rule_id > 0) {
                char rid[32];
                snprintf(rid, sizeof(rid), "%d", it->rule_id);
                h->resp_header_set(resp, "X-WAF-Rule", rid);
            }
            modified = 1;
            coraza_free_it(ctx, it);
            ctx->api.process_logging(st->tx);
            ctx->api.free_transaction(st->tx);
            st->tx = 0;
            return MF_FLOW_MODIFIED;
        }
        coraza_report_block(ctx, req, it, 0, "response_headers");
        coraza_free_it(ctx, it);
    }
    body = h->resp_body(resp, &blen);
    {
        int processable = 1;
        if (ctx->api.is_response_body_processable)
            processable = ctx->api.is_response_body_processable(st->tx);
        if (body && blen && processable && blen <= (size_t)INT_MAX)
            ctx->api.append_response_body(st->tx, (unsigned char *)body,
                                          (int)blen);
    }
    coraza_events_begin(ctx, &evs);
    rc = ctx->api.process_response_body(st->tx);
    coraza_events_end(ctx);
    coraza_flush_events(ctx, req, "response_body", &evs);
    if (rc < 0) return MF_FLOW_ERROR;
    if (coraza_check_intervention(ctx, st->tx, &it)) {
        if (!ctx->mode_detect) {
            int bstatus = it && it->status > 0 ? it->status : 403;
            coraza_report_block(ctx, req, it, 1, "response_body");
            h->resp_set_status(resp, bstatus);
            h->resp_body_set(resp, "Blocked by Coraza\n", 18);
            h->resp_header_set(resp, "Content-Type",
                               "text/plain; charset=utf-8");
            h->resp_header_remove(resp, "Content-Encoding");
            h->resp_header_remove(resp, "ETag");
            h->resp_header_remove(resp, "Content-MD5");
            h->resp_header_set(resp, "X-WAF-Engine", "Coraza");
            if (it && it->rule_id > 0) {
                char rid[32];
                snprintf(rid, sizeof(rid), "%d", it->rule_id);
                h->resp_header_set(resp, "X-WAF-Rule", rid);
            }
            modified = 1;
            coraza_free_it(ctx, it);
            ctx->api.process_logging(st->tx);
            ctx->api.free_transaction(st->tx);
            st->tx = 0;
            return MF_FLOW_MODIFIED;
        }
        coraza_report_block(ctx, req, it, 0, "response_body");
        coraza_free_it(ctx, it);
    }
    ctx->api.process_logging(st->tx);
    ctx->api.free_transaction(st->tx);
    st->tx = 0;
    return modified ? MF_FLOW_MODIFIED : MF_FLOW_CONTINUE;
}

static void on_log(mf_module *m, mf_site_cfg *cfg, mf_request *req,
                   int status, size_t bytes, uint64_t latency_us) {
    (void)m; (void)cfg; (void)req; (void)status; (void)bytes; (void)latency_us;
}

static mf_status coraza_init(const mf_host_api *host, mf_module **out,
                             mf_error *err) {
    CorazaCtx *ctx;
    mf_filter_ops ops;
    if (!host || !host->req_header_count || !host->req_header_at ||
        !host->req_state || !host->req_cleanup || !host->req_respond ||
        !host->req_response_header || !host->resp_status || !host->resp_body ||
        !host->resp_body_set || !host->resp_set_status ||
        !host->resp_header_get || !host->resp_header_set ||
        !host->resp_header_remove) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "coraza: host API too old (needs ABI v1.8+)");
        return MF_STATUS_ERR;
    }
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    ctx->metric_requests = ctx->metric_matches = ctx->metric_blocked = -1;
    if (host->metric_register) {
        ctx->metric_requests = host->metric_register(
            "coraza_requests_total", MF_METRIC_COUNTER,
            "module=coraza,kind=request", "Coraza inspected requests");
        ctx->metric_matches = host->metric_register(
            "coraza_matches_total", MF_METRIC_COUNTER,
            "module=coraza,kind=match", "Coraza matched rules");
        ctx->metric_blocked = host->metric_register(
            "coraza_blocked_total", MF_METRIC_COUNTER,
            "module=coraza,kind=blocked", "Coraza blocked requests");
    }
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "coraza";
    ops.phases = MF_FILTER_PHASE_REQUEST | MF_FILTER_PHASE_RESPONSE |
                 MF_FILTER_PHASE_LOG;
    ops.priority = 24;
    ops.flags = MF_FILTER_FLAG_BODY | MF_FILTER_FLAG_RESP_MODIFY;
    ops.compile = compile_cfg;
    ops.free_site_cfg = free_cfg;
    ops.on_request = on_request;
    ops.on_response = on_response;
    ops.on_log = on_log;
    if (host->register_filter((mf_module *)ctx, &ops, err) != MF_STATUS_OK) {
        free(ctx);
        return MF_STATUS_ERR;
    }
    *out = (mf_module *)ctx;
    return MF_STATUS_OK;
}

static void coraza_shutdown(mf_module *m) {
    CorazaCtx *ctx = (CorazaCtx *)m;
    if (!ctx) return;
    coraza_cleanup_waf(ctx);
    free(ctx);
}

static const mf_module_desc desc = {
    .size = sizeof(desc),
    .abi_major = MF_ABI_MAJOR,
    .abi_minor = MF_ABI_MINOR,
    .id = "org.arremon.coraza",
    .name = "coraza",
    .version = "1.0.0",
    .description = "optional native libcoraza (OWASP Coraza) dlopen bridge",
    .license = "Apache-2.0",
    .flags = 0,
    .init = coraza_init,
    .shutdown = coraza_shutdown,
    .configure = coraza_configure
};

MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj,
                                                   uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
