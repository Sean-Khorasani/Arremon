/* Optional native ModSecurity (libmodsecurity v3) bridge module (P5 ecosystem).
 *
 * Loads libmodsecurity3 at runtime with dlopen() — there is no build-time or
 * core dependency. Rules are loaded from a ModSecurity rules file in each
 * worker during config compile; request headers/body and buffered response
 * body/status are inspected through the public Minnow filter ABI.
 *
 * Config (global module block):
 *   library <path>        optional libmodsecurity3 path (default searches
 *                         libmodsecurity3.so.3, libmodsecurity3.so,
 *                         libmodsecurity.so.3)
 *   rules_file <path>     required ModSecurity rules file (SecRule...)
 *   mode block|detect     default block (detect logs/audits but allows)
 *   allow_path <prefix>   skip inspection for path prefix (repeatable, max 8)
 *
 * Reload: configuration reload or `module reload modsecurity` creates a new
 * module instance/ruleset atomically; in-flight requests keep their pinned
 * transaction and module generation.
 */
#define _GNU_SOURCE
#include <minnow/module.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "../common/modcfg.h"

typedef struct ModSecurity_t MscEngine;
typedef struct Rules_t MscRules;
typedef struct Transaction_t MscTx;

typedef struct {
    int status;
    int pause;
    char *url;
    char *log;
    int disruptive;
} MscIntervention;

typedef MscEngine *(*fn_msc_init)(void);
typedef void (*fn_msc_cleanup)(MscEngine *);
typedef void (*fn_msc_set_connector_info)(MscEngine *, const char *);
typedef MscRules *(*fn_msc_create_rules_set)(void);
typedef int (*fn_msc_rules_add_file)(MscRules *, const char *, const char **);
typedef int (*fn_msc_rules_add)(MscRules *, const char *, const char **);
typedef void (*fn_msc_rules_error_cleanup)(const char *);
typedef int (*fn_msc_rules_cleanup)(MscRules *);
typedef MscTx *(*fn_msc_new_transaction)(MscEngine *, MscRules *, void *);
typedef int (*fn_msc_process_connection)(MscTx *, const char *, int,
                                         const char *, int);
typedef int (*fn_msc_process_uri)(MscTx *, const char *, const char *,
                                  const char *);
typedef int (*fn_msc_add_request_header)(MscTx *, const unsigned char *,
                                         const unsigned char *);
typedef int (*fn_msc_add_n_request_header)(MscTx *, const unsigned char *,
                                           size_t, const unsigned char *,
                                           size_t);
typedef int (*fn_msc_process_request_headers)(MscTx *);
typedef int (*fn_msc_append_request_body)(MscTx *, const unsigned char *,
                                          size_t);
typedef int (*fn_msc_process_request_body)(MscTx *);
typedef int (*fn_msc_process_response_headers)(MscTx *, int, const char *);
typedef int (*fn_msc_add_n_response_header)(MscTx *, const unsigned char *,
                                            size_t, const unsigned char *,
                                            size_t);
typedef int (*fn_msc_append_response_body)(MscTx *, const unsigned char *,
                                           size_t);
typedef int (*fn_msc_process_response_body)(MscTx *);
typedef int (*fn_msc_intervention)(MscTx *, MscIntervention *);
typedef void (*fn_msc_intervention_cleanup)(MscIntervention *);
typedef int (*fn_msc_process_logging)(MscTx *);
typedef void (*fn_msc_transaction_cleanup)(MscTx *);
typedef void (*fn_msc_log_cb)(void *data, const void *rule);

typedef struct {
    fn_msc_init init;
    fn_msc_cleanup cleanup;
    fn_msc_set_connector_info set_connector;
    fn_msc_log_cb set_log_cb;
    fn_msc_create_rules_set create_rules_set;
    fn_msc_rules_add_file rules_add_file;
    fn_msc_rules_add rules_add;
    fn_msc_rules_error_cleanup rules_error_cleanup;
    fn_msc_rules_cleanup rules_cleanup;
    fn_msc_new_transaction new_transaction;
    fn_msc_process_connection process_connection;
    fn_msc_process_uri process_uri;
    fn_msc_add_request_header add_request_header;
    fn_msc_add_n_request_header add_n_request_header;
    fn_msc_process_request_headers process_request_headers;
    fn_msc_append_request_body append_request_body;
    fn_msc_process_request_body process_request_body;
    fn_msc_process_response_headers process_response_headers;
    fn_msc_add_n_response_header add_n_response_header;
    fn_msc_append_response_body append_response_body;
    fn_msc_process_response_body process_response_body;
    fn_msc_intervention intervention;
    fn_msc_intervention_cleanup intervention_cleanup;
    fn_msc_process_logging process_logging;
    fn_msc_transaction_cleanup transaction_cleanup;
} ModSecApi;

#define MS_MAX_ALLOW 8

typedef struct {
    const mf_host_api *host;
    void *dl;
    ModSecApi api;
    MscEngine *engine;
    MscRules *rules;
    int loaded;
    int configured;
    int mode_detect;
    char lib_path[512];
    char rules_file[512];
    char allow[MS_MAX_ALLOW][192];
    int nallow;
    int metric_requests;
    int metric_interventions;
    int metric_blocked;
    int metric_matches;
} ModSecCtx;

struct mf_site_cfg {
    int active;
};

#define MS_MAX_LOG_EVENTS 40
#define MS_LOG_EVENT_LEN 360

typedef struct {
    char log[MS_LOG_EVENT_LEN];
} ModSecLogEvent;

typedef struct {
    ModSecCtx *ctx;
    MscTx *tx;
    int skip;
    int nevents;
    ModSecLogEvent events[MS_MAX_LOG_EVENTS];
} ModSecState;

/* libmodsecurity invokes the server log callback synchronously for every
 * matched rule carrying the `log` action. The transaction's logCbData points
 * at the current request's ModSecState so matches can be audited as JSONL
 * (both block and detect modes) without writing to stderr. */
static void modsec_copy_field(char *dst, size_t cap, const char *p,
                              const char *end_key) {
    size_t o = 0;
    if (!p || !cap) return;
    while (*p && o + 1 < cap) {
        if (end_key && !strncmp(p, end_key, strlen(end_key))) break;
        if (*p == '"' && p[1] == ']') break;
        {
            unsigned char c = (unsigned char)*p;
            if (c == '\r' || c == '\n' || c == '\t') c = ' ';
            if (c < 0x20) c = ' ';
            dst[o++] = (char)c;
        }
        p++;
    }
    dst[o] = 0;
}

static void modsec_log_cb(void *data, const void *rule) {
    ModSecState *st = (ModSecState *)data;
    ModSecLogEvent *ev;
    const char *src = (const char *)rule;
    const char *p;
    char idbuf[32] = "", sev[32] = "", msg[220] = "";
    if (!st || st->nevents >= MS_MAX_LOG_EVENTS || !src) return;
    ev = &st->events[st->nevents++];
    p = strstr(src, "[id \"");
    if (p) {
        p += 5;
        modsec_copy_field(idbuf, sizeof(idbuf), p, "]");
    }
    p = strstr(src, "[severity \"");
    if (p) {
        p += 11;
        modsec_copy_field(sev, sizeof(sev), p, "]");
    }
    p = strstr(src, "[msg \"");
    if (p) {
        p += 6;
        modsec_copy_field(msg, sizeof(msg), p, "]");
    }
    if (idbuf[0]) {
        snprintf(ev->log, sizeof(ev->log), "id=%s severity=%s msg=%.*s",
                 idbuf, sev[0] ? sev : "?", (int)sizeof(msg) - 1, msg);
    } else {
        modsec_copy_field(ev->log, sizeof(ev->log), src, NULL);
    }
}

static void modsec_cleanup_resources(ModSecCtx *ctx) {
    if (!ctx) return;
    if (ctx->rules && ctx->api.rules_cleanup) {
        ctx->api.rules_cleanup(ctx->rules);
        ctx->rules = NULL;
    }
    if (ctx->engine && ctx->api.cleanup) {
        ctx->api.cleanup(ctx->engine);
        ctx->engine = NULL;
    }
    if (ctx->dl) {
        dlclose(ctx->dl);
        ctx->dl = NULL;
    }
    memset(&ctx->api, 0, sizeof(ctx->api));
    ctx->loaded = 0;
}

#define MS_LOAD(field, sym) do { \
        *(void **)(&ctx->api.field) = dlsym(ctx->dl, sym); \
        if (!ctx->api.field) { \
            snprintf(err, errlen, "modsecurity: missing symbol %s", sym); \
            return -1; \
        } \
    } while (0)

#define MS_LOAD_OPT(field, sym) \
    *(void **)(&ctx->api.field) = dlsym(ctx->dl, sym)

static int modsec_load_lib(ModSecCtx *ctx, const char *path, char *err,
                           size_t errlen) {
    static const char *const defaults[] = {
        "libmodsecurity3.so.3", "libmodsecurity3.so",
        "libmodsecurity.so.3", NULL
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
        snprintf(err, errlen, "modsecurity: cannot load library%s%.150s: %.120s",
                 path && path[0] ? " " : "", path && path[0] ? path : "",
                 e ? e : "not found");
        return -1;
    }
    MS_LOAD(init, "msc_init");
    MS_LOAD(cleanup, "msc_cleanup");
    MS_LOAD_OPT(set_log_cb, "msc_set_log_cb");
    MS_LOAD_OPT(set_connector, "msc_set_connector_info");
    MS_LOAD(create_rules_set, "msc_create_rules_set");
    MS_LOAD(rules_add_file, "msc_rules_add_file");
    MS_LOAD_OPT(rules_add, "msc_rules_add");
    MS_LOAD_OPT(rules_error_cleanup, "msc_rules_error_cleanup");
    MS_LOAD(rules_cleanup, "msc_rules_cleanup");
    MS_LOAD(new_transaction, "msc_new_transaction");
    MS_LOAD(process_connection, "msc_process_connection");
    MS_LOAD(process_uri, "msc_process_uri");
    MS_LOAD_OPT(add_request_header, "msc_add_request_header");
    MS_LOAD(add_n_request_header, "msc_add_n_request_header");
    MS_LOAD(process_request_headers, "msc_process_request_headers");
    MS_LOAD_OPT(append_request_body, "msc_append_request_body");
    MS_LOAD(process_request_body, "msc_process_request_body");
    MS_LOAD(process_response_headers, "msc_process_response_headers");
    MS_LOAD_OPT(add_n_response_header, "msc_add_n_response_header");
    MS_LOAD_OPT(append_response_body, "msc_append_response_body");
    MS_LOAD(process_response_body, "msc_process_response_body");
    MS_LOAD(intervention, "msc_intervention");
    MS_LOAD_OPT(intervention_cleanup, "msc_intervention_cleanup");
    MS_LOAD(process_logging, "msc_process_logging");
    MS_LOAD(transaction_cleanup, "msc_transaction_cleanup");
    if (!ctx->api.add_n_request_header && !ctx->api.add_request_header) {
        snprintf(err, errlen,
                 "modsecurity: missing msc_add_request_header symbol");
        dlclose(ctx->dl);
        ctx->dl = NULL;
        return -1;
    }
    ctx->loaded = 1;
    return 0;
}

#undef MS_LOAD
#undef MS_LOAD_OPT

static mf_status mod_configure(mf_module *m, uint32_t scope_index,
                               const char *text, size_t len, mf_error *err) {
    ModSecCtx *ctx = (ModSecCtx *)m;
    ModCfg it;
    char line[1024];
    char lib[512] = "", rules[512] = "";
    int detect = ctx->mode_detect;
    int nallow = ctx->nallow;
    char allow[MS_MAX_ALLOW][192];
    const char *cerr = NULL;
    int rc;
    if (scope_index != UINT32_MAX) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "modsecurity: module block must be global");
        return MF_STATUS_ERR;
    }
    if (ctx->configured) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "modsecurity: duplicate module block");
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
                nallow >= MS_MAX_ALLOW)
                goto bad;
            snprintf(allow[nallow++], sizeof(allow[0]), "%s", a[1]);
        } else {
            goto bad;
        }
    }
    if (!rules[0]) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "modsecurity: rules_file is required");
        return MF_STATUS_ERR;
    }
    {
        char e[256] = "";
        if (modsec_load_lib(ctx, lib[0] ? lib : NULL, e, sizeof(e)) != 0) {
            if (err) snprintf(err->message, sizeof(err->message), "%s", e);
            return MF_STATUS_ERR;
        }
    }
    snprintf(ctx->lib_path, sizeof(ctx->lib_path), "%s", lib);
    snprintf(ctx->rules_file, sizeof(ctx->rules_file), "%s", rules);
    ctx->engine = ctx->api.init();
    if (!ctx->engine) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "modsecurity: msc_init failed");
        modsec_cleanup_resources(ctx);
        return MF_STATUS_ERR;
    }
    if (ctx->api.set_connector)
        ctx->api.set_connector(ctx->engine, "Minnow-modsecurity/1.0.0");
    if (ctx->api.set_log_cb)
        ctx->api.set_log_cb(ctx->engine, modsec_log_cb);
    ctx->rules = ctx->api.create_rules_set();
    if (!ctx->rules) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "modsecurity: msc_create_rules_set failed");
        modsec_cleanup_resources(ctx);
        return MF_STATUS_ERR;
    }
    rc = ctx->api.rules_add_file(ctx->rules, rules, &cerr);
    if (ctx->api.rules_error_cleanup && cerr) {
        if (rc < 0 && err)
            snprintf(err->message, sizeof(err->message),
                     "modsecurity: rules error: %.180s", cerr);
        ctx->api.rules_error_cleanup(cerr);
        cerr = NULL;
    }
    if (rc < 0) {
        if (err && !err->message[0])
            snprintf(err->message, sizeof(err->message),
                     "modsecurity: cannot load rules_file %.200s", rules);
        modsec_cleanup_resources(ctx);
        return MF_STATUS_ERR;
    }
    ctx->mode_detect = detect;
    ctx->nallow = nallow;
    memcpy(ctx->allow, allow, sizeof(allow));
    ctx->configured = 1;
    return MF_STATUS_OK;
bad:
    if (err) snprintf(err->message, sizeof(err->message),
                      "modsecurity: invalid module config directive/value");
    return MF_STATUS_ERR;
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    ModSecCtx *ctx = (ModSecCtx *)m;
    struct mf_site_cfg *c;
    (void)site; (void)g; (void)gl; (void)s; (void)sl;
    if (!ctx->loaded || !ctx->engine || !ctx->rules) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "modsecurity: module block not configured");
        return MF_STATUS_ERR;
    }
    c = calloc(1, sizeof(*c));
    if (!c) return MF_STATUS_ERR;
    c->active = 1;
    *out = c;
    return MF_STATUS_OK;
}

static void free_cfg(mf_module *m, mf_site_cfg *cfg) {
    (void)m;
    free(cfg);
}

static MscTx *modsec_tx_begin(ModSecCtx *ctx, mf_request *req,
                              ModSecState *st, const char *uri,
                              const char *method) {
    const mf_host_api *h = ctx->host;
    const char *client = h->req_client_ip(req);
    const char *local = h->req_local_addr(req);
    const char *proto = h->req_protocol(req);
    const char *ver = "1.1";
    int n, i;
    MscTx *tx;
    if (!ctx->api.new_transaction) return NULL;
    tx = ctx->api.new_transaction(ctx->engine, ctx->rules, st);
    if (!tx) return NULL;
    if (proto && strstr(proto, "2")) ver = "2.0";
    else if (proto && strstr(proto, "3")) ver = "3.0";
    ctx->api.process_connection(tx, client ? client : "", 0,
                                local ? local : "", 0);
    ctx->api.process_uri(tx, uri ? uri : "/", method ? method : "GET", ver);
    n = h->req_header_count ? h->req_header_count(req) : -1;
    for (i = 0; i < n; i++) {
        const char *name = NULL, *val = NULL;
        size_t nl = 0, vl = 0;
        if (h->req_header_at(req, (unsigned)i, &name, &nl, &val, &vl) != 0)
            continue;
        if (ctx->api.add_n_request_header)
            ctx->api.add_n_request_header(tx,
                                          (const unsigned char *)(name ? name : ""),
                                          nl,
                                          (const unsigned char *)(val ? val : ""),
                                          vl);
        else if (ctx->api.add_request_header) {
            char *kn = malloc(nl + 1), *kv = malloc(vl + 1);
            if (kn && kv) {
                if (nl) memcpy(kn, name, nl);
                kn[nl] = 0;
                if (vl) memcpy(kv, val, vl);
                kv[vl] = 0;
                ctx->api.add_request_header(tx, (const unsigned char *)kn,
                                            (const unsigned char *)kv);
            }
            free(kn);
            free(kv);
        }
    }
    ctx->api.process_request_headers(tx);
    {
        size_t blen = 0;
        const unsigned char *body = h->req_body(req, &blen);
        if (body && blen && ctx->api.append_request_body)
            ctx->api.append_request_body(tx, body, blen);
        ctx->api.process_request_body(tx);
    }
    return tx;
}

static void modsec_intervention_report(ModSecCtx *ctx, mf_request *req,
                                       const MscIntervention *it, int blocked) {
    char logbuf[220];
    char detail[360];
    size_t o = 0, i;
    const char *src = it->log ? it->log : "";
    int rule_id = 0;
    const char *idp = strstr(src, "[id \"");
    if (idp) rule_id = atoi(idp + 5);
    for (i = 0; src[i] && o + 1 < sizeof(logbuf); i++) {
        unsigned char c = (unsigned char)src[i];
        if (c >= 0x20 && c < 0x7f) logbuf[o++] = (char)c;
        else if (c == '\n' || c == '\t') logbuf[o++] = ' ';
    }
    logbuf[o] = 0;
    snprintf(detail, sizeof(detail), "status=%d blocked=%d rule_id=%d%s%.180s",
             it->status > 0 ? it->status : 403, blocked, rule_id,
             logbuf[0] ? " log=" : "", logbuf);
    if (ctx->host->log)
        ctx->host->log(MF_LOGLEVEL_WARN, "modsecurity: intervention");
    if (ctx->host->audit_event)
        ctx->host->audit_event((mf_module *)ctx, req, "modsecurity", detail);
    if (ctx->host->metric_add) {
        if (ctx->metric_interventions >= 0)
            ctx->host->metric_add(ctx->metric_interventions, 1.0);
        if (blocked && ctx->metric_blocked >= 0)
            ctx->host->metric_add(ctx->metric_blocked, 1.0);
    }
}

static int modsec_check_intervention(ModSecCtx *ctx, MscTx *tx,
                                     MscIntervention *it) {
    int rc;
    memset(it, 0, sizeof(*it));
    it->status = 200;
    rc = ctx->api.intervention(tx, it);
    if (!rc && !it->disruptive) return 0;
    if (it->status <= 0) it->status = 403;
    return 1;
}

static void modsec_free_intervention(ModSecCtx *ctx, MscIntervention *it) {
    if (ctx->api.intervention_cleanup) {
        ctx->api.intervention_cleanup(it);
    } else {
        free(it->url);
        free(it->log);
    }
    memset(it, 0, sizeof(*it));
}

static void modsec_req_cleanup(void *arg) {
    ModSecState *st = (ModSecState *)arg;
    if (st && st->tx && st->ctx && st->ctx->api.transaction_cleanup) {
        st->ctx->api.transaction_cleanup(st->tx);
        st->tx = NULL;
    }
}

static void modsec_flush_match_events(ModSecCtx *ctx, mf_request *req,
                                      ModSecState *st, const char *phase) {
    int i;
    if (!ctx || !st) return;
    for (i = 0; i < st->nevents; i++) {
        char detail[512];
        snprintf(detail, sizeof(detail), "phase=%s %.*s", phase,
                 (int)sizeof(st->events[i].log) - 1, st->events[i].log);
        if (ctx->host->log) ctx->host->log(MF_LOGLEVEL_WARN, "modsecurity: match");
        if (ctx->host->audit_event)
            ctx->host->audit_event((mf_module *)ctx, req, "modsecurity_match", detail);
        if (ctx->host->metric_add && ctx->metric_matches >= 0)
            ctx->host->metric_add(ctx->metric_matches, 1.0);
    }
    st->nevents = 0;
}

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    ModSecCtx *ctx = (ModSecCtx *)m;
    const mf_host_api *h = ctx->host;
    const char *path;
    ModSecState *st;
    MscIntervention it;
    int i;
    if (!cfgp || !ctx->loaded) return MF_FLOW_CONTINUE;
    path = h->req_path(req);
    for (i = 0; i < ctx->nallow; i++)
        if (path && !strncmp(path, ctx->allow[i], strlen(ctx->allow[i])))
            return MF_FLOW_CONTINUE;
    if (ctx->host->metric_add && ctx->metric_requests >= 0)
        ctx->host->metric_add(ctx->metric_requests, 1.0);
    st = (ModSecState *)h->req_state(req, sizeof(ModSecState));
    if (!st) return MF_FLOW_CONTINUE;
    if (st->tx) modsec_req_cleanup(st);
    st->ctx = ctx;
    st->skip = 0;
    st->tx = modsec_tx_begin(ctx, req, st, h->req_target(req), h->req_method(req));
    if (!st->tx) return MF_FLOW_ERROR;
    h->req_cleanup(req, modsec_req_cleanup, st);
    modsec_flush_match_events(ctx, req, st, "request");
    if (modsec_check_intervention(ctx, st->tx, &it)) {
        int blocked = !ctx->mode_detect;
        modsec_intervention_report(ctx, req, &it, blocked);
        if (blocked) {
            static const char msg[] = "Blocked by ModSecurity\n";
            int status = it.status > 0 ? it.status : 403;
            if (it.url && it.url[0] && strchr(it.url, '\r') == NULL &&
                strchr(it.url, '\n') == NULL)
                h->req_response_header(req, "Location", it.url);
            modsec_free_intervention(ctx, &it);
            if (st->tx) {
                ctx->api.process_logging(st->tx);
                modsec_flush_match_events(ctx, req, st, "logging");
                ctx->api.transaction_cleanup(st->tx);
                st->tx = NULL;
            }
            h->req_respond(req, status, "text/plain; charset=utf-8", msg,
                           sizeof(msg) - 1);
            return MF_FLOW_DENY;
        }
        modsec_free_intervention(ctx, &it);
    }
    return MF_FLOW_CONTINUE;
}

static mf_flow on_response(mf_module *m, mf_site_cfg *cfgp, mf_request *req,
                           mf_response *resp) {
    ModSecCtx *ctx = (ModSecCtx *)m;
    const mf_host_api *h = ctx->host;
    ModSecState *st;
    MscIntervention it;
    const unsigned char *body;
    size_t blen = 0;
    int status, modified = 0;
    static const char *const hdr_names[] = {
        "Content-Type", "Content-Length", "Server", "Location",
        "Content-Encoding", "Set-Cookie", NULL
    };
    if (!cfgp || !ctx->loaded) return MF_FLOW_CONTINUE;
    st = (ModSecState *)h->req_state(req, sizeof(ModSecState));
    if (!st || !st->tx) return MF_FLOW_CONTINUE;
    status = h->resp_status(resp);
    if (ctx->api.add_n_response_header) {
        int i;
        for (i = 0; hdr_names[i]; i++) {
            size_t vl = 0;
            const char *v = h->resp_header_get(resp, hdr_names[i], &vl);
            if (v)
                ctx->api.add_n_response_header(
                    st->tx, (const unsigned char *)hdr_names[i],
                    strlen(hdr_names[i]), (const unsigned char *)v, vl);
        }
    }
    ctx->api.process_response_headers(st->tx, status, "HTTP/1.1");
    modsec_flush_match_events(ctx, req, st, "response_headers");
    body = h->resp_body(resp, &blen);
    if (body && blen && ctx->api.append_response_body)
        ctx->api.append_response_body(st->tx, body, blen);
    ctx->api.process_response_body(st->tx);
    modsec_flush_match_events(ctx, req, st, "response_body");
    if (modsec_check_intervention(ctx, st->tx, &it)) {
        int blocked = !ctx->mode_detect;
        modsec_intervention_report(ctx, req, &it, blocked);
        if (blocked) {
            static const char msg[] = "Blocked by ModSecurity\n";
            h->resp_set_status(resp, it.status > 0 ? it.status : 403);
            h->resp_body_set(resp, msg, sizeof(msg) - 1);
            h->resp_header_set(resp, "Content-Type",
                               "text/plain; charset=utf-8");
            h->resp_header_remove(resp, "Content-Encoding");
            if (it.url && it.url[0] && strchr(it.url, '\r') == NULL &&
                strchr(it.url, '\n') == NULL)
                h->resp_header_set(resp, "Location", it.url);
            modified = 1;
        }
        modsec_free_intervention(ctx, &it);
    }
    ctx->api.process_logging(st->tx);
    modsec_flush_match_events(ctx, req, st, "logging");
    ctx->api.transaction_cleanup(st->tx);
    st->tx = NULL;
    return modified ? MF_FLOW_MODIFIED : MF_FLOW_CONTINUE;
}

static void on_log(mf_module *m, mf_site_cfg *cfg, mf_request *req,
                   int status, size_t bytes, uint64_t latency_us) {
    (void)m; (void)cfg; (void)req; (void)status; (void)bytes; (void)latency_us;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    ModSecCtx *ctx;
    mf_filter_ops ops;
    if (!host || !host->req_header_count || !host->req_header_at ||
        !host->req_state || !host->req_cleanup || !host->req_respond ||
        !host->resp_status || !host->resp_body || !host->resp_body_set ||
        !host->resp_set_status || !host->resp_header_get ||
        !host->resp_header_set || !host->resp_header_remove) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "modsecurity: host API too old (needs ABI v1.8+)");
        return MF_STATUS_ERR;
    }
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    ctx->metric_requests = ctx->metric_interventions =
        ctx->metric_blocked = ctx->metric_matches = -1;
    if (host->metric_register) {
        ctx->metric_requests = host->metric_register(
            "modsecurity_requests_total", MF_METRIC_COUNTER,
            "module=modsecurity,kind=request", "ModSecurity inspected requests");
        ctx->metric_interventions = host->metric_register(
            "modsecurity_interventions_total", MF_METRIC_COUNTER,
            "module=modsecurity,kind=intervention",
            "ModSecurity rule interventions");
        ctx->metric_blocked = host->metric_register(
            "modsecurity_blocked_total", MF_METRIC_COUNTER,
            "module=modsecurity,kind=blocked", "ModSecurity blocked requests");
        ctx->metric_matches = host->metric_register(
            "modsecurity_matches_total", MF_METRIC_COUNTER,
            "module=modsecurity,kind=match", "ModSecurity matched rules");
    }
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "modsecurity";
    ops.phases = MF_FILTER_PHASE_REQUEST | MF_FILTER_PHASE_RESPONSE |
                 MF_FILTER_PHASE_LOG;
    ops.priority = 25;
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

static void mod_shutdown(mf_module *m) {
    ModSecCtx *ctx = (ModSecCtx *)m;
    if (!ctx) return;
    modsec_cleanup_resources(ctx);
    free(ctx);
}

static const mf_module_desc desc = {
    .size = sizeof(desc),
    .abi_major = MF_ABI_MAJOR,
    .abi_minor = MF_ABI_MINOR,
    .id = "org.minnow.modsecurity",
    .name = "modsecurity",
    .version = "1.0.0",
    .description = "optional native libmodsecurity3 dlopen bridge",
    .license = "Apache-2.0",
    .flags = 0,
    .init = mod_init,
    .shutdown = mod_shutdown,
    .configure = mod_configure
};

MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj,
                                                   uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
