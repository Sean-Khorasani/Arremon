/* Arremon module kernel: loader, versioned ABI host API, config compilation,
 * request/response hooks, codecs, external crypto providers and hot reload.
 *
 * This file is core code (not a module). Public module ABI lives in
 * include/arremon headers; modules include only those headers.
 */
#define _GNU_SOURCE
#include "module_sys.h"
#include "http_client.h"
#include "module_obs.h"
#include "offload.h"
#include "logging.h"
#include "sha256.h"
#include "ed25519.h"
#include "tls_api.h"
#include "runtime.h"
#include <arremon/module.h>

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MF_MOD_MAX_MODULES 32
#define MF_MOD_MAX_FILTERS 16
#define MF_MOD_MAX_CODECS 8
#define MF_MOD_MAX_CRYPTO 8
#define MF_MOD_MAX_LB 8
#define MF_MOD_MAX_CACHE_STORES 4
#define MF_MOD_MAX_CACHE_POLICIES 4
#define MF_MOD_MAX_SESSION_STORES 2
#define MF_MOD_MAX_UPSTREAM_PROTOCOLS 4
#define MF_MOD_MAX_SECRET_PROVIDERS 4

typedef struct { char *name; char *value; } ModHeader;
typedef struct {
    ModHeader *v;
    size_t n, cap;
    ModHeader inline_v[16];
} ModHeaderList;

typedef struct {
    int op; /* 0=set, 1=add, 2=remove */
    char *blk; /* name\0value\0 */
    char *name;
    char *value;
} ModHdrOp;

typedef const mf_module_desc *(*mf_module_entry_fn)(uint32_t host_major,
                                                    uint32_t host_minor);

/* forward declarations for internal structs */
typedef struct Module Module;

typedef struct {
    Module *mod;
    mf_filter_ops ops;
    mf_site_cfg *site_cfg[MF_MAX_SITES];
    unsigned char active[MF_MAX_SITES];
} ModFilter;

struct Module {
    char name[64];
    char id[128];
    char version[32];
    char path[1024];
    char sha256[65];
    void *dl;
    const mf_module_desc *desc;
    mf_module *ctx;
    ModFilter filters[MF_MOD_MAX_FILTERS];
    unsigned nfilters;
    mf_codec_ops codecs[MF_MOD_MAX_CODECS];
    unsigned ncodecs;
    mf_crypto_provider_ops cryptos[MF_MOD_MAX_CRYPTO];
    unsigned ncryptos;
    mf_lb_policy_ops lb_policies[MF_MOD_MAX_LB];
    unsigned nlb_policies;
    mf_cache_store_ops cache_stores[MF_MOD_MAX_CACHE_STORES];
    unsigned ncache_stores;
    mf_cache_policy_ops cache_policies[MF_MOD_MAX_CACHE_POLICIES];
    unsigned ncache_policies;
    mf_session_store_ops session_stores[MF_MOD_MAX_SESSION_STORES];
    unsigned nsession_stores;
    mf_upstream_protocol_ops upstream_protocols[MF_MOD_MAX_UPSTREAM_PROTOCOLS];
    unsigned nupstream_protocols;
    mf_secret_provider_ops secret_providers[MF_MOD_MAX_SECRET_PROVIDERS];
    unsigned nsecret_providers;
    mf_wt_ops wt;
    int has_wt;
    int has_block;
    int initialized;
};

struct MfModSet {
    Module mods[MF_MOD_MAX_MODULES];
    unsigned nmods;
    unsigned char site_caps[MF_MAX_SITES];
    unsigned refs;
    int retired;
    struct MfModSet *next;
};

struct MfUpstreamProto {
    MfModSet *set;
    Module *mod;
    const mf_upstream_protocol_ops *ops;
};

typedef struct {
    Module *mod;
    void *ptr;
} ReqStateSlot;

typedef struct {
    void (*fn)(void *);
    void *arg;
} ReqCleanup;

struct mf_request {
    MfModSet *set;
    unsigned site_index;
    char *str_arena; /* reusable allocation backing initial context strings */
    size_t str_arena_cap;
    struct mf_request *pool_next;
    char pending_buf[256];
    size_t pending_used;
    int path_heap, target_heap;
    char *method, *target, *path, *query, *host, *client_ip;
    char *local_addr, *protocol, *sni, *server_name;
    int is_tls, keep_alive, is_head, denied;
    const char *body;
    size_t body_len;
    char *req_line;
    const char *raw_headers;
    size_t raw_headers_len;
    int headers_parsed;
    int headers_parse_failed;
    ModHeaderList headers;
    ModHdrOp inline_hdrops[8];
    ModHdrOp *hdrops;
    size_t nhdrops, caphdrops;
    int headers_modified;
    int path_modified;
    char *modified_headers;
    size_t modified_headers_len;
    int responded;
    int paused;
    int dead;
    int resume_phase; /* 0=request, 1=authn, 2=authz, 3=done */
    size_t resume_idx;
    int resp_status;
    char *resp_ctype;
    char *resp_headers;
    size_t resp_headers_len, resp_headers_cap;
    unsigned char *resp_body;
    size_t resp_body_len;
    void *conn;
    void (*respond_cb)(void *conn, int status, const char *headers,
                       size_t headers_len, const char *body, size_t body_len);
    ReqStateSlot *states;
    size_t nstates, capstates;
    ReqCleanup *cleanups;
    size_t ncleanups, capcleanups;
    ModFilter **filters;
    ModFilter *filters_inline[4];
    size_t nfilters;
    /* Per-request W3C trace context and module-created spans (v1.7). */
    int trace_ready;
    int trace_sampled;
    char trace_id[MF_TRACE_ID_LEN + 1];
    char trace_parent_id[MF_TRACE_SPAN_LEN + 1];
    char trace_span_id[MF_TRACE_SPAN_LEN + 1];
    char trace_tracestate[MF_TRACE_STATE_LEN + 1];
    mf_trace_span trace_spans[8];
    unsigned trace_nspans;
};

struct mf_response {
    int status;
    char reason[64];
    ModHeaderList headers;
    Buffer body;
    int modified;
};

static MfModSet *g_active;
static MfModRequest *g_req_pool;
static unsigned g_req_pool_count;
static MfModSet *g_retired;
static MfModSet *g_building;
static Module *g_loading_mod;
static __thread Module *g_current_mod;
static MfWtAdapter g_wt_adapter;
static int g_wt_adapter_set;
static const mf_host_api g_host_api;
extern Config cfg;

/* Module-set lifetime across worker threads (crypto providers may run on the
 * offload pool) and the admin/config threads. Event-loop request hooks hold a
 * set reference for the request duration; provider calls take a short-lived
 * reference via modset_acquire(). Retired sets are destroyed only on the
 * event-loop thread by mf_modules_reap_retired(). */
static pthread_mutex_t g_modset_mu = PTHREAD_MUTEX_INITIALIZER;
static void destroy_modset(MfModSet *set);

static MfModSet *modset_acquire(void) {
    MfModSet *set;
    pthread_mutex_lock(&g_modset_mu);
    set = g_active;
    if (set) __atomic_add_fetch(&set->refs, 1, __ATOMIC_RELAXED);
    pthread_mutex_unlock(&g_modset_mu);
    return set;
}

static void modset_release(MfModSet *set) {
    if (set) __atomic_sub_fetch(&set->refs, 1, __ATOMIC_ACQ_REL);
}

void *mf_modules_acquire_active(void) {
    return modset_acquire();
}

void mf_modules_release_set(void *set) {
    modset_release((MfModSet *)set);
}

void mf_modules_reap_retired(void) {
    MfModSet *to_destroy = NULL;
    MfModSet **pp;
    pthread_mutex_lock(&g_modset_mu);
    pp = &g_retired;
    while (*pp) {
        MfModSet *s = *pp;
        if (__atomic_load_n(&s->refs, __ATOMIC_ACQUIRE) == 0) {
            *pp = s->next;
            s->next = to_destroy;
            to_destroy = s;
        } else {
            pp = &s->next;
        }
    }
    pthread_mutex_unlock(&g_modset_mu);
    while (to_destroy) {
        MfModSet *n = to_destroy->next;
        destroy_modset(to_destroy);
        to_destroy = n;
    }
}

/* Module async hooks use the shared per-worker offload pool. */
void mf_modules_async_drain(void) {
    mf_offload_drain();
}

static int host_async_submit(mf_module *m, void (*work)(void *),
                             void (*done)(void *), void *arg) {
    (void)m;
    return mf_offload_submit(work, done, arg) == 0 ? 0 : -1;
}

static char *dup_str(const char *s) {
    size_t n;
    char *p;
    if (!s) return NULL;
    n = strlen(s);
    p = malloc(n + 1);
    if (p) memcpy(p, s, n + 1);
    return p;
}

static char *dup_nstr(const char *s, size_t n) {
    char *p = malloc(n + 1);
    if (!p) return NULL;
    if (n) memcpy(p, s, n);
    p[n] = 0;
    return p;
}

/* ---------------- header list ---------------- */

static void hl_init(ModHeaderList *h) { memset(h, 0, sizeof(*h)); }

static void hl_free(ModHeaderList *h) {
    size_t i;
    /* name and value share one allocation (value points just after name) */
    for (i = 0; i < h->n; i++) free(h->v[i].name);
    if (h->v && h->v != h->inline_v) free(h->v);
    h->v = NULL;
    h->n = h->cap = 0;
}

static int hl_reserve(ModHeaderList *h, size_t extra) {
    size_t nc;
    ModHeader *nv;
    if (h->n + extra <= h->cap) return 0;
    if (!h->v) {
        h->v = h->inline_v;
        h->cap = sizeof(h->inline_v) / sizeof(h->inline_v[0]);
        if (h->n + extra <= h->cap) return 0;
    }
    nc = h->cap ? h->cap * 2 : 16;
    while (nc < h->n + extra) nc *= 2;
    if (h->v == h->inline_v) {
        nv = malloc(nc * sizeof(*nv));
        if (!nv) return -1;
        memcpy(nv, h->inline_v, h->n * sizeof(*nv));
    } else {
        nv = realloc(h->v, nc * sizeof(*nv));
        if (!nv) return -1;
    }
    h->v = nv;
    h->cap = nc;
    return 0;
}

static int hl_add_n(ModHeaderList *h, const char *name, size_t nl,
                    const char *value, size_t vl) {
    char *blk;
    if (hl_reserve(h, 1)) return -1;
    blk = malloc(nl + 1 + vl + 1);
    if (!blk) return -1;
    memcpy(blk, name, nl);
    blk[nl] = 0;
    if (vl) memcpy(blk + nl + 1, value, vl);
    blk[nl + 1 + vl] = 0;
    h->v[h->n].name = blk;
    h->v[h->n].value = blk + nl + 1;
    h->n++;
    return 0;
}

static int hl_add(ModHeaderList *h, const char *name, const char *value) {
    return hl_add_n(h, name, strlen(name), value ? value : "",
                    value ? strlen(value) : 0);
}

static const char *hl_get(const ModHeaderList *h, const char *name,
                          size_t *len_out) {
    size_t i, nl = strlen(name);
    for (i = 0; i < h->n; i++) {
        if (strlen(h->v[i].name) == nl && !strncasecmp(h->v[i].name, name, nl)) {
            if (len_out) *len_out = strlen(h->v[i].value);
            return h->v[i].value;
        }
    }
    return NULL;
}

static int hl_remove(ModHeaderList *h, const char *name) {
    size_t i, nl = strlen(name), out = 0;
    for (i = 0; i < h->n; i++) {
        if (strlen(h->v[i].name) == nl &&
            !strncasecmp(h->v[i].name, name, nl)) {
            free(h->v[i].name);
            continue;
        }
        if (out != i) h->v[out] = h->v[i];
        out++;
    }
    h->n = out;
    return 0;
}

static int hl_set(ModHeaderList *h, const char *name, const char *value) {
    size_t i, nl = strlen(name);
    const char *val = value ? value : "";
    size_t vl = strlen(val);
    int first = 1;
    for (i = 0; i < h->n; ) {
        if (strlen(h->v[i].name) == nl &&
            !strncasecmp(h->v[i].name, name, nl)) {
            if (first) {
                char *blk = malloc(nl + 1 + vl + 1);
                if (!blk) return -1;
                memcpy(blk, name, nl);
                blk[nl] = 0;
                if (vl) memcpy(blk + nl + 1, val, vl);
                blk[nl + 1 + vl] = 0;
                free(h->v[i].name);
                h->v[i].name = blk;
                h->v[i].value = blk + nl + 1;
                first = 0;
                i++;
            } else {
                free(h->v[i].name);
                memmove(&h->v[i], &h->v[i + 1],
                        (h->n - i - 1) * sizeof(h->v[0]));
                h->n--;
            }
        } else i++;
    }
    if (first) return hl_add(h, name, val);
    return 0;
}

/* ---------------- parsing helpers ---------------- */

static int parse_header_lines(const char *p, const char *end, ModHeaderList *h) {
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        const char *le = nl ? nl : end;
        if (le > p && le[-1] == '\r') le--;
        if (le > p) {
            const char *colon = memchr(p, ':', (size_t)(le - p));
            if (colon && colon > p) {
                const char *n = p, *ne = colon;
                const char *v = colon + 1, *ve = le;
                while (ne > n && (ne[-1] == ' ' || ne[-1] == '\t')) ne--;
                while (v < ve && (*v == ' ' || *v == '\t')) v++;
                if (hl_add_n(h, n, (size_t)(ne - n), v, (size_t)(ve - v)))
                    return -1;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

/* Parse an HTTP/1 request header block (request line + headers). */
static int parse_request_block(const char *raw, size_t len, char **line_out,
                               ModHeaderList *h) {
    const char *end = NULL, *p;
    size_t i;
    if (!raw) return -1;
    for (i = 0; i + 3 < len; i++) {
        if (raw[i] == '\r' && raw[i + 1] == '\n' &&
            raw[i + 2] == '\r' && raw[i + 3] == '\n') {
            end = raw + i;
            break;
        }
    }
    if (!end) {
        for (i = 0; i + 1 < len; i++) {
            if (raw[i] == '\n' && raw[i + 1] == '\n') {
                end = raw + i;
                break;
            }
        }
    }
    if (!end) end = raw + len;
    p = memchr(raw, '\n', (size_t)(end - raw));
    if (!p) {
        *line_out = dup_nstr(raw, (size_t)(end - raw));
        return *line_out ? 0 : -1;
    }
    {
        const char *le = p;
        if (le > raw && le[-1] == '\r') le--;
        *line_out = dup_nstr(raw, (size_t)(le - raw));
        if (!*line_out) return -1;
        p++;
    }
    if (parse_header_lines(p, end, h)) return -1;
    return 0;
}

static int parse_response_block(const char *raw, size_t len, mf_response *r,
                                size_t *head_end_out) {
    const char *end = NULL;
    size_t i, off;
    const char *line_end, *sp;
    memset(r, 0, sizeof(*r));
    hl_init(&r->headers);
    for (i = 0; i + 3 < len; i++) {
        if (raw[i] == '\r' && raw[i + 1] == '\n' &&
            raw[i + 2] == '\r' && raw[i + 3] == '\n') {
            end = raw + i;
            off = i + 4;
            break;
        }
    }
    (void)end;
    if (i + 3 >= len) return -1;
    line_end = memchr(raw, '\n', len);
    if (!line_end) return -1;
    sp = memchr(raw, ' ', (size_t)(line_end - raw));
    if (!sp || line_end - sp < 4) return -1;
    r->status = (sp[1] - '0') * 100 + (sp[2] - '0') * 10 + (sp[3] - '0');
    {
        const char *re = line_end;
        size_t rl;
        if (re > raw && re[-1] == '\r') re--;
        while (sp + 4 < re && sp[4] == ' ') sp++;
        rl = (size_t)(re - (sp + 4));
        if (rl >= sizeof(r->reason)) rl = sizeof(r->reason) - 1;
        memcpy(r->reason, sp + 4, rl);
        r->reason[rl] = 0;
    }
    if (parse_header_lines(line_end + 1, end, &r->headers)) return -1;
    /* If Content-Length states the body size and the buffer has extra data,
     * still take the available body; proxy buffers exactly the body. */
    {
        const char *te = hl_get(&r->headers, "transfer-encoding", NULL);
        if (te && strcasestr(te, "chunked")) {
            const char *p = raw + off, *lim = raw + len;
            while (p < lim) {
                char *ep = NULL;
                unsigned long sz = strtoul(p, &ep, 16);
                if (ep == p) break;
                while (ep < lim && (*ep == ' ' || *ep == '\t')) ep++;
                if (ep + 1 < lim && ep[0] == '\r' && ep[1] == '\n') ep += 2;
                else if (ep < lim && ep[0] == '\n') ep += 1;
                else break;
                if (sz == 0) break;
                if ((size_t)(lim - ep) < (size_t)sz) sz = (unsigned long)(lim - ep);
                if (buffer_append(&r->body, ep, (size_t)sz)) return -1;
                p = ep + sz;
                if (p + 1 < lim && p[0] == '\r' && p[1] == '\n') p += 2;
                else if (p < lim && p[0] == '\n') p += 1;
            }
        } else {
            if (len > off && buffer_append(&r->body, raw + off, len - off))
                return -1;
        }
    }
    if (head_end_out) *head_end_out = off;
    return 0;
}

static const char *status_reason(int st) {
    switch (st) {
    case 100: return "Continue";
    case 101: return "Switching Protocols";
    case 200: return "OK";
    case 201: return "Created";
    case 202: return "Accepted";
    case 204: return "No Content";
    case 206: return "Partial Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 303: return "See Other";
    case 304: return "Not Modified";
    case 307: return "Temporary Redirect";
    case 308: return "Permanent Redirect";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 413: return "Payload Too Large";
    case 421: return "Misdirected Request";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    case 504: return "Gateway Timeout";
    default: return "Response";
    }
}

/* ---------------- crypto helpers ---------------- */

static size_t b64url_enc(const unsigned char *in, size_t len, char *out,
                         size_t cap) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t i = 0, o = 0;
    while (i + 2 < len) {
        unsigned v = ((unsigned)in[i] << 16) | ((unsigned)in[i + 1] << 8) |
                     in[i + 2];
        if (o + 4 >= cap) return 0;
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
        out[o++] = tbl[v & 63];
        i += 3;
    }
    if (i < len) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < len) v |= (unsigned)in[i + 1] << 8;
        if (o + 4 >= cap) return 0;
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? tbl[(v >> 6) & 63] : '=';
        out[o++] = '=';
    }
    if (o >= cap) return 0;
    out[o] = 0;
    return o;
}

static int b64v(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
}

static long b64url_dec(const char *in, size_t len, unsigned char *out,
                       size_t cap) {
    size_t i = 0, o = 0;
    while (len && in[len - 1] == '=') len--;
    while (i < len) {
        int a = b64v(in[i++]);
        int b = i < len ? b64v(in[i++]) : -1;
        int c = i < len ? b64v(in[i++]) : -1;
        int d = i < len ? b64v(in[i++]) : -1;
        unsigned v;
        if (a < 0 || b < 0) return -1;
        if (o >= cap) return -1;
        v = ((unsigned)a << 18) | ((unsigned)b << 12);
        if (c >= 0) v |= (unsigned)c << 6;
        if (d >= 0) v |= (unsigned)d;
        out[o++] = (unsigned char)(v >> 16);
        if (c >= 0) {
            if (o >= cap) return -1;
            out[o++] = (unsigned char)(v >> 8);
        }
        if (d >= 0) {
            if (o >= cap) return -1;
            out[o++] = (unsigned char)v;
        }
    }
    return (long)o;
}

/* ---------------- host API implementation ---------------- */

static void host_wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    if (!q) return;
    while (n--) *q++ = 0;
}

static void host_log(mf_module_log_level level, const char *msg) {
    MfLogLevel lv = MF_LOG_INFO;
    if (level == MF_LOGLEVEL_ERROR) lv = MF_LOG_ERROR;
    else if (level == MF_LOGLEVEL_WARN) lv = MF_LOG_WARN;
    else if (level == MF_LOGLEVEL_DEBUG) lv = MF_LOG_DEBUG;
    mf_log(lv, "module: %s", msg ? msg : "");
}

static mf_status host_register_filter(mf_module *m, const mf_filter_ops *ops,
                                      mf_error *err) {
    Module *mod = g_loading_mod;
    (void)m;
    if (!mod || !ops) {
        if (err) { err->code = -1; snprintf(err->message, sizeof(err->message),
                                           "filter registration outside init"); }
        return MF_STATUS_ERR;
    }
    if (ops->size < offsetof(mf_filter_ops, on_request) ||
        ops->version != 1 || !ops->name || !ops->name[0] || !ops->phases) {
        if (err) { err->code = -1; snprintf(err->message, sizeof(err->message),
                                           "invalid filter ops"); }
        return MF_STATUS_ERR;
    }
    if (mod->nfilters >= MF_MOD_MAX_FILTERS) {
        if (err) { err->code = -1; snprintf(err->message, sizeof(err->message),
                                           "too many filters in module"); }
        return MF_STATUS_ERR;
    }
    {
        ModFilter *f = &mod->filters[mod->nfilters];
        memset(f, 0, sizeof(*f));
        f->mod = mod;
        memcpy(&f->ops, ops, ops->size < sizeof(*ops) ? ops->size : sizeof(*ops));
        mod->nfilters++;
    }
    return MF_STATUS_OK;
}

static mf_status host_register_codec(mf_module *m, const mf_codec_ops *ops,
                                     mf_error *err) {
    Module *mod = g_loading_mod;
    (void)m;
    if (!mod || !ops || !ops->name || !ops->encode ||
        mod->ncodecs >= MF_MOD_MAX_CODECS) {
        if (err) { err->code = -1; snprintf(err->message, sizeof(err->message),
                                           "invalid codec registration"); }
        return MF_STATUS_ERR;
    }
    memcpy(&mod->codecs[mod->ncodecs], ops,
           ops->size < sizeof(*ops) ? ops->size : sizeof(*ops));
    mod->ncodecs++;
    return MF_STATUS_OK;
}

static mf_status host_register_crypto(mf_module *m,
                                      const mf_crypto_provider_ops *ops,
                                      mf_error *err) {
    Module *mod = g_loading_mod;
    (void)m;
    if (!mod || !ops || !ops->name ||
        mod->ncryptos >= MF_MOD_MAX_CRYPTO) {
        if (err) { err->code = -1; snprintf(err->message, sizeof(err->message),
                                           "invalid crypto provider registration"); }
        return MF_STATUS_ERR;
    }
    memcpy(&mod->cryptos[mod->ncryptos], ops,
           ops->size < sizeof(*ops) ? ops->size : sizeof(*ops));
    mod->ncryptos++;
    return MF_STATUS_OK;
}

static mf_status host_register_lb_policy(mf_module *m,
                                         const mf_lb_policy_ops *ops,
                                         mf_error *err) {
    Module *mod = g_loading_mod;
    (void)m;
    if (!mod || !ops || !ops->name || !ops->name[0] || !ops->select ||
        ops->size < offsetof(mf_lb_policy_ops, select) +
                        sizeof(ops->select) ||
        mod->nlb_policies >= MF_MOD_MAX_LB) {
        if (err) {
            err->code = -1;
            snprintf(err->message, sizeof(err->message),
                     "invalid load-balancer policy registration");
        }
        return MF_STATUS_ERR;
    }
    if (mod->nlb_policies) {
        unsigned i;
        for (i = 0; i < mod->nlb_policies; i++) {
            if (!strcmp(mod->lb_policies[i].name, ops->name)) {
                if (err) {
                    err->code = -1;
                    snprintf(err->message, sizeof(err->message),
                             "duplicate load-balancer policy '%s'", ops->name);
                }
                return MF_STATUS_ERR;
            }
        }
    }
    memcpy(&mod->lb_policies[mod->nlb_policies], ops,
           ops->size < sizeof(*ops) ? ops->size : sizeof(*ops));
    mod->nlb_policies++;
    return MF_STATUS_OK;
}

static int registration_name_valid(const char *name) {
    size_t i, n;
    if (!name) return 0;
    n = strlen(name);
    if (!n || n > 63) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

static mf_status host_register_cache_store(mf_module *m,
                                           const mf_cache_store_ops *ops,
                                           mf_error *err) {
    Module *mod = g_loading_mod;
    unsigned i;
    (void)m;
    if (!mod || !ops || !registration_name_valid(ops->name) ||
        !ops->get || !ops->put ||
        ops->size < offsetof(mf_cache_store_ops, put) + sizeof(ops->put) ||
        mod->ncache_stores >= MF_MOD_MAX_CACHE_STORES) {
        if (err) {
            err->code = -1;
            snprintf(err->message, sizeof(err->message),
                     "invalid cache store registration");
        }
        return MF_STATUS_ERR;
    }
    for (i = 0; i < mod->ncache_stores; i++) {
        if (!strcmp(mod->cache_stores[i].name, ops->name)) {
            if (err) {
                err->code = -1;
                snprintf(err->message, sizeof(err->message),
                         "duplicate cache store '%s'", ops->name);
            }
            return MF_STATUS_ERR;
        }
    }
    memcpy(&mod->cache_stores[mod->ncache_stores], ops,
           ops->size < sizeof(*ops) ? ops->size : sizeof(*ops));
    mod->ncache_stores++;
    return MF_STATUS_OK;
}

static mf_status host_register_cache_policy(mf_module *m,
                                            const mf_cache_policy_ops *ops,
                                            mf_error *err) {
    Module *mod = g_loading_mod;
    unsigned i;
    (void)m;
    if (!mod || !ops || !registration_name_valid(ops->name) || !ops->decide ||
        ops->size < offsetof(mf_cache_policy_ops, decide) +
                        sizeof(ops->decide) ||
        mod->ncache_policies >= MF_MOD_MAX_CACHE_POLICIES) {
        if (err) {
            err->code = -1;
            snprintf(err->message, sizeof(err->message),
                     "invalid cache policy registration");
        }
        return MF_STATUS_ERR;
    }
    for (i = 0; i < mod->ncache_policies; i++) {
        if (!strcmp(mod->cache_policies[i].name, ops->name)) {
            if (err) {
                err->code = -1;
                snprintf(err->message, sizeof(err->message),
                         "duplicate cache policy '%s'", ops->name);
            }
            return MF_STATUS_ERR;
        }
    }
    memcpy(&mod->cache_policies[mod->ncache_policies], ops,
           ops->size < sizeof(*ops) ? ops->size : sizeof(*ops));
    mod->ncache_policies++;
    return MF_STATUS_OK;
}

static mf_status host_register_session_store(mf_module *m,
                                             const mf_session_store_ops *ops,
                                             mf_error *err) {
    Module *mod = g_loading_mod;
    unsigned i;
    (void)m;
    if (!mod || !ops || !registration_name_valid(ops->name) || !ops->get ||
        !ops->set ||
        ops->size < offsetof(mf_session_store_ops, set) +
                        sizeof(ops->set) ||
        mod->nsession_stores >= MF_MOD_MAX_SESSION_STORES) {
        if (err) {
            err->code = -1;
            snprintf(err->message, sizeof(err->message),
                     "invalid session store registration");
        }
        return MF_STATUS_ERR;
    }
    for (i = 0; i < mod->nsession_stores; i++) {
        if (!strcmp(mod->session_stores[i].name, ops->name)) {
            if (err) {
                err->code = -1;
                snprintf(err->message, sizeof(err->message),
                         "duplicate session store '%s'", ops->name);
            }
            return MF_STATUS_ERR;
        }
    }
    memcpy(&mod->session_stores[mod->nsession_stores], ops,
           ops->size < sizeof(*ops) ? ops->size : sizeof(*ops));
    mod->nsession_stores++;
    return MF_STATUS_OK;
}

static mf_status host_register_upstream_protocol(mf_module *m,
                                                  const mf_upstream_protocol_ops *ops,
                                                  mf_error *err) {
    Module *mod = g_loading_mod;
    unsigned i;
    (void)m;
    if (!mod || !ops || !registration_name_valid(ops->name) ||
        !ops->build_request || !ops->response_feed || !ops->response_eof ||
        ops->size < offsetof(mf_upstream_protocol_ops, response_eof) +
                        sizeof(ops->response_eof) ||
        mod->nupstream_protocols >= MF_MOD_MAX_UPSTREAM_PROTOCOLS) {
        if (err) {
            err->code = -1;
            snprintf(err->message, sizeof(err->message),
                     "invalid upstream protocol registration");
        }
        return MF_STATUS_ERR;
    }
    for (i = 0; i < mod->nupstream_protocols; i++) {
        if (!strcmp(mod->upstream_protocols[i].name, ops->name)) {
            if (err) {
                err->code = -1;
                snprintf(err->message, sizeof(err->message),
                         "duplicate upstream protocol '%s'", ops->name);
            }
            return MF_STATUS_ERR;
        }
    }
    memcpy(&mod->upstream_protocols[mod->nupstream_protocols], ops,
           ops->size < sizeof(*ops) ? ops->size : sizeof(*ops));
    mod->nupstream_protocols++;
    return MF_STATUS_OK;
}

static mf_status host_register_secret_provider(mf_module *m,
                                               const mf_secret_provider_ops *ops,
                                               mf_error *err) {
    Module *mod = g_loading_mod;
    unsigned i;
    (void)m;
    if (!mod || !ops || !registration_name_valid(ops->name) || !ops->resolve ||
        ops->size < offsetof(mf_secret_provider_ops, resolve) +
                        sizeof(ops->resolve) ||
        mod->nsecret_providers >= MF_MOD_MAX_SECRET_PROVIDERS) {
        if (err) {
            err->code = -1;
            snprintf(err->message, sizeof(err->message),
                     "invalid secret provider registration");
        }
        return MF_STATUS_ERR;
    }
    for (i = 0; i < mod->nsecret_providers; i++) {
        if (!strcmp(mod->secret_providers[i].name, ops->name)) {
            if (err) {
                err->code = -1;
                snprintf(err->message, sizeof(err->message),
                         "duplicate secret provider '%s'", ops->name);
            }
            return MF_STATUS_ERR;
        }
    }
    memcpy(&mod->secret_providers[mod->nsecret_providers], ops,
           ops->size < sizeof(*ops) ? ops->size : sizeof(*ops));
    mod->nsecret_providers++;
    return MF_STATUS_OK;
}

static mf_status host_register_wt(mf_module *m, const mf_wt_ops *ops,
                                  mf_error *err) {
    Module *mod = g_loading_mod;
    (void)m;
    if (!mod || !ops || !ops->name || (ops->size < sizeof(*ops) && !ops->on_stream && !ops->on_datagram)) {
        if (err) { err->code = -1; snprintf(err->message, sizeof(err->message), "invalid wt handler"); }
        return MF_STATUS_ERR;
    }
    memcpy(&mod->wt, ops, ops->size < sizeof(*ops) ? ops->size : sizeof(*ops));
    mod->has_wt = 1;
    return MF_STATUS_OK;
}

static uint64_t host_wt_open(mf_module *m, uint64_t sid, int is_uni) {
    (void)m;
    return (g_wt_adapter_set && g_wt_adapter.open_stream) ? g_wt_adapter.open_stream(sid, is_uni) : 0;
}
static int host_wt_send(mf_module *m, uint64_t sid, uint64_t stid,
                        const void *data, size_t len, int fin) {
    (void)m;
    return (g_wt_adapter_set && g_wt_adapter.send_stream) ? g_wt_adapter.send_stream(sid, stid, data, len, fin) : -1;
}
static int host_wt_dgram(mf_module *m, uint64_t sid, const void *data, size_t len) {
    (void)m;
    return (g_wt_adapter_set && g_wt_adapter.send_datagram) ? g_wt_adapter.send_datagram(sid, data, len) : -1;
}

static const char *req_method(mf_request *r) { return r ? r->method : ""; }
static const char *req_target(mf_request *r) { return r ? r->target : ""; }
static const char *req_path(mf_request *r) { return r ? r->path : ""; }
static const char *req_query(mf_request *r) { return r && r->query ? r->query : ""; }
static const char *req_host(mf_request *r) { return r && r->host ? r->host : ""; }
static const char *req_client_ip(mf_request *r) { return r && r->client_ip ? r->client_ip : ""; }
static const char *req_local_addr(mf_request *r) { return r && r->local_addr ? r->local_addr : ""; }
static const char *req_protocol(mf_request *r) { return r && r->protocol ? r->protocol : "HTTP/1.1"; }
static const char *req_sni(mf_request *r) { return r && r->sni ? r->sni : ""; }
static int req_is_tls(mf_request *r) { return r ? r->is_tls : 0; }
static const unsigned char *req_body(mf_request *r, size_t *len) {
    if (len) *len = r ? r->body_len : 0;
    return r ? (const unsigned char *)r->body : NULL;
}
static int ensure_headers_parsed(MfModRequest *r) {
    size_t i;
    if (r->headers_parsed) return r->headers_parse_failed ? -1 : 0;
    r->headers_parsed = 1;
    hl_init(&r->headers);
    if (parse_request_block(r->raw_headers ? r->raw_headers : "",
                            r->raw_headers_len, &r->req_line, &r->headers)) {
        r->headers_parse_failed = 1;
        return -1;
    }
    for (i = 0; i < r->nhdrops; i++) {
        ModHdrOp *op = &r->hdrops[i];
        int rc = 0;
        if (op->op == 0) rc = hl_set(&r->headers, op->name, op->value);
        else if (op->op == 1) rc = hl_add(&r->headers, op->name, op->value);
        else rc = hl_remove(&r->headers, op->name);
        if (op->blk) free(op->blk);
        op->blk = op->name = op->value = NULL;
        if (rc) { r->headers_parse_failed = 1; break; }
    }
    r->nhdrops = 0;
    return r->headers_parse_failed ? -1 : 0;
}

static int req_header_op(MfModRequest *r, int op, const char *name,
                         const char *value) {
    if (!r || !name) return -1;
    if (r->headers_parsed) {
        if (r->headers_parse_failed) return -1;
        if (op == 0) return hl_set(&r->headers, name, value ? value : "");
        if (op == 1) return hl_add(&r->headers, name, value ? value : "");
        return hl_remove(&r->headers, name);
    }
    {
        ModHdrOp *slot;
        size_t nl = strlen(name), vl = value ? strlen(value) : 0;
        size_t need = nl + 1 + vl + 1;
        char *blk = NULL;
        if (r->pending_used + need <= sizeof(r->pending_buf)) {
            blk = r->pending_buf + r->pending_used;
            r->pending_used += need;
        } else {
            blk = malloc(need);
            if (!blk) return -1;
        }
        memcpy(blk, name, nl);
        blk[nl] = 0;
        if (vl) memcpy(blk + nl + 1, value, vl);
        blk[nl + 1 + vl] = 0;
        if (r->nhdrops >= r->caphdrops) {
            if (!r->hdrops) {
                r->hdrops = r->inline_hdrops;
                r->caphdrops = sizeof(r->inline_hdrops) / sizeof(r->inline_hdrops[0]);
            }
            if (r->nhdrops >= r->caphdrops) {
                size_t nc = r->caphdrops * 2;
                ModHdrOp *nv;
                if (r->hdrops == r->inline_hdrops) {
                    nv = malloc(nc * sizeof(*nv));
                    if (!nv) { free(blk); return -1; }
                    memcpy(nv, r->inline_hdrops, r->nhdrops * sizeof(*nv));
                } else {
                    nv = realloc(r->hdrops, nc * sizeof(*nv));
                    if (!nv) { free(blk); return -1; }
                }
                r->hdrops = nv;
                r->caphdrops = nc;
            }
        }
        slot = &r->hdrops[r->nhdrops++];
        slot->op = op;
        slot->blk = (blk >= r->pending_buf &&
                     blk < r->pending_buf + sizeof(r->pending_buf)) ? NULL : blk;
        slot->name = blk;
        slot->value = blk + nl + 1;
    }
    return 0;
}

static const char *req_header_get(mf_request *r, const char *name,
                                  size_t *len_out) {
    if (!r || !name) return NULL;
    if (ensure_headers_parsed(r)) return NULL;
    return hl_get(&r->headers, name, len_out);
}

static int req_header_count(mf_request *r) {
    if (!r) return -1;
    if (ensure_headers_parsed(r)) return -1;
    return (int)r->headers.n;
}

static int req_header_at(mf_request *r, unsigned idx, const char **name,
                         size_t *name_len, const char **value,
                         size_t *value_len) {
    if (!r || !name || !value) return -1;
    if (ensure_headers_parsed(r)) return -1;
    if (idx >= r->headers.n) return -1;
    *name = r->headers.v[idx].name;
    *value = r->headers.v[idx].value;
    if (name_len) *name_len = strlen(r->headers.v[idx].name);
    if (value_len) *value_len = strlen(r->headers.v[idx].value);
    return 0;
}

static int req_header_set(mf_request *r, const char *name, const char *value) {
    if (req_header_op(r, 0, name, value)) return -1;
    r->headers_modified = 1;
    return 0;
}

static int req_header_add(mf_request *r, const char *name, const char *value) {
    if (req_header_op(r, 1, name, value)) return -1;
    r->headers_modified = 1;
    return 0;
}

static int req_header_remove(mf_request *r, const char *name) {
    if (req_header_op(r, 2, name, NULL)) return -1;
    r->headers_modified = 1;
    return 0;
}

static int req_header_set_upstream(mf_request *r, const char *name,
                                   const char *value) {
    return req_header_set(r, name, value);
}
static int req_set_path(mf_request *r, const char *new_path) {
    char *np, *nt;
    if (!r || !new_path || new_path[0] != '/') return -1;
    np = dup_str(new_path);
    if (!np) return -1;
    if (r->path_heap) free(r->path);
    r->path = np;
    r->path_heap = 1;
    r->path_modified = 1;
    r->headers_modified = 1;
    if (r->query && r->query[0]) {
        size_t nl = strlen(new_path), ql = strlen(r->query);
        nt = malloc(nl + 1 + ql + 1);
        if (!nt) return -1;
        memcpy(nt, new_path, nl);
        nt[nl] = '?';
        memcpy(nt + nl + 1, r->query, ql + 1);
    } else {
        nt = dup_str(new_path);
    }
    if (!nt) return -1;
    if (r->target_heap) free(r->target);
    r->target = nt;
    r->target_heap = 1;
    return 0;
}
static int req_respond(mf_request *r, int status, const char *ctype,
                       const void *body, size_t body_len) {
    if (!r) return -1;
    r->resp_status = status;
    free(r->resp_ctype);
    r->resp_ctype = ctype ? dup_str(ctype) : NULL;
    free(r->resp_body);
    r->resp_body = NULL;
    r->resp_body_len = 0;
    if (body && body_len) {
        r->resp_body = malloc(body_len);
        if (!r->resp_body) return -1;
        memcpy(r->resp_body, body, body_len);
        r->resp_body_len = body_len;
    }
    r->responded = 1;
    return 0;
}
static void free_request(MfModRequest *req);
static void module_resume_request(MfModRequest *req, mf_flow flow);

typedef struct ModAsyncResume {
    MfModRequest *req;
    mf_flow flow;
} ModAsyncResume;

static void async_resume_done(void *arg) {
    ModAsyncResume *ri = (ModAsyncResume *)arg;
    MfModRequest *req = ri->req;
    mf_flow flow = ri->flow;
    free(ri);
    module_resume_request(req, flow);
}

static int host_req_resume(mf_request *r, mf_flow flow) {
    ModAsyncResume *ri;
    if (!r) return -1;
    ri = malloc(sizeof(*ri));
    if (!ri) return -1;
    ri->req = r; ri->flow = flow;
    if (mf_offload_defer_done(async_resume_done, ri) != 0) {
        free(ri);
        return -1;
    }
    return 0;
}

static int host_req_is_alive(mf_request *r) {
    return r && !__atomic_load_n(&r->dead, __ATOMIC_ACQUIRE);
}

static mf_status host_kv_get(mf_module *m, const char *ns, const char *key,
                             void *out, size_t cap, size_t *len) {
    int r;
    (void)m;
    if (len) *len = 0;
    r = mf_ctl_kv_get(ns, key, out, cap, len);
    return r == 0 ? MF_STATUS_OK : MF_STATUS_ERR;
}

static mf_status host_kv_set(mf_module *m, const char *ns, const char *key,
                             const void *data, size_t len, uint32_t ttl_ms) {
    (void)m;
    return mf_ctl_kv_set(ns, key, data, len, ttl_ms) == 0 ? MF_STATUS_OK
                                                         : MF_STATUS_ERR;
}

static mf_status host_kv_delete(mf_module *m, const char *ns, const char *key) {
    (void)m;
    return mf_ctl_kv_del(ns, key) == 0 ? MF_STATUS_OK : MF_STATUS_ERR;
}

static mf_status host_kv_incr(mf_module *m, const char *ns, const char *key,
                              int64_t delta, int64_t *value) {
    (void)m;
    if (value) *value = 0;
    return mf_ctl_kv_incr(ns, key, delta, value) == 0 ? MF_STATUS_OK
                                                     : MF_STATUS_ERR;
}

static int host_kv_incr_ttl(mf_module *m, const char *ns, const char *key,
                            int64_t delta, uint32_t ttl_ms, int64_t *value) {
    (void)m;
    if (value) *value = 0;
    return mf_ctl_kv_incr_ttl(ns, key, delta, ttl_ms, value) == 0 ? 0 : -1;
}

static int req_response_header(mf_request *r, const char *name,
                               const char *value) {
    size_t nl, vl, need;
    if (!r || !name || !value) return -1;
    nl = strlen(name); vl = strlen(value);
    need = nl + 2 + vl + 2;
    if (r->resp_headers_len + need + 1 > r->resp_headers_cap) {
        size_t nc = r->resp_headers_cap ? r->resp_headers_cap * 2 : 128;
        while (nc < r->resp_headers_len + need + 1) nc *= 2;
        char *nh = realloc(r->resp_headers, nc);
        if (!nh) return -1;
        r->resp_headers = nh; r->resp_headers_cap = nc;
    }
    memcpy(r->resp_headers + r->resp_headers_len, name, nl);
    r->resp_headers_len += nl;
    memcpy(r->resp_headers + r->resp_headers_len, ": ", 2);
    r->resp_headers_len += 2;
    memcpy(r->resp_headers + r->resp_headers_len, value, vl);
    r->resp_headers_len += vl;
    memcpy(r->resp_headers + r->resp_headers_len, "\r\n", 2);
    r->resp_headers_len += 2;
    r->resp_headers[r->resp_headers_len] = 0;
    return 0;
}

static void *req_state(mf_request *r, size_t size) {
    size_t i;
    Module *mod = g_current_mod;
    if (!r || !mod) return NULL;
    for (i = 0; i < r->nstates; i++)
        if (r->states[i].mod == mod) return r->states[i].ptr;
    if (r->nstates == r->capstates) {
        size_t nc = r->capstates ? r->capstates * 2 : 8;
        ReqStateSlot *nv = realloc(r->states, nc * sizeof(*nv));
        if (!nv) return NULL;
        r->states = nv;
        r->capstates = nc;
    }
    {
        void *p = calloc(1, size ? size : 1);
        if (!p) return NULL;
        r->states[r->nstates].mod = mod;
        r->states[r->nstates].ptr = p;
        r->nstates++;
        return p;
    }
}
static void req_cleanup(mf_request *r, void (*fn)(void *), void *arg) {
    if (!r || !fn) return;
    if (r->ncleanups == r->capcleanups) {
        size_t nc = r->capcleanups ? r->capcleanups * 2 : 8;
        ReqCleanup *nv = realloc(r->cleanups, nc * sizeof(*nv));
        if (!nv) return;
        r->cleanups = nv;
        r->capcleanups = nc;
    }
    r->cleanups[r->ncleanups].fn = fn;
    r->cleanups[r->ncleanups].arg = arg;
    r->ncleanups++;
}

static int resp_status(mf_response *r) { return r ? r->status : 0; }
static void resp_set_status(mf_response *r, int st) {
    if (!r) return;
    r->status = st;
    r->reason[0] = 0;
    r->modified = 1;
}
static const char *resp_header_get(mf_response *r, const char *name,
                                   size_t *len) {
    if (!r || !name) return NULL;
    return hl_get(&r->headers, name, len);
}
static int resp_header_set(mf_response *r, const char *name, const char *value) {
    if (!r || !name) return -1;
    if (hl_set(&r->headers, name, value)) return -1;
    r->modified = 1;
    return 0;
}
static int resp_header_add(mf_response *r, const char *name, const char *value) {
    if (!r || !name) return -1;
    if (hl_add(&r->headers, name, value)) return -1;
    r->modified = 1;
    return 0;
}
static int resp_header_remove(mf_response *r, const char *name) {
    if (!r || !name) return -1;
    hl_remove(&r->headers, name);
    r->modified = 1;
    return 0;
}
static const unsigned char *resp_body(mf_response *r, size_t *len) {
    if (len) *len = r ? r->body.len : 0;
    return r ? (const unsigned char *)r->body.data : NULL;
}
static int resp_body_set(mf_response *r, const void *data, size_t len) {
    if (!r) return -1;
    buffer_clear(&r->body);
    if (data && len && buffer_append(&r->body, data, len)) return -1;
    r->modified = 1;
    return 0;
}

static uint64_t host_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}
static int host_sha256(const void *data, size_t len, unsigned char out[32]) {
    if (!out) return -1;
    sha256_buf(data ? data : "", len, out);
    return 0;
}
static int host_hmac_sha256(const void *key, size_t kl, const void *data,
                            size_t dl, unsigned char out[32]) {
    if (!out) return -1;
    hmac_sha256(key ? key : "", kl, data ? data : "", dl, out);
    return 0;
}
static int host_rand_bytes(void *out, size_t len) {
    unsigned char *p = out;
    size_t got = 0;
    while (got < len) {
        ssize_t n = getrandom(p + got, len - got, 0);
        if (n > 0) { got += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    if (got == len) return 0;
    {
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd < 0) return -1;
        while (got < len) {
            ssize_t n = read(fd, p + got, len - got);
            if (n > 0) { got += (size_t)n; continue; }
            if (n < 0 && errno == EINTR) continue;
            close(fd);
            return -1;
        }
        close(fd);
    }
    return 0;
}
static size_t host_b64url_encode(const unsigned char *in, size_t len,
                                 char *out, size_t cap) {
    return b64url_enc(in, len, out, cap);
}
static long host_b64url_decode(const char *in, size_t len, unsigned char *out,
                               size_t cap) {
    return b64url_dec(in, len, out, cap);
}

/* ---------------- blocking HTTP client (background threads only) ---------------- */

static uint64_t http_ms_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

static int http_client_canceled(const mf_http_options *opts) {
    if (!opts || !opts->cancel_flag) return 0;
    return __atomic_load_n(&opts->cancel_flag[0], __ATOMIC_ACQUIRE) != 0;
}

/* 0 = ready, -1 = timeout/cancelled */
static int wait_fd_http(int fd, int want_write, uint64_t deadline,
                        const mf_http_options *opts) {
    for (;;) {
        uint64_t now = http_ms_now();
        int rem;
        struct pollfd pfd;
        int r;
        if (http_client_canceled(opts)) return -1;
        if (now >= deadline) return -1;
        rem = (int)(deadline - now);
        if (opts && opts->cancel_flag && rem > 50) rem = 50;
        pfd.fd = fd;
        pfd.events = (short)((want_write ? POLLOUT : POLLIN) | POLLERR | POLLHUP);
        pfd.revents = 0;
        r = poll(&pfd, 1, rem);
        if (r > 0) return 0;
        if (r == 0) continue;
        if (errno == EINTR) continue;
        return -1;
    }
}

static int connect_host(const char *host, const char *port, uint64_t deadline,
                        const mf_http_options *opts, char *err, size_t errlen) {
    struct addrinfo hints, *res = NULL, *ai;
    int fd = -1, rc;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0) {
        snprintf(err, errlen, "resolve %s: %s", host, gai_strerror(rc));
        return -1;
    }
    for (ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
        if (fd < 0) continue;
        {
            int fl = fcntl(fd, F_GETFL, 0);
            if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        }
        rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) break;
        if (errno == EINPROGRESS) {
            if (wait_fd_http(fd, 1, deadline, opts) == 0) {
                int soe = 0;
                socklen_t sl = sizeof(soe);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soe, &sl) == 0 && soe == 0)
                    break;
                errno = soe ? soe : ECONNREFUSED;
            } else {
                snprintf(err, errlen, http_client_canceled(opts) ?
                         "cancelled" : "connect timeout");
                close(fd);
                fd = -1;
                break;
            }
        } else {
            snprintf(err, errlen, "connect %s:%s failed", host, port);
            close(fd);
            fd = -1;
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0 && !err[0]) snprintf(err, errlen, "connect %s:%s failed", host, port);
    return fd;
}

static int http_io_write(int fd, MfTlsClient *tls, const void *buf, size_t len,
                         uint64_t deadline, const mf_http_options *opts,
                         char *err, size_t errlen) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n;
        if (http_client_canceled(opts)) {
            snprintf(err, errlen, "cancelled");
            return -1;
        }
        if (tls) {
            n = mf_tls_client_write(tls, p + off, len - off);
            if (n > 0) { off += (size_t)n; continue; }
            if (n < 0) { snprintf(err, errlen, "TLS write failed"); return -1; }
            if (wait_fd_http(fd, mf_tls_client_want_write(tls), deadline, opts)) {
                snprintf(err, errlen, http_client_canceled(opts) ?
                         "cancelled" : "write timeout");
                return -1;
            }
        } else {
            n = send(fd, p + off, len - off, MSG_NOSIGNAL);
            if (n > 0) { off += (size_t)n; continue; }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                if (wait_fd_http(fd, 1, deadline, opts)) {
                    snprintf(err, errlen, http_client_canceled(opts) ?
                             "cancelled" : "write timeout");
                    return -1;
                }
                continue;
            }
            snprintf(err, errlen, "write failed");
            return -1;
        }
    }
    return 0;
}

static void host_http_response_free(mf_http_response *r) {
    if (!r) return;
    free(r->body);
    free(r->headers);
    memset(r, 0, sizeof(*r));
}

static mf_status host_http1_request(const char *method, const char *url,
                                    const char **headers, size_t nheaders,
                                    const void *body, size_t body_len,
                                    const mf_http_options *opts,
                                    mf_http_response *resp, mf_error *err) {
    const char *p, *auth, *auth_end, *path;
    char host[256] = "", port[16] = "", errbuf[256] = "";
    int https, fd = -1, rc = -1;
    MfTlsClient *tls = NULL;
    Buffer req = {0}, raw = {0};
    size_t i, host_len, head_end = 0;
    uint32_t timeout_ms = opts && opts->timeout_ms ? opts->timeout_ms : 10000u;
    uint64_t deadline = http_ms_now() + (uint64_t)timeout_ms;
    uint32_t flags = opts ? opts->flags : 0;

    if (!method || !url || !resp) return MF_STATUS_ERR;
    memset(resp, 0, sizeof(*resp));
    if (err) { err->code = 0; err->message[0] = 0; }
    if (!strncasecmp(url, "http://", 7)) { https = 0; p = url + 7; }
    else if (!strncasecmp(url, "https://", 8)) { https = 1; p = url + 8; }
    else { snprintf(errbuf, sizeof(errbuf), "unsupported URL"); goto fail; }
    auth = p;
    while (*p && *p != '/' && *p != '?' && *p != '#') p++;
    auth_end = p;
    path = (*p == '/') ? p : "/";
    if ((size_t)(auth_end - auth) >= sizeof(host)) goto fail;
    host_len = (size_t)(auth_end - auth);
    memcpy(host, auth, host_len);
    host[host_len] = 0;
    if (host[0] == '[') {
        char *rb = strchr(host, ']');
        if (rb) {
            if (rb[1] == ':') snprintf(port, sizeof(port), "%s", rb + 2);
            memmove(host, host + 1, (size_t)(rb - host));
            host[rb - host - 1] = 0;
        }
    } else {
        char *colon = strrchr(host, ':');
        if (colon && strchr(host, ':') == colon) {
            snprintf(port, sizeof(port), "%s", colon + 1);
            *colon = 0;
        }
    }
    if (!port[0]) snprintf(port, sizeof(port), https ? "443" : "80");
    if (body_len && body) {
        buffer_printf(&req, "%s %s HTTP/1.1\r\nHost: %.*s\r\n"
                           "Connection: close\r\nUser-Agent: arremon-module\r\n",
                      method, path, (int)(auth_end - auth), auth);
        for (i = 0; i < nheaders; i++) {
            if (headers && headers[i] && headers[i][0])
                buffer_printf(&req, "%s\r\n", headers[i]);
        }
        buffer_printf(&req, "Content-Length: %zu\r\n\r\n", body_len);
        buffer_append(&req, body, body_len);
    } else {
        buffer_printf(&req, "%s %s HTTP/1.1\r\nHost: %.*s\r\n"
                           "Connection: close\r\nUser-Agent: arremon-module\r\n",
                      method, path, (int)(auth_end - auth), auth);
        for (i = 0; i < nheaders; i++) {
            if (headers && headers[i] && headers[i][0])
                buffer_printf(&req, "%s\r\n", headers[i]);
        }
        buffer_puts(&req, "\r\n");
    }
    fd = connect_host(host, port, deadline, opts, errbuf, sizeof(errbuf));
    if (fd < 0) goto fail;
    if (https) {
        char terr[256] = "";
        tls = mf_tls_client_new(fd, host,
                                (flags & MF_HTTP_FLAG_INSECURE) ? 0 : 1,
                                opts ? opts->ca_file : NULL,
                                terr, sizeof(terr));
        if (!tls) {
            snprintf(errbuf, sizeof(errbuf), "TLS init: %s", terr);
            goto fail;
        }
        for (;;) {
            int r = mf_tls_client_handshake(tls);
            if (r == 0) break;
            if (r < 0) { snprintf(errbuf, sizeof(errbuf), "TLS handshake failed"); goto fail; }
            if (wait_fd_http(fd, mf_tls_client_want_write(tls), deadline, opts)) {
                snprintf(errbuf, sizeof(errbuf), http_client_canceled(opts) ?
                         "cancelled" : "TLS handshake timeout");
                goto fail;
            }
        }
    }
    if (http_io_write(fd, tls, req.data, req.len, deadline, opts,
                      errbuf, sizeof(errbuf))) goto fail;
    for (;;) {
        char buf[16384];
        int n;
        if (tls) {
            n = (int)mf_tls_client_read(tls, buf, sizeof(buf));
            if (n > 0) { if (buffer_append(&raw, buf, (size_t)n)) goto fail; continue; }
            if (n == 0) {
                if (wait_fd_http(fd, mf_tls_client_want_write(tls), deadline, opts)) {
                    snprintf(errbuf, sizeof(errbuf), http_client_canceled(opts) ?
                             "cancelled" : "read timeout");
                    goto fail;
                }
                continue;
            }
            if (n == -2) break;
            snprintf(errbuf, sizeof(errbuf), "TLS read failed");
            goto fail;
        } else {
            ssize_t rn = recv(fd, buf, sizeof(buf), 0);
            if (rn > 0) { if (buffer_append(&raw, buf, (size_t)rn)) goto fail; continue; }
            if (rn == 0) break;
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (wait_fd_http(fd, 0, deadline, opts)) {
                    snprintf(errbuf, sizeof(errbuf), http_client_canceled(opts) ?
                             "cancelled" : "read timeout");
                    goto fail;
                }
                continue;
            }
            snprintf(errbuf, sizeof(errbuf), "read failed");
            goto fail;
        }
    }
    {
        mf_response r;
        if (parse_response_block(raw.data ? raw.data : "", raw.len, &r, &head_end)) {
            hl_free(&r.headers); buffer_free(&r.body);
            snprintf(errbuf, sizeof(errbuf), "malformed HTTP response");
            goto fail;
        }
        resp->status = r.status;
        resp->headers = dup_nstr(raw.data ? raw.data : "", head_end);
        resp->headers_len = head_end;
        if (!resp->headers) { hl_free(&r.headers); buffer_free(&r.body); goto fail; }
        if (opts && opts->callbacks) {
            const mf_http_callbacks *cb = opts->callbacks;
            if (cb->on_status && cb->on_status(cb->arg, r.status) != 0) {
                hl_free(&r.headers); buffer_free(&r.body);
                snprintf(errbuf, sizeof(errbuf), "cancelled by callback");
                goto fail;
            }
            for (i = 0; i < r.headers.n; i++) {
                if (cb->on_header &&
                    cb->on_header(cb->arg, r.headers.v[i].name,
                                  strlen(r.headers.v[i].name),
                                  r.headers.v[i].value,
                                  strlen(r.headers.v[i].value)) != 0) {
                    hl_free(&r.headers); buffer_free(&r.body);
                    snprintf(errbuf, sizeof(errbuf), "cancelled by callback");
                    goto fail;
                }
            }
            if (cb->on_body && r.body.len &&
                cb->on_body(cb->arg, r.body.data, r.body.len) != 0) {
                hl_free(&r.headers); buffer_free(&r.body);
                snprintf(errbuf, sizeof(errbuf), "cancelled by callback");
                goto fail;
            }
        }
        if (!(opts && opts->callbacks && opts->callbacks->on_body) && r.body.len) {
            resp->body = malloc(r.body.len);
            if (!resp->body) { hl_free(&r.headers); buffer_free(&r.body); goto fail; }
            memcpy(resp->body, r.body.data, r.body.len);
            resp->body_len = r.body.len;
        }
        hl_free(&r.headers);
        buffer_free(&r.body);
    }
    rc = 0;
    goto out;
fail:
    if (http_client_canceled(opts) && !errbuf[0]) snprintf(errbuf, sizeof(errbuf), "cancelled");
    if (tls) { mf_tls_client_free(tls); tls = NULL; }
    close(fd);
    if (resp) { free(resp->headers); free(resp->body); memset(resp, 0, sizeof(*resp)); }
    if (err) {
        err->code = -1;
        snprintf(err->message, sizeof(err->message), "%s",
                 errbuf[0] ? errbuf : "HTTP request failed");
    }
out:
    if (rc == 0) {
        if (tls) mf_tls_client_free(tls);
        close(fd);
        buffer_free(&req);
        buffer_free(&raw);
        return MF_STATUS_OK;
    }
    buffer_free(&req);
    buffer_free(&raw);
    return MF_STATUS_ERR;
}

static mf_status host_http_request_ex(const char *method, const char *url,
                                      const char **headers, size_t nheaders,
                                      const void *body, size_t body_len,
                                      const mf_http_options *opts,
                                      mf_http_response *resp, mf_error *err) {
    uint32_t flags = opts ? opts->flags : 0;
    int h2_url = !strncasecmp(url, "h2://", 5) || !strncasecmp(url, "h2c://", 6);
    int http_url = !strncasecmp(url, "http://", 7) || !strncasecmp(url, "https://", 8);
    if (h2_url || (http_url && (flags & MF_HTTP_FLAG_HTTP2)))
        return mf_http_client_request(method, url, headers, nheaders, body,
                                      body_len, opts, resp, err);
    return host_http1_request(method, url, headers, nheaders, body, body_len,
                              opts, resp, err);
}

static mf_status host_http_request(const char *method, const char *url,
                                   const char **headers, size_t nheaders,
                                   const void *body, size_t body_len,
                                   uint32_t timeout_ms, mf_http_response *resp,
                                   mf_error *err) {
    mf_http_options opts;
    memset(&opts, 0, sizeof(opts));
    opts.size = sizeof(opts);
    opts.version = 1;
    opts.flags = 0;
    opts.timeout_ms = timeout_ms;
    return host_http_request_ex(method, url, headers, nheaders, body,
                                body_len, &opts, resp, err);
}

/* ---------------- observability / trace / audit host APIs ---------------- */

static int trace_hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int trace_is_hex(const char *s, size_t n) {
    size_t i;
    for (i = 0; i < n; i++)
        if (trace_hexval(s[i]) < 0) return 0;
    return 1;
}

static int trace_nonzero_hex(const char *s, size_t n) {
    size_t i;
    for (i = 0; i < n; i++)
        if (s[i] != '0') return 1;
    return 0;
}

static int trace_parse_parent(const char *tp, char trace_id[33],
                              char parent_id[17], uint32_t *flags) {
    if (!tp || strlen(tp) != 55) return -1;
    if (tp[2] != '-' || tp[35] != '-' || tp[52] != '-') return -1;
    if (!trace_is_hex(tp, 2) || !trace_is_hex(tp + 3, 32) ||
        !trace_is_hex(tp + 36, 16) || !trace_is_hex(tp + 53, 2))
        return -1;
    if ((trace_hexval(tp[0]) << 4 | trace_hexval(tp[1])) == 0xff)
        return -1;
    if (!trace_nonzero_hex(tp + 3, 32) || !trace_nonzero_hex(tp + 36, 16))
        return -1;
    memcpy(trace_id, tp + 3, 32);
    trace_id[32] = 0;
    memcpy(parent_id, tp + 36, 16);
    parent_id[16] = 0;
    *flags = (uint32_t)((trace_hexval(tp[53]) << 4) | trace_hexval(tp[54]));
    return 0;
}

static void trace_gen_hex(char *out, size_t bytes) {
    unsigned char b[16];
    static const char hx[] = "0123456789abcdef";
    size_t i;
    if (bytes > sizeof(b)) bytes = sizeof(b);
    memset(b, 0, sizeof(b));
    if (host_rand_bytes(b, bytes) != 0) {
        uint64_t seed = (uint64_t)getpid() ^ (uint64_t)time(NULL) ^
                        (uint64_t)(uintptr_t)out;
        for (i = 0; i < bytes; i++) b[i] = (unsigned char)(seed >> ((i & 7) * 8));
    }
    {
        int nz = 0;
        for (i = 0; i < bytes; i++) if (b[i]) nz = 1;
        if (!nz) b[bytes - 1] = 1;
    }
    for (i = 0; i < bytes; i++) {
        out[i * 2] = hx[b[i] >> 4];
        out[i * 2 + 1] = hx[b[i] & 15];
    }
    out[bytes * 2] = 0;
}

static int trace_ensure(mf_request *req) {
    const char *tp, *ts;
    if (!req) return -1;
    if (req->trace_ready) return 0;
    req->trace_ready = 1;
    req->trace_sampled = 1;
    req->trace_parent_id[0] = 0;
    req->trace_tracestate[0] = 0;
    req->trace_id[0] = 0;
    req->trace_span_id[0] = 0;
    tp = req_header_get(req, "traceparent", NULL);
    ts = req_header_get(req, "tracestate", NULL);
    if (tp) {
        uint32_t flags = 0;
        if (trace_parse_parent(tp, req->trace_id, req->trace_parent_id,
                               &flags) == 0) {
            req->trace_sampled = (flags & 1u) != 0;
        } else {
            req->trace_parent_id[0] = 0;
        }
    }
    if (!req->trace_id[0]) {
        trace_gen_hex(req->trace_id, 16);
        req->trace_sampled = 1;
    }
    trace_gen_hex(req->trace_span_id, 8);
    if (ts && ts[0]) snprintf(req->trace_tracestate,
                              sizeof(req->trace_tracestate), "%s", ts);
    return 0;
}

static int host_trace_context(mf_request *req, mf_trace_context *out) {
    if (!req || !out || trace_ensure(req) != 0) return -1;
    memset(out, 0, sizeof(*out));
    out->size = sizeof(*out);
    out->version = 1;
    snprintf(out->trace_id, sizeof(out->trace_id), "%s", req->trace_id);
    snprintf(out->span_id, sizeof(out->span_id), "%s", req->trace_span_id);
    snprintf(out->parent_span_id, sizeof(out->parent_span_id), "%s",
             req->trace_parent_id);
    snprintf(out->tracestate, sizeof(out->tracestate), "%s",
             req->trace_tracestate);
    out->flags = req->trace_sampled ? 1u : 0u;
    out->valid = 1;
    return 0;
}

static int host_trace_format(const mf_trace_context *ctx, char *out,
                             size_t cap) {
    int n;
    if (!ctx || !out || !cap || !ctx->valid) return -1;
    if (strlen(ctx->trace_id) != 32 || strlen(ctx->span_id) != 16 ||
        !trace_is_hex(ctx->trace_id, 32) || !trace_is_hex(ctx->span_id, 16))
        return -1;
    n = snprintf(out, cap, "00-%s-%s-%02x", ctx->trace_id, ctx->span_id,
                 (unsigned)(ctx->flags & 1u));
    if (n < 0 || (size_t)n >= cap) return -1;
    return 0;
}

static int host_trace_inject_upstream(mf_request *req,
                                      const mf_trace_context *ctx) {
    mf_trace_context local;
    char tp[80];
    const mf_trace_context *c = ctx;
    if (!req) return -1;
    if (!c) {
        if (host_trace_context(req, &local) != 0) return -1;
        c = &local;
    }
    if (host_trace_format(c, tp, sizeof(tp)) != 0) return -1;
    if (req_header_set_upstream(req, "traceparent", tp) != 0) return -1;
    if (c->tracestate[0] &&
        req_header_set_upstream(req, "tracestate", c->tracestate) != 0)
        return -1;
    return 0;
}

static int host_trace_span_start(mf_request *req, const char *name,
                                 mf_trace_span *out) {
    mf_trace_span *sp;
    if (!req || !name || !out || trace_ensure(req) != 0) return -1;
    if (req->trace_nspans >= sizeof(req->trace_spans) / sizeof(req->trace_spans[0]))
        return -1;
    sp = &req->trace_spans[req->trace_nspans];
    memset(sp, 0, sizeof(*sp));
    sp->size = sizeof(*sp);
    sp->version = 1;
    snprintf(sp->name, sizeof(sp->name), "%s", name);
    snprintf(sp->trace_id, sizeof(sp->trace_id), "%s", req->trace_id);
    trace_gen_hex(sp->span_id, 8);
    snprintf(sp->parent_span_id, sizeof(sp->parent_span_id), "%s",
             req->trace_span_id);
    sp->start_ms = host_mono_ms();
    sp->status = 0;
    sp->valid = 1;
    req->trace_nspans++;
    *out = *sp;
    return 0;
}

static int host_trace_span_end(mf_request *req, mf_trace_span *span,
                               int status) {
    unsigned i;
    uint64_t now;
    if (!req || !span || !span->span_id[0]) return -1;
    now = host_mono_ms();
    for (i = 0; i < req->trace_nspans; i++) {
        if (!strcmp(req->trace_spans[i].span_id, span->span_id)) {
            req->trace_spans[i].end_ms = now;
            req->trace_spans[i].status = status;
            *span = req->trace_spans[i];
            return 0;
        }
    }
    return -1;
}

static int host_trace_span_count(mf_request *req) {
    return req ? (int)req->trace_nspans : 0;
}

static int host_trace_span_get(mf_request *req, unsigned idx,
                               mf_trace_span *out) {
    if (!req || !out || idx >= req->trace_nspans) return -1;
    *out = req->trace_spans[idx];
    return 0;
}

static const char *audit_module_name(mf_module *m) {
    if (g_current_mod && (!m || g_current_mod->ctx == m))
        return g_current_mod->name;
    if (g_active) {
        unsigned i;
        for (i = 0; i < g_active->nmods; i++)
            if (g_active->mods[i].ctx == m)
                return g_active->mods[i].name;
    }
    if (g_current_mod) return g_current_mod->name;
    return "module";
}

static void audit_json_escape(Buffer *b, const char *s) {
    const unsigned char *p = (const unsigned char *)(s ? s : "");
    size_t i, n = strlen((const char *)p);
    for (i = 0; i < n; i++) {
        unsigned char c = p[i];
        if (c == '"' || c == '\\') {
            char esc[2] = { '\\', (char)c };
            buffer_append(b, esc, 2);
        } else if (c == '\n') {
            buffer_puts(b, "\\n");
        } else if (c == '\r') {
            buffer_puts(b, "\\r");
        } else if (c == '\t') {
            buffer_puts(b, "\\t");
        } else if (c < 0x20) {
            char ub[8];
            snprintf(ub, sizeof(ub), "\\u%04x", c);
            buffer_puts(b, ub);
        } else {
            buffer_append(b, (const char *)&c, 1);
        }
    }
}

static int host_audit_event(mf_module *m, mf_request *req, const char *event,
                            const char *detail) {
    Buffer line = {0};
    time_t now = time(NULL);
    struct tm tm;
    char ts[32] = "";
    int fd, rc = -1;
    const char *modname = audit_module_name(m);
    if (!event || !event[0]) return -1;
    if (!cfg.audit_log[0]) return 0;
    if (gmtime_r(&now, &tm))
        strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tm);
    buffer_printf(&line, "{\"ts\":\"%s\",\"module\":\"", ts);
    audit_json_escape(&line, modname);
    buffer_puts(&line, "\",\"event\":\"");
    audit_json_escape(&line, event);
    buffer_puts(&line, "\",\"detail\":\"");
    audit_json_escape(&line, detail ? detail : "");
    buffer_puts(&line, "\"");
    if (req) {
        buffer_puts(&line, ",\"client_ip\":\"");
        audit_json_escape(&line, req->client_ip ? req->client_ip : "");
        buffer_puts(&line, "\",\"method\":\"");
        audit_json_escape(&line, req->method ? req->method : "");
        buffer_puts(&line, "\",\"path\":\"");
        audit_json_escape(&line, req->path ? req->path : "");
        buffer_puts(&line, "\"");
    }
    buffer_puts(&line, "}\n");
    fd = open(cfg.audit_log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t off = 0, len = line.len;
        while (off < len) {
            ssize_t n = write(fd, line.data + off, len - off);
            if (n > 0) { off += (size_t)n; continue; }
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        rc = off == len ? 0 : -1;
        close(fd);
    }
    buffer_free(&line);
    return rc;
}

static void *host_shm_alloc(size_t size) { return mf_shm_alloc(size); }
static int host_shm_free(void *ptr) { return mf_shm_free(ptr); }
static long host_shm_offset(const void *ptr) { return mf_shm_offset(ptr); }
static void *host_shm_ptr(long off) { return mf_shm_ptr(off); }
static size_t host_shm_size(void) { return mf_shm_size(); }
static size_t host_shm_used(void) { return mf_shm_used(); }
static int host_shm_lock(volatile uint32_t *lock) { return mf_shm_lock(lock); }
static void host_shm_unlock(volatile uint32_t *lock) { mf_shm_unlock(lock); }

static int host_metric_register(const char *name, int type, const char *labels,
                                const char *help) {
    return mf_metric_register(name, type, labels, help);
}
static int host_metric_add(int id, double delta) { return mf_metric_add(id, delta); }
static int host_metric_set(int id, double value) { return mf_metric_set(id, value); }
static int host_metric_observe(int id, double value) { return mf_metric_observe(id, value); }
static int host_metric_get(int id, double *value) { return mf_metric_get(id, value); }

/* ---------------- crypto provider dispatch ---------------- */

static int crypto_sign_with_set(MfModSet *set, const char *provider,
                                const char *key_uri, const char *alg,
                                const unsigned char *data, size_t data_len,
                                unsigned char *sig, size_t *sig_len,
                                size_t sig_cap, char *err, size_t errlen) {
    unsigned i, j;
    if (!set || !key_uri || !alg) {
        if (err) snprintf(err, errlen, "no crypto provider loaded");
        return -1;
    }
    for (i = 0; i < set->nmods; i++) {
        Module *m = &set->mods[i];
        if (!m->has_block) continue;
        for (j = 0; j < m->ncryptos; j++) {
            if (provider && provider[0] &&
                strcmp(m->cryptos[j].name, provider) != 0) continue;
            if (m->cryptos[j].sign) {
                mf_error e = {0};
                mf_status st = m->cryptos[j].sign(m->ctx, key_uri, alg, data,
                                                  data_len, sig, sig_len,
                                                  sig_cap, &e);
                if (st == MF_STATUS_OK) return 0;
                if (err) snprintf(err, errlen, "%s", e.message[0] ? e.message : "crypto sign failed");
                return -1;
            }
        }
    }
    if (err) snprintf(err, errlen, "crypto provider not found");
    return -1;
}

int mf_modules_crypto_sign(const char *provider, const char *key_uri,
                           const char *alg, const unsigned char *data,
                           size_t data_len, unsigned char *sig,
                           size_t *sig_len, size_t sig_cap, char *err,
                           size_t errlen) {
    MfModSet *set = modset_acquire();
    int rc = crypto_sign_with_set(set, provider, key_uri, alg, data,
                                  data_len, sig, sig_len, sig_cap,
                                  err, errlen);
    modset_release(set);
    return rc;
}

static int crypto_verify_with_set(MfModSet *set, const char *provider,
                                  const char *key_uri, const char *alg,
                                  const unsigned char *data, size_t data_len,
                                  const unsigned char *sig, size_t sig_len,
                                  char *err, size_t errlen) {
    unsigned i, j;
    if (!set || !key_uri || !alg) {
        if (err) snprintf(err, errlen, "no crypto provider loaded");
        return -1;
    }
    for (i = 0; i < set->nmods; i++) {
        Module *m = &set->mods[i];
        if (!m->has_block) continue;
        for (j = 0; j < m->ncryptos; j++) {
            if (provider && provider[0] &&
                strcmp(m->cryptos[j].name, provider) != 0) continue;
            if (m->cryptos[j].verify) {
                mf_error e = {0};
                mf_status st = m->cryptos[j].verify(m->ctx, key_uri, alg, data,
                                                    data_len, sig, sig_len, &e);
                if (st == MF_STATUS_OK) return 0;
                if (err) snprintf(err, errlen, "%s", e.message[0] ? e.message : "crypto verify failed");
                return -1;
            }
        }
    }
    if (err) snprintf(err, errlen, "crypto provider not found");
    return -1;
}

int mf_modules_crypto_verify(const char *provider, const char *key_uri,
                             const char *alg, const unsigned char *data,
                             size_t data_len, const unsigned char *sig,
                             size_t sig_len, char *err, size_t errlen) {
    MfModSet *set = modset_acquire();
    int rc = crypto_verify_with_set(set, provider, key_uri, alg, data,
                                    data_len, sig, sig_len, err, errlen);
    modset_release(set);
    return rc;
}

static int crypto_public_key_with_set(MfModSet *set, const char *provider,
                                      const char *key_uri, unsigned char *der,
                                      size_t *der_len, size_t der_cap,
                                      char *err, size_t errlen) {
    unsigned i, j;
    if (!set || !key_uri || !der_len) {
        if (err) snprintf(err, errlen, "no crypto provider loaded");
        return -1;
    }
    for (i = 0; i < set->nmods; i++) {
        Module *m = &set->mods[i];
        if (!m->has_block) continue;
        for (j = 0; j < m->ncryptos; j++) {
            if (provider && provider[0] &&
                strcmp(m->cryptos[j].name, provider) != 0) continue;
            if (m->cryptos[j].public_key) {
                mf_error e = {0};
                mf_status st = m->cryptos[j].public_key(m->ctx, key_uri, der,
                                                        der_len, der_cap, &e);
                if (st == MF_STATUS_OK) return 0;
                if (err) snprintf(err, errlen, "%s", e.message[0] ? e.message : "crypto public_key failed");
                return -1;
            }
        }
    }
    if (err) snprintf(err, errlen, "crypto provider or public_key operation not found");
    return -1;
}

int mf_modules_crypto_public_key(const char *provider, const char *key_uri,
                                 unsigned char *der, size_t *der_len,
                                 size_t der_cap, char *err, size_t errlen) {
    MfModSet *set = modset_acquire();
    int rc = crypto_public_key_with_set(set, provider, key_uri, der, der_len,
                                        der_cap, err, errlen);
    modset_release(set);
    return rc;
}

static int crypto_generate_key_with_set(MfModSet *set, const char *provider,
                                        const char *key_uri, const char *alg,
                                        char *err, size_t errlen) {
    unsigned i, j;
    if (!set || !key_uri || !alg) {
        if (err) snprintf(err, errlen, "no crypto provider loaded");
        return -1;
    }
    for (i = 0; i < set->nmods; i++) {
        Module *m = &set->mods[i];
        if (!m->has_block) continue;
        for (j = 0; j < m->ncryptos; j++) {
            if (provider && provider[0] &&
                strcmp(m->cryptos[j].name, provider) != 0) continue;
            if (m->cryptos[j].generate_key) {
                mf_error e = {0};
                mf_status st = m->cryptos[j].generate_key(m->ctx, key_uri, alg, &e);
                if (st == MF_STATUS_OK) return 0;
                if (err) snprintf(err, errlen, "%s", e.message[0] ? e.message : "crypto generate_key failed");
                return -1;
            }
        }
    }
    if (err) snprintf(err, errlen, "crypto provider or generate_key operation not found");
    return -1;
}

int mf_modules_crypto_generate_key(const char *provider, const char *key_uri,
                                   const char *alg, char *err, size_t errlen) {
    MfModSet *set = modset_acquire();
    int rc = crypto_generate_key_with_set(set, provider, key_uri, alg, err, errlen);
    modset_release(set);
    return rc;
}

static mf_status host_crypto_sign(const char *provider, const char *key_uri,
                                  const char *alg, const unsigned char *data,
                                  size_t data_len, unsigned char *sig,
                                  size_t *sig_len, size_t sig_cap,
                                  mf_error *err) {
    char eb[256] = "";
    if (mf_modules_crypto_sign(provider, key_uri, alg, data, data_len, sig,
                               sig_len, sig_cap, eb, sizeof(eb)))
        return MF_STATUS_ERR;
    if (err) { err->code = -1; err->message[0] = 0; }
    return MF_STATUS_OK;
}

static mf_status host_crypto_verify(const char *provider, const char *key_uri,
                                    const char *alg, const unsigned char *data,
                                    size_t data_len, const unsigned char *sig,
                                    size_t sig_len, mf_error *err) {
    char eb[256] = "";
    if (mf_modules_crypto_verify(provider, key_uri, alg, data, data_len, sig,
                                 sig_len, eb, sizeof(eb)))
        return MF_STATUS_ERR;
    if (err) { err->code = -1; err->message[0] = 0; }
    return MF_STATUS_OK;
}

static mf_status host_crypto_public_key(const char *provider,
                                        const char *key_uri,
                                        unsigned char *der, size_t *der_len,
                                        size_t der_cap, mf_error *err) {
    char eb[256] = "";
    if (mf_modules_crypto_public_key(provider, key_uri, der, der_len, der_cap,
                                     eb, sizeof(eb))) {
        if (err) { err->code = -1;
            snprintf(err->message, sizeof(err->message), "%s",
                     eb[0] ? eb : "crypto public_key failed"); }
        return MF_STATUS_ERR;
    }
    if (err) { err->code = -1; err->message[0] = 0; }
    return MF_STATUS_OK;
}

static mf_status host_crypto_generate_key(const char *provider,
                                          const char *key_uri,
                                          const char *alg, mf_error *err) {
    char eb[256] = "";
    if (mf_modules_crypto_generate_key(provider, key_uri, alg, eb, sizeof(eb))) {
        if (err) { err->code = -1;
            snprintf(err->message, sizeof(err->message), "%s",
                     eb[0] ? eb : "crypto generate_key failed"); }
        return MF_STATUS_ERR;
    }
    if (err) { err->code = -1; err->message[0] = 0; }
    return MF_STATUS_OK;
}

/* ---------------- host API table ---------------- */

typedef struct {
    MfModSet *set;
    Module *consumer;
    void (*get_done)(void *ud, int found, const unsigned char *value,
                     size_t value_len);
    void (*set_done)(void *ud, int ok);
    void *ud;
} SessionOp;

static const Module *session_store_find_in_set(const MfModSet *set,
                                               const char *name,
                                               const mf_session_store_ops **ops_out) {
    unsigned i, j;
    if (!set || !name || !*name) return NULL;
    for (i = 0; i < set->nmods; i++) {
        const Module *m = &set->mods[i];
        if (!m->has_block) continue;
        for (j = 0; j < m->nsession_stores; j++) {
            if (!strcmp(m->session_stores[j].name, name)) {
                if (ops_out) *ops_out = &m->session_stores[j];
                return m;
            }
        }
    }
    return NULL;
}

static void session_get_trampoline(void *ud, int found,
                                   const unsigned char *value,
                                   size_t value_len) {
    SessionOp *op = (SessionOp *)ud;
    Module *prev = g_current_mod;
    g_current_mod = op->consumer;
    if (op->get_done) op->get_done(op->ud, found, value, value_len);
    g_current_mod = prev;
    modset_release(op->set);
    free(op);
}

static void session_set_trampoline(void *ud, int ok) {
    SessionOp *op = (SessionOp *)ud;
    Module *prev = g_current_mod;
    g_current_mod = op->consumer;
    if (op->set_done) op->set_done(op->ud, ok);
    g_current_mod = prev;
    modset_release(op->set);
    free(op);
}

static Module *consumer_module_of(MfModSet *set, mf_module *m) {
    unsigned i;
    if (g_current_mod) return g_current_mod;
    if (!set || !m) return NULL;
    for (i = 0; i < set->nmods; i++)
        if (set->mods[i].ctx == m) return &set->mods[i];
    return NULL;
}

static int host_session_get(mf_module *m, const char *key, size_t key_len,
                            void (*done)(void *ud, int found,
                                         const unsigned char *value,
                                         size_t value_len), void *ud) {
    const mf_session_store_ops *ops = NULL;
    MfModSet *set;
    Module *mod;
    Module *prev;
    SessionOp *op;
    int rc;
    if (!key || !key_len || !done) return -1;
    set = modset_acquire();
    if (!set) return -1;
    mod = (Module *)session_store_find_in_set(set, cfg.session_store, &ops);
    if (!mod || !ops || !ops->get) {
        modset_release(set);
        return -1;
    }
    op = calloc(1, sizeof(*op));
    if (!op) {
        modset_release(set);
        return -1;
    }
    op->set = set;
    op->consumer = consumer_module_of(set, m);
    op->get_done = done;
    op->ud = ud;
    prev = g_current_mod;
    g_current_mod = mod;
    rc = ops->get(mod->ctx, key, key_len, session_get_trampoline, op);
    g_current_mod = prev;
    if (rc != 0) {
        modset_release(set);
        free(op);
        return -1;
    }
    return 0;
}

static int host_session_set(mf_module *m, const char *key, size_t key_len,
                            const unsigned char *value, size_t value_len,
                            uint32_t ttl_sec,
                            void (*done)(void *ud, int ok), void *ud) {
    const mf_session_store_ops *ops = NULL;
    MfModSet *set;
    Module *mod;
    Module *prev;
    SessionOp *op;
    int rc;
    if (!key || !key_len || (!value && value_len) || !done) return -1;
    set = modset_acquire();
    if (!set) return -1;
    mod = (Module *)session_store_find_in_set(set, cfg.session_store, &ops);
    if (!mod || !ops || !ops->set) {
        modset_release(set);
        return -1;
    }
    op = calloc(1, sizeof(*op));
    if (!op) {
        modset_release(set);
        return -1;
    }
    op->set = set;
    op->consumer = consumer_module_of(set, m);
    op->set_done = done;
    op->ud = ud;
    prev = g_current_mod;
    g_current_mod = mod;
    rc = ops->set(mod->ctx, key, key_len, value, value_len, ttl_sec,
                  session_set_trampoline, op);
    g_current_mod = prev;
    if (rc != 0) {
        modset_release(set);
        free(op);
        return -1;
    }
    return 0;
}

static int host_session_delete(mf_module *m, const char *key, size_t key_len,
                               void (*done)(void *ud, int ok), void *ud) {
    const mf_session_store_ops *ops = NULL;
    MfModSet *set;
    Module *mod;
    Module *prev;
    SessionOp *op;
    int rc;
    if (!key || !key_len || !done) return -1;
    set = modset_acquire();
    if (!set) return -1;
    mod = (Module *)session_store_find_in_set(set, cfg.session_store, &ops);
    if (!mod || !ops || !ops->del) {
        modset_release(set);
        return -1;
    }
    op = calloc(1, sizeof(*op));
    if (!op) {
        modset_release(set);
        return -1;
    }
    op->set = set;
    op->consumer = consumer_module_of(set, m);
    op->set_done = done;
    op->ud = ud;
    prev = g_current_mod;
    g_current_mod = mod;
    rc = ops->del(mod->ctx, key, key_len, session_set_trampoline, op);
    g_current_mod = prev;
    if (rc != 0) {
        modset_release(set);
        free(op);
        return -1;
    }
    return 0;
}

static const Module *secret_provider_find_in_set(const MfModSet *set,
                                                 const char *name,
                                                 const mf_secret_provider_ops **ops_out) {
    unsigned i, j;
    if (!set || !name || !*name) return NULL;
    for (i = 0; i < set->nmods; i++) {
        const Module *m = &set->mods[i];
        if (!m->has_block) continue;
        for (j = 0; j < m->nsecret_providers; j++) {
            if (!strcmp(m->secret_providers[j].name, name)) {
                if (ops_out) *ops_out = &m->secret_providers[j];
                return m;
            }
        }
    }
    return NULL;
}

static int secret_read_file(const char *path, char *out, size_t cap,
                            size_t *out_len) {
    int fd;
    ssize_t n;
    size_t len = 0;
    char extra;
    if (!path || !path[0] || !out || cap < 2) return -1;
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    while (len + 1 < cap) {
        n = read(fd, out + len, cap - 1 - len);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            close(fd);
            memset(out, 0, cap);
            return -1;
        }
        if (n == 0) break;
        len += (size_t)n;
    }
    if (len + 1 >= cap) {
        n = read(fd, &extra, 1);
        if (n > 0) {
            close(fd);
            memset(out, 0, cap);
            return -1;
        }
    }
    close(fd);
    while (len && (out[len - 1] == '\n' || out[len - 1] == '\r')) len--;
    out[len] = 0;
    if (out_len) *out_len = len;
    return 0;
}

static mf_status host_secret_resolve(mf_module *m, const char *ref, char *out,
                                     size_t cap, size_t *out_len) {
    const char *colon;
    size_t slen;
    (void)m;
    if (out_len) *out_len = 0;
    if (!ref || !out || cap < 2) return MF_STATUS_ERR;
    out[0] = 0;
    colon = strchr(ref, ':');
    if (!colon || colon == ref) return MF_STATUS_ERR;
    slen = (size_t)(colon - ref);
    if (slen == 4 && !memcmp(ref, "file", 4)) {
        if (secret_read_file(colon + 1, out, cap, out_len) == 0)
            return MF_STATUS_OK;
        memset(out, 0, cap);
        return MF_STATUS_ERR;
    }
    if (slen == 3 && !memcmp(ref, "env", 3)) {
        const char *v;
        size_t vl;
        if (!colon[1]) return MF_STATUS_ERR;
        v = getenv(colon + 1);
        if (!v) return MF_STATUS_ERR;
        vl = strlen(v);
        if (vl >= cap) {
            memset(out, 0, cap);
            return MF_STATUS_ERR;
        }
        memcpy(out, v, vl + 1);
        if (out_len) *out_len = vl;
        return MF_STATUS_OK;
    }
    {
        MfModSet *set;
        Module *mod;
        const mf_secret_provider_ops *ops = NULL;
        Module *prev;
        mf_error err;
        mf_status st;
        char scheme[64];
        if (slen >= sizeof(scheme)) return MF_STATUS_ERR;
        memcpy(scheme, ref, slen);
        scheme[slen] = 0;
        set = modset_acquire();
        if (!set) return MF_STATUS_ERR;
        mod = (Module *)secret_provider_find_in_set(set, scheme, &ops);
        if (!mod || !ops || !ops->resolve) {
            modset_release(set);
            return MF_STATUS_ERR;
        }
        memset(&err, 0, sizeof(err));
        prev = g_current_mod;
        g_current_mod = mod;
        st = ops->resolve(mod->ctx, colon + 1, out, cap, out_len, &err);
        g_current_mod = prev;
        modset_release(set);
        if (st != MF_STATUS_OK) {
            if (err.message[0]) mf_log(MF_LOG_WARN, "secret provider failed");
            memset(out, 0, cap);
            if (out_len) *out_len = 0;
            return MF_STATUS_ERR;
        }
        {
            size_t len = out_len ? *out_len : strlen(out);
            if (len >= cap) {
                memset(out, 0, cap);
                if (out_len) *out_len = 0;
                return MF_STATUS_ERR;
            }
            out[len] = 0;
            if (out_len) *out_len = len;
        }
        return MF_STATUS_OK;
    }
}

static const mf_host_api g_host_api = {
    .size = sizeof(mf_host_api),
    .abi_major = MF_ABI_MAJOR,
    .abi_minor = MF_ABI_MINOR,
    .alloc = malloc,
    .realloc = realloc,
    .free = free,
    .strdup = dup_str,
    .wipe = host_wipe,
    .log = host_log,
    .register_filter = host_register_filter,
    .register_codec = host_register_codec,
    .register_crypto = host_register_crypto,
    .register_wt = host_register_wt,
    .req_method = req_method,
    .req_target = req_target,
    .req_path = req_path,
    .req_query = req_query,
    .req_host = req_host,
    .req_client_ip = req_client_ip,
    .req_local_addr = req_local_addr,
    .req_protocol = req_protocol,
    .req_sni = req_sni,
    .req_is_tls = req_is_tls,
    .req_body = req_body,
    .req_header_get = req_header_get,
    .req_header_count = req_header_count,
    .req_header_at = req_header_at,
    .req_header_set = req_header_set,
    .req_header_add = req_header_add,
    .req_header_remove = req_header_remove,
    .req_header_set_upstream = req_header_set_upstream,
    .req_set_path = req_set_path,
    .req_respond = req_respond,
    .req_response_header = req_response_header,
    .req_state = req_state,
    .req_cleanup = req_cleanup,
    .resp_status = resp_status,
    .resp_set_status = resp_set_status,
    .resp_header_get = resp_header_get,
    .resp_header_set = resp_header_set,
    .resp_header_add = resp_header_add,
    .resp_header_remove = resp_header_remove,
    .resp_body = resp_body,
    .resp_body_set = resp_body_set,
    .mono_ms = host_mono_ms,
    .sha256 = host_sha256,
    .hmac_sha256 = host_hmac_sha256,
    .rand_bytes = host_rand_bytes,
    .b64url_encode = host_b64url_encode,
    .b64url_decode = host_b64url_decode,
    .http_request = host_http_request,
    .http_response_free = host_http_response_free,
    .crypto_sign = host_crypto_sign,
    .crypto_verify = host_crypto_verify,
    .wt_open_stream = host_wt_open,
    .wt_send_stream = host_wt_send,
    .wt_send_datagram = host_wt_dgram,
    .async_submit = host_async_submit,
    .req_resume = host_req_resume,
    .req_is_alive = host_req_is_alive,
    .kv_get = host_kv_get,
    .kv_set = host_kv_set,
    .kv_delete = host_kv_delete,
    .kv_incr = host_kv_incr,
    .http_request_ex = host_http_request_ex,
    .shm_alloc = host_shm_alloc,
    .shm_free = host_shm_free,
    .shm_offset = host_shm_offset,
    .shm_ptr = host_shm_ptr,
    .shm_size = host_shm_size,
    .shm_used = host_shm_used,
    .shm_lock = host_shm_lock,
    .shm_unlock = host_shm_unlock,
    .metric_register = host_metric_register,
    .metric_add = host_metric_add,
    .metric_set = host_metric_set,
    .metric_observe = host_metric_observe,
    .metric_get = host_metric_get,
    .trace_context = host_trace_context,
    .trace_format = host_trace_format,
    .trace_inject_upstream = host_trace_inject_upstream,
    .trace_span_start = host_trace_span_start,
    .trace_span_end = host_trace_span_end,
    .trace_span_count = host_trace_span_count,
    .trace_span_get = host_trace_span_get,
    .audit_event = host_audit_event,
    .register_lb_policy = host_register_lb_policy,
    .register_cache_store = host_register_cache_store,
    .register_cache_policy = host_register_cache_policy,
    .register_session_store = host_register_session_store,
    .session_get = host_session_get,
    .session_set = host_session_set,
    .session_delete = host_session_delete,
    .register_upstream_protocol = host_register_upstream_protocol,
    .register_secret_provider = host_register_secret_provider,
    .secret_resolve = host_secret_resolve,
    .kv_incr_ttl = host_kv_incr_ttl,
    .crypto_public_key = host_crypto_public_key,
    .crypto_generate_key = host_crypto_generate_key
};

/* ---------------- module loading ---------------- */

static int file_exists_regular(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-truncation"
#endif
static int resolve_module_path(const Config *cfg, const char *name,
                               char *out, size_t cap) {
    static const char *env = NULL;
    char variants[2][128];
    unsigned nv = 0, d, v;
    char norm[128], dash[128];
    size_t i;
    if (strchr(name, '/')) {
        if (!file_exists_regular(name)) return -1;
        snprintf(out, cap, "%s", name);
        return 0;
    }
    if (strlen(name) >= sizeof(norm)) return -1;
    for (i = 0; name[i]; i++) {
        norm[i] = name[i] == '-' ? '_' : name[i];
        dash[i] = name[i] == '_' ? '-' : name[i];
    }
    norm[strlen(name)] = 0;
    dash[strlen(name)] = 0;
    snprintf(variants[nv++], sizeof(variants[0]), "%s", name);
    if (strcmp(norm, name)) snprintf(variants[nv++], sizeof(variants[0]), "%s", norm);
    if (nv < 2 && strcmp(dash, name)) snprintf(variants[nv++], sizeof(variants[0]), "%s", dash);
    env = getenv("MF_MODULE_DIR");
    {
        char dirs[MF_MAX_MODULE_DIRS + 8][MF_PATH_LEN];
        unsigned nd = 0;
        for (d = 0; d < cfg->module_dir_count && nd < MF_MAX_MODULE_DIRS; d++)
            snprintf(dirs[nd++], sizeof(dirs[0]), "%s", cfg->module_dirs[d]);
        if (env && env[0]) {
            const char *p = env;
            while (*p && nd < MF_MAX_MODULE_DIRS + 8) {
                const char *c = strchr(p, ':');
                size_t l = c ? (size_t)(c - p) : strlen(p);
                if (l && l < sizeof(dirs[0])) {
                    memcpy(dirs[nd], p, l);
                    dirs[nd][l] = 0;
                    nd++;
                }
                if (!c) break;
                p = c + 1;
            }
        }
        if (nd < MF_MAX_MODULE_DIRS + 8) snprintf(dirs[nd++], sizeof(dirs[0]), "build/modules");
        if (nd < MF_MAX_MODULE_DIRS + 8) snprintf(dirs[nd++], sizeof(dirs[0]), "modules");
        if (nd < MF_MAX_MODULE_DIRS + 8) snprintf(dirs[nd++], sizeof(dirs[0]), "/usr/lib/arremon/modules");
        for (d = 0; d < nd; d++) {
            for (v = 0; v < nv; v++) {
                char p[MF_PATH_LEN * 2];
                snprintf(p, sizeof(p), "%s/libarremon_mod_%s.so", dirs[d], variants[v]);
                if (file_exists_regular(p)) { snprintf(out, cap, "%s", p); return 0; }
                snprintf(p, sizeof(p), "%s/%s.so", dirs[d], variants[v]);
                if (file_exists_regular(p)) { snprintf(out, cap, "%s", p); return 0; }
                snprintf(p, sizeof(p), "%s/lib%s.so", dirs[d], variants[v]);
                if (file_exists_regular(p)) { snprintf(out, cap, "%s", p); return 0; }
                snprintf(p, sizeof(p), "%s/%s/%s.so", dirs[d], variants[v], variants[v]);
                if (file_exists_regular(p)) { snprintf(out, cap, "%s", p); return 0; }
            }
        }
    }
    return -1;
}

#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

static int sha256_file_hex(const char *path, char hex[65]) {
    unsigned char buf[65536], dig[32];
    Sha256 ctx;
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    sha256_init(&ctx);
    for (;;) {
        size_t n = fread(buf, 1, sizeof(buf), f);
        if (n) sha256_update(&ctx, buf, n);
        if (n < sizeof(buf)) break;
    }
    if (ferror(f)) { fclose(f); return -1; }
    fclose(f);
    sha256_final(&ctx, dig);
    sha256_hex(dig, 32, hex);
    return 0;
}

/* ---------------- manifest signature verification ---------------- */

static int b64std_decode(const char *s, size_t n, unsigned char *out, size_t cap,
                         size_t *out_len) {
    static const signed char tbl[256] = {
        ['A']=0,['B']=1,['C']=2,['D']=3,['E']=4,['F']=5,['G']=6,['H']=7,
        ['I']=8,['J']=9,['K']=10,['L']=11,['M']=12,['N']=13,['O']=14,['P']=15,
        ['Q']=16,['R']=17,['S']=18,['T']=19,['U']=20,['V']=21,['W']=22,['X']=23,
        ['Y']=24,['Z']=25,['a']=26,['b']=27,['c']=28,['d']=29,['e']=30,['f']=31,
        ['g']=32,['h']=33,['i']=34,['j']=35,['k']=36,['l']=37,['m']=38,['n']=39,
        ['o']=40,['p']=41,['q']=42,['r']=43,['s']=44,['t']=45,['u']=46,['v']=47,
        ['w']=48,['x']=49,['y']=50,['z']=51,['0']=52,['1']=53,['2']=54,['3']=55,
        ['4']=56,['5']=57,['6']=58,['7']=59,['8']=60,['9']=61,['+']=62,['/']=63,
        ['-']=62,['_']=63
    };
    size_t i, o = 0;
    int val = 0, bits = 0, pad = 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') { pad++; continue; }
        if (pad) return -1;
        if (tbl[c] < 0) return -1;
        val = (val << 6) | tbl[c];
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= cap) return -1;
            out[o++] = (unsigned char)(val >> bits);
        }
    }
    if (out_len) *out_len = o;
    return 0;
}

static int trust_key_extract(const unsigned char *buf, size_t len,
                             unsigned char pub[32]) {
    char *text;
    size_t i, n;
    /* PEM SubjectPublicKeyInfo for Ed25519: 12-byte prefix + 32-byte key. */
    if (len > 40 && memmem(buf, len, "BEGIN PUBLIC KEY", 16)) {
        const char *b = memmem(buf, len, "-----BEGIN PUBLIC KEY-----", 26);
        const char *e = b ? memmem(b, (size_t)(buf + len - (const unsigned char *)b),
                                   "-----END PUBLIC KEY-----", 24) : NULL;
        unsigned char der[128];
        size_t dl = 0;
        if (!b || !e) return -1;
        b += 26;
        if (b64std_decode(b, (size_t)(e - b), der, sizeof(der), &dl)) return -1;
        if (dl == 44 && !memcmp(der, "\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00", 12)) {
            memcpy(pub, der + 12, 32);
            return 0;
        }
        return -1;
    }
    while (len && (buf[len - 1] == '\n' || buf[len - 1] == '\r' ||
                   buf[len - 1] == ' ' || buf[len - 1] == '\t'))
        len--;
    while (len && (*buf == '\n' || *buf == '\r' || *buf == ' ' || *buf == '\t')) {
        buf++;
        len--;
    }
    if (len == 32) { memcpy(pub, buf, 32); return 0; }
    if (len == 64) {
        for (i = 0; i < 64; i++) {
            int c = buf[i], v;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
            else return -1;
            if ((i & 1) == 0) pub[i / 2] = (unsigned char)(v << 4);
            else pub[i / 2] |= (unsigned char)v;
        }
        return 0;
    }
    /* Single-line base64 raw 32-byte key. */
    text = malloc(len + 1);
    if (!text) return -1;
    memcpy(text, buf, len);
    text[len] = 0;
    {
        size_t nl = 0;
        char *p = text;
        n = strlen(p);
        (void)n;
        if (b64std_decode(p, strlen(p), pub, 32, &nl) == 0 && nl == 32) {
            free(text);
            return 0;
        }
    }
    free(text);
    return -1;
}

static int strip_key_id(const char *fname, char *out, size_t cap) {
    size_t n;
    snprintf(out, cap, "%s", fname);
    n = strlen(out);
    if (n > 4 && !strcmp(out + n - 4, ".pub")) out[n - 4] = 0;
    else if (n > 4 && !strcmp(out + n - 4, ".key")) out[n - 4] = 0;
    return 0;
}

static int verify_with_trust_dir(const char *dir, const char *key_id,
                                 const unsigned char sig[64],
                                 const unsigned char *payload, size_t plen) {
    DIR *d;
    struct dirent *de;
    int ok = 0;
    if (!dir || !dir[0]) return 0;
    d = opendir(dir);
    if (!d) return 0;
    while (!ok && (de = readdir(d)) != NULL) {
        char path[MF_PATH_LEN * 2], kid[256];
        unsigned char raw[4096];
        unsigned char pub[32];
        FILE *f;
        size_t n;
        if (de->d_name[0] == '.') continue;
        if (key_id && key_id[0]) {
            strip_key_id(de->d_name, kid, sizeof(kid));
            if (strcmp(de->d_name, key_id) != 0 && strcmp(kid, key_id) != 0)
                continue;
        }
        snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        f = fopen(path, "rb");
        if (!f) continue;
        n = fread(raw, 1, sizeof(raw), f);
        fclose(f);
        if (trust_key_extract(raw, n, pub) != 0) continue;
        if (mf_ed25519_verify(sig, payload, plen, pub)) ok = 1;
    }
    closedir(d);
    return ok;
}

static int verify_manifest_signature(const Config *cfg, const char *key_id,
                                     const unsigned char sig[64],
                                     const unsigned char *payload, size_t plen,
                                     char *err, size_t errlen) {
    unsigned i;
    int tried = 0;
    if (cfg && cfg->module_trust_dir_count) {
        for (i = 0; i < cfg->module_trust_dir_count; i++) {
            tried = 1;
            if (verify_with_trust_dir(cfg->module_trust_dirs[i], key_id, sig,
                                      payload, plen))
                return 0;
        }
    }
    {
        const char *env = getenv("MF_MODULE_TRUST_DIR");
        if (env && env[0]) {
            const char *p = env;
            while (*p) {
                const char *c = strchr(p, ':');
                size_t l = c ? (size_t)(c - p) : strlen(p);
                if (l) {
                    char dir[MF_PATH_LEN];
                    if (l >= sizeof(dir)) l = sizeof(dir) - 1;
                    memcpy(dir, p, l);
                    dir[l] = 0;
                    tried = 1;
                    if (verify_with_trust_dir(dir, key_id, sig, payload, plen))
                        return 0;
                }
                if (!c) break;
                p = c + 1;
            }
        }
    }
    tried = 1;
    if (verify_with_trust_dir("/etc/arremon/trusted-keys.d", key_id, sig,
                              payload, plen))
        return 0;
    snprintf(err, errlen,
             "module manifest signature verification failed%s%s%s (trusted keys searched=%d)",
             key_id && key_id[0] ? " for key_id " : "",
             key_id && key_id[0] ? key_id : "",
             key_id && key_id[0] ? "" : "",
             tried ? 1 : 0);
    return -1;
}

/* Verify optional manifest (<path>.manifest) hash and Ed25519 signature.
 * Missing manifests are rejected unless allow_unsigned_modules is enabled;
 * signed manifests are always verified against the trust store (an invalid
 * signature is rejected regardless of allow_unsigned_modules). */
static int verify_module_manifest(const Config *cfg, const char *path,
                                  const char *name, const char *sha_hex,
                                  char *err, size_t errlen) {
    char mpath[1100];
    FILE *f;
    char line[1024];
    int have_sha = 0, have_name = 0, match_sha = 0;
    char sig_b64[1024] = "", key_id[1024] = "";
    int have_sig = 0;
    snprintf(mpath, sizeof(mpath), "%s.manifest", path);
    f = fopen(mpath, "r");
    if (!f) {
        if (!cfg->allow_unsigned_modules) {
            snprintf(err, errlen, "missing manifest %s for module '%s' "
                     "(set allow_unsigned_modules 1 or install a signed build)",
                     mpath, name);
            return -1;
        }
        return 0;
    }
    while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line);
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
        if (!strncmp(line, "sha256=", 7)) {
            have_sha = 1;
            match_sha = !strcasecmp(line + 7, sha_hex);
        } else if (!strncmp(line, "name=", 5)) {
            have_name = 1;
            if (strcmp(line + 5, name) != 0) {
                fclose(f);
                snprintf(err, errlen, "manifest name mismatch for module '%s'", name);
                return -1;
            }
        } else if (!strncmp(line, "sig=", 4)) {
            const char *v = line + 4;
            if (!strncmp(v, "ed25519:", 8)) v += 8;
            snprintf(sig_b64, sizeof(sig_b64), "%s", v);
            have_sig = 1;
        } else if (!strncmp(line, "key_id=", 7)) {
            snprintf(key_id, sizeof(key_id), "%s", line + 7);
        }
    }
    fclose(f);
    if (!(have_name && have_sha && match_sha)) {
        snprintf(err, errlen, "manifest %s is invalid (sha256 %s)", mpath,
                 have_sha ? (match_sha ? "ok" : "mismatch") : "missing");
        return -1;
    }
    if (have_sig) {
        unsigned char sig[64];
        size_t sl = 0;
        unsigned char payload[256];
        int plen;
        if (b64std_decode(sig_b64, strlen(sig_b64), sig, sizeof(sig), &sl) != 0 ||
            sl != 64) {
            snprintf(err, errlen, "manifest %s has malformed signature", mpath);
            return -1;
        }
        plen = snprintf((char *)payload, sizeof(payload),
                        "name=%s\nsha256=%s\n", name, sha_hex);
        if (plen <= 0 || (size_t)plen >= sizeof(payload))
            return -1;
        if (verify_manifest_signature(cfg, key_id, sig, payload,
                                      (size_t)plen, err, errlen) != 0)
            return -1;
        return 0;
    }
    if (cfg->require_signed_modules && !cfg->allow_unsigned_modules) {
        snprintf(err, errlen,
                 "manifest %s for module '%s' is unsigned "
                 "(set require_signed_modules 0 or install a signed build)",
                 mpath, name);
        return -1;
    }
    return 0;
}

static int copy_module_binary(const char *src, const char *sha_hex,
                              char *out, size_t cap) {
    char dir[512], dst[1024];
    int sfd, dfd;
    char buf[65536];
    ssize_t n;
    const char *base = getenv("ARREMON_MODULE_TMPDIR");
    if (!base || !*base) base = getenv("TMPDIR");
    if (!base || !*base) base = "/tmp";
    size_t blen = strlen(base);
    while (blen > 1 && base[blen - 1] == '/') blen--;
    int dlen = snprintf(dir, sizeof(dir), "%.*s/arremon-modules-%u",
                        (int)blen, base, (unsigned)getuid());
    if (dlen <= 0 || (size_t)dlen >= sizeof(dir)) return -1;
    if (mkdir(dir, 0700) != 0 && errno != EEXIST) return -1;
    int dstlen = snprintf(dst, sizeof(dst), "%s/%s.so", dir, sha_hex);
    if (dstlen <= 0 || (size_t)dstlen >= sizeof(dst)) return -1;
    if (file_exists_regular(dst)) { snprintf(out, cap, "%s", dst); return 0; }
    sfd = open(src, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return -1;
    dfd = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (dfd < 0) {
        close(sfd);
        if (errno == EEXIST) { snprintf(out, cap, "%s", dst); return 0; }
        return -1;
    }
    while ((n = read(sfd, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(dfd, buf + off, (size_t)(n - off));
            if (w <= 0) { close(sfd); close(dfd); unlink(dst); return -1; }
            off += w;
        }
    }
    close(sfd);
    close(dfd);
    if (n < 0) { unlink(dst); return -1; }
    snprintf(out, cap, "%s", dst);
    return 0;
}

static int load_one_module_file(const Config *cfg, const char *path,
                                const char *name, Module *mod,
                                char *err, size_t errlen) {
    char sha[65] = "", runtime_path[512] = "";
    void *dl;
    mf_module_entry_fn entry = NULL;
    const mf_module_desc *desc;
    mf_error merr = {0};
    mf_status st;

    if (sha256_file_hex(path, sha)) {
        snprintf(err, errlen, "module '%s': cannot read %s", name, path);
        return -1;
    }
    if (verify_module_manifest(cfg, path, name, sha, err, errlen))
        return -1;
    if (copy_module_binary(path, sha, runtime_path, sizeof(runtime_path)))
        snprintf(runtime_path, sizeof(runtime_path), "%s", path);
    dl = dlopen(runtime_path, RTLD_NOW | RTLD_LOCAL);
    if (!dl) {
        const char *de = dlerror();
        snprintf(err, errlen, "module '%s': dlopen failed: %s", name,
                 de ? de : "unknown");
        return -1;
    }
    *(void **)(&entry) = dlsym(dl, "mf_module_entry_v1");
    if (!entry) {
        snprintf(err, errlen, "module '%s': missing mf_module_entry_v1", name);
        dlclose(dl);
        return -1;
    }
    desc = entry(MF_ABI_MAJOR, MF_ABI_MINOR);
    if (!desc || desc->size < offsetof(mf_module_desc, init) ||
        desc->abi_major != MF_ABI_MAJOR || desc->abi_minor > MF_ABI_MINOR ||
        !desc->name || !desc->id || !desc->version || !desc->init) {
        snprintf(err, errlen, "module '%s': ABI/version mismatch", name);
        dlclose(dl);
        return -1;
    }
    if (strcmp(desc->name, name) != 0) {
        snprintf(err, errlen, "module '%s': descriptor name '%s' differs",
                 name, desc->name);
        dlclose(dl);
        return -1;
    }
    memset(mod, 0, sizeof(*mod));
    snprintf(mod->name, sizeof(mod->name), "%s", name);
    snprintf(mod->id, sizeof(mod->id), "%s", desc->id);
    snprintf(mod->version, sizeof(mod->version), "%s", desc->version);
    snprintf(mod->path, sizeof(mod->path), "%s", path);
    snprintf(mod->sha256, sizeof(mod->sha256), "%s", sha);
    mod->dl = dl;
    mod->desc = desc;
    g_loading_mod = mod;
    st = desc->init(&g_host_api, &mod->ctx, &merr);
    g_loading_mod = NULL;
    if (st != MF_STATUS_OK || !mod->ctx) {
        snprintf(err, errlen, "module '%s': init failed: %s", name,
                 merr.message[0] ? merr.message : "unknown error");
        dlclose(dl);
        mod->dl = NULL;
        return -1;
    }
    mod->initialized = 1;
    return 0;
}

static int overlay_module_sha_ok(const char *path, const char *expected,
                                 char *err, size_t errlen) {
    char actual[65];
    if (sha256_file_hex(path, actual)) {
        snprintf(err, errlen, "cannot read module file %s", path);
        return -1;
    }
    if (expected && expected[0] && strcasecmp(actual, expected) != 0) {
        snprintf(err, errlen,
                 "admin-loaded module file changed since load (%s)", path);
        return -1;
    }
    return 0;
}

static int load_one_module(const Config *cfg, const char *name, Module *mod,
                           char *err, size_t errlen) {
    char path[1024] = "", ov_path[MF_PATH_LEN], ov_sha[65];
    if (mf_ctl_admin_module_find(name, ov_path, sizeof(ov_path), ov_sha,
                                 sizeof(ov_sha))) {
        if (overlay_module_sha_ok(ov_path, ov_sha, err, errlen)) return -1;
        return load_one_module_file(cfg, ov_path, name, mod, err, errlen);
    }
    if (resolve_module_path(cfg, name, path, sizeof(path))) {
        snprintf(err, errlen, "module '%s': library not found in module_dir", name);
        return -1;
    }
    return load_one_module_file(cfg, path, name, mod, err, errlen);
}

static void destroy_module(Module *m) {
    size_t j;
    if (!m || !m->initialized) return;
    for (j = 0; j < m->nfilters; j++) {
        ModFilter *f = &m->filters[j];
        if (f->ops.free_site_cfg) {
            unsigned s;
            for (s = 0; s < MF_MAX_SITES; s++) {
                if (f->site_cfg[s]) {
                    f->ops.free_site_cfg(m->ctx, f->site_cfg[s]);
                    f->site_cfg[s] = NULL;
                }
            }
        }
    }
    if (m->desc && m->desc->shutdown) m->desc->shutdown(m->ctx);
    m->initialized = 0;
    if (m->dl) dlclose(m->dl);
    m->dl = NULL;
}

static void destroy_modset(MfModSet *set) {
    unsigned i;
    if (!set) return;
    for (i = 0; i < set->nmods; i++)
        destroy_module(&set->mods[i]);
    free(set);
}

static int collect_blocks(const Config *cfg, const char *name, int scope,
                          Buffer *out, int *found) {
    unsigned i;
    if (found) *found = 0;
    for (i = 0; i < cfg->mod_block_count; i++) {
        const MfModuleBlock *b = &cfg->mod_blocks[i];
        if (b->scope != scope || strcmp(b->name, name) != 0) continue;
        if (found) *found = 1;
        if (out) {
            if (buffer_append(out, b->text, b->len) ||
                buffer_puts(out, "\n"))
                return -1;
        }
    }
    return 0;
}

static int site_cfg_flags(const MfModSet *set, unsigned site) {
    unsigned i;
    unsigned caps = 0;
    size_t j;
    for (i = 0; i < set->nmods; i++) {
        const Module *m = &set->mods[i];
        for (j = 0; j < m->nfilters; j++) {
            const ModFilter *f = &m->filters[j];
            if (site >= MF_MAX_SITES || !f->active[site]) continue;
            if (f->ops.phases & (MF_FILTER_PHASE_REQUEST |
                                 MF_FILTER_PHASE_AUTHN |
                                 MF_FILTER_PHASE_AUTHZ |
                                 MF_FILTER_PHASE_UPSTREAM))
                caps |= MF_MODCAP_REQUEST;
            if (f->ops.phases & MF_FILTER_PHASE_RESPONSE) caps |= MF_MODCAP_RESPONSE;
            if (f->ops.phases & MF_FILTER_PHASE_LOG) caps |= MF_MODCAP_LOG;
            if (f->ops.phases & MF_FILTER_PHASE_STREAM) caps |= MF_MODCAP_STREAM;
            if (f->ops.phases & MF_FILTER_PHASE_REQUEST_BODY)
                caps |= MF_MODCAP_REQUEST_BODY;
            if (f->ops.flags & MF_FILTER_FLAG_BODY)
                caps |= MF_MODCAP_REQUEST_BODY_FULL;
        }
    }
    return (int)caps;
}

static int lb_policy_is_builtin(const char *name) {
    return !name || !name[0] || !strcmp(name, "round_robin") ||
           !strcmp(name, "rr") || !strcmp(name, "builtin");
}

static int cache_store_is_builtin(const char *name) {
    return !name || !name[0] || !strcmp(name, "memory") ||
           !strcmp(name, "mem") || !strcmp(name, "builtin");
}

static int cache_policy_is_builtin(const char *name) {
    return !name || !name[0] || !strcmp(name, "none") ||
           !strcmp(name, "builtin") || !strcmp(name, "default");
}

static const Module *lb_policy_find_in_set(const MfModSet *set,
                                           const char *name,
                                           const mf_lb_policy_ops **ops_out) {
    unsigned i, j;
    if (!set || !name || !*name) return NULL;
    for (i = 0; i < set->nmods; i++) {
        const Module *m = &set->mods[i];
        if (!m->has_block) continue;
        for (j = 0; j < m->nlb_policies; j++) {
            if (!strcmp(m->lb_policies[j].name, name)) {
                if (ops_out) *ops_out = &m->lb_policies[j];
                return m;
            }
        }
    }
    return NULL;
}

static const Module *cache_store_find_in_set(const MfModSet *set,
                                             const char *name,
                                             const mf_cache_store_ops **ops_out) {
    unsigned i, j;
    if (!set || !name || !*name) return NULL;
    for (i = 0; i < set->nmods; i++) {
        const Module *m = &set->mods[i];
        if (!m->has_block) continue;
        for (j = 0; j < m->ncache_stores; j++) {
            if (!strcmp(m->cache_stores[j].name, name)) {
                if (ops_out) *ops_out = &m->cache_stores[j];
                return m;
            }
        }
    }
    return NULL;
}

static const Module *cache_policy_find_in_set(const MfModSet *set,
                                              const char *name,
                                              const mf_cache_policy_ops **ops_out) {
    unsigned i, j;
    if (!set || !name || !*name) return NULL;
    for (i = 0; i < set->nmods; i++) {
        const Module *m = &set->mods[i];
        if (!m->has_block) continue;
        for (j = 0; j < m->ncache_policies; j++) {
            if (!strcmp(m->cache_policies[j].name, name)) {
                if (ops_out) *ops_out = &m->cache_policies[j];
                return m;
            }
        }
    }
    return NULL;
}

int mf_modules_lb_policy_available(const char *name) {
    if (lb_policy_is_builtin(name)) return 1;
    return lb_policy_find_in_set(g_active, name, NULL) != NULL;
}

int mf_modules_lb_select(const char *name, const mf_lb_request *req,
                         const mf_lb_candidate *cands, uint32_t count,
                         uint32_t *selected_index) {
    const mf_lb_policy_ops *ops = NULL;
    MfModSet *set;
    Module *m;
    Module *prev;
    uint32_t sel = 0;
    int rc;
    if (lb_policy_is_builtin(name)) return 0;
    if (!req || !cands || !count || !selected_index) return 0;
    set = modset_acquire();
    if (!set) return 0;
    m = (Module *)lb_policy_find_in_set(set, name, &ops);
    if (!m || !ops || !ops->select) {
        modset_release(set);
        return 0;
    }
    prev = g_current_mod;
    g_current_mod = m;
    rc = ops->select(m->ctx, req, cands, count, &sel);
    g_current_mod = prev;
    modset_release(set);
    if (rc != 0 || sel >= count) return -1;
    *selected_index = sel;
    return 1;
}

int mf_modules_cache_store_available(const char *name) {
    if (cache_store_is_builtin(name)) return 1;
    return cache_store_find_in_set(g_active, name, NULL) != NULL;
}

int mf_modules_cache_store_get(const char *name, uint32_t site_index,
                               const char *key, size_t key_len,
                               unsigned char **data, size_t *len) {
    const mf_cache_store_ops *ops = NULL;
    MfModSet *set;
    Module *m;
    Module *prev;
    int rc;
    if (!name || !key || !data || !len) return -1;
    *data = NULL;
    *len = 0;
    set = modset_acquire();
    if (!set) return -1;
    m = (Module *)cache_store_find_in_set(set, name, &ops);
    if (!m || !ops || !ops->get) {
        modset_release(set);
        return -1;
    }
    prev = g_current_mod;
    g_current_mod = m;
    rc = ops->get(m->ctx, site_index, key, key_len, data, len);
    g_current_mod = prev;
    modset_release(set);
    return rc;
}

int mf_modules_cache_store_put(const char *name, uint32_t site_index,
                               const char *key, size_t key_len,
                               const unsigned char *data, size_t len,
                               uint32_t ttl_sec) {
    const mf_cache_store_ops *ops = NULL;
    MfModSet *set;
    Module *m;
    Module *prev;
    int rc;
    if (!name || !key || !data) return -1;
    set = modset_acquire();
    if (!set) return -1;
    m = (Module *)cache_store_find_in_set(set, name, &ops);
    if (!m || !ops || !ops->put) {
        modset_release(set);
        return -1;
    }
    prev = g_current_mod;
    g_current_mod = m;
    rc = ops->put(m->ctx, site_index, key, key_len, data, len, ttl_sec);
    g_current_mod = prev;
    modset_release(set);
    return rc;
}

int mf_modules_cache_store_del(const char *name, uint32_t site_index,
                               const char *key, size_t key_len) {
    const mf_cache_store_ops *ops = NULL;
    MfModSet *set;
    Module *m;
    Module *prev;
    int rc = 0;
    if (!name || !key) return -1;
    set = modset_acquire();
    if (!set) return -1;
    m = (Module *)cache_store_find_in_set(set, name, &ops);
    if (!m || !ops) {
        modset_release(set);
        return -1;
    }
    if (ops->del) {
        prev = g_current_mod;
        g_current_mod = m;
        rc = ops->del(m->ctx, site_index, key, key_len);
        g_current_mod = prev;
    }
    modset_release(set);
    return rc;
}

void mf_modules_cache_store_purge(const char *name, uint32_t site_index) {
    const mf_cache_store_ops *ops = NULL;
    MfModSet *set;
    Module *m;
    Module *prev;
    if (!name) return;
    set = modset_acquire();
    if (!set) return;
    m = (Module *)cache_store_find_in_set(set, name, &ops);
    if (m && ops && ops->purge) {
        prev = g_current_mod;
        g_current_mod = m;
        ops->purge(m->ctx, site_index);
        g_current_mod = prev;
    }
    modset_release(set);
}

void mf_modules_cache_store_release(const char *name, unsigned char *data) {
    const mf_cache_store_ops *ops = NULL;
    MfModSet *set;
    Module *m;
    Module *prev;
    if (!name || !data) return;
    set = modset_acquire();
    if (!set) {
        free(data);
        return;
    }
    m = (Module *)cache_store_find_in_set(set, name, &ops);
    if (m && ops && ops->release) {
        prev = g_current_mod;
        g_current_mod = m;
        ops->release(m->ctx, data);
        g_current_mod = prev;
    } else {
        free(data);
    }
    modset_release(set);
}

int mf_modules_cache_policy_available(const char *name) {
    if (cache_policy_is_builtin(name)) return 1;
    return cache_policy_find_in_set(g_active, name, NULL) != NULL;
}

int mf_modules_cache_policy_decide(const char *name,
                                   const mf_cache_policy_request *req,
                                   const mf_cache_policy_response *resp,
                                   mf_cache_decision *out) {
    const mf_cache_policy_ops *ops = NULL;
    MfModSet *set;
    Module *m;
    Module *prev;
    int rc;
    if (!name || !req || !resp || !out) return -1;
    set = modset_acquire();
    if (!set) return -1;
    m = (Module *)cache_policy_find_in_set(set, name, &ops);
    if (!m || !ops || !ops->decide) {
        modset_release(set);
        return -1;
    }
    prev = g_current_mod;
    g_current_mod = m;
    rc = ops->decide(m->ctx, req, resp, out);
    g_current_mod = prev;
    modset_release(set);
    return rc;
}

static const Module *upstream_proto_find_in_set(const MfModSet *set,
                                                const char *name,
                                                const mf_upstream_protocol_ops **ops_out) {
    unsigned i, j;
    if (!set || !name || !*name) return NULL;
    for (i = 0; i < set->nmods; i++) {
        const Module *m = &set->mods[i];
        if (!m->has_block) continue;
        for (j = 0; j < m->nupstream_protocols; j++) {
            if (!strcmp(m->upstream_protocols[j].name, name)) {
                if (ops_out) *ops_out = &m->upstream_protocols[j];
                return m;
            }
        }
    }
    return NULL;
}

int mf_modules_upstream_acquire(const char *name, MfUpstreamProto **out) {
    MfModSet *set;
    Module *mod;
    const mf_upstream_protocol_ops *ops = NULL;
    MfUpstreamProto *ref;
    if (!name || !*name || !out) return -1;
    *out = NULL;
    set = modset_acquire();
    if (!set) return -1;
    mod = (Module *)upstream_proto_find_in_set(set, name, &ops);
    if (!mod || !ops) {
        modset_release(set);
        return -1;
    }
    ref = calloc(1, sizeof(*ref));
    if (!ref) {
        modset_release(set);
        return -1;
    }
    ref->set = set;
    ref->mod = mod;
    ref->ops = ops;
    *out = ref;
    return 0;
}

void mf_modules_upstream_release(MfUpstreamProto *proto) {
    if (!proto) return;
    modset_release(proto->set);
    free(proto);
}

int mf_modules_upstream_build(MfUpstreamProto *proto,
                              const mf_upstream_request *req,
                              unsigned char **out, size_t *out_len) {
    Module *prev;
    int rc;
    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    if (!proto || !proto->ops || !proto->ops->build_request || !req ||
        !out || !out_len)
        return -1;
    prev = g_current_mod;
    g_current_mod = proto->mod;
    rc = proto->ops->build_request(proto->mod->ctx, req, out, out_len);
    g_current_mod = prev;
    return rc == 0 ? 0 : -1;
}

int mf_modules_upstream_response_open(MfUpstreamProto *proto,
                                      const mf_upstream_request *req,
                                      void **state) {
    Module *prev;
    if (state) *state = NULL;
    if (!proto || !proto->ops || !state) return -1;
    if (!proto->ops->response_open) return 0;
    prev = g_current_mod;
    g_current_mod = proto->mod;
    *state = proto->ops->response_open(proto->mod->ctx, req);
    g_current_mod = prev;
    return *state ? 0 : -1;
}

int mf_modules_upstream_response_feed(MfUpstreamProto *proto, void *state,
                                      const unsigned char *in, size_t in_len,
                                      unsigned char **out, size_t *out_len,
                                      int *done) {
    Module *prev;
    int rc;
    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    if (done) *done = 0;
    if (!proto || !proto->ops || !proto->ops->response_feed || !out ||
        !out_len || !done)
        return -1;
    prev = g_current_mod;
    g_current_mod = proto->mod;
    rc = proto->ops->response_feed(proto->mod->ctx, state, in, in_len, out,
                                   out_len, done);
    g_current_mod = prev;
    return rc == 0 ? 0 : -1;
}

int mf_modules_upstream_response_eof(MfUpstreamProto *proto, void *state,
                                     unsigned char **out, size_t *out_len,
                                     int *done) {
    Module *prev;
    int rc;
    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    if (done) *done = 0;
    if (!proto || !proto->ops || !proto->ops->response_eof || !out ||
        !out_len || !done)
        return -1;
    prev = g_current_mod;
    g_current_mod = proto->mod;
    rc = proto->ops->response_eof(proto->mod->ctx, state, out, out_len, done);
    g_current_mod = prev;
    return rc == 0 ? 0 : -1;
}

void mf_modules_upstream_response_close(MfUpstreamProto *proto, void *state) {
    Module *prev;
    if (!proto || !proto->ops || !proto->ops->response_close) return;
    prev = g_current_mod;
    g_current_mod = proto->mod;
    proto->ops->response_close(proto->mod->ctx, state);
    g_current_mod = prev;
}

static int build_modset(const Config *cfg, MfModSet **out, char *err,
                        size_t errlen) {
    MfModSet *set;
    unsigned i, b;
    if (!out) return -1;
    *out = NULL;
    set = calloc(1, sizeof(*set));
    if (!set) { snprintf(err, errlen, "out of memory"); return -1; }
    g_building = set;
    /* load unique modules in first-block order */
    for (b = 0; b < cfg->mod_block_count; b++) {
        const char *name = cfg->mod_blocks[b].name;
        unsigned mi;
        int found = 0;
        for (mi = 0; mi < set->nmods; mi++)
            if (!strcmp(set->mods[mi].name, name)) { found = 1; break; }
        if (found) continue;
        if (set->nmods >= MF_MOD_MAX_MODULES) {
            snprintf(err, errlen, "too many modules loaded (max %d)",
                     MF_MOD_MAX_MODULES);
            goto fail;
        }
        if (load_one_module(cfg, name, &set->mods[set->nmods], err, errlen))
            goto fail;
        set->nmods++;
    }
    /* Append admin-loaded overlay modules not referenced by config blocks.
     * They are loaded/initialized and visible to admin list/info but remain
     * unconfigured (has_block=0 -> inactive hooks/providers) until a config
     * block references the same module name. */
    {
        unsigned oi;
        char oname[MF_CTL_ADMIN_MOD_NAME], opath[MF_PATH_LEN], osha[65];
        for (oi = 0;
             mf_ctl_admin_module_at(oi, oname, sizeof(oname), opath,
                                    sizeof(opath), osha, sizeof(osha));
             oi++) {
            unsigned mi;
            int found = 0;
            for (mi = 0; mi < set->nmods; mi++) {
                if (!strcmp(set->mods[mi].name, oname)) {
                    found = 1;
                    break;
                }
            }
            if (found) continue;
            if (set->nmods >= MF_MOD_MAX_MODULES) {
                snprintf(err, errlen, "too many modules loaded (max %d)",
                         MF_MOD_MAX_MODULES);
                goto fail;
            }
            if (overlay_module_sha_ok(opath, osha, err, errlen)) goto fail;
            if (load_one_module_file(cfg, opath, oname,
                                     &set->mods[set->nmods], err, errlen))
                goto fail;
            set->nmods++;
        }
    }
    /* configure blocks, then compile filters per site */
    for (i = 0; i < set->nmods; i++) {
        Module *m = &set->mods[i];
        mf_error merr = {0};
        for (b = 0; b < cfg->mod_block_count; b++) {
            const MfModuleBlock *blk = &cfg->mod_blocks[b];
            if (strcmp(blk->name, m->name) != 0) continue;
            m->has_block = 1;
            if (m->desc && m->desc->configure) {
                memset(&merr, 0, sizeof(merr));
                if (m->desc->configure(m->ctx,
                                       blk->scope < 0 ? UINT32_MAX : (uint32_t)blk->scope,
                                       blk->text, blk->len, &merr) != MF_STATUS_OK) {
                    snprintf(err, errlen, "module '%s' config line %d: %s",
                             m->name, blk->line,
                             merr.message[0] ? merr.message : "configuration error");
                    goto fail;
                }
            }
        }
        {
            size_t fi;
            for (fi = 0; fi < m->nfilters; fi++) {
                ModFilter *f = &m->filters[fi];
                unsigned site;
                if (!f->ops.compile) {
                    for (site = 0; site < cfg->site_count && site < MF_MAX_SITES; site++) {
                        Buffer g = {0}, s = {0};
                        int fg = 0, fs = 0;
                        collect_blocks(cfg, m->name, -1, &g, &fg);
                        collect_blocks(cfg, m->name, (int)site, &s, &fs);
                        f->active[site] = (unsigned char)(fg || fs);
                        buffer_free(&g); buffer_free(&s);
                    }
                    continue;
                }
                for (site = 0; site < cfg->site_count && site < MF_MAX_SITES; site++) {
                    Buffer g = {0}, s = {0};
                    int fg = 0, fs = 0;
                    mf_site_info si;
                    memset(&si, 0, sizeof(si));
                    si.index = site;
                    si.root = cfg->sites[site].root;
                    si.listen_count = cfg->sites[site].listen_count +
                                      cfg->sites[site].tls_listen_count;
                    if (cfg->sites[site].name_count &&
                        cfg->sites[site].names[0].name[0])
                        si.name = cfg->sites[site].names[0].name;
                    else si.name = "default";
                    if (collect_blocks(cfg, m->name, -1, &g, &fg) ||
                        collect_blocks(cfg, m->name, (int)site, &s, &fs)) {
                        buffer_free(&g); buffer_free(&s);
                        snprintf(err, errlen, "out of memory");
                        goto fail;
                    }
                    if (!fg && !fs) {
                        f->active[site] = 0;
                        buffer_free(&g); buffer_free(&s);
                        continue;
                    }
                    memset(&merr, 0, sizeof(merr));
                    if (f->ops.compile(m->ctx, &si,
                                       fg ? g.data : NULL, fg ? g.len : 0,
                                       fs ? s.data : NULL, fs ? s.len : 0,
                                       &f->site_cfg[site], &merr) != MF_STATUS_OK) {
                        snprintf(err, errlen, "module '%s' filter '%s' site %u: %s",
                                 m->name, f->ops.name ? f->ops.name : "?", site,
                                 merr.message[0] ? merr.message : "compile error");
                        buffer_free(&g); buffer_free(&s);
                        goto fail;
                    }
                    f->active[site] = (unsigned char)(f->site_cfg[site] != NULL);
                    buffer_free(&g); buffer_free(&s);
                }
            }
        }
    }
    if (!lb_policy_is_builtin(cfg->lb_policy) &&
        !lb_policy_find_in_set(set, cfg->lb_policy, NULL)) {
        snprintf(err, errlen,
                 "unknown load-balancing policy '%s' (configure a module providing it)",
                 cfg->lb_policy);
        goto fail;
    }
    if (!cache_store_is_builtin(cfg->cache_store) &&
        !cache_store_find_in_set(set, cfg->cache_store, NULL)) {
        snprintf(err, errlen,
                 "unknown cache store '%s' (configure a module providing it)",
                 cfg->cache_store);
        goto fail;
    }
    if (!cache_policy_is_builtin(cfg->cache_policy) &&
        !cache_policy_find_in_set(set, cfg->cache_policy, NULL)) {
        snprintf(err, errlen,
                 "unknown cache policy '%s' (configure a module providing it)",
                 cfg->cache_policy);
        goto fail;
    }
    if (cfg->session_store[0] && strcmp(cfg->session_store, "none") &&
        strcmp(cfg->session_store, "builtin") &&
        !session_store_find_in_set(set, cfg->session_store, NULL)) {
        snprintf(err, errlen,
                 "unknown session store '%s' (configure a module providing it)",
                 cfg->session_store);
        goto fail;
    }
    for (i = 0; i < cfg->site_count && i < MF_MAX_SITES; i++) {
        unsigned ri;
        for (ri = 0; ri < cfg->sites[i].route_count; ri++) {
            const Route *rt = &cfg->sites[i].routes[ri];
            if (rt->type != ROUTE_UPSTREAM) continue;
            if (!upstream_proto_find_in_set(set, rt->upstream_protocol, NULL)) {
                snprintf(err, errlen,
                         "unknown upstream protocol '%s' (configure a module providing it)",
                         rt->upstream_protocol);
                goto fail;
            }
        }
    }
    for (i = 0; i < cfg->site_count && i < MF_MAX_SITES; i++)
        set->site_caps[i] = (unsigned char)site_cfg_flags(set, i);
    g_building = NULL;
    *out = set;
    return 0;
fail:
    g_building = NULL;
    destroy_modset(set);
    return -1;
}

/* ---------------- request/response hooks ---------------- */

unsigned mf_modules_site_caps(unsigned site_index) {
    if (!g_active || site_index >= MF_MAX_SITES) return 0;
    return g_active->site_caps[site_index];
}

int mf_modules_any(void) { return g_active && g_active->nmods > 0; }

static int collect_active_filters(MfModRequest *req) {
    MfModSet *set = req->set;
    unsigned i;
    size_t j, cap = 0;
    for (i = 0; i < set->nmods; i++)
        cap += set->mods[i].nfilters;
    if (!cap) return 0;
    if (cap <= sizeof(req->filters_inline) / sizeof(req->filters_inline[0])) {
        req->filters = req->filters_inline;
    } else {
        req->filters = calloc(cap, sizeof(*req->filters));
        if (!req->filters) return -1;
    }
    /* stable sort by priority: simple insertion into array */
    for (i = 0; i < set->nmods; i++) {
        Module *m = &set->mods[i];
        for (j = 0; j < m->nfilters; j++) {
            ModFilter *f = &m->filters[j];
            size_t k;
            if (req->site_index >= MF_MAX_SITES || !f->active[req->site_index])
                continue;
            k = req->nfilters;
            while (k > 0 && req->filters[k - 1]->ops.priority > f->ops.priority) {
                req->filters[k] = req->filters[k - 1];
                k--;
            }
            req->filters[k] = f;
            req->nfilters++;
        }
    }
    return 0;
}

static void free_request(MfModRequest *req) {
    size_t i;
    char *arena;
    size_t arena_cap;
    if (!req) return;
    for (i = req->ncleanups; i > 0; i--)
        if (req->cleanups[i - 1].fn) req->cleanups[i - 1].fn(req->cleanups[i - 1].arg);
    for (i = 0; i < req->nstates; i++) free(req->states[i].ptr);
    if (req->filters && req->filters != req->filters_inline)
        free(req->filters);
    for (size_t hi = 0; hi < req->nhdrops; hi++)
        if (req->hdrops[hi].blk) free(req->hdrops[hi].blk);
    if (req->hdrops && req->hdrops != req->inline_hdrops)
        free(req->hdrops);
    free(req->states);
    free(req->cleanups);
    if (req->path_heap) free(req->path);
    if (req->target_heap) free(req->target);
    free(req->req_line);
    hl_free(&req->headers);
    free(req->modified_headers);
    free(req->resp_ctype);
    free(req->resp_headers);
    free(req->resp_body);
    if (req->set)
        __atomic_sub_fetch(&req->set->refs, 1, __ATOMIC_ACQ_REL);
    arena = req->str_arena;
    arena_cap = req->str_arena_cap;
    if (g_req_pool_count >= 256) {
        free(arena);
        free(req);
        return;
    }
    memset(req, 0, sizeof(*req));
    req->str_arena = arena;
    req->str_arena_cap = arena_cap;
    req->pool_next = g_req_pool;
    g_req_pool = req;
    g_req_pool_count++;
}

static int build_modified_headers(MfModRequest *req) {
    Buffer b = {0};
    size_t i;
    if (ensure_headers_parsed(req)) return -1;
    if (!req->req_line) return -1;
    free(req->modified_headers);
    req->modified_headers = NULL;
    req->modified_headers_len = 0;
    if (req->path_modified && req->req_line) {
        const char *sp = strchr(req->req_line, ' ');
        size_t ml = sp ? (size_t)(sp - req->req_line) : 0;
        if (!ml || ml > 31) goto fail;
        if (buffer_append(&b, req->req_line, ml) ||
            buffer_puts(&b, " ") || buffer_puts(&b, req->target) ||
            buffer_puts(&b, " HTTP/1.1\r\n"))
            goto fail;
    } else if (buffer_puts(&b, req->req_line) || buffer_puts(&b, "\r\n"))
        goto fail;
    for (i = 0; i < req->headers.n; i++) {
        if (buffer_puts(&b, req->headers.v[i].name) ||
            buffer_puts(&b, ": ") ||
            buffer_puts(&b, req->headers.v[i].value) ||
            buffer_puts(&b, "\r\n"))
            goto fail;
    }
    if (buffer_puts(&b, "\r\n")) goto fail;
    req->modified_headers = b.data;
    req->modified_headers_len = b.len;
    return 0;
fail:
    buffer_free(&b);
    return -1;
}

static int serialize_response(mf_response *r, Buffer *out) {
    size_t i;
    int no_body = (r->status >= 100 && r->status < 200) ||
                  r->status == 204 || r->status == 304;
    buffer_clear(out);
    if (buffer_printf(out, "HTTP/1.1 %d %s\r\n", r->status,
                      r->reason[0] ? r->reason : status_reason(r->status)))
        return -1;
    for (i = 0; i < r->headers.n; i++) {
        const char *n = r->headers.v[i].name;
        if (!strcasecmp(n, "content-length") ||
            !strcasecmp(n, "transfer-encoding"))
            continue;
        if (buffer_printf(out, "%s: %s\r\n", n, r->headers.v[i].value))
            return -1;
    }
    if (!no_body &&
        buffer_printf(out, "Content-Length: %zu\r\n", r->body.len))
        return -1;
    if (buffer_puts(out, "\r\n")) return -1;
    if (!no_body && r->body.len &&
        buffer_append(out, r->body.data, r->body.len))
        return -1;
    return 0;
}

static void deliver_module_response(MfModRequest *req) {
    Buffer hb = {0};
    int status = req->resp_status ? req->resp_status : 403;
    if (req->resp_headers && req->resp_headers_len)
        buffer_append(&hb, req->resp_headers, req->resp_headers_len);
    if (req->resp_ctype && req->resp_ctype[0])
        buffer_printf(&hb, "Content-Type: %s\r\n", req->resp_ctype);
    req->denied = 1;
    if (req->respond_cb)
        req->respond_cb(req->conn, status, hb.data ? hb.data : "", hb.len,
                        (const char *)req->resp_body, req->resp_body_len);
    buffer_free(&hb);
}

static mf_flow filter_phase_callback(ModFilter *f, int phase,
                                      MfModRequest *req) {
    uint32_t bit = phase == 0 ? MF_FILTER_PHASE_REQUEST
                 : phase == 1 ? MF_FILTER_PHASE_AUTHN
                              : MF_FILTER_PHASE_AUTHZ;
    mf_flow (*cb)(mf_module *, mf_site_cfg *, mf_request *) = NULL;
    if (!(f->ops.phases & bit)) return MF_FLOW_CONTINUE;
    if (phase == 0) cb = f->ops.on_request;
    else if (phase == 1) cb = f->ops.on_authn;
    else cb = f->ops.on_authz;
    if (!cb) return MF_FLOW_CONTINUE;
    g_current_mod = f->mod;
    {
        mf_flow fl = cb(f->mod->ctx, f->site_cfg[req->site_index], req);
        g_current_mod = NULL;
        return fl;
    }
}

/* Run REQUEST -> AUTHN -> AUTHZ phases in priority order, supporting pause. */
static mf_flow run_filter_phases(MfModRequest *req, int *paused) {
    int phase;
    *paused = 0;
    for (phase = req->resume_phase; phase < 3; phase++) {
        size_t i = (phase == req->resume_phase) ? req->resume_idx : 0;
        for (; i < req->nfilters; i++) {
            mf_flow fl = filter_phase_callback(req->filters[i], phase, req);
            if (fl == MF_FLOW_PAUSE) {
                req->resume_phase = phase;
                req->resume_idx = i + 1;
                req->paused = 1;
                *paused = 1;
                return MF_FLOW_CONTINUE;
            }
            if (fl == MF_FLOW_ERROR || fl == MF_FLOW_DENY)
                return fl;
        }
        req->resume_phase = phase + 1;
        req->resume_idx = 0;
    }
    return MF_FLOW_CONTINUE;
}

static MfModRequest *request_alloc_from_ctx(const MfModReqCtx *ctx,
                                            MfModSet *set) {
    MfModRequest *req;
    if (g_req_pool) {
        req = g_req_pool;
        g_req_pool = req->pool_next;
        g_req_pool_count--;
    } else {
        req = calloc(1, sizeof(*req));
        if (!req) return NULL;
    }
    req->set = set;
    __atomic_add_fetch(&set->refs, 1, __ATOMIC_RELAXED);
    req->site_index = ctx->site_index;
    {
        const char *v[10];
        size_t tl = 0, k;
        char *p;
        v[0] = ctx->method ? ctx->method : "";
        v[1] = ctx->target ? ctx->target : "";
        v[2] = ctx->path ? ctx->path : "";
        v[3] = ctx->query ? ctx->query : "";
        v[4] = ctx->host ? ctx->host : "";
        v[5] = ctx->client_ip ? ctx->client_ip : "";
        v[6] = ctx->local_addr ? ctx->local_addr : "";
        v[7] = ctx->protocol ? ctx->protocol : "HTTP/1.1";
        v[8] = ctx->sni ? ctx->sni : "";
        v[9] = ctx->server_name ? ctx->server_name : "";
        size_t rhl = ctx->raw_headers_len;
        size_t need;
        for (k = 0; k < 10; k++) tl += strlen(v[k]) + 1;
        need = tl + rhl + 1;
        if (!req->str_arena || req->str_arena_cap < need) {
            char *na = realloc(req->str_arena, need);
            if (!na) { free_request(req); return NULL; }
            req->str_arena = na;
            req->str_arena_cap = need;
        }
        p = req->str_arena;
        req->method = p; { size_t n = strlen(v[0]) + 1; memcpy(p, v[0], n); p += n; }
        req->target = p; { size_t n = strlen(v[1]) + 1; memcpy(p, v[1], n); p += n; }
        req->path = p;   { size_t n = strlen(v[2]) + 1; memcpy(p, v[2], n); p += n; }
        req->query = p;  { size_t n = strlen(v[3]) + 1; memcpy(p, v[3], n); p += n; }
        req->host = p;   { size_t n = strlen(v[4]) + 1; memcpy(p, v[4], n); p += n; }
        req->client_ip = p; { size_t n = strlen(v[5]) + 1; memcpy(p, v[5], n); p += n; }
        req->local_addr = p; { size_t n = strlen(v[6]) + 1; memcpy(p, v[6], n); p += n; }
        req->protocol = p; { size_t n = strlen(v[7]) + 1; memcpy(p, v[7], n); p += n; }
        req->sni = p;    { size_t n = strlen(v[8]) + 1; memcpy(p, v[8], n); p += n; }
        req->server_name = p; { size_t n = strlen(v[9]) + 1; memcpy(p, v[9], n); p += n; }
        req->raw_headers = p;
        req->raw_headers_len = rhl;
        if (rhl) memcpy(p, ctx->raw_headers ? ctx->raw_headers : "", rhl);
        p[rhl] = 0;
    }
    req->is_tls = ctx->is_tls;
    req->keep_alive = ctx->keep_alive;
    req->is_head = ctx->is_head;
    req->body = ctx->body;
    req->body_len = ctx->body_len;
    req->conn = ctx->conn;
    req->respond_cb = ctx->respond;
    if (collect_active_filters(req)) {
        free_request(req);
        return NULL;
    }
    return req;
}

int mf_modules_request_hook(const MfModReqCtx *ctx, MfModRequest **out) {
    MfModRequest *req;
    MfModSet *set = g_active;
    if (out) *out = NULL;
    if (!ctx || !set || set->nmods == 0) return 0;
    if (ctx->site_index >= MF_MAX_SITES) return 0;
    if (!(set->site_caps[ctx->site_index] & (MF_MODCAP_REQUEST |
                                             MF_MODCAP_RESPONSE |
                                             MF_MODCAP_LOG |
                                             MF_MODCAP_STREAM |
                                             MF_MODCAP_REQUEST_BODY)))
        return 0;
    req = request_alloc_from_ctx(ctx, set);
    if (!req) return -1;
    {
        int paused = 0;
        mf_flow fl = run_filter_phases(req, &paused);
        if (fl == MF_FLOW_ERROR) {
            free_request(req);
            return -1;
        }
        if (paused) {
            if (out) *out = req;
            return 2;
        }
        if (fl == MF_FLOW_DENY) {
            if (!req->responded) {
                req_respond(req, 403, "text/plain; charset=utf-8",
                            "Forbidden\n", 10);
            }
            if (out) *out = req;
            deliver_module_response(req);
            return 1;
        }
    }
    if (out) *out = req;
    else if (req->denied) free_request(req);
    return req->denied ? 1 : 0;
}

void mf_modules_request_set_conn(MfModRequest *req, void *conn) {
    if (req) req->conn = conn;
}

int mf_modules_stream_ws_open(const MfModReqCtx *ctx, MfModRequest **out) {
    MfModSet *set = g_active;
    MfModRequest *req;
    size_t i;
    int has_stream = 0;
    if (!out) return -1;
    *out = NULL;
    if (!ctx || !set || set->nmods == 0) return 0;
    if (ctx->site_index >= MF_MAX_SITES) return 0;
    if (!(set->site_caps[ctx->site_index] & MF_MODCAP_STREAM)) return 0;
    req = request_alloc_from_ctx(ctx, set);
    if (!req) return -1;
    for (i = 0; i < req->nfilters; i++)
        if ((req->filters[i]->ops.phases & MF_FILTER_PHASE_STREAM) &&
            req->filters[i]->ops.on_stream)
            has_stream = 1;
    if (!has_stream) {
        free_request(req);
        return 0;
    }
    *out = req;
    return 0;
}

int mf_modules_request_body_open(const MfModReqCtx *ctx, MfModRequest **out) {
    MfModSet *set = g_active;
    MfModRequest *req;
    size_t i;
    int has = 0;
    if (!out) return -1;
    *out = NULL;
    if (!ctx || !set || set->nmods == 0) return 0;
    if (ctx->site_index >= MF_MAX_SITES) return 0;
    if (!(set->site_caps[ctx->site_index] & MF_MODCAP_REQUEST_BODY)) return 0;
    req = request_alloc_from_ctx(ctx, set);
    if (!req) return -1;
    for (i = 0; i < req->nfilters; i++)
        if ((req->filters[i]->ops.phases & MF_FILTER_PHASE_REQUEST_BODY) &&
            req->filters[i]->ops.on_request_body)
            has = 1;
    if (!has) {
        free_request(req);
        return 0;
    }
    *out = req;
    return 0;
}

int mf_modules_request_body_chunk(MfModRequest *req, unsigned char *data,
                                  size_t len, int fin) {
    size_t i;
    if (!req || !data || !len) return 0;
    for (i = 0; i < req->nfilters; i++) {
        ModFilter *f = req->filters[i];
        mf_stream_chunk chunk;
        mf_flow fl;
        if (!(f->ops.phases & MF_FILTER_PHASE_REQUEST_BODY) ||
            !f->ops.on_request_body)
            continue;
        memset(&chunk, 0, sizeof(chunk));
        chunk.size = sizeof(chunk);
        chunk.version = 1;
        chunk.direction = MF_STREAM_DIR_REQUEST;
        chunk.flags = fin ? MF_STREAM_FLAG_FIN : 0;
        chunk.data = data;
        chunk.len = len;
        chunk.cap = len;
        g_current_mod = f->mod;
        fl = f->ops.on_request_body(f->mod->ctx,
                                    f->site_cfg[req->site_index], req, &chunk);
        g_current_mod = NULL;
        if (fl == MF_FLOW_DENY) return 1;
        if (fl == MF_FLOW_ERROR) return -1;
        if (chunk.data != data || chunk.len != len) return -1;
    }
    return 0;
}

static int run_stream_filters(MfModRequest *req, mf_stream_chunk *chunk) {
    size_t i;
    if (!req || !chunk) return 0;
    for (i = 0; i < req->nfilters; i++) {
        ModFilter *f = req->filters[i];
        mf_flow fl;
        if (!(f->ops.phases & MF_FILTER_PHASE_STREAM) || !f->ops.on_stream)
            continue;
        g_current_mod = f->mod;
        fl = f->ops.on_stream(f->mod->ctx,
                              f->site_cfg[req->site_index], req, chunk);
        g_current_mod = NULL;
        if (fl == MF_FLOW_ERROR || fl == MF_FLOW_DENY) return -1;
    }
    return 0;
}

int mf_modules_stream_body(MfModRequest *req, unsigned char *data, size_t len) {
    mf_stream_chunk chunk;
    size_t orig = len;
    if (!req || !data || !len) return 0;
    memset(&chunk, 0, sizeof(chunk));
    chunk.size = sizeof(chunk);
    chunk.version = 1;
    chunk.direction = MF_STREAM_DIR_RESPONSE;
    chunk.data = data;
    chunk.len = len;
    chunk.cap = len;
    if (run_stream_filters(req, &chunk)) return -1;
    if (chunk.data != data || chunk.len != orig) return -1;
    return 0;
}

int mf_modules_stream_ws(MfModRequest *req, int direction, int opcode, int fin,
                         Buffer *payload) {
    mf_stream_chunk chunk;
    unsigned char *orig_data;
    size_t orig_len;
    if (!req || !payload) return 0;
    orig_data = (unsigned char *)payload->data;
    orig_len = payload->len;
    memset(&chunk, 0, sizeof(chunk));
    chunk.size = sizeof(chunk);
    chunk.version = 1;
    chunk.direction = direction;
    chunk.opcode = opcode;
    chunk.fin = fin;
    chunk.flags = MF_STREAM_FLAG_FRAME | (fin ? MF_STREAM_FLAG_FIN : 0);
    chunk.data = orig_data;
    chunk.len = orig_len;
    chunk.cap = payload->cap > 0 ? payload->cap - 1 : 0;
    if (chunk.cap < orig_len) chunk.cap = orig_len;
    if (run_stream_filters(req, &chunk)) return -1;
    if (chunk.data != orig_data) {
        if (chunk.len > 8u * 1024u * 1024u) return -1;
        buffer_clear(payload);
        if (chunk.len && buffer_append(payload, chunk.data, chunk.len))
            return -1;
    } else {
        if (chunk.len > chunk.cap) return -1;
        payload->len = chunk.len;
        if (payload->data) payload->data[chunk.len] = 0;
    }
    return 0;
}

int mf_modules_tls_hello(const char *sni, const char *alpn_offered,
                         int current_site, uint64_t site_mask,
                         int *site_out, char *alpn_out, size_t alpn_cap) {
    MfModSet *set = g_active;
    unsigned mi;
    size_t j;
    int site = current_site;
    if (alpn_out && alpn_cap) alpn_out[0] = 0;
    if (!set) {
        if (site_out) *site_out = site;
        return 0;
    }
    if (site < 0 || site >= MF_MAX_SITES) return -1;
    for (mi = 0; mi < set->nmods; mi++) {
        Module *m = &set->mods[mi];
        for (j = 0; j < m->nfilters; j++) {
            ModFilter *f = &m->filters[j];
            mf_tls_hello h;
            mf_flow fl;
            if (!(f->ops.phases & MF_FILTER_PHASE_TLS_HELLO) ||
                !f->ops.on_tls_hello)
                continue;
            if (!f->active[site]) continue;
            memset(&h, 0, sizeof(h));
            h.size = sizeof(h);
            h.version = 1;
            h.sni = sni ? sni : "";
            h.alpn_offered = alpn_offered ? alpn_offered : "";
            h.site_index = site;
            g_current_mod = m;
            fl = f->ops.on_tls_hello(m->ctx, f->site_cfg[site], &h);
            g_current_mod = NULL;
            if (fl == MF_FLOW_ERROR || fl == MF_FLOW_DENY) return -1;
            if (h.site_index != site) {
                if (h.site_index < 0 || h.site_index >= MF_MAX_SITES)
                    return -1;
                if (site_mask && !(site_mask & (1ULL << h.site_index)))
                    return -1;
                site = h.site_index;
            }
            if (h.selected_alpn[0] && alpn_out && alpn_cap) {
                snprintf(alpn_out, alpn_cap, "%.*s",
                         (int)(sizeof(h.selected_alpn) - 1),
                         h.selected_alpn);
                alpn_out[alpn_cap - 1] = 0;
            }
        }
    }
    if (site_out) *site_out = site;
    return 0;
}

const char *mf_modules_request_headers(MfModRequest *req, size_t *len) {
    if (req && req->headers_modified && !req->modified_headers) {
        if (build_modified_headers(req)) {
            if (len) *len = 0;
            return NULL;
        }
    }
    if (len) *len = req ? req->modified_headers_len : 0;
    return req ? req->modified_headers : NULL;
}

const char *mf_modules_request_path(MfModRequest *req) {
    return req ? req->path : NULL;
}

const char *mf_modules_request_target(MfModRequest *req) {
    return req ? req->target : NULL;
}

int mf_modules_response_hook(MfModRequest *req, Buffer *raw) {
    mf_response resp;
    size_t head_end = 0, i;
    int modified = 0;
    if (!req || !raw || !raw->data) return 0;
    if (parse_response_block(raw->data, raw->len, &resp, &head_end)) {
        hl_free(&resp.headers);
        buffer_free(&resp.body);
        return 0; /* non-HTTP or malformed: leave untouched */
    }
    for (i = 0; i < req->nfilters; i++) {
        ModFilter *f = req->filters[i];
        mf_flow fl;
        if (!(f->ops.phases & MF_FILTER_PHASE_RESPONSE) || !f->ops.on_response)
            continue;
        g_current_mod = f->mod;
        fl = f->ops.on_response(f->mod->ctx,
                                f->site_cfg[req->site_index], req, &resp);
        g_current_mod = NULL;
        if (fl == MF_FLOW_ERROR) {
            hl_free(&resp.headers);
            buffer_free(&resp.body);
            return -1;
        }
        if (resp.modified) modified = 1;
    }
    if (modified) {
        Buffer out = {0};
        int rc = serialize_response(&resp, &out);
        if (rc == 0) {
            buffer_clear(raw);
            if (out.len && buffer_append(raw, out.data, out.len)) rc = -1;
        }
        buffer_free(&out);
        hl_free(&resp.headers);
        buffer_free(&resp.body);
        return rc == 0 ? 1 : -1;
    }
    hl_free(&resp.headers);
    buffer_free(&resp.body);
    return 0;
}

void mf_modules_log_hook(MfModRequest *req, int status, size_t bytes,
                         uint64_t latency_us) {
    size_t i;
    if (!req) return;
    for (i = 0; i < req->nfilters; i++) {
        ModFilter *f = req->filters[i];
        if (!(f->ops.phases & MF_FILTER_PHASE_LOG) || !f->ops.on_log)
            continue;
        g_current_mod = f->mod;
        f->ops.on_log(f->mod->ctx, f->site_cfg[req->site_index], req,
                      status, bytes, latency_us);
        g_current_mod = NULL;
    }
}

static void module_resume_request(MfModRequest *req, mf_flow flow) {
    int result = 0;
    if (!req) return;
    if (__atomic_load_n(&req->dead, __ATOMIC_ACQUIRE)) {
        free_request(req);
        return;
    }
    req->paused = 0;
    if (flow == MF_FLOW_DENY) {
        if (!req->responded) {
            req_respond(req, 403, "text/plain; charset=utf-8",
                        "Forbidden\n", 10);
        }
        deliver_module_response(req);
        if (req->conn) mf_server_module_resume_request(req->conn, 1);
        return;
    }
    if (flow == MF_FLOW_ERROR) { result = -1; goto done; }
    {
        int paused = 0;
        flow = run_filter_phases(req, &paused);
        if (paused) return;
        if (flow == MF_FLOW_DENY) {
            if (!req->responded) {
                req_respond(req, 403, "text/plain; charset=utf-8",
                            "Forbidden\n", 10);
            }
            deliver_module_response(req);
            if (req->conn) mf_server_module_resume_request(req->conn, 1);
            return;
        }
        if (flow == MF_FLOW_ERROR) { result = -1; goto done; }
    }
done:
    if (__atomic_load_n(&req->dead, __ATOMIC_ACQUIRE)) {
        free_request(req);
        return;
    }
    mf_server_module_resume_request(req->conn, result);
}

int mf_modules_upstream_hook(MfModRequest *req) {
    size_t i;
    if (!req) return 0;
    for (i = 0; i < req->nfilters; i++) {
        ModFilter *f = req->filters[i];
        mf_flow fl;
        if (!(f->ops.phases & MF_FILTER_PHASE_UPSTREAM) || !f->ops.on_upstream)
            continue;
        g_current_mod = f->mod;
        fl = f->ops.on_upstream(f->mod->ctx,
                                f->site_cfg[req->site_index], req);
        g_current_mod = NULL;
        if (fl == MF_FLOW_DENY) {
            if (!req->responded) {
                req_respond(req, 403, "text/plain; charset=utf-8",
                            "Forbidden\n", 10);
            }
            deliver_module_response(req);
            return 1;
        }
        if (fl == MF_FLOW_ERROR) return -1;
        if (fl == MF_FLOW_PAUSE) {
            /* Upstream filters are synchronous in this ABI revision. */
            return -1;
        }
    }
    if (req->headers_modified && !req->modified_headers &&
        build_modified_headers(req))
        return -1;
    return 0;
}

void mf_modules_request_end(MfModRequest *req) {
    if (!req) return;
    if (req->paused) {
        __atomic_store_n(&req->dead, 1, __ATOMIC_RELEASE);
        return;
    }
    free_request(req);
}

/* ---------------- codecs ---------------- */

int mf_modules_codec_available(const char *name) {
    MfModSet *set = g_active;
    unsigned i, j;
    if (!set || !name) return 0;
    for (i = 0; i < set->nmods; i++)
        for (j = 0; set->mods[i].has_block && j < set->mods[i].ncodecs; j++)
            if (!strcmp(set->mods[i].codecs[j].name, name)) return 1;
    return 0;
}

int mf_modules_codec_encode(const char *name, const unsigned char *in,
                            size_t len, int level, unsigned char **out,
                            size_t *out_len) {
    MfModSet *set = g_active;
    unsigned i, j;
    if (!set || !name || !out || !out_len) return -1;
    for (i = 0; i < set->nmods; i++)
        for (j = 0; set->mods[i].has_block && j < set->mods[i].ncodecs; j++)
            if (!strcmp(set->mods[i].codecs[j].name, name))
                return set->mods[i].codecs[j].encode(in, len, level, out,
                                                     out_len);
    return -1;
}

/* ---------------- lifecycle ---------------- */

int mf_modules_validate_only(const Config *cfg, char *err, size_t errlen) {
    MfModSet *set = NULL;
    if (build_modset(cfg, &set, err, errlen)) return -1;
    destroy_modset(set);
    return 0;
}

int mf_modules_validate_fork(const Config *cfg, char *err, size_t errlen) {
    int pfd[2];
    pid_t pid;
    int status = 0;
    char cbuf[512];
    ssize_t n;
    if (!cfg) {
        snprintf(err, errlen, "module validation requires config");
        return -1;
    }
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        snprintf(err, errlen, "module validation pipe failed");
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        close(pfd[0]); close(pfd[1]);
        snprintf(err, errlen, "module validation fork failed");
        return -1;
    }
    if (pid == 0) {
        char ce[512] = "";
        int rc;
        close(pfd[0]);
        rc = mf_modules_validate_only(cfg, ce, sizeof(ce));
        if (rc != 0) {
            char msg[512];
            int ln = snprintf(msg, sizeof(msg), "%s", ce);
            (void)!write(pfd[1], &ln, sizeof(ln));
            if (ln > 0) (void)!write(pfd[1], msg, (size_t)ln);
        }
        close(pfd[1]);
        _exit(rc == 0 ? 0 : 1);
    }
    close(pfd[1]);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    n = read(pfd[0], &cbuf[0], 0); /* no-op to keep read declared */
    (void)n;
    /* read length + message if child wrote one */
    {
        int ln = 0;
        ssize_t r = read(pfd[0], &ln, sizeof(ln));
        if (r == (ssize_t)sizeof(ln) && ln > 0) {
            size_t want = (size_t)ln;
            if (want >= sizeof(cbuf)) want = sizeof(cbuf) - 1;
            r = read(pfd[0], cbuf, want);
            if (r > 0) { cbuf[r] = 0; snprintf(err, errlen, "%s", cbuf); }
        }
    }
    close(pfd[0]);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) return 0;
    if (!err[0]) snprintf(err, errlen, "module validation failed");
    return -1;
}

int mf_modules_startup(const Config *cfg, char *err, size_t errlen) {
    MfModSet *set = NULL;
    MfModSet *old;
    if (build_modset(cfg, &set, err, errlen)) return -1;
    pthread_mutex_lock(&g_modset_mu);
    old = g_active;
    g_active = set;
    if (old) {
        old->retired = 1;
        old->next = g_retired;
        g_retired = old;
    }
    pthread_mutex_unlock(&g_modset_mu);
    mf_modules_reap_retired();
    return 0;
}

int mf_modules_prepare_reload(const Config *cfg, MfModSet **out,
                              char *err, size_t errlen) {
    return build_modset(cfg, out, err, errlen);
}

void mf_modules_commit_reload(MfModSet *newset) {
    MfModSet *old;
    pthread_mutex_lock(&g_modset_mu);
    old = g_active;
    g_active = newset;
    if (old) {
        old->retired = 1;
        old->next = g_retired;
        g_retired = old;
    }
    pthread_mutex_unlock(&g_modset_mu);
    mf_modules_reap_retired();
}

void mf_modules_discard_reload(MfModSet *set) {
    if (set && set != g_active) destroy_modset(set);
}

void mf_modules_shutdown(void) {
    MfModSet *list;
    while (g_req_pool) {
        MfModRequest *r = g_req_pool;
        g_req_pool = r->pool_next;
        free(r->str_arena);
        free(r);
    }
    g_req_pool_count = 0;
    pthread_mutex_lock(&g_modset_mu);
    if (g_active) {
        g_active->retired = 1;
        g_active->next = g_retired;
        g_retired = g_active;
        g_active = NULL;
    }
    list = g_retired;
    g_retired = NULL;
    pthread_mutex_unlock(&g_modset_mu);
    while (list) {
        MfModSet *n = list->next;
        destroy_modset(list);
        list = n;
    }
}

int mf_modules_admin_list(Buffer *out) {
    MfModSet *set = g_active;
    unsigned i;
    size_t j;
    if (!out) return -1;
    if (!set || !set->nmods) {
        buffer_puts(out, "no modules loaded");
        return 0;
    }
    for (i = 0; i < set->nmods; i++) {
        Module *m = &set->mods[i];
        buffer_printf(out,
                      "%s %s id=%s sha256=%.16s filters=%u codecs=%u crypto=%u configured=%d\n",
                      m->name, m->version, m->id, m->sha256, m->nfilters,
                      m->ncodecs, m->ncryptos, m->has_block ? 1 : 0);
        for (j = 0; j < m->nfilters; j++) {
            ModFilter *f = &m->filters[j];
            unsigned s, sites = 0;
            for (s = 0; s < MF_MAX_SITES; s++) if (f->active[s]) sites++;
            buffer_printf(out, "  filter %s phases=%u priority=%d sites=%u\n",
                          f->ops.name ? f->ops.name : "?", f->ops.phases,
                          f->ops.priority, sites);
        }
        for (j = 0; j < m->ncodecs; j++)
            buffer_printf(out, "  codec %s\n", m->codecs[j].name);
        for (j = 0; j < m->ncryptos; j++)
            buffer_printf(out, "  crypto %s\n", m->cryptos[j].name);
        for (j = 0; j < m->nlb_policies; j++)
            buffer_printf(out, "  lb_policy %s\n",
                          m->lb_policies[j].name ? m->lb_policies[j].name : "?");
        for (j = 0; j < m->ncache_stores; j++)
            buffer_printf(out, "  cache_store %s\n",
                          m->cache_stores[j].name ? m->cache_stores[j].name : "?");
        for (j = 0; j < m->ncache_policies; j++)
            buffer_printf(out, "  cache_policy %s\n",
                          m->cache_policies[j].name ? m->cache_policies[j].name : "?");
        for (j = 0; j < m->nsession_stores; j++)
            buffer_printf(out, "  session_store %s\n",
                          m->session_stores[j].name ? m->session_stores[j].name : "?");
        for (j = 0; j < m->nupstream_protocols; j++)
            buffer_printf(out, "  upstream_protocol %s\n",
                          m->upstream_protocols[j].name ? m->upstream_protocols[j].name : "?");
        for (j = 0; j < m->nsecret_providers; j++)
            buffer_printf(out, "  secret_provider %s\n",
                          m->secret_providers[j].name ? m->secret_providers[j].name : "?");
    }
    return 0;
}


static void json_escape_buf(Buffer *out, const char *s) {
    const unsigned char *p = (const unsigned char *)(s ? s : "");
    buffer_puts(out, "\"");
    for (; *p; p++) {
        if (*p == '"' || *p == '\\') {
            char esc[3] = { '\\', (char)*p, 0 };
            buffer_puts(out, esc);
        } else if (*p == '\n') buffer_puts(out, "\\n");
        else if (*p == '\r') buffer_puts(out, "\\r");
        else if (*p == '\t') buffer_puts(out, "\\t");
        else if (*p < 0x20) buffer_printf(out, "\\u%04x", (unsigned)*p);
        else {
            char ch[2] = { (char)*p, 0 };
            buffer_puts(out, ch);
        }
    }
    buffer_puts(out, "\"");
}

static void format_phases(Buffer *out, uint32_t phases) {
    static const struct { uint32_t bit; const char *name; } names[] = {
        { MF_FILTER_PHASE_REQUEST, "request" },
        { MF_FILTER_PHASE_RESPONSE, "response" },
        { MF_FILTER_PHASE_LOG, "log" },
        { MF_FILTER_PHASE_AUTHN, "authn" },
        { MF_FILTER_PHASE_AUTHZ, "authz" },
        { MF_FILTER_PHASE_UPSTREAM, "upstream" },
        { MF_FILTER_PHASE_STREAM, "stream" },
        { MF_FILTER_PHASE_TLS_HELLO, "tls_hello" },
        { MF_FILTER_PHASE_REQUEST_BODY, "request_body" }
    };
    size_t i;
    int first = 1;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (!(phases & names[i].bit)) continue;
        buffer_printf(out, "%s%s", first ? "" : ",", names[i].name);
        first = 0;
    }
    if (first) buffer_puts(out, "none");
}

static void admin_format_module_info(Buffer *out, const Module *m) {
    size_t j;
    buffer_printf(out,
                  "module %s id=%s version=%s abi=%u.%u flags=%u configured=%d\n",
                  m->name, m->id, m->version, MF_ABI_MAJOR,
                  (unsigned)(m->desc ? m->desc->abi_minor : 0),
                  (unsigned)(m->desc ? m->desc->flags : 0),
                  m->has_block ? 1 : 0);
    buffer_printf(out, "path=%s sha256=%s\n", m->path, m->sha256);
    buffer_printf(out, "filters=%u codecs=%u crypto=%u wt=%d\n",
                  m->nfilters, m->ncodecs, m->ncryptos, m->has_wt);
    for (j = 0; j < m->nfilters; j++) {
        const ModFilter *f = &m->filters[j];
        unsigned s, sites = 0, first_site = 1;
        for (s = 0; s < MF_MAX_SITES; s++) if (f->active[s]) sites++;
        buffer_printf(out, "  filter %s priority=%d flags=%u sites=%u phases=",
                      f->ops.name ? f->ops.name : "?", f->ops.priority,
                      f->ops.flags, sites);
        format_phases(out, f->ops.phases);
        buffer_puts(out, " active_sites=");
        for (s = 0; s < MF_MAX_SITES; s++) {
            if (!f->active[s]) continue;
            buffer_printf(out, "%s%u", first_site ? "" : ",", s);
            first_site = 0;
        }
        if (first_site) buffer_puts(out, "-");
        buffer_puts(out, "\n");
    }
    for (j = 0; j < m->ncodecs; j++)
        buffer_printf(out, "  codec %s\n", m->codecs[j].name);
    for (j = 0; j < m->ncryptos; j++)
        buffer_printf(out, "  crypto %s\n", m->cryptos[j].name);
    for (j = 0; j < m->nlb_policies; j++)
        buffer_printf(out, "  lb_policy %s\n",
                      m->lb_policies[j].name ? m->lb_policies[j].name : "?");
    for (j = 0; j < m->ncache_stores; j++)
        buffer_printf(out, "  cache_store %s\n",
                      m->cache_stores[j].name ? m->cache_stores[j].name : "?");
    for (j = 0; j < m->ncache_policies; j++)
        buffer_printf(out, "  cache_policy %s\n",
                      m->cache_policies[j].name ? m->cache_policies[j].name : "?");
    for (j = 0; j < m->nsession_stores; j++)
        buffer_printf(out, "  session_store %s\n",
                      m->session_stores[j].name ? m->session_stores[j].name : "?");
    for (j = 0; j < m->nupstream_protocols; j++)
        buffer_printf(out, "  upstream_protocol %s\n",
                      m->upstream_protocols[j].name ? m->upstream_protocols[j].name : "?");
    for (j = 0; j < m->nsecret_providers; j++)
        buffer_printf(out, "  secret_provider %s\n",
                      m->secret_providers[j].name ? m->secret_providers[j].name : "?");
    if (m->has_wt)
        buffer_printf(out, "  wt %s\n", m->wt.name ? m->wt.name : "handler");
}

int mf_modules_admin_info(Buffer *out, const char *name) {
    MfModSet *set = g_active;
    unsigned i;
    if (!out || !name) return -1;
    if (!set) return -1;
    for (i = 0; i < set->nmods; i++) {
        Module *m = &set->mods[i];
        if (strcmp(m->name, name) != 0 && strcmp(m->id, name) != 0) continue;
        admin_format_module_info(out, m);
        return 0;
    }
    return -1;
}

int mf_modules_admin_list_json(Buffer *out) {
    MfModSet *set = g_active;
    unsigned i;
    size_t j;
    if (!out) return -1;
    buffer_puts(out, "[");
    if (set) {
        for (i = 0; i < set->nmods; i++) {
            Module *m = &set->mods[i];
            if (i) buffer_puts(out, ",");
            buffer_puts(out, "{\"name\":");
            json_escape_buf(out, m->name);
            buffer_puts(out, ",\"id\":");
            json_escape_buf(out, m->id);
            buffer_puts(out, ",\"version\":");
            json_escape_buf(out, m->version);
            buffer_puts(out, ",\"sha256\":");
            json_escape_buf(out, m->sha256);
            buffer_printf(out,
                          ",\"abi_major\":%u,\"abi_minor\":%u,\"flags\":%u,"
                          "\"wt\":%s,\"configured\":%s,\"filters\":[",
                          MF_ABI_MAJOR,
                          (unsigned)(m->desc ? m->desc->abi_minor : 0),
                          (unsigned)(m->desc ? m->desc->flags : 0),
                          m->has_wt ? "true" : "false",
                          m->has_block ? "true" : "false");
            for (j = 0; j < m->nfilters; j++) {
                ModFilter *f = &m->filters[j];
                unsigned s, sites = 0;
                for (s = 0; s < MF_MAX_SITES; s++) if (f->active[s]) sites++;
                if (j) buffer_puts(out, ",");
                buffer_puts(out, "{\"name\":");
                json_escape_buf(out, f->ops.name ? f->ops.name : "?");
                buffer_printf(out,
                              ",\"priority\":%d,\"flags\":%u,"
                              "\"phases_mask\":%u,\"sites\":%u}",
                              f->ops.priority, f->ops.flags, f->ops.phases,
                              sites);
            }
            buffer_puts(out, "],\"codecs\":[");
            for (j = 0; j < m->ncodecs; j++) {
                if (j) buffer_puts(out, ",");
                json_escape_buf(out, m->codecs[j].name);
            }
            buffer_puts(out, "],\"crypto\":[");
            for (j = 0; j < m->ncryptos; j++) {
                if (j) buffer_puts(out, ",");
                json_escape_buf(out, m->cryptos[j].name);
            }
            buffer_puts(out, "],\"lb_policies\":[");
            for (j = 0; j < m->nlb_policies; j++) {
                if (j) buffer_puts(out, ",");
                json_escape_buf(out, m->lb_policies[j].name);
            }
            buffer_puts(out, "],\"cache_stores\":[");
            for (j = 0; j < m->ncache_stores; j++) {
                if (j) buffer_puts(out, ",");
                json_escape_buf(out, m->cache_stores[j].name);
            }
            buffer_puts(out, "],\"cache_policies\":[");
            for (j = 0; j < m->ncache_policies; j++) {
                if (j) buffer_puts(out, ",");
                json_escape_buf(out, m->cache_policies[j].name);
            }
            buffer_puts(out, "],\"session_stores\":[");
            for (j = 0; j < m->nsession_stores; j++) {
                if (j) buffer_puts(out, ",");
                json_escape_buf(out, m->session_stores[j].name);
            }
            buffer_puts(out, "],\"upstream_protocols\":[");
            for (j = 0; j < m->nupstream_protocols; j++) {
                if (j) buffer_puts(out, ",");
                json_escape_buf(out, m->upstream_protocols[j].name);
            }
            buffer_puts(out, "],\"secret_providers\":[");
            for (j = 0; j < m->nsecret_providers; j++) {
                if (j) buffer_puts(out, ",");
                json_escape_buf(out, m->secret_providers[j].name);
            }
            buffer_puts(out, "]}");
        }
    }
    buffer_puts(out, "]");
    return 0;
}

static int manifest_name_of(const char *path, char *name, size_t cap) {
    char mpath[1100], line[512];
    FILE *f;
    snprintf(mpath, sizeof(mpath), "%s.manifest", path);
    f = fopen(mpath, "r");
    if (!f) return -1;
    while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line);
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
        if (!strncmp(line, "name=", 5) && line[5]) {
            size_t nl = strlen(line + 5);
            if (nl >= cap) nl = cap - 1;
            memcpy(name, line + 5, nl);
            name[nl] = 0;
            fclose(f);
            return 0;
        }
    }
    fclose(f);
    return -1;
}

static void infer_module_name(const char *path, char *name, size_t cap) {
    const char *base = strrchr(path, '/');
    size_t n;
    base = base ? base + 1 : path;
    if (!strncmp(base, "libarremon_mod_", 14)) base += 14;
    snprintf(name, cap, "%s", base);
    n = strlen(name);
    if (n > 3 && !strcmp(name + n - 3, ".so")) name[n - 3] = 0;
}

int mf_modules_admin_validate(const Config *cfg, const char *path,
                              Buffer *out, char *err, size_t errlen) {
    char name[128] = "";
    Module mod;
    if (!cfg || !path || !*path) {
        if (err && errlen) snprintf(err, errlen, "module validate requires a path");
        return -1;
    }
    if (!file_exists_regular(path)) {
        if (err && errlen) snprintf(err, errlen, "module file not found: %s", path);
        return -1;
    }
    if (manifest_name_of(path, name, sizeof(name)) != 0)
        infer_module_name(path, name, sizeof(name));
    memset(&mod, 0, sizeof(mod));
    if (load_one_module_file(cfg, path, name, &mod, err, errlen))
        return -1;
    if (out) {
        buffer_printf(out,
                      "OK module %s version=%s id=%s filters=%u codecs=%u "
                      "crypto=%u wt=%d\n",
                      mod.name, mod.version, mod.id, mod.nfilters,
                      mod.ncodecs, mod.ncryptos, mod.has_wt);
        admin_format_module_info(out, &mod);
    }
    destroy_module(&mod);
    return 0;
}

int mf_modules_admin_state(const char *name) {
    MfModSet *set = g_active;
    unsigned i;
    if (!name || !*name) return 0;
    if (!set) return 0;
    for (i = 0; i < set->nmods; i++) {
        Module *m = &set->mods[i];
        if (!strcmp(m->name, name) || !strcmp(m->id, name))
            return m->has_block ? 2 : 1;
    }
    return 0;
}

int mf_modules_admin_prepare_path(const Config *cfg, const char *path,
                                  char *out_path, size_t path_cap,
                                  char *name, size_t name_cap,
                                  char *sha, size_t sha_cap,
                                  char *err, size_t errlen) {
    char resolved[PATH_MAX];
    char mname[MF_CTL_ADMIN_MOD_NAME];
    char hex[65];
    if (!cfg || !path || !*path) {
        if (err && errlen) snprintf(err, errlen, "module path is required");
        return -1;
    }
    if (!realpath(path, resolved)) {
        if (err && errlen) snprintf(err, errlen, "module file not found: %s", path);
        return -1;
    }
    if (strlen(resolved) >= MF_PATH_LEN || (out_path && path_cap &&
                                            strlen(resolved) >= path_cap)) {
        if (err && errlen) snprintf(err, errlen, "module path too long: %s", path);
        return -1;
    }
    if (!file_exists_regular(resolved)) {
        if (err && errlen) snprintf(err, errlen, "module file not found: %s", path);
        return -1;
    }
    if (manifest_name_of(resolved, mname, sizeof(mname)) != 0)
        infer_module_name(resolved, mname, sizeof(mname));
    if (!mname[0] || strlen(mname) >= MF_CTL_ADMIN_MOD_NAME) {
        if (err && errlen) snprintf(err, errlen, "invalid module name for %s", path);
        return -1;
    }
    if (sha256_file_hex(resolved, hex)) {
        if (err && errlen) snprintf(err, errlen, "cannot read module file: %s", path);
        return -1;
    }
    if (verify_module_manifest(cfg, resolved, mname, hex, err, errlen))
        return -1;
    if (name && name_cap) snprintf(name, name_cap, "%s", mname);
    if (sha && sha_cap) snprintf(sha, sha_cap, "%s", hex);
    if (out_path && path_cap) snprintf(out_path, path_cap, "%s", resolved);
    return 0;
}


/* ---------------- WebTransport handler bridge ---------------- */

void mf_modules_set_wt_adapter(const MfWtAdapter *a) {
    if (a) { g_wt_adapter = *a; g_wt_adapter_set = 1; }
}

int mf_modules_wt_active(void) {
    MfModSet *set = g_active;
    unsigned i;
    if (!set) return 0;
    for (i = 0; i < set->nmods; i++)
        if (set->mods[i].has_block && set->mods[i].has_wt) return 1;
    return 0;
}

void mf_modules_wt_on_stream(uint64_t session_id, uint64_t stream_id,
                             int is_uni, const unsigned char *data, size_t len,
                             int fin) {
    MfModSet *set = g_active;
    unsigned i;
    if (!set) return;
    for (i = 0; i < set->nmods; i++) {
        Module *m = &set->mods[i];
        if (!m->has_block || !m->has_wt || !m->wt.on_stream) continue;
        g_current_mod = m;
        m->wt.on_stream(m->ctx, session_id, stream_id, is_uni, data, len, fin);
        g_current_mod = NULL;
    }
}

void mf_modules_wt_on_datagram(uint64_t session_id, const unsigned char *data,
                               size_t len) {
    MfModSet *set = g_active;
    unsigned i;
    if (!set) return;
    for (i = 0; i < set->nmods; i++) {
        Module *m = &set->mods[i];
        if (!m->has_block || !m->has_wt || !m->wt.on_datagram) continue;
        g_current_mod = m;
        m->wt.on_datagram(m->ctx, session_id, data, len);
        g_current_mod = NULL;
    }
}
