/* OpenTelemetry metrics and traces exporter module (OTLP/HTTP JSON).
 * Counts requests/errors/bytes/latency via the LOG hook and captures a server
 * span (plus module-created child spans) from the request trace context, then
 * posts metrics to /v1/metrics and spans to /v1/traces from a background
 * thread. Never blocks the event loop: export runs outside request hooks. */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <pthread.h>
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../common/modcfg.h"

#define OTEL_SPAN_QUEUE 128
#define OTEL_SPAN_EXPORT_MAX 64

typedef struct {
    char trace_id[MF_TRACE_ID_LEN + 1];
    char span_id[MF_TRACE_SPAN_LEN + 1];
    char parent_span_id[MF_TRACE_SPAN_LEN + 1];
    char name[64];
    char method[16];
    char path[256];
    uint64_t start_ns;
    uint64_t end_ns;
    uint64_t bytes;
    int span_kind;   /* OTLP SpanKind: 1 internal, 2 server */
    int status_code; /* OTLP Status: 1 ok, 2 error */
    int http_status;
    int has_http;
} OtelSpan;

typedef struct {
    const mf_host_api *host;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    pthread_t thr;
    int thr_started, stop;
    char endpoint[768];
    char traces_endpoint[768];
    int traces_explicit;
    char service[128];
    int interval_ms;
    int timeout_ms;
    uint64_t requests, errors, bytes, latency_us;
    uint64_t exports, export_errors;
    OtelSpan spans[OTEL_SPAN_QUEUE];
    unsigned span_head, span_count;
    uint64_t span_drops, trace_exports, trace_export_errors;
} Otel;
typedef struct { const mf_host_api *host; } Ctx;

/* ---- growable JSON builder (module thread / background thread) ---- */
typedef struct {
    char *data;
    size_t len, cap;
    int oom;
} OtelStr;

static void ostr_reserve(OtelStr *s, size_t extra) {
    size_t need, nc;
    char *p;
    if (s->oom) return;
    need = s->len + extra + 1;
    if (need <= s->cap) return;
    nc = s->cap ? s->cap * 2 : 4096;
    while (nc < need) nc *= 2;
    p = realloc(s->data, nc);
    if (!p) { s->oom = 1; return; }
    s->data = p;
    s->cap = nc;
}

static void ostr_putn(OtelStr *s, const char *p, size_t n) {
    ostr_reserve(s, n);
    if (s->oom) return;
    if (n) memcpy(s->data + s->len, p, n);
    s->len += n;
    s->data[s->len] = 0;
}

static void ostr_puts(OtelStr *s, const char *p) {
    ostr_putn(s, p, strlen(p));
}

static void ostr_putf(OtelStr *s, const char *fmt, ...) {
    char tmp[512];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) { s->oom = 1; return; }
    if ((size_t)n >= sizeof(tmp)) n = (int)sizeof(tmp) - 1;
    ostr_putn(s, tmp, (size_t)n);
}

static void ostr_json(OtelStr *s, const char *p) {
    const unsigned char *q = (const unsigned char *)(p ? p : "");
    ostr_putn(s, "\"", 1);
    for (; *q; q++) {
        unsigned char c = *q;
        if (c == '"') ostr_putn(s, "\\\"", 2);
        else if (c == '\\') ostr_putn(s, "\\\\", 2);
        else if (c == '\n') ostr_putn(s, "\\n", 2);
        else if (c == '\r') ostr_putn(s, "\\r", 2);
        else if (c == '\t') ostr_putn(s, "\\t", 2);
        else if (c < 0x20) {
            char ub[8];
            snprintf(ub, sizeof(ub), "\\u%04x", c);
            ostr_putn(s, ub, 6);
        } else {
            char ch = (char)c;
            ostr_putn(s, &ch, 1);
        }
    }
    ostr_putn(s, "\"", 1);
}

/* ---- trace span queue ---- */

static void otel_push_span(Otel *o, const OtelSpan *sp) {
    unsigned tail;
    pthread_mutex_lock(&o->lock);
    if (o->span_count >= OTEL_SPAN_QUEUE) {
        o->span_drops++;
        pthread_mutex_unlock(&o->lock);
        return;
    }
    tail = (o->span_head + o->span_count) % OTEL_SPAN_QUEUE;
    o->spans[tail] = *sp;
    o->span_count++;
    pthread_mutex_unlock(&o->lock);
}

static void otel_capture_spans(Otel *o, mf_request *req, int status,
                               size_t bytes, uint64_t latency_us) {
    mf_trace_context tc;
    OtelSpan sp;
    const char *method, *path;
    struct timespec now;
    uint64_t mono_now, wall_ns;
    int cnt, i;
    if (!o->traces_endpoint[0] || !req || !o->host->trace_context ||
        !o->host->trace_span_count || !o->host->trace_span_get)
        return;
    memset(&tc, 0, sizeof(tc));
    tc.size = sizeof(tc);
    tc.version = 1;
    if (o->host->trace_context(req, &tc) != 0 || !tc.valid) return;
    if (!(tc.flags & 1u)) return; /* unsampled */
    clock_gettime(CLOCK_REALTIME, &now);
    wall_ns = (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
    mono_now = o->host->mono_ms ? o->host->mono_ms() : 0;
    method = o->host->req_method ? o->host->req_method(req) : "";
    path = o->host->req_path ? o->host->req_path(req) : "";
    if (!method) method = "";
    if (!path) path = "";
    memset(&sp, 0, sizeof(sp));
    snprintf(sp.trace_id, sizeof(sp.trace_id), "%s", tc.trace_id);
    snprintf(sp.span_id, sizeof(sp.span_id), "%s", tc.span_id);
    snprintf(sp.parent_span_id, sizeof(sp.parent_span_id), "%s",
             tc.parent_span_id);
    snprintf(sp.name, sizeof(sp.name), "HTTP %.15s %.40s", method, path);
    snprintf(sp.method, sizeof(sp.method), "%s", method);
    snprintf(sp.path, sizeof(sp.path), "%s", path);
    sp.end_ns = wall_ns;
    sp.start_ns = wall_ns > latency_us * 1000ULL
        ? wall_ns - latency_us * 1000ULL : wall_ns;
    sp.bytes = bytes;
    sp.span_kind = 2; /* SPAN_KIND_SERVER */
    sp.status_code = status >= 500 ? 2 : 1;
    sp.http_status = status;
    sp.has_http = 1;
    otel_push_span(o, &sp);
    cnt = o->host->trace_span_count(req);
    if (cnt > 8) cnt = 8;
    for (i = 0; i < cnt; i++) {
        mf_trace_span cs;
        memset(&cs, 0, sizeof(cs));
        cs.size = sizeof(cs);
        cs.version = 1;
        if (o->host->trace_span_get(req, (unsigned)i, &cs) != 0 || !cs.valid)
            continue;
        memset(&sp, 0, sizeof(sp));
        snprintf(sp.trace_id, sizeof(sp.trace_id), "%s", cs.trace_id);
        snprintf(sp.span_id, sizeof(sp.span_id), "%s", cs.span_id);
        snprintf(sp.parent_span_id, sizeof(sp.parent_span_id), "%s",
                 cs.parent_span_id);
        snprintf(sp.name, sizeof(sp.name), "%s", cs.name);
        sp.span_kind = 1; /* SPAN_KIND_INTERNAL */
        sp.status_code = cs.status != 0 ? 2 : 1;
        if (mono_now) {
            uint64_t end_mono = cs.end_ms ? cs.end_ms : cs.start_ms;
            if (end_mono >= mono_now) end_mono = mono_now;
            sp.end_ns = wall_ns - (mono_now - end_mono) * 1000000ULL;
            if (cs.start_ms >= mono_now) sp.start_ns = wall_ns;
            else sp.start_ns = wall_ns - (mono_now - cs.start_ms) * 1000000ULL;
            if (sp.start_ns > sp.end_ns) sp.start_ns = sp.end_ns;
        } else {
            sp.start_ns = sp.end_ns = wall_ns;
        }
        otel_push_span(o, &sp);
    }
}

static int otel_export_traces(Otel *o) {
    OtelSpan batch[OTEL_SPAN_EXPORT_MAX];
    OtelStr s;
    unsigned n, i;
    mf_http_response resp;
    mf_error err;
    const char *hdrs[2];
    int ok = 0;
    if (!o->traces_endpoint[0]) return 0;
    pthread_mutex_lock(&o->lock);
    n = o->span_count;
    if (n > OTEL_SPAN_EXPORT_MAX) n = OTEL_SPAN_EXPORT_MAX;
    for (i = 0; i < n; i++)
        batch[i] = o->spans[(o->span_head + i) % OTEL_SPAN_QUEUE];
    pthread_mutex_unlock(&o->lock);
    if (n == 0) return 0;
    memset(&s, 0, sizeof(s));
    ostr_puts(&s, "{\"resourceSpans\":[{\"resource\":{\"attributes\":["
                  "{\"key\":\"service.name\",\"value\":{\"stringValue\":");
    ostr_json(&s, o->service);
    ostr_puts(&s, "}}]},\"scopeSpans\":[{\"scope\":{\"name\":"
                  "\"arremon.modules.otel\",\"version\":\"1.0.0\"},"
                  "\"spans\":[");
    for (i = 0; i < n; i++) {
        const OtelSpan *sp = &batch[i];
        if (i) ostr_puts(&s, ",");
        ostr_puts(&s, "{\"traceId\":");
        ostr_json(&s, sp->trace_id);
        ostr_puts(&s, ",\"spanId\":");
        ostr_json(&s, sp->span_id);
        if (sp->parent_span_id[0]) {
            ostr_puts(&s, ",\"parentSpanId\":");
            ostr_json(&s, sp->parent_span_id);
        }
        ostr_puts(&s, ",\"name\":");
        ostr_json(&s, sp->name);
        ostr_putf(&s,
                  ",\"kind\":%d,\"startTimeUnixNano\":\"%llu\","
                  "\"endTimeUnixNano\":\"%llu\",\"attributes\":[",
                  sp->span_kind, (unsigned long long)sp->start_ns,
                  (unsigned long long)sp->end_ns);
        if (sp->has_http) {
            ostr_puts(&s, "{\"key\":\"http.request.method\",\"value\":"
                          "{\"stringValue\":");
            ostr_json(&s, sp->method);
            ostr_puts(&s, "}},{\"key\":\"url.path\",\"value\":"
                          "{\"stringValue\":");
            ostr_json(&s, sp->path);
            ostr_putf(&s, "}},{\"key\":\"http.response.status_code\","
                          "\"value\":{\"intValue\":\"%d\"}}", sp->http_status);
            ostr_putf(&s, ",{\"key\":\"http.response.body.size\","
                          "\"value\":{\"intValue\":\"%llu\"}}",
                      (unsigned long long)sp->bytes);
        }
        ostr_putf(&s, "],\"status\":{\"code\":%d}}", sp->status_code);
    }
    ostr_puts(&s, "]}]}]}");
    if (s.oom) {
        free(s.data);
        pthread_mutex_lock(&o->lock);
        o->trace_export_errors++;
        pthread_mutex_unlock(&o->lock);
        return -1;
    }
    hdrs[0] = "Content-Type: application/json";
    hdrs[1] = "Accept: application/json";
    memset(&resp, 0, sizeof(resp));
    memset(&err, 0, sizeof(err));
    if (o->host->http_request("POST", o->traces_endpoint, hdrs, 2, s.data,
                              s.len, (uint32_t)o->timeout_ms, &resp,
                              &err) == MF_STATUS_OK &&
        resp.status >= 200 && resp.status < 300)
        ok = 1;
    o->host->http_response_free(&resp);
    free(s.data);
    pthread_mutex_lock(&o->lock);
    if (ok) {
        o->trace_exports++;
        if (o->span_count >= n) {
            o->span_head = (o->span_head + n) % OTEL_SPAN_QUEUE;
            o->span_count -= n;
        } else {
            o->span_head = 0;
            o->span_count = 0;
        }
    } else {
        o->trace_export_errors++;
    }
    pthread_mutex_unlock(&o->lock);
    return ok ? 0 : -1;
}

static void *otel_thread(void *arg) {
    Otel *o = (Otel *)arg;
    struct timespec ts;
    while (1) {
        uint64_t reqs, errs, bytes, lat, exports, eerr;
        int stop;
        pthread_mutex_lock(&o->lock);
        if (o->interval_ms > 0) {
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += (long)(o->interval_ms % 1000) * 1000000L;
            ts.tv_sec += o->interval_ms / 1000 + ts.tv_nsec / 1000000000L;
            ts.tv_nsec %= 1000000000L;
            while (!o->stop) {
                int rc = pthread_cond_timedwait(&o->cond, &o->lock, &ts);
                if (rc == ETIMEDOUT) break;
            }
        }
        stop = o->stop;
        reqs = o->requests; errs = o->errors; bytes = o->bytes; lat = o->latency_us;
        exports = o->exports; eerr = o->export_errors;
        pthread_mutex_unlock(&o->lock);
        if (stop) break;
        if (o->endpoint[0]) {
            struct timespec now;
            char *body;
            size_t bcap = 4096;
            uint64_t ns;
            mf_http_response resp;
            mf_error err;
            const char *hdrs[2];
            char ctype[64];
            const char *bodyp;
            clock_gettime(CLOCK_REALTIME, &now);
            ns = (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
            body = malloc(bcap);
            if (!body) continue;
            snprintf(body, bcap,
                "{\"resourceMetrics\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":\"%s\"}}]},"
                "\"scopeMetrics\":[{\"scope\":{\"name\":\"arremon.modules.otel\",\"version\":\"1.0.0\"},\"metrics\":["
                "{\"name\":\"arremon_requests_total\",\"sum\":{\"aggregationTemporality\":2,\"isMonotonic\":true,\"dataPoints\":[{\"asInt\":\"%llu\",\"timeUnixNano\":\"%llu\"}]}},"
                "{\"name\":\"arremon_errors_total\",\"sum\":{\"aggregationTemporality\":2,\"isMonotonic\":true,\"dataPoints\":[{\"asInt\":\"%llu\",\"timeUnixNano\":\"%llu\"}]}},"
                "{\"name\":\"arremon_bytes_out_total\",\"sum\":{\"aggregationTemporality\":2,\"isMonotonic\":true,\"dataPoints\":[{\"asInt\":\"%llu\",\"timeUnixNano\":\"%llu\"}]}},"
                "{\"name\":\"arremon_request_duration_us_total\",\"sum\":{\"aggregationTemporality\":2,\"isMonotonic\":true,\"dataPoints\":[{\"asInt\":\"%llu\",\"timeUnixNano\":\"%llu\"}]}},"
                "{\"name\":\"arremon_otel_exports_total\",\"sum\":{\"aggregationTemporality\":2,\"isMonotonic\":true,\"dataPoints\":[{\"asInt\":\"%llu\",\"timeUnixNano\":\"%llu\"}]}},"
                "{\"name\":\"arremon_otel_export_errors_total\",\"sum\":{\"aggregationTemporality\":2,\"isMonotonic\":true,\"dataPoints\":[{\"asInt\":\"%llu\",\"timeUnixNano\":\"%llu\"}]}}"
                "]}]}]}",
                o->service, (unsigned long long)reqs, (unsigned long long)ns,
                (unsigned long long)errs, (unsigned long long)ns,
                (unsigned long long)bytes, (unsigned long long)ns,
                (unsigned long long)lat, (unsigned long long)ns,
                (unsigned long long)exports, (unsigned long long)ns,
                (unsigned long long)eerr, (unsigned long long)ns);
            snprintf(ctype, sizeof(ctype), "Content-Type: application/json");
            hdrs[0] = ctype; hdrs[1] = "Accept: application/json";
            memset(&resp, 0, sizeof(resp)); memset(&err, 0, sizeof(err));
            bodyp = body;
            if (o->host->http_request("POST", o->endpoint, hdrs, 2, bodyp,
                                      strlen(body), (uint32_t)o->timeout_ms,
                                      &resp, &err) == MF_STATUS_OK &&
                resp.status >= 200 && resp.status < 300) {
                pthread_mutex_lock(&o->lock); o->exports++; pthread_mutex_unlock(&o->lock);
            } else {
                pthread_mutex_lock(&o->lock); o->export_errors++; pthread_mutex_unlock(&o->lock);
            }
            o->host->http_response_free(&resp);
            free(body);
        }
        if (o->traces_endpoint[0]) (void)otel_export_traces(o);
    }
    return NULL;
}

static void otel_derive_traces_endpoint(Otel *o) {
    static const char suffix[] = "/v1/metrics";
    static const char traces[] = "/v1/traces";
    size_t elen, slen = sizeof(suffix) - 1;
    if (o->traces_explicit) return;
    o->traces_endpoint[0] = 0;
    elen = strlen(o->endpoint);
    if (elen > slen && !strcmp(o->endpoint + elen - slen, suffix)) {
        size_t plen = elen - slen;
        if (plen + sizeof(traces) <= sizeof(o->traces_endpoint)) {
            memcpy(o->traces_endpoint, o->endpoint, plen);
            memcpy(o->traces_endpoint + plen, traces, sizeof(traces));
        }
    }
}

static mf_status mod_configure(mf_module *m, uint32_t scope_index,
                               const char *text, size_t len, mf_error *err) {
    Otel *o = (Otel *)m;
    ModCfg it; char line[1024];
    (void)scope_index;
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[4]; int n = modcfg_split(line, a, 4);
        if (n < 2) continue;
        if (!strcmp(a[0], "endpoint")) snprintf(o->endpoint, sizeof(o->endpoint), "%s", a[1]);
        else if (!strcmp(a[0], "traces_endpoint")) {
            o->traces_explicit = 1;
            if (!strcmp(a[1], "none") || !strcmp(a[1], "off")) {
                o->traces_endpoint[0] = 0;
            } else {
                snprintf(o->traces_endpoint, sizeof(o->traces_endpoint), "%s", a[1]);
            }
        }
        else if (!strcmp(a[0], "service_name")) snprintf(o->service, sizeof(o->service), "%s", a[1]);
        else if (!strcmp(a[0], "interval_ms")) o->interval_ms = atoi(a[1]);
        else if (!strcmp(a[0], "timeout_ms")) o->timeout_ms = atoi(a[1]);
        else if (err) { snprintf(err->message, sizeof(err->message), "otel: unknown directive %s", a[0]); return MF_STATUS_ERR; }
    }
    otel_derive_traces_endpoint(o);
    if (!o->thr_started) {
        o->thr_started = 1;
        if (pthread_create(&o->thr, NULL, otel_thread, o) != 0) {
            o->thr_started = 0;
            if (err) snprintf(err->message, sizeof(err->message), "otel: thread create failed");
            return MF_STATUS_ERR;
        }
    }
    return MF_STATUS_OK;
}

static void on_log(mf_module *m, mf_site_cfg *cfg, mf_request *req,
                   int status, size_t bytes, uint64_t latency_us) {
    Otel *o = (Otel *)m;
    (void)cfg;
    pthread_mutex_lock(&o->lock);
    o->requests++;
    if (status >= 400) o->errors++;
    o->bytes += bytes;
    o->latency_us += latency_us;
    pthread_mutex_unlock(&o->lock);
    otel_capture_spans(o, req, status, bytes, latency_us);
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    Otel *o = calloc(1, sizeof(*o));
    mf_filter_ops ops;
    if (!o) return MF_STATUS_ERR;
    o->host = host;
    snprintf(o->service, sizeof(o->service), "arremon");
    o->interval_ms = 1000;
    o->timeout_ms = 2000;
    pthread_mutex_init(&o->lock, NULL);
    pthread_cond_init(&o->cond, NULL);
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops); ops.version = 1; ops.name = "otel";
    ops.phases = MF_FILTER_PHASE_LOG; ops.priority = 100;
    ops.on_log = on_log;
    if (host->register_filter((mf_module *)o, &ops, err) != MF_STATUS_OK) { free(o); return MF_STATUS_ERR; }
    *out = (mf_module *)o;
    return MF_STATUS_OK;
}
static void mod_shutdown(mf_module *m) {
    Otel *o = (Otel *)m;
    if (!o) return;
    pthread_mutex_lock(&o->lock);
    o->stop = 1;
    pthread_cond_broadcast(&o->cond);
    pthread_mutex_unlock(&o->lock);
    if (o->thr_started) pthread_join(o->thr, NULL);
    pthread_cond_destroy(&o->cond);
    pthread_mutex_destroy(&o->lock);
    free(o);
}
static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.arremon.otel", .name = "otel", .version = "1.1.0",
    .description = "OpenTelemetry OTLP/HTTP JSON metrics and traces exporter",
    .license = "Apache-2.0", .init = mod_init, .shutdown = mod_shutdown,
    .configure = mod_configure
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
