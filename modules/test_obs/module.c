/* Fixture module exercising v1.7 host observability APIs: SHM arena,
 * shared metrics, trace context/spans and audit JSONL.
 *
 * Routes under /obs:
 *   /obs/state      shared SHM counter (spinlock protected)
 *   /obs/alloctest  arena alloc/free/reuse/exhaustion checks
 *   /obs/metrics    counter +1, gauge set 7.5, histogram observe 0.02s
 *   /obs/trace      trace context + child span summary
 *   /obs/inject     inject traceparent upstream and continue to proxy route
 *   /obs/audit      write one audit JSONL event
 */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    const mf_host_api *host;
    int mc, mg, mh;
} Ctx;

typedef struct {
    uint32_t lock;
    uint64_t requests;
    uint64_t bytes;
    char last[64];
} SharedObs;

static void ensure_metrics(Ctx *c) {
    if (c->mc < 0)
        c->mc = c->host->metric_register(
            "obs_requests_total", MF_METRIC_COUNTER,
            "module=test_obs,kind=request", "Test observability requests");
    if (c->mg < 0)
        c->mg = c->host->metric_register(
            "obs_last_value", MF_METRIC_GAUGE, "module=test_obs",
            "Test observability gauge");
    if (c->mh < 0)
        c->mh = c->host->metric_register(
            "obs_latency_seconds", MF_METRIC_HISTOGRAM,
            "module=test_obs,op=hook", "Test observability latency");
}

static SharedObs *shared_state(mf_module *m, const mf_host_api *host) {
    long off = 0;
    size_t len = 0;
    SharedObs *st;
    if (host->kv_get(m, "test_obs", "arena_off", &off, sizeof(off), &len) ==
            MF_STATUS_OK && len == sizeof(off) && off > 0) {
        st = (SharedObs *)host->shm_ptr(off);
        if (st) return st;
    }
    st = (SharedObs *)host->shm_alloc(sizeof(*st));
    if (!st) return NULL;
    st->lock = 0;
    st->requests = 0;
    st->bytes = 0;
    st->last[0] = 0;
    off = host->shm_offset(st);
    if (off > 0)
        (void)host->kv_set(m, "test_obs", "arena_off", &off, sizeof(off), 0);
    return st;
}

static void respond_text(const mf_host_api *host, mf_request *req,
                         const char *body) {
    host->req_respond(req, 200, "text/plain; charset=utf-8", body,
                      strlen(body));
}

static mf_flow on_request(mf_module *m, mf_site_cfg *cfg, mf_request *req) {
    Ctx *c = (Ctx *)m;
    const mf_host_api *host = c->host;
    const char *path = host->req_path(req);
    char body[2048];
    (void)cfg;
    if (!path) return MF_FLOW_CONTINUE;
    if (!strncmp(path, "/obs/inject", 11)) {
        mf_trace_context tc;
        if (host->trace_context(req, &tc) == 0)
            (void)host->trace_inject_upstream(req, &tc);
        return MF_FLOW_CONTINUE;
    }
    if (strncmp(path, "/obs", 4) != 0) return MF_FLOW_CONTINUE;
    if (!strcmp(path, "/obs/state")) {
        SharedObs *st = shared_state(m, host);
        uint64_t n = 0;
        if (!st) {
            snprintf(body, sizeof(body), "shm_error=1\n");
        } else {
            char last[64];
            host->shm_lock(&st->lock);
            st->requests++;
            n = st->requests;
            st->bytes += 17;
            snprintf(st->last, sizeof(st->last), "pid=%d", (int)getpid());
            memcpy(last, st->last, sizeof(last));
            host->shm_unlock(&st->lock);
            snprintf(body, sizeof(body),
                     "shm_size=%zu\nshm_used=%zu\nrequests=%llu\nlast=%s\n",
                     host->shm_size(), host->shm_used(),
                     (unsigned long long)n, last);
        }
        respond_text(host, req, body);
        return MF_FLOW_DENY;
    }
    if (!strcmp(path, "/obs/alloctest")) {
        size_t total = host->shm_size();
        size_t used0 = host->shm_used();
        unsigned char *a = (unsigned char *)host->shm_alloc(1024);
        unsigned char *b = (unsigned char *)host->shm_alloc(2048);
        unsigned char *d = NULL;
        long off1 = a ? host->shm_offset(a) : -1;
        long off3 = -1;
        int pattern_ok = 0, reused = 0, oversize_null = 0, free_ok = 0;
        if (a) {
            size_t i;
            int ok = 1;
            for (i = 0; i < 1024; i++) a[i] = (unsigned char)(i * 7 + 1);
            for (i = 0; i < 1024; i++)
                if (a[i] != (unsigned char)(i * 7 + 1)) ok = 0;
            pattern_ok = ok;
            free_ok = host->shm_free(a) == 0;
        }
        if (b) {
            size_t i;
            for (i = 0; i < 2048; i++) b[i] = (unsigned char)(i * 3 + 2);
            d = (unsigned char *)host->shm_alloc(1024);
            if (d) off3 = host->shm_offset(d);
        }
        reused = (a && d && host->shm_ptr(off1) == (void *)a && off1 > 0 &&
                  off3 == off1);
        oversize_null = host->shm_alloc(total + 1) == NULL;
        if (d) host->shm_free(d);
        if (b) host->shm_free(b);
        snprintf(body, sizeof(body),
                 "shm_size=%zu\nused0=%zu\nused_after=%zu\npattern_ok=%d\n"
                 "free_ok=%d\nreused=%d\noversize_null=%d\noff1=%ld\noff3=%ld\n",
                 total, used0, host->shm_used(), pattern_ok, free_ok, reused,
                 oversize_null, off1, off3);
        respond_text(host, req, body);
        return MF_FLOW_DENY;
    }
    if (!strcmp(path, "/obs/metrics")) {
        double v = -1.0;
        ensure_metrics(c);
        if (c->mc >= 0) host->metric_add(c->mc, 1.0);
        if (c->mg >= 0) host->metric_set(c->mg, 7.5);
        if (c->mh >= 0) host->metric_observe(c->mh, 0.02);
        if (c->mc >= 0) host->metric_get(c->mc, &v);
        snprintf(body, sizeof(body),
                 "ids=%d,%d,%d\ncounter=%g\npillar=%d\n",
                 c->mc, c->mg, c->mh, v, 42);
        respond_text(host, req, body);
        return MF_FLOW_DENY;
    }
    if (!strcmp(path, "/obs/trace")) {
        mf_trace_context tc;
        mf_trace_span sp, got;
        char tp[80] = "";
        int okc = host->trace_context(req, &tc) == 0;
        int oks = host->trace_span_start(req, "fixture.child", &sp) == 0;
        int oke = oks ? host->trace_span_end(req, &sp, 0) == 0 : 0;
        int cnt = host->trace_span_count(req);
        int okg = host->trace_span_get(req, 0, &got) == 0;
        if (okc) host->trace_format(&tc, tp, sizeof(tp));
        snprintf(body, sizeof(body),
                 "okc=%d\noks=%d\noke=%d\nokg=%d\n"
                 "trace_id=%s\nspan_id=%s\nparent_id=%s\nflags=%u\n"
                 "tracestate=%s\ntraceparent=%s\n"
                 "span_count=%d\nspan_name=%s\nspan_id2=%s\nspan_parent=%s\n"
                 "span_ms_ok=%d\n",
                 okc, oks, oke, okg, tc.trace_id, tc.span_id,
                 tc.parent_span_id, (unsigned)tc.flags, tc.tracestate, tp,
                 cnt, okg ? got.name : "", okg ? got.span_id : "",
                 okg ? got.parent_span_id : "",
                 okg && got.end_ms >= got.start_ms ? 1 : 0);
        respond_text(host, req, body);
        return MF_FLOW_DENY;
    }
    if (!strcmp(path, "/obs/audit")) {
        int r = host->audit_event(m, req, "obs_event", "hello-audit");
        snprintf(body, sizeof(body), "audited=%d\n", r == 0 ? 1 : 0);
        respond_text(host, req, body);
        return MF_FLOW_DENY;
    }
    respond_text(host, req, "unknown_obs=1\n");
    return MF_FLOW_DENY;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    Ctx *c = calloc(1, sizeof(*c));
    mf_filter_ops ops;
    if (!c) return MF_STATUS_ERR;
    c->host = host;
    c->mc = c->mg = c->mh = -1;
    ensure_metrics(c);
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "obs";
    ops.phases = MF_FILTER_PHASE_REQUEST;
    ops.priority = 100;
    ops.on_request = on_request;
    if (host->register_filter((mf_module *)c, &ops, err) != MF_STATUS_OK) {
        free(c);
        return MF_STATUS_ERR;
    }
    *out = (mf_module *)c;
    return MF_STATUS_OK;
}

static void mod_shutdown(mf_module *m) { free(m); }

static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.arremon.test.obs", .name = "test_obs", .version = "1.0.0",
    .description = "fixture for SHM arena, metrics, trace and audit host APIs",
    .license = "MIT", .flags = 0, .init = mod_init,
    .shutdown = mod_shutdown, .configure = NULL
};

MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj,
                                                   uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
