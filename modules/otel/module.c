/* OpenTelemetry metrics exporter module (OTLP/HTTP JSON).
 * Counts requests/errors/bytes/latency via the LOG hook and posts metrics to
 * an OTLP/HTTP collector from a background thread. Never blocks the event
 * loop: export runs outside request hooks. */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <pthread.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../common/modcfg.h"

typedef struct {
    const mf_host_api *host;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    pthread_t thr;
    int thr_started, stop;
    char endpoint[768];
    char service[128];
    int interval_ms;
    int timeout_ms;
    uint64_t requests, errors, bytes, latency_us;
    uint64_t exports, export_errors;
} Otel;
typedef struct { const mf_host_api *host; } Ctx;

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
        if (!o->endpoint[0]) continue;
        {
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
    }
    return NULL;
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
        else if (!strcmp(a[0], "service_name")) snprintf(o->service, sizeof(o->service), "%s", a[1]);
        else if (!strcmp(a[0], "interval_ms")) o->interval_ms = atoi(a[1]);
        else if (!strcmp(a[0], "timeout_ms")) o->timeout_ms = atoi(a[1]);
        else if (err) { snprintf(err->message, sizeof(err->message), "otel: unknown directive %s", a[0]); return MF_STATUS_ERR; }
    }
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
    (void)cfg; (void)req;
    pthread_mutex_lock(&o->lock);
    o->requests++;
    if (status >= 400) o->errors++;
    o->bytes += bytes;
    o->latency_us += latency_us;
    pthread_mutex_unlock(&o->lock);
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
    .id = "org.arremon.otel", .name = "otel", .version = "1.0.0",
    .description = "OpenTelemetry OTLP/HTTP JSON metrics exporter",
    .license = "Apache-2.0", .init = mod_init, .shutdown = mod_shutdown,
    .configure = mod_configure
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
