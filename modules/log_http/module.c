/* HTTP webhook log sink module (P6 ecosystem): observes the LOG phase and
 * forwards bounded JSON request events to an HTTP(S) endpoint from a module
 * background thread using the host blocking HTTP client. Never blocks the
 * event loop; drops events when the queue is full and counts drops/errors.
 *
 * Global module block directives:
 *   endpoint <http://|https://...>   required
 *   timeout_ms <50..60000>           default 2000
 *   queue_size <1..4096>             default 256
 *   header <Name: value>             extra request header (repeatable, max 4)
 */
#define _GNU_SOURCE
#include <minnow/module.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../common/modcfg.h"

#define LOG_HTTP_MAX_HEADERS 4
#define LOG_HTTP_MAX_QUEUE 4096

typedef struct {
    int status;
    uint64_t bytes;
    uint64_t latency_us;
    char method[24];
    char path[256];
    char client[64];
    char host[128];
} LogEvent;

typedef struct {
    const mf_host_api *host;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    pthread_t thr;
    int started;
    int stop;
    char endpoint[768];
    char headers[LOG_HTTP_MAX_HEADERS][512];
    int nheaders;
    int timeout_ms;
    int queue_size;
    LogEvent *ring;
    int head, tail, count;
    uint64_t sent, failed, dropped;
} LogHttp;

static void copy_json_field(char *out, size_t cap, const char *src) {
    size_t o = 0, i;
    if (!src) src = "";
    for (i = 0; src[i] && o + 2 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (o + 2 >= cap) break;
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c == '\n' || c == '\r' || c == '\t') {
            if (o + 2 >= cap) break;
            out[o++] = '\\';
            out[o++] = c == '\n' ? 'n' : (c == '\r' ? 'r' : 't');
        } else if (c >= 0x20) {
            out[o++] = (char)c;
        }
    }
    out[o] = 0;
}

static void *log_http_thread(void *arg) {
    LogHttp *l = (LogHttp *)arg;
    for (;;) {
        LogEvent ev;
        char mbuf[128], pbuf[512], cbuf[192], hbuf[320];
        char body[2048];
        const char *hdrs[LOG_HTTP_MAX_HEADERS + 2];
        const char *ct = "Content-Type: application/json";
        int nheaders = 0, i;
        mf_http_response resp;
        mf_error err;
        pthread_mutex_lock(&l->lock);
        while (!l->count && !l->stop)
            pthread_cond_wait(&l->cond, &l->lock);
        if (!l->count && l->stop) {
            pthread_mutex_unlock(&l->lock);
            break;
        }
        ev = l->ring[l->head];
        l->head = (l->head + 1) % l->queue_size;
        l->count--;
        pthread_mutex_unlock(&l->lock);

        copy_json_field(mbuf, sizeof(mbuf), ev.method);
        copy_json_field(pbuf, sizeof(pbuf), ev.path);
        copy_json_field(cbuf, sizeof(cbuf), ev.client);
        copy_json_field(hbuf, sizeof(hbuf), ev.host);
        snprintf(body, sizeof(body),
                 "{\"module\":\"log_http\",\"method\":\"%s\",\"path\":\"%s\","
                 "\"host\":\"%s\",\"client\":\"%s\",\"status\":%d,"
                 "\"bytes\":%llu,\"latency_us\":%llu}\n",
                 mbuf, pbuf, hbuf, cbuf, ev.status,
                 (unsigned long long)ev.bytes,
                 (unsigned long long)ev.latency_us);
        hdrs[nheaders++] = ct;
        for (i = 0; i < l->nheaders; i++) hdrs[nheaders++] = l->headers[i];
        memset(&resp, 0, sizeof(resp));
        memset(&err, 0, sizeof(err));
        if (l->host->http_request("POST", l->endpoint, hdrs,
                                  (size_t)nheaders, body, strlen(body),
                                  (uint32_t)l->timeout_ms, &resp, &err) ==
                MF_STATUS_OK &&
            resp.status >= 200 && resp.status < 300) {
            pthread_mutex_lock(&l->lock);
            l->sent++;
            pthread_mutex_unlock(&l->lock);
        } else {
            pthread_mutex_lock(&l->lock);
            l->failed++;
            pthread_mutex_unlock(&l->lock);
        }
        l->host->http_response_free(&resp);
    }
    return NULL;
}

static mf_status mod_configure(mf_module *m, uint32_t scope_index,
                               const char *text, size_t len, mf_error *err) {
    LogHttp *l = (LogHttp *)m;
    ModCfg it;
    char line[1024];
    (void)scope_index;
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[96];
        int n = modcfg_split(line, a, 96);
        if (n < 2) {
            if (n == 1 && a[0][0] == '#') continue;
            if (n == 0) continue;
            if (err) snprintf(err->message, sizeof(err->message),
                              "log_http: directive '%s' requires a value", a[0]);
            return MF_STATUS_ERR;
        }
        if (!strcmp(a[0], "endpoint")) {
            if (strncmp(a[1], "http://", 7) && strncmp(a[1], "https://", 8)) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "log_http: endpoint must use http:// or https://");
                return MF_STATUS_ERR;
            }
            snprintf(l->endpoint, sizeof(l->endpoint), "%s", a[1]);
        } else if (!strcmp(a[0], "timeout_ms")) {
            int v = atoi(a[1]);
            if (v < 50 || v > 60000) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "log_http: timeout_ms must be 50..60000");
                return MF_STATUS_ERR;
            }
            l->timeout_ms = v;
        } else if (!strcmp(a[0], "queue_size")) {
            int v = atoi(a[1]);
            if (v < 1 || v > LOG_HTTP_MAX_QUEUE) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "log_http: queue_size must be 1..%d",
                                  LOG_HTTP_MAX_QUEUE);
                return MF_STATUS_ERR;
            }
            l->queue_size = v;
        } else if (!strcmp(a[0], "header")) {
            char hdr[512] = "";
            int k;
            size_t off = 0;
            if (l->nheaders >= LOG_HTTP_MAX_HEADERS) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "log_http: too many header directives (max %d)",
                                  LOG_HTTP_MAX_HEADERS);
                return MF_STATUS_ERR;
            }
            if (strchr(a[1], ':') == NULL) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "log_http: header requires 'Name: value'");
                return MF_STATUS_ERR;
            }
            for (k = 1; k < n && off + 2 < sizeof(hdr); k++) {
                int wrote = snprintf(hdr + off, sizeof(hdr) - off, "%s%s",
                                     k > 1 ? " " : "", a[k]);
                if (wrote < 0) break;
                off += (size_t)wrote;
                if (off >= sizeof(hdr)) off = sizeof(hdr) - 1;
            }
            if (hdr[0] == 0 || strchr(hdr, '\r') || strchr(hdr, '\n')) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "log_http: invalid header value");
                return MF_STATUS_ERR;
            }
            snprintf(l->headers[l->nheaders++],
                     sizeof(l->headers[0]), "%.500s", hdr);
        } else {
            if (err) snprintf(err->message, sizeof(err->message),
                              "log_http: unknown directive '%s'", a[0]);
            return MF_STATUS_ERR;
        }
    }
    return MF_STATUS_OK;
}

static int configure_finalize(mf_module *m, mf_error *err) {
    LogHttp *l = (LogHttp *)m;
    /* started elsewhere; helper only used to validate endpoint */
    if (!l->endpoint[0]) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "log_http: endpoint is required");
        return -1;
    }
    return 0;
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    LogHttp *l = (LogHttp *)m;
    (void)site; (void)g; (void)gl; (void)s; (void)sl;
    if (configure_finalize(m, err)) return MF_STATUS_ERR;
    if (!l->started) {
        l->ring = calloc((size_t)l->queue_size, sizeof(*l->ring));
        if (!l->ring) return MF_STATUS_ERR;
        l->started = 1;
        if (pthread_create(&l->thr, NULL, log_http_thread, l) != 0) {
            l->started = 0;
            free(l->ring);
            l->ring = NULL;
            if (err) snprintf(err->message, sizeof(err->message),
                              "log_http: thread create failed");
            return MF_STATUS_ERR;
        }
    }
    *out = (mf_site_cfg *)l; /* non-NULL sentinel: active for site */
    return MF_STATUS_OK;
}

static void free_cfg(mf_module *m, mf_site_cfg *cfg) {
    (void)m; (void)cfg;
}

static void on_log(mf_module *m, mf_site_cfg *cfg, mf_request *req,
                   int status, size_t bytes, uint64_t latency_us) {
    LogHttp *l = (LogHttp *)m;
    LogEvent ev;
    const mf_host_api *h = l->host;
    (void)cfg;
    if (!l->started || !l->ring) return;
    memset(&ev, 0, sizeof(ev));
    ev.status = status;
    ev.bytes = bytes;
    ev.latency_us = latency_us;
    {
        const char *v = req && h->req_method ? h->req_method(req) : "";
        snprintf(ev.method, sizeof(ev.method), "%.20s", v ? v : "");
    }
    {
        const char *v = req && h->req_path ? h->req_path(req) : "";
        snprintf(ev.path, sizeof(ev.path), "%.250s", v ? v : "");
    }
    {
        const char *v = req && h->req_client_ip ? h->req_client_ip(req) : "";
        snprintf(ev.client, sizeof(ev.client), "%.60s", v ? v : "");
    }
    {
        const char *v = req && h->req_host ? h->req_host(req) : "";
        snprintf(ev.host, sizeof(ev.host), "%.120s", v ? v : "");
    }
    pthread_mutex_lock(&l->lock);
    if (l->count >= l->queue_size) {
        l->dropped++;
    } else {
        l->ring[l->tail] = ev;
        l->tail = (l->tail + 1) % l->queue_size;
        l->count++;
        pthread_cond_signal(&l->cond);
    }
    pthread_mutex_unlock(&l->lock);
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    LogHttp *l;
    mf_filter_ops ops;
    if (!host || !host->http_request || !host->http_response_free ||
        !host->alloc) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "log_http: host API too old");
        return MF_STATUS_ERR;
    }
    l = calloc(1, sizeof(*l));
    if (!l) return MF_STATUS_ERR;
    l->host = host;
    l->timeout_ms = 2000;
    l->queue_size = 256;
    pthread_mutex_init(&l->lock, NULL);
    pthread_cond_init(&l->cond, NULL);
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "log_http";
    ops.phases = MF_FILTER_PHASE_LOG;
    ops.priority = 120;
    ops.compile = compile_cfg;
    ops.free_site_cfg = free_cfg;
    ops.on_log = on_log;
    if (host->register_filter((mf_module *)l, &ops, err) != MF_STATUS_OK) {
        pthread_cond_destroy(&l->cond);
        pthread_mutex_destroy(&l->lock);
        free(l);
        return MF_STATUS_ERR;
    }
    *out = (mf_module *)l;
    return MF_STATUS_OK;
}

static void mod_shutdown(mf_module *m) {
    LogHttp *l = (LogHttp *)m;
    if (!l) return;
    pthread_mutex_lock(&l->lock);
    l->stop = 1;
    pthread_cond_broadcast(&l->cond);
    pthread_mutex_unlock(&l->lock);
    if (l->started) pthread_join(l->thr, NULL);
    pthread_cond_destroy(&l->cond);
    pthread_mutex_destroy(&l->lock);
    free(l->ring);
    free(l);
}

static const mf_module_desc desc = {
    .size = sizeof(desc),
    .abi_major = MF_ABI_MAJOR,
    .abi_minor = MF_ABI_MINOR,
    .id = "org.minnow.log_http",
    .name = "log_http",
    .version = "1.0.0",
    .description = "HTTP webhook log sink with bounded background queue",
    .license = "MIT",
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
