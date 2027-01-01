/* HTTP reverse proxy backend (e.g. Node.js app servers).
 *
 * Upstream connections are pooled per worker and reused for keep-alive
 * requests, hop-by-hop headers are stripped and chunked responses are
 * de-chunked. Small responses are buffered and re-framed for the client with
 * an accurate Content-Length; large/SSE responses stream straight through.
 */
#include "backend.h"
#include "logging.h"
#include "module_sys.h"
#include "runtime.h"
#include "tls_api.h"
#include <pthread.h>

/* Global runtime configuration (health-check tunables). */
extern Config cfg;
#include <poll.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#ifndef _WIN32
#include <sys/random.h>
#include <sys/un.h>
#include "resolver.h"
#endif

/* Responses larger than this are streamed to the client instead of being
 * buffered in memory (response transforms/gzip only apply to buffered
 * responses). */
#define PROXY_STREAM_THRESHOLD (256u * 1024u)
#define PROXY_MAX_HEADER (64u * 1024u)
#define PROXY_POOL_MAX 32
#define PROXY_POOL_IDLE_MS 30000ull

typedef struct {
    int fd;
    Address addr;
    uint64_t last_ms;
} ProxyPoolEntry;

static uint64_t proxy_now_ms(void);

/* Fill buf with cryptographically random bytes (W3C traceparent IDs).
 * Prefers getrandom(); falls back to /dev/urandom. */
static int proxy_random_bytes(unsigned char *buf, size_t len) {
    size_t off = 0;
#ifdef __linux__
    while (off < len) {
        ssize_t n = getrandom(buf + off, len - off, 0);
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    if (off == len) return 0;
#endif
    {
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd < 0) return -1;
        while (off < len) {
            ssize_t n = read(fd, buf + off, len - off);
            if (n > 0) { off += (size_t)n; continue; }
            if (n < 0 && errno == EINTR) continue;
            close(fd);
            return -1;
        }
        close(fd);
    }
    return 0;
}
/* Backend health tracking: consecutive failures mark an upstream as down
 * for a cooldown window so we fail fast instead of hammering a dead backend. */
#define PROXY_HEALTH_MAX 64
#define PROXY_HEALTH_FAIL_DEFAULT 8
#define PROXY_HEALTH_COOLDOWN_DEFAULT 10
typedef struct { Address addr; int failures; int passive_failures; uint64_t down_until; int used; int tls; } ProxyHealth;
static ProxyHealth proxy_health[PROXY_HEALTH_MAX];
/* Shared between the worker event loop and the background probe thread. */
static pthread_mutex_t proxy_health_mu = PTHREAD_MUTEX_INITIALIZER;

/* Caller must hold proxy_health_mu. */
static ProxyHealth *proxy_health_of_locked(const Address *a) {
    unsigned i;
    for (i = 0; i < PROXY_HEALTH_MAX; i++)
        if (proxy_health[i].used && address_equal(&proxy_health[i].addr, a))
            return &proxy_health[i];
    for (i = 0; i < PROXY_HEALTH_MAX; i++)
        if (!proxy_health[i].used) {
            proxy_health[i].used = 1;
            proxy_health[i].addr = *a;
            proxy_health[i].failures = 0;
            proxy_health[i].passive_failures = 0;
            proxy_health[i].down_until = 0;
            return &proxy_health[i];
        }
    return NULL;
}

/* Record whether an upstream speaks TLS so the probe thread only sends
 * plaintext HTTP health requests to non-TLS backends. */
static void proxy_health_note_tls(const Address *a, int tls) {
    if (!a) return;
    pthread_mutex_lock(&proxy_health_mu);
    {
        ProxyHealth *h = proxy_health_of_locked(a);
        if (h) h->tls = tls ? 1 : 0;
    }
    pthread_mutex_unlock(&proxy_health_mu);
}

static int proxy_health_is_down(const Address *a) {
    ProxyHealth *h;
    int down = 0;
    pthread_mutex_lock(&proxy_health_mu);
    h = proxy_health_of_locked(a);
    if (h) {
        if (h->down_until && proxy_now_ms() < h->down_until) down = 1;
        if (h->down_until && proxy_now_ms() >= h->down_until) {
            h->down_until = 0;
            h->failures = 0;
            h->passive_failures = 0;
        }
    }
    pthread_mutex_unlock(&proxy_health_mu);
    return down;
}

static void proxy_health_fail(const Address *a) {
    ProxyHealth *h;
    pthread_mutex_lock(&proxy_health_mu);
    h = proxy_health_of_locked(a);
    if (h && ++h->failures >=
                   (int)(cfg.health_failures ? cfg.health_failures
                                             : PROXY_HEALTH_FAIL_DEFAULT)) {
        h->down_until = proxy_now_ms() +
            (uint64_t)(cfg.health_cooldown ? cfg.health_cooldown
                                           : PROXY_HEALTH_COOLDOWN_DEFAULT) *
                1000ull;
        h->failures = 0;
        h->passive_failures = 0;
    }
    pthread_mutex_unlock(&proxy_health_mu);
}

/* Passive outlier ejection: count observed upstream failures (5xx responses
 * and exhausted connect failures) and mark the target down for the passive
 * cooldown once the configured threshold is reached. Disabled when
 * proxy_passive_failures is 0. */
static void proxy_health_passive_fail(const Address *a) {
    ProxyHealth *h;
    unsigned threshold = cfg.passive_failures;
    if (!a || !threshold) return;
    pthread_mutex_lock(&proxy_health_mu);
    h = proxy_health_of_locked(a);
    if (h && ++h->passive_failures >= (int)threshold) {
        unsigned cooldown = cfg.passive_cooldown ? cfg.passive_cooldown : 30u;
        h->down_until = proxy_now_ms() + (uint64_t)cooldown * 1000ull;
        h->passive_failures = 0;
        h->failures = 0;
    }
    pthread_mutex_unlock(&proxy_health_mu);
}

static void proxy_health_ok(const Address *a) {
    ProxyHealth *h;
    pthread_mutex_lock(&proxy_health_mu);
    h = proxy_health_of_locked(a);
    if (h) { h->failures = 0; h->passive_failures = 0; h->down_until = 0; }
    pthread_mutex_unlock(&proxy_health_mu);
}

#define PROXY_PROBE_INTERVAL_MS 5000
#define PROXY_PROBE_TIMEOUT_MS  1000

static int probe_open(const Address *a, int timeout_ms) {
    int fd, rc;
    struct pollfd pfd;
    struct sockaddr_storage storage;
    socklen_t addrlen;
    memset(&storage, 0, sizeof(storage));
    if (a->is_unix) {
        /* unix socket: address_parse() bounds a->path at config time */
        struct sockaddr_un *un = (struct sockaddr_un *)&storage;
        size_t pl = strlen(a->path);
        if (pl + 1 > sizeof(un->sun_path)) pl = sizeof(un->sun_path) - 1;
        un->sun_family = AF_UNIX;
        memcpy(un->sun_path, a->path, pl);
        un->sun_path[pl] = 0;
        addrlen = sizeof(*un);
    } else if (a->ipv6) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&storage;
        a6->sin6_family = AF_INET6;
        memcpy(a6->sin6_addr.s6_addr, a->v6, 16);
        a6->sin6_port = htons(a->port);
        addrlen = sizeof(*a6);
    } else {
        struct sockaddr_in *a4 = (struct sockaddr_in *)&storage;
        a4->sin_family = AF_INET;
        memcpy(&a4->sin_addr.s_addr, a->v4, 4);
        a4->sin_port = htons(a->port);
        addrlen = sizeof(*a4);
    }
    fd = socket(a->is_unix ? AF_UNIX : (a->ipv6 ? AF_INET6 : AF_INET),
                SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    if (connect(fd, (struct sockaddr *)&storage, addrlen) != 0 &&
        errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    pfd.fd = fd;
    pfd.events = POLLOUT;
    rc = poll(&pfd, 1, timeout_ms);
    if (rc <= 0) { close(fd); return -1; }
    {
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
            close(fd);
            return -1;
        }
    }
    return fd;
}

static int probe_connect(const Address *a, int timeout_ms) {
    int fd = probe_open(a, timeout_ms);
    if (fd < 0) return -1;
    close(fd);
    return 0;
}

/* Plaintext HTTP health probe: send GET <path> HTTP/1.0 and require a
 * 2xx/3xx response status within timeout_ms. */
static int probe_http(const Address *a, const char *path, int timeout_ms) {
    int fd = probe_open(a, timeout_ms);
    uint64_t deadline;
    char req[MF_PATH_LEN + 64];
    char buf[160];
    size_t off = 0, len, total = 0;
    if (fd < 0) return -1;
    snprintf(req, sizeof(req), "GET %s HTTP/1.0\r\nConnection: close\r\n\r\n",
             path ? path : "/");
    len = strlen(req);
    deadline = proxy_now_ms() + (uint64_t)timeout_ms;
    while (off < len) {
        ssize_t w = send(fd, req + off, len - off, MSG_NOSIGNAL);
        if (w > 0) { off += (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd = { .fd = fd, .events = POLLOUT };
            uint64_t now = proxy_now_ms();
            if (now >= deadline || poll(&pfd, 1, (int)(deadline - now)) <= 0) {
                close(fd);
                return -1;
            }
            continue;
        }
        close(fd);
        return -1;
    }
    for (;;) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        uint64_t now = proxy_now_ms();
        ssize_t n;
        int rc;
        if (now >= deadline) { close(fd); return -1; }
        rc = poll(&pfd, 1, (int)(deadline - now));
        if (rc <= 0) { close(fd); return -1; }
        n = recv(fd, buf + total, sizeof(buf) - 1 - total, 0);
        if (n <= 0) { close(fd); return -1; }
        total += (size_t)n;
        buf[total] = 0;
        if (total >= 12 && !memcmp(buf, "HTTP/", 5)) {
            const char *sp = memchr(buf, ' ', total);
            if (sp && (size_t)(sp - buf) + 4 <= total) {
                size_t ci = (size_t)(sp - buf) + 1;
                if (buf[ci] >= '0' && buf[ci] <= '9' &&
                    buf[ci + 1] >= '0' && buf[ci + 1] <= '9' &&
                    buf[ci + 2] >= '0' && buf[ci + 2] <= '9') {
                    int code = (buf[ci] - '0') * 100 +
                               (buf[ci + 1] - '0') * 10 +
                               (buf[ci + 2] - '0');
                    close(fd);
                    return (code >= 200 && code < 400) ? 0 : -1;
                }
                close(fd);
                return -1;
            }
        }
        if (total >= sizeof(buf) - 1) { close(fd); return -1; }
    }
}

static void *proxy_probe_thread(void *arg);
static pthread_once_t probe_once = PTHREAD_ONCE_INIT;
static void proxy_probe_run(void) {
    pthread_t tid;
    pthread_create(&tid, NULL, proxy_probe_thread, NULL);
    pthread_detach(tid);
}

static void *proxy_probe_thread(void *arg) {
    (void)arg;
    for (;;) {
        unsigned i, n = 0;
        ProxyHealth probes[PROXY_HEALTH_MAX];
        char probe_path[MF_PATH_LEN];
        unsigned interval = cfg.health_interval;
        if (!interval) { /* active probing disabled */
            usleep(200000);
            continue;
        }
        if (interval > 3600) interval = 3600;
        /* sleep in small chunks to allow process exit / config changes */
        for (unsigned w = 0; w < interval * 10; w++) {
            usleep(100000);
            if (cfg.health_interval != interval) break;
        }
        if (cfg.health_interval != interval || !cfg.health_interval)
            continue;
        mf_cfg_lock();
        snprintf(probe_path, sizeof(probe_path), "%s", cfg.health_probe_path);
        mf_cfg_unlock();
        pthread_mutex_lock(&proxy_health_mu);
        for (i = 0; i < PROXY_HEALTH_MAX; i++)
            if (proxy_health[i].used) probes[n++] = proxy_health[i];
        pthread_mutex_unlock(&proxy_health_mu);
        for (i = 0; i < n; i++) {
            int ok;
            if (!probes[i].tls && probe_path[0])
                ok = probe_http(&probes[i].addr, probe_path,
                                PROXY_PROBE_TIMEOUT_MS) == 0;
            else
                ok = probe_connect(&probes[i].addr,
                                   PROXY_PROBE_TIMEOUT_MS) == 0;
            if (ok)
                proxy_health_ok(&probes[i].addr);
            else
                proxy_health_fail(&probes[i].addr);
        }
    }
    return NULL;
}

/* Start the probe thread lazily on first backend creation. */
static void proxy_probe_start_once(void) {
    pthread_once(&probe_once, proxy_probe_run);
}

static ProxyPoolEntry proxy_pool[PROXY_POOL_MAX];
static unsigned proxy_pool_count;

static uint64_t proxy_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

static void proxy_pool_drop(unsigned i) {
    if (i >= proxy_pool_count) return;
    if (proxy_pool[i].fd >= 0) close(proxy_pool[i].fd);
    proxy_pool[i] = proxy_pool[--proxy_pool_count];
}

static void proxy_pool_prune(uint64_t now) {
    unsigned i = 0;
    while (i < proxy_pool_count) {
        if (now - proxy_pool[i].last_ms > PROXY_POOL_IDLE_MS)
            proxy_pool_drop(i);
        else
            i++;
    }
}

static int proxy_pool_get(const Address *addr) {
    uint64_t now = proxy_now_ms();
    unsigned i = 0;
    while (i < proxy_pool_count) {
        if (now - proxy_pool[i].last_ms > PROXY_POOL_IDLE_MS) {
            proxy_pool_drop(i);
            continue;
        }
        if (address_equal(&proxy_pool[i].addr, addr)) {
            int fd = proxy_pool[i].fd;
            proxy_pool[i] = proxy_pool[--proxy_pool_count];
            return fd;
        }
        i++;
    }
    return -1;
}

static void proxy_pool_put(int fd, const Address *addr) {
    uint64_t now = proxy_now_ms();
    unsigned i;
    if (fd < 0) return;
    proxy_pool_prune(now);
    if (proxy_pool_count >= PROXY_POOL_MAX) {
        unsigned oldest = 0;
        for (i = 1; i < proxy_pool_count; i++)
            if (proxy_pool[i].last_ms < proxy_pool[oldest].last_ms)
                oldest = i;
        proxy_pool_drop(oldest);
    }
    proxy_pool[proxy_pool_count].fd = fd;
    proxy_pool[proxy_pool_count].addr = *addr;
    proxy_pool[proxy_pool_count].last_ms = now;
    proxy_pool_count++;
}

static int proxy_header_has_token(Slice value, const char *token) {
    size_t i = 0, tl = strlen(token);
    while (i < value.n) {
        size_t start, end, k;
        int eq = 1;
        while (i < value.n && (value.p[i] == ' ' || value.p[i] == '\t' ||
                                value.p[i] == ',')) i++;
        start = i;
        while (i < value.n && value.p[i] != ',') i++;
        end = i;
        while (end > start && (value.p[end - 1] == ' ' ||
                                value.p[end - 1] == '\t')) end--;
        if (end - start != tl) continue;
        for (k = 0; k < tl; k++) {
            char a = value.p[start + k];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (a != token[k]) { eq = 0; break; }
        }
        if (eq) return 1;
    }
    return 0;
}

#define PROXY_LB_LOAD_MAX 64
typedef struct {
    int used;
    Address addr;
    uint32_t active;
} ProxyLbLoad;

static ProxyLbLoad proxy_lb_load[PROXY_LB_LOAD_MAX];
static pthread_mutex_t proxy_lb_load_mu = PTHREAD_MUTEX_INITIALIZER;

static uint32_t proxy_lb_active(const Address *a) {
    uint32_t active = 0;
    int i;
    if (!a) return 0;
    pthread_mutex_lock(&proxy_lb_load_mu);
    for (i = 0; i < PROXY_LB_LOAD_MAX; i++) {
        if (proxy_lb_load[i].used && address_equal(&proxy_lb_load[i].addr, a)) {
            active = proxy_lb_load[i].active;
            break;
        }
    }
    pthread_mutex_unlock(&proxy_lb_load_mu);
    return active;
}

static void proxy_lb_delta(const Address *a, int delta) {
    int i, free_slot = -1;
    if (!a || !delta) return;
    pthread_mutex_lock(&proxy_lb_load_mu);
    for (i = 0; i < PROXY_LB_LOAD_MAX; i++) {
        if (proxy_lb_load[i].used &&
            address_equal(&proxy_lb_load[i].addr, a)) {
            if (delta > 0)
                proxy_lb_load[i].active += (uint32_t)delta;
            else if (proxy_lb_load[i].active >= (uint32_t)(-delta))
                proxy_lb_load[i].active -= (uint32_t)(-delta);
            else
                proxy_lb_load[i].active = 0;
            pthread_mutex_unlock(&proxy_lb_load_mu);
            return;
        }
        if (!proxy_lb_load[i].used && free_slot < 0) free_slot = i;
    }
    if (delta > 0 && free_slot >= 0) {
        proxy_lb_load[free_slot].used = 1;
        proxy_lb_load[free_slot].addr = *a;
        proxy_lb_load[free_slot].active = (uint32_t)delta;
    }
    pthread_mutex_unlock(&proxy_lb_load_mu);
}

typedef struct Proxy {
    const BackendOps *ops;
    int fd;
    const MfClient *client; /* server-owned client sink (plain or TLS) */
    Buffer send;     /* request bytes not yet written */
    Buffer recv;     /* raw backend bytes not yet consumed by the parser */
    size_t parsed;   /* bytes of recv consumed by the parser */
    Buffer response; /* completed response head for the client */
    Buffer body;     /* backend body bytes, appended after the framing */
    Buffer pending;  /* streaming mode: body bytes the client socket took */
    int connected;
    int headers_done;
    int streaming;   /* 1 = body goes straight to client */
    int stream_with_length; /* streamed response carries Content-Length */
    int upgrade;     /* request asked for HTTP Upgrade pass-through */
    int upgrade_ready; /* upstream returned 101; adopt as raw tunnel */
    int body_mode;    /* 0 = content-length, 1 = chunked, 2 = until EOF */
    uint64_t content_length, body_done;
    int chunk_state;  /* 0 = size line, 1 = data, 2 = data CRLF */
    uint64_t chunk_remaining;
    int eof;
    int status;        /* 0 = pending, >0 = HTTP status to report */
    int done;
    int client_keep_alive;
    Address address;   /* upstream address for pool/retry */
    Buffer req;        /* immutable request bytes for stale-connection retry */
    int from_pool;     /* current fd came from the keep-alive pool */
    int retried;       /* stale pooled connection already retried */
    int retryable;     /* idempotent fully-buffered request may switch upstream */
    int passive_failed;/* upstream returned 5xx; counted for passive ejection */
    Address retry_addrs[MF_MAX_ROUTE_UPSTREAMS]; /* route pool candidates for failover retry */
    unsigned retry_count;
    unsigned retry_tried; /* bitmask of attempted candidate indexes */
    int upstream_close;/* upstream asked for Connection: close */
    int pool_ok;       /* response ended cleanly; fd may be returned to pool */
    Buffer trailers;   /* HTTP/1-style upstream response trailers */
    int upload_chunked;/* decoded H2/H3 upload needs chunked framing upstream */
    int lb_tracked;    /* counted in proxy_lb_load for LB policy active stats */
    /* Upstream TLS (https:// proxy routes). */
    int tls;
    int tls_ready;
    int tls_verify;
    char tls_host[MF_NAME_LEN];
    char tls_ca[MF_PATH_LEN];
    char tls_cert[MF_PATH_LEN];
    char tls_key[MF_PATH_LEN];
    MfTlsClient *tc;
} Proxy;

/* Shared per-site proxy upstream counters (exposed on metrics_path). */
enum {
    PROXY_STAT_UPSTREAM_FAILURE = 0,
    PROXY_STAT_UPSTREAM_RETRY,
    PROXY_STAT_UPSTREAM_5XX
};

static void proxy_stat_inc(const Proxy *p, int which) {
    unsigned idx;
    if (!p || !p->client || !mf_ctl) return;
    idx = p->client->site_index;
    if (idx >= cfg.site_count) return;
    if (which == PROXY_STAT_UPSTREAM_RETRY)
        __atomic_fetch_add(&mf_ctl->sites[idx].proxy_upstream_retries, 1u,
                           __ATOMIC_RELAXED);
    else if (which == PROXY_STAT_UPSTREAM_5XX)
        __atomic_fetch_add(&mf_ctl->sites[idx].proxy_upstream_5xx, 1u,
                           __ATOMIC_RELAXED);
    else
        __atomic_fetch_add(&mf_ctl->sites[idx].proxy_upstream_failures, 1u,
                           __ATOMIC_RELAXED);
}

static void proxy_destroy(Proxy *p) {
    if (p->lb_tracked) {
        proxy_lb_delta(&p->address, -1);
        p->lb_tracked = 0;
    }
    if (p->tc) { mf_tls_client_free(p->tc); p->tc = NULL; }
    if (p->fd >= 0) {
        if (p->pool_ok && !p->upstream_close && !p->tls)
            proxy_pool_put(p->fd, &p->address);
        else
            close(p->fd);
    }
    buffer_free(&p->send);
    buffer_free(&p->recv);
    buffer_free(&p->response);
    buffer_free(&p->body);
    buffer_free(&p->pending);
    buffer_free(&p->req);
    buffer_free(&p->trailers);
    free(p);
}

static int connect_backend(const Address *address) {
    Address resolved;
    const Address *a = address;
    if (!address) return -1;
    if (address->is_hostname) {
        if (resolver_lookup(address, &resolved) != 0) return -1;
        a = &resolved;
    }
    int fd, one = 1;
    struct sockaddr_storage addr;
    socklen_t addrlen;
    memset(&addr, 0, sizeof(addr));
#ifndef _WIN32
    if (a->is_unix) {
        struct sockaddr_un un;
        memset(&un, 0, sizeof(un));
        un.sun_family = AF_UNIX;
        memcpy(un.sun_path, a->path, strlen(a->path) + 1);
        fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        if (connect(fd, (struct sockaddr *)&un, sizeof(un)) &&
            errno != EINPROGRESS && errno != EAGAIN) {
            close(fd);
            return -1;
        }
        return fd;
    }
#endif
    if (a->ipv6) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&addr;
        a6->sin6_family = AF_INET6;
        memcpy(&a6->sin6_addr, a->v6, 16);
        a6->sin6_port = htons(a->port);
        addrlen = sizeof(*a6);
        fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    } else {
        struct sockaddr_in *a4 = (struct sockaddr_in *)&addr;
        a4->sin_family = AF_INET;
        memcpy(&a4->sin_addr, a->v4, 4);
        a4->sin_port = htons(a->port);
        addrlen = sizeof(*a4);
        fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    }
    if (fd < 0) return -1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (connect(fd, (struct sockaddr *)&addr, addrlen) && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    return fd;
}

static void finish(Proxy *p, int status) {
    if (p->done) return;
    p->done = 1;
    if (status) {
        p->status = status;
        return;
    }
    p->status = 0;
    if (p->passive_failed)
        p->passive_failed = 0;
    else
        proxy_health_ok(&p->address);
    if (p->streaming) return; /* head and body were sent straight to client */
    /* Re-frame for the client: accurate Content-Length (the body is fully
     * buffered) plus the connection policy the client requested, then the
     * body bytes. */
    buffer_printf(&p->response, "Content-Length: %llu\r\n",
                  (unsigned long long)p->body_done);
    buffer_puts(&p->response,
                p->client_keep_alive ? "Connection: keep-alive\r\n"
                                     : "Connection: close\r\n");
    buffer_append(&p->response, "\r\n", 2);
    buffer_append(&p->response, p->body.data ? p->body.data : "",
                  p->body.len);
    buffer_free(&p->body);
}

/* Streaming mode: hand body bytes to the server's client sink as they
 * arrive. Returns 0 = all accepted, 1 = buffered (client queue full),
 * -1 = fatal (client gone); finish() has been called for -1. */
static int stream_to_client(Proxy *p, const char *data, size_t len) {
    if (!p->client) {
        finish(p, 502);
        return -1;
    }
    if (p->pending.len) {
        if (buffer_append(&p->pending, data, len)) {
            finish(p, 502);
            return -1;
        }
        return 1;
    }
    while (len) {
        ssize_t w = p->client->write(p->client->ctx, data, len);
        if (w > 0) {
            data += (size_t)w;
            len -= (size_t)w;
            continue;
        }
        if (w == 0) break; /* client backpressure: retry on BEV_FLUSH */
        finish(p, 502);
        return -1;
    }
    if (len) {
        if (buffer_append(&p->pending, data, len)) {
            finish(p, 502);
            return -1;
        }
        return 1;
    }
    return 0;
}

/* STREAM phase body wrapper: transform a body chunk in place before handing
 * it to the client sink. Length is preserved for HTTP framing. */
static int stream_body_to_client(Proxy *p, const char *data, size_t len) {
    if (!len) return 0;
    if (!p->client || !p->client->stream_body)
        return stream_to_client(p, data, len);
    {
        unsigned char stack[4096];
        unsigned char *buf = len <= sizeof(stack) ? stack : malloc(len);
        int r;
        if (!buf) {
            finish(p, 502);
            return -1;
        }
        memcpy(buf, data, len);
        if (p->client->stream_body(p->client->ctx, buf, len)) {
            if (buf != stack) free(buf);
            finish(p, 502);
            return -1;
        }
        r = stream_to_client(p, (const char *)buf, len);
        if (buf != stack) free(buf);
        return r;
    }
}

/* Build the 101 Switching Protocols response head for an adopted Upgrade
 * tunnel: copy the status line and end-to-end headers, dropping framing and
 * hop-by-hop headers except Upgrade (Connection is normalized to "Upgrade"). */
static void build_upgrade_head(Proxy *p, const char *raw, size_t header_len) {
    const char *line_end = memchr(raw, '\n', header_len);
    size_t status_len = line_end ? (size_t)(line_end - raw) : header_len;
    HttpRequest probe;
    HttpHeaderIter iter;
    Slice name, value;
    memset(&probe, 0, sizeof(probe));
    probe.header_len = header_len;
    if (status_len && raw[status_len - 1] == '\r') status_len--;
    buffer_append(&p->response, raw, status_len);
    buffer_append(&p->response, "\r\n", 2);
    http_header_iter_init(&probe, raw, &iter);
    while (http_header_next(&iter, &name, &value)) {
        if (slice_ieq(name, "content-length") ||
            slice_ieq(name, "transfer-encoding"))
            continue;
        if (slice_ieq(name, "connection") || slice_ieq(name, "upgrade")) {
            if (slice_ieq(name, "upgrade")) {
                buffer_append(&p->response, "Upgrade: ", 9);
                buffer_append(&p->response, value.p, value.n);
                buffer_append(&p->response, "\r\n", 2);
            }
            continue;
        }
        if (http_header_hop(name)) continue;
        buffer_append(&p->response, name.p, name.n);
        buffer_append(&p->response, ": ", 2);
        buffer_append(&p->response, value.p, value.n);
        buffer_append(&p->response, "\r\n", 2);
    }
    buffer_puts(&p->response, "Connection: Upgrade\r\n\r\n");
}

/* Copy the backend status line verbatim, then the non-hop headers. Framing
 * headers are added by finish(). */
static void build_response_head(Proxy *p, const char *raw, size_t header_len) {
    const char *line_end = memchr(raw, '\n', header_len);
    size_t status_len = line_end ? (size_t)(line_end - raw) : header_len;
    HttpRequest probe;
    HttpHeaderIter iter;
    Slice name, value;
    memset(&probe, 0, sizeof(probe));
    probe.header_len = header_len;
    if (status_len && raw[status_len - 1] == '\r') status_len--;
    buffer_append(&p->response, raw, status_len);
    buffer_append(&p->response, "\r\n", 2);
    http_header_iter_init(&probe, raw, &iter);
    while (http_header_next(&iter, &name, &value)) {
        if (http_header_hop(name)) continue;
        if (slice_ieq(name, "content-length")) continue;
        if (slice_ieq(name, "transfer-encoding")) continue;
        buffer_append(&p->response, name.p, name.n);
        buffer_append(&p->response, ": ", 2);
        buffer_append(&p->response, value.p, value.n);
        buffer_append(&p->response, "\r\n", 2);
    }
}

static int parse_status(const char *raw, size_t header_len) {
    const char *sp1 = memchr(raw, ' ', header_len);
    if (!sp1 || (size_t)(sp1 - raw) + 4 > header_len) return 502;
    {
        const char *sp2 = memchr(sp1 + 1, ' ', header_len - (size_t)(sp1 - raw) - 1);
        size_t code_len = sp2 ? (size_t)(sp2 - sp1 - 1)
                              : header_len - (size_t)(sp1 - raw) - 2;
        unsigned code = 0;
        size_t i;
        if (code_len != 3) return 502;
        for (i = 0; i < 3; i++) {
            if (sp1[1 + i] < '0' || sp1[1 + i] > '9') return 502;
            code = code * 10 + (unsigned)(sp1[1 + i] - '0');
        }
        return (int)code;
    }
}

/* Consume a complete header block from recv; sets body framing. */
static void parse_headers(Proxy *p) {
    ptrdiff_t end = mf_header_end(p->recv.data, p->recv.len);
    if (end < 0) {
        if (p->recv.len > PROXY_MAX_HEADER) finish(p, 502);
        return;
    }
    if ((size_t)end > PROXY_MAX_HEADER) {
        finish(p, 502);
        return;
    }
    p->headers_done = 1;
    p->status = parse_status(p->recv.data, (size_t)end);
    if (p->status >= 500 && p->status <= 599) {
        p->passive_failed = 1;
        proxy_stat_inc(p, PROXY_STAT_UPSTREAM_5XX);
        proxy_health_passive_fail(&p->address);
    }
    {
        HttpRequest probe;
        HttpHeaderIter iter;
        Slice name, value;
        int cl_seen = 0, te_chunked = 0, bad_framing = 0, resp_upgrade = 0;
        memset(&probe, 0, sizeof(probe));
        probe.header_len = (size_t)end;
        p->content_length = 0;
        p->body_mode = 2; /* default: response ends with the connection */
        p->stream_with_length = 0;
        p->upstream_close = 0;
        if (end >= 8 && memcmp(p->recv.data, "HTTP/1.0", 8) == 0)
            p->upstream_close = 1;
        http_header_iter_init(&probe, p->recv.data, &iter);
        while (http_header_next(&iter, &name, &value)) {
            if (slice_ieq(name, "connection")) {
                if (proxy_header_has_token(value, "close"))
                    p->upstream_close = 1;
                else if (proxy_header_has_token(value, "keep-alive"))
                    p->upstream_close = 0;
            } else if (slice_ieq(name, "content-length")) {
                uint64_t n = 0;
                size_t i;
                int malformed = 0;
                cl_seen++;
                for (i = 0; i < value.n; i++) {
                    if (value.p[i] < '0' || value.p[i] > '9') { malformed = 1; break; }
                    if (n > (UINT64_MAX - 9) / 10) { malformed = 1; break; }
                    n = n * 10 + (uint64_t)(value.p[i] - '0');
                }
                if (malformed || cl_seen > 1) bad_framing = 1;
                else {
                    p->content_length = n;
                    p->body_mode = 0;
                }
            } else if (slice_ieq(name, "transfer-encoding") &&
                       slice_ieq(value, "chunked")) {
                te_chunked = 1;
                p->body_mode = 1;
            } else if (slice_ieq(name, "upgrade") && value.n) {
                resp_upgrade = 1;
            } else if (slice_ieq(name, "content-type") &&
                       value.n >= 17 &&
                       !strncasecmp(value.p, "text/event-stream", 17)) {
                p->streaming = 1; /* LLM token stream: pass it through live */
            } else if (slice_ieq(name, "content-type") &&
                       value.n >= 10 &&
                       (!strncasecmp(value.p, "application/grpc", 16) ||
                        !strncasecmp(value.p, "application/grpc-web", 20))) {
                p->streaming = 1; /* gRPC/gRPC-Web: stream, don't buffer */
            }
        }
        /* Malformed, duplicated or conflicting Content-Length / TE framing
         * from the backend is a protocol violation: fail with 502 instead
         * of silently serving a truncated/empty body (or accepting a
         * request-smuggling framing). */
        if (bad_framing || (cl_seen && te_chunked)) {
            finish(p, 502);
            return;
        }
        /* Upgrade accepted: hand the 101 head and leftover bytes to the server,
         * which transitions the connection into a raw WsTunnel (see
         * handle_backend_upgrade()). The head is not sent from here so the
         * tunnel can flush it with the same client backpressure path. */
        if (p->upgrade && p->status == 101) {
            if (!resp_upgrade) {
                finish(p, 502);
                return;
            }
            p->streaming = 0;
            p->stream_with_length = 0;
            p->upgrade_ready = 1;
            p->done = 1;
            p->status = 0;
            p->pool_ok = 0;
            p->upstream_close = 1;
            proxy_health_ok(&p->address);
            build_upgrade_head(p, p->recv.data, (size_t)end);
            {
                size_t rem = p->recv.len - (size_t)end;
                if (rem) memmove(p->recv.data, p->recv.data + end, rem);
                p->recv.len = rem;
            }
            return;
        }
    }
    if (!p->streaming && p->body_mode == 0 &&
        p->content_length > PROXY_STREAM_THRESHOLD) {
        /* Large fixed-length response: stream it instead of buffering the
         * whole body in memory. */
        p->streaming = 1;
        p->stream_with_length = 1;
    }
    build_response_head(p, p->recv.data, (size_t)end);
    if (p->streaming) {
        if (p->stream_with_length)
            buffer_printf(&p->response, "Content-Length: %llu\r\n",
                          (unsigned long long)p->content_length);
        buffer_puts(&p->response, "Connection: close\r\n\r\n");
        stream_to_client(p, p->response.data, p->response.len);
    }
    /* Consume the header block: everything after it is body (or the chunk
     * stream). pump_body() then works on a pure body buffer and decides
     * completion (including zero-length and EOF-delimited responses). */
    {
        size_t rem = p->recv.len - (size_t)end;
        if (rem) memmove(p->recv.data, p->recv.data + end, rem);
        p->recv.len = rem;
    }
}

/* Switch a buffered response to close-delimited streaming once its body
 * grows past the streaming threshold (chunked or EOF-delimited upstreams
 * without an upfront Content-Length). */
static int proxy_start_stream_late(Proxy *p) {
    if (p->streaming) return 0;
    if (buffer_puts(&p->response, "Connection: close\r\n\r\n")) {
        finish(p, 502);
        return -1;
    }
    p->streaming = 1;
    p->stream_with_length = 0;
    if (stream_to_client(p, p->response.data, p->response.len) < 0) {
        buffer_free(&p->response);
        return -1;
    }
    buffer_free(&p->response);
    if (p->body.len) {
        if (stream_body_to_client(p, p->body.data, p->body.len) < 0) {
            buffer_free(&p->body);
            return -1;
        }
        buffer_free(&p->body);
    }
    return 0;
}

/* Parse the next chunk-size line from recv[parsed..]. */
static int parse_chunk_line(Proxy *p) {
    const char *data = p->recv.data + p->parsed;
    size_t len = p->recv.len - p->parsed;
    size_t i = 0;
    uint64_t size = 0;
    while (i + 1 < len) {
        if (data[i] == '\r' && data[i + 1] == '\n') {
            size_t j;
            for (j = 0; j < i; j++) {
                unsigned char c = (unsigned char)data[j];
                unsigned digit;
                if (c == ';' || c == ' ') break; /* chunk extensions */
                if (c >= '0' && c <= '9') digit = (unsigned)(c - '0');
                else if (c >= 'a' && c <= 'f') digit = (unsigned)(c - 'a' + 10);
                else if (c >= 'A' && c <= 'F') digit = (unsigned)(c - 'A' + 10);
                else return -1;
                size = size * 16 + digit;
            }
            p->parsed += i + 2;
            p->chunk_remaining = size;
            return 1;
        }
        i++;
    }
    return 0;
}

/* Parse the chunked trailer section after the terminal 0-size chunk into
 * HTTP/1-style lines. Returns 1 complete, 0 need more input, -1 malformed. */
static int parse_chunk_trailers(Proxy *p) {
    for (;;) {
        size_t avail = p->recv.len - p->parsed;
        const char *start = p->recv.data + p->parsed;
        const char *nl;
        size_t linelen, k;
        if (avail == 0) return 0;
        nl = memchr(start, '\n', avail);
        if (!nl) {
            if (p->trailers.len + avail > PROXY_MAX_HEADER) return -1;
            return 0;
        }
        linelen = (size_t)(nl - start);
        p->parsed += linelen + 1;
        if (linelen && start[linelen - 1] == '\r') linelen--;
        if (linelen == 0) return 1;
        {
            const char *colon = memchr(start, ':', linelen);
            if (!colon || colon == start) return -1;
            for (k = 0; k < (size_t)(colon - start); k++) {
                unsigned char ch = (unsigned char)start[k];
                if (ch <= 0x20 || ch >= 0x7f) return -1;
            }
        }
        if (p->trailers.len + linelen + 2 > PROXY_MAX_HEADER) return -1;
        if (buffer_append(&p->trailers, start, linelen) ||
            buffer_append(&p->trailers, "\r\n", 2))
            return -1;
    }
}

/* Returns 1 if no more body input will be consumed until a flush. */
static void pump_body(Proxy *p) {
    if (p->done) return;
    /* Streaming backpressure: bytes in p->pending still belong to the
     * client sink. Do not feed it new body bytes until BEV_FLUSH drains
     * them; p->recv holds whatever already arrived for the next pump. */
    if (p->streaming && p->pending.len) return;
    if (p->body_mode == 0) {
        uint64_t want = p->content_length - p->body_done;
        size_t avail = p->recv.len - p->parsed;
        size_t take = avail < want ? avail : (size_t)want;
        int extra = avail > take;
        if (take) {
            if (p->streaming) {
                if (stream_body_to_client(p, p->recv.data + p->parsed, take) < 0)
                    return;
            } else {
                buffer_append(&p->body, p->recv.data + p->parsed, take);
            }
            p->body_done += take;
        }
        p->parsed = 0;
        p->recv.len = 0;
        if (p->body_done >= p->content_length) {
            if (!extra && !p->upstream_close && !p->streaming)
                p->pool_ok = 1;
            finish(p, 0);
        } else if (p->eof) {
            finish(p, 502);
        }
    } else if (p->body_mode == 1) {
        int blocked = 0;
        for (;;) {
            if (p->chunk_state == 0) {
                int r = parse_chunk_line(p);
                if (r < 0) { finish(p, 502); return; }
                if (!r) break;
                if (!p->chunk_remaining) {
                    p->chunk_state = 3;
                    continue;
                }
                p->chunk_state = 1;
            } else if (p->chunk_state == 1) {
                uint64_t want = p->chunk_remaining;
                size_t avail = p->recv.len - p->parsed;
                size_t take = avail < want ? avail : (size_t)want;
                if (take) {
                    int buffered = 0;
                    if (p->streaming) {
                        int sr = stream_body_to_client(p, p->recv.data + p->parsed,
                                                       take);
                        if (sr < 0)
                            return;
                        buffered = sr;
                    } else {
                        if (buffer_append(&p->body, p->recv.data + p->parsed,
                                          take)) {
                            finish(p, 502);
                            return;
                        }
                        if (p->body.len > PROXY_STREAM_THRESHOLD) {
                            if (proxy_start_stream_late(p) < 0) return;
                            buffered = p->pending.len ? 1 : 0;
                        }
                    }
                    p->body_done += take;
                    p->chunk_remaining -= take;
                    p->parsed += take;
                    if (buffered) {
                        /* Keep chunk state accurate, then stop consuming
                         * even at a chunk boundary: pending bytes must
                         * reach the client before any newer chunk bytes. */
                        if (!p->chunk_remaining) p->chunk_state = 2;
                        blocked = 1;
                        break;
                    }
                }
                if (!p->chunk_remaining) p->chunk_state = 2;
                else break;
            } else if (p->chunk_state == 2) {
                /* skip the data chunk's CRLF */
                if (p->recv.len - p->parsed < 2) break;
                if (p->recv.data[p->parsed] != '\r' ||
                    p->recv.data[p->parsed + 1] != '\n') {
                    finish(p, 502);
                    return;
                }
                p->parsed += 2;
                p->chunk_state = 0;
            } else { /* chunk_state == 3: trailer section after last chunk */
                int tr = parse_chunk_trailers(p);
                if (tr < 0) { finish(p, 502); return; }
                if (!tr) break;
                {
                    int clean = (p->recv.len == p->parsed);
                    p->parsed = 0;
                    p->recv.len = 0;
                    if (clean && !p->upstream_close && !p->streaming)
                        p->pool_ok = 1;
                }
                finish(p, 0);
                return;
            }
        }
        p->recv.len -= p->parsed;
        if (p->recv.len) memmove(p->recv.data, p->recv.data + p->parsed, p->recv.len);
        p->parsed = 0;
        /* EOF only means truncation once every buffered byte has been
         * consumed. While blocked on client backpressure the remaining
         * chunk bytes (and possibly the terminal chunk) are still in recv. */
        if (p->eof && !blocked) finish(p, 502);
    } else { /* body_mode == 2: body runs until the backend closes */
        size_t avail = p->recv.len - p->parsed;
        if (p->streaming) {
            if (stream_body_to_client(p, p->recv.data + p->parsed, avail) < 0)
                return;
        } else {
            if (avail && buffer_append(&p->body, p->recv.data + p->parsed,
                                       avail)) {
                finish(p, 502);
                return;
            }
            if (p->body.len > PROXY_STREAM_THRESHOLD) {
                if (proxy_start_stream_late(p) < 0) return;
            }
        }
        p->parsed = 0;
        p->recv.len = 0;
        if (p->eof) finish(p, 0);
    }
}

static int proxy_want(const Backend *b);
static int proxy_event(Backend *b, int event);
static const Buffer *proxy_response(const Backend *b);
static int proxy_status(const Backend *b);
static int proxy_fd(const Backend *b);
static void proxy_free(Backend *b);
static int proxy_streams(const Backend *b);
static int proxy_client_blocked(const Backend *b);
static int proxy_finished(const Backend *b);
static const Buffer *proxy_resp_trailers(const Backend *b);
static int proxy_upgrade_ready(const Backend *b);
static WsTunnel *proxy_take_upgrade(Backend *b);

static ssize_t proxy_upload_feed(Backend *b, const char *data, size_t len);
static int proxy_upload_finish(Backend *b);

static ssize_t proxy_upload_feed_decoded(Backend *, const char *, size_t);
static int proxy_upload_finish_decoded(Backend *, const char *, size_t);

static const BackendOps proxy_ops = {
    proxy_want, proxy_event, proxy_response, proxy_status, proxy_fd,
    proxy_free, proxy_streams, proxy_client_blocked, proxy_finished,
    proxy_resp_trailers, proxy_upload_feed, proxy_upload_finish,
    proxy_upload_feed_decoded, proxy_upload_finish_decoded,
    proxy_upgrade_ready, proxy_take_upgrade
};

/* Formats the upstream address for the rewritten Host header. */
static void proxy_upstream_host(const Address *a, char *out, size_t cap) {
    char ip[INET6_ADDRSTRLEN];
    if (!a) { snprintf(out, cap, "localhost"); return; }
    if (a->is_unix) { snprintf(out, cap, "localhost"); return; }
    if (a->is_hostname) {
        snprintf(out, cap, "%.100s:%u", a->host, (unsigned)a->port);
        return;
    }
    if (a->ipv6) {
        if (inet_ntop(AF_INET6, a->v6, ip, sizeof(ip)))
            snprintf(out, cap, "[%s]:%u", ip, (unsigned)a->port);
        else
            snprintf(out, cap, "[::1]:%u", (unsigned)a->port);
    } else {
        if (inet_ntop(AF_INET, a->v4, ip, sizeof(ip)))
            snprintf(out, cap, "%s:%u", ip, (unsigned)a->port);
        else
            snprintf(out, cap, "127.0.0.1:%u", (unsigned)a->port);
    }
}

static void proxy_slice_nul(Slice s, char *out, size_t cap) {
    size_t n;
    if (!out || !cap) return;
    n = s.p ? s.n : 0;
    if (n >= cap) n = cap - 1;
    if (n && s.p) memcpy(out, s.p, n);
    out[n] = 0;
}

/* Pick the next untried, healthy upstream from the route pool for a
 * failover retry. Marks it tried so one request never loops on a target. */
static int proxy_retry_select(Proxy *p, Address *out) {
    unsigned i;
    if (!p || !out) return -1;
    for (i = 0; i < p->retry_count && i < MF_MAX_ROUTE_UPSTREAMS; i++) {
        if (p->retry_tried & (1u << i)) continue;
        p->retry_tried |= 1u << i;
        if (proxy_health_is_down(&p->retry_addrs[i])) continue;
        *out = p->retry_addrs[i];
        return 0;
    }
    return -1;
}

Backend *backend_create_proxy(const Route *route,
                              const HttpRequest *request,
                              const char *raw_headers,
                              const char *client_addr,
                              const char *server_addr, uint16_t server_port,
                              const char *decoded_path,
                              const MfClient *client) {
    Proxy *p = calloc(1, sizeof(Proxy));
    HttpHeaderIter iter;
    Slice name, value;
    char upstream_host[128];
    (void)server_port; (void)decoded_path;
    if (!p || !client) { free(p); return NULL; }
    p->ops = &proxy_ops;
    p->fd = -1;
    p->client = client;
    p->status = 502;
    p->client_keep_alive = request->keep_alive;
    p->upgrade = request->is_upgrade && request->minor &&
                 !request->body_incomplete && request->body_len == 0;
    p->address = route->address;
    {
        int custom_lb = route->pool_count && cfg.lb_policy[0] &&
                        strcmp(cfg.lb_policy, "round_robin") &&
                        strcmp(cfg.lb_policy, "rr") &&
                        strcmp(cfg.lb_policy, "builtin");
        if (route->pool_count) {
            unsigned total = 1 + route->pool_count;
            unsigned i;
            unsigned selected_idx = 0;
            int found = 0;
            unsigned weights[MF_MAX_ROUTE_UPSTREAMS];
            unsigned total_weight = 0;
            int weighted = 0;
            Address addrs[MF_MAX_ROUTE_UPSTREAMS];
            for (i = 0; i < total; i++) {
                if (i == 0) addrs[i] = route->address;
                else pool_address_to(&route->pool[i - 1], &addrs[i]);
                proxy_health_note_tls(&addrs[i], route->upstream_tls);
                weights[i] = route->lb_weights[i] ? route->lb_weights[i] : 1;
                total_weight += weights[i];
                if (weights[i] > 1) weighted = 1;
            }
            if (custom_lb) {
                mf_lb_candidate mcs[MF_MAX_ROUTE_UPSTREAMS];
                char addrbuf[MF_MAX_ROUTE_UPSTREAMS][160];
                char method[32], target[2048], path[MF_PATH_LEN], host[512];
                mf_lb_request lreq;
                uint32_t sel = 0;
                int lrc;
                memset(mcs, 0, sizeof(mcs));
                for (i = 0; i < total; i++) {
                    if (addrs[i].is_unix)
                        snprintf(addrbuf[i], sizeof(addrbuf[i]), "%s",
                                 addrs[i].path);
                    else
                        proxy_upstream_host(&addrs[i], addrbuf[i],
                                            sizeof(addrbuf[i]));
                    mcs[i].size = sizeof(mcs[i]);
                    mcs[i].version = 1;
                    mcs[i].index = i;
                    mcs[i].address = addrbuf[i];
                    mcs[i].healthy = !proxy_health_is_down(&addrs[i]);
                    mcs[i].active = proxy_lb_active(&addrs[i]);
                    mcs[i].weight = weights[i];
                }
                memset(&lreq, 0, sizeof(lreq));
                lreq.size = sizeof(lreq);
                lreq.version = 1;
                proxy_slice_nul(request ? request->method : (Slice){0},
                                method, sizeof(method));
                proxy_slice_nul(request ? request->target : (Slice){0},
                                target, sizeof(target));
                snprintf(path, sizeof(path), "%s",
                         decoded_path ? decoded_path : "");
                proxy_slice_nul(request ? request->host : (Slice){0},
                                host, sizeof(host));
                lreq.method = method;
                lreq.target = target;
                lreq.path = path;
                lreq.host = host;
                lreq.client_ip = client_addr ? client_addr : "";
                lrc = mf_modules_lb_select(cfg.lb_policy, &lreq, mcs, total,
                                           &sel);
                if (lrc == 1 && sel < total &&
                    !proxy_health_is_down(&addrs[sel])) {
                    p->address = addrs[sel];
                    selected_idx = sel;
                    found = 1;
                } else {
                    if (lrc < 0)
                        mf_log(MF_LOG_WARN,
                               "lb_policy %s failed; falling back to round-robin",
                               cfg.lb_policy);
                    for (i = 0; i < total; i++) {
                        if (!proxy_health_is_down(&addrs[i])) {
                            p->address = addrs[i];
                            selected_idx = i;
                            found = 1;
                            break;
                        }
                    }
                }
            } else if (weighted) {
                Route *mutable_route = (Route *)route;
                unsigned cursor = __atomic_fetch_add(
                    &mutable_route->lb_weight_cursor, 1, __ATOMIC_RELAXED);
                unsigned slot = cursor % total_weight;
                unsigned chosen = total;
                unsigned acc = 0;
                for (i = 0; i < total; i++) {
                    if (slot < acc + weights[i]) {
                        chosen = i;
                        break;
                    }
                    acc += weights[i];
                }
                if (chosen < total && !proxy_health_is_down(&addrs[chosen])) {
                    p->address = addrs[chosen];
                    selected_idx = chosen;
                    found = 1;
                } else {
                    for (i = 0; i < total; i++) {
                        unsigned idx = (cursor + i) % total;
                        if (!proxy_health_is_down(&addrs[idx])) {
                            p->address = addrs[idx];
                            selected_idx = idx;
                            found = 1;
                            break;
                        }
                    }
                }
            } else {
                static unsigned g_proxy_rr;
                unsigned start = __atomic_fetch_add(&g_proxy_rr, 1,
                                                    __ATOMIC_RELAXED);
                for (i = 0; i < total; i++) {
                    unsigned idx = (start + i) % total;
                    if (!proxy_health_is_down(&addrs[idx])) {
                        p->address = addrs[idx];
                        selected_idx = idx;
                        found = 1;
                        break;
                    }
                }
            }
            if (!found) { free(p); return NULL; }
            p->retry_count = total < MF_MAX_ROUTE_UPSTREAMS ? total : MF_MAX_ROUTE_UPSTREAMS;
            for (i = 0; i < p->retry_count; i++) p->retry_addrs[i] = addrs[i];
            p->retry_tried = 1u << selected_idx;
        } else {
            proxy_health_note_tls(&route->address, route->upstream_tls);
        }
    }
    p->tls = route->upstream_tls;
    p->tls_ready = 0;
    p->upload_chunked = (request->body_incomplete && request->chunked) ? 1 : 0;
    p->tls_verify = cfg.proxy_tls_verify;
    snprintf(p->tls_host, sizeof(p->tls_host), "%s", route->upstream_sni);
    snprintf(p->tls_ca, sizeof(p->tls_ca), "%s", cfg.proxy_tls_ca);
    snprintf(p->tls_cert, sizeof(p->tls_cert), "%s", cfg.proxy_tls_client_cert);
    snprintf(p->tls_key, sizeof(p->tls_key), "%s", cfg.proxy_tls_client_key);
    proxy_probe_start_once();
    if (proxy_health_is_down(&p->address)) {
        free(p);
        return NULL;
    }
    if (route->pool_count && cfg.lb_policy[0] &&
        strcmp(cfg.lb_policy, "round_robin") && strcmp(cfg.lb_policy, "rr") &&
        strcmp(cfg.lb_policy, "builtin")) {
        p->lb_tracked = 1;
        proxy_lb_delta(&p->address, 1);
    }

    /* Request line + filtered headers + body (with chunked framing when
     * trailers must be forwarded to the upstream HTTP/1.1 backend). */
    int fwd_trailers = (request->trailers.n > 0 && request->trailers.p != NULL);
    int saw_cl = 0, saw_tp = 0;
    proxy_upstream_host(&p->address, upstream_host, sizeof(upstream_host));
    buffer_printf(&p->send, "%.*s %.*s HTTP/1.1\r\n",
                  (int)request->method.n, request->method.p,
                  (int)request->target.n, request->target.p);
    http_header_iter_init(request, raw_headers, &iter);
    while (http_header_next(&iter, &name, &value)) {
        /* Connection/Upgrade are otherwise hop-by-hop, but for an Upgrade
         * request we re-emit them normalized after the header loop. */
        if (slice_ieq(name, "connection") || slice_ieq(name, "upgrade"))
            continue;
        if (http_header_hop(name)) continue;
        if (slice_ieq(name, "expect")) continue; /* Arremon satisfied 100-continue */
        if (slice_ieq(name, "host")) continue; /* rewritten below */
        /* Strip forwarding fields from arbitrary clients and emit a single trusted
     * chain derived from the effective client IP. The full forwarding headers are
     * overwritten (never appended to attacker-supplied chains). */
    if (slice_ieq(name, "x-forwarded-for") ||
        slice_ieq(name, "x-forwarded-host") ||
        slice_ieq(name, "x-real-ip") ||
        slice_ieq(name, "x-forwarded-for-server") ||
        slice_ieq(name, "forwarded")) continue;
        if (slice_ieq(name, "traceparent")) saw_tp = 1;
        if (fwd_trailers && (slice_ieq(name, "content-length") ||
                             slice_ieq(name, "trailer"))) continue;
        if (slice_ieq(name, "content-length")) saw_cl = 1;
        buffer_append(&p->send, name.p, name.n);
        buffer_append(&p->send, ": ", 2);
        buffer_append(&p->send, value.p, value.n);
        buffer_append(&p->send, "\r\n", 2);
    }
    /* Standard forwarding headers: rewrite Host to the upstream authority,
     * preserve the original Host in X-Forwarded-Host, and emit the effective
     * client IP (real IP behind trusted proxies) as the only X-Forwarded-For /
     * X-Real-IP values. Inbound forwarding headers were stripped above. */
    buffer_printf(&p->send, "Host: %s\r\n", upstream_host);
    if (request->host.n && request->host.p)
        buffer_printf(&p->send, "X-Forwarded-Host: %.*s\r\n",
                      (int)request->host.n, request->host.p);
    if (client_addr && client_addr[0]) {
        buffer_printf(&p->send, "X-Real-IP: %s\r\n", client_addr);
        buffer_printf(&p->send, "X-Forwarded-For: %s\r\n", client_addr);
    }
    if (server_addr && server_addr[0])
        buffer_printf(&p->send, "X-Forwarded-For-Server: %s\r\n",
                      server_addr);
    if (fwd_trailers) {
        /* Emit "Trailer:" names derived from trailer block lines. */
        const char *tp = request->trailers.p, *tend = tp + request->trailers.n;
        Buffer names = {0};
        buffer_puts(&p->send, "transfer-encoding: chunked\r\nTrailer: ");
        while (tp < tend) {
            const char *nl = memchr(tp, '\n', (size_t)(tend - tp));
            const char *colon = memchr(tp, ':', nl ? (size_t)(nl - tp) : (size_t)(tend - tp));
            size_t len = nl ? (size_t)(nl - tp) : (size_t)(tend - tp);
            if (colon && colon > tp) {
                if (names.len) buffer_puts(&names, ", ");
                buffer_append(&names, tp, (size_t)(colon - tp));
            }
            tp += len + (nl ? 1 : 0);
        }
        if (names.len) buffer_append(&p->send, names.data, names.len);
        buffer_free(&names);
        buffer_puts(&p->send, "\r\n");
    }
    if (!fwd_trailers && !saw_cl && (request->body_len || request->chunked) &&
        !(request->body_incomplete && request->chunked))
        buffer_printf(&p->send, "Content-Length: %zu\r\n", request->body_len);
    if (!saw_tp) {
        unsigned char rnd[24];
        /* Generate a W3C traceparent: random 16-byte trace-id + 8-byte
         * span-id (version 00, sampled). */
        if (proxy_random_bytes(rnd, sizeof(rnd)) == 0) {
            static const char hexd[] = "0123456789abcdef";
            char tid[33], sid[17];
            size_t bi;
            int all_zero = 1;
            for (bi = 0; bi < 16; bi++) {
                tid[bi * 2] = hexd[rnd[bi] >> 4];
                tid[bi * 2 + 1] = hexd[rnd[bi] & 0x0f];
                if (rnd[bi]) all_zero = 0;
            }
            tid[32] = 0;
            if (all_zero) tid[31] = '1';
            for (bi = 0; bi < 8; bi++) {
                sid[bi * 2] = hexd[rnd[16 + bi] >> 4];
                sid[bi * 2 + 1] = hexd[rnd[16 + bi] & 0x0f];
            }
            sid[16] = 0;
            {
                char tp[128];
                snprintf(tp, sizeof(tp), "traceparent: 00-%s-%s-01\r\n",
                         tid, sid);
                buffer_puts(&p->send, tp);
            }
        }
    }
    if (request->body_incomplete && request->chunked)
        buffer_puts(&p->send, "Transfer-Encoding: chunked\r\n");
    if (p->upgrade) {
        buffer_printf(&p->send, "Connection: Upgrade\r\nUpgrade: %.*s\r\n\r\n",
                      (int)request->upgrade.n, request->upgrade.p);
    } else {
        buffer_puts(&p->send, "Connection: keep-alive\r\n\r\n");
    }
    if (fwd_trailers) {
        if (request->body_len) {
            buffer_printf(&p->send, "%zx\r\n", request->body_len);
            buffer_append(&p->send, request->body, request->body_len);
            buffer_puts(&p->send, "\r\n");
        }
        buffer_puts(&p->send, "0\r\n");
        buffer_append(&p->send, request->trailers.p, request->trailers.n);
        buffer_puts(&p->send, "\r\n");
    } else if (request->body_len && !request->body_incomplete) {
        buffer_append(&p->send, request->body, request->body_len);
    }

    if (request->body_incomplete || p->upgrade) {
        p->retried = 1; /* streaming uploads/upgrades cannot be replayed */
    } else if (buffer_append(&p->req, p->send.data ? p->send.data : "", p->send.len)) {
        proxy_destroy(p);
        return NULL;
    }
    p->retryable = p->retry_count > 1 && !p->retried &&
        (slice_ieq(request->method, "GET") ||
         slice_ieq(request->method, "HEAD") ||
         slice_ieq(request->method, "PUT") ||
         slice_ieq(request->method, "DELETE") ||
         slice_ieq(request->method, "OPTIONS") ||
         slice_ieq(request->method, "TRACE"));
    p->fd = (p->tls || p->upgrade) ? -1 : proxy_pool_get(&p->address);
    if (p->fd >= 0) {
        p->from_pool = 1;
        p->connected = 1;
    } else {
        for (;;) {
            Address next;
            p->fd = connect_backend(&p->address);
            if (p->fd >= 0) break;
            proxy_health_fail(&p->address);
            proxy_health_passive_fail(&p->address);
            proxy_stat_inc(p, PROXY_STAT_UPSTREAM_FAILURE);
            if (!p->retryable || proxy_retry_select(p, &next) != 0) {
                proxy_destroy(p);
                return NULL;
            }
            proxy_stat_inc(p, PROXY_STAT_UPSTREAM_RETRY);
            if (p->lb_tracked) {
                proxy_lb_delta(&p->address, -1);
                proxy_lb_delta(&next, 1);
            }
            p->address = next;
        }
    }
    return (Backend *)p;
}

static int proxy_try_retry(Proxy *p) {
    Address next;
    if (p->retried || p->streaming) return -1;
    if (!p->from_pool) {
        if (!p->retryable || p->retry_count < 2) return -1;
        if (proxy_retry_select(p, &next) != 0) return -1;
        p->retried = 1;
        proxy_health_fail(&p->address);
        proxy_health_passive_fail(&p->address);
        proxy_stat_inc(p, PROXY_STAT_UPSTREAM_FAILURE);
        proxy_stat_inc(p, PROXY_STAT_UPSTREAM_RETRY);
        if (p->lb_tracked) {
            proxy_lb_delta(&p->address, -1);
            proxy_lb_delta(&next, 1);
        }
        p->address = next;
    } else {
        p->retried = 1;
        proxy_stat_inc(p, PROXY_STAT_UPSTREAM_RETRY);
    }
    if (p->tc) { mf_tls_client_free(p->tc); p->tc = NULL; }
    p->tls_ready = 0;
    if (p->fd >= 0) close(p->fd);
    p->fd = connect_backend(&p->address);
    if (p->fd < 0) {
        proxy_health_fail(&p->address);
        proxy_stat_inc(p, PROXY_STAT_UPSTREAM_FAILURE);
        p->fd = -1;
        return -1;
    }
    p->connected = 0;
    p->headers_done = 0;
    p->parsed = 0;
    p->recv.len = 0;
    if (p->recv.data) p->recv.data[0] = 0;
    buffer_free(&p->body);
    buffer_free(&p->response);
    buffer_free(&p->pending);
    buffer_free(&p->trailers);
    p->body_done = 0;
    p->content_length = 0;
    p->body_mode = 2;
    p->chunk_state = 0;
    p->chunk_remaining = 0;
    p->eof = 0;
    p->status = 502;
    p->done = 0;
    p->streaming = 0;
    p->stream_with_length = 0;
    p->upstream_close = 0;
    p->pool_ok = 0;
    p->send.len = 0;
    if (p->req.data && buffer_append(&p->send, p->req.data, p->req.len))
        return -1;
    p->from_pool = 0;
    return 0;
}

/* Drive the upstream TLS handshake. Returns 0 = ready/continue,
 * 1 = waiting for socket readiness (want flags set), -1 = error. */
static int proxy_tls_advance(Proxy *p) {
    int hr;
    if (!p->tls || p->tls_ready) return 0;
    if (!p->tc) {
        char terr[128];
        p->tc = mf_tls_client_new(p->fd,
                                  p->tls_host[0] ? p->tls_host : NULL,
                                  p->tls_verify,
                                  p->tls_ca[0] ? p->tls_ca : NULL,
                                  terr, sizeof(terr));
        if (!p->tc) return -1;
        if (p->tls_cert[0] && p->tls_key[0] &&
            mf_tls_client_set_client_cert(p->tc, p->tls_cert, p->tls_key,
                                          terr, sizeof(terr)) != 0) {
            mf_tls_client_free(p->tc);
            p->tc = NULL;
            return -1;
        }
    }
    hr = mf_tls_client_handshake(p->tc);
    if (hr > 0) return 1;
    if (hr < 0) return -1;
    p->tls_ready = 1;
    return 0;
}

static ssize_t proxy_write_upstream(Proxy *p, const char *data, size_t len) {
    if (p->tls) return mf_tls_client_write(p->tc, data, len);
    return write(p->fd, data, len);
}

#define PROXY_UPLOAD_HIGH_WATER (256u * 1024u)

static ssize_t proxy_upload_feed(Backend *b, const char *data, size_t len) {
    Proxy *p = (Proxy *)b;
    size_t room;
    if (!p || p->done) return -1;
    if (p->send.len >= PROXY_UPLOAD_HIGH_WATER) return 0;
    room = PROXY_UPLOAD_HIGH_WATER - p->send.len;
    if (len > room) len = room;
    if (len && buffer_append(&p->send, data, len)) return -1;
    return (ssize_t)len;
}

static int proxy_upload_finish(Backend *b) {
    (void)b;
    return 0; /* Content-Length framing completes the request implicitly */
}

/* Decoded request-body streaming (HTTP/2/HTTP/3). Unlike the HTTP/1 upload
 * path, which forwards the client's raw chunk framing, these octets are
 * de-framed body bytes; add upstream chunked framing when the request has no
 * Content-Length. */
static ssize_t proxy_upload_feed_decoded(Backend *b, const char *data,
                                         size_t len) {
    Proxy *p = (Proxy *)b;
    size_t accepted = 0;
    if (!p || p->done) return -1;
    if (!p->upload_chunked) return proxy_upload_feed(b, data, len);
    while (accepted < len) {
        size_t room, n;
        char hdr[24];
        int hn;
        if (p->send.len >= PROXY_UPLOAD_HIGH_WATER) break;
        room = PROXY_UPLOAD_HIGH_WATER - p->send.len;
        if (room <= 64) break;
        n = len - accepted;
        if (n > room - 32) n = room - 32;
        if (n > 16384) n = 16384;
        if (!n) break;
        hn = snprintf(hdr, sizeof(hdr), "%zx\r\n", n);
        if (hn <= 0 || (size_t)hn >= sizeof(hdr)) return -1;
        if (buffer_append(&p->send, hdr, (size_t)hn) ||
            buffer_append(&p->send, data + accepted, n) ||
            buffer_puts(&p->send, "\r\n"))
            return -1;
        accepted += n;
    }
    return (ssize_t)accepted;
}

static int proxy_upload_finish_decoded(Backend *b, const char *trailers,
                                       size_t trailers_len) {
    Proxy *p = (Proxy *)b;
    if (!p) return -1;
    if (!p->upload_chunked) return 0; /* Content-Length already satisfied */
    if (buffer_puts(&p->send, "0\r\n")) return -1;
    if (trailers_len && buffer_append(&p->send, trailers, trailers_len))
        return -1;
    if (buffer_puts(&p->send, "\r\n")) return -1;
    return 0;
}

static int proxy_want(const Backend *b) {
    const Proxy *p = (const Proxy *)b;
    if (p->done) return 0;
    if (p->tls && !p->tls_ready) {
        if (p->connected && p->tc) {
            int w = 0;
            if (mf_tls_client_want_read(p->tc)) w |= BEV_READ;
            if (mf_tls_client_want_write(p->tc)) w |= BEV_WRITE;
            if (w) return w;
        }
        return BEV_WRITE;
    }
    if (p->send.len) return BEV_WRITE;
    /* Streaming backpressure: hold off reading the backend while the
     * client socket still owes us a flush. */
    if (p->streaming && p->pending.len) return 0;
    return BEV_READ;
}

static int proxy_result(const Proxy *p) {
    if (p->upgrade_ready) return 1; /* server adopts the connection as a tunnel */
    if (p->streaming) return 1; /* response already started: close/drain */
    return p->status ? -1 : 1;
}

static int proxy_event(Backend *b, int event) {
    Proxy *p = (Proxy *)b;
    if (event == BEV_TIMEOUT) {
        if (p->done) return proxy_result(p);
        finish(p, 504);
        return proxy_result(p);
    }
    if (event == BEV_FLUSH) {
        /* The client sink became writable again: drain the pending body
         * bytes. Must run even after finish() flagged the response done
         * (e.g. the backend hit EOF while the client was still blocked). */
        size_t off = 0;
        while (off < p->pending.len) {
            ssize_t w = p->client->write(p->client->ctx,
                                         p->pending.data + off,
                                         p->pending.len - off);
            if (w > 0) {
                off += (size_t)w;
                continue;
            }
            if (w == 0) break;
            finish(p, 502);
            return proxy_result(p);
        }
        if (off) {
            memmove(p->pending.data, p->pending.data + off,
                    p->pending.len - off);
            p->pending.len -= off;
        }
        if (p->pending.len) return 0; /* still blocked on the client */
        if (!p->done) {
            /* Resume parsing any body bytes already read into p->recv;
             * the backend may have nothing further to send. */
            pump_body(p);
            if (p->done) return proxy_result(p);
            return 0;
        }
        return proxy_result(p);
    }
    if (p->done) return proxy_result(p);
    if (event == BEV_WRITE) {
        if (!p->connected) {
            int error = 0;
            socklen_t len = sizeof(error);
            getsockopt(p->fd, SOL_SOCKET, SO_ERROR, &error, &len);
            if (error) {
                if (proxy_try_retry(p) == 0) return BEV_RECONNECT;
                finish(p, 502);
                return proxy_result(p);
            }
            p->connected = 1;
        }
        if (p->tls && !p->tls_ready) {
            int tr = proxy_tls_advance(p);
            if (tr < 0) {
                if (!p->headers_done && proxy_try_retry(p) == 0)
                    return BEV_RECONNECT;
                finish(p, 502);
                return proxy_result(p);
            }
            if (tr > 0) return 0; /* handshake needs an event */
        }
        while (p->send.len) {
            ssize_t n = proxy_write_upstream(p, p->send.data, p->send.len);
            if (n > 0) {
                memmove(p->send.data, p->send.data + n, p->send.len - (size_t)n);
                p->send.len -= (size_t)n;
            } else if (n == 0) {
                return 0; /* TLS wants read/write readiness */
            } else if (n < 0 && p->tls) {
                if (!p->headers_done && proxy_try_retry(p) == 0)
                    return BEV_RECONNECT;
                finish(p, 502);
                return proxy_result(p);
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return 0; /* socket full; wait for EPOLLOUT */
            } else {
                if (!p->headers_done && proxy_try_retry(p) == 0)
                    return BEV_RECONNECT;
                finish(p, 502);
                return proxy_result(p);
            }
        }
        return 0;
    }
    /* BEV_READ: read incrementally and pump the parser as bytes arrive.
     * Streaming responses stop reading while the client sink is blocked,
     * so backpressure reaches the backend and memory stays bounded. */
    if (p->streaming && p->pending.len) return 0;
    if (p->tls && !p->tls_ready) {
        int tr = proxy_tls_advance(p);
        if (tr < 0) {
            if (!p->headers_done && proxy_try_retry(p) == 0)
                return BEV_RECONNECT;
            finish(p, 502);
            return proxy_result(p);
        }
        return 0; /* wait for the next event / send the request next */
    }
    for (;;) {
        ssize_t n;
        if (buffer_reserve(&p->recv, 16384)) {
            finish(p, 502);
            return proxy_result(p);
        }
        if (p->tls) {
            n = mf_tls_client_read(p->tc, p->recv.data + p->recv.len,
                                   p->recv.cap - p->recv.len - 1);
            if (n == 0) break;  /* would block */
            if (n == -2) n = 0; /* clean EOF */
            if (n < 0) {
                if (!p->headers_done && proxy_try_retry(p) == 0)
                    return BEV_RECONNECT;
                finish(p, 502);
                return proxy_result(p);
            }
        } else {
            n = read(p->fd, p->recv.data + p->recv.len,
                     p->recv.cap - p->recv.len - 1);
        }
        if (n > 0) {
            p->recv.len += (size_t)n;
            p->recv.data[p->recv.len] = 0;
            if (!p->headers_done) parse_headers(p);
            if (p->done) return proxy_result(p);
            if (p->headers_done) pump_body(p);
            if (p->done) return proxy_result(p);
            if (p->streaming && p->pending.len) return 0;
            continue;
        }
        if (n == 0) {
            p->eof = 1;
            if (!p->headers_done) {
                if (proxy_try_retry(p) == 0) return BEV_RECONNECT;
                finish(p, 502);
                return proxy_result(p);
            }
            pump_body(p);
            if (p->done) return proxy_result(p);
            if (p->streaming && p->pending.len) return 0;
            finish(p, 502);
            return proxy_result(p);
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        if (!p->headers_done && proxy_try_retry(p) == 0) return BEV_RECONNECT;
        finish(p, 502);
        return proxy_result(p);
    }
    return 0;
}

static const Buffer *proxy_response(const Backend *b) {
    const Proxy *p = (const Proxy *)b;
    return p->done && !p->status && !p->streaming && !p->upgrade_ready
               ? &p->response
               : NULL;
}

static int proxy_status(const Backend *b) {
    const Proxy *p = (const Proxy *)b;
    return p->status ? p->status : 502;
}

static int proxy_fd(const Backend *b) {
    return ((const Proxy *)b)->fd;
}

static void proxy_free(Backend *b) {
    if (b) proxy_destroy((Proxy *)b);
}

static int proxy_streams(const Backend *b) {
    return ((const Proxy *)b)->streaming;
}

static int proxy_client_blocked(const Backend *b) {
    return ((const Proxy *)b)->pending.len ? 1 : 0;
}

static int proxy_finished(const Backend *b) {
    return ((const Proxy *)b)->done;
}

static const Buffer *proxy_resp_trailers(const Backend *b) {
    const Proxy *p = (const Proxy *)b;
    return (p && p->trailers.len) ? &p->trailers : NULL;
}

static int proxy_upgrade_ready(const Backend *b) {
    const Proxy *p = (const Proxy *)b;
    return p && p->upgrade_ready;
}

/* TLS callbacks handed to an adopted Upgrade tunnel (keeps ws.c free of a
 * link-time TLS dependency for fuzz/unit targets). */
static ssize_t proxy_ws_tls_write(void *ctx, const void *data, size_t len) {
    return mf_tls_client_write((MfTlsClient *)ctx, data, len);
}
static ssize_t proxy_ws_tls_read(void *ctx, void *buf, size_t len) {
    return mf_tls_client_read((MfTlsClient *)ctx, buf, len);
}
static int proxy_ws_tls_want_read(const void *ctx) {
    return mf_tls_client_want_read((const MfTlsClient *)ctx);
}
static int proxy_ws_tls_want_write(const void *ctx) {
    return mf_tls_client_want_write((const MfTlsClient *)ctx);
}
static void proxy_ws_tls_destroy(void *ctx) {
    mf_tls_client_free((MfTlsClient *)ctx);
}
static const WsTlsOps proxy_ws_tls_ops = {
    .ctx = NULL,
    .write = proxy_ws_tls_write,
    .read = proxy_ws_tls_read,
    .want_read = proxy_ws_tls_want_read,
    .want_write = proxy_ws_tls_want_write,
    .destroy = proxy_ws_tls_destroy
};

/* Hand the upgraded upstream connection to a raw tunnel. Always consumes and
 * frees the Proxy; on success the tunnel takes ownership of fd/TLS and any
 * bytes already buffered after the 101 headers. */
static WsTunnel *proxy_take_upgrade(Backend *b) {
    Proxy *p = (Proxy *)b;
    WsTunnel *ws;
    if (!p || !p->upgrade_ready) {
        if (p) proxy_destroy(p);
        return NULL;
    }
    ws = ws_adopt_upgrade(p->fd, p->tc ? &proxy_ws_tls_ops : NULL, p->tc,
                          p->client,
                          p->response.data ? p->response.data : "",
                          p->response.len,
                          p->recv.data ? p->recv.data : "", p->recv.len);
    if (ws) {
        p->fd = -1;
        p->tc = NULL;
    }
    proxy_destroy(p);
    return ws;
}