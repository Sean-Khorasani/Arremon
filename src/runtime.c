/* Runtime control plane: shared-memory control block + admin socket.
 *
 * Design goals (competitive with HAProxy's Runtime API and the Caddy
 * admin API, but dependency-free):
 *   - per-site pause/resume that preserves sessions: a paused site 503s
 *     NEW requests, but established keep-alive connections, WebSocket
 *     tunnels and the response cache all survive untouched;
 *   - atomic per-site stats (requests, 4xx/5xx, bytes out, active conns)
 *     and a lock-free connection table, all in one SHM block created in
 *     main() before fork and inherited by every worker;
 *   - one unix-socket line protocol (ping|list|status|stats|conns|
 *     pause|resume|enable|drain|undrain|quit|help) served inside each
 *     worker; the CLI verbs are thin clients of it.
 */
#define _GNU_SOURCE
#include "runtime.h"
#include "logging.h"
#include "gateway.h"
#include "module_sys.h"
#include "module_obs.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>

#include "audit.h"

/* The live config (defined in server.c): site names, roots and listen
 * addresses are rendered by the admin commands, and "<site>" arguments
 * (index or server_name) are resolved against it. */
extern Config cfg;
extern void mf_cache_flush_all(void);
extern void mf_cache_flush_site(unsigned idx);

MfCtl *mf_ctl; /* the shared control block; NULL = runtime control off */
static char admin_last_actor[64] = "local";
static int admin_last_readonly;
static char ctl_shm_name[80];
static size_t ctl_map_len;

/* Defined in server.c: the active config path (namespaces multiple
 * instances' SHM control blocks). */
extern const char *mf_config_path();

static uint64_t ctl_hash(const char *s) {
    uint64_t h = 1469598103934665603ULL; /* FNV-1a */
    while (s && *s) {
        h ^= (unsigned char)*s++;
        h *= 1099511628211ULL;
    }
    return h;
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* ---------- SHM control block ---------- */

int mf_ctl_init(void) {
    char name[80];
    char resolved[4096];
    const char *key = mf_config_path();
    uint64_t hash;
    int fd;
    MfCtl *ctl;
    size_t shm_off = (sizeof(MfCtl) + 15u) & ~(size_t)15u;
    size_t len = shm_off + cfg.module_shm_size;
    uint32_t i;
    if (!key || !key[0]) key = "/default";
    if (realpath(key, resolved)) key = resolved;
    hash = ctl_hash(key);
    /* Instance-scoped namespace: distinct configs never share/unlink each
     * other's control block; a restart with the same config reuses the name
     * so stale blocks are cleaned. */
    snprintf(name, sizeof(name), "/mfws-ctl-%ld-%016llx", (long)getuid(),
             (unsigned long long)hash);
    snprintf(ctl_shm_name, sizeof(ctl_shm_name), "%s", name);
    shm_unlink(name); /* start clean: a stale block must not confuse clients */
    fd = shm_open(name, O_CREAT | O_RDWR | O_EXCL, 0600);
    if (fd < 0) return -1;
    if (ftruncate(fd, (off_t)len)) {
        close(fd);
        shm_unlink(name);
        return -1;
    }
    ctl = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (ctl == MAP_FAILED) {
        shm_unlink(name);
        return -1;
    }
    memset(ctl, 0, len);
    if (key && key[0]) {
        size_t kn = strlen(key);
        if (kn >= sizeof(ctl->config_path))
            kn = sizeof(ctl->config_path) - 1;
        memcpy(ctl->config_path, key, kn);
        ctl->config_path[kn] = 0;
    }
    __atomic_store_n(&ctl->magic, MF_CTL_MAGIC, __ATOMIC_RELEASE);
    __atomic_store_n(&ctl->version, 2u, __ATOMIC_RELAXED);
    __atomic_store_n(&ctl->site_count, cfg.site_count, __ATOMIC_RELAXED);
    __atomic_store_n(&ctl->max_sites, (uint32_t)MF_MAX_SITES, __ATOMIC_RELAXED);
    __atomic_store_n(&ctl->boot_ms, mono_ms(), __ATOMIC_RELAXED);
    __atomic_store_n(&ctl->master_pid, getpid(), __ATOMIC_RELAXED);
    /* Treiber stack of free slot indices: free_list[i] holds the next
     * free slot, UINT32_MAX terminates the list. */
    for (i = 0; i < MF_CTL_MAX_CONNS; i++)
        __atomic_store_n(&ctl->free_list[i],
                         i + 1 < MF_CTL_MAX_CONNS ? i + 1 : UINT32_MAX,
                         __ATOMIC_RELAXED);
    __atomic_store_n(&ctl->conn_free_head, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&ctl->conn_count, 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&ctl->log_level, (uint32_t)mf_log_level, __ATOMIC_RELAXED);
    __atomic_store_n(&ctl->log_format, (uint32_t)mf_log_format, __ATOMIC_RELAXED);
    ctl_map_len = len;
    mf_shm_arena_init((unsigned char *)ctl + shm_off, cfg.module_shm_size);
    mf_ctl = ctl;
    return 0;
}

void mf_ctl_destroy(void) {
    MfCtl *ctl = mf_ctl;
    if (!ctl) return;
    mf_ctl = NULL;
    mf_shm_arena_reset();
    munmap(ctl, ctl_map_len ? ctl_map_len : sizeof(MfCtl));
    if (ctl_shm_name[0]) shm_unlink(ctl_shm_name);
}

void mf_ctl_register_worker(MfCtl *ctl, pid_t pid) {
    uint32_t i;
    if (!ctl) return;
    for (i = 0; i < MF_CTL_MAX_WORKERS; i++) {
        pid_t zero = 0;
        if (__atomic_compare_exchange_n(&ctl->workers[i], &zero, pid, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            __atomic_fetch_add(&ctl->worker_count, 1u, __ATOMIC_ACQ_REL);
            return;
        }
    }
}

void mf_ctl_unregister_worker(MfCtl *ctl, pid_t pid) {
    uint32_t i;
    if (!ctl || pid <= 0) return;
    for (i = 0; i < MF_CTL_MAX_WORKERS; i++) {
        pid_t expect = pid;
        if (__atomic_compare_exchange_n(&ctl->workers[i], &expect, (pid_t)0,
                                        0, __ATOMIC_ACQ_REL,
                                        __ATOMIC_RELAXED)) {
            if (__atomic_load_n(&ctl->worker_count, __ATOMIC_RELAXED))
                __atomic_fetch_sub(&ctl->worker_count, 1u, __ATOMIC_RELAXED);
            return;
        }
    }
}

int mf_site_state(unsigned idx) {
    if (!mf_ctl || idx >= cfg.site_count) return MF_SITE_RUNNING;
    return (int)__atomic_load_n(&mf_ctl->sites[idx].state, __ATOMIC_ACQUIRE);
}

void mf_site_set_state(unsigned idx, SiteState st) {
    if (!mf_ctl || idx >= cfg.site_count) return;
    __atomic_store_n(&mf_ctl->sites[idx].state, (uint32_t)st,
                     __ATOMIC_RELEASE);
}

const char *mf_site_state_name(SiteState st) {
    switch (st) {
    case MF_SITE_RUNNING: return "running";
    case MF_SITE_PAUSED: return "paused";
    case MF_SITE_DRAINING: return "draining";
    default: return "?";
    }
}

void mf_stat_request(unsigned idx, int status, uint64_t bytes) {
    if (!mf_ctl || idx >= cfg.site_count) return;
    __atomic_fetch_add(&mf_ctl->sites[idx].requests, 1u, __ATOMIC_RELAXED);
    if (status >= 500)
        __atomic_fetch_add(&mf_ctl->sites[idx].err_5xx, 1u, __ATOMIC_RELAXED);
    else if (status >= 400)
        __atomic_fetch_add(&mf_ctl->sites[idx].err_4xx, 1u, __ATOMIC_RELAXED);
    if (bytes)
        __atomic_fetch_add(&mf_ctl->sites[idx].bytes_out, bytes,
                           __ATOMIC_RELAXED);
}

/* Record one request duration into the per-site Prometheus histogram. */
void mf_stat_latency(unsigned idx, uint64_t us) {
    static const uint64_t bounds[MF_LAT_BUCKETS] = {
        1000, 2500, 5000, 10000, 25000, 50000,
        100000, 250000, 500000, 1000000, 2500000, 5000000
    };
    unsigned b = MF_LAT_BUCKETS;
    unsigned i;
    if (!mf_ctl || idx >= cfg.site_count) return;
    for (i = 0; i < MF_LAT_BUCKETS; i++)
        if (us <= bounds[i]) { b = i; break; }
    __atomic_fetch_add(&mf_ctl->sites[idx].lat_buckets[b], 1u, __ATOMIC_RELAXED);
    __atomic_fetch_add(&mf_ctl->sites[idx].lat_sum_us, us, __ATOMIC_RELAXED);
    __atomic_fetch_add(&mf_ctl->sites[idx].lat_count, 1u, __ATOMIC_RELAXED);
}

/* Process-shared spinlocks (short critical sections only). */
static inline void ctl_spin_lock(volatile uint32_t *lock) {
    while (__atomic_exchange_n(lock, 1u, __ATOMIC_ACQUIRE)) {
        while (__atomic_load_n(lock, __ATOMIC_RELAXED)) {
#if defined(__x86_64__) || defined(__i386__)
            __asm__ __volatile__("pause");
#endif
        }
    }
}

static inline void ctl_spin_unlock(volatile uint32_t *lock) {
    __atomic_store_n(lock, 0u, __ATOMIC_RELEASE);
}

void mf_ctl_gateway_lock(void) {
    if (mf_ctl) ctl_spin_lock(&mf_ctl->gateway_lock);
}

void mf_ctl_gateway_unlock(void) {
    if (mf_ctl) ctl_spin_unlock(&mf_ctl->gateway_lock);
}

static MfReplayEntry local_replay[MF_REPLAY_ENTRIES];
static volatile uint32_t local_replay_lock;

static uint32_t replay_hash(const uint8_t id[32]) {
    uint32_t h = 2166136261u;
    size_t i;
    for (i = 0; i < 32; i++) {
        h ^= id[i];
        h *= 16777619u;
    }
    return h;
}

int mf_replay_check_record(const uint8_t id[32], uint64_t now_ms,
                           uint64_t max_age_ms) {
    MfReplayEntry *tab;
    volatile uint32_t *lock;
    uint32_t base;
    size_t i;
    int rc = -1;
    if (!id || max_age_ms == 0) return -1;
    if (mf_ctl) {
        tab = mf_ctl->replay;
        lock = &mf_ctl->replay_lock;
    } else {
        tab = local_replay;
        lock = &local_replay_lock;
    }
    base = replay_hash(id) % MF_REPLAY_ENTRIES;
    ctl_spin_lock(lock);
    for (i = 0; i < MF_REPLAY_ENTRIES; i++) {
        MfReplayEntry *e = &tab[(base + i) % MF_REPLAY_ENTRIES];
        uint32_t used = __atomic_load_n(&e->used, __ATOMIC_RELAXED);
        if (!used || (e->seen_ms <= now_ms &&
                      now_ms - e->seen_ms > max_age_ms)) {
            memcpy(e->id, id, 32);
            e->seen_ms = now_ms;
            __atomic_store_n(&e->used, 1u, __ATOMIC_RELAXED);
            rc = 0;
            break;
        }
        if (memcmp(e->id, id, 32) == 0) {
            rc = -1; /* replay detected */
            break;
        }
    }
    ctl_spin_unlock(lock);
    return rc;
}

/* Protects the connection free list, row lifecycle and per-site active
 * counters across workers.  The previous lock-free Treiber stack was
 * vulnerable to ABA/lost slots under multi-worker churn (leaked
 * conn_count/active counters and stale rows). */
static inline void ctl_conn_lock(MfCtl *ctl) {
    ctl_spin_lock(&ctl->conn_lock);
}

static inline void ctl_conn_unlock(MfCtl *ctl) {
    ctl_spin_unlock(&ctl->conn_lock);
}

uint32_t mf_conn_add(uint32_t fd, unsigned site, uint64_t now) {
    uint32_t head, slot;
    if (!mf_ctl) return UINT32_MAX;
    ctl_conn_lock(mf_ctl);
    head = mf_ctl->conn_free_head;
    if (head == UINT32_MAX) {
        ctl_conn_unlock(mf_ctl);
        return UINT32_MAX; /* table full */
    }
    slot = head; /* the head index itself is the allocated slot */
    mf_ctl->conn_free_head = mf_ctl->free_list[slot];
    {
        struct ConnRow *row = &mf_ctl->conns[slot];
        __atomic_store_n(&row->fd, fd, __ATOMIC_RELAXED);
        __atomic_store_n(&row->site,
                         site < cfg.site_count ? site : UINT32_MAX,
                         __ATOMIC_RELAXED);
        __atomic_store_n(&row->state, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&row->opened_ms, now, __ATOMIC_RELAXED);
        __atomic_store_n(&row->deadline, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&row->in_use, 1u, __ATOMIC_RELEASE);
        __atomic_fetch_add(&mf_ctl->conn_count, 1u, __ATOMIC_RELAXED);
        if (site < cfg.site_count)
            __atomic_fetch_add(&mf_ctl->sites[site].active, 1u,
                               __ATOMIC_RELAXED);
    }
    ctl_conn_unlock(mf_ctl);
    return slot;
}

void mf_conn_update(uint32_t slot, uint32_t state, uint64_t deadline) {
    struct ConnRow *row;
    if (!mf_ctl || slot >= MF_CTL_MAX_CONNS) return;
    row = &mf_ctl->conns[slot];
    if (!__atomic_load_n(&row->in_use, __ATOMIC_ACQUIRE)) return;
    __atomic_store_n(&row->state, state, __ATOMIC_RELAXED);
    __atomic_store_n(&row->deadline, deadline, __ATOMIC_RELAXED);
}

/* Re-attributes a live connection after SNI/Host selects a site. */
void mf_conn_set_site(uint32_t slot, unsigned site) {
    struct ConnRow *row;
    uint32_t old;
    if (!mf_ctl || slot >= MF_CTL_MAX_CONNS || site >= cfg.site_count) return;
    row = &mf_ctl->conns[slot];
    ctl_conn_lock(mf_ctl);
    if (!__atomic_load_n(&row->in_use, __ATOMIC_ACQUIRE)) {
        ctl_conn_unlock(mf_ctl);
        return;
    }
    old = __atomic_exchange_n(&row->site, site, __ATOMIC_ACQ_REL);
    if (old != site) {
        if (old < cfg.site_count)
            __atomic_fetch_sub(&mf_ctl->sites[old].active, 1u,
                               __ATOMIC_RELAXED);
        __atomic_fetch_add(&mf_ctl->sites[site].active, 1u,
                           __ATOMIC_RELAXED);
    }
    ctl_conn_unlock(mf_ctl);
}

/* Copies the client address into the connection-table row (best effort). */
void mf_conn_set_client(uint32_t slot, const char *client) {
    struct ConnRow *row;
    if (!mf_ctl || !client || slot >= MF_CTL_MAX_CONNS) return;
    row = &mf_ctl->conns[slot];
    ctl_conn_lock(mf_ctl);
    if (__atomic_load_n(&row->in_use, __ATOMIC_ACQUIRE)) {
        strncpy(row->client, client, sizeof(row->client) - 1);
        row->client[sizeof(row->client) - 1] = 0;
    }
    ctl_conn_unlock(mf_ctl);
}

void mf_conn_del(uint32_t slot) {
    uint32_t head;
    if (!mf_ctl || slot >= MF_CTL_MAX_CONNS) return;
    ctl_conn_lock(mf_ctl);
    {
        struct ConnRow *row = &mf_ctl->conns[slot];
        uint32_t site = __atomic_load_n(&row->site, __ATOMIC_RELAXED);
        uint32_t expect = 1u;
        if (!__atomic_compare_exchange_n(&row->in_use, &expect, 0u, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            ctl_conn_unlock(mf_ctl);
            return; /* already freed */
        }
        if (site < cfg.site_count)
            __atomic_fetch_sub(&mf_ctl->sites[site].active, 1u,
                               __ATOMIC_RELAXED);
        if (__atomic_load_n(&mf_ctl->conn_count, __ATOMIC_RELAXED))
            __atomic_fetch_sub(&mf_ctl->conn_count, 1u, __ATOMIC_RELAXED);
        row->client[0] = 0;
    }
    head = mf_ctl->conn_free_head;
    mf_ctl->free_list[slot] = head;
    mf_ctl->conn_free_head = slot;
    ctl_conn_unlock(mf_ctl);
}

int mf_ctl_resolve_site(const char *arg, unsigned *out) {
    unsigned i;
    char *end;
    unsigned long v;
    if (!arg || !arg[0]) return -1;
    /* Numeric index? */
    errno = 0;
    v = strtoul(arg, &end, 10);
    if (end && end != arg && !*end) {
        if (v < cfg.site_count) { *out = (unsigned)v; return 0; }
        return -1;
    }
    /* Name match: exact first, then wildcard. */
    {
        Slice host = {arg, strlen(arg)};
        const Site *exact = NULL, *wild = NULL;
        for (i = 0; i < cfg.site_count; i++) {
            unsigned k;
            for (k = 0; k < cfg.sites[i].name_count; k++) {
                const SiteName *nm = &cfg.sites[i].names[k];
                if (!nm->name[0]) continue;
                if (nm->is_wildcard) {
                    if (!wild && mf_name_matches(nm, host)) wild = &cfg.sites[i];
                } else if (!exact && mf_name_matches(nm, host)) {
                    exact = &cfg.sites[i];
                }
            }
        }
        if (exact) { *out = (unsigned)(exact - cfg.sites); return 0; }
        if (wild) { *out = (unsigned)(wild - cfg.sites); return 0; }
    }
    return -1;
}

/* ---------- cross-worker small KV store ---------- */

static uint64_t kv_now_ms(void) {
    return mono_ms();
}

static int kv_key_valid(const char *ns, const char *key) {
    return ns && ns[0] && key && key[0] &&
           strlen(ns) < MF_CTL_KV_NS_LEN && strlen(key) < MF_CTL_KV_KEY_LEN;
}

int mf_ctl_kv_get(const char *ns, const char *key, void *out, size_t cap,
                  size_t *len) {
    MfCtl *ctl = mf_ctl;
    uint64_t now = kv_now_ms();
    uint32_t i;
    int rc = -1;
    if (!ctl) return -2;
    if (!kv_key_valid(ns, key)) return -2;
    ctl_spin_lock(&ctl->kv_lock);
    for (i = 0; i < MF_CTL_KV_SLOTS; i++) {
        if (!__atomic_load_n(&ctl->kv[i].used, __ATOMIC_ACQUIRE)) continue;
        if (ctl->kv[i].expires_ms && ctl->kv[i].expires_ms <= now) {
            __atomic_store_n(&ctl->kv[i].used, 0u, __ATOMIC_RELEASE);
            continue;
        }
        if (!strcmp(ctl->kv[i].ns, ns) && !strcmp(ctl->kv[i].key, key)) {
            uint32_t vl = ctl->kv[i].len;
            if (len) *len = vl;
            if (out) {
                if (cap < vl) { rc = -2; break; }
                memcpy(out, ctl->kv[i].val, vl);
            }
            rc = 0;
            break;
        }
    }
    ctl_spin_unlock(&ctl->kv_lock);
    return rc;
}

int mf_ctl_kv_set(const char *ns, const char *key, const void *val, size_t len,
                  uint32_t ttl_ms) {
    MfCtl *ctl = mf_ctl;
    uint64_t now = kv_now_ms();
    uint32_t i, slot = MF_CTL_KV_SLOTS;
    if (!ctl || (!val && len)) return -2;
    if (!kv_key_valid(ns, key) || len > MF_CTL_KV_VAL_LEN) return -2;
    ctl_spin_lock(&ctl->kv_lock);
    for (i = 0; i < MF_CTL_KV_SLOTS; i++) {
        if (!__atomic_load_n(&ctl->kv[i].used, __ATOMIC_ACQUIRE)) {
            if (slot == MF_CTL_KV_SLOTS) slot = i;
            continue;
        }
        if (ctl->kv[i].expires_ms && ctl->kv[i].expires_ms <= now) {
            __atomic_store_n(&ctl->kv[i].used, 0u, __ATOMIC_RELEASE);
            if (slot == MF_CTL_KV_SLOTS) slot = i;
            continue;
        }
        if (!strcmp(ctl->kv[i].ns, ns) && !strcmp(ctl->kv[i].key, key)) {
            slot = i;
            break;
        }
    }
    if (slot == MF_CTL_KV_SLOTS) {
        ctl_spin_unlock(&ctl->kv_lock);
        return -2;
    }
    ctl->kv[slot].expires_ms = ttl_ms ? now + ttl_ms : 0;
    snprintf(ctl->kv[slot].ns, sizeof(ctl->kv[slot].ns), "%s", ns);
    snprintf(ctl->kv[slot].key, sizeof(ctl->kv[slot].key), "%s", key);
    ctl->kv[slot].len = (uint32_t)len;
    if (len) memcpy(ctl->kv[slot].val, val, len);
    __atomic_store_n(&ctl->kv[slot].used, 1u, __ATOMIC_RELEASE);
    ctl_spin_unlock(&ctl->kv_lock);
    return 0;
}

int mf_ctl_kv_del(const char *ns, const char *key) {
    MfCtl *ctl = mf_ctl;
    uint32_t i;
    int rc = -1;
    if (!ctl) return -2;
    if (!kv_key_valid(ns, key)) return -2;
    ctl_spin_lock(&ctl->kv_lock);
    for (i = 0; i < MF_CTL_KV_SLOTS; i++) {
        if (!__atomic_load_n(&ctl->kv[i].used, __ATOMIC_ACQUIRE)) continue;
        if (!strcmp(ctl->kv[i].ns, ns) && !strcmp(ctl->kv[i].key, key)) {
            __atomic_store_n(&ctl->kv[i].used, 0u, __ATOMIC_RELEASE);
            rc = 0;
            break;
        }
    }
    ctl_spin_unlock(&ctl->kv_lock);
    return rc;
}

int mf_ctl_kv_incr(const char *ns, const char *key, int64_t delta,
                   int64_t *value) {
    MfCtl *ctl = mf_ctl;
    uint64_t now = kv_now_ms();
    uint32_t i, slot = MF_CTL_KV_SLOTS;
    int64_t cur = 0;
    if (!ctl || !kv_key_valid(ns, key)) return -2;
    ctl_spin_lock(&ctl->kv_lock);
    for (i = 0; i < MF_CTL_KV_SLOTS; i++) {
        if (!__atomic_load_n(&ctl->kv[i].used, __ATOMIC_ACQUIRE)) {
            if (slot == MF_CTL_KV_SLOTS) slot = i;
            continue;
        }
        if (ctl->kv[i].expires_ms && ctl->kv[i].expires_ms <= now) {
            __atomic_store_n(&ctl->kv[i].used, 0u, __ATOMIC_RELEASE);
            if (slot == MF_CTL_KV_SLOTS) slot = i;
            continue;
        }
        if (!strcmp(ctl->kv[i].ns, ns) && !strcmp(ctl->kv[i].key, key)) {
            slot = i;
            if (ctl->kv[i].len == sizeof(int64_t))
                memcpy(&cur, ctl->kv[i].val, sizeof(int64_t));
            break;
        }
    }
    if (slot == MF_CTL_KV_SLOTS) {
        ctl_spin_unlock(&ctl->kv_lock);
        return -2;
    }
    cur += delta;
    ctl->kv[slot].expires_ms = 0;
    snprintf(ctl->kv[slot].ns, sizeof(ctl->kv[slot].ns), "%s", ns);
    snprintf(ctl->kv[slot].key, sizeof(ctl->kv[slot].key), "%s", key);
    ctl->kv[slot].len = (uint32_t)sizeof(int64_t);
    memcpy(ctl->kv[slot].val, &cur, sizeof(int64_t));
    __atomic_store_n(&ctl->kv[slot].used, 1u, __ATOMIC_RELEASE);
    if (value) *value = cur;
    ctl_spin_unlock(&ctl->kv_lock);
    return 0;
}

int mf_ctl_kv_incr_ttl(const char *ns, const char *key, int64_t delta,
                       uint32_t ttl_ms, int64_t *value) {
    MfCtl *ctl = mf_ctl;
    uint64_t now = kv_now_ms();
    uint32_t i, slot = MF_CTL_KV_SLOTS;
    int64_t cur = 0;
    if (!ctl || !kv_key_valid(ns, key)) return -2;
    ctl_spin_lock(&ctl->kv_lock);
    for (i = 0; i < MF_CTL_KV_SLOTS; i++) {
        if (!__atomic_load_n(&ctl->kv[i].used, __ATOMIC_ACQUIRE)) {
            if (slot == MF_CTL_KV_SLOTS) slot = i;
            continue;
        }
        if (ctl->kv[i].expires_ms && ctl->kv[i].expires_ms <= now) {
            __atomic_store_n(&ctl->kv[i].used, 0u, __ATOMIC_RELEASE);
            if (slot == MF_CTL_KV_SLOTS) slot = i;
            continue;
        }
        if (!strcmp(ctl->kv[i].ns, ns) && !strcmp(ctl->kv[i].key, key)) {
            slot = i;
            if (ctl->kv[i].len == sizeof(int64_t))
                memcpy(&cur, ctl->kv[i].val, sizeof(int64_t));
            break;
        }
    }
    if (slot == MF_CTL_KV_SLOTS) {
        ctl_spin_unlock(&ctl->kv_lock);
        return -2;
    }
    cur += delta;
    ctl->kv[slot].expires_ms = ttl_ms ? now + ttl_ms : 0;
    snprintf(ctl->kv[slot].ns, sizeof(ctl->kv[slot].ns), "%s", ns);
    snprintf(ctl->kv[slot].key, sizeof(ctl->kv[slot].key), "%s", key);
    ctl->kv[slot].len = (uint32_t)sizeof(int64_t);
    memcpy(ctl->kv[slot].val, &cur, sizeof(int64_t));
    __atomic_store_n(&ctl->kv[slot].used, 1u, __ATOMIC_RELEASE);
    if (value) *value = cur;
    ctl_spin_unlock(&ctl->kv_lock);
    return 0;
}

/* ---------- admin socket path ---------- */

static char admin_path_override[MF_PATH_LEN];

void mf_admin_set_path(const char *path) {
    if (!path || !path[0]) return;
    snprintf(admin_path_override, sizeof(admin_path_override), "%s", path);
}

static void admin_mods_copy_committed_to_pending_locked(MfCtl *ctl) {
    ctl_spin_lock(&ctl->admin_mods_lock);
    memcpy(ctl->admin_mods_pending, ctl->admin_mods,
           sizeof(ctl->admin_mods));
    ctl_spin_unlock(&ctl->admin_mods_lock);
}

static void admin_mods_promote_locked(MfCtl *ctl) {
    ctl_spin_lock(&ctl->admin_mods_lock);
    memcpy(ctl->admin_mods, ctl->admin_mods_pending,
           sizeof(ctl->admin_mods));
    ctl_spin_unlock(&ctl->admin_mods_lock);
}

void mf_ctl_set_config(const char *path) {
    MfCtl *ctl = mf_ctl;
    uint32_t i;
    if (!ctl || !path || !path[0]) return;
    ctl_spin_lock(&ctl->config_lock);
    admin_mods_copy_committed_to_pending_locked(ctl);
    {
        size_t n = strlen(path);
        if (n >= sizeof(ctl->config_path)) n = sizeof(ctl->config_path) - 1;
        memcpy(ctl->config_path, path, n);
        ctl->config_path[n] = 0;
    }
    {
        uint64_t g = __atomic_load_n(&ctl->config_gen, __ATOMIC_RELAXED) + 1;
        __atomic_store_n(&ctl->config_gen, g, __ATOMIC_RELEASE);
        __atomic_store_n(&ctl->reload_txgen, g, __ATOMIC_RELEASE);
        for (i = 0; i < MF_CTL_MAX_WORKERS; i++) {
            __atomic_store_n(&ctl->reload_ack[i], 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&ctl->reload_done[i], 0u, __ATOMIC_RELEASE);
        }
        ctl->reload_error[0] = 0;
        __atomic_store_n(&ctl->reload_phase, (uint32_t)MF_RELOAD_STAGE,
                         __ATOMIC_RELEASE);
    }
    ctl_spin_unlock(&ctl->config_lock);
}

static int ctl_my_worker_slot(MfCtl *ctl) {
    pid_t me = getpid();
    uint32_t i;
    if (!ctl) return -1;
    for (i = 0; i < MF_CTL_MAX_WORKERS; i++)
        if (__atomic_load_n(&ctl->workers[i], __ATOMIC_ACQUIRE) == me)
            return (int)i;
    return -1;
}

int mf_ctl_reload_view(MfCtlReloadView *out) {
    MfCtl *ctl = mf_ctl;
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    out->slot = -1;
    if (!ctl) return 0;
    ctl_spin_lock(&ctl->config_lock);
    {
        size_t n = strlen(ctl->config_path);
        if (n >= sizeof(out->path)) n = sizeof(out->path) - 1;
        memcpy(out->path, ctl->config_path, n);
        out->path[n] = 0;
    }
    out->gen = __atomic_load_n(&ctl->config_gen, __ATOMIC_ACQUIRE);
    out->txgen = __atomic_load_n(&ctl->reload_txgen, __ATOMIC_ACQUIRE);
    out->phase = __atomic_load_n(&ctl->reload_phase, __ATOMIC_ACQUIRE);
    out->slot = ctl_my_worker_slot(ctl);
    ctl_spin_unlock(&ctl->config_lock);
    return 1;
}

void mf_ctl_reload_ack(int slot, int ok, const char *error) {
    MfCtl *ctl = mf_ctl;
    if (!ctl || slot < 0 || slot >= MF_CTL_MAX_WORKERS) return;
    ctl_spin_lock(&ctl->config_lock);
    if (!ok && error && *error && !ctl->reload_error[0]) {
        size_t n = strlen(error);
        if (n >= sizeof(ctl->reload_error)) n = sizeof(ctl->reload_error) - 1;
        memcpy(ctl->reload_error, error, n);
        ctl->reload_error[n] = 0;
    }
    __atomic_store_n(&ctl->reload_ack[slot], (uint8_t)(ok ? 1 : 2),
                     __ATOMIC_RELEASE);
    ctl_spin_unlock(&ctl->config_lock);
}

void mf_ctl_reload_done(int slot) {
    MfCtl *ctl = mf_ctl;
    if (!ctl || slot < 0 || slot >= MF_CTL_MAX_WORKERS) return;
    __atomic_store_n(&ctl->reload_done[slot], (uint8_t)1, __ATOMIC_RELEASE);
}

uint64_t mf_ctl_reload_txgen(void) {
    return mf_ctl ? __atomic_load_n(&mf_ctl->reload_txgen, __ATOMIC_ACQUIRE) : 0;
}

/* Called from the master supervision loop (never executes module code). */
void mf_ctl_reload_coordinate(void) {
    MfCtl *ctl = mf_ctl;
    uint32_t phase, i, active = 0, staged = 0, failed = 0, done = 0;
    if (!ctl) return;
    ctl_spin_lock(&ctl->config_lock);
    phase = __atomic_load_n(&ctl->reload_phase, __ATOMIC_ACQUIRE);
    if (phase == MF_RELOAD_IDLE) {
        ctl_spin_unlock(&ctl->config_lock);
        return;
    }
    for (i = 0; i < MF_CTL_MAX_WORKERS; i++) {
        uint8_t ack, dn;
        if (!__atomic_load_n(&ctl->workers[i], __ATOMIC_ACQUIRE)) continue;
        active++;
        ack = __atomic_load_n(&ctl->reload_ack[i], __ATOMIC_ACQUIRE);
        dn = __atomic_load_n(&ctl->reload_done[i], __ATOMIC_ACQUIRE);
        if (ack == 1) staged++;
        else if (ack == 2) failed++;
        if (dn) done++;
    }
    if (phase == MF_RELOAD_STAGE && active) {
        if (failed) {
            __atomic_store_n(&ctl->reload_phase, (uint32_t)MF_RELOAD_ABORT,
                             __ATOMIC_RELEASE);
        } else if (staged == active) {
            admin_mods_promote_locked(ctl);
            __atomic_store_n(&ctl->reload_phase, (uint32_t)MF_RELOAD_COMMIT,
                             __ATOMIC_RELEASE);
        }
    } else if ((phase == MF_RELOAD_COMMIT || phase == MF_RELOAD_ABORT) &&
               active && done == active) {
        __atomic_store_n(&ctl->reload_phase, (uint32_t)MF_RELOAD_IDLE,
                         __ATOMIC_RELEASE);
    }
    ctl_spin_unlock(&ctl->config_lock);
}

int mf_ctl_reload_wait(uint64_t txgen, char *err, size_t err_cap,
                       uint32_t timeout_ms) {
    MfCtl *ctl = mf_ctl;
    uint64_t end = mono_ms() + timeout_ms;
    if (!ctl || !txgen) return 0;
    for (;;) {
        uint32_t phase = __atomic_load_n(&ctl->reload_phase, __ATOMIC_ACQUIRE);
        uint64_t curtx = __atomic_load_n(&ctl->reload_txgen, __ATOMIC_ACQUIRE);
        if (curtx != txgen) {
            if (err && err_cap) snprintf(err, err_cap, "reload superseded");
            return -1;
        }
        if (phase == MF_RELOAD_ABORT) {
            if (err && err_cap) {
                ctl_spin_lock(&ctl->config_lock);
                snprintf(err, err_cap, "%s",
                         ctl->reload_error[0] ? ctl->reload_error
                                              : "module/config staging failed");
                ctl_spin_unlock(&ctl->config_lock);
            }
            return -1;
        }
        if (phase == MF_RELOAD_IDLE) {
            int failed;
            ctl_spin_lock(&ctl->config_lock);
            failed = ctl->reload_error[0] != 0;
            if (failed && err && err_cap)
                snprintf(err, err_cap, "%s", ctl->reload_error);
            ctl_spin_unlock(&ctl->config_lock);
            if (!failed && err && err_cap) err[0] = 0;
            return failed ? -1 : 0;
        }
        if (mono_ms() >= end) {
            if (err && err_cap) snprintf(err, err_cap, "reload timed out");
            return -1;
        }
        usleep(5000);
    }
}

static int admin_mods_effective_pending(MfCtl *ctl) {
    uint32_t phase = __atomic_load_n(&ctl->reload_phase, __ATOMIC_ACQUIRE);
    return phase == (uint32_t)MF_RELOAD_STAGE;
}

int mf_ctl_admin_module_find(const char *name, char *path, size_t path_cap,
                             char *sha, size_t sha_cap) {
    MfCtl *ctl = mf_ctl;
    uint32_t i;
    int found = 0, use_pending;
    if (!ctl || !name || !name[0]) return 0;
    use_pending = admin_mods_effective_pending(ctl);
    ctl_spin_lock(&ctl->admin_mods_lock);
    for (i = 0; i < MF_CTL_ADMIN_MODULES; i++) {
        const char *en = use_pending ? ctl->admin_mods_pending[i].name
                                     : ctl->admin_mods[i].name;
        if (en[0] && !strcmp(en, name)) {
            const char *ep = use_pending ? ctl->admin_mods_pending[i].path
                                         : ctl->admin_mods[i].path;
            const char *es = use_pending ? ctl->admin_mods_pending[i].sha256
                                         : ctl->admin_mods[i].sha256;
            if (path && path_cap) snprintf(path, path_cap, "%s", ep);
            if (sha && sha_cap) snprintf(sha, sha_cap, "%s", es);
            found = 1;
            break;
        }
    }
    ctl_spin_unlock(&ctl->admin_mods_lock);
    return found;
}

int mf_ctl_admin_module_at(unsigned idx, char *name, size_t name_cap,
                           char *path, size_t path_cap, char *sha,
                           size_t sha_cap) {
    MfCtl *ctl = mf_ctl;
    uint32_t i, seen = 0;
    int found = 0, use_pending;
    if (!ctl) return 0;
    use_pending = admin_mods_effective_pending(ctl);
    ctl_spin_lock(&ctl->admin_mods_lock);
    for (i = 0; i < MF_CTL_ADMIN_MODULES; i++) {
        const char *en = use_pending ? ctl->admin_mods_pending[i].name
                                     : ctl->admin_mods[i].name;
        if (!en[0]) continue;
        if (seen++ != idx) continue;
        {
            const char *ep = use_pending ? ctl->admin_mods_pending[i].path
                                         : ctl->admin_mods[i].path;
            const char *es = use_pending ? ctl->admin_mods_pending[i].sha256
                                         : ctl->admin_mods[i].sha256;
            if (name && name_cap) snprintf(name, name_cap, "%s", en);
            if (path && path_cap) snprintf(path, path_cap, "%s", ep);
            if (sha && sha_cap) snprintf(sha, sha_cap, "%s", es);
        }
        found = 1;
        break;
    }
    ctl_spin_unlock(&ctl->admin_mods_lock);
    return found;
}

static void admin_mods_start_txn_locked(MfCtl *ctl) {
    uint32_t i;
    uint64_t g = __atomic_load_n(&ctl->config_gen, __ATOMIC_RELAXED) + 1;
    __atomic_store_n(&ctl->config_gen, g, __ATOMIC_RELEASE);
    __atomic_store_n(&ctl->reload_txgen, g, __ATOMIC_RELEASE);
    for (i = 0; i < MF_CTL_MAX_WORKERS; i++) {
        __atomic_store_n(&ctl->reload_ack[i], 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&ctl->reload_done[i], 0u, __ATOMIC_RELEASE);
    }
    ctl->reload_error[0] = 0;
    __atomic_store_n(&ctl->reload_phase, (uint32_t)MF_RELOAD_STAGE,
                     __ATOMIC_RELEASE);
}

int mf_ctl_admin_module_begin_load(const char *name, const char *path,
                                   const char *sha, uint64_t *txgen,
                                   char *err, size_t errlen) {
    MfCtl *ctl = mf_ctl;
    uint32_t i;
    int slot = -1, found = 0;
    if (!ctl) {
        if (err && errlen) snprintf(err, errlen, "runtime control unavailable");
        return -1;
    }
    if (!name || !*name || strlen(name) >= MF_CTL_ADMIN_MOD_NAME ||
        !path || !*path || strlen(path) >= MF_PATH_LEN ||
        !sha || strlen(sha) >= 65) {
        if (err && errlen) snprintf(err, errlen, "invalid module overlay entry");
        return -1;
    }
    ctl_spin_lock(&ctl->config_lock);
    if (__atomic_load_n(&ctl->reload_phase, __ATOMIC_ACQUIRE) !=
        (uint32_t)MF_RELOAD_IDLE) {
        if (err && errlen) snprintf(err, errlen, "reload transaction in progress");
        ctl_spin_unlock(&ctl->config_lock);
        return -1;
    }
    if (!ctl->config_path[0]) {
        if (err && errlen) snprintf(err, errlen, "no config path recorded");
        ctl_spin_unlock(&ctl->config_lock);
        return -1;
    }
    ctl_spin_lock(&ctl->admin_mods_lock);
    memcpy(ctl->admin_mods_pending, ctl->admin_mods, sizeof(ctl->admin_mods));
    for (i = 0; i < MF_CTL_ADMIN_MODULES; i++) {
        if (ctl->admin_mods_pending[i].name[0] &&
            !strcmp(ctl->admin_mods_pending[i].name, name)) {
            slot = (int)i;
            found = 1;
            break;
        }
        if (!ctl->admin_mods_pending[i].name[0] && slot < 0)
            slot = (int)i;
    }
    if (slot < 0) {
        if (err && errlen)
            snprintf(err, errlen, "too many admin-loaded modules (max %u)",
                     MF_CTL_ADMIN_MODULES);
        ctl_spin_unlock(&ctl->admin_mods_lock);
        ctl_spin_unlock(&ctl->config_lock);
        return -1;
    }
    if (!found) memset(&ctl->admin_mods_pending[slot], 0,
                       sizeof(ctl->admin_mods_pending[slot]));
    snprintf(ctl->admin_mods_pending[slot].name,
             sizeof(ctl->admin_mods_pending[slot].name), "%s", name);
    snprintf(ctl->admin_mods_pending[slot].path,
             sizeof(ctl->admin_mods_pending[slot].path), "%s", path);
    snprintf(ctl->admin_mods_pending[slot].sha256,
             sizeof(ctl->admin_mods_pending[slot].sha256), "%s", sha);
    ctl_spin_unlock(&ctl->admin_mods_lock);
    admin_mods_start_txn_locked(ctl);
    if (txgen) *txgen = __atomic_load_n(&ctl->reload_txgen, __ATOMIC_ACQUIRE);
    ctl_spin_unlock(&ctl->config_lock);
    return 0;
}

int mf_ctl_admin_module_begin_unload(const char *name, uint64_t *txgen,
                                     char *err, size_t errlen) {
    MfCtl *ctl = mf_ctl;
    uint32_t i, j;
    int slot = -1;
    if (!ctl) {
        if (err && errlen) snprintf(err, errlen, "runtime control unavailable");
        return -1;
    }
    if (!name || !*name || strlen(name) >= MF_CTL_ADMIN_MOD_NAME) {
        if (err && errlen) snprintf(err, errlen, "invalid module name");
        return -1;
    }
    ctl_spin_lock(&ctl->config_lock);
    if (__atomic_load_n(&ctl->reload_phase, __ATOMIC_ACQUIRE) !=
        (uint32_t)MF_RELOAD_IDLE) {
        if (err && errlen) snprintf(err, errlen, "reload transaction in progress");
        ctl_spin_unlock(&ctl->config_lock);
        return -1;
    }
    if (!ctl->config_path[0]) {
        if (err && errlen) snprintf(err, errlen, "no config path recorded");
        ctl_spin_unlock(&ctl->config_lock);
        return -1;
    }
    ctl_spin_lock(&ctl->admin_mods_lock);
    memcpy(ctl->admin_mods_pending, ctl->admin_mods, sizeof(ctl->admin_mods));
    for (i = 0; i < MF_CTL_ADMIN_MODULES; i++) {
        if (ctl->admin_mods_pending[i].name[0] &&
            !strcmp(ctl->admin_mods_pending[i].name, name)) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0) {
        if (err && errlen) snprintf(err, errlen, "module '%s' is not admin-loaded", name);
        ctl_spin_unlock(&ctl->admin_mods_lock);
        ctl_spin_unlock(&ctl->config_lock);
        return -1;
    }
    for (j = (uint32_t)slot; j + 1 < MF_CTL_ADMIN_MODULES; j++)
        ctl->admin_mods_pending[j] = ctl->admin_mods_pending[j + 1];
    memset(&ctl->admin_mods_pending[MF_CTL_ADMIN_MODULES - 1], 0,
           sizeof(ctl->admin_mods_pending[0]));
    ctl_spin_unlock(&ctl->admin_mods_lock);
    admin_mods_start_txn_locked(ctl);
    if (txgen) *txgen = __atomic_load_n(&ctl->reload_txgen, __ATOMIC_ACQUIRE);
    ctl_spin_unlock(&ctl->config_lock);
    return 0;
}

uint64_t mf_ctl_config_snapshot(char *out, size_t cap) {
    MfCtl *ctl = mf_ctl;
    uint64_t gen;
    if (!out || !cap) return 0;
    out[0] = 0;
    if (!ctl) return 0;
    ctl_spin_lock(&ctl->config_lock);
    gen = __atomic_load_n(&ctl->config_gen, __ATOMIC_RELAXED);
    if (ctl->config_path[0]) {
        size_t n = strlen(ctl->config_path);
        if (n >= cap) n = cap - 1;
        memcpy(out, ctl->config_path, n);
        out[n] = 0;
    }
    ctl_spin_unlock(&ctl->config_lock);
    return gen;
}

const char *mf_admin_socket_path(void) {
    static char path[128];
    const char *env = getenv("MFWS_ADMIN");
    if (admin_path_override[0]) return admin_path_override;
    if (env && env[0]) return env;
    if (!path[0])
        snprintf(path, sizeof(path), "/tmp/mfws-admin-%ld.sock",
                 (long)getuid());
    return path;
}

/* ---------- client transport (CLI verbs) ---------- */

int mf_admin_request(const char *socket_path, const char *line, Buffer *out) {
    int sfd;
    struct sockaddr_un addr;
    struct timeval tv = {1, 0};
    char buf[8192];
    ssize_t n;
    buffer_free(out);
    sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sfd < 0) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", socket_path);
    if (connect(sfd, (struct sockaddr *)&addr, sizeof(addr))) {
        int e = errno;
        close(sfd);
        errno = e;
        return -1;
    }
    setsockopt(sfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    {
        size_t len = strlen(line);
        size_t w = 0;
        while (w < len) {
            ssize_t r = write(sfd, line + w, len - w);
            if (r <= 0) {
                int e = errno;
                close(sfd);
                errno = e;
                return -1;
            }
            w += (size_t)r;
        }
    }
    for (;;) {
        n = read(sfd, buf, sizeof(buf));
        if (n < 0) {
            int e = errno;
            close(sfd);
            if (e == EAGAIN) break; /* timeout: return what we have */
            errno = e;
            return -1;
        }
        if (n == 0) break;
        if (buffer_append(out, buf, (size_t)n)) {
            close(sfd);
            return -1;
        }
    }
    close(sfd);
    return 0;
}

/* ---------- command execution (server side) ---------- */

static void fmt_addr(const Address *a, char *out, size_t cap) {
    char ip[INET6_ADDRSTRLEN];
    if (a->is_unix) {
        snprintf(out, cap, "unix:%.60s", a->path);
        return;
    }
    if (a->is_hostname) {
        snprintf(out, cap, "%.60s:%u", a->host, (unsigned)a->port);
        return;
    }
    if (a->ipv6) {
        inet_ntop(AF_INET6, a->v6, ip, sizeof(ip));
    } else {
        struct in_addr v4;
        memcpy(&v4.s_addr, a->v4, 4);
        inet_ntop(AF_INET, &v4, ip, sizeof(ip));
    }
    snprintf(out, cap, "%s:%u", ip, (unsigned)a->port);
}

#define CTL_STATE(i) \
    ((SiteState)__atomic_load_n(&mf_ctl->sites[i].state, __ATOMIC_ACQUIRE))
#define CTL_U64(i, field) \
    ((unsigned long long)__atomic_load_n(&mf_ctl->sites[i].field, __ATOMIC_RELAXED))
#define CTL_U32(i, field) \
    ((unsigned)__atomic_load_n(&mf_ctl->sites[i].field, __ATOMIC_RELAXED))

static void admin_do_reload(Buffer *out, const char *path) {
    char err[256];
    if (!path) path = mf_config_path();
    mf_notify("RELOADING=1\nSTATUS=reloading configuration");
    if (!path) {
        mf_notify("READY=1\nSTATUS=reload failed: no config path");
        buffer_printf(out, "ERR no config path (pass one)\n");
        (void)mf_audit_core("config_reload", "result=error reason=no_config_path");
    } else if (mf_cfg_validate(path, err, sizeof(err)) == 0) {
        /* Publish a two-phase transaction: every worker stages config +
         * modules independently, the master coordinates commit/abort based
         * on the per-worker acks, then workers swap under mf_cfg_lock(). */
        mf_ctl_set_config(path);
        {
            char rerr[512] = "";
            uint64_t tx = mf_ctl_reload_txgen();
            int rw = 0;
            /* admin_event() holds mf_cfg_lock across command dispatch;
             * this worker's data thread needs that lock to stage the new
             * config/modules, so drop it while waiting on the all-worker
             * transaction. */
            mf_cfg_unlock();
            if (mf_ctl && tx && mf_ctl->worker_count)
                rw = mf_ctl_reload_wait(tx, rerr, sizeof(rerr), 5000);
            mf_cfg_lock();
            if (rw != 0) {
                mf_notify("READY=1\nSTATUS=configuration reload failed");
                buffer_printf(out, "ERR reload failed: %s\n", rerr);
                (void)mf_audit_core("config_reload", "result=error reason=worker_abort");
            } else {
                mf_notify("READY=1\nSTATUS=configuration published");
                buffer_printf(out, "OK config reloaded (path=%s)\n", path);
                (void)mf_audit_core("config_reload", "result=ok");
            }
        }
    } else {
        mf_notify("READY=1\nSTATUS=configuration reload failed");
        buffer_printf(out, "ERR %s\n", err);
        (void)mf_audit_core("config_reload", "result=error reason=validation_failed");
    }
}

static void admin_wait_module_txn(Buffer *out, uint64_t tx,
                                  const char *ok_fmt, const char *name,
                                  const char *audit_event) {
    char rerr[512] = "";
    char detail[160];
    int rw = 0;
    mf_cfg_unlock();
    if (mf_ctl && tx && mf_ctl->worker_count)
        rw = mf_ctl_reload_wait(tx, rerr, sizeof(rerr), 5000);
    mf_cfg_lock();
    if (rw != 0) {
        buffer_printf(out, "ERR module transaction failed: %s\n",
                      rerr[0] ? rerr : "aborted");
        (void)mf_audit_core(audit_event, "result=error");
    } else {
        buffer_printf(out, ok_fmt, name ? name : "");
        snprintf(detail, sizeof(detail), "result=ok module=%.96s",
                 name ? name : "");
        (void)mf_audit_core(audit_event, detail);
    }
}

int mf_admin_command(const char *line, int argc, char **argv, Buffer *out) {
    const char *cmd = line;
    const char *arg;
    const char *sp;
    char word[64];
    size_t n;
    buffer_free(out);
    /* Optional admin auth: when configured, the command line must be prefixed
     * with "token <secret> " (the secret is then stripped). Named identities
     * from admin_user are checked before the legacy admin_token fallback and
     * recorded as the audit actor. */
    admin_last_readonly = 0;
    if (cfg.admin_token[0] || cfg.admin_user_count) {
        const char *t = cmd;
        unsigned ai;
        int matched = 0;
        while (*t == ' ' || *t == '\t') t++;
        if (strncmp(t, "token ", 6) == 0) {
            char secret[128] = {0};
            const char *p2 = t + 6;
            size_t sn = 0;
            while (*p2 && *p2 != ' ' && *p2 != '\t' && sn + 1 < sizeof(secret)) secret[sn++] = *p2++;
            secret[sn] = 0;
            /* Constant-time comparison: avoid leaking tokens via strcmp()'s
             * early-exit timing. */
            for (ai = 0; ai < cfg.admin_user_count; ai++) {
                if (mf_gateway_ct_equal(secret, strlen(secret),
                                        cfg.admin_user_tokens[ai],
                                        strlen(cfg.admin_user_tokens[ai]))) {
                    snprintf(admin_last_actor, sizeof(admin_last_actor), "%s",
                             cfg.admin_user_names[ai]);
                    admin_last_readonly = cfg.admin_user_roles[ai] ? 1 : 0;
                    matched = 1;
                    break;
                }
            }
            if (!matched && cfg.admin_token[0] &&
                mf_gateway_ct_equal(secret, strlen(secret),
                                    cfg.admin_token, strlen(cfg.admin_token))) {
                snprintf(admin_last_actor, sizeof(admin_last_actor), "%s", "legacy");
                matched = 1;
            }
            if (!matched) {
                snprintf(admin_last_actor, sizeof(admin_last_actor), "%s", "unauthenticated");
                buffer_puts(out, "ERR auth failed");
                return 0;
            }
            while (*p2 == ' ' || *p2 == '\t') p2++;
            cmd = p2;
        } else {
            snprintf(admin_last_actor, sizeof(admin_last_actor), "%s", "unauthenticated");
            buffer_puts(out, "ERR auth required (prefix: token <secret>)");
            return 0;
        }
    } else {
        snprintf(admin_last_actor, sizeof(admin_last_actor), "%s", "local");
    }
    while (*cmd == ' ' || *cmd == '\t') cmd++;
    sp = cmd;
    while (*sp && *sp != ' ' && *sp != '\t' && *sp != '\r' && *sp != '\n') sp++;
    n = (size_t)(sp - cmd);
    if (n >= sizeof(word)) n = sizeof(word) - 1;
    memcpy(word, cmd, n);
    word[n] = 0;
    while (*sp == ' ' || *sp == '\t') sp++;
    arg = sp;
    while (*arg == '\r' || *arg == '\n') arg++;
    if (!arg[0]) arg = NULL;
    /* CLI mode may pass the site argument separately (argv[2]). */
    if (argc > 2 && argv[2] && argv[2][0]) arg = argv[2];

    if (admin_last_readonly) {
        int allowed = 0;
        if (!strcmp(word, "ping") || !strcmp(word, "list") ||
            !strcmp(word, "status") || !strcmp(word, "stats") ||
            !strcmp(word, "conns") || !strcmp(word, "help")) {
            allowed = 1;
        } else if (!strcmp(word, "module") && arg &&
                   (!strncmp(arg, "list", 4) || !strncmp(arg, "info", 4) ||
                    !strncmp(arg, "validate", 8))) {
            allowed = 1;
        } else if (!strcmp(word, "acme") &&
                   (!arg || !strncmp(arg, "list", 4))) {
            allowed = 1;
        }
        if (!allowed) {
            buffer_printf(out, "ERR forbidden: admin identity %s is read-only",
                          admin_last_actor);
            return 0;
        }
    }

    if (!mf_ctl && strcmp(word, "ping") && strcmp(word, "help")) {
        buffer_puts(out, "ERR runtime control unavailable (no control block)");
    } else if (!strcmp(word, "ping")) {
        buffer_puts(out, "PONG");
    } else if (!strcmp(word, "list")) {
        unsigned i;
        buffer_puts(out, "idx state requests 4xx 5xx bytes_out active listens names root\n");
        for (i = 0; i < cfg.site_count; i++) {
            const Site *site = &cfg.sites[i];
            char addrs[512], names[512];
            size_t off = 0, noff = 0;
            unsigned k;
            addrs[0] = names[0] = 0;
            for (k = 0; k < site->listen_count && off < sizeof(addrs) - 2; k++) {
                char tmp[80];
                fmt_addr(&site->listen[k], tmp, sizeof(tmp));
                off += (size_t)snprintf(addrs + off, sizeof(addrs) - off,
                                        off ? ",%s" : "%s", tmp);
            }
            for (k = 0; k < site->name_count && noff < sizeof(names) - 2; k++)
                if (site->names[k].name[0])
                    noff += (size_t)snprintf(names + noff, sizeof(names) - noff,
                                             noff ? ",%s" : "%s",
                                             site->names[k].name);
            if (!addrs[0]) snprintf(addrs, sizeof(addrs), "-");
            if (!names[0]) snprintf(names, sizeof(names), "-");
            buffer_printf(out,
                          "%u %s %llu %llu %llu %llu %u %s %s %s\n",
                          i, mf_site_state_name(CTL_STATE(i)),
                          CTL_U64(i, requests), CTL_U64(i, err_4xx),
                          CTL_U64(i, err_5xx), CTL_U64(i, bytes_out),
                          CTL_U32(i, active), addrs, names, site->root);
        }
    } else if (!strcmp(word, "status")) {
        unsigned idx;
        if (!arg) {
            buffer_puts(out, "ERR usage: status <idx|name>");
        } else if (mf_ctl_resolve_site(arg, &idx)) {
            buffer_printf(out, "ERR unknown site: %s", arg);
        } else {
            const Site *site = &cfg.sites[idx];
            unsigned k;
            buffer_printf(out,
                          "site %u state=%s requests=%llu err_4xx=%llu "
                          "err_5xx=%llu bytes_out=%llu active=%u\n",
                          idx, mf_site_state_name(CTL_STATE(idx)),
                          CTL_U64(idx, requests), CTL_U64(idx, err_4xx),
                          CTL_U64(idx, err_5xx), CTL_U64(idx, bytes_out),
                          CTL_U32(idx, active));
            buffer_printf(out,
                          "root=%s index=%s max_header=%zu max_body=%zu\n",
                          site->root, site->index, site->max_header,
                          site->max_body);
            buffer_printf(out,
                          "header_timeout=%u backend_timeout=%u "
                          "max_connections=%u\n",
                          site->header_timeout, site->backend_timeout,
                          site->max_connections);
            buffer_printf(out,
                          "cache_bytes=%zu cache_file_max=%zu "
                          "cache_entries=%u cache_revalidate=%u "
                          "cache_max_age=%u\n",
                          site->cache_bytes, site->cache_file_max,
                          site->cache_entries, site->cache_revalidate,
                          site->cache_max_age);
            buffer_printf(out,
                          "listen_count=%u name_count=%u route_count=%u "
                          "strict_host=%d\n",
                          site->listen_count, site->name_count,
                          site->route_count, site->strict_host);
            buffer_printf(out, "log_level=%s log_format=%s\n",
                          mf_log_level_name((MfLogLevel)site->log_level),
                          mf_log_format_name((MfLogFormat)site->log_format));
            for (k = 0; k < site->listen_count; k++) {
                char tmp[80];
                fmt_addr(&site->listen[k], tmp, sizeof(tmp));
                buffer_printf(out, "listen[%u]=%s\n", k, tmp);
            }
            for (k = 0; k < site->tls_listen_count; k++) {
                char tmp[80];
                fmt_addr(&site->tls_listen[k], tmp, sizeof(tmp));
                buffer_printf(out, "tls_listen[%u]=%s\n", k, tmp);
            }
            for (k = 0; k < site->quic_listen_count; k++) {
                char tmp[80];
                fmt_addr(&site->quic_listen[k], tmp, sizeof(tmp));
                buffer_printf(out, "quic_listen[%u]=%s\n", k, tmp);
            }
            for (k = 0; k < site->name_count; k++)
                if (site->names[k].name[0])
                    buffer_printf(out, "name[%u]=%s%s%s\n", k,
                                  site->names[k].name,
                                  site->names[k].is_wildcard ? " (wildcard)" : "",
                                  site->names[k].is_default ? " (default)" : "");
            for (k = 0; k < site->route_count; k++) {
                char tmp[80];
                const Route *r = &site->routes[k];
                fmt_addr(&r->address, tmp, sizeof(tmp));
                buffer_printf(out, "route[%u]=%s %s -> %s%s%s\n", k,
                              r->type == ROUTE_PROXY ? "proxy" :
                              (r->type == ROUTE_FASTCGI ? "fastcgi" : "ws"),
                              r->prefix, tmp,
                              r->script[0] ? " script=" : "",
                              r->script[0] ? r->script : "");
            }
        }
    } else if (!strcmp(word, "stats")) {
        unsigned i;
        uint64_t tot_req = 0, tot_4 = 0, tot_5 = 0, tot_b = 0, tot_a = 0;
        for (i = 0; i < cfg.site_count; i++) {
            tot_req += CTL_U64(i, requests);
            tot_4 += CTL_U64(i, err_4xx);
            tot_5 += CTL_U64(i, err_5xx);
            tot_b += CTL_U64(i, bytes_out);
            tot_a += CTL_U32(i, active);
        }
        buffer_printf(out,
                      "workers=%u sites=%u conns=%u requests=%llu err_4xx=%llu "
                      "err_5xx=%llu bytes_out=%llu active=%u\n",
                      (unsigned)__atomic_load_n(&mf_ctl->worker_count,
                                                __ATOMIC_RELAXED),
                      cfg.site_count,
                      (unsigned)__atomic_load_n(&mf_ctl->conn_count,
                                                __ATOMIC_RELAXED),
                      (unsigned long long)tot_req, (unsigned long long)tot_4,
                      (unsigned long long)tot_5, (unsigned long long)tot_b,
                      (unsigned)tot_a);
    } else if (!strcmp(word, "conns")) {
        unsigned i;
        uint64_t now = mono_ms();
        buffer_puts(out, "slot fd site state age_ms deadline client\n");
        for (i = 0; i < MF_CTL_MAX_CONNS; i++) {
            const struct ConnRow *row = &mf_ctl->conns[i];
            uint64_t opened, dl;
            uint32_t site, fd, state;
            char client[48];
            if (!__atomic_load_n(&row->in_use, __ATOMIC_ACQUIRE)) continue;
            ctl_conn_lock(mf_ctl);
            if (!__atomic_load_n(&row->in_use, __ATOMIC_ACQUIRE)) {
                ctl_conn_unlock(mf_ctl);
                continue;
            }
            fd = __atomic_load_n(&row->fd, __ATOMIC_RELAXED);
            state = __atomic_load_n(&row->state, __ATOMIC_RELAXED);
            site = __atomic_load_n(&row->site, __ATOMIC_RELAXED);
            opened = __atomic_load_n(&row->opened_ms, __ATOMIC_RELAXED);
            dl = __atomic_load_n(&row->deadline, __ATOMIC_RELAXED);
            memcpy(client, row->client, sizeof(client));
            client[sizeof(client) - 1] = 0;
            ctl_conn_unlock(mf_ctl);
            {
                char sitebuf[16];
                if (site < cfg.site_count)
                    snprintf(sitebuf, sizeof(sitebuf), "%u", site);
                else
                    snprintf(sitebuf, sizeof(sitebuf), "?");
                buffer_printf(out, "%u %u %s %u %llu %s %s\n", i,
                              (unsigned)fd, sitebuf,
                              (unsigned)state,
                              (unsigned long long)(now - opened),
                              dl ? "set" : "-", client);
            }
        }
    } else if (!strcmp(word, "pause") || !strcmp(word, "resume") ||
               !strcmp(word, "enable") || !strcmp(word, "drain") ||
               !strcmp(word, "undrain")) {
        unsigned idx;
        SiteState st;
        if (!strcmp(word, "pause")) st = MF_SITE_PAUSED;
        else if (!strcmp(word, "drain")) st = MF_SITE_DRAINING;
        else st = MF_SITE_RUNNING; /* resume | enable | undrain */
        if (!arg) {
            buffer_printf(out, "ERR usage: %s <idx|name>", word);
        } else if (mf_ctl_resolve_site(arg, &idx)) {
            buffer_printf(out, "ERR unknown site: %s", arg);
        } else {
            mf_site_set_state(idx, st);
            buffer_printf(out, "OK site %u %s\n", idx, mf_site_state_name(st));
        }
    } else if (!strcmp(word, "quit")) {
        uint32_t i, sent = 0;
        for (i = 0; i < MF_CTL_MAX_WORKERS; i++) {
            pid_t pid = __atomic_load_n(&mf_ctl->workers[i], __ATOMIC_RELAXED);
            if (pid > 0 && kill(pid, SIGUSR1) == 0) sent++;
        }
        buffer_printf(out, "OK stopping %u worker(s)\n", sent);
    } else if (!strcmp(word, "log_level")) {
        MfLogLevel cur = mf_log_get_level();
        if (!arg) {
            buffer_printf(out, "OK log_level=%s", mf_log_level_name(cur));
        } else {
            MfLogLevel lvl;
            if (mf_log_level_parse(arg, &lvl)) {
                buffer_printf(out, "ERR unknown log level: %s "
                                 "(silent|error|warn|info|debug)", arg);
            } else {
                mf_log_set_runtime_level(lvl);
                buffer_printf(out, "OK log_level=%s", mf_log_level_name(lvl));
            }
        }
    } else if (!strcmp(word, "log_format")) {
        MfLogFormat cur = mf_log_get_format();
        if (!arg) {
            buffer_printf(out, "OK log_format=%s", mf_log_format_name(cur));
        } else {
            MfLogFormat fmt;
            if (mf_log_format_parse(arg, &fmt)) {
                buffer_printf(out, "ERR unknown log format: %s "
                                 "(common|json)", arg);
            } else {
                mf_log_set_runtime_format(fmt);
                buffer_printf(out, "OK log_format=%s",
                              mf_log_format_name(fmt));
            }
        }
    } else if (!strcmp(word, "reload")) {
        admin_do_reload(out, arg);
    } else if (!strcmp(word, "cache")) {
        if (!arg || strncmp(arg, "flush", 5)) {
            buffer_puts(out, "ERR usage: cache flush [site]");
        } else {
            char *sp = (char *)arg + 5;
            while (*sp == ' ' || *sp == '\t') sp++;
            if (*sp) {
                unsigned idx;
                if (mf_ctl_resolve_site(sp, &idx)) buffer_printf(out, "ERR unknown site: %s", sp);
                else { mf_cache_flush_site(idx); buffer_printf(out, "OK cache flushed site %u", idx); }
            } else {
                mf_cache_flush_all();
                buffer_puts(out, "OK cache flushed all sites");
            }
        }
    } else if (!strcmp(word, "acme")) {
        if (!arg || !strcmp(arg, "list")) {
            unsigned i, j, any = 0;
            for (i = 0; i < cfg.site_count; i++) {
                unsigned cnt = __atomic_load_n(
                    &cfg.sites[i].acme_challenge_count, __ATOMIC_ACQUIRE);
                for (j = 0; j < cnt && j < 8; j++) {
                    buffer_printf(out, "site %u token=%s used=%d\n", i,
                                  cfg.sites[i].acme_challenge_token[j],
                                  __atomic_load_n(&cfg.sites[i].acme_challenge_used[j],
                                                  __ATOMIC_RELAXED));
                    any = 1;
                }
            }
            if (!any) buffer_puts(out, "no acme challenges registered\n");
        } else if (!strcmp(arg, "clear")) {
            unsigned i;
            for (i = 0; i < cfg.site_count; i++)
                __atomic_store_n(&cfg.sites[i].acme_challenge_count, 0,
                                 __ATOMIC_RELEASE);
            buffer_puts(out, "OK acme challenges cleared");
        } else {
            buffer_puts(out, "ERR usage: acme [list|clear]");
        }
    } else if (!strcmp(word, "module")) {
        char *args[8];
        int na = 0;
        char *p = (char *)arg;
        while (p && *p && na < 8) {
            while (*p == ' ' || *p == '\t') p++;
            if (!*p) break;
            args[na++] = p;
            while (*p && *p != ' ' && *p != '\t') p++;
            if (*p) *p++ = 0;
        }
        if (na == 0 || !strcmp(args[0], "list")) {
            if (na >= 2 && !strcmp(args[1], "--json")) {
                mf_modules_admin_list_json(out);
            } else if (na <= 1) {
                mf_modules_admin_list(out);
            } else {
                buffer_puts(out, "ERR usage: module list [--json]");
            }
        } else if (!strcmp(args[0], "info")) {
            if (na < 2) {
                buffer_puts(out, "ERR usage: module info <name|id>");
            } else if (mf_modules_admin_info(out, args[1]) != 0) {
                buffer_printf(out, "ERR unknown module: %s", args[1]);
            }
        } else if (!strcmp(args[0], "validate")) {
            if (na < 2) {
                buffer_puts(out, "ERR usage: module validate <path>");
            } else {
                char verr[256] = "";
                if (mf_modules_admin_validate(&cfg, args[1], out, verr,
                                              sizeof(verr)) != 0)
                    buffer_printf(out, "ERR %s",
                                  verr[0] ? verr : "module validation failed");
            }
        } else if (!strcmp(args[0], "load")) {
            char canon[MF_PATH_LEN], mname[MF_CTL_ADMIN_MOD_NAME], sha[65];
            char verr[256] = "";
            uint64_t tx = 0;
            if (na != 2) {
                buffer_puts(out, "ERR usage: module load <path>");
            } else if (mf_modules_admin_prepare_path(&cfg, args[1], canon,
                                                     sizeof(canon), mname,
                                                     sizeof(mname), sha,
                                                     sizeof(sha), verr,
                                                     sizeof(verr)) != 0) {
                buffer_printf(out, "ERR %s", verr[0] ? verr : "module validation failed");
            } else if (mf_modules_admin_state(mname) == 2) {
                buffer_printf(out,
                              "ERR module '%s' is referenced by configuration; "
                              "use module reload %s <path> or reload config",
                              mname, mname);
            } else if (mf_ctl_admin_module_begin_load(mname, canon, sha, &tx,
                                                      verr, sizeof(verr)) != 0) {
                buffer_printf(out, "ERR %s", verr[0] ? verr : "load failed");
            } else {
                admin_wait_module_txn(out, tx, "OK module %s loaded\n", mname, "module_load");
            }
        } else if (!strcmp(args[0], "unload")) {
            char verr[256] = "";
            uint64_t tx = 0;
            int st;
            if (na != 2) {
                buffer_puts(out, "ERR usage: module unload <name>");
            } else if ((st = mf_modules_admin_state(args[1])) == 0) {
                buffer_printf(out, "ERR unknown module: %s", args[1]);
            } else if (st == 2) {
                buffer_printf(out,
                              "ERR module '%s' is referenced by configuration; "
                              "remove its module block and reload", args[1]);
            } else if (mf_ctl_admin_module_begin_unload(args[1], &tx, verr,
                                                        sizeof(verr)) != 0) {
                buffer_printf(out, "ERR %s", verr[0] ? verr : "unload failed");
            } else {
                admin_wait_module_txn(out, tx, "OK module %s unloaded\n", args[1], "module_unload");
            }
        } else if (!strcmp(args[0], "reload")) {
            if (na == 1) {
                admin_do_reload(out, NULL);
            } else if (na == 2) {
                admin_do_reload(out, args[1]);
            } else if (na == 3) {
                char canon[MF_PATH_LEN], mname[MF_CTL_ADMIN_MOD_NAME], sha[65];
                char verr[256] = "";
                uint64_t tx = 0;
                if (mf_modules_admin_prepare_path(&cfg, args[2], canon,
                                                  sizeof(canon), mname,
                                                  sizeof(mname), sha,
                                                  sizeof(sha), verr,
                                                  sizeof(verr)) != 0) {
                    buffer_printf(out, "ERR %s", verr[0] ? verr : "module validation failed");
                } else if (strcmp(mname, args[1]) != 0) {
                    buffer_printf(out, "ERR module '%s' does not match descriptor name '%s'",
                                  args[2], mname);
                } else if (mf_modules_admin_state(mname) == 0) {
                    buffer_printf(out, "ERR unknown module: %s", args[1]);
                } else if (mf_ctl_admin_module_begin_load(mname, canon, sha, &tx,
                                                          verr, sizeof(verr)) != 0) {
                    buffer_printf(out, "ERR %s", verr[0] ? verr : "reload failed");
                } else {
                    admin_wait_module_txn(out, tx, "OK module %s reloaded\n", mname, "module_reload");
                }
            } else {
                buffer_puts(out, "ERR usage: module reload [config] | module reload <name> <path>");
            }
        } else {
            buffer_puts(out, "ERR usage: module list [--json]|info <name>|"
                             "validate <path>|load <path>|unload <name>|"
                             "reload [config]|reload <name> <path>");
        }
    } else if (!strcmp(word, "crypto")) {
        /* crypto sign <provider> <uri> <alg> <data>
         * crypto sign-hex <provider> <uri> <alg> <hexdata>
         * crypto verify <provider> <uri> <alg> <data> <hexsig>
         * crypto verify-hex <provider> <uri> <alg> <hexdata> <hexsig>
         * crypto public-key <provider> <uri>
         * crypto keygen <provider> <uri> <alg> */
        char *args[8]; int na = 0; char *p = (char *)arg;
        while (p && *p && na < 8) {
            while (*p == ' ' || *p == '\t') p++;
            if (!*p) break;
            args[na++] = p;
            while (*p && *p != ' ' && *p != '\t') p++;
            if (*p) *p++ = 0;
        }
        if (na >= 4 && !strcmp(args[0], "keygen")) {
            const char *provider = args[1], *uri = args[2], *alg = args[3];
            char eb[256] = "";
            if (na != 4) {
                buffer_puts(out, "ERR usage: crypto keygen <provider> <uri> <alg>");
            } else if (mf_modules_crypto_generate_key(provider, uri, alg, eb, sizeof(eb))) {
                buffer_printf(out, "ERR %s", eb[0] ? eb : "keygen failed");
            } else {
                buffer_printf(out, "OK generated %s %s", alg, uri);
            }
        } else if (na >= 3 && (!strcmp(args[0], "public-key") || !strcmp(args[0], "public_key"))) {
            unsigned char der[8192]; size_t dlen = sizeof(der);
            char eb[256] = "";
            if (na != 3) {
                buffer_puts(out, "ERR usage: crypto public-key <provider> <uri>");
            } else if (mf_modules_crypto_public_key(args[1], args[2], der, &dlen,
                                                    sizeof(der), eb, sizeof(eb))) {
                buffer_printf(out, "ERR %s", eb[0] ? eb : "public-key failed");
            } else {
                buffer_puts(out, "OK ");
                { size_t k; for (k = 0; k < dlen; k++) buffer_printf(out, "%02x", der[k]); }
            }
        } else if (na >= 5 && (!strcmp(args[0], "sign") || !strcmp(args[0], "sign-hex") ||
                               !strcmp(args[0], "verify") || !strcmp(args[0], "verify-hex"))) {
            int is_verify = !strcmp(args[0], "verify") || !strcmp(args[0], "verify-hex");
            int is_hex = !strcmp(args[0], "sign-hex") || !strcmp(args[0], "verify-hex");
            const char *provider = args[1], *uri = args[2], *alg = args[3];
            const char *input = args[4];
            char eb[256] = "";
            unsigned char *bytes = NULL;
            size_t blen = 0;
            if (is_hex) {
                size_t hl = strlen(input), k;
                if (hl % 2 || hl > (4u << 20)) {
                    buffer_puts(out, "ERR bad input hex");
                } else {
                    bytes = malloc(hl / 2 + 1);
                    if (!bytes) buffer_puts(out, "ERR out of memory");
                    else {
                        for (k = 0; k < hl / 2; k++) {
                            unsigned v = 0;
                            if (sscanf(input + k * 2, "%2x", &v) != 1) break;
                            bytes[blen++] = (unsigned char)v;
                        }
                        if (blen != hl / 2) {
                            buffer_puts(out, "ERR bad input hex");
                            free(bytes); bytes = NULL;
                        }
                    }
                }
            } else {
                blen = strlen(input);
                bytes = (unsigned char *)input;
            }
            if (!is_verify) {
                if (bytes) {
                    unsigned char sig[16384]; size_t slen = sizeof(sig);
                    if (na != 5) {
                        buffer_puts(out, is_hex ? "ERR usage: crypto sign-hex <provider> <uri> <alg> <hexdata>"
                                                : "ERR usage: crypto sign <provider> <uri> <alg> <data>");
                    } else if (mf_modules_crypto_sign(provider, uri, alg, bytes,
                                                      blen, sig, &slen, sizeof(sig),
                                                      eb, sizeof(eb))) {
                        buffer_printf(out, "ERR %s", eb[0] ? eb : "sign failed");
                    } else {
                        buffer_puts(out, "OK ");
                        { size_t k; for (k = 0; k < slen; k++) buffer_printf(out, "%02x", sig[k]); }
                    }
                }
            } else if (na >= 6) {
                unsigned char sig[16384]; size_t slen = 0, k;
                const char *hex = args[5];
                size_t hl = strlen(hex);
                if (!bytes) {
                    /* input hex parse error already reported */
                } else if (hl % 2 || hl / 2 > sizeof(sig)) {
                    buffer_puts(out, "ERR bad signature hex");
                } else {
                    for (k = 0; k < hl / 2; k++) {
                        unsigned v = 0;
                        if (sscanf(hex + k * 2, "%2x", &v) != 1) break;
                        sig[slen++] = (unsigned char)v;
                    }
                    if (slen != hl / 2) buffer_puts(out, "ERR bad signature hex");
                    else if (mf_modules_crypto_verify(provider, uri, alg,
                                                      bytes, blen, sig, slen,
                                                      eb, sizeof(eb)))
                        buffer_printf(out, "ERR %s", eb[0] ? eb : "verify failed");
                    else buffer_puts(out, "OK verified");
                }
            } else {
                buffer_puts(out, is_hex ? "ERR usage: crypto verify-hex <provider> <uri> <alg> <hexdata> <hexsig>"
                                        : "ERR usage: crypto verify <provider> <uri> <alg> <data> <hexsig>");
            }
            if (is_hex) free(bytes);
        } else {
            buffer_puts(out, "ERR usage: crypto sign|sign-hex|verify|verify-hex|keygen|public-key ...");
        }
    } else if (!strcmp(word, "help")) {
        buffer_puts(out, "commands: ping list status <site> stats conns "
                        "pause <site> resume <site> enable <site> "
                        "drain <site> undrain <site> cache flush [site] acme [list|clear] quit "
                        "module list [--json]|info <name>|validate <path>|load <path>|unload <name>|reload [config]|reload <name> <path> crypto sign|sign-hex|verify|verify-hex|keygen|public-key ... "
                        "log_level [silent|error|warn|info|debug] "
                        "log_format [common|json] reload [path]");
    } else {
        buffer_printf(out, "ERR unknown command: %s (try: help)", word);
    }
    buffer_puts(out, "\n");
    return 0;
}

/* ---------- admin socket server (own thread per process) ----------
 *
 * The admin control plane runs on its own epoll loop in a dedicated
 * thread, so it never collides with the worker's data-plane tag scheme
 * (client Conn*, backend Conn*|1, listener (fd<<8)|2) and admin traffic
 * cannot starve request processing. Commands execute against the SHM
 * control block and the (read-only) config; the state-changing verbs
 * (pause/resume/...) write SHM that every worker observes immediately. */

typedef struct AdminConn AdminConn;
struct AdminConn {
    int fd;
    Buffer in;
    Buffer out;
    int closing;
    AdminConn *next;
};

static AdminConn *admin_head;
static int admin_listen_fd = -1;
static int admin_ep_fd = -1;
static pthread_mutex_t admin_lock = PTHREAD_MUTEX_INITIALIZER;
static void admin_close(AdminConn *a);

/* Audits an admin command line without ever persisting the optional
 * "token <secret>" auth prefix or control characters. */
static void admin_audit_command(const char *line, const char *reply) {
    char detail[512];
    const char *p = line ? line : "";
    size_t o = 0, i;
    int result_ok, result_err;
    while (*p == ' ' || *p == '\t') p++;
    if (strncmp(p, "token ", 6) == 0) {
        const char *q = p + 6;
        while (*q && *q != ' ' && *q != '\t') q++;
        while (*q == ' ' || *q == '\t') q++;
        p = q;
    }
    result_err = reply && strncmp(reply, "ERR", 3) == 0;
    result_ok = reply && reply[0] && !result_err;
    o = (size_t)snprintf(detail, sizeof(detail), "result=%s command=",
                         result_ok ? "ok" : (result_err ? "error" : "other"));
    for (i = 0; p[i] && o + 2 < sizeof(detail) && i < 200; i++) {
        unsigned char c = (unsigned char)p[i];
        if (c == '\r' || c == '\n') break;
        detail[o++] = (c < 0x20 || c == 0x7f) ? ' ' : (char)c;
    }
    while (o > 0 && detail[o - 1] == ' ') o--;
    detail[o] = 0;
    {
        int n = snprintf(detail + o, sizeof(detail) - o, " actor=%s",
                         admin_last_actor[0] ? admin_last_actor : "unknown");
        (void)n;
    }
    (void)mf_audit_core("admin_command", detail);
    admin_last_actor[0] = 0;
}

/* Drains one admin connection: execute every complete input line, queue
 * the replies, flush, close. */
static void admin_event(AdminConn *a) {
    for (;;) {
        char buf[4096];
        ssize_t n = read(a->fd, buf, sizeof(buf));
        if (n > 0) {
            if (buffer_append(&a->in, buf, (size_t)n)) {
                admin_close(a);
                return;
            }
            continue;
        }
        if (n == 0) break; /* client closed: process what we have */
        if (errno == EINTR) continue;
        break; /* EAGAIN/EWOULDBLOCK or error */
    }
    for (;;) {
        char *nl = NULL;
        char line[8192];
        size_t len, rem;
        if (a->in.data && a->in.len)
            nl = memchr(a->in.data, '\n', a->in.len);
        if (!nl) {
            if (a->in.len >= sizeof(line) - 1) { admin_close(a); return; }
            break;
        }
        len = (size_t)(nl - a->in.data);
        if (len >= sizeof(line)) len = sizeof(line) - 1;
        memcpy(line, a->in.data, len);
        line[len] = 0;
        {
            Buffer reply = {0};
            mf_cfg_lock();
            mf_admin_command(line, 0, NULL, &reply);
            mf_cfg_unlock();
            admin_audit_command(line, reply.data ? reply.data : "");
            buffer_append(&a->out, reply.data ? reply.data : "", reply.len);
            buffer_free(&reply);
        }
        rem = a->in.len - (size_t)(nl - a->in.data) - 1;
        if (rem) memmove(a->in.data, nl + 1, rem);
        a->in.len = rem;
        if (a->in.data && rem) a->in.data[rem] = 0;
    }
    if (a->out.len) {
        size_t off = 0;
        while (off < a->out.len) {
            ssize_t w = write(a->fd, a->out.data + off, a->out.len - off);
            if (w > 0) { off += (size_t)w; continue; }
            if (w < 0 && errno == EINTR) continue;
            break;
        }
    }
    admin_close(a);
}

static void admin_close(AdminConn *a) {
    if (a->closing) return;
    a->closing = 1;
    if (admin_ep_fd >= 0) epoll_ctl(admin_ep_fd, EPOLL_CTL_DEL, a->fd, NULL);
    close(a->fd);
    buffer_free(&a->in);
    buffer_free(&a->out);
    pthread_mutex_lock(&admin_lock);
    {
        AdminConn **link = &admin_head;
        while (*link && *link != a) link = &(*link)->next;
        if (*link) *link = a->next;
    }
    pthread_mutex_unlock(&admin_lock);
    free(a);
}

static void *admin_thread(void *arg) {
    struct epoll_event events[32];
    (void)arg;
    for (;;) {
        int n, i;
        n = epoll_wait(admin_ep_fd, events,
                       (int)(sizeof(events) / sizeof(events[0])), -1);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (i = 0; i < n; i++) {
            /* The listener is tagged with its fd value (exact compare);
             * client connections carry their AdminConn* heap pointer. */
            uintptr_t tag = (uintptr_t)events[i].data.ptr;
            if (tag == (uintptr_t)admin_listen_fd) {
                mf_admin_accept();
                continue;
            }
            admin_event((AdminConn *)events[i].data.ptr);
        }
    }
    return NULL;
}

/* Starts the admin control thread (once per process, inside worker_loop
 * after fork). Every worker runs its own thread; they share the listener
 * fd inherited from main and the SHM control block. */
void mf_admin_thread_start(void) {
    pthread_t tid;
    struct epoll_event ev;
    admin_ep_fd = epoll_create1(EPOLL_CLOEXEC);
    if (admin_ep_fd < 0) return;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.ptr = (void *)(uintptr_t)admin_listen_fd; /* small tag = listener */
    if (epoll_ctl(admin_ep_fd, EPOLL_CTL_ADD, admin_listen_fd, &ev)) {
        close(admin_ep_fd);
        admin_ep_fd = -1;
        return;
    }
    if (pthread_create(&tid, NULL, admin_thread, NULL)) {
        close(admin_ep_fd);
        admin_ep_fd = -1;
        return;
    }
    pthread_detach(tid);
}

/* Accepts admin connections on the listener fd (level-triggered). */
void mf_admin_accept(void) {
    for (;;) {
        int fd = accept4(admin_listen_fd, NULL, NULL,
                         SOCK_NONBLOCK | SOCK_CLOEXEC);
        AdminConn *a;
        if (fd < 0) break;
        a = calloc(1, sizeof(AdminConn));
        if (!a) { close(fd); continue; }
        a->fd = fd;
        if (epoll_ctl(admin_ep_fd, EPOLL_CTL_ADD, fd, &(struct epoll_event){
                .events = EPOLLIN | EPOLLERR | EPOLLHUP, .data.ptr = a})) {
            close(fd);
            free(a);
            continue;
        }
        pthread_mutex_lock(&admin_lock);
        a->next = admin_head;
        admin_head = a;
        pthread_mutex_unlock(&admin_lock);
    }
}

/* ---------- admin listener (main, before fork) ---------- */

int mf_admin_listen(const char *path) {
    const char *p = path && path[0] ? path : mf_admin_socket_path();
    struct sockaddr_un addr;
    int fd;
    if (!p || !p[0]) return -1;
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", p);
    unlink(p); /* stale socket from a previous run */
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr))) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    if (chmod(p, 0600)) {
        int e = errno;
        close(fd);
        unlink(p);
        errno = e;
        return -1;
    }
    if (listen(fd, 64)) {
        int e = errno;
        close(fd);
        unlink(p);
        errno = e;
        return -1;
    }
    admin_listen_fd = fd;
    return fd;
}
