/* Disk-backed proxy response cache store module (P6 ecosystem).
 *
 * Provides the `disk` cache store (ABI v1.10 register_cache_store) selected
 * by global `cache_store disk`. Entries live in worker memory for O(1)
 * non-blocking lookups and are persisted as atomic files by a background
 * writer thread; existing files are loaded at config compile/worker startup.
 *
 * Config (global module block):
 *   dir <path>             required absolute directory (created 0700 if absent)
 *   max_bytes <size>       total memory/disk entry budget (default 16 MiB)
 *   max_entry <size>       largest single response body+head (default 1 MiB)
 * Sizes accept plain bytes or K/M suffix.
 */
#define _GNU_SOURCE
#include <minnow/module.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "../common/modcfg.h"

#define CD_MAX_DIR 500
#define CD_MAX_KEY 4096
#define CD_HEADER 28u
#define CD_BUCKETS 256u
#define CD_MAX_QUEUED_WRITES 64u
#define CD_MIN_MAX_BYTES (64u * 1024u)
#define CD_MAX_MAX_BYTES (1024ull * 1024ull * 1024ull)
#define CD_MAX_ENTRY_LIMIT (64ull * 1024ull * 1024ull)

enum { CD_JOB_WRITE = 1, CD_JOB_DELETE = 2, CD_JOB_PURGE = 3 };

typedef struct CDEntry {
    struct CDEntry *hnext;
    struct CDEntry *prev, *next;
    uint32_t site;
    char *key;
    size_t key_len;
    unsigned char *data;
    size_t len;
    uint64_t expires;
    char fname[64];
} CDEntry;

typedef struct CDJob {
    struct CDJob *next;
    int op;
    uint32_t site;
    char fname[64];
    unsigned char *payload;
    size_t payload_len;
} CDJob;

typedef struct {
    const mf_host_api *host;
    char dir[CD_MAX_DIR + 1];
    size_t max_bytes;
    size_t max_entry;
    int started;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    pthread_t thr;
    int thread_started;
    int stop;
    CDEntry *buckets[CD_BUCKETS];
    CDEntry *head;
    CDEntry *tail;
    size_t bytes;
    size_t entries;
    CDJob *qhead;
    CDJob *qtail;
    unsigned queued_writes;
    uint64_t dropped_writes;
    uint64_t write_errors;
} CDisk;

static uint32_t rd_be32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t rd_be64(const unsigned char *p) {
    return ((uint64_t)rd_be32(p) << 32) | (uint64_t)rd_be32(p + 4);
}

static void wr_be32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

static void wr_be64(unsigned char *p, uint64_t v) {
    wr_be32(p, (uint32_t)(v >> 32));
    wr_be32(p + 4, (uint32_t)v);
}

static uint64_t cd_fnv(uint64_t h, const void *data, size_t len) {
    const unsigned char *p = (const unsigned char *)data;
    while (len--) {
        h ^= (uint64_t)*p++;
        h *= 1099511628211ull;
    }
    return h;
}

static void cd_fname(uint32_t site, const char *key, size_t key_len,
                     char out[64]) {
    unsigned char prefix[4];
    uint64_t h1 = 1469598103934665603ull;
    uint64_t h2 = 1099511628211ull;
    wr_be32(prefix, site);
    h1 = cd_fnv(h1, prefix, sizeof(prefix));
    h1 = cd_fnv(h1, key, key_len);
    h2 = cd_fnv(h2, prefix, sizeof(prefix));
    h2 = cd_fnv(h2, key, key_len);
    snprintf(out, 64, "s%08x-%016llx%016llx.mfc", (unsigned)site,
             (unsigned long long)h1, (unsigned long long)h2);
}

static int cd_hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static int cd_valid_fname(const char *name, uint32_t *site_out) {
    size_t len = strlen(name), i;
    uint32_t site = 0;
    if (len != 46 || name[0] != 's' || name[9] != '-') return 0;
    for (i = 1; i < 9; i++) {
        int v = cd_hexval(name[i]);
        if (v < 0) return 0;
        site = (site << 4) | (uint32_t)v;
    }
    for (i = 10; i < 42; i++)
        if (cd_hexval(name[i]) < 0) return 0;
    if (memcmp(name + 42, ".mfc", 4) != 0) return 0;
    if (site_out) *site_out = site;
    return 1;
}

static unsigned cd_bucket(uint32_t site, const char *key, size_t key_len) {
    unsigned char prefix[4];
    uint64_t h = 1469598103934665603ull;
    wr_be32(prefix, site);
    h = cd_fnv(h, prefix, sizeof(prefix));
    h = cd_fnv(h, key, key_len);
    return (unsigned)(h & (CD_BUCKETS - 1u));
}

static void cd_lru_unlink(CDisk *d, CDEntry *e) {
    if (e->prev) e->prev->next = e->next;
    else d->head = e->next;
    if (e->next) e->next->prev = e->prev;
    else d->tail = e->prev;
    e->prev = e->next = NULL;
}

static void cd_lru_push_head(CDisk *d, CDEntry *e) {
    e->prev = NULL;
    e->next = d->head;
    if (d->head) d->head->prev = e;
    d->head = e;
    if (!d->tail) d->tail = e;
}

static CDEntry *cd_find_locked(CDisk *d, uint32_t site,
                               const char *key, size_t key_len) {
    unsigned b = cd_bucket(site, key, key_len);
    CDEntry *e;
    for (e = d->buckets[b]; e; e = e->hnext) {
        if (e->site == site && e->key_len == key_len &&
            !memcmp(e->key, key, key_len))
            return e;
    }
    return NULL;
}

static void cd_hash_unlink(CDisk *d, CDEntry *e) {
    unsigned b = cd_bucket(e->site, e->key, e->key_len);
    CDEntry **pp = &d->buckets[b];
    while (*pp && *pp != e) pp = &(*pp)->hnext;
    if (*pp) *pp = e->hnext;
    e->hnext = NULL;
}

static void cd_entry_free(CDEntry *e) {
    if (!e) return;
    free(e->key);
    free(e->data);
    free(e);
}

/* forward declaration for thread entry */
static void *cd_writer_main(void *arg);

static int cd_enqueue_locked(CDisk *d, CDJob *j) {
    if (!d->thread_started && !d->stop) {
        if (pthread_create(&d->thr, NULL, cd_writer_main, d) != 0) {
            free(j->payload);
            free(j);
            return -1;
        }
        d->thread_started = 1;
    }
    if (!d->thread_started) {
        free(j->payload);
        free(j);
        return -1;
    }
    if (j->op == CD_JOB_WRITE) {
        if (d->queued_writes >= CD_MAX_QUEUED_WRITES) {
            d->dropped_writes++;
            free(j->payload);
            free(j);
            return 0;
        }
        d->queued_writes++;
    }
    j->next = NULL;
    if (d->qtail) d->qtail->next = j;
    else d->qhead = j;
    d->qtail = j;
    pthread_cond_signal(&d->cv);
    return 0;
}

static int cd_path(const CDisk *d, const char *fname, char *out, size_t cap) {
    int n = snprintf(out, cap, "%s/%s", d->dir, fname);
    return (n <= 0 || (size_t)n >= cap) ? -1 : 0;
}

static int cd_write_all(int fd, const unsigned char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int cd_read_all(int fd, unsigned char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static void cd_write_file(CDisk *d, const CDJob *j) {
    char path[CD_MAX_DIR + 80], tmp[CD_MAX_DIR + 80];
    int fd, rc;
    if (cd_path(d, j->fname, path, sizeof(path))) {
        d->write_errors++;
        return;
    }
    if (snprintf(tmp, sizeof(tmp), "%s/.tmp.XXXXXX", d->dir) >=
        (int)sizeof(tmp)) {
        d->write_errors++;
        return;
    }
    fd = mkstemp(tmp);
    if (fd < 0) {
        d->write_errors++;
        return;
    }
    fchmod(fd, 0600);
    rc = cd_write_all(fd, j->payload, j->payload_len);
    if (close(fd) != 0) rc = -1;
    if (rc == 0) {
        if (rename(tmp, path) != 0) rc = -1;
    }
    if (rc != 0) {
        unlink(tmp);
        d->write_errors++;
    }
}

static void cd_purge_disk(CDisk *d, uint32_t site) {
    DIR *dp = opendir(d->dir);
    struct dirent *de;
    if (!dp) return;
    while ((de = readdir(dp)) != NULL) {
        uint32_t fsite = 0;
        char path[CD_MAX_DIR + 80];
        if (!cd_valid_fname(de->d_name, &fsite)) continue;
        if (site != UINT32_MAX && fsite != site) continue;
        if (cd_path(d, de->d_name, path, sizeof(path)) == 0)
            (void)unlink(path);
    }
    closedir(dp);
}

static void *cd_writer_main(void *arg) {
    CDisk *d = (CDisk *)arg;
    for (;;) {
        CDJob *j;
        pthread_mutex_lock(&d->mu);
        while (!d->qhead && !d->stop)
            pthread_cond_wait(&d->cv, &d->mu);
        if (!d->qhead && d->stop) {
            pthread_mutex_unlock(&d->mu);
            break;
        }
        j = d->qhead;
        d->qhead = j->next;
        if (!d->qhead) d->qtail = NULL;
        if (j->op == CD_JOB_WRITE && d->queued_writes)
            d->queued_writes--;
        pthread_mutex_unlock(&d->mu);

        if (j->op == CD_JOB_WRITE) {
            cd_write_file(d, j);
        } else if (j->op == CD_JOB_DELETE) {
            char path[CD_MAX_DIR + 80];
            if (cd_path(d, j->fname, path, sizeof(path)) == 0)
                (void)unlink(path);
        } else if (j->op == CD_JOB_PURGE) {
            cd_purge_disk(d, j->site);
        }
        free(j->payload);
        free(j);
    }
    return NULL;
}

static void cd_remove_locked(CDisk *d, CDEntry *e, int queue_delete) {
    cd_hash_unlink(d, e);
    cd_lru_unlink(d, e);
    if (d->bytes >= e->len) d->bytes -= e->len;
    else d->bytes = 0;
    if (d->entries) d->entries--;
    if (queue_delete) {
        CDJob *j = calloc(1, sizeof(*j));
        if (j) {
            j->op = CD_JOB_DELETE;
            j->site = e->site;
            snprintf(j->fname, sizeof(j->fname), "%s", e->fname);
            if (cd_enqueue_locked(d, j) != 0) {
                char path[CD_MAX_DIR + 80];
                if (cd_path(d, e->fname, path, sizeof(path)) == 0)
                    (void)unlink(path);
            }
        } else {
            d->dropped_writes++;
        }
    }
    cd_entry_free(e);
}

static CDJob *cd_make_write_job(uint32_t site, const char *fname,
                                const unsigned char *payload, size_t plen) {
    CDJob *j = calloc(1, sizeof(*j));
    if (!j) return NULL;
    j->op = CD_JOB_WRITE;
    j->site = site;
    snprintf(j->fname, sizeof(j->fname), "%s", fname);
    j->payload = malloc(plen);
    if (!j->payload) {
        free(j);
        return NULL;
    }
    memcpy(j->payload, payload, plen);
    j->payload_len = plen;
    return j;
}

static int cd_store_get(mf_module *m, uint32_t site_index, const char *key,
                        size_t key_len, unsigned char **data, size_t *len) {
    CDisk *d = (CDisk *)m;
    CDEntry *e;
    unsigned char *copy;
    uint64_t now = (uint64_t)time(NULL);
    if (!d || !key || !data || !len || !key_len || key_len > CD_MAX_KEY)
        return -1;
    *data = NULL;
    *len = 0;
    pthread_mutex_lock(&d->mu);
    e = cd_find_locked(d, site_index, key, key_len);
    if (!e) {
        pthread_mutex_unlock(&d->mu);
        return 1;
    }
    if (e->expires <= now) {
        cd_remove_locked(d, e, 1);
        pthread_mutex_unlock(&d->mu);
        return 1;
    }
    copy = malloc(e->len);
    if (!copy) {
        pthread_mutex_unlock(&d->mu);
        return -1;
    }
    memcpy(copy, e->data, e->len);
    *len = e->len;
    cd_lru_unlink(d, e);
    cd_lru_push_head(d, e);
    pthread_mutex_unlock(&d->mu);
    *data = copy;
    return 0;
}

static int cd_store_put(mf_module *m, uint32_t site_index, const char *key,
                        size_t key_len, const unsigned char *data, size_t len,
                        uint32_t ttl_sec) {
    CDisk *d = (CDisk *)m;
    CDEntry *e;
    CDJob *job = NULL;
    unsigned char *copy, *payload = NULL;
    char *kcopy;
    char fname[64];
    size_t plen, old_len = 0, need;
    uint64_t expires, now = (uint64_t)time(NULL);
    if (!d || !key || !data || !key_len || !len || !ttl_sec ||
        key_len > CD_MAX_KEY || !d->started || len > d->max_entry ||
        len > d->max_bytes)
        return 1;
    expires = now + (uint64_t)ttl_sec;
    copy = malloc(len);
    kcopy = malloc(key_len);
    if (!copy || !kcopy) {
        free(copy);
        free(kcopy);
        return -1;
    }
    memcpy(copy, data, len);
    memcpy(kcopy, key, key_len);
    cd_fname(site_index, key, key_len, fname);
    if (len > SIZE_MAX - key_len - CD_HEADER) {
        plen = 0;
    } else {
        need = key_len + len;
        plen = CD_HEADER + need;
    }
    if (plen) {
        payload = malloc(plen);
        if (payload) {
            memcpy(payload, "MFC1", 4);
            wr_be32(payload + 4, 0);
            wr_be64(payload + 8, expires);
            wr_be32(payload + 16, site_index);
            wr_be32(payload + 20, (uint32_t)key_len);
            wr_be32(payload + 24, (uint32_t)len);
            memcpy(payload + CD_HEADER, key, key_len);
            memcpy(payload + CD_HEADER + key_len, data, len);
            job = cd_make_write_job(site_index, fname, payload, plen);
            free(payload);
        }
    }
    pthread_mutex_lock(&d->mu);
    e = cd_find_locked(d, site_index, key, key_len);
    if (e) {
        old_len = e->len;
        free(e->data);
        e->data = copy;
        e->len = len;
        e->expires = expires;
        snprintf(e->fname, sizeof(e->fname), "%s", fname);
        free(kcopy);
        cd_lru_unlink(d, e);
        cd_lru_push_head(d, e);
        if (d->bytes >= old_len) d->bytes -= old_len;
        else d->bytes = 0;
        d->bytes += len;
    } else {
        e = calloc(1, sizeof(*e));
        if (!e) {
            pthread_mutex_unlock(&d->mu);
            free(copy);
            free(kcopy);
            if (job) {
                free(job->payload);
                free(job);
            }
            return -1;
        }
        e->site = site_index;
        e->key = kcopy;
        e->key_len = key_len;
        e->data = copy;
        e->len = len;
        e->expires = expires;
        snprintf(e->fname, sizeof(e->fname), "%s", fname);
        {
            unsigned b = cd_bucket(site_index, key, key_len);
            e->hnext = d->buckets[b];
            d->buckets[b] = e;
        }
        cd_lru_push_head(d, e);
        d->bytes += len;
        d->entries++;
    }
    while (d->bytes > d->max_bytes && d->tail)
        cd_remove_locked(d, d->tail, 1);
    if (job) (void)cd_enqueue_locked(d, job);
    pthread_mutex_unlock(&d->mu);
    return 0;
}

static int cd_store_del(mf_module *m, uint32_t site_index, const char *key,
                        size_t key_len) {
    CDisk *d = (CDisk *)m;
    CDEntry *e;
    if (!d || !key || !key_len || key_len > CD_MAX_KEY) return -1;
    pthread_mutex_lock(&d->mu);
    e = cd_find_locked(d, site_index, key, key_len);
    if (e) cd_remove_locked(d, e, 1);
    pthread_mutex_unlock(&d->mu);
    return 0;
}

static void cd_store_purge(mf_module *m, uint32_t site_index) {
    CDisk *d = (CDisk *)m;
    unsigned b;
    CDJob *j;
    int purge_now = 0;
    if (!d) return;
    pthread_mutex_lock(&d->mu);
    for (b = 0; b < CD_BUCKETS; b++) {
        CDEntry *e = d->buckets[b];
        while (e) {
            CDEntry *next = e->hnext;
            if (site_index == UINT32_MAX || e->site == site_index)
                cd_remove_locked(d, e, 0);
            e = next;
        }
    }
    j = calloc(1, sizeof(*j));
    if (j) {
        j->op = CD_JOB_PURGE;
        j->site = site_index;
        if (cd_enqueue_locked(d, j) != 0) purge_now = 1;
    } else {
        purge_now = 1;
    }
    pthread_mutex_unlock(&d->mu);
    if (purge_now) cd_purge_disk(d, site_index);
}

static void cd_store_release(mf_module *m, unsigned char *data) {
    (void)m;
    free(data);
}

static int cd_mkdir_p(const char *path, char *err, size_t errlen) {
    char tmp[CD_MAX_DIR + 1];
    size_t len = strlen(path), i;
    if (!len || len > CD_MAX_DIR || path[0] != '/') {
        if (err) snprintf(err, errlen,
                          "cache_disk: dir must be an absolute path < %u bytes",
                          CD_MAX_DIR);
        return -1;
    }
    snprintf(tmp, sizeof(tmp), "%s", path);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = 0;
    if (!len || len > CD_MAX_DIR) return -1;
    /* Reject dot-dot path components. */
    for (i = 0; i + 2 < len; i++) {
        if (tmp[i] == '/' && tmp[i + 1] == '.' && tmp[i + 2] == '.' &&
            (i + 3 == len || tmp[i + 3] == '/')) {
            if (err) snprintf(err, errlen,
                              "cache_disk: dir must not contain '..'");
            return -1;
        }
    }
    for (i = 1; i <= len; i++) {
        if (i == len || tmp[i] == '/') {
            char saved = tmp[i];
            struct stat st;
            tmp[i] = 0;
            if (mkdir(tmp, 0700) != 0 && errno != EEXIST) {
                if (err) snprintf(err, errlen, "cache_disk: mkdir %.180s: %s",
                                  tmp, strerror(errno));
                return -1;
            }
            if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) {
                if (err) snprintf(err, errlen,
                                  "cache_disk: %.180s is not a directory", tmp);
                return -1;
            }
            tmp[i] = saved;
        }
    }
    return 0;
}

static int cd_load_file(CDisk *d, const char *name, const char *path) {
    struct stat st;
    unsigned char *buf = NULL;
    int fd, rc = -1;
    uint32_t site, key_len, data_len;
    uint64_t expires;
    CDEntry *e = NULL;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < (off_t)CD_HEADER || st.st_size > (off_t)(CD_HEADER + CD_MAX_KEY + d->max_entry)) {
        (void)unlink(path);
        return -1;
    }
    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    buf = malloc((size_t)st.st_size);
    if (!buf || cd_read_all(fd, buf, (size_t)st.st_size) != 0) goto done;
    if (memcmp(buf, "MFC1", 4) != 0 || rd_be32(buf + 4) != 0) goto bad;
    expires = rd_be64(buf + 8);
    site = rd_be32(buf + 16);
    key_len = rd_be32(buf + 20);
    data_len = rd_be32(buf + 24);
    if (!key_len || key_len > CD_MAX_KEY || !data_len ||
        data_len > d->max_entry ||
        CD_HEADER + (size_t)key_len + (size_t)data_len != (size_t)st.st_size)
        goto bad;
    if (expires <= (uint64_t)time(NULL)) goto bad;
    e = calloc(1, sizeof(*e));
    if (!e) goto done;
    e->site = site;
    e->key = malloc(key_len);
    e->data = malloc(data_len);
    if (!e->key || !e->data) {
        cd_entry_free(e);
        e = NULL;
        goto done;
    }
    memcpy(e->key, buf + CD_HEADER, key_len);
    memcpy(e->data, buf + CD_HEADER + key_len, data_len);
    e->key_len = key_len;
    e->len = data_len;
    e->expires = expires;
    {
        uint32_t fsite = 0;
        if (!cd_valid_fname(name, &fsite)) {
            cd_entry_free(e);
            e = NULL;
            goto bad;
        }
        (void)fsite;
        snprintf(e->fname, sizeof(e->fname), "%.63s", name);
    }
    if (d->bytes + e->len > d->max_bytes) {
        cd_entry_free(e);
        e = NULL;
        goto done;
    }
    {
        CDEntry *old = cd_find_locked(d, e->site, e->key, e->key_len);
        if (old) cd_remove_locked(d, old, 0);
        {
            unsigned b = cd_bucket(e->site, e->key, e->key_len);
            e->hnext = d->buckets[b];
            d->buckets[b] = e;
        }
        cd_lru_push_head(d, e);
        d->bytes += e->len;
        d->entries++;
        e = NULL;
    }
    rc = 0;
    goto done;
bad:
    (void)unlink(path);
done:
    free(buf);
    if (fd >= 0) close(fd);
    return rc;
}

static int cd_start(CDisk *d, mf_error *err) {
    DIR *dp;
    struct dirent *de;
    char errbuf[256] = "";
    if (cd_mkdir_p(d->dir, errbuf, sizeof(errbuf))) {
        if (err) snprintf(err->message, sizeof(err->message), "%s", errbuf);
        return -1;
    }
    dp = opendir(d->dir);
    if (!dp) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "cache_disk: opendir %s: %s", d->dir,
                          strerror(errno));
        return -1;
    }
    while ((de = readdir(dp)) != NULL) {
        char path[CD_MAX_DIR + 80];
        if (!cd_valid_fname(de->d_name, NULL)) continue;
        if (cd_path(d, de->d_name, path, sizeof(path)) != 0) continue;
        (void)cd_load_file(d, de->d_name, path);
    }
    closedir(dp);
    d->started = 1;
    if (d->host && d->host->log && d->entries)
        d->host->log(MF_LOGLEVEL_INFO,
                     "cache_disk: loaded persisted proxy cache entries");
    return 0;
}

static int cd_parse_size(const char *s, size_t *out) {
    char *end = NULL;
    unsigned long long v;
    if (!s || !*s) return -1;
    errno = 0;
    v = strtoull(s, &end, 10);
    if (errno || end == s) return -1;
    if (*end == 'k' || *end == 'K') {
        if (v > (unsigned long long)(SIZE_MAX / 1024u)) return -1;
        v *= 1024ull;
        end++;
    } else if (*end == 'm' || *end == 'M') {
        if (v > (unsigned long long)(SIZE_MAX / (1024u * 1024u))) return -1;
        v *= 1024ull * 1024ull;
        end++;
    }
    if (*end) return -1;
    if (v > (unsigned long long)((size_t)-1)) return -1;
    *out = (size_t)v;
    return 0;
}

static mf_status mod_configure(mf_module *m, uint32_t scope_index,
                               const char *text, size_t len, mf_error *err) {
    CDisk *d = (CDisk *)m;
    ModCfg it;
    char line[1024];
    int have_dir = 0;
    size_t max_bytes = d->max_bytes, max_entry = d->max_entry;
    char dir[CD_MAX_DIR + 1];
    dir[0] = 0;
    if (scope_index != UINT32_MAX) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "cache_disk: module block must be global");
        return MF_STATUS_ERR;
    }
    if (d->started) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "cache_disk: duplicate module block");
        return MF_STATUS_ERR;
    }
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[4];
        int n = modcfg_split(line, a, 4);
        if (!n) continue;
        if (!strcmp(a[0], "dir") && n == 2) {
            if (!a[1][0] || strlen(a[1]) > CD_MAX_DIR ||
                snprintf(dir, sizeof(dir), "%s", a[1]) >= (int)sizeof(dir)) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "cache_disk: invalid dir path");
                return MF_STATUS_ERR;
            }
            have_dir = 1;
        } else if (!strcmp(a[0], "max_bytes") && n == 2) {
            if (cd_parse_size(a[1], &max_bytes)) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "cache_disk: invalid max_bytes value");
                return MF_STATUS_ERR;
            }
        } else if (!strcmp(a[0], "max_entry") && n == 2) {
            if (cd_parse_size(a[1], &max_entry)) {
                if (err) snprintf(err->message, sizeof(err->message),
                                  "cache_disk: invalid max_entry value");
                return MF_STATUS_ERR;
            }
        } else {
            if (err) snprintf(err->message, sizeof(err->message),
                              "cache_disk: invalid directive '%s'", a[0]);
            return MF_STATUS_ERR;
        }
    }
    if (!have_dir) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "cache_disk: dir is required");
        return MF_STATUS_ERR;
    }
    if (max_bytes < CD_MIN_MAX_BYTES ||
        max_bytes > (size_t)CD_MAX_MAX_BYTES) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "cache_disk: max_bytes must be 64K..1G");
        return MF_STATUS_ERR;
    }
    if (max_entry == 0) max_entry = max_bytes < 1024u * 1024u
                                        ? max_bytes : 1024u * 1024u;
    if (max_entry < 1024u || max_entry > (size_t)CD_MAX_ENTRY_LIMIT ||
        max_entry > max_bytes) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "cache_disk: max_entry must be 1K..64M and <= max_bytes");
        return MF_STATUS_ERR;
    }
    snprintf(d->dir, sizeof(d->dir), "%s", dir);
    d->max_bytes = max_bytes;
    d->max_entry = max_entry;
    return cd_start(d, err) == 0 ? MF_STATUS_OK : MF_STATUS_ERR;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    CDisk *d;
    mf_cache_store_ops ops;
    if (!host || !host->register_cache_store) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "cache_disk: host API too old (needs ABI v1.10)");
        return MF_STATUS_ERR;
    }
    d = calloc(1, sizeof(*d));
    if (!d) return MF_STATUS_ERR;
    d->host = host;
    d->max_bytes = 16u * 1024u * 1024u;
    d->max_entry = 1024u * 1024u;
    pthread_mutex_init(&d->mu, NULL);
    pthread_cond_init(&d->cv, NULL);
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "disk";
    ops.get = cd_store_get;
    ops.put = cd_store_put;
    ops.del = cd_store_del;
    ops.purge = cd_store_purge;
    ops.release = cd_store_release;
    if (host->register_cache_store((mf_module *)d, &ops, err) !=
        MF_STATUS_OK) {
        pthread_cond_destroy(&d->cv);
        pthread_mutex_destroy(&d->mu);
        free(d);
        return MF_STATUS_ERR;
    }
    *out = (mf_module *)d;
    return MF_STATUS_OK;
}

static void mod_shutdown(mf_module *m) {
    CDisk *d = (CDisk *)m;
    unsigned b;
    if (!d) return;
    pthread_mutex_lock(&d->mu);
    d->stop = 1;
    pthread_cond_broadcast(&d->cv);
    pthread_mutex_unlock(&d->mu);
    if (d->thread_started) pthread_join(d->thr, NULL);
    while (d->qhead) {
        CDJob *j = d->qhead;
        d->qhead = j->next;
        free(j->payload);
        free(j);
    }
    for (b = 0; b < CD_BUCKETS; b++) {
        CDEntry *e = d->buckets[b];
        while (e) {
            CDEntry *next = e->hnext;
            cd_entry_free(e);
            e = next;
        }
    }
    pthread_cond_destroy(&d->cv);
    pthread_mutex_destroy(&d->mu);
    free(d);
}

static const mf_module_desc desc = {
    .size = sizeof(desc),
    .abi_major = MF_ABI_MAJOR,
    .abi_minor = MF_ABI_MINOR,
    .id = "org.minnow.cache_disk",
    .name = "cache_disk",
    .version = "1.0.0",
    .description = "disk-backed proxy response cache store with async writer",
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
