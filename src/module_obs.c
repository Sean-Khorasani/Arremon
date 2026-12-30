#define _GNU_SOURCE
#include "module_obs.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- shared arena ---------------- */

#define SHM_ARENA_MAGIC 0x4d4653484d303031ULL /* "MFSHM001" */
#define SHM_ALIGN16(x) (((x) + 15u) & ~(size_t)15u)

typedef struct {
    uint64_t magic;
    uint64_t total;
    uint64_t used;
    uint32_t lock;
    uint32_t version;
    uint64_t reserved;
    uint64_t reserved2;
} ShmArenaHdr;

typedef struct {
    uint64_t total_size;
    uint64_t req_size;
    uint64_t reserved;
    uint32_t used;
    uint32_t pad;
} ShmBlk;

static unsigned char *g_shm_base;
static size_t g_shm_total;

static inline void shm_spin_lock(volatile uint32_t *lock) {
    while (__atomic_exchange_n(lock, 1u, __ATOMIC_ACQUIRE)) {
        while (__atomic_load_n(lock, __ATOMIC_RELAXED)) {
#if defined(__x86_64__) || defined(__i386__)
            __asm__ __volatile__("pause");
#endif
        }
    }
}

static inline void shm_spin_unlock(volatile uint32_t *lock) {
    __atomic_store_n(lock, 0u, __ATOMIC_RELEASE);
}

int mf_shm_lock(volatile uint32_t *lock) {
    if (!lock) return -1;
    shm_spin_lock(lock);
    return 0;
}

void mf_shm_unlock(volatile uint32_t *lock) {
    if (lock) shm_spin_unlock(lock);
}

void mf_shm_arena_init(void *base, size_t size) {
    ShmArenaHdr *h;
    ShmBlk *b;
    size_t first;
    g_shm_base = NULL;
    g_shm_total = 0;
    if (!base || size < sizeof(ShmArenaHdr) + sizeof(ShmBlk) + 16) return;
    if (((uintptr_t)base & 15u) != 0) return;
    h = (ShmArenaHdr *)base;
    memset(h, 0, sizeof(*h));
    first = SHM_ALIGN16(sizeof(ShmArenaHdr));
    b = (ShmBlk *)((unsigned char *)base + first);
    b->total_size = size - first;
    b->req_size = 0;
    b->reserved = 0;
    b->used = 0;
    b->pad = 0;
    h->magic = SHM_ARENA_MAGIC;
    h->total = size;
    h->used = 0;
    h->version = 1;
    g_shm_base = (unsigned char *)base;
    g_shm_total = size;
}

void mf_shm_arena_reset(void) {
    g_shm_base = NULL;
    g_shm_total = 0;
}

void *mf_shm_alloc(size_t size) {
    ShmArenaHdr *h;
    size_t first, need, off;
    if (!g_shm_base || !g_shm_total) return NULL;
    h = (ShmArenaHdr *)g_shm_base;
    if (h->magic != SHM_ARENA_MAGIC) return NULL;
    if (size == 0) size = 1;
    if (size > SIZE_MAX - 32) return NULL;
    need = SHM_ALIGN16(size);
    first = SHM_ALIGN16(sizeof(ShmArenaHdr));
    shm_spin_lock(&h->lock);
    off = first;
    while (off + sizeof(ShmBlk) <= g_shm_total) {
        ShmBlk *b = (ShmBlk *)(g_shm_base + off);
        size_t cap;
        if (b->total_size < sizeof(ShmBlk) ||
            b->total_size > g_shm_total - off)
            break;
        cap = (size_t)b->total_size - sizeof(ShmBlk);
        if (!b->used && cap >= need) {
            if (cap >= need + sizeof(ShmBlk) + 16) {
                size_t noff = off + sizeof(ShmBlk) + need;
                ShmBlk *nb = (ShmBlk *)(g_shm_base + noff);
                nb->total_size = b->total_size - sizeof(ShmBlk) - need;
                nb->req_size = 0;
                nb->reserved = 0;
                nb->used = 0;
                nb->pad = 0;
                b->total_size = sizeof(ShmBlk) + need;
            }
            b->used = 1;
            b->req_size = need;
            h->used += need;
            {
                void *ptr = (void *)((unsigned char *)b + sizeof(ShmBlk));
                memset(ptr, 0, need);
                shm_spin_unlock(&h->lock);
                return ptr;
            }
        }
        off += (size_t)b->total_size;
    }
    shm_spin_unlock(&h->lock);
    return NULL;
}

int mf_shm_free(void *ptr) {
    ShmArenaHdr *h;
    size_t first, off;
    uintptr_t target;
    if (!g_shm_base || !g_shm_total || !ptr) return -1;
    h = (ShmArenaHdr *)g_shm_base;
    if (h->magic != SHM_ARENA_MAGIC) return -1;
    target = (uintptr_t)ptr;
    if (target < (uintptr_t)(g_shm_base + sizeof(ShmArenaHdr) + sizeof(ShmBlk)) ||
        target >= (uintptr_t)(g_shm_base + g_shm_total))
        return -1;
    first = SHM_ALIGN16(sizeof(ShmArenaHdr));
    shm_spin_lock(&h->lock);
    off = first;
    while (off + sizeof(ShmBlk) <= g_shm_total) {
        ShmBlk *b = (ShmBlk *)(g_shm_base + off);
        if (b->total_size < sizeof(ShmBlk) ||
            b->total_size > g_shm_total - off)
            break;
        if ((uintptr_t)((unsigned char *)b + sizeof(ShmBlk)) == target) {
            if (!b->used) {
                shm_spin_unlock(&h->lock);
                return -1;
            }
            b->used = 0;
            if (h->used >= b->req_size) h->used -= b->req_size;
            b->req_size = 0;
            /* Coalesce adjacent free blocks. */
            off = first;
            while (off + sizeof(ShmBlk) <= g_shm_total) {
                ShmBlk *cur = (ShmBlk *)(g_shm_base + off);
                size_t next_off;
                ShmBlk *nxt;
                if (cur->total_size < sizeof(ShmBlk) ||
                    cur->total_size > g_shm_total - off)
                    break;
                next_off = off + (size_t)cur->total_size;
                if (cur->used || next_off + sizeof(ShmBlk) > g_shm_total) {
                    off = next_off;
                    continue;
                }
                nxt = (ShmBlk *)(g_shm_base + next_off);
                if (!nxt->used && nxt->total_size >= sizeof(ShmBlk) &&
                    nxt->total_size <= g_shm_total - next_off) {
                    cur->total_size += nxt->total_size;
                    cur->req_size = 0;
                    continue;
                }
                off = next_off;
            }
            shm_spin_unlock(&h->lock);
            return 0;
        }
        off += (size_t)b->total_size;
    }
    shm_spin_unlock(&h->lock);
    return -1;
}

long mf_shm_offset(const void *ptr) {
    uintptr_t p, lo;
    if (!g_shm_base || !ptr) return -1;
    p = (uintptr_t)ptr;
    lo = (uintptr_t)(g_shm_base + sizeof(ShmArenaHdr) + sizeof(ShmBlk));
    if (p < lo || p >= (uintptr_t)(g_shm_base + g_shm_total)) return -1;
    return (long)(p - (uintptr_t)g_shm_base);
}

void *mf_shm_ptr(long offset) {
    uintptr_t p, lo;
    if (!g_shm_base || !g_shm_total || offset <= 0) return NULL;
    p = (uintptr_t)offset;
    lo = sizeof(ShmArenaHdr) + sizeof(ShmBlk);
    if (p < lo || p >= (uintptr_t)g_shm_total) return NULL;
    return (void *)(g_shm_base + p);
}

size_t mf_shm_size(void) {
    return g_shm_base ? g_shm_total : 0;
}

size_t mf_shm_used(void) {
    ShmArenaHdr *h;
    size_t v;
    if (!g_shm_base || !g_shm_total) return 0;
    h = (ShmArenaHdr *)g_shm_base;
    if (h->magic != SHM_ARENA_MAGIC) return 0;
    shm_spin_lock(&h->lock);
    v = (size_t)h->used;
    shm_spin_unlock(&h->lock);
    return v;
}

/* ---------------- shared metrics registry ---------------- */

static const char *const metric_names[3] = {
    "counter", "gauge", "histogram"
};
static const double metric_bounds[MF_CTL_METRIC_BUCKETS - 1] = {
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0
};

static int metric_ident_valid(const char *s) {
    if (!s || !s[0]) return 0;
    if (!(isalpha((unsigned char)s[0]) || s[0] == '_')) return 0;
    for (s++; *s; s++)
        if (!(isalnum((unsigned char)*s) || *s == '_')) return 0;
    return 1;
}

static int metric_labels_canon(const char *in, char *out, size_t cap) {
    const char *p = in;
    size_t out_len = 0;
    if (!out || !cap) return -1;
    out[0] = 0;
    if (!in || !in[0]) return 0;
    while (*p) {
        const char *end = strchr(p, ',');
        const char *tok_end = end ? end : p + strlen(p);
        const char *eq;
        const char *ks, *ke, *vs, *ve;
        size_t kl, vl;
        while (p < tok_end && (*p == ' ' || *p == '\t')) p++;
        while (tok_end > p &&
               (tok_end[-1] == ' ' || tok_end[-1] == '\t')) tok_end--;
        if (p == tok_end) { p = end ? end + 1 : tok_end; continue; }
        eq = memchr(p, '=', (size_t)(tok_end - p));
        if (!eq) return -1;
        ks = p; ke = eq;
        while (ke > ks && (ke[-1] == ' ' || ke[-1] == '\t')) ke--;
        vs = eq + 1; ve = tok_end;
        while (vs < ve && (*vs == ' ' || *vs == '\t')) vs++;
        while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
        kl = (size_t)(ke - ks);
        vl = (size_t)(ve - vs);
        if (!kl || kl > 64) return -1;
        {
            size_t i;
            if (!(isalpha((unsigned char)ks[0]) || ks[0] == '_')) return -1;
            for (i = 1; i < kl; i++)
                if (!(isalnum((unsigned char)ks[i]) || ks[i] == '_'))
                    return -1;
        }
        if (vl >= 2 && vs[0] == '"' && ve[-1] == '"') {
            vs++;
            ve--;
            vl -= 2;
        }
        if (out_len + kl + 1 + vl + (out_len ? 1 : 0) + 1 > cap) return -1;
        if (out_len) out[out_len++] = ',';
        memcpy(out + out_len, ks, kl); out_len += kl;
        out[out_len++] = '=';
        memcpy(out + out_len, vs, vl); out_len += vl;
        out[out_len] = 0;
        p = end ? end + 1 : tok_end;
    }
    return 0;
}

static void metrics_escape(Buffer *out, const char *s, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\\' || c == '"') {
            char e[2] = { '\\', (char)c };
            buffer_append(out, e, 2);
        } else if (c == '\n') {
            buffer_puts(out, "\\n");
        } else {
            buffer_append(out, (const char *)&s[i], 1);
        }
    }
}

/* Append `{key="value",...}` or NULL when no labels/extra. */
static int metrics_emit_labels(Buffer *out, const char *labels,
                               int has_extra, const char *extra_key,
                               const char *extra_value) {
    const char *p = labels;
    int first = 1;
    if (!has_extra && (!labels || !labels[0])) return 0;
    buffer_puts(out, "{");
    while (p && *p) {
        const char *end = strchr(p, ',');
        const char *tok_end = end ? end : p + strlen(p);
        const char *eq = memchr(p, '=', (size_t)(tok_end - p));
        if (eq) {
            size_t kl = (size_t)(eq - p), vl = (size_t)(tok_end - eq - 1);
            if (!first) buffer_puts(out, ",");
            first = 0;
            buffer_append(out, p, kl);
            buffer_puts(out, "=\"");
            metrics_escape(out, eq + 1, vl);
            buffer_puts(out, "\"");
        }
        if (!end) break;
        p = end + 1;
    }
    if (has_extra) {
        if (!first) buffer_puts(out, ",");
        buffer_puts(out, extra_key);
        buffer_puts(out, "=\"");
        metrics_escape(out, extra_value, strlen(extra_value));
        buffer_puts(out, "\"");
    }
    buffer_puts(out, "}");
    return 0;
}

int mf_metric_register(const char *name, int type, const char *labels,
                       const char *help) {
    MfCtl *ctl = mf_ctl;
    char canon[MF_CTL_METRIC_LABEL_LEN];
    uint32_t i, slot = UINT32_MAX;
    if (!ctl || !name || !name[0] || strlen(name) >= MF_CTL_METRIC_NAME_LEN ||
        !metric_ident_valid(name) || type < 1 || type > 3)
        return -1;
    if (metric_labels_canon(labels ? labels : "", canon, sizeof(canon)) != 0)
        return -1;
    shm_spin_lock(&ctl->metrics_lock);
    for (i = 0; i < MF_CTL_METRIC_SLOTS; i++) {
        if (!__atomic_load_n(&ctl->metrics[i].used, __ATOMIC_ACQUIRE)) {
            if (slot == UINT32_MAX) slot = i;
            continue;
        }
        if ((int)ctl->metrics[i].type == type &&
            !strcmp(ctl->metrics[i].name, name) &&
            !strcmp(ctl->metrics[i].labels, canon)) {
            shm_spin_unlock(&ctl->metrics_lock);
            return (int)i;
        }
    }
    if (slot == UINT32_MAX) {
        shm_spin_unlock(&ctl->metrics_lock);
        return -1;
    }
    memset(&ctl->metrics[slot], 0, sizeof(ctl->metrics[slot]));
    ctl->metrics[slot].type = (uint32_t)type;
    snprintf(ctl->metrics[slot].name, sizeof(ctl->metrics[slot].name), "%s",
             name);
    snprintf(ctl->metrics[slot].labels, sizeof(ctl->metrics[slot].labels),
             "%s", canon);
    snprintf(ctl->metrics[slot].help, sizeof(ctl->metrics[slot].help), "%s",
             (help && help[0]) ? help : name);
    __atomic_store_n(&ctl->metrics[slot].used, 1u, __ATOMIC_RELEASE);
    shm_spin_unlock(&ctl->metrics_lock);
    return (int)slot;
}

static int metric_update(int id, int op, double v) {
    MfCtl *ctl = mf_ctl;
    int rc = -1;
    if (!ctl || id < 0 || id >= (int)MF_CTL_METRIC_SLOTS) return -1;
    shm_spin_lock(&ctl->metrics_lock);
    if (__atomic_load_n(&ctl->metrics[id].used, __ATOMIC_ACQUIRE)) {
        int type = (int)ctl->metrics[id].type;
        if (op == 0) { /* add */
            if (type == 1 || type == 2) {
                ctl->metrics[id].value += v;
                rc = 0;
            }
        } else if (op == 1) { /* set */
            if (type == 1 || type == 2) {
                ctl->metrics[id].value = v;
                rc = 0;
            }
        } else if (op == 2) { /* observe histogram */
            if (type == 3) {
                unsigned bi;
                for (bi = 0; bi < MF_CTL_METRIC_BUCKETS - 1; bi++) {
                    if (v <= metric_bounds[bi]) break;
                }
                if (v != v) bi = MF_CTL_METRIC_BUCKETS - 1; /* NaN -> +Inf */
                ctl->metrics[id].buckets[bi]++;
                ctl->metrics[id].count++;
                ctl->metrics[id].value += v;
                rc = 0;
            }
        }
    }
    shm_spin_unlock(&ctl->metrics_lock);
    return rc;
}

int mf_metric_add(int id, double delta) { return metric_update(id, 0, delta); }
int mf_metric_set(int id, double value) { return metric_update(id, 1, value); }
int mf_metric_observe(int id, double value) { return metric_update(id, 2, value); }

int mf_metric_get(int id, double *value) {
    MfCtl *ctl = mf_ctl;
    int rc = -1;
    if (!ctl || !value || id < 0 || id >= (int)MF_CTL_METRIC_SLOTS) return -1;
    shm_spin_lock(&ctl->metrics_lock);
    if (__atomic_load_n(&ctl->metrics[id].used, __ATOMIC_ACQUIRE)) {
        *value = ((int)ctl->metrics[id].type == 3)
                     ? (double)ctl->metrics[id].count
                     : ctl->metrics[id].value;
        rc = 0;
    }
    shm_spin_unlock(&ctl->metrics_lock);
    return rc;
}

void mf_metrics_render(Buffer *out) {
    MfCtl *ctl = mf_ctl;
    uint32_t i;
    static const char *const le_bounds[MF_CTL_METRIC_BUCKETS - 1] = {
        "0.005", "0.01", "0.025", "0.05", "0.1", "0.25",
        "0.5", "1", "2.5", "5", "10"
    };
    if (!out || !ctl) return;
    shm_spin_lock(&ctl->metrics_lock);
    for (i = 0; i < MF_CTL_METRIC_SLOTS; i++) {
        int type;
        char mname[MF_CTL_METRIC_NAME_LEN + 32];
        if (!__atomic_load_n(&ctl->metrics[i].used, __ATOMIC_ACQUIRE))
            continue;
        type = (int)ctl->metrics[i].type;
        if (type < 1 || type > 3) continue;
        snprintf(mname, sizeof(mname), "arremon_module_%s",
                 ctl->metrics[i].name);
        buffer_printf(out, "# HELP %s %s\n# TYPE %s %s\n",
                      mname, ctl->metrics[i].help,
                      mname, metric_names[type - 1]);
        if (type == 3) {
            uint64_t cum = 0;
            unsigned bi;
            for (bi = 0; bi < MF_CTL_METRIC_BUCKETS - 1; bi++) {
                cum += ctl->metrics[i].buckets[bi];
                buffer_printf(out, "%s_bucket", mname);
                metrics_emit_labels(out, ctl->metrics[i].labels, 1, "le",
                                    le_bounds[bi]);
                buffer_printf(out, " %llu\n", (unsigned long long)cum);
            }
            cum = ctl->metrics[i].count;
            buffer_printf(out, "%s_bucket", mname);
            metrics_emit_labels(out, ctl->metrics[i].labels, 1, "le", "+Inf");
            buffer_printf(out, " %llu\n", (unsigned long long)cum);
            buffer_printf(out, "%s_sum", mname);
            metrics_emit_labels(out, ctl->metrics[i].labels, 0, NULL, NULL);
            buffer_printf(out, " %.10g\n", ctl->metrics[i].value);
            buffer_printf(out, "%s_count", mname);
            metrics_emit_labels(out, ctl->metrics[i].labels, 0, NULL, NULL);
            buffer_printf(out, " %llu\n",
                          (unsigned long long)ctl->metrics[i].count);
        } else {
            buffer_printf(out, "%s", mname);
            metrics_emit_labels(out, ctl->metrics[i].labels, 0, NULL, NULL);
            buffer_printf(out, " %.10g\n", ctl->metrics[i].value);
        }
    }
    shm_spin_unlock(&ctl->metrics_lock);
}
