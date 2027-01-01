#define _GNU_SOURCE
#include "offload.h"
#include "runtime.h"

#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/epoll.h>
#include <unistd.h>

extern int ep_fd; /* worker epoll fd (server.c) */

typedef struct OffloadJob {
    struct OffloadJob *next;
    void (*work)(void *);
    void (*done)(void *);
    void *arg;
} OffloadJob;

typedef struct OffloadDone {
    struct OffloadDone *next;
    void (*fn)(void *);
    void *arg;
} OffloadDone;

static struct {
    pthread_mutex_t lock;
    pthread_cond_t cond;
    int init;
    int wake_fd;
    int ep_attached;
    unsigned configured_threads;
    OffloadJob *jobs_head, *jobs_tail;
    OffloadDone *done_head, *done_tail;
    pthread_t threads[32];
    unsigned nthreads;
} g_off = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .cond = PTHREAD_COND_INITIALIZER,
    .wake_fd = -1,
    .configured_threads = 2
};

void mf_offload_configure(unsigned threads) {
    if (threads == 0) threads = 2;
    if (threads > 32) threads = 32;
    pthread_mutex_lock(&g_off.lock);
    /* The thread count is fixed once the pool has started. */
    if (!g_off.init) g_off.configured_threads = threads;
    pthread_mutex_unlock(&g_off.lock);
}

static void offload_wake(void) {
    uint64_t one = 1;
    if (g_off.wake_fd >= 0)
        (void)!write(g_off.wake_fd, &one, sizeof(one));
}

static void *offload_worker(void *arg) {
    (void)arg;
    for (;;) {
        OffloadJob *job;
        pthread_mutex_lock(&g_off.lock);
        while (!g_off.jobs_head)
            pthread_cond_wait(&g_off.cond, &g_off.lock);
        job = g_off.jobs_head;
        g_off.jobs_head = job->next;
        if (!g_off.jobs_head) g_off.jobs_tail = NULL;
        if (mf_ctl) {
            uint64_t cur = __atomic_load_n(&mf_ctl->offload_queue_depth,
                                           __ATOMIC_RELAXED);
            while (cur > 0 &&
                   !__atomic_compare_exchange_n(&mf_ctl->offload_queue_depth,
                                                &cur, cur - 1, 0,
                                                __ATOMIC_RELAXED,
                                                __ATOMIC_RELAXED)) {
            }
        }
        pthread_mutex_unlock(&g_off.lock);
        if (job->work) job->work(job->arg);
        if (job->done) {
            OffloadDone *dn = malloc(sizeof(*dn));
            if (dn) {
                dn->fn = job->done;
                dn->arg = job->arg;
                dn->next = NULL;
                pthread_mutex_lock(&g_off.lock);
                if (g_off.done_tail) g_off.done_tail->next = dn;
                else g_off.done_head = dn;
                g_off.done_tail = dn;
                pthread_mutex_unlock(&g_off.lock);
                offload_wake();
            }
        }
        free(job);
    }
    return NULL;
}

/* Caller holds g_off.lock. */
static void offload_attach_locked(void) {
    struct epoll_event ev;
    if (g_off.ep_attached || g_off.wake_fd < 0 || ep_fd < 0) return;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.ptr = (void *)(uintptr_t)7u; /* tag 7 in worker epoll */
    if (epoll_ctl(ep_fd, EPOLL_CTL_ADD, g_off.wake_fd, &ev) == 0)
        g_off.ep_attached = 1;
}

void mf_offload_attach_epoll(void) {
    pthread_mutex_lock(&g_off.lock);
    if (g_off.init) offload_attach_locked();
    pthread_mutex_unlock(&g_off.lock);
}

/* Caller holds g_off.lock. */
static int offload_ensure_locked(void) {
    unsigned i, want;
    if (g_off.init) return g_off.nthreads ? 0 : -1;
    g_off.wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (g_off.wake_fd < 0) return -1;
    offload_attach_locked();
    g_off.init = 1;
    want = g_off.configured_threads;
    if (want == 0) want = 2;
    if (want > 32) want = 32;
    for (i = 0; i < want; i++) {
        pthread_t th;
        if (pthread_create(&th, NULL, offload_worker, NULL) == 0) {
            pthread_detach(th);
            g_off.nthreads++;
        }
    }
    return g_off.nthreads ? 0 : -1;
}

int mf_offload_submit(void (*work)(void *), void (*done)(void *),
                      void *arg) {
    OffloadJob *job;
    if (!work) return -1;
    job = malloc(sizeof(*job));
    if (!job) return -1;
    job->next = NULL;
    job->work = work;
    job->done = done;
    job->arg = arg;
    pthread_mutex_lock(&g_off.lock);
    if (offload_ensure_locked()) {
        pthread_mutex_unlock(&g_off.lock);
        free(job);
        return -1;
    }
    if (g_off.jobs_tail) g_off.jobs_tail->next = job;
    else g_off.jobs_head = job;
    g_off.jobs_tail = job;
    if (mf_ctl) {
        __atomic_fetch_add(&mf_ctl->offload_jobs, 1u, __ATOMIC_RELAXED);
        __atomic_fetch_add(&mf_ctl->offload_queue_depth, 1u, __ATOMIC_RELAXED);
    }
    pthread_cond_signal(&g_off.cond);
    pthread_mutex_unlock(&g_off.lock);
    return 0;
}

int mf_offload_defer_done(void (*fn)(void *), void *arg) {
    OffloadDone *dn;
    if (!fn) return -1;
    dn = malloc(sizeof(*dn));
    if (!dn) return -1;
    dn->fn = fn;
    dn->arg = arg;
    dn->next = NULL;
    pthread_mutex_lock(&g_off.lock);
    if (offload_ensure_locked()) {
        pthread_mutex_unlock(&g_off.lock);
        free(dn);
        return -1;
    }
    if (g_off.done_tail) g_off.done_tail->next = dn;
    else g_off.done_head = dn;
    g_off.done_tail = dn;
    pthread_mutex_unlock(&g_off.lock);
    offload_wake();
    return 0;
}

/* Runs on the worker event-loop thread. */
void mf_offload_drain(void) {
    uint64_t v;
    if (!g_off.init || g_off.wake_fd < 0) return;
    while (read(g_off.wake_fd, &v, sizeof(v)) > 0) {}
    for (;;) {
        OffloadDone *dn;
        void (*fn)(void *);
        void *arg;
        pthread_mutex_lock(&g_off.lock);
        dn = g_off.done_head;
        if (dn) {
            g_off.done_head = dn->next;
            if (!g_off.done_head) g_off.done_tail = NULL;
        }
        pthread_mutex_unlock(&g_off.lock);
        if (!dn) break;
        fn = dn->fn;
        arg = dn->arg;
        free(dn);
        if (fn) fn(arg);
    }
}
