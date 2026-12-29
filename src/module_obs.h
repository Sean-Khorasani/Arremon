#ifndef MF_MODULE_OBS_H
#define MF_MODULE_OBS_H

#include "util.h"
#include "runtime.h"

#include <stddef.h>
#include <stdint.h>

/* Shared module memory arena (mapped after MfCtl in the SHM control block). */
void mf_shm_arena_init(void *base, size_t size);
void mf_shm_arena_reset(void);
void *mf_shm_alloc(size_t size);
int mf_shm_free(void *ptr);
long mf_shm_offset(const void *ptr);
void *mf_shm_ptr(long offset);
size_t mf_shm_size(void);
size_t mf_shm_used(void);
int mf_shm_lock(volatile uint32_t *lock);
void mf_shm_unlock(volatile uint32_t *lock);

/* Shared module metrics registry (stored in MfCtl). */
int mf_metric_register(const char *name, int type, const char *labels,
                       const char *help);
int mf_metric_add(int id, double delta);
int mf_metric_set(int id, double value);
int mf_metric_observe(int id, double value);
int mf_metric_get(int id, double *value);
void mf_metrics_render(Buffer *out);

#endif /* MF_MODULE_OBS_H */
