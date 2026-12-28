#ifndef MF_DYNCOMP_H
#define MF_DYNCOMP_H

#include "util.h"
#include <stddef.h>

/* Optional dynamic Brotli/Zstd compression. The libraries are loaded lazily
 * with dlopen() (no link-time dependency and no size cost when absent), so
 * callers must handle -1 as "dynamic codec unavailable" and fall back to
 * sidecars / gzip / identity. */
int mf_dyncomp_have_brotli(void);
int mf_dyncomp_have_zstd(void);
/* Compress in[] into a newly allocated Buffer (malloc-backed; buffer_free()).
 * Returns 0 on success, -1 when the codec is unavailable or fails. */
int mf_dyncomp_brotli(const unsigned char *in, size_t len, int quality,
                      Buffer *out);
int mf_dyncomp_zstd(const unsigned char *in, size_t len, int level,
                    Buffer *out);

#endif
