/* Optional dynamic Brotli / Zstd compression via dlopen.
 *
 * Neither codec is linked into Minnow: the encoders are resolved at runtime
 * from the system libraries (libbrotlienc.so.1 / libzstd.so.1). When a
 * library is missing the call fails cleanly and the caller falls back to
 * precompressed sidecars or gzip/identity, keeping the default footprint
 * unchanged. */
#define _GNU_SOURCE
#include "dyncomp.h"
#include "util.h"

#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ---- Brotli (libbrotlienc) ---- */
typedef int (*br_compress_fn)(int quality, int lgwin, int mode,
                              size_t input_size, const uint8_t *input_buffer,
                              size_t *encoded_size, uint8_t *encoded_buffer);
typedef size_t (*br_max_fn)(size_t input_size);

static int g_br_state; /* 0 untried, 1 available, -1 missing */
static br_compress_fn g_br_compress;
static br_max_fn g_br_max;

static int load_brotli(void) {
    static const char *const names[] = {
        "libbrotlienc.so.1", "libbrotlienc.so", NULL
    };
    int i;
    if (g_br_state) return g_br_state > 0;
    for (i = 0; names[i]; i++) {
        void *h = dlopen(names[i], RTLD_LAZY | RTLD_LOCAL);
        if (!h) continue;
        g_br_compress = (br_compress_fn)dlsym(h, "BrotliEncoderCompress");
        g_br_max = (br_max_fn)dlsym(h, "BrotliEncoderMaxCompressedSize");
        if (g_br_compress && g_br_max) {
            g_br_state = 1;
            return 1;
        }
        dlclose(h);
        g_br_compress = NULL;
        g_br_max = NULL;
    }
    g_br_state = -1;
    return 0;
}

int mf_dyncomp_have_brotli(void) {
    return load_brotli();
}

int mf_dyncomp_brotli(const unsigned char *in, size_t len, int quality,
                      Buffer *out) {
    size_t cap, outlen;
    unsigned char *buf;
    int q = quality < 0 ? 0 : (quality > 11 ? 11 : quality);
    if (!in || !len || !out) return -1;
    if (!load_brotli()) return -1;
    cap = g_br_max(len);
    if (cap < 64) cap = 64;
    buf = malloc(cap);
    if (!buf) return -1;
    outlen = cap;
    /* lgwin 22 matches the standard Brotli window; mode 0 = generic. */
    if (!g_br_compress(q, 22, 0, len, in, &outlen, buf)) {
        free(buf);
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (buffer_append(out, (const char *)buf, outlen)) {
        free(buf);
        buffer_free(out);
        return -1;
    }
    free(buf);
    return 0;
}

/* ---- Zstd (libzstd) ---- */
typedef size_t (*zstd_bound_fn)(size_t src_size);
typedef size_t (*zstd_compress_fn)(void *dst, size_t dst_capacity,
                                   const void *src, size_t src_size,
                                   int compression_level);
typedef unsigned (*zstd_iserror_fn)(size_t code);

static int g_zs_state;
static zstd_bound_fn g_zs_bound;
static zstd_compress_fn g_zs_compress;
static zstd_iserror_fn g_zs_iserror;

static int load_zstd(void) {
    static const char *const names[] = {
        "libzstd.so.1", "libzstd.so", NULL
    };
    int i;
    if (g_zs_state) return g_zs_state > 0;
    for (i = 0; names[i]; i++) {
        void *h = dlopen(names[i], RTLD_LAZY | RTLD_LOCAL);
        if (!h) continue;
        g_zs_bound = (zstd_bound_fn)dlsym(h, "ZSTD_compressBound");
        g_zs_compress = (zstd_compress_fn)dlsym(h, "ZSTD_compress");
        g_zs_iserror = (zstd_iserror_fn)dlsym(h, "ZSTD_isError");
        if (g_zs_bound && g_zs_compress && g_zs_iserror) {
            g_zs_state = 1;
            return 1;
        }
        dlclose(h);
        g_zs_bound = NULL;
        g_zs_compress = NULL;
        g_zs_iserror = NULL;
    }
    g_zs_state = -1;
    return 0;
}

int mf_dyncomp_have_zstd(void) {
    return load_zstd();
}

int mf_dyncomp_zstd(const unsigned char *in, size_t len, int level,
                    Buffer *out) {
    size_t cap, r;
    unsigned char *buf;
    int lv = level < 1 ? 1 : (level > 19 ? 19 : level);
    if (!in || !len || !out) return -1;
    if (!load_zstd()) return -1;
    cap = g_zs_bound(len);
    if (cap < 64) cap = 64;
    buf = malloc(cap);
    if (!buf) return -1;
    r = g_zs_compress(buf, cap, in, len, lv);
    if (g_zs_iserror(r) || r == 0) {
        free(buf);
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (buffer_append(out, (const char *)buf, r)) {
        free(buf);
        buffer_free(out);
        return -1;
    }
    free(buf);
    return 0;
}
