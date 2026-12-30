/* Dynamic Zstandard content-codec module (dlopen libzstd, no link dep). */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef size_t (*z_bound_fn)(size_t);
typedef size_t (*z_compress_fn)(void *, size_t, const void *, size_t, int);
typedef unsigned (*z_iserr_fn)(size_t);
static z_bound_fn g_bound;
static z_compress_fn g_compress;
static z_iserr_fn g_iserr;
static int g_state;

static int load_zs(void) {
    static const char *const names[] = { "libzstd.so.1", "libzstd.so", NULL };
    int i;
    if (g_state) return g_state > 0;
    for (i = 0; names[i]; i++) {
        void *h = dlopen(names[i], RTLD_LAZY | RTLD_LOCAL);
        if (!h) continue;
        g_bound = (z_bound_fn)dlsym(h, "ZSTD_compressBound");
        g_compress = (z_compress_fn)dlsym(h, "ZSTD_compress");
        g_iserr = (z_iserr_fn)dlsym(h, "ZSTD_isError");
        if (g_bound && g_compress && g_iserr) { g_state = 1; return 1; }
        dlclose(h); g_bound = NULL; g_compress = NULL; g_iserr = NULL;
    }
    g_state = -1;
    return 0;
}

static int zs_encode(const unsigned char *in, size_t len, int level,
                     unsigned char **out, size_t *out_len) {
    size_t cap, r;
    unsigned char *buf;
    int lv = level < 1 ? 1 : (level > 19 ? 19 : level);
    if (!in || !len || !out || !out_len) return -1;
    if (!load_zs()) return -1;
    cap = g_bound(len);
    if (cap < 64) cap = 64;
    buf = malloc(cap);
    if (!buf) return -1;
    r = g_compress(buf, cap, in, len, lv);
    if (g_iserr(r) || r == 0) { free(buf); return -1; }
    *out = buf; *out_len = r;
    return 0;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    mf_codec_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops); ops.version = 1; ops.name = "zstd"; ops.encode = zs_encode;
    if (host->register_codec(NULL, &ops, err) != MF_STATUS_OK) return MF_STATUS_ERR;
    *out = (mf_module *)1;
    return MF_STATUS_OK;
}
static void mod_shutdown(mf_module *m) { (void)m; }
static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.arremon.codec_zstd", .name = "codec_zstd", .version = "1.0.0",
    .description = "Dynamic Zstandard encoder codec", .license = "MIT",
    .init = mod_init, .shutdown = mod_shutdown
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
