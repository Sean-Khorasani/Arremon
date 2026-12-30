/* Dynamic Brotli content-codec module (dlopen libbrotlienc, no link dep). */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int (*br_compress_fn)(int quality, int lgwin, int mode,
                              size_t input_size, const uint8_t *input_buffer,
                              size_t *encoded_size, uint8_t *encoded_buffer);
typedef size_t (*br_max_fn)(size_t input_size);
static br_compress_fn g_compress;
static br_max_fn g_max;
static int g_state;

static int load_br(void) {
    static const char *const names[] = { "libbrotlienc.so.1", "libbrotlienc.so", NULL };
    int i;
    if (g_state) return g_state > 0;
    for (i = 0; names[i]; i++) {
        void *h = dlopen(names[i], RTLD_LAZY | RTLD_LOCAL);
        if (!h) continue;
        g_compress = (br_compress_fn)dlsym(h, "BrotliEncoderCompress");
        g_max = (br_max_fn)dlsym(h, "BrotliEncoderMaxCompressedSize");
        if (g_compress && g_max) { g_state = 1; return 1; }
        dlclose(h); g_compress = NULL; g_max = NULL;
    }
    g_state = -1;
    return 0;
}

static int br_encode(const unsigned char *in, size_t len, int level,
                     unsigned char **out, size_t *out_len) {
    size_t cap, olen;
    unsigned char *buf;
    int q = level < 0 ? 0 : (level > 11 ? 11 : level);
    if (!in || !len || !out || !out_len) return -1;
    if (!load_br()) return -1;
    cap = g_max(len);
    if (cap < 64) cap = 64;
    buf = malloc(cap);
    if (!buf) return -1;
    olen = cap;
    if (!g_compress(q, 22, 0, len, in, &olen, buf)) { free(buf); return -1; }
    *out = buf; *out_len = olen;
    return 0;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    mf_codec_ops ops;
    (void)host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops); ops.version = 1; ops.name = "br"; ops.encode = br_encode;
    if (host->register_codec(NULL, &ops, err) != MF_STATUS_OK) return MF_STATUS_ERR;
    *out = (mf_module *)1;
    return MF_STATUS_OK;
}
static void mod_shutdown(mf_module *m) { (void)m; }
static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.arremon.codec_brotli", .name = "codec_brotli", .version = "1.0.0",
    .description = "Dynamic Brotli encoder codec", .license = "MIT",
    .init = mod_init, .shutdown = mod_shutdown
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
