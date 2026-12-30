/* Example WebTransport handler module: echoes streams/datagrams and
 * reproduces the open-uni:/open-bidi: server-initiated stream demo hooks so
 * existing WebTransport tests can run with the demo logic moved out of core. */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <stdlib.h>
#include <string.h>

typedef struct { const mf_host_api *host; } Ctx;

static void on_stream(mf_module *m, uint64_t sid, uint64_t stid, int is_uni,
                      const unsigned char *data, size_t len, int fin) {
    Ctx *c = (Ctx *)m;
    const mf_host_api *h = c->host;
    if (data && len && !is_uni) {
        if (len >= 9 && !memcmp(data, "open-uni:", 9)) {
            uint64_t nid = h->wt_open_stream(m, sid, 1);
            if (nid) (void)h->wt_send_stream(m, sid, nid, data + 9, len - 9, 1);
            (void)h->wt_send_stream(m, sid, stid, NULL, 0, 1);
            return;
        }
        if (len >= 10 && !memcmp(data, "open-bidi:", 10)) {
            uint64_t nid = h->wt_open_stream(m, sid, 0);
            if (nid) (void)h->wt_send_stream(m, sid, nid, data + 10, len - 10, 0);
            (void)h->wt_send_stream(m, sid, stid, NULL, 0, 1);
            return;
        }
        if (h->wt_send_stream(m, sid, stid, data, len, 0) != 0) return;
    }
    if (fin) (void)h->wt_send_stream(m, sid, stid, NULL, 0, 1);
}

static void on_datagram(mf_module *m, uint64_t sid, const unsigned char *data,
                        size_t len) {
    Ctx *c = (Ctx *)m;
    (void)c->host->wt_send_datagram(m, sid, data, len);
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    Ctx *c = calloc(1, sizeof(*c));
    mf_wt_ops ops;
    if (!c) return MF_STATUS_ERR;
    c->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops); ops.version = 1; ops.name = "wt_echo";
    ops.on_stream = on_stream; ops.on_datagram = on_datagram;
    if (host->register_wt((mf_module *)c, &ops, err) != MF_STATUS_OK) {
        free(c); return MF_STATUS_ERR;
    }
    *out = (mf_module *)c;
    return MF_STATUS_OK;
}
static void mod_shutdown(mf_module *m) { free(m); }
static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.arremon.examples.wt_echo", .name = "wt_echo", .version = "1.0.0",
    .description = "Example WebTransport echo/datagram handler", .license = "MIT",
    .init = mod_init, .shutdown = mod_shutdown
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
