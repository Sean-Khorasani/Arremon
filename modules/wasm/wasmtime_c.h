/* C-side wrapper for the optional libarremon_wasmtime.so helper. Handles
 * dlopen symbol resolution, live host callback tables, and request snapshots
 * for offloaded async component hooks. */
#ifndef ARREMON_MOD_WASM_BACKEND_H
#define ARREMON_MOD_WASM_BACKEND_H

#include <arremon/module.h>
#include "wasmtime_api.h"

typedef struct {
    void *dl;
    uint32_t (*abi_version)(void);
    MwRuntime *(*runtime_new)(char *err, size_t errlen);
    void (*runtime_free)(MwRuntime *rt);
    MwModule *(*module_load)(MwRuntime *rt, const char *path,
                             const uint8_t *bytes, size_t len, uint32_t backend,
                             uint32_t max_pages, uint32_t timeout_ms,
                             const char *cache_dir, char *err, size_t errlen);
    void (*module_free)(MwModule *mod);
    uint32_t (*module_hooks)(const MwModule *mod);
    MwInstance *(*instance_new)(MwModule *mod, uint32_t caps,
                                uint32_t max_instances, uint32_t fuel,
                                char *err, size_t errlen);
    void (*instance_free)(MwInstance *inst);
    int (*call_request_headers)(MwInstance *inst, MwHost *host, int *flow,
                                char *err, size_t errlen);
    int (*call_request_body)(MwInstance *inst, MwHost *host,
                             const uint8_t *data, size_t len, int end,
                             int *flow, uint8_t *out, size_t out_cap,
                             size_t *out_len, char *err, size_t errlen);
    int (*call_response_headers)(MwInstance *inst, MwHost *host, int *flow,
                                 char *err, size_t errlen);
    int (*call_response_body)(MwInstance *inst, MwHost *host,
                              const uint8_t *data, size_t len, int end,
                              int *flow, uint8_t *out, size_t out_cap,
                              size_t *out_len, char *err, size_t errlen);
    int (*call_response_end)(MwInstance *inst, MwHost *host, int status,
                             uint64_t bytes, uint64_t latency_us, int *flow,
                             char *err, size_t errlen);
} WasmtimeApi;

/* Loads libarremon_wasmtime.so (ARREMON_WASMTIME_LIB, alongside this module, or
 * on the dynamic linker path). Returns NULL with err filled if unavailable. */
WasmtimeApi *wasmtime_api_open(char *err, size_t errlen);
void wasmtime_api_close(WasmtimeApi *api);

/* Live host callbacks bound to the event-loop thread. `chunk` may be NULL
 * except for streaming body hooks (Proxy-Wasm buffer imports). */
typedef struct {
    const mf_host_api *host;
    mf_module *mod;
    mf_request *req;
    mf_response *resp;
    mf_stream_chunk *chunk;
} WasmLive;

void wasm_live_host(WasmLive *live, MwHost *out);

/* Request snapshot for offloaded async component invocation. */
typedef struct WasmSnapshot WasmSnapshot;

WasmSnapshot *wasm_snapshot_new(const mf_host_api *host, mf_module *mod,
                                mf_request *req);
void wasm_snapshot_free(WasmSnapshot *snap);
void wasm_snapshot_host(WasmSnapshot *snap, MwHost *out);
/* Replays guest mutations onto the live request on the event-loop thread. */
int wasm_snapshot_replay(WasmSnapshot *snap, mf_request *req);
int wasm_snapshot_responded(const WasmSnapshot *snap);

#endif /* ARREMON_MOD_WASM_BACKEND_H */
