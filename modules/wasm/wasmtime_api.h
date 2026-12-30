/* C ABI between the optional `wasm` native module and its optionally built
 * wasmtime/WASI 0.3 component + Proxy-Wasm helper library
 * (libarremon_wasmtime.so). This header is private to modules/wasm and the
 * Rust helper crate under modules/wasm/wasmtime; it is not part of the public
 * module ABI in include/arremon/. */
#ifndef ARREMON_WASM_WASMTIME_API_H
#define ARREMON_WASM_WASMTIME_API_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MW_ABI_VERSION 1u

enum mw_backend {
    MW_BACKEND_COMPONENT = 1,
    MW_BACKEND_PROXY_WASM = 2
};

enum mw_flow {
    MW_FLOW_CONTINUE = 0,
    MW_FLOW_MODIFIED = 1,
    MW_FLOW_DENY = 2,
    MW_FLOW_ERROR = 3
};

/* Capability bits. The low eight bits match the module's existing `allow`
 * capability names; metrics/async extend the list for WASM components. */
enum mw_caps {
    MW_CAP_LOG        = 1u << 0,
    MW_CAP_REQ_HDR    = 1u << 1,
    MW_CAP_REQ_BODY   = 1u << 2,
    MW_CAP_RESP_HDR   = 1u << 3,
    MW_CAP_RESP_BODY  = 1u << 4,
    MW_CAP_KV         = 1u << 5,
    MW_CAP_TIME       = 1u << 6,
    MW_CAP_RESPOND    = 1u << 7,
    MW_CAP_METRICS    = 1u << 8,
    MW_CAP_ASYNC      = 1u << 9
};

#define MW_HOOK_REQ_HEADERS   (1u << 0)
#define MW_HOOK_REQ_BODY      (1u << 1)
#define MW_HOOK_RESP_HEADERS  (1u << 2)
#define MW_HOOK_RESP_BODY     (1u << 3)
#define MW_HOOK_RESP_END      (1u << 4)

/* Host callbacks. A `live` context forwards to the public mf_host_api for a
 * request/response on the event-loop thread. A snapshot context backs an
 * offloaded async request hook on a worker thread and records mutations to be
 * replayed on the event-loop thread before req_resume(). */
typedef struct MwHost {
    uint32_t size;
    uint32_t version;
    void *user;

    void (*log)(void *user, uint32_t level, const char *msg);

    /* Returns header count or -1 on error. */
    int (*req_header_count)(void *user);
    int (*req_header_at)(void *user, unsigned idx, const char **name,
                         size_t *name_len, const char **value,
                         size_t *value_len);
    /* Returns 1 found (copies up to cap into out and sets len), 0 missing,
     * -1 error/too large. */
    int (*req_header_get)(void *user, const char *name, char *out,
                          size_t cap, size_t *len);
    int (*req_header_set)(void *user, const char *name, const char *value);
    int (*req_header_add)(void *user, const char *name, const char *value);
    int (*req_header_remove)(void *user, const char *name);
    int (*req_set_path)(void *user, const char *path);
    /* key: method/target/path/query/host/client_ip/local_addr/protocol/sni */
    const char *(*req_meta)(void *user, const char *key);
    int (*req_is_tls)(void *user);
    int (*req_body)(void *user, const unsigned char **data, size_t *len);
    int (*req_respond)(void *user, int status, const char *ctype,
                       const unsigned char *body, size_t len);
    int (*req_response_header)(void *user, const char *name,
                               const char *value);

    int (*resp_status)(void *user);
    void (*resp_set_status)(void *user, int status);
    int (*resp_header_get)(void *user, const char *name, char *out,
                           size_t cap, size_t *len);
    int (*resp_header_set)(void *user, const char *name, const char *value);
    int (*resp_header_add)(void *user, const char *name, const char *value);
    int (*resp_header_remove)(void *user, const char *name);
    int (*resp_body)(void *user, const unsigned char **data, size_t *len);
    int (*resp_body_set)(void *user, const unsigned char *data, size_t len);

    uint64_t (*mono_ms)(void *user);

    /* Shared KV: return 0 on success, -1 on error/missing. */
    int (*kv_get)(void *user, const char *ns, const char *key,
                  unsigned char *out, size_t cap, size_t *len);
    int (*kv_set)(void *user, const char *ns, const char *key,
                  const unsigned char *data, size_t len, uint32_t ttl_ms);
    int (*kv_delete)(void *user, const char *ns, const char *key);
    int (*kv_incr)(void *user, const char *ns, const char *key,
                   int64_t delta, int64_t *value);

    int (*metric_add)(void *user, const char *name, double value);
    int (*metric_set)(void *user, const char *name, double value);
    int (*metric_observe)(void *user, const char *name, double value);

    /* Proxy-Wasm streaming body buffer hooks (current chunk). */
    int (*chunk_get)(void *user, const unsigned char **data, size_t *len);
    int (*chunk_set)(void *user, const unsigned char *data, size_t len);
} MwHost;

typedef struct MwRuntime MwRuntime;
typedef struct MwModule MwModule;
typedef struct MwInstance MwInstance;

uint32_t mw_abi_version(void);

/* Runtime owns the wasmtime Engine, empty WASI 0.3 context factory and
 * async executor. Thread-safe. */
MwRuntime *mw_runtime_new(char *err, size_t errlen);
void mw_runtime_free(MwRuntime *rt);

/* Load/compile a component (backend MW_BACKEND_COMPONENT) or Proxy-Wasm core
 * module (MW_BACKEND_PROXY_WASM). For components, a `.wasm` input is compiled
 * and cached as <sha256>.cwasm in cache_dir when cache_dir is non-empty; a
 * `.cwasm` input is deserialized after wasmtime's engine/version validation. */
MwModule *mw_module_load(MwRuntime *rt, const char *path,
                         const uint8_t *bytes, size_t len,
                         uint32_t backend, uint32_t max_pages,
                         uint32_t timeout_ms, const char *cache_dir,
                         char *err, size_t errlen);
void mw_module_free(MwModule *mod);
uint32_t mw_module_hooks(const MwModule *mod);

MwInstance *mw_instance_new(MwModule *mod, uint32_t caps,
                            uint32_t max_instances, uint32_t fuel,
                            char *err, size_t errlen);
void mw_instance_free(MwInstance *inst);

/* Each call returns 0 on success (with *flow set), 1 when the guest does not
 * implement the hook, or -1 on trap/timeout/error (err filled). For chunk
 * hooks, *out_len is the number of replacement bytes copied to out (0 means
 * unchanged) and must not exceed the original chunk length when non-zero. */
int mw_call_request_headers(MwInstance *inst, MwHost *host, int *flow,
                            char *err, size_t errlen);
int mw_call_request_body(MwInstance *inst, MwHost *host,
                         const uint8_t *data, size_t len, int end,
                         int *flow, uint8_t *out, size_t out_cap,
                         size_t *out_len, char *err, size_t errlen);
int mw_call_response_headers(MwInstance *inst, MwHost *host, int *flow,
                             char *err, size_t errlen);
int mw_call_response_body(MwInstance *inst, MwHost *host,
                          const uint8_t *data, size_t len, int end,
                          int *flow, uint8_t *out, size_t out_cap,
                          size_t *out_len, char *err, size_t errlen);
int mw_call_response_end(MwInstance *inst, MwHost *host, int status,
                         uint64_t bytes, uint64_t latency_us, int *flow,
                         char *err, size_t errlen);

#ifdef __cplusplus
}
#endif
#endif /* ARREMON_WASM_WASMTIME_API_H */
