/* Internal module-system interface (core only). Public module ABI lives in
 * include/arremon/. */
#ifndef MF_MODULE_SYS_H
#define MF_MODULE_SYS_H

#include "common.h"
#include "http.h"
#include "util.h"
#include <arremon/abi.h>

#include <stddef.h>
#include <stdint.h>

typedef struct MfModSet MfModSet;
typedef struct mf_request MfModRequest;

/* Per-request data handed to the module kernel by server.c. Strings are
 * NUL-terminated and valid for the duration of the request. raw_headers is
 * the HTTP/1-style request line + headers + CRLFCRLF block used for upstream
 * dispatch. */
typedef struct {
    const char *method;
    const char *target;
    const char *path;
    const char *query;
    const char *host;
    const char *client_ip;
    const char *local_addr;
    const char *protocol;
    const char *sni;
    const char *server_name;
    int is_tls;
    unsigned site_index;
    const char *raw_headers;
    size_t raw_headers_len;
    const char *body;
    size_t body_len;
    int keep_alive;
    int is_head;
    void *conn;
    /* Injects a synthetic response. headers is raw "Name: value\r\n" lines
     * (may be NULL/0). Implemented in server.c. Returns 0 on success. */
    void (*respond)(void *conn, int status, const char *headers,
                    size_t headers_len, const char *body, size_t body_len);
} MfModReqCtx;

/* Module lifecycle (core). */
int mf_modules_validate_only(const Config *cfg, char *err, size_t errlen);
int mf_modules_validate_fork(const Config *cfg, char *err, size_t errlen);
int mf_modules_startup(const Config *cfg, char *err, size_t errlen);
int mf_modules_prepare_reload(const Config *cfg, MfModSet **out,
                              char *err, size_t errlen);
void mf_modules_commit_reload(MfModSet *newset);
void mf_modules_discard_reload(MfModSet *set);
void mf_modules_shutdown(void);
/* Event-loop hook: destroys retired module generations once all request and
 * async provider references drain. */
void mf_modules_reap_retired(void);
/* Hold a module-set reference across async offloaded handshake steps (the
 * worker invokes TLS_HELLO/crypto-provider callbacks on the active set). */
void *mf_modules_acquire_active(void);
void mf_modules_release_set(void *set);

/* Site capability queries (O(1)). */
#define MF_MODCAP_REQUEST  (1u << 0)
#define MF_MODCAP_RESPONSE (1u << 1)
#define MF_MODCAP_LOG      (1u << 2)
#define MF_MODCAP_STREAM   (1u << 3)
#define MF_MODCAP_REQUEST_BODY (1u << 4)
/* Active filter declares MF_FILTER_FLAG_BODY or otherwise needs the complete
 * request body before dispatch; H2/H3 early streaming upload must fall back
 * to buffered dispatch for such sites. */
#define MF_MODCAP_REQUEST_BODY_FULL (1u << 5)
unsigned mf_modules_site_caps(unsigned site_index);
int mf_modules_any(void);

/* Request hooks. On return 1 the module answered the request via
 * ctx->respond (handle may be non-NULL and must still be ended). On return
 * -1 a hook failed. Returns 0 to continue normally. */
/* Returns 0 continue, 1 denied, 2 paused (MF_FLOW_PAUSE), -1 error. */
int mf_modules_request_hook(const MfModReqCtx *ctx, MfModRequest **out);
/* Rebind a paused request's opaque server context (used when an HTTP/3
 * dispatch context is moved from stack to heap before async resume). */
void mf_modules_request_set_conn(MfModRequest *req, void *conn);
/* Drain asynchronous completion callbacks on the worker event-loop thread
 * (called from server.c when the module wake eventfd is readable). */
void mf_modules_async_drain(void);
/* Implemented in server.c: resume the paused request dispatch after async
 * module hooks complete. result: 0 = continue, 1 = denied (response queued),
 * -1 = error (server sends 500). */
void mf_server_module_resume_request(void *conn, int result);
/* Upstream-phase filters (after routing, before backend creation).
 * Returns 0 continue, 1 denied (response queued), -1 error. */
int mf_modules_upstream_hook(MfModRequest *req);
/* STREAM phase hooks: transform HTTP streaming response body bytes in place
 * (length preserved) or WebSocket frame payload buffer. Return 0 continue,
 * -1 error/deny. */
int mf_modules_stream_body(MfModRequest *req, unsigned char *data, size_t len);
int mf_modules_stream_ws(MfModRequest *req, int direction, int opcode, int fin,
                         Buffer *payload);
/* Allocate a request context for STREAM-only consumers that have request
 * metadata but do not run the normal REQUEST/AUTHN/AUTHZ pipeline (e.g.
 * HTTP/2 extended-CONNECT WebSocket tunnels). Free with request_end. */
int mf_modules_stream_ws_open(const MfModReqCtx *ctx, MfModRequest **out);
/* Non-buffered request-body chunk phase (HTTP/2 + HTTP/3 DATA frames). */
int mf_modules_request_body_open(const MfModReqCtx *ctx, MfModRequest **out);
/* Returns 0 continue, 1 denied (answer 403), -1 error/abort. */
int mf_modules_request_body_chunk(MfModRequest *req, unsigned char *data,
                                  size_t len, int fin);
/* TLS_HELLO phase: run site/ALPN selection filters. current_site and
 * site_mask restrict allowed site indices; returns 0 on success, -1 fatal. */
int mf_modules_tls_hello(const char *sni, const char *alpn_offered,
                         int current_site, uint64_t site_mask,
                         int *site_out, char *alpn_out, size_t alpn_cap);
/* Modified upstream header block, or NULL if unmodified. */
const char *mf_modules_request_headers(MfModRequest *req, size_t *len);
const char *mf_modules_request_path(MfModRequest *req);
const char *mf_modules_request_target(MfModRequest *req);
/* Apply response filters to a raw HTTP/1 response (status line, headers,
 * body). Returns 1 if modified, 0 unchanged, -1 error. */
int mf_modules_response_hook(MfModRequest *req, Buffer *raw);
void mf_modules_log_hook(MfModRequest *req, int status, size_t bytes,
                         uint64_t latency_us);
void mf_modules_request_end(MfModRequest *req);

/* Load-balancer policy selection: returns 1 with *selected_index set when a
 * module policy chose a candidate, 0 for builtin round-robin/missing policy
 * (or no selection), -1 when the policy failed/invalid index. */
int mf_modules_lb_policy_available(const char *name);
int mf_modules_lb_select(const char *name, const mf_lb_request *req,
                         const mf_lb_candidate *cands, uint32_t count,
                         uint32_t *selected_index);
typedef struct MfUpstreamProto MfUpstreamProto;

int mf_modules_upstream_acquire(const char *name, MfUpstreamProto **out);
void mf_modules_upstream_release(MfUpstreamProto *proto);
int mf_modules_upstream_build(MfUpstreamProto *proto,
                              const mf_upstream_request *req,
                              unsigned char **out, size_t *out_len);
int mf_modules_upstream_response_open(MfUpstreamProto *proto,
                                      const mf_upstream_request *req,
                                      void **state);
int mf_modules_upstream_response_feed(MfUpstreamProto *proto, void *state,
                                      const unsigned char *in, size_t in_len,
                                      unsigned char **out, size_t *out_len,
                                      int *done);
int mf_modules_upstream_response_eof(MfUpstreamProto *proto, void *state,
                                     unsigned char **out, size_t *out_len,
                                     int *done);
void mf_modules_upstream_response_close(MfUpstreamProto *proto, void *state);

int mf_modules_cache_store_available(const char *name);
int mf_modules_cache_store_get(const char *name, uint32_t site_index,
                               const char *key, size_t key_len,
                               unsigned char **data, size_t *len);
int mf_modules_cache_store_put(const char *name, uint32_t site_index,
                               const char *key, size_t key_len,
                               const unsigned char *data, size_t len,
                               uint32_t ttl_sec);
int mf_modules_cache_store_del(const char *name, uint32_t site_index,
                               const char *key, size_t key_len);
void mf_modules_cache_store_purge(const char *name, uint32_t site_index);
void mf_modules_cache_store_release(const char *name, unsigned char *data);
int mf_modules_cache_policy_available(const char *name);
int mf_modules_cache_policy_decide(const char *name,
                                   const mf_cache_policy_request *req,
                                   const mf_cache_policy_response *resp,
                                   mf_cache_decision *out);

/* Codecs. */
int mf_modules_codec_available(const char *name);
int mf_modules_codec_encode(const char *name, const unsigned char *in,
                            size_t len, int level, unsigned char **out,
                            size_t *out_len);

/* External crypto providers. */
int mf_modules_crypto_sign(const char *provider, const char *key_uri,
                           const char *alg, const unsigned char *data,
                           size_t data_len, unsigned char *sig,
                           size_t *sig_len, size_t sig_cap,
                           char *err, size_t errlen);
int mf_modules_crypto_verify(const char *provider, const char *key_uri,
                             const char *alg, const unsigned char *data,
                             size_t data_len, const unsigned char *sig,
                             size_t sig_len, char *err, size_t errlen);
int mf_modules_crypto_public_key(const char *provider, const char *key_uri,
                                 unsigned char *der, size_t *der_len,
                                 size_t der_cap, char *err, size_t errlen);
int mf_modules_crypto_generate_key(const char *provider, const char *key_uri,
                                   const char *alg, char *err, size_t errlen);

/* Admin output: human-readable list of loaded modules. */
int mf_modules_admin_list(Buffer *out);
int mf_modules_admin_list_json(Buffer *out);
int mf_modules_admin_info(Buffer *out, const char *name);
int mf_modules_admin_validate(const Config *cfg, const char *path,
                              Buffer *out, char *err, size_t errlen);
int mf_modules_admin_state(const char *name); /* 0 unknown, 1 extra, 2 configured */
int mf_modules_admin_prepare_path(const Config *cfg, const char *path,
                                  char *out_path, size_t path_cap,
                                  char *name, size_t name_cap,
                                  char *sha, size_t sha_cap,
                                  char *err, size_t errlen);

/* WebTransport handler adapter (implemented in server.c, bound once). */
typedef struct {
    uint64_t (*open_stream)(uint64_t session_id, int is_uni);
    int (*send_stream)(uint64_t session_id, uint64_t stream_id,
                       const void *data, size_t len, int fin);
    int (*send_datagram)(uint64_t session_id, const void *data, size_t len);
} MfWtAdapter;
void mf_modules_set_wt_adapter(const MfWtAdapter *a);
int mf_modules_wt_active(void);
void mf_modules_wt_on_stream(uint64_t session_id, uint64_t stream_id,
                             int is_uni, const unsigned char *data, size_t len,
                             int fin);
void mf_modules_wt_on_datagram(uint64_t session_id, const unsigned char *data,
                               size_t len);

#endif /* MF_MODULE_SYS_H */
