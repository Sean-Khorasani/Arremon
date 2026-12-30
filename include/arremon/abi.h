/* Arremon stable module ABI v1 — common types.
 *
 * Modules include only this directory (include/arremon). No Arremon internal
 * headers, libc FILE/stat, or TLS-library types cross the boundary.
 * Major versions are never broken; minor versions only append fields,
 * function pointers and enum values.
 */
#ifndef ARREMON_ABI_H
#define ARREMON_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MF_ABI_MAJOR 1u
#define MF_ABI_MINOR 14u

#if defined(__GNUC__) || defined(__clang__)
#define MF_EXPORT __attribute__((visibility("default")))
#else
#define MF_EXPORT
#endif

typedef struct mf_str { const char *ptr; size_t len; } mf_str;

typedef enum {
    MF_STATUS_OK = 0,
    MF_STATUS_ERR = -1,
    MF_STATUS_AGAIN = 1
} mf_status;

/* Filter/hook flow control. */
typedef enum {
    MF_FLOW_CONTINUE = 0,   /* continue to next filter / core handler */
    MF_FLOW_MODIFIED = 1,   /* continue; module changed data/state */
    MF_FLOW_DENY = 2,       /* stop; request was answered (req_respond) or response replaced */
    MF_FLOW_ERROR = 3,      /* stop with error (host returns 500) */
    MF_FLOW_PAUSE = 4       /* async request hook: host pauses until req_resume() */
} mf_flow;

typedef struct {
    int32_t code;
    char message[256];
} mf_error;

typedef enum {
    MF_LOGLEVEL_ERROR = 0,
    MF_LOGLEVEL_WARN = 1,
    MF_LOGLEVEL_INFO = 2,
    MF_LOGLEVEL_DEBUG = 3
} mf_module_log_level;

/* Opaque handles. */
typedef struct mf_host_api mf_host_api;
typedef struct mf_module mf_module;
typedef struct mf_site_cfg mf_site_cfg;
typedef struct mf_request mf_request;
typedef struct mf_response mf_response;

/* Site metadata passed to module config compile. */
typedef struct {
    uint32_t index;
    const char *name;      /* first server_name or "default" */
    const char *root;
    uint32_t listen_count;
} mf_site_info;

/* Module descriptor returned by mf_module_entry_v1(). */
typedef struct mf_module_desc {
    uint32_t size;
    uint32_t abi_major;
    uint32_t abi_minor;
    const char *id;          /* reverse-DNS, e.g. "org.arremon.waf" */
    const char *name;        /* short unique name, e.g. "waf" */
    const char *version;     /* semver */
    const char *description;
    const char *license;
    uint32_t flags;
    /* Called once per worker process after fork. Modules must not write
     * outside their own memory, must not call exit(), and must create any
     * threads here (after fork). host is valid until shutdown(). */
    mf_status (*init)(const mf_host_api *host, mf_module **out, mf_error *err);
    /* Called once per worker after all requests using the module drained. */
    void (*shutdown)(mf_module *m);
    /* Configuration block callback (optional). Called once per module block
     * during config compile; scope_index == UINT32_MAX means global scope.
     * text is the raw text inside "module <name> { ... }" including newlines. */
    mf_status (*configure)(mf_module *m, uint32_t scope_index,
                           const char *text, size_t len, mf_error *err);
} mf_module_desc;

/* Filter interface. A module may register one or more filters. */
#define MF_FILTER_PHASE_REQUEST    (1u << 0)
#define MF_FILTER_PHASE_RESPONSE   (1u << 1)
#define MF_FILTER_PHASE_LOG        (1u << 2)
#define MF_FILTER_PHASE_AUTHN      (1u << 3)
#define MF_FILTER_PHASE_AUTHZ      (1u << 4)
#define MF_FILTER_PHASE_UPSTREAM   (1u << 5)
#define MF_FILTER_PHASE_STREAM     (1u << 6)
#define MF_FILTER_PHASE_TLS_HELLO  (1u << 7)
#define MF_FILTER_PHASE_REQUEST_BODY (1u << 8)
#define MF_FILTER_FLAG_BODY        (1u << 3) /* require buffered request body */
#define MF_FILTER_FLAG_RESP_MODIFY (1u << 4) /* may modify buffered response */
#define MF_FILTER_FLAG_RESP_ANY    (1u << 5) /* apply to non-bufferable/stream responses too */

/* Streaming/WebSocket frame filter chunk (v1.3 addition). For HTTP streaming
 * bodies (SSE, gRPC, large streamed responses) flags has no FRAME bit and the
 * callback must keep chunk.len unchanged while rewriting data in place.
 * For WebSocket frames flags has MF_STREAM_FLAG_FRAME; opcode/fin carry the
 * RFC 6455 header; chunk.cap gives writable headroom and chunk.len may be
 * updated (up to cap) or chunk.data replaced for a re-encoded payload. */
#define MF_STREAM_DIR_REQUEST   0
#define MF_STREAM_DIR_RESPONSE  1
#define MF_STREAM_FLAG_FRAME    (1u << 0)
#define MF_STREAM_FLAG_FIN      (1u << 1)

typedef struct mf_stream_chunk {
    uint32_t size;
    uint32_t version;
    int direction;          /* MF_STREAM_DIR_* */
    int opcode;             /* RFC 6455 opcode for frames, 0 for HTTP body */
    int fin;                /* RFC 6455 FIN for frames */
    uint32_t flags;
    unsigned char *data;
    size_t len;
    size_t cap;
} mf_stream_chunk;

/* TLS ClientHello selection hook (v1.4 addition). Called during the TLS
 * handshake after SNI/ALPN parsing and before certificate/ALPN selection.
 * sni is lowercased (may be ""); alpn_offered is a comma-separated list of
 * protocol names offered by the client. site_index starts at the default/SNI
 * selected site and may be changed to another loaded site on the listener;
 * selected_alpn (if non-empty) must be one of alpn_offered. ALPN override is
 * honored by the OpenSSL backend; the mbedTLS backend uses site selection. */
typedef struct mf_tls_hello {
    uint32_t size;
    uint32_t version;
    const char *sni;
    const char *alpn_offered;
    int site_index;
    char selected_alpn[64];
} mf_tls_hello;

typedef struct mf_filter_ops {
    uint32_t size;
    uint32_t version;
    const char *name;       /* unique within module */
    uint32_t phases;        /* MF_FILTER_PHASE_* */
    int32_t priority;       /* lower runs first */
    uint32_t flags;
    /* Compile per-site module config. Either block may be NULL/empty.
     * Return MF_STATUS_OK and *out = NULL to stay inactive for this site. */
    mf_status (*compile)(mf_module *m, const mf_site_info *site,
                         const char *global_cfg, size_t global_len,
                         const char *site_cfg, size_t site_len,
                         mf_site_cfg **out, mf_error *err);
    void (*free_site_cfg)(mf_module *m, mf_site_cfg *cfg);
    mf_flow (*on_request)(mf_module *m, mf_site_cfg *cfg, mf_request *req);
    mf_flow (*on_response)(mf_module *m, mf_site_cfg *cfg, mf_request *req,
                           mf_response *resp);
    void (*on_log)(mf_module *m, mf_site_cfg *cfg, mf_request *req,
                   int status, size_t bytes, uint64_t latency_us);
    /* Phase callbacks (v1.2 additions; append-only). AUTHN/AUTHZ run after the
     * request phase in filter priority order; UPSTREAM runs after routing is
     * selected and before a proxy/FastCGI/WebSocket backend request is built.
     * AUTHN/AUTHZ support MF_FLOW_PAUSE; UPSTREAM is synchronous. */
    mf_flow (*on_authn)(mf_module *m, mf_site_cfg *cfg, mf_request *req);
    mf_flow (*on_authz)(mf_module *m, mf_site_cfg *cfg, mf_request *req);
    mf_flow (*on_upstream)(mf_module *m, mf_site_cfg *cfg, mf_request *req);
    mf_flow (*on_stream)(mf_module *m, mf_site_cfg *cfg, mf_request *req,
                         mf_stream_chunk *chunk);
    mf_flow (*on_tls_hello)(mf_module *m, mf_site_cfg *cfg,
                            mf_tls_hello *hello);
    /* v1.5: non-buffered request-body chunk filter (HTTP/2 and HTTP/3 DATA
     * frames as they arrive). direction is MF_STREAM_DIR_REQUEST, flags may
     * carry MF_STREAM_FLAG_FIN on the final chunk, and chunk.len must stay
     * unchanged (in-place rewrite). Return MF_FLOW_DENY to reject the request
     * with 403, MF_FLOW_ERROR to fail the stream/connection. */
    mf_flow (*on_request_body)(mf_module *m, mf_site_cfg *cfg,
                               mf_request *req, mf_stream_chunk *chunk);
} mf_filter_ops;

/* Content codec interface (dynamic Brotli/Zstd etc.). Output buffer is
 * allocated with host->alloc and released by the host via host->free. */
typedef struct mf_codec_ops {
    uint32_t size;
    uint32_t version;
    const char *name;       /* "br", "zst" */
    int (*encode)(const unsigned char *in, size_t len, int level,
                  unsigned char **out, size_t *out_len);
} mf_codec_ops;

/* External crypto provider interface (e.g. PKCS#11/HSM). This is a generic
 * crypto interface only — providers know nothing about ACME/TLS/OIDC. */
typedef struct mf_crypto_provider_ops {
    uint32_t size;
    uint32_t version;
    const char *name;       /* e.g. "pkcs11" */
    mf_status (*sign)(mf_module *m, const char *key_uri, const char *alg,
                      const unsigned char *data, size_t data_len,
                      unsigned char *sig, size_t *sig_len, size_t sig_cap,
                      mf_error *err);
    mf_status (*verify)(mf_module *m, const char *key_uri, const char *alg,
                        const unsigned char *data, size_t data_len,
                        const unsigned char *sig, size_t sig_len,
                        mf_error *err);
    mf_status (*random)(mf_module *m, unsigned char *out, size_t len,
                        mf_error *err);
    /* Optional public-key export (DER SubjectPublicKeyInfo) for a key URI. */
    mf_status (*public_key)(mf_module *m, const char *key_uri,
                            unsigned char *der, size_t *der_len,
                            size_t der_cap, mf_error *err);
    /* Optional key generation for a provider key URI. alg names generic key
     * families (for PKCS#11: EC-P256/EC-P384/EC-P521, RSA-2048/3072/4096,
     * ML-DSA-44/65/87). The URI carries the target token/slot and key ID. */
    mf_status (*generate_key)(mf_module *m, const char *key_uri,
                              const char *alg, mf_error *err);
} mf_crypto_provider_ops;

/* Load-balancer policy provider interface (v1.9 addition).
 *
 * The host calls select() for proxy routes that have more than one upstream
 * and a global `lb_policy <name>` matching ops->name. candidates describes
 * the route pool in config order; `active` is the current in-flight count of
 * each upstream in this worker and `healthy` reflects core TCP health checks.
 * select() must return 0 and set *selected_index to a healthy candidate index
 * (0..count-1), or non-zero to fall back to the core round-robin selector. */
typedef struct mf_lb_candidate {
    uint32_t size;
    uint32_t version;
    uint32_t index;
    const char *address;   /* printable upstream identity */
    int healthy;           /* non-zero if not marked down by health checks */
    uint32_t active;       /* in-flight proxy requests in this worker */
    uint32_t weight;       /* reserved; currently 1 */
} mf_lb_candidate;

typedef struct mf_lb_request {
    uint32_t size;
    uint32_t version;
    const char *method;
    const char *target;
    const char *path;
    const char *host;
    const char *client_ip;
} mf_lb_request;

typedef struct mf_lb_policy_ops {
    uint32_t size;
    uint32_t version;
    const char *name;      /* selected by `lb_policy <name>` */
    int (*select)(mf_module *m, const mf_lb_request *req,
                  const mf_lb_candidate *candidates, uint32_t count,
                  uint32_t *selected_index);
} mf_lb_policy_ops;

/* Cache store provider interface (v1.10 addition).
 *
 * Backs proxy response cache entries when global `cache_store <name>` selects
 * ops->name. Keys are opaque byte strings scoped by site_index; data is the
 * complete cached HTTP/1 response head+body. Callbacks run on the event-loop
 * thread (or an admin flush thread) and must not block on network I/O.
 * get() returns 0 on hit with *data allocated by the provider (freed through
 * release(), or host->free when release is NULL), 1 on miss, -1 on error.
 * put() returns 0 on success, non-zero to decline/error. del() and purge()
 * are optional invalidation hooks; purge(UINT32_MAX) clears all sites. */
typedef struct mf_cache_store_ops {
    uint32_t size;
    uint32_t version;
    const char *name;      /* selected by `cache_store <name>` */
    int (*get)(mf_module *m, uint32_t site_index,
               const char *key, size_t key_len,
               unsigned char **data, size_t *len);
    int (*put)(mf_module *m, uint32_t site_index,
               const char *key, size_t key_len,
               const unsigned char *data, size_t len, uint32_t ttl_sec);
    int (*del)(mf_module *m, uint32_t site_index,
               const char *key, size_t key_len);
    void (*purge)(mf_module *m, uint32_t site_index);
    void (*release)(mf_module *m, unsigned char *data);
} mf_cache_store_ops;

/* Cache policy provider interface (v1.10 addition).
 *
 * Selected by global `cache_policy <name>`. decide() is invoked before a
 * cacheable proxy response is stored. Return 0 and fill out->cacheable and
 * optional out->ttl_sec override (0 keeps the configured site TTL), or
 * non-zero to fall back to the core default policy (cache HTTP 200 responses
 * with the site TTL). */
typedef struct mf_cache_policy_request {
    uint32_t size;
    uint32_t version;
    uint32_t site_index;
    const char *method;
    const char *target;
    const char *host;
    const char *path;
    const char *client_ip;
} mf_cache_policy_request;

typedef struct mf_cache_policy_response {
    uint32_t size;
    uint32_t version;
    int status;
    const unsigned char *head; /* raw response headers incl. final CRLFCRLF */
    size_t head_len;
    size_t body_len;
    uint32_t default_ttl;
} mf_cache_policy_response;

typedef struct mf_cache_decision {
    uint32_t size;
    uint32_t version;
    int cacheable;
    uint32_t ttl_sec;      /* 0 = keep default_ttl */
} mf_cache_decision;

typedef struct mf_cache_policy_ops {
    uint32_t size;
    uint32_t version;
    const char *name;      /* selected by `cache_policy <name>` */
    int (*decide)(mf_module *m, const mf_cache_policy_request *req,
                  const mf_cache_policy_response *resp,
                  mf_cache_decision *out);
} mf_cache_policy_ops;

/* Session store provider interface (v1.11 addition).
 *
 * Selected by global `session_store <name>`. Providers expose asynchronous
 * key/value session operations (e.g. Redis); callbacks run on the event-loop
 * thread. get(): found=1 with value pointer valid only during the callback,
 * found=0 miss, found<0 error. set()/del(): ok=1 success, 0 failure. Provider
 * functions return 0 when accepted (done is invoked exactly once), or -1 on
 * immediate error (done is not invoked). */
typedef struct mf_session_store_ops {
    uint32_t size;
    uint32_t version;
    const char *name;      /* selected by `session_store <name>` */
    int (*get)(mf_module *m, const char *key, size_t key_len,
               void (*done)(void *ud, int found, const unsigned char *value,
                            size_t value_len), void *ud);
    int (*set)(mf_module *m, const char *key, size_t key_len,
               const unsigned char *value, size_t value_len, uint32_t ttl_sec,
               void (*done)(void *ud, int ok), void *ud);
    int (*del)(mf_module *m, const char *key, size_t key_len,
               void (*done)(void *ud, int ok), void *ud);
} mf_session_store_ops;

/* Upstream protocol provider interface (v1.12 addition).
 *
 * Selected by route directive `upstream <protocol> <prefix> <address>`.
 * build_request() returns the complete native protocol request bytes
 * (allocate with host->alloc; host frees with free). response_open() creates
 * per-connection decoder state (optional). response_feed()/response_eof()
 * receive raw upstream bytes and return decoded HTTP/1.x response bytes
 * (allocate with host->alloc; host frees), setting *done when complete.
 * Return 0 on success, -1 on fatal protocol error. Callbacks run on the
 * event-loop thread. */
typedef struct mf_upstream_request {
    uint32_t size;
    uint32_t version;
    const char *method;
    const char *target;       /* request target including query */
    const char *path;         /* decoded, traversal-checked path */
    const char *query;        /* query string without '?' (may be "") */
    const char *host;
    const char *client_ip;
    const char *server_addr;
    uint16_t server_port;
    int client_keep_alive;
    const char *raw_headers;  /* HTTP/1 request head incl. request line */
    size_t raw_headers_len;
    const char *body;
    size_t body_len;
} mf_upstream_request;

typedef struct mf_upstream_protocol_ops {
    uint32_t size;
    uint32_t version;
    const char *name;         /* selected by `upstream <name> ...` */
    int (*build_request)(mf_module *m, const mf_upstream_request *req,
                         unsigned char **out, size_t *out_len);
    void *(*response_open)(mf_module *m, const mf_upstream_request *req);
    int (*response_feed)(mf_module *m, void *state,
                         const unsigned char *in, size_t in_len,
                         unsigned char **out, size_t *out_len, int *done);
    int (*response_eof)(mf_module *m, void *state,
                        unsigned char **out, size_t *out_len, int *done);
    void (*response_close)(mf_module *m, void *state);
} mf_upstream_protocol_ops;

/* Secret provider interface (v1.13 addition).
 *
 * Selected by a `scheme:rest` reference passed to host->secret_resolve().
 * The core implements file: and env:; modules may register additional
 * providers (e.g. vault) during init(). resolve() writes a NUL-terminated
 * secret to out (capacity cap), sets *out_len to the length, and returns
 * MF_STATUS_OK on success. References/secrets must not be logged. */
typedef struct mf_secret_provider_ops {
    uint32_t size;
    uint32_t version;
    const char *name;      /* scheme before ':' */
    mf_status (*resolve)(mf_module *m, const char *ref, char *out, size_t cap,
                         size_t *out_len, mf_error *err);
} mf_secret_provider_ops;

/* Registration functions (host API). */
typedef mf_status (*mf_register_filter_fn)(mf_module *m,
                                           const mf_filter_ops *ops,
                                           mf_error *err);
typedef mf_status (*mf_register_codec_fn)(mf_module *m,
                                          const mf_codec_ops *ops,
                                          mf_error *err);
typedef mf_status (*mf_register_crypto_fn)(mf_module *m,
                                           const mf_crypto_provider_ops *ops,
                                           mf_error *err);
typedef mf_status (*mf_register_lb_policy_fn)(mf_module *m,
                                              const mf_lb_policy_ops *ops,
                                              mf_error *err);
typedef mf_status (*mf_register_cache_store_fn)(mf_module *m,
                                                const mf_cache_store_ops *ops,
                                                mf_error *err);
typedef mf_status (*mf_register_cache_policy_fn)(mf_module *m,
                                                 const mf_cache_policy_ops *ops,
                                                 mf_error *err);
typedef mf_status (*mf_register_session_store_fn)(mf_module *m,
                                                  const mf_session_store_ops *ops,
                                                  mf_error *err);
typedef mf_status (*mf_register_upstream_protocol_fn)(mf_module *m,
                                                      const mf_upstream_protocol_ops *ops,
                                                      mf_error *err);
typedef mf_status (*mf_register_secret_provider_fn)(mf_module *m,
                                                    const mf_secret_provider_ops *ops,
                                                    mf_error *err);


/* WebTransport handler interface (draft-17 HTTP/3). */
typedef struct mf_wt_ops {
    uint32_t size;
    uint32_t version;
    const char *name;
    void (*on_stream)(mf_module *m, uint64_t session_id, uint64_t stream_id,
                      int is_uni, const unsigned char *data, size_t len,
                      int fin);
    void (*on_datagram)(mf_module *m, uint64_t session_id,
                        const unsigned char *data, size_t len);
} mf_wt_ops;
typedef mf_status (*mf_register_wt_fn)(mf_module *m, const mf_wt_ops *ops,
                                       mf_error *err);

/* Blocking HTTP client response (for module-owned background threads and
 * config/loader time only — never call from an event-loop hook). */
typedef struct mf_http_response {
    int status;
    unsigned char *body;
    size_t body_len;
    char *headers;          /* raw header block, NUL-terminated */
    size_t headers_len;
} mf_http_response;

/* Extended blocking HTTP client options (v1.6 addition).
 * URLs accept http://, https://, h2c:// (cleartext HTTP/2 prior knowledge)
 * and h2:// (TLS with ALPN h2 required). MF_HTTP_FLAG_HTTP2 upgrades http://
 * to h2c and https:// to ALPN h2. The client pools HTTP/2 connections per
 * worker. Callbacks (all optional) are invoked synchronously on the calling
 * module thread as response events arrive; returning non-zero from a
 * callback, setting cancel_flag, or exceeding timeout_ms aborts the request
 * and resets the stream where possible. When callbacks->on_body is set,
 * resp->body is not accumulated (streamed chunks are delivered to the
 * callback); headers are still returned in resp->headers. */
#define MF_HTTP_FLAG_HTTP2     (1u << 0)
#define MF_HTTP_FLAG_INSECURE  (1u << 1) /* skip TLS peer verification */
#define MF_HTTP_FLAG_NO_POOL   (1u << 2) /* do not reuse pooled connections */

typedef struct mf_http_callbacks {
    uint32_t size;
    uint32_t version;
    void *arg;
    int (*on_status)(void *arg, int status);
    int (*on_header)(void *arg, const char *name, size_t name_len,
                     const char *value, size_t value_len);
    int (*on_body)(void *arg, const void *data, size_t len);
    int (*on_trailer)(void *arg, const char *name, size_t name_len,
                      const char *value, size_t value_len);
} mf_http_callbacks;

typedef struct mf_http_options {
    uint32_t size;
    uint32_t version;
    uint32_t flags;          /* MF_HTTP_FLAG_* */
    uint32_t timeout_ms;     /* 0 = 10000 ms */
    const char *ca_file;     /* optional PEM CA bundle for TLS */
    const volatile int *cancel_flag; /* optional cancellation flag */
    const mf_http_callbacks *callbacks; /* optional streaming events */
} mf_http_options;

/* ---- module observability: metrics, trace, audit (v1.7 addition) ---- */
typedef enum {
    MF_METRIC_COUNTER = 1,
    MF_METRIC_GAUGE = 2,
    MF_METRIC_HISTOGRAM = 3
} mf_metric_type;

#define MF_TRACE_ID_LEN 32
#define MF_TRACE_SPAN_LEN 16
#define MF_TRACE_STATE_LEN 256

typedef struct mf_trace_context {
    uint32_t size;
    uint32_t version;
    char trace_id[MF_TRACE_ID_LEN + 1];
    char span_id[MF_TRACE_SPAN_LEN + 1];
    char parent_span_id[MF_TRACE_SPAN_LEN + 1];
    char tracestate[MF_TRACE_STATE_LEN + 1];
    uint32_t flags;          /* bit 0 = sampled */
    int32_t valid;
} mf_trace_context;

typedef struct mf_trace_span {
    uint32_t size;
    uint32_t version;
    char name[64];
    char trace_id[MF_TRACE_ID_LEN + 1];
    char span_id[MF_TRACE_SPAN_LEN + 1];
    char parent_span_id[MF_TRACE_SPAN_LEN + 1];
    uint64_t start_ms;
    uint64_t end_ms;
    int32_t status;
    int32_t valid;
} mf_trace_span;

/* Host API v1. A module receives this pointer in init() and must only use
 * fields present within host->size for the host ABI version it negotiated.
 * All functions are safe from the event-loop thread unless documented. */
struct mf_host_api {
    uint32_t size;
    uint32_t abi_major;
    uint32_t abi_minor;

    /* ---- memory (host allocator) ---- */
    void *(*alloc)(size_t size);
    void *(*realloc)(void *ptr, size_t size);
    void (*free)(void *ptr);
    char *(*strdup)(const char *s);
    void (*wipe)(void *ptr, size_t len);

    /* ---- logging (thread-safe, non-blocking enqueue) ---- */
    void (*log)(mf_module_log_level level, const char *msg);

    /* ---- registration ---- */
    mf_register_filter_fn register_filter;
    mf_register_codec_fn register_codec;
    mf_register_crypto_fn register_crypto;
    mf_register_wt_fn register_wt;

    /* ---- request accessors (valid during hooks) ---- */
    const char *(*req_method)(mf_request *req);
    const char *(*req_target)(mf_request *req);
    const char *(*req_path)(mf_request *req);
    const char *(*req_query)(mf_request *req);
    const char *(*req_host)(mf_request *req);
    const char *(*req_client_ip)(mf_request *req);
    const char *(*req_local_addr)(mf_request *req);
    const char *(*req_protocol)(mf_request *req);
    const char *(*req_sni)(mf_request *req);
    int (*req_is_tls)(mf_request *req);
    const unsigned char *(*req_body)(mf_request *req, size_t *len);
    /* Returns value (NUL-terminated) or NULL. Pointer valid until next
     * header mutation on this request. */
    const char *(*req_header_get)(mf_request *req, const char *name,
                                  size_t *len);
    int (*req_header_set)(mf_request *req, const char *name, const char *value);
    int (*req_header_add)(mf_request *req, const char *name, const char *value);
    int (*req_header_remove)(mf_request *req, const char *name);
    /* Replace/add upstream headers (proxy/FastCGI) on this request. */
    int (*req_header_set_upstream)(mf_request *req, const char *name,
                                   const char *value);
    /* Change the decoded request path before routing/upstream dispatch.
     * Rewrites the upstream request line; query string is preserved. */
    int (*req_set_path)(mf_request *req, const char *new_path);
    /* Answer the request directly (status, optional Content-Type, body).
     * Return MF_FLOW_DENY from on_request after calling this. */
    int (*req_respond)(mf_request *req, int status, const char *content_type,
                       const void *body, size_t body_len);
    /* Append a raw response header line ("Name: value\r\n") to a synthetic
     * response created with req_respond. */
    int (*req_response_header)(mf_request *req, const char *name,
                               const char *value);
    void *(*req_state)(mf_request *req, size_t size); /* zeroed per-request */
    void (*req_cleanup)(mf_request *req, void (*fn)(void *), void *arg);

    /* ---- response accessors (valid during on_response) ---- */
    int (*resp_status)(mf_response *resp);
    void (*resp_set_status)(mf_response *resp, int status);
    const char *(*resp_header_get)(mf_response *resp, const char *name,
                                   size_t *len);
    int (*resp_header_set)(mf_response *resp, const char *name,
                           const char *value);
    int (*resp_header_add)(mf_response *resp, const char *name,
                           const char *value);
    int (*resp_header_remove)(mf_response *resp, const char *name);
    const unsigned char *(*resp_body)(mf_response *resp, size_t *len);
    int (*resp_body_set)(mf_response *resp, const void *data, size_t len);

    /* ---- observability helpers ---- */
    uint64_t (*mono_ms)(void);

    /* ---- crypto primitives (backend-independent) ---- */
    int (*sha256)(const void *data, size_t len, unsigned char out[32]);
    int (*hmac_sha256)(const void *key, size_t key_len, const void *data,
                       size_t data_len, unsigned char out[32]);
    int (*rand_bytes)(void *out, size_t len);
    size_t (*b64url_encode)(const unsigned char *in, size_t len, char *out,
                            size_t cap);
    long (*b64url_decode)(const char *in, size_t len, unsigned char *out,
                          size_t cap);

    /* ---- blocking HTTP client (background/loader threads only) ---- */
    mf_status (*http_request)(const char *method, const char *url,
                              const char **headers, size_t nheaders,
                              const void *body, size_t body_len,
                              uint32_t timeout_ms,
                              mf_http_response *resp, mf_error *err);
    void (*http_response_free)(mf_http_response *resp);

    /* ---- external crypto providers (registered by modules like pkcs11) ---- */
    mf_status (*crypto_sign)(const char *provider, const char *key_uri,
                             const char *alg, const unsigned char *data,
                             size_t data_len, unsigned char *sig,
                             size_t *sig_len, size_t sig_cap, mf_error *err);
    mf_status (*crypto_verify)(const char *provider, const char *key_uri,
                               const char *alg, const unsigned char *data,
                               size_t data_len, const unsigned char *sig,
                               size_t sig_len, mf_error *err);

    /* ---- WebTransport session helpers (valid inside wt handler callbacks) ---- */
    uint64_t (*wt_open_stream)(mf_module *m, uint64_t session_id, int is_uni);
    int (*wt_send_stream)(mf_module *m, uint64_t session_id, uint64_t stream_id,
                          const void *data, size_t len, int fin);
    int (*wt_send_datagram)(mf_module *m, uint64_t session_id,
                            const void *data, size_t len);

    /* ---- async request hooks (v1.1 addition) ----
     * A request-phase filter may return MF_FLOW_PAUSE, submit blocking work
     * with async_submit(), and later call req_resume(req, flow) from any
     * thread (normally from the done callback on the loop thread or from a
     * worker thread). The host keeps the paused request alive until resume.
     * work() runs on the host worker thread pool; done() (if non-NULL) is
     * invoked on the worker event-loop thread. The module owns arg. */
    int (*async_submit)(mf_module *m, void (*work)(void *arg),
                        void (*done)(void *arg), void *arg);
    int (*req_resume)(mf_request *req, mf_flow flow);
    int (*req_is_alive)(mf_request *req);

    /* ---- cross-worker shared KV store (v1.2 addition) ----
     * Small namespace/key store in shared memory (256-byte max value),
     * visible across workers and preserved across config reloads. ttl_ms=0
     * means no expiry. kv_incr atomically updates a signed 64-bit integer. */
    mf_status (*kv_get)(mf_module *m, const char *ns, const char *key,
                        void *out, size_t cap, size_t *len);
    mf_status (*kv_set)(mf_module *m, const char *ns, const char *key,
                        const void *data, size_t len, uint32_t ttl_ms);
    mf_status (*kv_delete)(mf_module *m, const char *ns, const char *key);
    mf_status (*kv_incr)(mf_module *m, const char *ns, const char *key,
                         int64_t delta, int64_t *value);

    /* ---- extended blocking HTTP/2 + streaming client (v1.6 addition) ----
     * Same threading contract as http_request (background/offload worker
     * threads only, never the event-loop/request hook thread). Supports
     * h2c:// and h2:// (TLS ALPN h2), HPACK, flow control, per-worker
     * connection pooling, GOAWAY retirement, streaming callbacks and
     * cancellation via opts->cancel_flag. opts may be NULL for defaults. */
    mf_status (*http_request_ex)(const char *method, const char *url,
                                 const char **headers, size_t nheaders,
                                 const void *body, size_t body_len,
                                 const mf_http_options *opts,
                                 mf_http_response *resp, mf_error *err);

    /* ---- shared-memory arena (v1.7 addition) ----
     * Allocations live in a per-instance SHM segment shared by all workers
     * (sized by global module_shm_size, default 8 MiB) and persist across
     * config reloads. shm_offset()/shm_ptr() convert between pointers and
     * portable segment offsets; freed blocks coalesce. shm_lock/unlock are
     * process-shared spinlock helpers for module-owned SHM state. */
    void *(*shm_alloc)(size_t size);
    int (*shm_free)(void *ptr);
    long (*shm_offset)(const void *ptr);
    void *(*shm_ptr)(long offset);
    size_t (*shm_size)(void);
    size_t (*shm_used)(void);
    int (*shm_lock)(volatile uint32_t *lock);
    void (*shm_unlock)(volatile uint32_t *lock);

    /* ---- shared metrics (v1.7 addition) ----
     * metric_register() registers or finds a series by name+type+static
     * labels ("key=value,key2=value2") and returns its shared id. Counters
     * and gauges update with metric_add/metric_set; histograms observe
     * seconds with metric_observe. Registered series aggregate across all
     * workers and render on the built-in Prometheus endpoint as
     * arremon_module_<name> (including _bucket/_sum/_count for histograms). */
    int (*metric_register)(const char *name, int type, const char *labels,
                           const char *help);
    int (*metric_add)(int id, double delta);
    int (*metric_set)(int id, double value);
    int (*metric_observe)(int id, double value);
    int (*metric_get)(int id, double *value);

    /* ---- trace context and spans (v1.7 addition) ----
     * trace_context() extracts a valid incoming W3C traceparent/tracestate
     * or generates a new trace/span id for this request. trace_format()
     * formats a traceparent ("00-<trace_id>-<span_id>-<flags>"), and
     * trace_inject_upstream() sets traceparent/tracestate on the upstream
     * request headers for proxy/FastCGI routes. trace_span_start() creates a
     * child span of the request span; trace_span_end() closes it; span
     * records are queryable via trace_span_count/trace_span_get. */
    int (*trace_context)(mf_request *req, mf_trace_context *out);
    int (*trace_format)(const mf_trace_context *ctx, char *out, size_t cap);
    int (*trace_inject_upstream)(mf_request *req, const mf_trace_context *ctx);
    int (*trace_span_start)(mf_request *req, const char *name,
                            mf_trace_span *out);
    int (*trace_span_end)(mf_request *req, mf_trace_span *span, int status);
    int (*trace_span_count)(mf_request *req);
    int (*trace_span_get)(mf_request *req, unsigned idx, mf_trace_span *out);

    /* ---- audit log (v1.7 addition) ----
     * Writes one JSON line (timestamp, module, event, detail, and request
     * client/method/path when req != NULL) to global audit_log when
     * configured. Modules must not include secrets in event/detail. */
    int (*audit_event)(mf_module *m, mf_request *req, const char *event,
                       const char *detail);

    /* ---- request header enumeration (v1.8 addition) ----
     * Snapshot helpers for async/offloaded module work and component hosts.
     * count returns -1 on malformed headers; at returns 0 on success and -1
     * for an out-of-range index. Pointers are valid until the next request
     * header mutation or request end. */
    int (*req_header_count)(mf_request *req);
    int (*req_header_at)(mf_request *req, unsigned idx,
                         const char **name, size_t *name_len,
                         const char **value, size_t *value_len);

    /* ---- load-balancer policy registration (v1.9 addition) ----
     * Modules call register_lb_policy() during init() to register one or more
     * named selection policies for the global `lb_policy <name>` directive. */
    mf_register_lb_policy_fn register_lb_policy;

    /* ---- cache store/policy registration (v1.10 addition) ----
     * Modules call register_cache_store()/register_cache_policy() during init()
     * to provide named backends/policies for global `cache_store <name>` and
     * `cache_policy <name>` directives. */
    mf_register_cache_store_fn register_cache_store;
    mf_register_cache_policy_fn register_cache_policy;

    /* ---- session store provider and consumer API (v1.11 addition) ----
     * Modules register a provider with register_session_store() during init().
     * Consumers call session_get/set/delete with a module handle; the provider
     * selected by global `session_store <name>` runs asynchronously and invokes
     * the callback on the event-loop thread. All three return 0 when accepted
     * (callback runs exactly once) or -1 on immediate failure (no callback). */
    mf_register_session_store_fn register_session_store;
    int (*session_get)(mf_module *m, const char *key, size_t key_len,
                       void (*done)(void *ud, int found,
                                    const unsigned char *value,
                                    size_t value_len), void *ud);
    int (*session_set)(mf_module *m, const char *key, size_t key_len,
                       const unsigned char *value, size_t value_len,
                       uint32_t ttl_sec,
                       void (*done)(void *ud, int ok), void *ud);
    int (*session_delete)(mf_module *m, const char *key, size_t key_len,
                          void (*done)(void *ud, int ok), void *ud);

    /* ---- upstream protocol registration (v1.12 addition) ----
     * Modules call register_upstream_protocol() during init() to provide a
     * named wire protocol for `upstream <name> <prefix> <address>` routes. */
    mf_register_upstream_protocol_fn register_upstream_protocol;

    /* ---- secret providers and TTL-aware KV incr (v1.13 addition) ----
     * register_secret_provider() registers a scheme (e.g. "vault") resolved
     * by host->secret_resolve(m, "vault:path#field", out, cap, &len). The
     * core also resolves file:<path> and env:<NAME>. Secrets are wiped by
     * the caller with host->wipe(); they are never logged by host helpers.
     * kv_incr_ttl() atomically increments the int64 value and sets/refreshes
     * its expiry (ttl_ms, 0 = no expiry), for shared fixed-window counters. */
    mf_register_secret_provider_fn register_secret_provider;
    mf_status (*secret_resolve)(mf_module *m, const char *ref, char *out,
                                size_t cap, size_t *out_len);
    int (*kv_incr_ttl)(mf_module *m, const char *ns, const char *key,
                       int64_t delta, uint32_t ttl_ms, int64_t *value);

    /* ---- crypto provider extensions (v1.14 addition) ----
     * crypto_public_key() exports DER SubjectPublicKeyInfo for any key URI
     * handled by the named provider. crypto_generate_key() asks the provider
     * to create/persist a key pair for a provider-specific key URI using a
     * generic key-family algorithm name (e.g. EC-P256, ML-DSA-65). These keep
     * PKCS#11/HSM consumers decoupled from provider internals. */
    mf_status (*crypto_public_key)(const char *provider, const char *key_uri,
                                   unsigned char *der, size_t *der_len,
                                   size_t der_cap, mf_error *err);
    mf_status (*crypto_generate_key)(const char *provider, const char *key_uri,
                                     const char *alg, mf_error *err);
};

#ifdef __cplusplus
}
#endif
#endif /* ARREMON_ABI_H */
