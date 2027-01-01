#ifndef MF_COMMON_H
#define MF_COMMON_H

#include <stddef.h>
#include <stdint.h>

/* Branch prediction / prefetch hints for hot paths. */
#if defined(__GNUC__) || defined(__clang__)
#define MF_LIKELY(x)   __builtin_expect(!!(x), 1)
#define MF_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define MF_PREFETCH(p) __builtin_prefetch(p)
#else
#define MF_LIKELY(x)   (x)
#define MF_UNLIKELY(x) (x)
#define MF_PREFETCH(p) ((void)0)
#endif

#define MF_VERSION "0.8.1"
#define MF_MAX_ROUTES 64
#define MF_NAME_LEN 128
#define MF_PATH_LEN 1024
#define MF_MAX_SITES 32
#define MF_MAX_DICT_RULES 4
#define MF_MAX_NAMES 16

typedef struct {
    int ipv6;
    int is_unix;                 /* backend is a unix-domain socket path */
    int is_hostname;             /* backend configured by DNS hostname */
    unsigned char v4[4];
    unsigned char v6[16];
    uint16_t port;
    char host[MF_NAME_LEN];      /* hostname when is_hostname */
    char path[MF_PATH_LEN];      /* unix socket path (is_unix) */
} Address;

typedef enum { ROUTE_PROXY, ROUTE_FASTCGI, ROUTE_WS, ROUTE_UPSTREAM } RouteType;

/* Compact secondary upstream of a proxy route pool (the primary target is
 * Route.address; pool[] holds additional targets for round-robin). */
typedef struct {
    unsigned char v4[4];
    unsigned char v6[16];
    uint16_t port;
    unsigned char ipv6;
    unsigned char is_hostname;
    unsigned char is_unix;
    unsigned char _pad;
    char host[MF_NAME_LEN];
    char path[112];
} PoolAddress;

#define MF_MAX_ROUTE_UPSTREAMS 16

typedef struct {
    RouteType type;
    char prefix[MF_NAME_LEN];
    Address address;
    PoolAddress pool[MF_MAX_ROUTE_UPSTREAMS - 1]; /* additional upstreams for load balancing */
    unsigned lb_weights[MF_MAX_ROUTE_UPSTREAMS]; /* per-target weights (0 = 1) */
    unsigned lb_weight_cursor; /* per-route weighted round-robin cursor */
    unsigned pool_count;
    int upstream_tls;         /* 1 = https:// upstream (TLS client) */
    char upstream_sni[MF_NAME_LEN]; /* SNI / verification name ("" = none) */
    int upstream_h2;          /* 1 = h2c:// HTTP/2 prior-knowledge upstream */
    char upstream_protocol[32]; /* module protocol for ROUTE_UPSTREAM */
    char script[MF_PATH_LEN]; /* optional fixed FastCGI SCRIPT_FILENAME */
    /* Per-route rate limit (0 = disabled). */
    unsigned rl_limit;
    unsigned rl_window;
    int rl_enabled;
    /* Mirroring (shadow traffic). */
    Address mirror;
    int has_mirror;
} Route;

typedef struct {
    char name[MF_NAME_LEN];      /* server_name; empty = catch-all */
    int is_wildcard;             /* name starts with "*." */
    int is_default;              /* default_server */
} SiteName;

/* TLS configuration flags tracked per site (own scope only, not inherited). */
#define MF_TLS_EXP_CERT     (1u << 0)
#define MF_TLS_EXP_KEY      (1u << 1)
#define MF_TLS_EXP_MIN_VER  (1u << 2)
#define MF_TLS_EXP_ALPN     (1u << 3)
#define MF_TLS_EXP_TICKETS  (1u << 4)
#define MF_TLS_EXP_CRL      (1u << 5)
#define MF_TLS_EXP_OCSP     (1u << 6)
#define MF_TLS_EXP_CERT_PQ  (1u << 7)
#define MF_TLS_EXP_KEY_PQ   (1u << 8)
#define MF_TLS_EXP_CERT_COMP (1u << 9)
#define MF_TLS_EXP_EARLY_DATA (1u << 10)
#define MF_TLS_EXP_ECH_KEY (1u << 11)
#define MF_TLS_EXP_ECH_CONFIG (1u << 12)
#define MF_TLS_EXP_CLIENT_CA (1u << 13)
#define MF_TLS_EXP_VERIFY_CLIENT (1u << 14)

/* One server block. A flat config file is exactly one
 * implicit Site built from the global defaults. Per-site overrides live
 * here; per-connection decisions go through the Conn's site pointer. */
/* API gateway configuration (per-site): API key auth, rate limits, request
 * signing and header/body transformations. */
#define MF_MAX_API_KEYS 16
#define MF_MAX_SIGNING_KEYS 16
#define MF_MAX_RATE_LIMITS 3
#define MF_MAX_GW_HEADER_RULES 16
#define MF_MAX_GW_BODY_RULES 4
#define MF_GW_NAME_LEN 64
#define MF_GW_VALUE_LEN 256
#define MF_GW_SECRET_LEN 128
#define MF_GW_BODY_LEN 192

typedef struct {
    char id[MF_GW_NAME_LEN];
    char secret[MF_GW_SECRET_LEN];
    int line;
} MfApiKey;

typedef struct {
    char id[MF_GW_NAME_LEN];
    char secret[MF_GW_SECRET_LEN];
    int line;
} MfSigningKey;

/* Rate limiting scope (per client IP, per authenticated API key or per
 * combined client+key identity). */
#define MF_RATE_IP       0
#define MF_RATE_API_KEY  1
#define MF_RATE_CLIENT   2

typedef struct {
    unsigned limit;
    unsigned window;      /* seconds */
    unsigned scope;       /* MF_RATE_* */
    int line;
} MfRateLimitRule;

typedef struct {
    char name[MF_GW_NAME_LEN];
    char value[MF_GW_VALUE_LEN];
    int line;
} MfHeaderRule;

typedef struct {
    char match[MF_GW_BODY_LEN];
    char replace[MF_GW_BODY_LEN];
    int line;
} MfBodyRule;

/* RFC 9842 dictionary advertisement / negotiation rule (per site). */
typedef struct {
    char url[MF_PATH_LEN]; /* dictionary resource pathname (starts with '/') */
    char match[256];       /* target URL glob pattern without regex metachars */
    char id[1025];         /* optional RFC 9842 "id" (up to 1024 chars, "" = none) */
} DictRule;

typedef struct {
    int status;
    char path[MF_PATH_LEN];
} MfErrorPage;

typedef struct {
    Address listen[8];           /* unique plaintext TCP listen addresses */
    unsigned listen_count;
    int listen_line[8];          /* config line of each listen address */
    Address tls_listen[8];       /* unique TLS (HTTPS) TCP listen addresses */
    unsigned tls_listen_count;
    int tls_listen_line[8];
    Address quic_listen[8];      /* unique QUIC (HTTP/3 over UDP) listen addresses */
    unsigned quic_listen_count;
    int quic_listen_line[8];
    unsigned quic_idle_timeout;  /* seconds before idle QUIC conns expire */
    int quic_idle_timeout_line;
    SiteName names[MF_MAX_NAMES];
    unsigned name_count;
    int strict_host;             /* unknown Host -> 421 */
    char root[MF_PATH_LEN];
    char index[MF_NAME_LEN];
    /* TLS material/policy. Values are inherited from global defaults when a
     * server block opens; explicit-* markers track directives written in the
     * block itself so inherited defaults never make a plaintext block fail. */
    char tls_cert[MF_PATH_LEN];
    char tls_key[MF_PATH_LEN];
    char tls_cert_pq[MF_PATH_LEN]; /* optional ML-DSA dual-cert material */
    char tls_key_pq[MF_PATH_LEN];
    char tls_ech_key[MF_PATH_LEN];    /* ECH PEM keypair (RFC 9849) */
    char tls_ech_config[MF_PATH_LEN]; /* ECHConfigList / ECH PEM config */
    int tls_ech_key_line, tls_ech_config_line;
    char tls_crl[MF_PATH_LEN];
    char tls_client_ca[MF_PATH_LEN]; /* optional client-cert CA bundle (mTLS) */
    unsigned tls_verify_client;      /* 0 off, 1 optional, 2 required */
    int tls_client_ca_line, tls_verify_client_line;
    char tls_ocsp_staple[MF_PATH_LEN];
    char tls_alpn[256];          /* comma-separated ALPN protocols */
    unsigned tls_min_minor;      /* 2 = TLS 1.2, 3 = TLS 1.3 */
    unsigned tls_tickets;        /* 1 = session tickets enabled */
    int tls_cert_compression;    /* RFC 8879 TLS 1.3 zlib cert compression */
    int tls_cert_compression_line;
    int tls_early_data;          /* QUIC 0-RTT (TLS 1.3 early data) allowed */
    int tls_early_data_line;
    unsigned tls_explicit;       /* MF_TLS_EXP_* directives in this scope */
    int tls_cert_line, tls_key_line, tls_crl_line, tls_ocsp_line;
    int tls_cert_pq_line, tls_key_pq_line;
    int tls_min_line, tls_alpn_line, tls_tickets_line;
    int tls_first_line;          /* first explicit TLS directive in scope */
    /* HTTP/2: toggles h2/h2c serving on this site and its limits. */
    int http2;                   /* 1 = serve HTTP/2 */
    unsigned http2_max_streams;  /* concurrent stream cap, 0 = unset */
    size_t http2_max_header_list;/* header-list cap in octets, 0 = unset */
    int http2_prior_knowledge;   /* 1 = h2c prior-knowledge (no Upgrade sniffing) */
    int http2_push;              /* 1 = server push enabled (opt-in) */
    char http2_push_resource[8][MF_PATH_LEN];
    unsigned http2_push_resource_count;
    int http2_line;              /* line of the `http2` directive */
    int http2_prior_knowledge_line;
    int http2_push_line;
    int http2_max_streams_line;
    unsigned early_hints;  /* 1 = enable 103 early hints, 0 = disabled */
    char early_hint[8][256]; /* per-site preload Link header field values */
    unsigned early_hint_count;
    int early_hint_line;      /* own-scope early_hint line (0 if none) */
    char redirect_url[MF_PATH_LEN];  /* HTTP->HTTPS redirect target (optional) */
    int redirect_line;
    /* Config-language extras (site level; no nested locations). */
    int return_code;                 /* 0 = disabled; else status code */
    char return_arg[MF_PATH_LEN];    /* redirect target or body text */
    int return_line;
    char alias_prefix[4][MF_PATH_LEN];
    char alias_path[4][MF_PATH_LEN];
    unsigned alias_count;            /* alias <url-prefix> <dir> */
    char try_files[8][MF_PATH_LEN];  /* try_files <uri>... <uri|"=NNN"> */
    unsigned try_files_count;
    char rewrite_from[4][MF_PATH_LEN];
    char rewrite_to[4][MF_PATH_LEN];
    unsigned rewrite_count;
    unsigned proxy_cache_ttl;    /* seconds; 0 = proxy response cache off */
    size_t proxy_cache_max;      /* largest response body cached (bytes) */
    char health_path[MF_PATH_LEN];   /* built-in /healthz-style endpoint */
    char acme_challenge_dir[MF_PATH_LEN]; /* ACME http-01 challenge webroot */
    char acme_challenge_token[8][128];
    char acme_challenge_keyauth[8][256];
    int acme_challenge_used[8];
    unsigned acme_challenge_count;
    char metrics_path[MF_PATH_LEN];  /* built-in Prometheus metrics endpoint */
    int health_path_line, metrics_path_line;
    /* Logging: per-site verbosity and format (inherit from global defaults). */
    unsigned log_level;            /* MF_LOG_SILENT/ERROR/WARN/INFO/DEBUG */
    unsigned log_format;           /* MF_LOG_FORMAT_COMMON or MF_LOG_FORMAT_JSON */
    char tenant_label[64];         /* optional tenant label for logs/metrics */

    int http2_max_header_list_line;
    /* Dynamic compression and precompressed sidecars (per-site, inheritable). */
    int gzip;                    /* dynamic gzip compression enabled */
    unsigned gzip_level;         /* compressor effort 1..9 */
    size_t gzip_min_size;        /* min uncompressed size for dynamic gzip */
    size_t gzip_max_size;        /* max uncompressed size for dynamic gzip */
    char gzip_types[512];        /* space-separated MIME types */
    int precompressed;           /* .br/.zst/.gz sidecars enabled */
    int prefer_precompressed;    /* prefer .gz sidecar over dynamic gzip */
    DictRule dict_rules[MF_MAX_DICT_RULES];
    unsigned dict_rule_count;      /* number of use_as_dictionary entries */
    MfErrorPage error_pages[8];
    unsigned error_page_count;
    char deny_ips[8][48];
    unsigned deny_ip_count;
    char deny_paths[8][MF_NAME_LEN];
    unsigned deny_path_count;
    /* Trusted reverse-proxy CIDRs for real client IP resolution. */
    char trusted_proxies[16][64];
    unsigned trusted_proxy_count;
    int trusted_proxies_line;
    int real_ip_header;          /* MF_REAL_IP_* */
    int real_ip_header_line;
    size_t cache_bytes;
    size_t cache_file_max;
    unsigned cache_entries;
    unsigned cache_revalidate;
    unsigned cache_max_age;
    unsigned max_connections;
    unsigned header_timeout;
    unsigned backend_timeout;
    unsigned keepalive_timeout;   /* idle keep-alive seconds (HTTP/1 + H2) */
    unsigned max_requests_per_conn; /* 0 = unlimited */
    unsigned send_timeout;       /* response send timeout seconds */
    unsigned body_timeout;       /* request body receive timeout seconds */
    size_t max_header;
    size_t max_body;
    Route routes[MF_MAX_ROUTES];
    unsigned route_count;
    /* API gateway (per-site; block-local like routes). */
    int api_auth;
    int api_auth_line;
    char api_key_header[MF_GW_NAME_LEN];
    MfApiKey api_keys[MF_MAX_API_KEYS];
    unsigned api_key_count;
    MfRateLimitRule rate_limits[MF_MAX_RATE_LIMITS];
    unsigned rate_limit_count;
    int request_signing;
    int request_signing_line;
    unsigned signing_max_skew;   /* seconds; default 300 */
    int signing_max_skew_line;
    MfSigningKey signing_keys[MF_MAX_SIGNING_KEYS];
    unsigned signing_key_count;
    MfHeaderRule req_header_set[MF_MAX_GW_HEADER_RULES];
    unsigned req_header_set_count;
    char req_header_remove[MF_MAX_GW_HEADER_RULES][MF_GW_NAME_LEN];
    unsigned req_header_remove_count;
    MfHeaderRule resp_header_set[MF_MAX_GW_HEADER_RULES];
    unsigned resp_header_set_count;
    char resp_header_remove[MF_MAX_GW_HEADER_RULES][MF_GW_NAME_LEN];
    unsigned resp_header_remove_count;
    MfBodyRule resp_body_replace[MF_MAX_GW_BODY_RULES];
    unsigned resp_body_replace_count;
} Site;

#define MF_MAX_MODULE_BLOCKS 32
#define MF_MODULE_RAW_MAX 8192
#define MF_MAX_MODULE_DIRS 8

/* Client IP source when the direct peer is listed in trusted_proxies. */
#define MF_REAL_IP_OFF 0
#define MF_REAL_IP_XFF 1
#define MF_REAL_IP_XREAL 2
#define MF_REAL_IP_FORWARDED 3

typedef struct {
    char name[64];            /* module short name from "module <name> {" */
    int scope;                /* -1 = global, >= 0 = site index */
    int line;
    size_t len;
    char text[MF_MODULE_RAW_MAX];
} MfModuleBlock;

/* Global config: workers/max_connections are global-only; everything
 * else is a default inherited by every site block. */
typedef struct {
    unsigned workers;
    unsigned max_connections;
    unsigned shutdown_grace;   /* seconds to wait for workers on stop */
    int admin_listen;              /* runtime control: 1 enabled (default) */
    char admin_path[MF_PATH_LEN]; /* "" = default /tmp/mfws-admin-<uid>.sock */
    int metrics_listen;            /* dedicated loopback /metrics listener */
    Address metrics_addr;          /* bound address when metrics_listen=1 */
    char log_file[MF_PATH_LEN];   /* "" = stderr; O_APPEND log destination */
    char log_syslog[MF_PATH_LEN]; /* ""/off or unix:<path> or udp:<host>:<port> */
    int log_redact_query;         /* 1 = redact request-target query strings */
    char acme_renew_hook[MF_PATH_LEN]; /* command to run on cert renewal */
    char admin_token[128];        /* optional admin socket auth token */
#define MF_MAX_ADMIN_USERS 8
    unsigned admin_user_count;    /* named admin socket identities */
    char admin_user_names[MF_MAX_ADMIN_USERS][64];
    char admin_user_tokens[MF_MAX_ADMIN_USERS][128];
    unsigned char admin_user_roles[MF_MAX_ADMIN_USERS]; /* 0=admin, 1=readonly */
    size_t log_rotate_size;       /* 0 = disabled */
    unsigned log_rotate_count;   /* number of rotated backups */
    /* Upstream health probing (global; shared by every proxy backend). */
    unsigned health_interval;    /* seconds between probes; 0 = off */
    unsigned health_failures;    /* consecutive probe failures to mark down */
    unsigned health_cooldown;    /* seconds an upstream stays marked down */
    char health_probe_path[MF_PATH_LEN]; /* HTTP probe path; "" = TCP connect */
    unsigned passive_failures;   /* passive 5xx/connect failures to eject; 0 = off */
    unsigned passive_cooldown;   /* seconds a passively ejected upstream stays down */
    /* Upstream TLS client policy for https:// proxy routes (global). */
    int proxy_tls_verify;         /* 1 = verify peer cert/hostname (default) */
    char proxy_tls_ca[MF_PATH_LEN]; /* optional PEM CA bundle ("" = system) */
    char proxy_tls_client_cert[MF_PATH_LEN]; /* optional PEM client cert (mTLS) */
    char proxy_tls_client_key[MF_PATH_LEN];  /* optional PEM client key (mTLS) */
    /* Proxy route-pool load-balancer policy name (global; "" = builtin
     * round_robin). A module registers named policies via register_lb_policy. */
    char lb_policy[64];
    /* Proxy response cache provider/policy names (global; "memory"/""
     * = built-in in-process cache). Providers register via ABI v1.10. */
    char cache_store[64];
    char cache_policy[64];
    /* Session store provider name (global; "" = none). A module registers
     * named asynchronous session stores via register_session_store (v1.11). */
    char session_store[64];
    char run_user[MF_NAME_LEN];   /* optional worker uid/name */
    char run_group[MF_NAME_LEN];  /* optional worker gid/name */
    char chroot_dir[MF_PATH_LEN]; /* optional worker chroot jail */
    char pid_file[MF_PATH_LEN];   /* optional master pid file */
    int run_user_line, run_group_line, chroot_line, pid_file_line;
    char module_dirs[MF_MAX_MODULE_DIRS][MF_PATH_LEN];
    unsigned module_dir_count;
    char module_trust_dirs[MF_MAX_MODULE_DIRS][MF_PATH_LEN];
    unsigned module_trust_dir_count;
    int allow_unsigned_modules;   /* 0 = require manifest/signature when available */
    int require_signed_modules;   /* 1 = reject unsigned manifests unless allow_unsigned */
    unsigned module_timeout_ms;
    size_t module_shm_size;       /* shared module SHM arena bytes (startup only) */
    char audit_log[MF_PATH_LEN];  /* optional module audit JSONL file */
    int core_audit;               /* 1 = also emit core control-plane events */
    int tls_handshake_offload;    /* 0 off, 1 on, 2 auto (external keys) */
    int tls_ktls;                 /* request kernel TLS when available */
    unsigned offload_threads;     /* shared worker pool threads (0 = auto) */
    MfModuleBlock mod_blocks[MF_MAX_MODULE_BLOCKS];
    unsigned mod_block_count;
    Site sites[MF_MAX_SITES];
    unsigned site_count;
    unsigned site_implicit;      /* flat file: sites[] is one implicit site */
} Config;

void config_defaults(Config *cfg);
int config_load(const char *path, Config *cfg, char *error, size_t error_len);
/* Best-effort systemd sd_notify() datagram ("READY=1", "STOPPING=1", ...)
 * to $NOTIFY_SOCKET (no-op when unset; handles @abstract sockets). */
void mf_notify(const char *state);
Route *config_route(const Site *site, const char *path);
int address_parse(const char *text, Address *address);
int address_equal(const Address *a, const Address *b);
int pool_address_from(const Address *src, PoolAddress *dst);
void pool_address_to(const PoolAddress *src, Address *dst);

/* Zero-downtime config reload (server.c). Re-parses the config file and
 * swaps the global Config. Site count and the listener set must be
 * unchanged; live connections are re-pointed at the new site table
 * (same site index, so Site* identities are preserved). */
int mf_cfg_reload(const char *path, char *err, size_t err_len);
int mf_cfg_validate(const char *path, char *err, size_t err_len);
void mf_cfg_lock(void);
void mf_cfg_unlock(void);
const char *mf_config_path(void);
/* 1 if Content-Type mime (may carry "; charset=...") matches site->gzip_types. */
int config_gzip_mime(const Site *site, const char *mime);
#endif