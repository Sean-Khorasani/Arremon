#include "common.h"
#include "logging.h"
#include "resolver.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <glob.h>

#ifndef _WIN32
#include <sys/un.h> /* sockaddr_un: bound unix socket paths at config time */
#endif

/* Expand ${VAR} / $VAR references in a config value using the process
 * environment. Returns 0 on success; -1 if the result would overflow cap.
 * Used so secrets can be kept out of the config file (e.g. api_key id
 * ${API_KEY_ID} ${API_KEY_SECRET}). */
static int expand_env_vars(const char *src, char *dst, size_t cap) {
    size_t di = 0;
    const char *p = src;
    while (*p) {
        if (*p == '$') {
            char name[128];
            size_t ni = 0;
            const char *val;
            int braced = 0;
            p++;
            if (*p == '{') { braced = 1; p++; }
            while (*p && (isalnum((unsigned char)*p) || *p == '_')) {
                if (ni + 1 < sizeof(name)) name[ni++] = *p;
                p++;
            }
            name[ni] = 0;
            if (braced) {
                if (*p != '}') return -1;
                p++;
            }
            if (ni == 0) {
                if (di >= cap) return -1;
                dst[di++] = '$';
                continue;
            }
            val = getenv(name);
            if (!val) val = "";
            while (*val) {
                if (di + 1 >= cap) return -1;
                dst[di++] = *val++;
            }
        } else {
            if (di + 1 >= cap) return -1;
            dst[di++] = *p++;
        }
    }
    if (di >= cap) return -1;
    dst[di] = 0;
    return 0;
}
#include <string.h>
#include <unistd.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

/* ---------- defaults ---------- */

/* Per-site defaults match the historical flat-file defaults; global
 * directives (workers, max_connections) keep their own defaults. */
static void site_defaults(Site *site) {
    memset(site, 0, sizeof(*site));
    strcpy(site->root, "static");
    strcpy(site->index, "index.html");
    site->cache_bytes = 8u * 1024u * 1024u;
    site->cache_file_max = 128u * 1024u;
    site->cache_entries = 512;
    site->cache_revalidate = 1;
    site->cache_max_age = 0;
    site->gzip = 1;
    site->gzip_level = 6;
    site->gzip_min_size = 256;
    site->gzip_max_size = 4u * 1024u * 1024u;
    strcpy(site->gzip_types,
           "text/plain text/html text/css text/javascript "
           "application/javascript application/json application/xml "
           "text/xml image/svg+xml application/wasm "
           "application/manifest+json application/rss+xml "
           "application/atom+xml");
    site->precompressed = 1;
    site->prefer_precompressed = 1;
    site->max_connections = 1024;
    site->header_timeout = 15;
    site->backend_timeout = 30;
    site->keepalive_timeout = 75;
    site->max_requests_per_conn = 0;
    site->send_timeout = 60;
    site->body_timeout = 60;
    site->max_header = 16u * 1024u;
    site->max_body = 1024u * 1024u;
    strcpy(site->tls_alpn, "http/1.1");
    site->tls_min_minor = 2;
    site->tls_tickets = 1;
    site->tls_cert_compression = 0;
    site->tls_verify_client = 0;
    site->tls_client_ca[0] = 0;
    site->quic_idle_timeout = 30;
    site->http2 = 0;
    site->http2_max_streams = 0;
    site->http2_max_header_list = 0;
    site->http2_prior_knowledge = 0;
    site->http2_push = 0;
    site->http2_push_resource_count = 0;
    site->http2_push_line = 0;
    site->http2_line = 0;
    site->http2_prior_knowledge_line = 0;
    site->http2_max_streams_line = 0;
    site->http2_max_header_list_line = 0;
    site->log_level = MF_LOG_INFO;      /* default verbosity */
    site->log_format = MF_LOG_FORMAT_COMMON;
    strcpy(site->api_key_header, "X-API-Key");
    site->signing_max_skew = 300;
    site->proxy_cache_ttl = 0;
    site->proxy_cache_max = 256u * 1024u;
    site->real_ip_header = MF_REAL_IP_XFF;
}

void config_defaults(Config *cfg) {
    /* Only touch the scalar header and the active default site.  Config's
     * inline sites[] array is ~6.8 MiB; zeroing/initializing unused slots
     * would fault those pages into RSS in every worker (and on every
     * reload).  Callers provide zeroed storage (global BSS or anonymous
     * mmap); config_load fills added sites by copying sites[0]. */
    memset(cfg, 0, offsetof(Config, sites));
    cfg->workers = 1;
    cfg->max_connections = 1024;
    cfg->shutdown_grace = 10;
    cfg->admin_listen = 1; /* runtime control on by default */
    cfg->metrics_listen = 0;
    cfg->acme_renew_hook[0] = 0;
    cfg->admin_token[0] = 0;
    cfg->admin_user_count = 0;
    cfg->log_syslog[0] = 0;
    cfg->log_redact_query = 1;
    cfg->log_rotate_size = 0;
    cfg->log_rotate_count = 5;
    cfg->health_interval = 5;
    cfg->health_failures = 8;
    cfg->health_cooldown = 10;
    cfg->passive_failures = 0; /* passive outlier ejection opt-in */
    cfg->passive_cooldown = 30;
    cfg->proxy_tls_verify = 1;
    cfg->proxy_tls_ca[0] = 0;
    cfg->proxy_tls_client_cert[0] = 0;
    cfg->proxy_tls_client_key[0] = 0;
    cfg->lb_policy[0] = 0;
    snprintf(cfg->cache_store, sizeof(cfg->cache_store), "memory");
    cfg->cache_policy[0] = 0;
    cfg->session_store[0] = 0;
    cfg->module_dir_count = 0;
    cfg->module_trust_dir_count = 0;
    cfg->allow_unsigned_modules = 0;
    cfg->require_signed_modules = 0;
    cfg->module_timeout_ms = 5000;
    cfg->module_shm_size = 8u * 1024u * 1024u;
    cfg->audit_log[0] = 0;
    cfg->core_audit = 0;
    cfg->tls_handshake_offload = 2; /* auto: offload external-key handshakes */
    cfg->tls_ktls = 0;
    cfg->offload_threads = 0;       /* auto (2 threads when needed) */
    cfg->mod_block_count = 0;
    site_defaults(&cfg->sites[0]);
    cfg->site_count = 1;
    cfg->site_implicit = 1;
}

/* ---------- helpers ---------- */

static void set_error(char *dst, size_t cap, const char *path, int line,
                      const char *fmt, ...) {
    va_list ap;
    int n = snprintf(dst, cap, "%s:%d: ", path, line);
    if (n < 0 || (size_t)n >= cap) return;
    va_start(ap, fmt);
    vsnprintf(dst + n, cap - (size_t)n, fmt, ap);
    va_end(ap);
}

static int copy_string(char *dst, size_t cap, const char *src) {
    size_t n = strlen(src);
    if (n >= cap) return -1;
    memcpy(dst, src, n + 1);
    return 0;
}

static int parse_size(const char *s, size_t *value) {
    char *end;
    unsigned long long n;
    /* Reject anything that is not a non-negative decimal literal: without
     * this, strtoull() wraps "-1" to ULLONG_MAX (errno stays 0) and a
     * negative size would silently become an "unlimited" limit. */
    if (*s < '0' || *s > '9') return -1;
    errno = 0;
    n = strtoull(s, &end, 10);
    if (errno || end == s || n > SIZE_MAX) return -1;
    if (*end) {
        size_t scale;
        if ((end[0] == 'k' || end[0] == 'K') && !end[1]) scale = 1024;
        else if ((end[0] == 'm' || end[0] == 'M') && !end[1]) scale = 1024 * 1024;
        else if ((end[0] == 'g' || end[0] == 'G') && !end[1]) scale = 1024ULL * 1024 * 1024;
        else return -1;
        if (n > SIZE_MAX / scale) return -1;
        n *= scale;
    }
    *value = (size_t)n;
    return 0;
}

static int parse_uint(const char *s, unsigned max, unsigned *value) {
    size_t n;
    if (parse_size(s, &n) || n > max) return -1;
    *value = (unsigned)n;
    return 0;
}

/* Hostname syntax accepted for backend route addresses: DNS labels of
 * letters/digits/hyphens separated by dots (max 253 bytes). */
static int valid_backend_hostname(const char *h) {
    size_t n = 0, label = 0;
    if (!h || !h[0]) return 0;
    for (; h[n]; n++) {
        unsigned char c = (unsigned char)h[n];
        if (c == '.') {
            if (label == 0 || h[n - 1] == '-') return 0;
            label = 0;
        } else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '-') {
            if (label == 0 && c == '-') return 0;
            if (++label > 63) return 0;
        } else {
            return 0;
        }
        if (n >= 253) return 0;
    }
    return label > 0 && h[n - 1] != '-';
}

int address_parse(const char *text, Address *address) {
    char host[MF_NAME_LEN];
    const char *port_text;
    char *end;
    unsigned long port;
    memset(address, 0, sizeof(*address));
    if (strncmp(text, "unix:", 5) == 0) {
        /* Unix-domain backend socket: "unix:/path/to.sock". */
        size_t len = strlen(text + 5);
        if (!len || len >= sizeof(address->path)) return -1;
#ifdef AF_UNIX
        /* Bound at config time so every consumer can copy into
         * sockaddr_un.sun_path without overflow or silent truncation. */
        if (len + 1 > sizeof(((struct sockaddr_un *)0)->sun_path)) return -1;
#endif
        memcpy(address->path, text + 5, len + 1);
        address->is_unix = 1;
        return 0;
    }
    if (text[0] == '[') {
        const char *close = strchr(text + 1, ']');
        size_t len;
        if (!close || close[1] != ':') return -1;
        len = (size_t)(close - text - 1);
        if (len >= sizeof(host)) return -1;
        memcpy(host, text + 1, len);
        host[len] = 0;
        address->ipv6 = 1;
        port_text = close + 2;
        if (inet_pton(AF_INET6, host, address->v6) != 1) return -1;
    } else {
        const char *colon = strrchr(text, ':');
        size_t len;
        int numeric_dots = 1;
        size_t k;
        if (!colon) return -1;
        len = (size_t)(colon - text);
        if (!len || len >= sizeof(host)) return -1;
        memcpy(host, text, len);
        host[len] = 0;
        port_text = colon + 1;
        if (inet_pton(AF_INET, host, address->v4) != 1) {
            /* Reject malformed dotted-quad literals instead of resolving
             * them; otherwise accept a valid DNS hostname. */
            for (k = 0; k < len; k++) {
                if (!((host[k] >= '0' && host[k] <= '9') || host[k] == '.')) {
                    numeric_dots = 0;
                    break;
                }
            }
            if (numeric_dots || !valid_backend_hostname(host)) return -1;
            address->is_hostname = 1;
            memcpy(address->host, host, len + 1);
        }
    }
    errno = 0;
    port = strtoul(port_text, &end, 10);
    if (errno || end == port_text || *end || !port || port > 65535) return -1;
    address->port = (uint16_t)port;
    return 0;
}

static int address_is_loopback(const Address *a) {
    static const unsigned char v6_lo[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    if (!a || a->is_unix || a->is_hostname) return 0;
    if (a->ipv6) return memcmp(a->v6, v6_lo, 16) == 0;
    return a->v4[0] == 127;
}

int address_equal(const Address *a, const Address *b) {
    if (a->is_unix != b->is_unix) return 0;
    if (a->is_unix) return !strcmp(a->path, b->path);
    if (a->is_hostname || b->is_hostname) {
        return a->is_hostname == b->is_hostname &&
               a->port == b->port &&
               !strcmp(a->host, b->host);
    }
    if (a->ipv6 != b->ipv6) return 0;
    if (a->port != b->port) return 0;
    if (a->ipv6) return !memcmp(a->v6, b->v6, 16);
    return !memcmp(a->v4, b->v4, 4);
}

/* Convert between the full config Address and the compact PoolAddress used
 * for extra proxy upstreams. */
int pool_address_from(const Address *src, PoolAddress *dst) {
    if (!src || !dst) return -1;
    memset(dst, 0, sizeof(*dst));
    memcpy(dst->v4, src->v4, sizeof(dst->v4));
    memcpy(dst->v6, src->v6, sizeof(dst->v6));
    dst->port = src->port;
    dst->ipv6 = src->ipv6 ? 1 : 0;
    dst->is_hostname = src->is_hostname ? 1 : 0;
    dst->is_unix = src->is_unix ? 1 : 0;
    if (src->is_hostname)
        snprintf(dst->host, sizeof(dst->host), "%s", src->host);
    if (src->is_unix) {
        if (strlen(src->path) >= sizeof(dst->path)) return -1;
        strcpy(dst->path, src->path);
    }
    return 0;
}

void pool_address_to(const PoolAddress *src, Address *dst) {
    if (!src || !dst) return;
    memset(dst, 0, sizeof(*dst));
    memcpy(dst->v4, src->v4, sizeof(dst->v4));
    memcpy(dst->v6, src->v6, sizeof(dst->v6));
    dst->port = src->port;
    dst->ipv6 = src->ipv6 ? 1 : 0;
    dst->is_hostname = src->is_hostname ? 1 : 0;
    dst->is_unix = src->is_unix ? 1 : 0;
    if (src->is_hostname)
        snprintf(dst->host, sizeof(dst->host), "%s", src->host);
    if (src->is_unix)
        snprintf(dst->path, sizeof(dst->path), "%s", src->path);
}

static int split_line(char *line, char **words, int max_words) {
    int count = 0;
    char *p = line;
    while (*p) {
        char *start;
        while (isspace((unsigned char)*p)) p++;
        if (!*p || *p == '#') break;
        if (count == max_words) return -1;
        if (*p == '"' || *p == '\'') {
            char quote = *p++;
            char *out = p;
            start = p;
            while (*p && *p != quote) {
                if (*p == '\\' && p[1]) p++;
                *out++ = *p++;
            }
            if (*p != quote) return -1;
            *out = 0;
            p++;
            if (*p && !isspace((unsigned char)*p) && *p != '#') return -1;
        } else {
            start = p;
            while (*p && !isspace((unsigned char)*p) && *p != '#') p++;
        }
        words[count++] = start;
        if (*p == '#') break;
        if (*p) *p++ = 0;
    }
    return count;
}

static int is_absolute(const char *path) {
#ifdef _WIN32
    return path[0] == '/' || path[0] == '\\' ||
           (isalpha((unsigned char)path[0]) && path[1] == ':');
#else
    return path[0] == '/';
#endif
}

/* Make a relative path absolute by joining it with the config file's dir. */
static int resolve_relative(char *field, size_t cap, const char *config_path) {
    char joined[MF_PATH_LEN];
    const char *slash1, *slash2;
    size_t dir_len;
    if (is_absolute(field)) return 0;
    slash1 = strrchr(config_path, '/');
    slash2 = strrchr(config_path, '\\');
    if (!slash1) slash1 = slash2;
    else if (slash2 && slash2 > slash1) slash1 = slash2;
    dir_len = slash1 ? (size_t)(slash1 - config_path + 1) : 0;
    if (dir_len + strlen(field) >= cap) return -1;
    memcpy(joined, config_path, dir_len);
    strcpy(joined + dir_len, field);
    strcpy(field, joined);
    return 0;
}

/* Collapse "." and ".." components in a path (POSIX-style). php-fpm
 * rejects SCRIPT_FILENAME values that still contain ".." components
 * ("Primary script unknown" -> its own "File not found."), so FastCGI
 * script paths must be normalized before they reach a backend.
 * Returns 1 on success (path normalized in place), 0 if the path would
 * escape its root via a leading ".." (caller rejects). */
static int path_normalize(char *path) {
    char tmp[MF_PATH_LEN];
    char *parts[512];
    size_t plens[512];
    size_t np = 0, tmp_len = 0;
    char *p = path;
    int absolute = path[0] == '/';
    while (*p) {
        char *comp = p;
        size_t clen;
        while (*p && *p != '/') p++;
        clen = (size_t)(p - comp);
        if (*p) p++; /* step over the '/' */
        if (clen == 0) continue;                 /* empty component (//) */
        if (clen == 1 && comp[0] == '.') continue; /* "." */
        if (clen == 2 && comp[0] == '.' && comp[1] == '.') {
            if (np == 0) return 0; /* ".." escapes the root */
            np--;
            continue;
        }
        if (np >= sizeof(parts) / sizeof(parts[0])) return 0;
        parts[np] = comp;
        plens[np] = clen;
        np++;
    }
    if (absolute) tmp[tmp_len++] = '/';
    for (size_t i = 0; i < np; i++) {
        if (tmp_len + plens[i] + 1 >= sizeof(tmp)) return 0;
        if (i) tmp[tmp_len++] = '/'; /* separator between components */
        memcpy(tmp + tmp_len, parts[i], plens[i]);
        tmp_len += plens[i];
    }
    tmp[tmp_len] = 0;
    memcpy(path, tmp, tmp_len + 1);
    return 1;
}

/* ---------- parsing context ---------- */

typedef struct {
    Config *cfg;
    const char *path;      /* config file path as given (for errors) */
    char *error;
    size_t error_len;
    int line_no;
    Site *cur;             /* NULL = global scope (flat directives) */
    int in_block;           /* inside a server { } block */
    int block_line;         /* line where the open block started */
    int depth;              /* brace nesting depth */
    int in_module;          /* inside a module <name> { } block */
    unsigned mod_block_idx; /* index into cfg->mod_blocks while in_module */
} Parser;

#define MAX_LISTEN 8

static int parser_fail(Parser *ps, const char *fmt, ...) {
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(ps->error, ps->error_len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= ps->error_len) {
        snprintf(ps->error, ps->error_len, "config error at line %d", ps->line_no);
    }
    return -1;
}

/* Line-numbered failure for TLS directives/validation: "path:line: msg". */
static int parser_fail_at(Parser *ps, int line, const char *fmt, ...) {
    va_list ap;
    int n = snprintf(ps->error, ps->error_len, "%s:%d: ", ps->path, line);
    if (n < 0 || (size_t)n >= ps->error_len) {
        snprintf(ps->error, ps->error_len, "%s:%d: TLS configuration error",
                 ps->path, line);
        return -1;
    }
    va_start(ap, fmt);
    vsnprintf(ps->error + n, ps->error_len - (size_t)n, fmt, ap);
    va_end(ap);
    return -1;
}

/* Adds a listen address to a site; rejects duplicates within the site. */
static int site_add_listen(Site *site, const char *text, int line) {
    Address address;
    unsigned i;
    if (site->listen_count == MAX_LISTEN) return -1;
    if (address_parse(text, &address) || address.is_unix ||
        address.is_hostname) return -1;
    for (i = 0; i < site->listen_count; i++)
        if (address_equal(&site->listen[i], &address)) return -1;
    for (i = 0; i < site->tls_listen_count; i++)
        if (address_equal(&site->tls_listen[i], &address)) return -1;
    site->listen_line[site->listen_count] = line;
    site->listen[site->listen_count++] = address;
    return 0;
}

/* Adds a TLS listen address; TLS and plaintext must not share an address. */
static int site_add_tls_listen(Site *site, const char *text, int line) {
    Address address;
    unsigned i;
    if (site->tls_listen_count == MAX_LISTEN) return -1;
    if (address_parse(text, &address) || address.is_unix ||
        address.is_hostname) return -1;
    for (i = 0; i < site->tls_listen_count; i++)
        if (address_equal(&site->tls_listen[i], &address)) return -1;
    for (i = 0; i < site->listen_count; i++)
        if (address_equal(&site->listen[i], &address)) return -1;
    site->tls_listen_line[site->tls_listen_count] = line;
    site->tls_listen[site->tls_listen_count++] = address;
    return 0;
}

/* Adds a QUIC (UDP) listen address; duplicates within the site rejected.
 * QUIC and TCP address spaces are independent (same port number allowed). */
static int site_add_quic_listen(Site *site, const char *text, int line) {
    Address address;
    unsigned i;
    if (site->quic_listen_count == MAX_LISTEN) return -1;
    if (address_parse(text, &address) || address.is_unix ||
        address.is_hostname) return -1;
    for (i = 0; i < site->quic_listen_count; i++)
        if (address_equal(&site->quic_listen[i], &address)) return -1;
    site->quic_listen_line[site->quic_listen_count] = line;
    site->quic_listen[site->quic_listen_count++] = address;
    return 0;
}

/* Validates a tls_alpn list. Allowed protocols: "h2" and/or "http/1.1".
 * Commas separate multiple entries; each may appear at most once. Advertising
 * only "h2" lets HTTP/1.1-only clients fall back; advertising only
 * "http/1.1" keeps existing behaviour. Duplicate detection is protocol-
 * specific (no two "h2", no two "http/1.1"). If both are present the order
 * "h2,http/1.1" is preferred but "http/1.1,h2" is also accepted. */
static int alpn_list_has(const char *list, const char *proto) {
    size_t plen = strlen(proto);
    const char *p = list;
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t n = comma ? (size_t)(comma - p) : strlen(p);
        if (n == plen && memcmp(p, proto, plen) == 0) return 1;
        if (!comma) break;
        p = comma + 1;
    }
    return 0;
}

static int tls_alpn_validate(const char *list, char *bad, size_t bad_cap) {
    const char *p = list;
    int have_h2 = 0;
    int have_http11 = 0;
    if (!list || !list[0]) {
        snprintf(bad, bad_cap, "empty ALPN protocol list");
        return -1;
    }
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p), i;
        if (!len || len > 255) {
            snprintf(bad, bad_cap, "invalid ALPN protocol length");
            return -1;
        }
        for (i = 0; i < len; i++) {
            unsigned char c = (unsigned char)p[i];
            if (c < 0x21 || c > 0x7e) {
                snprintf(bad, bad_cap, "invalid character in ALPN list");
                return -1;
            }
        }
        /* Accept exactly "h2" (len==2) or "http/1.1" (len==8). */
        if (len == 2 && !memcmp(p, "h2", 2)) {
            if (have_h2) {
                snprintf(bad, bad_cap, "duplicate ALPN protocol \"h2\"");
                return -1;
            }
            have_h2 = 1;
        } else if (len == 8 && !memcmp(p, "http/1.1", 8)) {
            if (have_http11) {
                snprintf(bad, bad_cap, "duplicate ALPN protocol \"http/1.1\"");
                return -1;
            }
            have_http11 = 1;
        } else {
            snprintf(bad, bad_cap, "unsupported ALPN protocol \"%.*s\" "
                     "(only h2 and http/1.1 are available)",
                     (int)len, p);
            return -1;
        }
        if (!comma) break;
        p = comma + 1;
        if (!*p) {
            snprintf(bad, bad_cap, "empty ALPN protocol");
            return -1;
        }
    }
    return 0;
}

/* Adds a server_name; rejects duplicates within the site. Names are
 * lower-cased (RFC 9110: Host is case-insensitive) and the "*.suffix"
 * wildcard flag is set from the normalised text. */
static int site_add_name(Site *site, const char *text) {
    unsigned i;
    SiteName *name;
    if (site->name_count == MF_MAX_NAMES) return -1;
    if (!text[0] || strlen(text) >= MF_NAME_LEN) return -1;
    for (i = 0; i < site->name_count; i++)
        if (!strcasecmp(site->names[i].name, text)) return -1;
    memset(&site->names[site->name_count], 0, sizeof(site->names[0]));
    name = &site->names[site->name_count];
    {
        unsigned j;
        for (j = 0; text[j] && j < MF_NAME_LEN - 1; j++)
            name->name[j] = (char)tolower((unsigned char)text[j]);
        name->name[j] = 0;
    }
    if (name->name[0] == '*' && name->name[1] == '.') name->is_wildcard = 1;
    site->name_count++;
    return 0;
}

static int gw_token_valid(const char *s) {
    size_t i, n = strlen(s);
    if (!n || n >= MF_GW_NAME_LEN) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return 0;
    }
    return 1;
}

static int gw_visible_value(const char *s) {
    size_t i, n = strlen(s);
    if (n >= MF_GW_VALUE_LEN) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f) return 0;
    }
    return 1;
}

static int gw_secret_valid(const char *s) {
    size_t i, n = strlen(s);
    if (!n || n >= MF_GW_SECRET_LEN) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x21 || c > 0x7e) return 0;
    }
    return 1;
}

static int gw_body_value_valid(const char *s) {
    size_t i, n = strlen(s);
    if (n >= MF_GW_BODY_LEN) return 0;
    for (i = 0; i < n; i++)
        if ((unsigned char)s[i] < 0x20 && s[i] != '\t') return 0;
    return 1;
}

/* ---------- directive application ---------- */

/* Directive targets:
 *   global-only:            workers, max_connections
 *   global default, per-site override: root, index, cache_*, header_timeout,
 *                           backend_timeout, max_header, max_body, routes
 *   per-site only:          listen, server_name, default_server, strict_host
 *
 * Flat files (no blocks) keep working: global-scope directives fill the
 * single implicit site; per-site-only directives at global scope are an
 * error with a clear message. */
static int apply_directive(Parser *ps, char **words, int n) {
    Config *cfg = ps->cfg;
    Site *site = ps->cur;

#define FAIL(msg) return parser_fail(ps, "%s", msg)
#define REQUIRE(count) do { if (n != (count)) FAIL("wrong argument count"); } while (0)
#define BAD_VALUE() FAIL("invalid value")
#define NEED_BLOCK() do { if (!site) FAIL("directive not valid outside a server block"); } while (0)

    /* Process-wide directives are only meaningful at global scope. Accepting
     * them inside a server block would silently mutate global state while
     * looking like a per-site setting, so reject them explicitly. */
    if (site) {
        static const char *const global_only[] = {
            "workers", "max_connections", "shutdown_grace", "admin_listen",
            "admin_token", "admin_user", "log_file", "log_syslog", "log_redact_query",
            "metrics_listen", "log_rotate_size", "log_rotate_count",
            "health_check_interval", "health_check_failures",
            "health_check_cooldown", "health_check_path",
            "proxy_passive_failures", "proxy_passive_cooldown",
            "proxy_tls_verify", "proxy_tls_ca",
            "proxy_tls_client_cert", "proxy_tls_client_key",
            "lb_policy", "cache_store", "cache_policy", "session_store",
            "module_dir",
            "module_trust_dir", "allow_unsigned_modules",
            "require_signed_modules", "module_timeout", "module_shm_size",
            "audit_log", "core_audit", "tls_handshake_offload", "tls_ktls", "offload_threads",
            "user", "group", "chroot", "pid_file", "acme_renew_hook", NULL
        };
        int gi;
        for (gi = 0; global_only[gi]; gi++)
            if (!strcmp(words[0], global_only[gi]))
                return parser_fail_at(ps, ps->line_no,
                                      "%s is global-only (outside server blocks)",
                                      words[0]);
    }

    if (!strcmp(words[0], "workers")) {
        REQUIRE(2);
        if (parse_uint(words[1], 256, &cfg->workers)) BAD_VALUE(); /* 0 = auto */
    } else if (!strcmp(words[0], "max_connections")) {
        REQUIRE(2);
        if (parse_uint(words[1], 1048576, &cfg->max_connections) || !cfg->max_connections)
            BAD_VALUE();
    } else if (!strcmp(words[0], "shutdown_grace")) {
        REQUIRE(2);
        if (parse_uint(words[1], 3600, &cfg->shutdown_grace)) BAD_VALUE();
    } else if (!strcmp(words[0], "log_rotate_size")) {
        REQUIRE(2);
        if (parse_size(words[1], &cfg->log_rotate_size)) BAD_VALUE();
    } else if (!strcmp(words[0], "log_rotate_count")) {
        REQUIRE(2);
        if (parse_uint(words[1], 100, &cfg->log_rotate_count) ||
            !cfg->log_rotate_count) BAD_VALUE();
    } else if (!strcmp(words[0], "health_check_interval")) {
        REQUIRE(2);
        if (parse_uint(words[1], 3600, &cfg->health_interval)) BAD_VALUE();
    } else if (!strcmp(words[0], "health_check_failures")) {
        REQUIRE(2);
        if (parse_uint(words[1], 100, &cfg->health_failures) ||
            !cfg->health_failures) BAD_VALUE();
    } else if (!strcmp(words[0], "health_check_cooldown")) {
        REQUIRE(2);
        if (parse_uint(words[1], 3600, &cfg->health_cooldown) ||
            !cfg->health_cooldown) BAD_VALUE();
    } else if (!strcmp(words[0], "health_check_path")) {
        REQUIRE(2);
        if (words[1][0] != '/' || strlen(words[1]) >= sizeof(cfg->health_probe_path))
            BAD_VALUE();
        for (const char *hp = words[1]; *hp; hp++)
            if ((unsigned char)*hp <= 0x20 || (unsigned char)*hp >= 0x7f)
                BAD_VALUE();
        snprintf(cfg->health_probe_path, sizeof(cfg->health_probe_path), "%s", words[1]);
    } else if (!strcmp(words[0], "proxy_passive_failures")) {
        REQUIRE(2);
        if (parse_uint(words[1], 100, &cfg->passive_failures)) BAD_VALUE();
    } else if (!strcmp(words[0], "proxy_passive_cooldown")) {
        REQUIRE(2);
        if (parse_uint(words[1], 3600, &cfg->passive_cooldown) ||
            !cfg->passive_cooldown) BAD_VALUE();
    } else if (!strcmp(words[0], "proxy_tls_verify")) {
        unsigned v;
        REQUIRE(2);
        if (parse_uint(words[1], 1, &v)) BAD_VALUE();
        cfg->proxy_tls_verify = (int)v;
    } else if (!strcmp(words[0], "proxy_tls_ca")) {
        REQUIRE(2);
        if (!words[1][0] ||
            copy_string(cfg->proxy_tls_ca, sizeof(cfg->proxy_tls_ca), words[1]))
            BAD_VALUE();
    } else if (!strcmp(words[0], "proxy_tls_client_cert")) {
        REQUIRE(2);
        if (!words[1][0] ||
            copy_string(cfg->proxy_tls_client_cert,
                        sizeof(cfg->proxy_tls_client_cert), words[1]))
            BAD_VALUE();
    } else if (!strcmp(words[0], "proxy_tls_client_key")) {
        REQUIRE(2);
        if (!words[1][0] ||
            copy_string(cfg->proxy_tls_client_key,
                        sizeof(cfg->proxy_tls_client_key), words[1]))
            BAD_VALUE();
    } else if (!strcmp(words[0], "lb_policy")) {
        size_t li, ln;
        REQUIRE(2);
        ln = strlen(words[1]);
        if (!ln || ln >= sizeof(cfg->lb_policy)) BAD_VALUE();
        for (li = 0; li < ln; li++) {
            unsigned char c = (unsigned char)words[1][li];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-'))
                BAD_VALUE();
        }
        snprintf(cfg->lb_policy, sizeof(cfg->lb_policy), "%s", words[1]);
    } else if (!strcmp(words[0], "cache_store") ||
               !strcmp(words[0], "cache_policy") ||
               !strcmp(words[0], "session_store")) {
        char *dst = !strcmp(words[0], "cache_store") ? cfg->cache_store :
                    (!strcmp(words[0], "cache_policy") ? cfg->cache_policy
                                                       : cfg->session_store);
        size_t li, ln, cap = !strcmp(words[0], "cache_store")
                                 ? sizeof(cfg->cache_store)
                                 : (!strcmp(words[0], "cache_policy")
                                        ? sizeof(cfg->cache_policy)
                                        : sizeof(cfg->session_store));
        REQUIRE(2);
        ln = strlen(words[1]);
        if (!ln || ln >= cap) BAD_VALUE();
        for (li = 0; li < ln; li++) {
            unsigned char c = (unsigned char)words[1][li];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-'))
                BAD_VALUE();
        }
        snprintf(dst, cap, "%s", words[1]);
    } else if (!strcmp(words[0], "module_dir")) {
        REQUIRE(2);
        if (cfg->module_dir_count >= MF_MAX_MODULE_DIRS ||
            !words[1][0] ||
            copy_string(cfg->module_dirs[cfg->module_dir_count],
                        sizeof(cfg->module_dirs[0]), words[1]))
            BAD_VALUE();
        cfg->module_dir_count++;
    } else if (!strcmp(words[0], "module_trust_dir")) {
        REQUIRE(2);
        if (cfg->module_trust_dir_count >= MF_MAX_MODULE_DIRS ||
            !words[1][0] ||
            copy_string(cfg->module_trust_dirs[cfg->module_trust_dir_count],
                        sizeof(cfg->module_trust_dirs[0]), words[1]))
            BAD_VALUE();
        cfg->module_trust_dir_count++;
    } else if (!strcmp(words[0], "require_signed_modules")) {
        unsigned v;
        REQUIRE(2);
        if (parse_uint(words[1], 1, &v)) BAD_VALUE();
        cfg->require_signed_modules = (int)v;
    } else if (!strcmp(words[0], "allow_unsigned_modules")) {
        unsigned v;
        REQUIRE(2);
        if (parse_uint(words[1], 1, &v)) BAD_VALUE();
        cfg->allow_unsigned_modules = (int)v;
    } else if (!strcmp(words[0], "module_timeout")) {
        REQUIRE(2);
        if (parse_uint(words[1], 600000, &cfg->module_timeout_ms) ||
            cfg->module_timeout_ms < 100)
            BAD_VALUE();
    } else if (!strcmp(words[0], "module_shm_size")) {
        size_t v;
        REQUIRE(2);
        if (parse_size(words[1], &v) || v < 4096 || v > (256u * 1024u * 1024u))
            BAD_VALUE();
        cfg->module_shm_size = v;
    } else if (!strcmp(words[0], "audit_log")) {
        REQUIRE(2);
        if (!words[1][0] ||
            copy_string(cfg->audit_log, sizeof(cfg->audit_log), words[1]))
            BAD_VALUE();
    } else if (!strcmp(words[0], "core_audit")) {
        unsigned v;
        REQUIRE(2);
        if (parse_uint(words[1], 1, &v)) BAD_VALUE();
        cfg->core_audit = (int)v;
    } else if (!strcmp(words[0], "tls_handshake_offload")) {
        REQUIRE(2);
        if (!strcmp(words[1], "0") || !strcmp(words[1], "off"))
            cfg->tls_handshake_offload = 0;
        else if (!strcmp(words[1], "1") || !strcmp(words[1], "on"))
            cfg->tls_handshake_offload = 1;
        else if (!strcmp(words[1], "auto"))
            cfg->tls_handshake_offload = 2;
        else
            BAD_VALUE();
    } else if (!strcmp(words[0], "tls_ktls")) {
        REQUIRE(2);
        if (!strcmp(words[1], "1") || !strcmp(words[1], "on"))
            cfg->tls_ktls = 1;
        else if (!strcmp(words[1], "0") || !strcmp(words[1], "off"))
            cfg->tls_ktls = 0;
        else
            BAD_VALUE();
    } else if (!strcmp(words[0], "offload_threads")) {
        REQUIRE(2);
        if (parse_uint(words[1], 32, &cfg->offload_threads))
            BAD_VALUE();
    } else if (!strcmp(words[0], "admin_token")) {
        REQUIRE(2);
        if (strlen(words[1]) >= sizeof(cfg->admin_token)) BAD_VALUE();
        snprintf(cfg->admin_token, sizeof(cfg->admin_token), "%s", words[1]);
    } else if (!strcmp(words[0], "acme_renew_hook")) {
        REQUIRE(2);
        if (copy_string(cfg->acme_renew_hook, sizeof(cfg->acme_renew_hook), words[1])) BAD_VALUE();
    } else if (!strcmp(words[0], "admin_listen")) {
        /* Global scope: runtime control socket path, or "none". */
        REQUIRE(2);
        if (!strcmp(words[1], "none")) {
            cfg->admin_listen = 0;
        } else if (copy_string(cfg->admin_path, sizeof(cfg->admin_path), words[1])) {
            BAD_VALUE();
        } else {
            cfg->admin_listen = 1;
        }
    } else if (!strcmp(words[0], "metrics_listen")) {
        /* Global scope: dedicated loopback-only internal /metrics listener. */
        REQUIRE(2);
        if (!strcmp(words[1], "off") || !strcmp(words[1], "none")) {
            cfg->metrics_listen = 0;
        } else {
            Address ma;
            if (address_parse(words[1], &ma) || ma.is_unix || ma.is_hostname ||
                !address_is_loopback(&ma))
                BAD_VALUE();
            cfg->metrics_addr = ma;
            cfg->metrics_listen = 1;
        }
    } else if (!strcmp(words[0], "admin_user")) {
        /* Named admin socket identities: admin_user <name> <token> [readonly]. */
        unsigned ui;
        size_t ti;
        unsigned char role = 0;
        if (n != 3 && n != 4) FAIL("wrong argument count");
        if (n == 4) {
            if (!strcmp(words[3], "readonly") || !strcmp(words[3], "read"))
                role = 1;
            else if (strcmp(words[3], "admin") && strcmp(words[3], "write"))
                BAD_VALUE();
        }
        if (strlen(words[1]) >= sizeof(cfg->admin_user_names[0]) ||
            strlen(words[2]) >= sizeof(cfg->admin_user_tokens[0]) ||
            cfg->admin_user_count >= MF_MAX_ADMIN_USERS)
            BAD_VALUE();
        for (ti = 0; words[1][ti]; ti++)
            if (!((words[1][ti] >= 'a' && words[1][ti] <= 'z') ||
                  (words[1][ti] >= 'A' && words[1][ti] <= 'Z') ||
                  (words[1][ti] >= '0' && words[1][ti] <= '9') ||
                  words[1][ti] == '_' || words[1][ti] == '-' || words[1][ti] == '.'))
                BAD_VALUE();
        for (ti = 0; words[2][ti]; ti++)
            if ((unsigned char)words[2][ti] < 0x20 || words[2][ti] == 0x7f)
                BAD_VALUE();
        for (ui = 0; ui < cfg->admin_user_count; ui++)
            if (!strcmp(cfg->admin_user_names[ui], words[1]))
                return parser_fail_at(ps, ps->line_no, "duplicate admin_user name: %s", words[1]);
        snprintf(cfg->admin_user_names[cfg->admin_user_count],
                 sizeof(cfg->admin_user_names[0]), "%s", words[1]);
        snprintf(cfg->admin_user_tokens[cfg->admin_user_count],
                 sizeof(cfg->admin_user_tokens[0]), "%s", words[2]);
        cfg->admin_user_roles[cfg->admin_user_count] = role;
        cfg->admin_user_count++;
    } else if (!strcmp(words[0], "log_file")) {
        /* Global scope: append-only log destination (default stderr). */
        if (site) return parser_fail_at(ps, ps->line_no,
                                        "log_file is global-only (outside server blocks)");
        REQUIRE(2);
        if (copy_string(cfg->log_file, sizeof(cfg->log_file), words[1]))
            BAD_VALUE();
    } else if (!strcmp(words[0], "log_syslog")) {
        /* Global scope: syslog forwarding target (off, unix:<path>, udp:<host>:<port>). */
        if (site) return parser_fail_at(ps, ps->line_no,
                                        "log_syslog is global-only (outside server blocks)");
        REQUIRE(2);
        if (strcmp(words[1], "off") && strcmp(words[1], "none") &&
            strncmp(words[1], "unix:", 5) != 0 &&
            strncmp(words[1], "udp:", 4) != 0)
            BAD_VALUE();
        if (!strncmp(words[1], "unix:", 5) && words[1][5] == 0)
            BAD_VALUE();
        if (!strncmp(words[1], "udp:", 4)) {
            const char *hp = words[1] + 4;
            const char *colon = strrchr(hp, ':');
            unsigned port = 0;
            if (!colon || colon == hp || colon[1] == 0 ||
                parse_uint(colon + 1, 65535, &port) || !port)
                BAD_VALUE();
        }
        if (copy_string(cfg->log_syslog, sizeof(cfg->log_syslog), words[1]))
            BAD_VALUE();
        if (!strcmp(cfg->log_syslog, "off") || !strcmp(cfg->log_syslog, "none"))
            cfg->log_syslog[0] = 0;
    } else if (!strcmp(words[0], "log_redact_query")) {
        if (site) return parser_fail_at(ps, ps->line_no,
                                        "log_redact_query is global-only (outside server blocks)");
        REQUIRE(2);
        { unsigned v = 0; if (parse_uint(words[1], 1, &v)) BAD_VALUE(); cfg->log_redact_query = (int)v; }
    } else if (!strcmp(words[0], "user")) {
        if (site) return parser_fail_at(ps, ps->line_no,
                                        "user is global-only (outside server blocks)");
        REQUIRE(2);
        if (!words[1][0] ||
            copy_string(cfg->run_user, sizeof(cfg->run_user), words[1]))
            BAD_VALUE();
        cfg->run_user_line = ps->line_no;
    } else if (!strcmp(words[0], "group")) {
        if (site) return parser_fail_at(ps, ps->line_no,
                                        "group is global-only (outside server blocks)");
        REQUIRE(2);
        if (!words[1][0] ||
            copy_string(cfg->run_group, sizeof(cfg->run_group), words[1]))
            BAD_VALUE();
        cfg->run_group_line = ps->line_no;
    } else if (!strcmp(words[0], "chroot")) {
        if (site) return parser_fail_at(ps, ps->line_no,
                                        "chroot is global-only (outside server blocks)");
        REQUIRE(2);
        if (!words[1][0] ||
            copy_string(cfg->chroot_dir, sizeof(cfg->chroot_dir), words[1]))
            BAD_VALUE();
        cfg->chroot_line = ps->line_no;
    } else if (!strcmp(words[0], "pid_file")) {
        if (site) return parser_fail_at(ps, ps->line_no,
                                        "pid_file is global-only (outside server blocks)");
        REQUIRE(2);
        if (!words[1][0] ||
            copy_string(cfg->pid_file, sizeof(cfg->pid_file), words[1]))
            BAD_VALUE();
        cfg->pid_file_line = ps->line_no;
    } else if (!strcmp(words[0], "listen")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        REQUIRE(2);
        if (site_add_listen(site, words[1], ps->line_no))
            return parser_fail_at(ps, ps->line_no,
                                  "invalid, duplicate or conflicting listen address");
    } else if (!strcmp(words[0], "tls_listen")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "tls_listen expects <address:port>");
        if (site_add_tls_listen(site, words[1], ps->line_no))
            return parser_fail_at(ps, ps->line_no,
                                  "invalid, duplicate or conflicting tls_listen address");
    } else if (!strcmp(words[0], "quic_listen")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "quic_listen expects <address:port>");
        if (site_add_quic_listen(site, words[1], ps->line_no))
            return parser_fail_at(ps, ps->line_no,
                                  "invalid, duplicate or conflicting quic_listen address");
    } else if (!strcmp(words[0], "quic_idle_timeout")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || parse_uint(words[1], 600, &site->quic_idle_timeout) ||
            !site->quic_idle_timeout)
            return parser_fail_at(ps, ps->line_no,
                                  "quic_idle_timeout expects 1..600 seconds");
        site->quic_idle_timeout_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_cert")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "tls_cert expects a file path");
        if (copy_string(site->tls_cert, sizeof(site->tls_cert), words[1]))
            return parser_fail_at(ps, ps->line_no, "tls_cert path is too long");
        site->tls_explicit |= MF_TLS_EXP_CERT;
        site->tls_cert_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_key")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "tls_key expects a file path");
        if (copy_string(site->tls_key, sizeof(site->tls_key), words[1]))
            return parser_fail_at(ps, ps->line_no, "tls_key path is too long");
        site->tls_explicit |= MF_TLS_EXP_KEY;
        site->tls_key_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_crl")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "tls_crl expects a file path");
        if (copy_string(site->tls_crl, sizeof(site->tls_crl), words[1]))
            return parser_fail_at(ps, ps->line_no, "tls_crl path is too long");
        site->tls_explicit |= MF_TLS_EXP_CRL;
        site->tls_crl_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_client_ca")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "tls_client_ca expects a CA bundle path");
        if (copy_string(site->tls_client_ca, sizeof(site->tls_client_ca),
                        words[1]))
            return parser_fail_at(ps, ps->line_no,
                                  "tls_client_ca path is too long");
        site->tls_explicit |= MF_TLS_EXP_CLIENT_CA;
        site->tls_client_ca_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_verify_client")) {
        unsigned mode;
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "tls_verify_client expects 0, 1, optional or required");
        if (!strcmp(words[1], "0") || !strcmp(words[1], "off"))
            mode = 0;
        else if (!strcmp(words[1], "optional"))
            mode = 1;
        else if (!strcmp(words[1], "1") || !strcmp(words[1], "on") ||
                 !strcmp(words[1], "required"))
            mode = 2;
        else
            return parser_fail_at(ps, ps->line_no,
                                  "tls_verify_client expects 0, 1, optional or required");
        site->tls_verify_client = mode;
        site->tls_explicit |= MF_TLS_EXP_VERIFY_CLIENT;
        site->tls_verify_client_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_ocsp_staple")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "tls_ocsp_staple expects a file path");
        if (copy_string(site->tls_ocsp_staple, sizeof(site->tls_ocsp_staple), words[1]))
            return parser_fail_at(ps, ps->line_no,
                                  "tls_ocsp_staple path is too long");
        site->tls_explicit |= MF_TLS_EXP_OCSP;
        site->tls_ocsp_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_min_version")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "tls_min_version expects 1.2 or 1.3");
        if (!strcmp(words[1], "1.2")) site->tls_min_minor = 2;
        else if (!strcmp(words[1], "1.3")) site->tls_min_minor = 3;
        else
            return parser_fail_at(ps, ps->line_no,
                                  "tls_min_version must be 1.2 or 1.3 "
                                  "(TLS below 1.2 is never allowed)");
        site->tls_explicit |= MF_TLS_EXP_MIN_VER;
        site->tls_min_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_alpn")) {
        char bad[160];
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "tls_alpn expects a comma-separated protocol list");
        if (tls_alpn_validate(words[1], bad, sizeof(bad)))
            return parser_fail_at(ps, ps->line_no, "%s", bad);
        if (copy_string(site->tls_alpn, sizeof(site->tls_alpn), words[1]))
            return parser_fail_at(ps, ps->line_no, "tls_alpn list is too long");
        site->tls_explicit |= MF_TLS_EXP_ALPN;
        site->tls_alpn_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_tickets")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || (strcmp(words[1], "0") && strcmp(words[1], "1")))
            return parser_fail_at(ps, ps->line_no,
                                  "tls_tickets expects 0 or 1");
        site->tls_tickets = words[1][0] == '1' ? 1 : 0;
        site->tls_explicit |= MF_TLS_EXP_TICKETS;
        site->tls_tickets_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_cert_compression")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || (strcmp(words[1], "0") && strcmp(words[1], "1")))
            return parser_fail_at(ps, ps->line_no,
                                  "tls_cert_compression expects 0 or 1");
        site->tls_cert_compression = words[1][0] == '1' ? 1 : 0;
        site->tls_explicit |= MF_TLS_EXP_CERT_COMP;
        site->tls_cert_compression_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_cert_pq")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "tls_cert_pq expects a file path");
        if (copy_string(site->tls_cert_pq, sizeof(site->tls_cert_pq), words[1]))
            return parser_fail_at(ps, ps->line_no, "tls_cert_pq path is too long");
        site->tls_explicit |= MF_TLS_EXP_CERT_PQ;
        site->tls_cert_pq_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_key_pq")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "tls_key_pq expects a file path");
        if (copy_string(site->tls_key_pq, sizeof(site->tls_key_pq), words[1]))
            return parser_fail_at(ps, ps->line_no, "tls_key_pq path is too long");
        site->tls_explicit |= MF_TLS_EXP_KEY_PQ;
        site->tls_key_pq_line = ps->line_no;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "tls_sct")) {
        return parser_fail_at(ps, ps->line_no,
                              "tls_sct (certificate transparency) is not "
                              "supported by this build");
    } else if (!strcmp(words[0], "tls_early_data")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || (strcmp(words[1], "0") && strcmp(words[1], "1")))
            return parser_fail_at(ps, ps->line_no,
                                  "tls_early_data expects 0 or 1");
        site->tls_early_data = words[1][0] == '1' ? 1 : 0;
        site->tls_early_data_line = ps->line_no;
        site->tls_explicit |= MF_TLS_EXP_EARLY_DATA;
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "early-hints")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        if (n != 2 || (strcmp(words[1], "0") && strcmp(words[1], "1")))
            return parser_fail_at(ps, ps->line_no,
                                  "early-hints expects 0 or 1");
        site->early_hints = !strcmp(words[1], "1");
    } else if (!strcmp(words[0], "early_hint")) {
        size_t k;
        if (!site) site = &cfg->sites[0];
        REQUIRE(2);
        if (!words[1][0] || strlen(words[1]) >= sizeof(site->early_hint[0]) ||
            site->early_hint_count >= 8) BAD_VALUE();
        for (k = 0; words[1][k]; k++) {
            unsigned char c = (unsigned char)words[1][k];
            if (c < 0x20 || c == 0x7f) BAD_VALUE();
        }
        strcpy(site->early_hint[site->early_hint_count], words[1]);
        site->early_hint_count++;
        site->early_hint_line = ps->line_no;
    } else if (!strcmp(words[0], "redirect")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "redirect expects a URL");
        if (copy_string(site->redirect_url, sizeof(site->redirect_url), words[1]))
            return parser_fail_at(ps, ps->line_no, "redirect URL is too long");
        site->redirect_line = ps->line_no;
    } else if (!strcmp(words[0], "return")) {
        char *end = NULL;
        long code;
        if (!site) site = &cfg->sites[0];
        if (n < 2 || n > 3)
            return parser_fail_at(ps, ps->line_no,
                                  "return expects <status> [url|text]");
        errno = 0;
        code = strtol(words[1], &end, 10);
        if (errno || !end || *end || code < 200 || code > 599)
            return parser_fail_at(ps, ps->line_no,
                                  "return status must be 200..599");
        site->return_code = (int)code;
        site->return_arg[0] = 0;
        if (n == 3 &&
            copy_string(site->return_arg, sizeof(site->return_arg), words[2]))
            return parser_fail_at(ps, ps->line_no, "return value is too long");
        site->return_line = ps->line_no;
    } else if (!strcmp(words[0], "expires")) {
        unsigned long long v;
        unsigned long long mult = 1;
        char *end = NULL;
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !words[1][0])
            return parser_fail_at(ps, ps->line_no,
                                  "expires expects a duration (e.g. 1h, 30d, off)");
        if (!strcmp(words[1], "off") || !strcmp(words[1], "epoch")) {
            site->cache_max_age = 0;
        } else {
            errno = 0;
            v = strtoull(words[1], &end, 10);
            if (errno || end == words[1] || v > 31536000ULL)
                return parser_fail_at(ps, ps->line_no,
                                      "expires expects a non-negative duration");
            if (*end) {
                if (end[1])
                    return parser_fail_at(ps, ps->line_no,
                                          "expires unit must be s, m, h, d or w");
                switch (*end) {
                case 's': mult = 1; break;
                case 'm': mult = 60; break;
                case 'h': mult = 3600; break;
                case 'd': mult = 86400; break;
                case 'w': mult = 604800; break;
                default:
                    return parser_fail_at(ps, ps->line_no,
                                          "expires unit must be s, m, h, d or w");
                }
            }
            if (v > 31536000ULL / mult)
                return parser_fail_at(ps, ps->line_no,
                                      "expires duration is too large");
            site->cache_max_age = (unsigned)(v * mult);
        }
    } else if (!strcmp(words[0], "alias")) {
        if (!site) site = &cfg->sites[0];
        if (n != 3 || words[1][0] != '/' || !words[2][0])
            return parser_fail_at(ps, ps->line_no,
                                  "alias expects </url-prefix> <directory>");
        if (site->alias_count >= 4)
            return parser_fail_at(ps, ps->line_no,
                                  "too many alias entries (max 4)");
        if (copy_string(site->alias_prefix[site->alias_count],
                        sizeof(site->alias_prefix[0]), words[1]) ||
            copy_string(site->alias_path[site->alias_count],
                        sizeof(site->alias_path[0]), words[2]))
            return parser_fail_at(ps, ps->line_no, "alias value is too long");
        site->alias_count++;
    } else if (!strcmp(words[0], "try_files")) {
        int k;
        if (!site) site = &cfg->sites[0];
        if (n < 2)
            return parser_fail_at(ps, ps->line_no,
                                  "try_files expects at least one candidate");
        for (k = 1; k < n; k++) {
            if (site->try_files_count >= 8)
                return parser_fail_at(ps, ps->line_no,
                                      "too many try_files candidates (max 8)");
            if (words[k][0] == '=') {
                char *end = NULL;
                long st;
                errno = 0;
                st = strtol(words[k] + 1, &end, 10);
                if (errno || !end || *end || st < 300 || st > 599)
                    return parser_fail_at(ps, ps->line_no,
                                          "try_files fallback must be a URI or =NNN (300..599)");
            } else if (words[k][0] != '/') {
                return parser_fail_at(ps, ps->line_no,
                                      "try_files candidates must start with / or =");
            }
            if (copy_string(site->try_files[site->try_files_count],
                            sizeof(site->try_files[0]), words[k]))
                return parser_fail_at(ps, ps->line_no,
                                      "try_files value is too long");
            site->try_files_count++;
        }
    } else if (!strcmp(words[0], "rewrite")) {
        if (!site) site = &cfg->sites[0];
        if (n != 3 || words[1][0] != '/' || words[2][0] != '/')
            return parser_fail_at(ps, ps->line_no,
                                  "rewrite expects </prefix> </replacement>");
        if (site->rewrite_count >= 4)
            return parser_fail_at(ps, ps->line_no,
                                  "too many rewrite rules (max 4)");
        if (copy_string(site->rewrite_from[site->rewrite_count],
                        sizeof(site->rewrite_from[0]), words[1]) ||
            copy_string(site->rewrite_to[site->rewrite_count],
                        sizeof(site->rewrite_to[0]), words[2]))
            return parser_fail_at(ps, ps->line_no, "rewrite value is too long");
        site->rewrite_count++;
    } else if (!strcmp(words[0], "proxy_cache")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2) return parser_fail_at(ps, ps->line_no,
                                          "proxy_cache expects <ttl-seconds> (0 disables)");
        if (parse_uint(words[1], 86400, &site->proxy_cache_ttl)) BAD_VALUE();
    } else if (!strcmp(words[0], "proxy_cache_max")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || parse_size(words[1], &site->proxy_cache_max) ||
            site->proxy_cache_max < 1024) BAD_VALUE();
    } else if (!strcmp(words[0], "acme_challenge")) {
        if (!site) site = &cfg->sites[0];
        if (n != 3) return parser_fail_at(ps, ps->line_no, "acme_challenge expects <token> <keyauth>");
        if (site->acme_challenge_count >= 8) return parser_fail_at(ps, ps->line_no, "too many acme_challenge");
        snprintf(site->acme_challenge_token[site->acme_challenge_count], 128, "%s", words[1]);
        snprintf(site->acme_challenge_keyauth[site->acme_challenge_count], 256, "%s", words[2]);
        site->acme_challenge_count++;
    } else if (!strcmp(words[0], "acme_challenge_dir")) {
        if (!site) site = &cfg->sites[0];
        REQUIRE(2);
        if (copy_string(site->acme_challenge_dir, sizeof(site->acme_challenge_dir),
                        words[1])) BAD_VALUE();
    } else if (!strcmp(words[0], "max_requests_per_conn")) {
        if (!site) site = &cfg->sites[0];
        REQUIRE(2);
        if (parse_uint(words[1], 1000000, &site->max_requests_per_conn)) BAD_VALUE();
    } else if (!strcmp(words[0], "health_path") ||
               !strcmp(words[0], "metrics_path")) {
        int is_health = words[0][0] == 'h';
        size_t k;
        char *dst = is_health ? site ? site->health_path : cfg->sites[0].health_path
                              : site ? site->metrics_path : cfg->sites[0].metrics_path;
        Site *tgt = site ? site : &cfg->sites[0];
        if (n != 2 || !words[1][0] || words[1][0] != '/' ||
            strlen(words[1]) >= MF_PATH_LEN)
            return parser_fail_at(ps, ps->line_no,
                                  "%s expects an absolute path starting with /",
                                  words[0]);
        for (k = 0; words[1][k]; k++) {
            unsigned char ch = (unsigned char)words[1][k];
            if (ch < 0x21 || ch > 0x7e || ch == '?' || ch == '#')
                return parser_fail_at(ps, ps->line_no,
                                      "invalid character in %s", words[0]);
        }
        memcpy(dst, words[1], strlen(words[1]) + 1);
        if (is_health) tgt->health_path_line = ps->line_no;
        else tgt->metrics_path_line = ps->line_no;
    } else if (!strcmp(words[0], "log_level")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "log_level expects silent|error|warn|info|debug");
        MfLogLevel lvl;
        if (mf_log_level_parse(words[1], &lvl))
            return parser_fail_at(ps, ps->line_no,
                                  "unknown log level: %s", words[1]);
        site->log_level = (unsigned)lvl;
    } else if (!strcmp(words[0], "log_format")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "log_format expects common|json");
        MfLogFormat fmt;
        if (mf_log_format_parse(words[1], &fmt))
            return parser_fail_at(ps, ps->line_no,
                                  "unknown log format: %s", words[1]);
        site->log_format = (unsigned)fmt;
    } else if (!strcmp(words[0], "tenant_label")) {
        if (!site) site = &cfg->sites[0];
        size_t ti;
        if (n != 2 || !words[1][0] || strlen(words[1]) >= sizeof(site->tenant_label))
            BAD_VALUE();
        for (ti = 0; words[1][ti]; ti++) {
            unsigned char ch = (unsigned char)words[1][ti];
            if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' ||
                  ch == '.' || ch == ':'))
                BAD_VALUE();
        }
        snprintf(site->tenant_label, sizeof(site->tenant_label), "%s", words[1]);
    } else if (!strcmp(words[0], "tls_ech_config") ||
               !strcmp(words[0], "tls_ech_key")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "%s expects a file path", words[0]);
        if (!strcmp(words[0], "tls_ech_key")) {
            if (copy_string(site->tls_ech_key, sizeof(site->tls_ech_key),
                            words[1]))
                return parser_fail_at(ps, ps->line_no,
                                      "tls_ech_key path is too long");
            site->tls_ech_key_line = ps->line_no;
            site->tls_explicit |= MF_TLS_EXP_ECH_KEY;
        } else {
            if (copy_string(site->tls_ech_config,
                            sizeof(site->tls_ech_config), words[1]))
                return parser_fail_at(ps, ps->line_no,
                                      "tls_ech_config path is too long");
            site->tls_ech_config_line = ps->line_no;
            site->tls_explicit |= MF_TLS_EXP_ECH_CONFIG;
        }
        if (!site->tls_first_line) site->tls_first_line = ps->line_no;
    } else if (!strcmp(words[0], "http2")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "http2 expects 1 or 0");
        if (!strcmp(words[1], "1")) {
            site->http2 = 1;
        } else if (!strcmp(words[1], "0")) {
            site->http2 = 0;
        } else {
            return parser_fail_at(ps, ps->line_no,
                                  "http2 expects 1 or 0");
        }
        site->http2_line = ps->line_no;
    } else if (!strcmp(words[0], "http2_max_streams")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        REQUIRE(2);
        if (parse_uint(words[1], 8192, &site->http2_max_streams) || !site->http2_max_streams)
            return parser_fail_at(ps, ps->line_no,
                                  "http2_max_streams expects 1..8192");
        site->http2_max_streams_line = ps->line_no;
    } else if (!strcmp(words[0], "http2_max_header_list")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        REQUIRE(2);
        if (parse_size(words[1], &site->http2_max_header_list) || !site->http2_max_header_list)
            return parser_fail_at(ps, ps->line_no,
                                  "http2_max_header_list expects positive size");
        site->http2_max_header_list_line = ps->line_no;
    } else if (!strcmp(words[0], "http2_prior_knowledge")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        if (n != 2)
            return parser_fail_at(ps, ps->line_no,
                                  "http2_prior_knowledge expects 1 or 0");
        site->http2_prior_knowledge_line = ps->line_no;
        if (!strcmp(words[1], "1")) {
            site->http2_prior_knowledge = 1;
        } else if (!strcmp(words[1], "0")) {
            site->http2_prior_knowledge = 0;
        } else {
            return parser_fail_at(ps, ps->line_no,
                                  "http2_prior_knowledge expects 1 or 0");
        }
    } else if (!strcmp(words[0], "http2_push")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no, "http2_push expects 1 or 0");
        site->http2_push_line = ps->line_no;
        if (!strcmp(words[1], "1")) site->http2_push = 1;
        else if (!strcmp(words[1], "0")) site->http2_push = 0;
        else return parser_fail_at(ps, ps->line_no, "http2_push expects 1 or 0");
    } else if (!strcmp(words[0], "http2_push_resource")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no, "http2_push_resource expects <path>");
        if (site->http2_push_resource_count >= 8)
            return parser_fail_at(ps, ps->line_no, "too many http2_push_resource");
        if (words[1][0] != '/')
            return parser_fail_at(ps, ps->line_no, "http2_push_resource must start with /");
        snprintf(site->http2_push_resource[site->http2_push_resource_count],
                 MF_PATH_LEN, "%s", words[1]);
        site->http2_push_resource_count++;
    } else if (!strcmp(words[0], "server_name")) {
        NEED_BLOCK();
        REQUIRE(2);
        if (site_add_name(site, words[1])) BAD_VALUE();
    } else if (!strcmp(words[0], "default_server")) {
        NEED_BLOCK();
        REQUIRE(1);
        {
            unsigned i;
            for (i = 0; i < site->name_count; i++) site->names[i].is_default = 0;
            if (site->name_count) {
                site->names[0].is_default = 1;
            } else {
                /* No server_name yet: mark the site itself as default by
                 * storing a sentinel empty name (validated later). */
                memset(&site->names[0], 0, sizeof(site->names[0]));
                site->names[0].is_default = 1;
                site->name_count = 1;
            }
        }
    } else if (!strcmp(words[0], "strict_host")) {
        if (!site) site = &cfg->sites[0]; /* flat file: implicit site */
        REQUIRE(2);
        {
            unsigned v;
            if (parse_uint(words[1], 1, &v)) BAD_VALUE();
            site->strict_host = (int)v;
        }
    } else if (!strcmp(words[0], "root")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (copy_string(site->root, sizeof(site->root), words[1])) BAD_VALUE();
    } else if (!strcmp(words[0], "index")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (!words[1][0] || strchr(words[1], '/') || strchr(words[1], '\\') ||
            copy_string(site->index, sizeof(site->index), words[1])) BAD_VALUE();
    } else if (!strcmp(words[0], "deny_ip")) {
        unsigned char bin[16];
        char *dst, spec[64];
        const char *slash;
        int prefix = -1, family_bits = 0;
        if (!site) site = &cfg->sites[0];
        if (n != 2) return parser_fail_at(ps, ps->line_no, "deny_ip expects <ip>[/<prefix>]");
        if (site->deny_ip_count >= 8) return parser_fail_at(ps, ps->line_no, "too many deny_ip");
        if (strlen(words[1]) >= sizeof(spec))
            return parser_fail_at(ps, ps->line_no, "deny_ip expects a valid IPv4/IPv6 literal or CIDR prefix");
        strcpy(spec, words[1]);
        slash = strchr(spec, '/');
        if (slash) {
            char *end = NULL;
            long pv;
            if (slash == spec) return parser_fail_at(ps, ps->line_no, "deny_ip: missing address before '/'");
            *((char *)slash) = 0;
            errno = 0;
            pv = strtol(slash + 1, &end, 10);
            if (errno || !end || *end || end == slash + 1 || pv < 0 || pv > 128)
                return parser_fail_at(ps, ps->line_no, "deny_ip: invalid CIDR prefix length");
            prefix = (int)pv;
        }
        dst = site->deny_ips[site->deny_ip_count];
        /* Validate and canonicalize the address so deny_ip catches typos at
         * startup instead of silently never matching, and so equivalent
         * IPv6 spellings compare equal to the peer address string. */
        if (inet_pton(AF_INET, spec, bin) == 1) {
            family_bits = 32;
            if (!inet_ntop(AF_INET, bin, dst, 48))
                return parser_fail_at(ps, ps->line_no, "deny_ip expects a valid IPv4/IPv6 literal");
        } else if (inet_pton(AF_INET6, spec, bin) == 1) {
            family_bits = 128;
            if (!inet_ntop(AF_INET6, bin, dst, 48))
                return parser_fail_at(ps, ps->line_no, "deny_ip expects a valid IPv4/IPv6 literal");
        } else {
            return parser_fail_at(ps, ps->line_no, "deny_ip expects a valid IPv4/IPv6 literal");
        }
        if (prefix >= 0) {
            if (prefix > family_bits) return parser_fail_at(ps, ps->line_no, "deny_ip: CIDR prefix too long for address family");
            {
                size_t dl = strlen(dst);
                snprintf(dst + dl, 48 - dl, "/%d", prefix);
            }
        }
        site->deny_ip_count++;
    } else if (!strcmp(words[0], "trusted_proxies")) {
        unsigned ti;
        if (!site) site = &cfg->sites[0];
        if (n < 2) return parser_fail_at(ps, ps->line_no, "trusted_proxies expects <ip|cidr> [<ip|cidr> ...]");
        for (ti = 1; ti < (unsigned)n; ti++) {
            unsigned char bin[16];
            char *dst, spec[64];
            const char *slash;
            int prefix = -1, family_bits = 0;
            if (site->trusted_proxy_count >= 16)
                return parser_fail_at(ps, ps->line_no, "too many trusted_proxies entries (max 16)");
            if (strlen(words[ti]) >= sizeof(spec))
                return parser_fail_at(ps, ps->line_no, "trusted_proxies expects a valid IPv4/IPv6 literal or CIDR prefix");
            strcpy(spec, words[ti]);
            slash = strchr(spec, '/');
            if (slash) {
                char *end = NULL;
                long pv;
                if (slash == spec)
                    return parser_fail_at(ps, ps->line_no, "trusted_proxies: missing address before '/'");
                *((char *)slash) = 0;
                errno = 0;
                pv = strtol(slash + 1, &end, 10);
                if (errno || !end || *end || end == slash + 1 || pv < 0 || pv > 128)
                    return parser_fail_at(ps, ps->line_no, "trusted_proxies: invalid CIDR prefix length");
                prefix = (int)pv;
            }
            dst = site->trusted_proxies[site->trusted_proxy_count];
            if (inet_pton(AF_INET, spec, bin) == 1) {
                family_bits = 32;
                if (!inet_ntop(AF_INET, bin, dst, 48))
                    return parser_fail_at(ps, ps->line_no, "trusted_proxies expects a valid IPv4/IPv6 literal");
            } else if (inet_pton(AF_INET6, spec, bin) == 1) {
                family_bits = 128;
                if (!inet_ntop(AF_INET6, bin, dst, 48))
                    return parser_fail_at(ps, ps->line_no, "trusted_proxies expects a valid IPv4/IPv6 literal");
            } else {
                return parser_fail_at(ps, ps->line_no, "trusted_proxies expects a valid IPv4/IPv6 literal or CIDR prefix");
            }
            if (prefix >= 0) {
                size_t dl;
                if (prefix > family_bits)
                    return parser_fail_at(ps, ps->line_no, "trusted_proxies: CIDR prefix too long for address family");
                dl = strlen(dst);
                snprintf(dst + dl, 64 - dl, "/%d", prefix);
            }
            site->trusted_proxy_count++;
        }
        site->trusted_proxies_line = ps->line_no;
    } else if (!strcmp(words[0], "real_ip_header")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2)
            return parser_fail_at(ps, ps->line_no, "real_ip_header expects x-forwarded-for, x-real-ip, forwarded or off");
        if (!strcasecmp(words[1], "x-forwarded-for") || !strcasecmp(words[1], "xff")) {
            site->real_ip_header = MF_REAL_IP_XFF;
        } else if (!strcasecmp(words[1], "x-real-ip")) {
            site->real_ip_header = MF_REAL_IP_XREAL;
        } else if (!strcasecmp(words[1], "forwarded")) {
            site->real_ip_header = MF_REAL_IP_FORWARDED;
        } else if (!strcasecmp(words[1], "off")) {
            site->real_ip_header = MF_REAL_IP_OFF;
        } else {
            return parser_fail_at(ps, ps->line_no, "real_ip_header expects x-forwarded-for, x-real-ip, forwarded or off");
        }
        site->real_ip_header_line = ps->line_no;
    } else if (!strcmp(words[0], "deny_path")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2) return parser_fail_at(ps, ps->line_no, "deny_path expects <prefix>");
        if (site->deny_path_count >= 8) return parser_fail_at(ps, ps->line_no, "too many deny_path");
        snprintf(site->deny_paths[site->deny_path_count++], MF_NAME_LEN, "%s", words[1]);
    } else if (!strcmp(words[0], "route_mirror")) {
        unsigned i, found = 0;
        Address a;
        if (!site) site = &cfg->sites[0];
        if (n != 3) return parser_fail_at(ps, ps->line_no, "route_mirror expects <prefix> <address>");
        if (address_parse(words[2], &a) != 0) return parser_fail_at(ps, ps->line_no, "bad mirror address");
        for (i = 0; i < site->route_count; i++) {
            if (!strcmp(site->routes[i].prefix, words[1])) {
                site->routes[i].mirror = a;
                site->routes[i].has_mirror = 1;
                found = 1;
                break;
            }
        }
        if (!found) return parser_fail_at(ps, ps->line_no, "route_mirror: no such route prefix");
    } else if (!strcmp(words[0], "route_rate_limit")) {
        unsigned i, found = 0;
        if (!site) site = &cfg->sites[0];
        if (n != 4) return parser_fail_at(ps, ps->line_no, "route_rate_limit expects <prefix> <limit> <window>");
        for (i = 0; i < site->route_count; i++) {
            if (!strcmp(site->routes[i].prefix, words[1])) {
                unsigned lim, win;
                if (parse_uint(words[2], 1000000, &lim) || !lim) return parser_fail_at(ps, ps->line_no, "bad limit");
                if (parse_uint(words[3], 86400, &win) || !win) return parser_fail_at(ps, ps->line_no, "bad window");
                site->routes[i].rl_limit = lim;
                site->routes[i].rl_window = win;
                site->routes[i].rl_enabled = 1;
                found = 1;
                break;
            }
        }
        if (!found) return parser_fail_at(ps, ps->line_no, "route_rate_limit: no such route prefix");
    } else if (!strcmp(words[0], "error_page")) {
        MfErrorPage *ep;
        int st;
        char *end;
        if (!site) site = &cfg->sites[0];
        if (n != 3) return parser_fail_at(ps, ps->line_no,
                                          "error_page expects <status> <path>");
        errno = 0;
        st = (int)strtol(words[1], &end, 10);
        if (errno || *end || st < 400 || st > 599)
            return parser_fail_at(ps, ps->line_no, "error_page status must be 4xx/5xx");
        if (site->error_page_count >= 8)
            return parser_fail_at(ps, ps->line_no, "too many error_page entries");
        if (words[2][0] != '/')
            return parser_fail_at(ps, ps->line_no, "error_page path must start with /");
        ep = &site->error_pages[site->error_page_count++];
        ep->status = st;
        snprintf(ep->path, sizeof(ep->path), "%s", words[2]);
    } else if (!strcmp(words[0], "use_as_dictionary")) {
        DictRule *d;
        size_t k, ul, ml, il;
        if (!site) site = &cfg->sites[0];
        if (n != 3 && n != 4)
            return parser_fail_at(ps, ps->line_no, "use_as_dictionary expects <dict_url> <match_pattern> [id]");
        if (site->dict_rule_count >= MF_MAX_DICT_RULES)
            return parser_fail_at(ps, ps->line_no, "too many use_as_dictionary rules (max 4 per site)");
        d = &site->dict_rules[site->dict_rule_count];
        ul = strlen(words[1]);
        ml = strlen(words[2]);
        if (!ul || ul >= sizeof(d->url) || words[1][0] != '/')
            return parser_fail_at(ps, ps->line_no, "use_as_dictionary URL must start with '/' and fit buffer");
        if (!ml || ml >= sizeof(d->match) || words[2][0] != '/')
            return parser_fail_at(ps, ps->line_no, "use_as_dictionary match pattern must start with '/'");
        /* Same-origin URL pathname pattern without regex groups (RFC 9842 §2.1.1). */
        for (k = 0; k < ml; k++) {
            unsigned char c = (unsigned char)words[2][k];
            if (c < 0x21 || c > 0x7e || c == '"' || c == '\\' || c == '(' ||
                c == ')' || c == '[' || c == ']' || c == '?' || c == '+' ||
                c == ':' || c == '{' || c == '}')
                return parser_fail_at(ps, ps->line_no, "use_as_dictionary match pattern must not use regex/regexp-group syntax");
        }
        for (k = 0; k < ul; k++) {
            unsigned char c = (unsigned char)words[1][k];
            if (c < 0x21 || c > 0x7e || c == '<' || c == '>' || c == '"')
                return parser_fail_at(ps, ps->line_no, "use_as_dictionary URL has invalid characters");
        }
        strcpy(d->url, words[1]);
        strcpy(d->match, words[2]);
        d->id[0] = 0;
        if (n == 4) {
            il = strlen(words[3]);
            if (!il || il >= sizeof(d->id))
                return parser_fail_at(ps, ps->line_no, "use_as_dictionary id must be 1..1024 characters");
            for (k = 0; k < il; k++) {
                unsigned char c = (unsigned char)words[3][k];
                if (c < 0x20 || c > 0x7e)
                    return parser_fail_at(ps, ps->line_no, "use_as_dictionary id must be printable ASCII");
            }
            strcpy(d->id, words[3]);
        }
        site->dict_rule_count++;
    } else if (!strcmp(words[0], "gzip")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || (strcmp(words[1], "0") && strcmp(words[1], "1"))) BAD_VALUE();
        site->gzip = words[1][0] == '1';
    } else if (!strcmp(words[0], "precompressed") || !strcmp(words[0], "gzip_static")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || (strcmp(words[1], "0") && strcmp(words[1], "1"))) BAD_VALUE();
        site->precompressed = words[1][0] == '1';
    } else if (!strcmp(words[0], "prefer_precompressed")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || (strcmp(words[1], "0") && strcmp(words[1], "1"))) BAD_VALUE();
        site->prefer_precompressed = words[1][0] == '1';
    } else if (!strcmp(words[0], "gzip_level")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || parse_uint(words[1], 9, &site->gzip_level) || !site->gzip_level) BAD_VALUE();
    } else if (!strcmp(words[0], "gzip_min_size")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || parse_size(words[1], &site->gzip_min_size)) BAD_VALUE();
    } else if (!strcmp(words[0], "gzip_max_size")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || parse_size(words[1], &site->gzip_max_size)) BAD_VALUE();
    } else if (!strcmp(words[0], "gzip_types") || !strcmp(words[0], "mime_gzip_types")) {
        size_t k, used = 0;
        if (!site) site = &cfg->sites[0];
        if (n < 2) FAIL("gzip_types expects at least one MIME type");
        site->gzip_types[0] = 0;
        for (k = 1; k < (size_t)n; k++) {
            size_t wl = strlen(words[k]), j;
            if (!wl || used + wl + 2 >= sizeof(site->gzip_types)) BAD_VALUE();
            for (j = 0; j < wl; j++) {
                unsigned char ch = (unsigned char)words[k][j];
                if (ch <= 0x20 || ch >= 0x7f || ch == ';' || ch == ',') BAD_VALUE();
            }
            if (used) site->gzip_types[used++] = ' ';
            memcpy(site->gzip_types + used, words[k], wl);
            used += wl;
            site->gzip_types[used] = 0;
        }
    } else if (!strcmp(words[0], "cache_size")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (parse_size(words[1], &site->cache_bytes)) BAD_VALUE();
    } else if (!strcmp(words[0], "cache_file_max")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (parse_size(words[1], &site->cache_file_max)) BAD_VALUE();
    } else if (!strcmp(words[0], "cache_entries")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (parse_uint(words[1], 1048576, &site->cache_entries)) BAD_VALUE();
    } else if (!strcmp(words[0], "cache_revalidate")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (parse_uint(words[1], 86400, &site->cache_revalidate)) BAD_VALUE();
    } else if (!strcmp(words[0], "cache_max_age")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (parse_uint(words[1], 31536000, &site->cache_max_age)) BAD_VALUE();
    } else if (!strcmp(words[0], "header_timeout") || !strcmp(words[0], "backend_timeout") ||
               !strcmp(words[0], "keepalive_timeout") || !strcmp(words[0], "send_timeout") ||
               !strcmp(words[0], "body_timeout")) {
        unsigned *target;
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (!strcmp(words[0], "header_timeout")) target = &site->header_timeout;
        else if (!strcmp(words[0], "body_timeout")) target = &site->body_timeout;
        else if (!strcmp(words[0], "keepalive_timeout")) target = &site->keepalive_timeout;
        else if (!strcmp(words[0], "send_timeout")) target = &site->send_timeout;
        else target = &site->backend_timeout;
        if (parse_uint(words[1], 86400, target) || !*target) BAD_VALUE();
    } else if (!strcmp(words[0], "max_header")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (parse_size(words[1], &site->max_header) || site->max_header < 1024) BAD_VALUE();
    } else if (!strcmp(words[0], "max_body")) {
        REQUIRE(2);
        if (!site) site = &cfg->sites[0];
        if (parse_size(words[1], &site->max_body)) BAD_VALUE();
    } else if (!strcmp(words[0], "api_auth")) {
        unsigned v;
        if (!site) site = &cfg->sites[0];
        if (n != 2 || parse_uint(words[1], 1, &v)) BAD_VALUE();
        site->api_auth = (int)v;
        site->api_auth_line = ps->line_no;
    } else if (!strcmp(words[0], "api_key")) {
        MfApiKey *k;
        if (!site) site = &cfg->sites[0];
        if (n != 3) return parser_fail_at(ps, ps->line_no,
                                          "api_key expects <id> <secret>");
        if (site->api_key_count >= MF_MAX_API_KEYS)
            return parser_fail_at(ps, ps->line_no, "too many api_key entries");
        if (!gw_token_valid(words[1]) || !gw_secret_valid(words[2]))
            return parser_fail_at(ps, ps->line_no, "invalid api_key id or secret");
        k = &site->api_keys[site->api_key_count];
        memset(k, 0, sizeof(*k));
        snprintf(k->id, sizeof(k->id), "%s", words[1]);
        if (expand_env_vars(words[2], k->secret, sizeof(k->secret)) != 0)
            return parser_fail_at(ps, ps->line_no, "api_key secret too long");
        /* expand_env_vars() maps unset variables to "", so re-validate the
         * expanded secret: an empty secret would let any client present the
         * matching key id with a blank secret (auth fail-open). */
        if (!gw_secret_valid(k->secret))
            return parser_fail_at(ps, ps->line_no,
                                  "api_key secret invalid or empty after "
                                  "environment expansion");
        k->line = ps->line_no;
        site->api_key_count++;
    } else if (!strcmp(words[0], "api_key_header")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !gw_token_valid(words[1])) BAD_VALUE();
        if (copy_string(site->api_key_header, sizeof(site->api_key_header),
                        words[1])) BAD_VALUE();
    } else if (!strcmp(words[0], "rate_limit")) {
        MfRateLimitRule *rl;
        unsigned lim, win, scope;
        if (!site) site = &cfg->sites[0];
        if (n != 4) return parser_fail_at(ps, ps->line_no,
                                          "rate_limit expects <requests> <window_seconds> <ip|api_key|client>");
        if (parse_uint(words[1], 1000000000u, &lim) || !lim ||
            parse_uint(words[2], 86400u, &win) || !win)
            return parser_fail_at(ps, ps->line_no, "rate_limit numeric values must be positive (window <= 86400)");
        if (!strcmp(words[3], "ip")) scope = MF_RATE_IP;
        else if (!strcmp(words[3], "api_key")) scope = MF_RATE_API_KEY;
        else if (!strcmp(words[3], "client")) scope = MF_RATE_CLIENT;
        else return parser_fail_at(ps, ps->line_no,
                                   "rate_limit scope must be ip, api_key or client");
        if (site->rate_limit_count >= MF_MAX_RATE_LIMITS)
            return parser_fail_at(ps, ps->line_no, "too many rate_limit rules (max 3 per site)");
        {
            unsigned j;
            for (j = 0; j < site->rate_limit_count; j++)
                if (site->rate_limits[j].scope == scope)
                    return parser_fail_at(ps, ps->line_no,
                                          "duplicate rate_limit scope (one rule per scope)");
        }
        rl = &site->rate_limits[site->rate_limit_count++];
        rl->limit = lim; rl->window = win; rl->scope = scope;
        rl->line = ps->line_no;
    } else if (!strcmp(words[0], "request_signing")) {
        unsigned v;
        if (!site) site = &cfg->sites[0];
        if (n != 2 || parse_uint(words[1], 1, &v)) BAD_VALUE();
        site->request_signing = (int)v;
        site->request_signing_line = ps->line_no;
    } else if (!strcmp(words[0], "signing_key")) {
        MfSigningKey *k;
        if (!site) site = &cfg->sites[0];
        if (n != 3) return parser_fail_at(ps, ps->line_no,
                                          "signing_key expects <id> <secret>");
        if (site->signing_key_count >= MF_MAX_SIGNING_KEYS)
            return parser_fail_at(ps, ps->line_no, "too many signing_key entries");
        if (!gw_token_valid(words[1]) || !gw_secret_valid(words[2]))
            return parser_fail_at(ps, ps->line_no, "invalid signing_key id or secret");
        k = &site->signing_keys[site->signing_key_count];
        memset(k, 0, sizeof(*k));
        snprintf(k->id, sizeof(k->id), "%s", words[1]);
        if (expand_env_vars(words[2], k->secret, sizeof(k->secret)) != 0)
            return parser_fail_at(ps, ps->line_no, "signing_key secret too long");
        /* Re-validate after ${ENV} expansion (see api_key above): unset
         * variables expand to "" and would weaken signing validation. */
        if (!gw_secret_valid(k->secret))
            return parser_fail_at(ps, ps->line_no,
                                  "signing_key secret invalid or empty after "
                                  "environment expansion");
        k->line = ps->line_no;
        site->signing_key_count++;
    } else if (!strcmp(words[0], "signing_max_skew")) {
        if (!site) site = &cfg->sites[0];
        if (n != 2 || parse_uint(words[1], 86400u, &site->signing_max_skew) ||
            !site->signing_max_skew)
            return parser_fail_at(ps, ps->line_no,
                                  "signing_max_skew expects 1..86400 seconds");
        site->signing_max_skew_line = ps->line_no;
    } else if (!strcmp(words[0], "request_header_set") ||
               !strcmp(words[0], "response_header_set") ||
               !strcmp(words[0], "add_header")) {
        MfHeaderRule *hr;
        int is_req = strncmp(words[0], "request_header_", 15) == 0;
        /* add_header <Name> <Value> is an alias for response_header_set
         * (response header injection, including HSTS/security headers). */
        if (!site) site = &cfg->sites[0];
        if (n != 3) return parser_fail_at(ps, ps->line_no,
                                          "%s expects <Name> <Value>", words[0]);
        if (!gw_token_valid(words[1]) || !gw_visible_value(words[2]))
            return parser_fail_at(ps, ps->line_no,
                                  "invalid transformation header name or value");
        if (is_req) {
            if (site->req_header_set_count >= MF_MAX_GW_HEADER_RULES)
                return parser_fail_at(ps, ps->line_no, "too many request_header_set rules");
            hr = &site->req_header_set[site->req_header_set_count++];
        } else {
            if (site->resp_header_set_count >= MF_MAX_GW_HEADER_RULES)
                return parser_fail_at(ps, ps->line_no, "too many response_header_set rules");
            hr = &site->resp_header_set[site->resp_header_set_count++];
        }
        memset(hr, 0, sizeof(*hr));
        snprintf(hr->name, sizeof(hr->name), "%s", words[1]);
        snprintf(hr->value, sizeof(hr->value), "%s", words[2]);
        hr->line = ps->line_no;
    } else if (!strcmp(words[0], "request_header_remove") ||
               !strcmp(words[0], "response_header_remove")) {
        int is_req = strncmp(words[0], "request_header_", 15) == 0;
        if (!site) site = &cfg->sites[0];
        if (n != 2 || !gw_token_valid(words[1]))
            return parser_fail_at(ps, ps->line_no,
                                  "%s expects <Name>", words[0]);
        if (is_req) {
            if (site->req_header_remove_count >= MF_MAX_GW_HEADER_RULES)
                return parser_fail_at(ps, ps->line_no, "too many request_header_remove rules");
            snprintf(site->req_header_remove[site->req_header_remove_count++],
                     MF_GW_NAME_LEN, "%s", words[1]);
        } else {
            if (site->resp_header_remove_count >= MF_MAX_GW_HEADER_RULES)
                return parser_fail_at(ps, ps->line_no, "too many response_header_remove rules");
            snprintf(site->resp_header_remove[site->resp_header_remove_count++],
                     MF_GW_NAME_LEN, "%s", words[1]);
        }
    } else if (!strcmp(words[0], "response_body_replace")) {
        MfBodyRule *br;
        if (!site) site = &cfg->sites[0];
        if (n != 3) return parser_fail_at(ps, ps->line_no,
                                          "response_body_replace expects <match> <replacement>");
        if (!gw_body_value_valid(words[1]) || !gw_body_value_valid(words[2]))
            return parser_fail_at(ps, ps->line_no,
                                  "response_body_replace values are too long or contain control characters");
        if (site->resp_body_replace_count >= MF_MAX_GW_BODY_RULES)
            return parser_fail_at(ps, ps->line_no, "too many response_body_replace rules");
        br = &site->resp_body_replace[site->resp_body_replace_count++];
        memset(br, 0, sizeof(*br));
        snprintf(br->match, sizeof(br->match), "%s", words[1]);
        snprintf(br->replace, sizeof(br->replace), "%s", words[2]);
        br->line = ps->line_no;
    } else if (!strcmp(words[0], "upstream")) {
        Route *route;
        Address parsed;
        size_t pi, plen;
        REQUIRE(4);
        if (!site) site = &cfg->sites[0];
        plen = strlen(words[1]);
        if (!plen || plen >= sizeof(route->upstream_protocol)) BAD_VALUE();
        for (pi = 0; pi < plen; pi++) {
            unsigned char c = (unsigned char)words[1][pi];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-'))
                BAD_VALUE();
        }
        if (words[2][0] != '/' || address_parse(words[3], &parsed)) BAD_VALUE();
        if (site->route_count == MF_MAX_ROUTES)
            FAIL("too many routes for this server block");
        route = &site->routes[site->route_count++];
        route->type = ROUTE_UPSTREAM;
        if (copy_string(route->prefix, sizeof(route->prefix), words[2]))
            BAD_VALUE();
        snprintf(route->upstream_protocol, sizeof(route->upstream_protocol),
                 "%s", words[1]);
        route->address = parsed;
        if (route->address.is_hostname) {
            Address resolved;
            if (resolver_warm(route->address.host, route->address.port,
                              &resolved) != 0)
                BAD_VALUE();
        }
    } else if (!strcmp(words[0], "proxy") || !strcmp(words[0], "fastcgi") ||
               !strcmp(words[0], "ws")) {
        Route *route = NULL;
        Address parsed;
        char addr_text[MF_PATH_LEN];
        int is_https = 0, is_h2c = 0;
        unsigned weight = 1;
        int kind = words[0][0] == 'f' ? 1 : (words[0][0] == 'w' ? 2 : 0);
        if (kind == 1) {
            if (n != 4) FAIL("wrong argument count");
        } else if (kind == 2) {
            if (n != 3) FAIL("wrong argument count");
        } else if (n != 3 && n != 4) {
            FAIL("wrong argument count");
        }
        if (kind == 0 && n == 4) {
            char *endp = NULL;
            unsigned long wv;
            if (strncmp(words[3], "weight=", 7) != 0 || !words[3][7])
                BAD_VALUE();
            wv = strtoul(words[3] + 7, &endp, 10);
            if (!endp || *endp || wv < 1 || wv > 1000) BAD_VALUE();
            weight = (unsigned)wv;
        }
        if (!site) site = &cfg->sites[0];
        if (!strncmp(words[2], "https://", 8)) {
            if (kind != 0) BAD_VALUE(); /* TLS scheme only valid for proxy */
            is_https = 1;
            snprintf(addr_text, sizeof(addr_text), "%s", words[2] + 8);
        } else if (!strncmp(words[2], "h2s://", 6)) {
            if (kind != 0) BAD_VALUE(); /* h2s upstream only valid for proxy */
            is_https = 1;
            is_h2c = 1;
            snprintf(addr_text, sizeof(addr_text), "%s", words[2] + 6);
        } else if (!strncmp(words[2], "h2c://", 6)) {
            if (kind != 0) BAD_VALUE(); /* h2c upstream only valid for proxy */
            is_h2c = 1;
            snprintf(addr_text, sizeof(addr_text), "%s", words[2] + 6);
        } else {
            snprintf(addr_text, sizeof(addr_text), "%s", words[2]);
        }
        if (words[1][0] != '/' || address_parse(addr_text, &parsed)) BAD_VALUE();
        if (kind == 0) {
            /* A repeated proxy prefix adds another upstream to the same
             * route pool (up to MF_MAX_ROUTE_UPSTREAMS total targets). */
            unsigned ri;
            for (ri = 0; ri < site->route_count; ri++)
                if (site->routes[ri].type == ROUTE_PROXY &&
                    !strcmp(site->routes[ri].prefix, words[1])) {
                    route = &site->routes[ri];
                    break;
                }
            if (route) {
                if (route->upstream_tls != is_https ||
                    route->upstream_h2 != is_h2c)
                    FAIL("conflicting upstream scheme for proxy prefix");
                if (route->pool_count >= MF_MAX_ROUTE_UPSTREAMS - 1)
                    FAIL("too many upstreams for proxy prefix (max 16)");
                if (pool_address_from(&parsed,
                                      &route->pool[route->pool_count]) != 0)
                    BAD_VALUE();
                if (parsed.is_hostname) {
                    Address resolved;
                    if (resolver_warm(parsed.host, parsed.port, &resolved) != 0)
                        BAD_VALUE();
                }
                route->lb_weights[route->pool_count + 1] = weight;
                route->pool_count++;
                return 0;
            }
        }
        if (site->route_count == MF_MAX_ROUTES) FAIL("too many routes for this server block");
        route = &site->routes[site->route_count++];
        route->type = kind == 1 ? ROUTE_FASTCGI
                                : (kind == 2 ? ROUTE_WS : ROUTE_PROXY);
        if (copy_string(route->prefix, sizeof(route->prefix), words[1])) BAD_VALUE();
        route->address = parsed;
        memset(route->lb_weights, 0, sizeof(route->lb_weights));
        route->lb_weights[0] = weight;
        route->lb_weight_cursor = 0;
        route->pool_count = 0;
        route->upstream_tls = is_https;
        route->upstream_h2 = is_h2c;
        if (is_https && parsed.is_hostname)
            snprintf(route->upstream_sni, sizeof(route->upstream_sni), "%s",
                     parsed.host);
        if (route->address.is_hostname) {
            Address resolved;
            if (resolver_warm(route->address.host, route->address.port,
                              &resolved) != 0)
                BAD_VALUE();
        }
        if (kind == 1 && copy_string(route->script, sizeof(route->script), words[3])) BAD_VALUE();
    } else {
        FAIL("unknown directive");
    }

#undef FAIL
#undef REQUIRE
#undef BAD_VALUE
#undef NEED_BLOCK
    return 0;
}

/* ---------- validation ---------- */

static int site_is_named(const Site *site) {
    unsigned i;
    for (i = 0; i < site->name_count; i++)
        if (site->names[i].name[0]) return 1;
    return 0;
}

static int validate(Parser *ps) {
    Config *cfg = ps->cfg;
    unsigned i, j;
    /* Every site needs at least one listen or tls_listen address (the
     * implicit site gets flat "listen"/"tls_listen" directives; blocks need
     * their own). */
    for (i = 0; i < cfg->site_count; i++) {
        Site *site = &cfg->sites[i];
        if (!site->listen_count && !site->tls_listen_count &&
            !site->quic_listen_count) {
            set_error(ps->error, ps->error_len, ps->path, 0,
                     "server block %u has no listen, tls_listen or quic_listen address", i);
            return -1;
        }
        if (site->quic_listen_count && (!site->tls_cert[0] || !site->tls_key[0])) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->quic_listen_line[0],
                      "quic_listen requires both tls_cert and tls_key");
            return -1;
        }
        if (site->quic_listen_count && site->tls_min_minor == 2 &&
            site->tls_min_line) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->tls_min_line,
                      "quic_listen requires TLS 1.3 (tls_min_version 1.3)");
            return -1;
        }
        if (site->tls_early_data && !site->quic_listen_count) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->tls_early_data_line,
                      "tls_early_data 1 requires quic_listen (QUIC 0-RTT)");
            return -1;
        }
        if (site->tls_verify_client && !site->tls_client_ca[0]) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->tls_verify_client_line
                          ? site->tls_verify_client_line
                          : site->tls_listen_line[0],
                      "tls_verify_client requires tls_client_ca");
            return -1;
        }
        if (site->api_auth && site->api_key_count == 0) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->api_auth_line,
                      "api_auth 1 requires at least one api_key");
            return -1;
        }
        if (site->request_signing && site->signing_key_count == 0) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->request_signing_line,
                      "request_signing 1 requires at least one signing_key");
            return -1;
        }
        {
            unsigned a, b;
            for (a = 0; a < site->api_key_count; a++) {
                for (b = a + 1; b < site->api_key_count; b++) {
                    if (!strcmp(site->api_keys[a].id, site->api_keys[b].id)) {
                        set_error(ps->error, ps->error_len, ps->path,
                                  site->api_keys[b].line,
                                  "duplicate api_key id '%s'",
                                  site->api_keys[b].id);
                        return -1;
                    }
                    if (!strcmp(site->api_keys[a].secret,
                                site->api_keys[b].secret)) {
                        set_error(ps->error, ps->error_len, ps->path,
                                  site->api_keys[b].line,
                                  "duplicate api_key secret");
                        return -1;
                    }
                }
            }
            for (a = 0; a < site->signing_key_count; a++) {
                for (b = a + 1; b < site->signing_key_count; b++) {
                    if (!strcmp(site->signing_keys[a].id,
                                site->signing_keys[b].id)) {
                        set_error(ps->error, ps->error_len, ps->path,
                                  site->signing_keys[b].line,
                                  "duplicate signing_key id '%s'",
                                  site->signing_keys[b].id);
                        return -1;
                    }
                    if (!strcmp(site->signing_keys[a].secret,
                                site->signing_keys[b].secret)) {
                        set_error(ps->error, ps->error_len, ps->path,
                                  site->signing_keys[b].line,
                                  "duplicate signing_key secret");
                        return -1;
                    }
                }
            }
            for (a = 0; a < site->req_header_set_count; a++) {
                for (b = 0; b < site->req_header_remove_count; b++) {
                    if (!strcasecmp(site->req_header_set[a].name,
                                    site->req_header_remove[b])) {
                        set_error(ps->error, ps->error_len, ps->path,
                                  site->req_header_set[a].line,
                                  "request header transform set/remove conflict for '%s'",
                                  site->req_header_set[a].name);
                        return -1;
                    }
                }
            }
            for (a = 0; a < site->resp_header_set_count; a++) {
                for (b = 0; b < site->resp_header_remove_count; b++) {
                    if (!strcasecmp(site->resp_header_set[a].name,
                                    site->resp_header_remove[b])) {
                        set_error(ps->error, ps->error_len, ps->path,
                                  site->resp_header_set[a].line,
                                  "response header transform set/remove conflict for '%s'",
                                  site->resp_header_set[a].name);
                        return -1;
                    }
                }
            }
            if (site->resp_body_replace_count) {
                for (b = 0; b < site->resp_header_remove_count; b++) {
                    if (!strcasecmp(site->resp_header_remove[b],
                                    "content-length")) {
                        set_error(ps->error, ps->error_len, ps->path,
                                  site->resp_body_replace[0].line,
                                  "response_body_replace cannot be combined with response_header_remove Content-Length");
                        return -1;
                    }
                }
            }
        }
        {
            unsigned k;
            for (k = 0; k < site->name_count; k++) {
                const char *name = site->names[k].name;
                if (!name[0]) continue; /* default_server sentinel */
                if (name[0] == '*') {
                    if (name[1] != '.' || !name[2] || strchr(name + 2, '.')) {
                        set_error(ps->error, ps->error_len, ps->path, 0,
                                 "wildcard server_name must be \"*.suffix\"");
                        return -1;
                    }
                    site->names[k].is_wildcard = 1;
                }
            }
        }
        /* TLS directives must be backed by a TLS listener in the same scope:
         * fail closed instead of silently ignoring a typo'd TLS setup. */
        if ((site->tls_explicit & (MF_TLS_EXP_CERT | MF_TLS_EXP_KEY |
                                   MF_TLS_EXP_MIN_VER | MF_TLS_EXP_ALPN |
                                   MF_TLS_EXP_TICKETS | MF_TLS_EXP_CRL |
                                   MF_TLS_EXP_CLIENT_CA |
                                   MF_TLS_EXP_VERIFY_CLIENT |
                                   MF_TLS_EXP_OCSP | MF_TLS_EXP_CERT_PQ |
                                   MF_TLS_EXP_KEY_PQ |
                                   MF_TLS_EXP_CERT_COMP |
                                   MF_TLS_EXP_EARLY_DATA |
                                   MF_TLS_EXP_ECH_KEY |
                                   MF_TLS_EXP_ECH_CONFIG)) &&
            !site->tls_listen_count && !site->quic_listen_count) {
            int line = site->tls_first_line;
            set_error(ps->error, ps->error_len, ps->path, line,
                      "TLS directives require tls_listen in the same server scope");
            return -1;
        }
        if (site->tls_listen_count) {
            if (!site->tls_cert[0] || !site->tls_key[0]) {
                int line = site->tls_listen_line[0];
                if (site->tls_explicit & MF_TLS_EXP_CERT) line = site->tls_cert_line;
                else if (site->tls_explicit & MF_TLS_EXP_KEY) line = site->tls_key_line;
                set_error(ps->error, ps->error_len, ps->path, line,
                          "tls_listen requires both tls_cert and tls_key");
                return -1;
            }
            if (!!site->tls_cert_pq[0] != !!site->tls_key_pq[0]) {
                int line = site->tls_cert_pq[0] ? site->tls_cert_pq_line
                                                : site->tls_key_pq_line;
                if (!line) line = site->tls_listen_line[0];
                set_error(ps->error, ps->error_len, ps->path, line,
                          "tls_cert_pq and tls_key_pq must be specified together");
                return -1;
            }
            if (site->tls_min_minor != 2 && site->tls_min_minor != 3) {
                set_error(ps->error, ps->error_len, ps->path,
                          site->tls_min_line, "tls_min_version must be 1.2 or 1.3");
                return -1;
            }
            if (site->tls_alpn[0] == 0) {
                set_error(ps->error, ps->error_len, ps->path,
                          site->tls_alpn_line, "empty tls_alpn list");
                return -1;
            }
        }
        /* http2_max_streams / http2_max_header_list / http2_prior_knowledge
         * require `http2 1` in the same scope; fail closed with the
         * offending line number. */
        if (site->http2_max_streams_line && !site->http2) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->http2_max_streams_line,
                      "http2_max_streams requires http2 1");
            return -1;
        }
        if (site->http2_max_header_list_line && !site->http2) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->http2_max_header_list_line,
                      "http2_max_header_list requires http2 1");
            return -1;
        }
        if (site->http2_prior_knowledge && !site->http2) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->http2_prior_knowledge_line,
                      "http2_prior_knowledge requires http2 1");
            return -1;
        }
        /* Advertising h2 over ALPN without HTTP/2 enabled would negotiate
         * h2 on the wire and then parse HTTP/1.1. Fail closed. */
        if (site->tls_listen_count && site->tls_alpn[0] &&
            alpn_list_has(site->tls_alpn, "h2") && !site->http2) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->tls_alpn_line ? site->tls_alpn_line : 1,
                      "tls_alpn with h2 requires http2 1");
            return -1;
        }
        if (site->early_hint_count && !site->early_hints) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->early_hint_line ? site->early_hint_line : 1,
                      "early_hint requires early-hints 1");
            return -1;
        }
        if (site->health_path[0] && site->metrics_path[0] &&
            !strcmp(site->health_path, site->metrics_path)) {
            set_error(ps->error, ps->error_len, ps->path,
                      site->metrics_path_line ? site->metrics_path_line
                                              : site->health_path_line,
                      "health_path and metrics_path must differ");
            return -1;
        }
    }

    /* Plaintext and TLS must never share one address: two SO_REUSEPORT
     * sockets on the same IP:port would race and could expose plaintext or
     * drop TLS handshakes. */
    for (i = 0; i < cfg->site_count; i++) {
        for (j = 0; j < cfg->site_count; j++) {
            unsigned a, b;
            for (a = 0; a < cfg->sites[i].tls_listen_count; a++) {
                for (b = 0; b < cfg->sites[j].listen_count; b++) {
                    if (address_equal(&cfg->sites[i].tls_listen[a],
                                      &cfg->sites[j].listen[b])) {
                        set_error(ps->error, ps->error_len, ps->path,
                                  cfg->sites[i].tls_listen_line[a],
                                  "tls_listen conflicts with plaintext listen "
                                  "on the same address (sites %u and %u)", i, j);
                        return -1;
                    }
                }
            }
        }
    }

    /* Duplicate listen+port across sites: allowed when the sites are
     * disambiguated by server_name (name vhosts). Two unnamed sites
     * sharing a port is ambiguous (the first one wins by config order,
     * which is never what an author means) and stays an error. The
     * implicit flat site (sites[0] with site_implicit set) may share a
     * port with named blocks: it acts as that port's default. The same
     * rule applies to tls_listen (SNI name vhosts). */
    for (i = 0; i < cfg->site_count; i++) {
        for (j = i + 1; j < cfg->site_count; j++) {
            unsigned a, b;
            int shares_plain = 0, shares_tls = 0, shares_quic = 0;
            int plain_line = 0, tls_line = 0, quic_line = 0;
            for (a = 0; a < cfg->sites[i].listen_count; a++) {
                for (b = 0; b < cfg->sites[j].listen_count; b++) {
                    if (address_equal(&cfg->sites[i].listen[a],
                                      &cfg->sites[j].listen[b])) {
                        shares_plain = 1;
                        plain_line = cfg->sites[i].listen_line[a];
                    }
                }
            }
            for (a = 0; a < cfg->sites[i].tls_listen_count; a++) {
                for (b = 0; b < cfg->sites[j].tls_listen_count; b++) {
                    if (address_equal(&cfg->sites[i].tls_listen[a],
                                      &cfg->sites[j].tls_listen[b])) {
                        shares_tls = 1;
                        tls_line = cfg->sites[i].tls_listen_line[a];
                    }
                }
            }
            for (a = 0; a < cfg->sites[i].quic_listen_count; a++) {
                for (b = 0; b < cfg->sites[j].quic_listen_count; b++) {
                    if (address_equal(&cfg->sites[i].quic_listen[a],
                                      &cfg->sites[j].quic_listen[b])) {
                        shares_quic = 1;
                        quic_line = cfg->sites[i].quic_listen_line[a];
                    }
                }
            }
            if (!shares_plain && !shares_tls && !shares_quic) continue;
            {
                int named_i = site_is_named(&cfg->sites[i]);
                int named_j = site_is_named(&cfg->sites[j]);
                int implicit_i = cfg->site_implicit && i == 0;
                int implicit_j = cfg->site_implicit && j == 0;
                if ((named_i && named_j) || implicit_i || implicit_j) continue;
                if (shares_plain) {
                    set_error(ps->error, ps->error_len, ps->path, plain_line,
                              "sites %u and %u share a listen address without "
                              "server_name disambiguation", i, j);
                    return -1;
                }
                if (shares_tls) {
                    set_error(ps->error, ps->error_len, ps->path, tls_line,
                              "sites %u and %u share a tls_listen address without "
                              "server_name disambiguation", i, j);
                    return -1;
                }
                set_error(ps->error, ps->error_len, ps->path, quic_line,
                          "sites %u and %u share a quic_listen address without "
                          "server_name disambiguation", i, j);
                return -1;
            }
        }
    }
    if (cfg->metrics_listen) {
        for (i = 0; i < cfg->site_count; i++) {
            const Site *site = &cfg->sites[i];
            for (j = 0; j < site->listen_count; j++)
                if (address_equal(&site->listen[j], &cfg->metrics_addr)) {
                    set_error(ps->error, ps->error_len, ps->path, 0,
                              "metrics_listen conflicts with a site listen address");
                    return -1;
                }
            for (j = 0; j < site->tls_listen_count; j++)
                if (address_equal(&site->tls_listen[j], &cfg->metrics_addr)) {
                    set_error(ps->error, ps->error_len, ps->path, 0,
                              "metrics_listen conflicts with a site tls_listen address");
                    return -1;
                }
        }
    }
    return 0;
}

/* ---------- config loading ---------- */

/* Find the first block delimiter ('{' if want_open, else '}') on a line,
 * skipping braces that belong to a ${VAR} environment reference (expanded
 * later by expand_env_vars() in api_key/signing_key values). */
static char *find_block_delim(char *line, int want_open) {
    char *p = line;
    while (*p) {
        if (*p == '$' && p[1] == '{') {
            char *e = strchr(p + 2, '}');
            if (e) {
                p = e + 1;
                continue;
            }
        }
        if ((want_open && *p == '{') || (!want_open && *p == '}'))
            return p;
        p++;
    }
    return NULL;
}

static int config_parse_file(Parser *ps, const char *path, int depth);

/* Detect "module <name> {" (only whitespace/comment may follow '{').
 * Returns 1 and fills name when matched. Does not accept a closing brace or
 * content on the same line. */
static int module_block_open(const char *line, char *name, size_t cap) {
    const char *p = line;
    size_t n = 0;
    while (*p == ' ' || *p == '\t') p++;
    if (strncmp(p, "module", 6) != 0) return 0;
    if (p[6] != ' ' && p[6] != '\t') return 0;
    p += 6;
    while (*p == ' ' || *p == '\t') p++;
    while (*p && *p != ' ' && *p != '\t' && *p != '{' && *p != '\r' && *p != '\n') {
        unsigned char c = (unsigned char)*p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-'))
            return 0;
        if (n + 1 >= cap) return 0;
        name[n++] = (char)c;
        p++;
    }
    if (!n) return 0;
    name[n] = 0;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '{') return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p && *p != '#') return 0;
    return 1;
}

/* Parse one configuration file (or an included fragment) into ps->cfg.
 * `include <path|glob>` pulls in additional files; relative include paths
 * are resolved against the including file's directory. */
static int config_parse_file(Parser *ps, const char *path, int depth) {
    Config *cfg = ps->cfg;
    FILE *file;
    char line[4096];
    int line_no = 0;
    const char *saved_path = ps->path;
    int saved_line = ps->line_no;
    file = fopen(path, "rb");
    if (!file) {
        snprintf(ps->error, ps->error_len, "%s: %s", path, strerror(errno));
        return -1;
    }
    ps->path = path;
    while (fgets(line, sizeof(line), file)) {
        char *words[5];
        int n;
        size_t len = strlen(line);
        line_no++;
        ps->line_no = line_no;
        if (len == sizeof(line) - 1 && line[len - 1] != '\n') {
            set_error(ps->error, ps->error_len, path, line_no, "line too long");
            fclose(file);
            return -1;
        }
        if (ps->in_module) {
            /* Close a module block with a single '}' line optionally followed
             * by whitespace/comment. Everything else is captured verbatim. */
            const char *p = line;
            while (*p == ' ' || *p == '\t') p++;
            if (*p == '}') {
                const char *q = p + 1;
                while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
                if (*q != 0 && *q != '#') {
                    set_error(ps->error, ps->error_len, path, line_no,
                              "stray content after '}' in module block");
                    fclose(file);
                    return -1;
                }
                ps->in_module = 0;
                ps->mod_block_idx = 0;
                continue;
            }
            {
                MfModuleBlock *mb = &cfg->mod_blocks[ps->mod_block_idx];
                if (mb->len + len >= sizeof(mb->text)) {
                    set_error(ps->error, ps->error_len, path, line_no,
                              "module block too large (max %zu bytes)",
                              sizeof(mb->text) - 1);
                    fclose(file);
                    return -1;
                }
                memcpy(mb->text + mb->len, line, len);
                mb->len += len;
                mb->text[mb->len] = 0;
            }
            continue;
        }
        {
            char mod_name[64];
            if (module_block_open(line, mod_name, sizeof(mod_name))) {
                MfModuleBlock *mb;
                if (cfg->mod_block_count >= MF_MAX_MODULE_BLOCKS) {
                    set_error(ps->error, ps->error_len, path, line_no,
                              "too many module blocks (max %d)", MF_MAX_MODULE_BLOCKS);
                    fclose(file);
                    return -1;
                }
                mb = &cfg->mod_blocks[cfg->mod_block_count];
                memset(mb, 0, sizeof(*mb));
                snprintf(mb->name, sizeof(mb->name), "%s", mod_name);
                mb->scope = ps->cur ? (int)(ps->cur - cfg->sites) : -1;
                mb->line = line_no;
                ps->mod_block_idx = cfg->mod_block_count;
                cfg->mod_block_count++;
                ps->in_module = 1;
                continue;
            }
        }
        /* Brace handling: "server {" opens a block, "}" closes it. Only
         * one nesting level is supported (blocks cannot nest). */
        {
            char *brace = find_block_delim(line, 1);
            char *close = find_block_delim(line, 0);
            if (brace && (!close || brace < close)) {
                char *p = brace;
                *p = 0;
                {
                    char *end = brace;
                    while (end > line && (end[-1] == ' ' || end[-1] == '\t' ||
                                          end[-1] == '\r'))
                        *--end = 0;
                }
                n = split_line(line, words, 4);
                if (n != 1 || strcmp(words[0], "server")) {
                    set_error(ps->error, ps->error_len, path, line_no,
                             "only \"server {\" blocks are supported");
                    fclose(file);
                    return -1;
                }
                if (cfg->site_count >= MF_MAX_SITES) {
                    set_error(ps->error, ps->error_len, path, line_no,
                             "too many server blocks (max %d)", MF_MAX_SITES);
                    fclose(file);
                    return -1;
                }
                if (ps->depth) {
                    set_error(ps->error, ps->error_len, path, line_no,
                             "server blocks cannot nest");
                    fclose(file);
                    return -1;
                }
                cfg->sites[cfg->site_count] = cfg->sites[0]; /* inherit defaults */
                cfg->sites[cfg->site_count].names[0].is_default = 0;
                cfg->sites[cfg->site_count].name_count = 0;
                cfg->sites[cfg->site_count].listen_count = 0;
                cfg->sites[cfg->site_count].tls_listen_count = 0;
                cfg->sites[cfg->site_count].quic_listen_count = 0;
                cfg->sites[cfg->site_count].quic_idle_timeout_line = 0;
                cfg->sites[cfg->site_count].route_count = 0;
                cfg->sites[cfg->site_count].early_hint_count = 0;
                cfg->sites[cfg->site_count].dict_rule_count = 0;
                cfg->sites[cfg->site_count].early_hint_line = 0;
                cfg->sites[cfg->site_count].health_path_line = 0;
                cfg->sites[cfg->site_count].metrics_path_line = 0;
                /* API gateway rules are block-local (flat configs use the
                 * implicit site above); reset inherited lists/toggles. */
                cfg->sites[cfg->site_count].api_auth = 0;
                cfg->sites[cfg->site_count].api_auth_line = 0;
                snprintf(cfg->sites[cfg->site_count].api_key_header,
                         sizeof(cfg->sites[cfg->site_count].api_key_header),
                         "%s", "X-API-Key");
                cfg->sites[cfg->site_count].api_key_count = 0;
                cfg->sites[cfg->site_count].rate_limit_count = 0;
                cfg->sites[cfg->site_count].request_signing = 0;
                cfg->sites[cfg->site_count].request_signing_line = 0;
                cfg->sites[cfg->site_count].signing_max_skew = 300;
                cfg->sites[cfg->site_count].signing_max_skew_line = 0;
                cfg->sites[cfg->site_count].signing_key_count = 0;
                cfg->sites[cfg->site_count].req_header_set_count = 0;
                cfg->sites[cfg->site_count].req_header_remove_count = 0;
                cfg->sites[cfg->site_count].resp_header_set_count = 0;
                cfg->sites[cfg->site_count].resp_header_remove_count = 0;
                cfg->sites[cfg->site_count].resp_body_replace_count = 0;
                /* Own-scope line markers (not inherited from global). */
                cfg->sites[cfg->site_count].http2_max_streams_line = 0;
                cfg->sites[cfg->site_count].http2_max_header_list_line = 0;
                cfg->sites[cfg->site_count].http2_prior_knowledge_line = 0;
                /* TLS material/policy values are inherited from global
                 * defaults, but listen/TLS-explicit markers belong to the
                 * block's own scope only. */
                cfg->sites[cfg->site_count].tls_explicit = 0;
                cfg->sites[cfg->site_count].tls_cert_line = 0;
                cfg->sites[cfg->site_count].tls_key_line = 0;
                cfg->sites[cfg->site_count].tls_cert_pq_line = 0;
                cfg->sites[cfg->site_count].tls_key_pq_line = 0;
                cfg->sites[cfg->site_count].tls_crl_line = 0;
                cfg->sites[cfg->site_count].tls_client_ca_line = 0;
                cfg->sites[cfg->site_count].tls_verify_client_line = 0;
                cfg->sites[cfg->site_count].tls_ocsp_line = 0;
                cfg->sites[cfg->site_count].tls_min_line = 0;
                cfg->sites[cfg->site_count].tls_alpn_line = 0;
                cfg->sites[cfg->site_count].tls_tickets_line = 0;
                cfg->sites[cfg->site_count].tls_cert_compression_line = 0;
                cfg->sites[cfg->site_count].tls_early_data_line = 0;
                cfg->sites[cfg->site_count].tls_ech_key_line = 0;
                cfg->sites[cfg->site_count].tls_ech_config_line = 0;
                cfg->sites[cfg->site_count].tls_first_line = 0;
                cfg->site_count++;
                ps->cur = &cfg->sites[cfg->site_count - 1];
                ps->in_block = 1;
                ps->block_line = line_no;
                ps->depth = 1;
                continue;
            }
            if (close) {
                int closes = 0;
                char *p = close;
                while ((p = strchr(p, '}'))) { closes++; p++; }
                if (!ps->cur || ps->depth < 1) {
                    set_error(ps->error, ps->error_len, path, line_no,
                             "unexpected '}' (no open server block)");
                    fclose(file);
                    return -1;
                }
                if (closes != 1) {
                    set_error(ps->error, ps->error_len, path, line_no,
                             "server block must close with a single '}' on its own line");
                    fclose(file);
                    return -1;
                }
                {
                    char *p2 = line;
                    while (*p2 == ' ' || *p2 == '\t') p2++;
                    if (*p2 != '}') {
                        set_error(ps->error, ps->error_len, path, line_no,
                                 "stray content before '}'");
                        fclose(file);
                        return -1;
                    }
                    p2++;
                    while (*p2 == ' ' || *p2 == '\t' || *p2 == '\r' || *p2 == '\n') p2++;
                    if (*p2 && *p2 != '#') {
                        set_error(ps->error, ps->error_len, path, line_no,
                                 "stray content after '}'");
                        fclose(file);
                        return -1;
                    }
                }
                ps->depth = 0;
                ps->cur = NULL;
                ps->in_block = 0;
                continue;
            }
        }
        n = split_line(line, words, 5);
        if (n < 0) {
            set_error(ps->error, ps->error_len, path, line_no, "invalid quoting or too many fields");
            fclose(file);
            return -1;
        }
        if (!n) continue;
        if (!strcmp(words[0], "include")) {
            if (n != 2 || !words[1][0]) {
                set_error(ps->error, ps->error_len, path, line_no,
                          "include expects a file path or glob pattern");
                fclose(file);
                return -1;
            }
            {
                char pattern[MF_PATH_LEN * 2];
                glob_t g;
                size_t gi;
                int gr;
                if (words[1][0] == '/') {
                    snprintf(pattern, sizeof(pattern), "%s", words[1]);
                } else {
                    const char *slash = strrchr(path, '/');
                    if (slash) {
                        size_t dl = (size_t)(slash - path + 1);
                        if (dl + strlen(words[1]) >= sizeof(pattern)) {
                            set_error(ps->error, ps->error_len, path, line_no,
                                      "include path is too long");
                            fclose(file);
                            return -1;
                        }
                        memcpy(pattern, path, dl);
                        strcpy(pattern + dl, words[1]);
                    } else {
                        snprintf(pattern, sizeof(pattern), "%s", words[1]);
                    }
                }
                if (depth >= 16) {
                    set_error(ps->error, ps->error_len, path, line_no,
                              "include nesting too deep");
                    fclose(file);
                    return -1;
                }
                memset(&g, 0, sizeof(g));
                gr = glob(pattern, 0, NULL, &g);
                if (gr != 0 || g.gl_pathc == 0) {
                    set_error(ps->error, ps->error_len, path, line_no,
                              "include: no files match %s", words[1]);
                    globfree(&g);
                    fclose(file);
                    return -1;
                }
                for (gi = 0; gi < g.gl_pathc; gi++) {
                    if (config_parse_file(ps, g.gl_pathv[gi], depth + 1)) {
                        globfree(&g);
                        fclose(file);
                        return -1;
                    }
                }
                globfree(&g);
            }
            continue;
        }
        if (apply_directive(ps, words, n)) {
            fclose(file);
            return -1;
        }
    }
    if (ferror(file)) {
        snprintf(ps->error, ps->error_len, "%s: read failed", path);
        fclose(file);
        return -1;
    }
    fclose(file);
    ps->path = saved_path;
    ps->line_no = saved_line;
    return 0;
}

int config_load(const char *path, Config *cfg, char *error, size_t error_len) {
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
    char abs_path[PATH_MAX]; /* glibc FORTIFY requires >= PATH_MAX for realpath */
    const char *resolve_path = path;
    Parser ps;
    if (realpath(path, abs_path)) resolve_path = abs_path;
    memset(&ps, 0, sizeof(ps));
    ps.cfg = cfg;
    ps.path = path;
    ps.error = error;
    ps.error_len = error_len;
    if (config_parse_file(&ps, path, 0)) return -1;
    if (ps.in_module) {
        set_error(error, error_len, path, ps.line_no, "unterminated module block");
        return -1;
    }
    if (ps.cur) {
        set_error(error, error_len, path, ps.block_line, "unterminated server block");
        return -1;
    }
    /* A config made ONLY of server { } blocks leaves the pre-seeded
     * implicit flat site (sites[0], the defaults template) empty: drop
     * it so block indices start at 0 and the admin plane lists only real
     * sites. Flat and mixed confs keep sites[0] as the implicit default
     * site (it carries the flat listen/root directives). */
    if (cfg->site_implicit && cfg->site_count > 1 &&
        !cfg->sites[0].listen_count && !cfg->sites[0].tls_listen_count &&
        !cfg->sites[0].name_count && !cfg->sites[0].route_count) {
        unsigned mbi;
        memmove(&cfg->sites[0], &cfg->sites[1],
                (cfg->site_count - 1) * sizeof(cfg->sites[0]));
        cfg->site_count--;
        /* Module blocks recorded their parsed site index before the unused
         * implicit site was dropped; remap non-global scopes accordingly. */
        for (mbi = 0; mbi < cfg->mod_block_count; mbi++)
            if (cfg->mod_blocks[mbi].scope > 0) cfg->mod_blocks[mbi].scope--;
    }
    if (validate(&ps)) return -1;
    /* Relative paths resolve against the config file's directory. */
    {
        unsigned i;
        if (cfg->log_file[0] &&
            resolve_relative(cfg->log_file, sizeof(cfg->log_file),
                             resolve_path)) {
            snprintf(error, error_len, "log_file path is too long");
            return -1;
        }
        if (cfg->audit_log[0] &&
            resolve_relative(cfg->audit_log, sizeof(cfg->audit_log),
                             resolve_path)) {
            snprintf(error, error_len, "audit_log path is too long");
            return -1;
        }
        if (cfg->proxy_tls_ca[0] &&
            resolve_relative(cfg->proxy_tls_ca, sizeof(cfg->proxy_tls_ca),
                             resolve_path)) {
            snprintf(error, error_len, "proxy_tls_ca path is too long");
            return -1;
        }
        if (!!cfg->proxy_tls_client_cert[0] != !!cfg->proxy_tls_client_key[0]) {
            snprintf(error, error_len,
                     "proxy_tls_client_cert and proxy_tls_client_key must be set together");
            return -1;
        }
        if (cfg->proxy_tls_client_cert[0] &&
            resolve_relative(cfg->proxy_tls_client_cert,
                             sizeof(cfg->proxy_tls_client_cert),
                             resolve_path)) {
            snprintf(error, error_len,
                     "proxy_tls_client_cert path is too long");
            return -1;
        }
        if (cfg->proxy_tls_client_key[0] &&
            resolve_relative(cfg->proxy_tls_client_key,
                             sizeof(cfg->proxy_tls_client_key),
                             resolve_path)) {
            snprintf(error, error_len,
                     "proxy_tls_client_key path is too long");
            return -1;
        }
        if (cfg->chroot_dir[0] &&
            resolve_relative(cfg->chroot_dir, sizeof(cfg->chroot_dir),
                             resolve_path)) {
            snprintf(error, error_len, "chroot path is too long");
            return -1;
        }
        if (cfg->pid_file[0] &&
            resolve_relative(cfg->pid_file, sizeof(cfg->pid_file),
                             resolve_path)) {
            snprintf(error, error_len, "pid_file path is too long");
            return -1;
        }
        for (i = 0; i < cfg->site_count; i++) {
            Site *site = &cfg->sites[i];
            if (resolve_relative(site->root, sizeof(site->root), resolve_path)) {
                snprintf(error, error_len, "document root path is too long");
                return -1;
            }
            if (site->acme_challenge_dir[0] &&
                resolve_relative(site->acme_challenge_dir,
                                 sizeof(site->acme_challenge_dir), resolve_path)) {
                snprintf(error, error_len, "acme_challenge_dir path is too long");
                return -1;
            }
            {
                unsigned ai;
                for (ai = 0; ai < site->alias_count; ai++)
                    if (resolve_relative(site->alias_path[ai],
                                         sizeof(site->alias_path[ai]),
                                         resolve_path)) {
                        snprintf(error, error_len, "alias path is too long");
                        return -1;
                    }
            }
            {
                struct { char *field; size_t cap; int line; const char *name; } tf[7];
                unsigned t;
                tf[0].field = site->tls_cert; tf[0].cap = sizeof(site->tls_cert);
                tf[0].line = site->tls_cert_line; tf[0].name = "tls_cert";
                tf[1].field = site->tls_key; tf[1].cap = sizeof(site->tls_key);
                tf[1].line = site->tls_key_line; tf[1].name = "tls_key";
                tf[2].field = site->tls_crl; tf[2].cap = sizeof(site->tls_crl);
                tf[2].line = site->tls_crl_line; tf[2].name = "tls_crl";
                tf[3].field = site->tls_ocsp_staple;
                tf[3].cap = sizeof(site->tls_ocsp_staple);
                tf[3].line = site->tls_ocsp_line; tf[3].name = "tls_ocsp_staple";
                tf[4].field = site->tls_cert_pq;
                tf[4].cap = sizeof(site->tls_cert_pq);
                tf[4].line = site->tls_cert_pq_line; tf[4].name = "tls_cert_pq";
                tf[5].field = site->tls_key_pq;
                tf[5].cap = sizeof(site->tls_key_pq);
                tf[5].line = site->tls_key_pq_line; tf[5].name = "tls_key_pq";
                tf[6].field = site->tls_client_ca;
                tf[6].cap = sizeof(site->tls_client_ca);
                tf[6].line = site->tls_client_ca_line;
                tf[6].name = "tls_client_ca";
                for (t = 0; t < 7; t++) {
                    if (!tf[t].field[0]) continue;
                    if (t == 3 && !strcmp(tf[t].field, "auto")) continue;
                    if ((t == 1 || t == 5) &&
                        (!strncmp(tf[t].field, "pkcs11:", 7) ||
                         !strncmp(tf[t].field, "provider:", 9)))
                        continue;
                    if (resolve_relative(tf[t].field, tf[t].cap, resolve_path)) {
                        set_error(error, error_len, path,
                                  tf[t].line ? tf[t].line : site->tls_listen_line[0],
                                  "%s path is too long", tf[t].name);
                        return -1;
                    }
                }
                if (site->tls_listen_count) {
                    for (t = 0; t < 7; t++) {
                        int line;
                        if (!tf[t].field[0]) continue;
                        if (t == 3 && !strcmp(tf[t].field, "auto")) continue;
                        if ((t == 1 || t == 5) &&
                            (!strncmp(tf[t].field, "pkcs11:", 7) ||
                             !strncmp(tf[t].field, "provider:", 9)))
                            continue;
                        line = tf[t].line ? tf[t].line : site->tls_listen_line[0];
                        if (access(tf[t].field, R_OK) != 0) {
                            set_error(error, error_len, path, line,
                                      "%s: %s: %s", tf[t].name, tf[t].field,
                                      strerror(errno));
                            return -1;
                        }
                    }
                }
            }
            {
                unsigned r;
                for (r = 0; r < site->route_count; r++) {
                    Route *route = &site->routes[r];
                    if (route->type == ROUTE_FASTCGI && route->script[0]) {
                        if (resolve_relative(route->script, sizeof(route->script),
                                             resolve_path)) {
                            snprintf(error, error_len,
                                     "fastcgi script path is too long");
                            return -1;
                        }
                        /* php-fpm rejects SCRIPT_FILENAME values that still
                         * contain ".." components ("Primary script unknown"),
                         * so collapse them before the path reaches a backend. */
                        if (!path_normalize(route->script)) {
                            snprintf(error, error_len,
                                     "fastcgi script path escapes its root");
                            return -1;
                        }
                    }
                    if (route->address.is_unix && route->address.path[0] &&
                        !is_absolute(route->address.path) &&
                        resolve_relative(route->address.path, sizeof(route->address.path),
                                         resolve_path)) {
                        snprintf(error, error_len, "unix socket path is too long");
                        return -1;
                    }
                }
            }
        }
    }
    return 0;
}

Route *config_route(const Site *site, const char *path) {
    const Route *best = NULL;
    size_t best_len = 0;
    unsigned i;
    for (i = 0; i < site->route_count; i++) {
        size_t len = strlen(site->routes[i].prefix);
        if (len > best_len && !strncmp(path, site->routes[i].prefix, len)) {
            best = &site->routes[i];
            best_len = len;
        }
    }
    return (Route *)best;
}

int config_gzip_mime(const Site *site, const char *mime) {
    const char *p;
    size_t blen, i;
    if (!site || !site->gzip || !mime) return 0;
    blen = strcspn(mime, ";");
    while (blen > 0 && (mime[blen - 1] == ' ' || mime[blen - 1] == '\t')) blen--;
    while (*mime == ' ') { mime++; if (blen) blen--; }
    if (!blen) return 0;
    p = site->gzip_types;
    while (*p) {
        const char *t;
        size_t tl;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        t = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        tl = (size_t)(p - t);
        if (tl == blen) {
            for (i = 0; i < blen; i++) {
                char a = mime[i], b = t[i];
                if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
                if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
                if (a != b) break;
            }
            if (i == blen) return 1;
        }
    }
    return 0;
}
