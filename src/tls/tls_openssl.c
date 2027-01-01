/* OpenSSL TLS backend.
 *
 * Implements src/tls_api.h over the system OpenSSL 3.x shared libraries.
 * Design (mirrors tls_mbedtls.c so both backends behave identically):
 *   - One MfTlsContext per config (created in main, inherited by workers):
 *     holds one SSL_CTX with the explicit suite order + groups, session-ticket
 *     keys, the ALPN wire list and per-site cert/key material.
 *   - One MfTlsConn per connection: an SSL over a custom queue BIO. The BIO
 *     reads from the connection's raw input queue (WANT_READ when empty) and
 *     writes ciphertext to the nonblocking fd (WANT_WRITE on EAGAIN), exactly
 *     like the socket BIO contract, so OpenSSL's record-layer buffering and
 *     retry semantics apply unchanged.
 *   - SNI: the ClientHello server_name callback picks the server block and
 *     installs that site's cert/key on the SSL object (SSL_use_certificate /
 *     SSL_use_PrivateKey ref the parsed material, so it is shared safely).
 *     Exact names win over single-label wildcards, then default_server, then
 *     the first loaded site — restricted to the listener's site mask.
 *   - Suite order is explicit (RFC 9325 section 4.2 / RFC 7905) with
 *     SSL_OP_CIPHER_SERVER_PREFERENCE so the server preference order governs
 *     both TLS 1.2 (cipher list) and TLS 1.3 (ciphersuites).
 *   - Per-site minimum versions are enforced after the handshake (the same
 *     post-handshake check the mbedTLS backend uses), so a shared-IP SNI site
 *     may demand 1.3 while another site allows 1.2.
 *   - Ticket keys are generated once before fork (80 bytes: 16 key name +
 *     32 HMAC + 32 AES) so all workers issue/accept the same tickets.
 *   - OpenSSL 3.0's default DRBG tracks fork ids and auto-reseeds; the
 *     worker-side reseed hook calls RAND_poll() as belt-and-suspenders.
 */
#include "tls_api.h"
#include "tls_hsm_mldsa.h"
#include "module_sys.h"
#include "offload.h"
#include "deflate.h"
#include "quic_tls.h"
#include "common.h"
#include "runtime.h"
#include "sha256.h"
#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/opensslv.h>
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
#include <openssl/core_dispatch.h>
#endif
#if OPENSSL_VERSION_MAJOR >= 4 && !defined(OPENSSL_NO_ECH)
#include <openssl/ech.h>
#endif
#include <openssl/err.h>
#include <openssl/ocsp.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

/* Bound raw ciphertext queued for one handshake/read pump. The server feeds
 * one socket read chunk at a time and immediately pumps OpenSSL; this cap is
 * a defensive ceiling against a caller feeding without draining. */
#define MF_TLS_INPUT_MAX (256u * 1024u)

/* Suite preference order (RFC 9325 section 4.2, RFC 7905). TLS 1.2 names are
 * OpenSSL cipher-string names; TLS 1.3 uses SSL_CTX_set_ciphersuites. Both
 * lists are applied with server preference (SSL_OP_CIPHER_SERVER_PREFERENCE),
 * matching the mbedTLS backend's explicit ordering. */
#define TLS12_CIPHER_LIST \
    "ECDHE-ECDSA-AES256-GCM-SHA384:" \
    "ECDHE-RSA-AES256-GCM-SHA384:" \
    "ECDHE-ECDSA-AES128-GCM-SHA256:" \
    "ECDHE-RSA-AES128-GCM-SHA256:" \
    "ECDHE-ECDSA-CHACHA20-POLY1305:" \
    "ECDHE-RSA-CHACHA20-POLY1305"
#define TLS13_CIPHER_LIST \
    "TLS_AES_256_GCM_SHA384:" \
    "TLS_AES_128_GCM_SHA256:" \
    "TLS_CHACHA20_POLY1305_SHA256"
/* TLS 1.3 groups: NS-recommended hybrid ML-KEM first, then the required
 * classical groups, then the draft raw ML-KEM groups. The classical list is
 * never dropped. OpenSSL >= 3.5 (0x30500000) is the conservative guard for
 * native ML-KEM; older builds keep the classical list and fail closed on PQ
 * config directives. */
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
#define TLS_GROUP_LIST \
    "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:" \
    "X25519:P-256:P-384:" \
    "MLKEM768:MLKEM512:MLKEM1024"
#else
#define TLS_GROUP_LIST "X25519:P-256:P-384"
#endif

typedef struct {
    X509 *x509;                /* owned */
    EVP_PKEY *pkey;            /* owned */
    STACK_OF(X509) *chain;     /* optional extra chain certs from cert file */
    X509 *pq_x509;             /* optional dual-cert ML-DSA material */
    EVP_PKEY *pq_pkey;
    int has_pq;
    SiteName names[MF_MAX_NAMES];
    unsigned name_count;
    unsigned min_minor;
    int is_default;
    int loaded;
    int external_key;             /* private key comes from a crypto provider */
    int cert_compression;
    unsigned cert_comp_line;
    unsigned char *alpn_wire;     /* per-site ALPN preference list */
    size_t alpn_wire_len;
    unsigned char *ocsp_der;      /* per-site DER OCSP staple */
    size_t ocsp_len;
    char ocsp_path[MF_PATH_LEN];  /* staple file, or "auto" */
    int64_t ocsp_mtime_ns;
    int64_t ocsp_size;
    int ocsp_auto;                /* 1 = fetch from the certificate AIA URL */
    uint64_t ocsp_next_fetch_ms;  /* next auto refresh (monotonic ms) */
    int ocsp_fetching;            /* background fetch in flight */
    char cert_path[MF_PATH_LEN];  /* chain file (for the issuer cert) */
    unsigned verify_client;       /* 0 off, 1 optional, 2 required */
    X509_STORE *client_store;     /* client CA + CRLs for mTLS */
    STACK_OF(X509_NAME) *client_ca_names; /* CA DNs sent in CertificateRequest */
} SiteTlsMaterial;

struct MfTlsContext {
    SSL_CTX *ssl_ctx;
    BIO_METHOD *bio_meth;      /* queue BIO method (owned) */
    X509_CRL *crl;             /* owned ref (store holds its own) */
    int crl_loaded;
    SiteTlsMaterial *site_mat; /* MF_MAX_SITES entries */
    int default_site;           /* -1 until finalize picks one */
    SSL_CTX *site_comp_ctx[MF_MAX_SITES]; /* precompressed carrier CTX per site */
    int any_cert;
    unsigned char ticket_keys[80]; /* 16 name + 32 hmac + 32 aes */
    int ticket_ready;
    int tickets_enabled;
    int early_data;
    pthread_mutex_t ocsp_mu;      /* protects ocsp_der swaps vs status cb */
    int ocsp_mu_inited;
#if OPENSSL_VERSION_MAJOR >= 4 && !defined(OPENSSL_NO_ECH)
    OSSL_ECHSTORE *ech_store;
#endif
    unsigned char *alpn_wire;   /* default length-prefixed ALPN list (owned) */
    size_t alpn_wire_len;
    unsigned min_major;
    unsigned min_minor;
    int handshake_offload;      /* 0 off, 1 on, 2 auto (external-key sites) */
    uint64_t external_site_mask;/* bit i set when site i uses external key */
    int ktls;                   /* tls_ktls requested by config */
    int ktls_supported;         /* compiled-in OpenSSL kTLS support */
    int refs;                   /* live TLS/QUIC connections using this ctx */
    int retired;               /* swapped out by config reload */
};

struct MfTlsHsJob;

struct MfTlsConn {
    MfTlsContext *ctx;
    SSL *ssl;
    Buffer in;          /* raw ciphertext not yet consumed by OpenSSL */
    size_t in_off;      /* consumed prefix of in */
    int fd;
    int want_read;
    int want_write;
    int input_eof;
    int handshake_done;
    int dead;
    int site;           /* SNI-selected (or listener default) site index */
    uint64_t site_mask; /* cfg.sites[] indices served by this listener */
    int default_site;   /* fallback site when SNI is absent/unmatched */
    int is_quic;        /* QUIC TLS handshake: ALPN restricted to h3 */
    char alpn[256];     /* negotiated ALPN protocol (NUL-terminated) */
    int mod_tls_site;   /* TLS_HELLO-selected site, -1 = default */
    char mod_tls_alpn[64]; /* TLS_HELLO-selected ALPN, "" = default */
    /* Async external-key handshake offload (memory-BIO) state. */
    int mem_hs;         /* handshake currently uses memory BIOs */
    int hs_need_step;   /* input/state changed since last worker step */
    int hs_busy;        /* worker job in flight */
    int hs_have_result; /* completed job result waiting to be processed */
    int hs_result;      /* HS_RES_* */
    int hs_ok_pending;  /* handshake completed, waiting to flush final output */
    Buffer hs_out;      /* handshake ciphertext waiting for socket write */
    size_t hs_out_off;
    struct MfTlsHsJob *hs_job;
    int destroy_pending;/* destroy deferred until in-flight job completes */
    MfTlsAsyncNotify notify;
    void *notify_arg;
    /* Direct socket-BIO mode (kTLS request or software fallback). */
    int direct_io;
    int ktls_active;
    int ktls_send;
    int ktls_recv;
    void *mod_set_ref;  /* module generation pinned during offloaded HS */
};

/* ---------- error reporting ---------- */

/* ---------- hostname matching (SNI) ---------- */

static void ascii_lower(char *out, const unsigned char *in, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        unsigned char c = in[i];
        out[i] = (char)((c >= 'A' && c <= 'Z') ? c + 32 : c);
    }
    out[len] = 0;
}

static int sni_name_match(const SiteName *name, const char *host) {
    size_t hn = strlen(host), nn;
    if (!name->name[0]) return 0;
    nn = strlen(name->name);
    if (!name->is_wildcard)
        return hn == nn && !memcmp(host, name->name, nn);
    {
        /* "*.suffix" matches exactly one leading DNS label: one dot in the
         * whole host, and the suffix after it matches byte-for-byte. */
        size_t suffix_len;
        const char *dot;
        if (nn < 3 || name->name[0] != '*' || name->name[1] != '.') return 0;
        suffix_len = nn - 2;
        if (hn < 2) return 0;
        dot = memchr(host, '.', hn);
        if (!dot || dot == host) return 0;
        if (memchr(dot + 1, '.', (size_t)(host + hn - dot - 1))) return 0;
        if ((size_t)(host + hn - dot - 1) != suffix_len) return 0;
        return !memcmp(dot + 1, name->name + 2, suffix_len);
    }
}

/* Apache/nginx-like precedence: exact, single-label wildcard, listener
 * default, first allowed site. Only sites in site_mask (sites bound to the
 * accepting tls_listen socket) may be selected. Returns -1 when no allowed
 * site has a loaded certificate. */
static int select_site(MfTlsContext *ctx, const char *host, uint64_t mask,
                       int preferred_default) {
    int exact = -1, wild = -1, def = -1, first = -1, site_default = -1;
    unsigned i;
    if (!mask) mask = ~(uint64_t)0;
    for (i = 0; i < MF_MAX_SITES; i++) {
        SiteTlsMaterial *mat = &ctx->site_mat[i];
        unsigned k;
        if (!(mask & ((uint64_t)1 << i))) continue;
        if (!mat->loaded) continue;
        if (first < 0) first = (int)i;
        if (mat->is_default && site_default < 0) site_default = (int)i;
        if (host) {
            for (k = 0; k < mat->name_count; k++) {
                if (sni_name_match(&mat->names[k], host)) {
                    if (mat->names[k].is_wildcard) {
                        if (wild < 0) wild = (int)i;
                    } else if (exact < 0) {
                        exact = (int)i;
                    }
                    break;
                }
            }
        }
    }
    if (preferred_default >= 0 && preferred_default < MF_MAX_SITES &&
        (mask & ((uint64_t)1 << preferred_default)) &&
        ctx->site_mat[preferred_default].loaded)
        def = preferred_default;
    else if (site_default >= 0)
        def = site_default;
    if (host) {
        if (exact >= 0) return exact;
        if (wild >= 0) return wild;
    }
    if (def >= 0) return def;
    return first;
}

/* ---------- callbacks ---------- */

/* ClientHello server_name callback. Picks the site by SNI within the
 * listener's site mask and installs that site's cert/key on this SSL object.
 * SSL_use_certificate/SSL_use_PrivateKey up-ref the parsed material, so the
 * context-owned X509/EVP_PKEY stay valid for the connection lifetime. */
static int tls_apply_ssl_verify(SSL *s, const SiteTlsMaterial *mat);

static int tls_install_ssl_chain(SSL *s, const STACK_OF(X509) *chain) {
    int i;
    SSL_clear_chain_certs(s);
    if (!chain) return 0;
    for (i = 0; i < sk_X509_num(chain); i++)
        if (SSL_add1_chain_cert(s, sk_X509_value(chain, i)) != 1) return -1;
    return 0;
}

static int tls_install_ctx_chain(SSL_CTX *c, const STACK_OF(X509) *chain) {
    int i;
    SSL_CTX_clear_chain_certs(c);
    if (!chain) return 0;
    for (i = 0; i < sk_X509_num(chain); i++)
        if (SSL_CTX_add1_chain_cert(c, sk_X509_value(chain, i)) != 1) return -1;
    return 0;
}

/* Parse the SNI extension body from a ClientHello extension. */
static int ch_parse_sni(const unsigned char *ext, size_t len,
                        char *host, size_t host_cap) {
    size_t pos = 2, list_len;
    if (!ext || len < 5) return 0;
    list_len = ((size_t)ext[0] << 8) | ext[1];
    if (list_len + 2 > len) list_len = len - 2;
    while (pos + 3 <= 2 + list_len) {
        unsigned type = ext[pos];
        size_t n = ((size_t)ext[pos + 1] << 8) | ext[pos + 2];
        pos += 3;
        if (pos + n > len) break;
        if (type == 0 && n > 0 && n < host_cap) {
            ascii_lower(host, ext + pos, n);
            return 1;
        }
        pos += n;
    }
    return 0;
}

/* Parse ALPN extension body into a comma-separated protocol list. */
static int ch_parse_alpn(const unsigned char *ext, size_t len,
                         char *out, size_t cap) {
    size_t pos = 2, used = 0, list_len;
    if (!ext || len < 2 || !cap) return 0;
    out[0] = 0;
    list_len = ((size_t)ext[0] << 8) | ext[1];
    if (list_len + 2 > len) list_len = len - 2;
    while (pos < 2 + list_len) {
        size_t n = ext[pos++];
        if (!n || pos + n > 2 + list_len) break;
        if (used + (used ? 1u : 0u) + n + 1 > cap) break;
        if (used) out[used++] = ',';
        memcpy(out + used, ext + pos, n);
        used += n;
        out[used] = 0;
        pos += n;
    }
    return used != 0;
}

static int alpn_list_has(const char *list, const char *proto) {
    size_t pl = strlen(proto), pos = 0, ll = strlen(list);
    while (pos <= ll) {
        size_t end = pos;
        while (end < ll && list[end] != ',') end++;
        if (end - pos == pl && !memcmp(list + pos, proto, pl)) return 1;
        if (end >= ll) break;
        pos = end + 1;
    }
    return 0;
}

/* ClientHello callback: run TLS_HELLO module filters with parsed SNI and
 * offered ALPN list before certificate / ALPN selection. */
static int client_hello_cb(SSL *s, int *al, void *arg) {
    MfTlsConn *conn = (MfTlsConn *)SSL_get_app_data(s);
    MfTlsContext *ctx = conn ? conn->ctx : NULL;
    const unsigned char *ext = NULL;
    size_t elen = 0;
    char host[256] = "";
    char alpn[256] = "";
    char chosen[64] = "";
    int idx, new_idx = -1;
    (void)arg;
    if (!ctx || !conn) return SSL_CLIENT_HELLO_SUCCESS;
    conn->mod_tls_site = -1;
    conn->mod_tls_alpn[0] = 0;
#ifdef TLSEXT_TYPE_application_layer_protocol_negotiation
    if (SSL_client_hello_get0_ext(s, TLSEXT_TYPE_server_name, &ext, &elen))
        (void)ch_parse_sni(ext, elen, host, sizeof(host));
    if (SSL_client_hello_get0_ext(s,
            TLSEXT_TYPE_application_layer_protocol_negotiation, &ext, &elen))
        (void)ch_parse_alpn(ext, elen, alpn, sizeof(alpn));
#endif
    idx = host[0] ? select_site(ctx, host, conn->site_mask, conn->default_site)
                  : select_site(ctx, NULL, conn->site_mask, conn->default_site);
    if (idx < 0) {
        if (al) *al = SSL_AD_HANDSHAKE_FAILURE;
        return SSL_CLIENT_HELLO_ERROR;
    }
    if (mf_modules_tls_hello(host, alpn, idx, conn->site_mask, &new_idx,
                             chosen, sizeof(chosen))) {
        if (al) *al = SSL_AD_HANDSHAKE_FAILURE;
        return SSL_CLIENT_HELLO_ERROR;
    }
    if (new_idx < 0 || new_idx >= MF_MAX_SITES ||
        !(conn->site_mask & ((uint64_t)1 << new_idx))) {
        if (al) *al = SSL_AD_HANDSHAKE_FAILURE;
        return SSL_CLIENT_HELLO_ERROR;
    }
    if (new_idx != idx && !ctx->site_mat[new_idx].loaded) {
        if (al) *al = SSL_AD_HANDSHAKE_FAILURE;
        return SSL_CLIENT_HELLO_ERROR;
    }
    conn->mod_tls_site = new_idx;
    if (chosen[0]) {
        if (!alpn_list_has(alpn, chosen)) {
            if (al) *al = SSL_AD_NO_APPLICATION_PROTOCOL;
            return SSL_CLIENT_HELLO_ERROR;
        }
        snprintf(conn->mod_tls_alpn, sizeof(conn->mod_tls_alpn), "%s", chosen);
    }
    return SSL_CLIENT_HELLO_SUCCESS;
}

static int sni_callback(SSL *s, int *al, void *arg) {
    MfTlsConn *conn = (MfTlsConn *)SSL_get_app_data(s);
    MfTlsContext *ctx = conn ? conn->ctx : NULL;
    const char *sni;
    char host[256];
    int idx;
    SiteTlsMaterial *mat;
    (void)arg;
    if (!ctx || !conn) return SSL_TLSEXT_ERR_ALERT_FATAL;
    sni = SSL_get_servername(s, TLSEXT_NAMETYPE_host_name);
    if (sni) {
        size_t len = strlen(sni);
        if (len >= sizeof(host)) {
            *al = SSL_AD_HANDSHAKE_FAILURE;
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        ascii_lower(host, (const unsigned char *)sni, len);
        idx = select_site(ctx, host, conn->site_mask, conn->default_site);
    } else {
        idx = select_site(ctx, NULL, conn->site_mask, conn->default_site);
    }
    if (conn->mod_tls_site >= 0) idx = conn->mod_tls_site;
    if (idx < 0) {
        *al = SSL_AD_HANDSHAKE_FAILURE;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    mat = &ctx->site_mat[idx];
    if (!mat->loaded || !mat->x509 || !mat->pkey) {
        *al = SSL_AD_HANDSHAKE_FAILURE;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
#if OPENSSL_VERSION_MAJOR >= 4
    if (ctx->site_comp_ctx[idx]) {
        /* Carrier SSL_CTX holds only this site's cert/key slots with
         * precompressed RFC 8879 zlib certs attached on each CERT_PKEY. */
        SSL_CTX *target = ctx->site_comp_ctx[idx];
        if (SSL_set_SSL_CTX(s, target) != target) {
            *al = SSL_AD_INTERNAL_ERROR;
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        if (tls_apply_ssl_verify(s, mat) != 0) {
            *al = SSL_AD_INTERNAL_ERROR;
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        conn->site = idx;
        return SSL_TLSEXT_ERR_OK;
    }
#endif
    /* Replace any pre-installed default material: key-type slots left over
     * from the default site would otherwise remain selectable (e.g. the
     * default ECDSA cert could still be chosen for an RSA SNI site). */
    SSL_certs_clear(s);
    if (SSL_use_certificate(s, mat->x509) != 1 ||
        SSL_use_PrivateKey(s, mat->pkey) != 1 ||
        tls_install_ssl_chain(s, mat->chain) != 0) {
        *al = SSL_AD_INTERNAL_ERROR;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    if (mat->has_pq &&
        (SSL_use_certificate(s, mat->pq_x509) != 1 ||
         SSL_use_PrivateKey(s, mat->pq_pkey) != 1)) {
        *al = SSL_AD_INTERNAL_ERROR;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    if (tls_apply_ssl_verify(s, mat) != 0) {
        *al = SSL_AD_INTERNAL_ERROR;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    conn->site = idx;
    return SSL_TLSEXT_ERR_OK;
}

/* OCSP stapling: hand the loaded DER response to this connection. The
 * SSL_set_tlsext_status_ocsp_resp ctrl takes ownership of the buffer, so a
 * fresh copy is made per connection. */
static int ocsp_status_callback(SSL *s, void *arg) {
    MfTlsContext *ctx = (MfTlsContext *)arg;
    MfTlsConn *conn = (MfTlsConn *)SSL_get_app_data(s);
    const unsigned char *der = NULL;
    size_t len = 0;
    unsigned char *copy;
    if (!ctx || !conn || conn->site < 0 || conn->site >= MF_MAX_SITES)
        return SSL_TLSEXT_ERR_NOACK;
    if (ctx->ocsp_mu_inited) pthread_mutex_lock(&ctx->ocsp_mu);
    der = ctx->site_mat[conn->site].ocsp_der;
    len = ctx->site_mat[conn->site].ocsp_len;
    copy = (der && len) ? OPENSSL_malloc(len) : NULL;
    if (copy) memcpy(copy, der, len);
    if (ctx->ocsp_mu_inited) pthread_mutex_unlock(&ctx->ocsp_mu);
    if (!copy) return SSL_TLSEXT_ERR_NOACK;
    if (SSL_set_tlsext_status_ocsp_resp(s, (char *)copy, (long)len) != 1) {
        OPENSSL_free(copy);
        return SSL_TLSEXT_ERR_NOACK;
    }
    return SSL_TLSEXT_ERR_OK;
}

/* Encrypted PEM keys fail closed: the password callback never supplies one. */
static int deny_password_cb(char *buf, int size, int rwflag, void *u) {
    (void)buf; (void)rwflag; (void)u;
    if (size > 0) buf[0] = 0;
    return 0;
}

/* ---------- file loaders ----------
 * All loaders accept PEM first and DER as a fallback, mirroring the mbedTLS
 * file parsers (which auto-detect). Encrypted PEM fails closed because the
 * password callback is deny_password_cb. */

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
static X509 *load_cert_file(const char *path) {
    X509 *x = NULL;
    BIO *bio = BIO_new_file(path, "r");
    if (!bio) return NULL;
    x = PEM_read_bio_X509(bio, NULL, deny_password_cb, NULL);
    if (!x) {
        ERR_clear_error();
        (void)BIO_reset(bio);
        x = d2i_X509_bio(bio, NULL);
    }
    BIO_free(bio);
    return x;
}
#endif

/* Load the leaf certificate plus optional issuer chain certificates (PEM
 * concatenation) from a cert file. DER files contain only a leaf. */
static int load_cert_file_chain(const char *path, X509 **leaf_out,
                                STACK_OF(X509) **chain_out) {
    BIO *bio;
    X509 *leaf = NULL;
    STACK_OF(X509) *chain = NULL;
    *leaf_out = NULL;
    if (chain_out) *chain_out = NULL;
    bio = BIO_new_file(path, "r");
    if (!bio) return -1;
    leaf = PEM_read_bio_X509(bio, NULL, deny_password_cb, NULL);
    if (!leaf) {
        ERR_clear_error();
        (void)BIO_reset(bio);
        leaf = d2i_X509_bio(bio, NULL);
    } else {
        X509 *extra;
        while ((extra = PEM_read_bio_X509(bio, NULL, deny_password_cb, NULL)) != NULL) {
            if (!chain) chain = sk_X509_new_null();
            if (!chain || !sk_X509_push(chain, extra)) {
                X509_free(extra);
                if (chain) sk_X509_pop_free(chain, X509_free);
                X509_free(leaf);
                BIO_free(bio);
                return -1;
            }
        }
        ERR_clear_error();
    }
    BIO_free(bio);
    if (!leaf) {
        if (chain) sk_X509_pop_free(chain, X509_free);
        return -1;
    }
    *leaf_out = leaf;
    if (chain_out) *chain_out = chain;
    else if (chain) sk_X509_pop_free(chain, X509_free);
    return 0;
}

static EVP_PKEY *load_key_file(const char *path) {
    EVP_PKEY *pkey = NULL;
    BIO *bio = BIO_new_file(path, "r");
    if (!bio) return NULL;
    pkey = PEM_read_bio_PrivateKey(bio, NULL, deny_password_cb, NULL);
    if (!pkey) {
        ERR_clear_error();
        (void)BIO_reset(bio);
        pkey = d2i_PrivateKey_bio(bio, NULL);
    }
    BIO_free(bio);
    return pkey;
}

static X509_CRL *load_crl_file(const char *path) {
    X509_CRL *crl = NULL;
    BIO *bio = BIO_new_file(path, "r");
    if (!bio) return NULL;
    crl = PEM_read_bio_X509_CRL(bio, NULL, deny_password_cb, NULL);
    if (!crl) {
        ERR_clear_error();
        (void)BIO_reset(bio);
        crl = d2i_X509_CRL_bio(bio, NULL);
    }
    BIO_free(bio);
    return crl;
}

static int tls_add_ca_cert(X509_STORE *store, STACK_OF(X509_NAME) *names,
                           X509 *x) {
    X509_NAME *nm;
    if (X509_STORE_add_cert(store, x) != 1) return -1;
    nm = X509_NAME_dup(X509_get_subject_name(x));
    if (!nm) return -1;
    if (!sk_X509_NAME_push(names, nm)) {
        X509_NAME_free(nm);
        return -1;
    }
    return 0;
}

/* Loads a PEM bundle (or single DER certificate) of trusted client CAs into
 * a fresh X509_STORE and collects the subject DNs for CertificateRequest. */
static int tls_load_client_ca(const char *path, X509_STORE **store_out,
                              STACK_OF(X509_NAME) **names_out,
                              char *error, size_t error_len) {
    BIO *bio = NULL;
    X509_STORE *store = X509_STORE_new();
    STACK_OF(X509_NAME) *names = sk_X509_NAME_new_null();
    int count = 0;
    if (!store || !names) {
        if (error && error_len)
            snprintf(error, error_len, "out of memory loading client CA bundle %s",
                     path);
        goto fail;
    }
    bio = BIO_new_file(path, "r");
    if (!bio) {
        if (error && error_len)
            snprintf(error, error_len, "failed to read client CA bundle %s",
                     path);
        goto fail;
    }
    for (;;) {
        X509 *x = PEM_read_bio_X509(bio, NULL, deny_password_cb, NULL);
        if (!x) break;
        if (tls_add_ca_cert(store, names, x) != 0) {
            X509_free(x);
            if (error && error_len)
                snprintf(error, error_len,
                         "failed to parse client CA bundle %s", path);
            BIO_free(bio);
            goto fail;
        }
        X509_free(x);
        count++;
    }
    BIO_free(bio);
    bio = NULL;
    ERR_clear_error();
    if (!count) {
        bio = BIO_new_file(path, "r");
        if (bio) {
            X509 *x = d2i_X509_bio(bio, NULL);
            if (x) {
                if (tls_add_ca_cert(store, names, x) != 0) {
                    X509_free(x);
                    BIO_free(bio);
                    if (error && error_len)
                        snprintf(error, error_len,
                                 "failed to parse client CA bundle %s", path);
                    ERR_clear_error();
                    goto fail;
                }
                X509_free(x);
                count++;
            }
            BIO_free(bio);
        }
    }
    if (!count) {
        if (error && error_len)
            snprintf(error, error_len, "failed to parse client CA bundle %s",
                     path);
        goto fail;
    }
    *store_out = store;
    *names_out = names;
    return 0;
fail:
    ERR_clear_error();
    sk_X509_NAME_pop_free(names, X509_NAME_free);
    X509_STORE_free(store);
    return -1;
}

static int tls_verify_mode(unsigned verify_client) {
    if (!verify_client) return SSL_VERIFY_NONE;
    return SSL_VERIFY_PEER | SSL_VERIFY_CLIENT_ONCE |
           (verify_client >= 2 ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0);
}

static STACK_OF(X509_NAME) *tls_dup_client_ca_names(const SiteTlsMaterial *mat) {
    STACK_OF(X509_NAME) *out;
    int i;
    if (!mat || !mat->client_ca_names) return NULL;
    out = sk_X509_NAME_new_null();
    if (!out) return NULL;
    for (i = 0; i < sk_X509_NAME_num(mat->client_ca_names); i++) {
        X509_NAME *nm = X509_NAME_dup(
            sk_X509_NAME_value(mat->client_ca_names, i));
        if (!nm || !sk_X509_NAME_push(out, nm)) {
            X509_NAME_free(nm);
            sk_X509_NAME_pop_free(out, X509_NAME_free);
            return NULL;
        }
    }
    return out;
}

static int tls_apply_ssl_verify(SSL *s, const SiteTlsMaterial *mat) {
    if (!s || !mat) return -1;
    if (!mat->verify_client) {
        SSL_set_verify(s, SSL_VERIFY_NONE, NULL);
        SSL_set_client_CA_list(s, NULL);
        return 0;
    }
    SSL_set_verify(s, tls_verify_mode(mat->verify_client), NULL);
    if (mat->client_store &&
        SSL_set1_verify_cert_store(s, mat->client_store) != 1)
        return -1;
    if (mat->client_ca_names) {
        STACK_OF(X509_NAME) *names = tls_dup_client_ca_names(mat);
        if (!names) return -1;
        SSL_set_client_CA_list(s, names);
    }
    return 0;
}

static int tls_apply_ctx_verify(SSL_CTX *c, const SiteTlsMaterial *mat) {
    if (!c || !mat) return -1;
    if (!mat->verify_client) {
        SSL_CTX_set_verify(c, SSL_VERIFY_NONE, NULL);
        SSL_CTX_set_client_CA_list(c, NULL);
        return 0;
    }
    SSL_CTX_set_verify(c, tls_verify_mode(mat->verify_client), NULL);
    if (mat->client_store &&
        SSL_CTX_set1_verify_cert_store(c, mat->client_store) != 1)
        return -1;
    if (mat->client_ca_names) {
        STACK_OF(X509_NAME) *names = tls_dup_client_ca_names(mat);
        if (!names) return -1;
        SSL_CTX_set_client_CA_list(c, names);
    }
    return 0;
}

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
/* ML-DSA keys/certs use the standard OID names OpenSSL 3.5+ exposes to
 * EVP_PKEY_is_a. Only the FIPS 204 parameter sets are accepted in the PQ
 * dual-cert slot; wrong-type material fails closed. */
static int is_mldsa_pkey(EVP_PKEY *pkey) {
    return pkey && (EVP_PKEY_is_a(pkey, "ML-DSA-44") ||
                    EVP_PKEY_is_a(pkey, "ML-DSA-65") ||
                    EVP_PKEY_is_a(pkey, "ML-DSA-87"));
}

static int is_mldsa_cert(X509 *x509) {
    EVP_PKEY *pk = X509_get_pubkey(x509);
    int ok = is_mldsa_pkey(pk);
    EVP_PKEY_free(pk);
    return ok;
}
#endif

/* ---------- context ---------- */

const MfTlsCapability *mf_tls_context_create(MfTlsContext **ctx_out,
                                             const MfTlsCapability **capability_out) {
    static MfTlsCapability cap;
    MfTlsContext *ctx;
    unsigned i;

    memset(&cap, 0, sizeof(cap));
    if (!ctx_out) return NULL;
    *ctx_out = NULL;
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;
    ctx->default_site = -1;
    ctx->min_major = 1;
    ctx->min_minor = 2;
    ctx->handshake_offload = 2;
#if defined(SSL_OP_ENABLE_KTLS) && !defined(OPENSSL_NO_KTLS)
    ctx->ktls_supported = 1;
#else
    ctx->ktls_supported = 0;
#endif
    if (pthread_mutex_init(&ctx->ocsp_mu, NULL) == 0) ctx->ocsp_mu_inited = 1;
    ctx->site_mat = calloc(MF_MAX_SITES, sizeof(*ctx->site_mat));
    if (!ctx->site_mat) goto fail;
    for (i = 0; i < MF_MAX_SITES; i++)
        ctx->site_mat[i].min_minor = 2;

    ctx->ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx->ssl_ctx) goto fail;
    /* Server suite preference governs TLS 1.2 and 1.3 selection. The
     * IGNORE_UNEXPECTED_EOF option matches the mbedTLS backend, which maps a
     * bare transport EOF to end-of-stream instead of a hard error. */
    SSL_CTX_set_options(ctx->ssl_ctx,
                        SSL_OP_CIPHER_SERVER_PREFERENCE |
                        SSL_OP_IGNORE_UNEXPECTED_EOF);
    SSL_CTX_set_min_proto_version(ctx->ssl_ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx->ssl_ctx, TLS1_3_VERSION);
    if (SSL_CTX_set_cipher_list(ctx->ssl_ctx, TLS12_CIPHER_LIST) != 1)
        goto fail;
    if (SSL_CTX_set_ciphersuites(ctx->ssl_ctx, TLS13_CIPHER_LIST) != 1)
        goto fail;
    if (SSL_CTX_set1_groups_list(ctx->ssl_ctx, TLS_GROUP_LIST) != 1)
        goto fail;
    /* Session-ID resumption in the worker that accepts the connection. */
    SSL_CTX_set_session_cache_mode(ctx->ssl_ctx, SSL_SESS_CACHE_SERVER);
    SSL_CTX_set_client_hello_cb(ctx->ssl_ctx, client_hello_cb, ctx);
    SSL_CTX_set_tlsext_servername_callback(ctx->ssl_ctx, sni_callback);
    /* OCSP stapling: the status callback hands the loaded DER response to
     * connections that request status_request. */
    SSL_CTX_set_tlsext_status_cb(ctx->ssl_ctx, ocsp_status_callback);
    SSL_CTX_set_tlsext_status_arg(ctx->ssl_ctx, ctx);
    /* Stateless session tickets: one 80-byte key set generated before fork so
     * every worker issues and accepts the same tickets. SSL_OP_NO_TICKET (set
     * by mf_tls_context_set_tickets(0)) gates both TLS 1.2 tickets and the
     * TLS 1.3 NewSessionTicket flow. */
    if (RAND_bytes(ctx->ticket_keys, sizeof(ctx->ticket_keys)) != 1)
        goto fail;
    if (SSL_CTX_set_tlsext_ticket_keys(ctx->ssl_ctx, ctx->ticket_keys,
                                        sizeof(ctx->ticket_keys)) != 1)
        goto fail;
    ctx->ticket_ready = 1;
    ctx->tickets_enabled = 1;
    /* ALPN default: HTTP/1.1. */
    if (mf_tls_context_set_alpn(ctx, "http/1.1", NULL, 0) != 0) goto fail;

    cap.backend = MF_TLS_BACKEND_OPENSSL;
    cap.name = "OpenSSL";
    cap.version = OpenSSL_version(OPENSSL_VERSION);
    cap.max_major = 1;
    cap.max_minor = 3;
    cap.tickets = ctx->ticket_ready;
    cap.ocsp_stapling = 1;
    cap.crl = 1;
    cap.mtls = 1;
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    cap.mlkem = 1;          /* TLS_GROUP_LIST above accepted by this OpenSSL */
    {
        /* Honest capability probe: native ML-DSA must be available from the
         * active providers, not merely present in the headers. */
        EVP_PKEY_CTX *probe =
            EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
        if (probe) {
            cap.mldsa = 1;
            EVP_PKEY_CTX_free(probe);
        } else {
            ERR_clear_error();
        }
    }
#else
    cap.mlkem = 0;          /* no post-quantum groups */
    cap.mldsa = 0;          /* no ML-DSA authentication */
#endif
    cap.alpn = 1;
    cap.resumption = 1;     /* session-ID cache + tickets */
    cap.ktls = ctx->ktls_supported;
    cap.handshake_offload = 1;
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    cap.quic_tls = 1;       /* SSL_set_quic_tls_cbs (RFC 9001 third-party QUIC) */
#else
    cap.quic_tls = 0;
#endif
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    cap.early_data = 1;
#else
    cap.early_data = 0;
#endif
#if OPENSSL_VERSION_MAJOR >= 4 && !defined(OPENSSL_NO_ECH)
    cap.ech = 1;
#else
    cap.ech = 0;
#endif
#if OPENSSL_VERSION_MAJOR >= 4
    {
        /* Probe that OpenSSL's certificate-compression support (zlib BIO
         * filter) is actually compiled in and usable, not just headers. */
        SSL_CTX *pctx = SSL_CTX_new(TLS_server_method());
        int algs[2] = {TLSEXT_comp_cert_zlib, 0};
        if (pctx) {
            if (SSL_CTX_set1_cert_comp_preference(pctx, algs, 1) == 1)
                cap.cert_compression = 1;
            SSL_CTX_free(pctx);
        }
        ERR_clear_error();
    }
#endif
    *ctx_out = ctx;
    if (capability_out) *capability_out = &cap;
    return &cap;

fail:
    mf_tls_context_destroy(ctx);
    return NULL;
}

static int copy_alpn_wire(const char *protocols, unsigned char **out,
                           size_t *out_len) {
    size_t len, w = 0;
    const char *p, *end;
    unsigned char *wire;
    *out = NULL;
    *out_len = 0;
    if (!protocols || !protocols[0]) return 0;
    len = strlen(protocols);
    wire = malloc(len + 1);
    if (!wire) return -1;
    p = protocols;
    end = protocols + len;
    while (p < end) {
        const char *comma = memchr(p, ',', (size_t)(end - p));
        size_t tl = comma ? (size_t)(comma - p) : (size_t)(end - p);
        if (tl == 0 || tl > 255) { free(wire); return -1; }
        wire[w++] = (unsigned char)tl;
        memcpy(wire + w, p, tl);
        w += tl;
        p = comma ? comma + 1 : end;
    }
    *out = wire;
    *out_len = w;
    return 0;
}

/* ---------- external key provider (PKCS#11/provider URIs) ---------- */
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
static int g_ext_ec_ex_index = -1;
static int g_ext_rsa_ex_index = -1;

static void ext_key_ex_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad,
                            int idx, long argl, void *argp) {
    (void)parent; (void)ad; (void)idx; (void)argl; (void)argp;
    free(ptr);
}

static int ext_split_uri(const char *uri, char *provider, size_t pcap,
                         const char **key_uri) {
    if (!uri) return -1;
    if (!strncmp(uri, "pkcs11:", 7)) {
        snprintf(provider, pcap, "pkcs11");
        *key_uri = uri;
        return 0;
    }
    if (!strncmp(uri, "provider:", 9)) {
        const char *p = uri + 9, *colon = strchr(p, ':');
        size_t n;
        if (!colon || colon == p) return -1;
        n = (size_t)(colon - p);
        if (n >= pcap) return -1;
        memcpy(provider, p, n); provider[n] = 0;
        *key_uri = colon + 1;
        return 0;
    }
    return -1;
}

static ECDSA_SIG *ext_ec_sign_sig(const unsigned char *dgst, int dlen,
                                  const BIGNUM *in_kinv, const BIGNUM *in_r,
                                  EC_KEY *eckey) {
    const char *uri;
    char provider[32], err[256] = "";
    const char *key_uri = NULL;
    unsigned char raw[256];
    size_t rawlen = 0;
    ECDSA_SIG *sig;
    BIGNUM *r, *s;
    size_t half;
    (void)in_kinv; (void)in_r;
    if (!eckey || g_ext_ec_ex_index < 0) return NULL;
    uri = EC_KEY_get_ex_data(eckey, g_ext_ec_ex_index);
    if (!uri || ext_split_uri(uri, provider, sizeof(provider), &key_uri)) return NULL;
    if (dgst == NULL || dlen <= 0 || dlen > 128) return NULL;
    if (mf_modules_crypto_sign(provider, key_uri, "ECDSA-RAW", dgst,
                               (size_t)dlen, raw, &rawlen, sizeof(raw),
                               err, sizeof(err))) {
        ERR_clear_error();
        return NULL;
    }
    ERR_clear_error();
    if (rawlen < 2 || (rawlen & 1)) return NULL;
    half = rawlen / 2;
    r = BN_bin2bn(raw, (int)half, NULL);
    s = BN_bin2bn(raw + half, (int)half, NULL);
    sig = ECDSA_SIG_new();
    if (!r || !s || !sig || ECDSA_SIG_set0(sig, r, s) != 1) {
        BN_free(r); BN_free(s); ECDSA_SIG_free(sig);
        return NULL;
    }
    return sig;
}

static int ext_ec_sign(int type, const unsigned char *dgst, int dlen,
                       unsigned char *sig, unsigned int *siglen,
                       const BIGNUM *kinv, const BIGNUM *r, EC_KEY *eckey) {
    ECDSA_SIG *es = ext_ec_sign_sig(dgst, dlen, kinv, r, eckey);
    int dl;
    unsigned char *p;
    (void)type;
    if (!es) return 0;
    dl = i2d_ECDSA_SIG(es, NULL);
    if (dl <= 0) { ECDSA_SIG_free(es); return 0; }
    if (!sig) { if (siglen) *siglen = (unsigned int)dl; ECDSA_SIG_free(es); return 1; }
    p = sig;
    dl = i2d_ECDSA_SIG(es, &p);
    ECDSA_SIG_free(es);
    if (dl <= 0) return 0;
    if (siglen) *siglen = (unsigned int)dl;
    return 1;
}

static void ext_rsa_ex_free_cb(void *parent, void *ptr, CRYPTO_EX_DATA *ad,
                               int idx, long argl, void *argp) {
    (void)parent; (void)ad; (void)idx; (void)argl; (void)argp;
    free(ptr);
}

static int ext_rsa_priv_enc(int flen, const unsigned char *from,
                            unsigned char *to, RSA *rsa, int padding) {
    const char *uri;
    char provider[32], err[256] = "";
    const char *key_uri = NULL;
    unsigned char enc[512];
    int size = RSA_size(rsa);
    size_t slen = 0;
    int st;
    const unsigned char *input = from;
    int inlen = flen;
    if (!rsa || g_ext_rsa_ex_index < 0 || size <= 0 ||
        (size_t)size > sizeof(enc))
        return -1;
    uri = RSA_get_ex_data(rsa, g_ext_rsa_ex_index);
    if (!uri || ext_split_uri(uri, provider, sizeof(provider), &key_uri))
        return -1;
    if (padding == RSA_PKCS1_PADDING) {
        if (RSA_padding_add_PKCS1_type_1(enc, size, from, flen) != 1)
            return -1;
        input = enc;
        inlen = size;
    } else if (padding == RSA_NO_PADDING) {
        if (flen != size) return -1;
    } else if (padding == RSA_PKCS1_PSS_PADDING ||
               padding == RSA_PKCS1_OAEP_PADDING) {
        /* OpenSSL hands us the encoded message for these paddings. */
        if (flen != size) return -1;
    } else {
        return -1;
    }
    st = mf_modules_crypto_sign(provider, key_uri, "RSA-RAW", input,
                                (size_t)inlen, to, &slen, (size_t)size,
                                err, sizeof(err));
    /* Provider libraries may pollute libcrypto's per-thread error queue
     * (e.g. SoftHSM's OpenSSL calls); SSL_get_error() would misread that as
     * an SSL protocol error on a WANT_READ handshake step. */
    ERR_clear_error();
    if (st != 0 || slen != (size_t)size) return -1;
    return size;
}

static int ext_rsa_priv_dec(int flen, const unsigned char *from,
                            unsigned char *to, RSA *rsa, int padding) {
    (void)flen; (void)from; (void)to; (void)rsa; (void)padding;
    return -1;
}

static EVP_PKEY *load_external_rsa_pkey(X509 *x509, const char *uri,
                                        char *error, size_t error_len) {
    EVP_PKEY *pub = X509_get_pubkey(x509);
    RSA *src = NULL, *rsa = NULL;
    EVP_PKEY *out = NULL;
    const BIGNUM *n = NULL, *e = NULL;
    RSA_METHOD *meth;
    char *uridup;
    if (!pub) {
        if (error && error_len) snprintf(error, error_len, "certificate has no public key");
        return NULL;
    }
    if (EVP_PKEY_base_id(pub) != EVP_PKEY_RSA) {
        EVP_PKEY_free(pub);
        return NULL;
    }
    src = EVP_PKEY_get1_RSA(pub);
    EVP_PKEY_free(pub);
    if (!src) {
        if (error && error_len) snprintf(error, error_len, "cannot extract RSA public key");
        return NULL;
    }
    RSA_get0_key(src, &n, &e, NULL);
    rsa = RSA_new();
    if (!rsa || !n || !e ||
        RSA_set0_key(rsa, BN_dup(n), BN_dup(e), NULL) != 1) {
        RSA_free(src);
        RSA_free(rsa);
        if (error && error_len) snprintf(error, error_len, "cannot build external RSA key");
        return NULL;
    }
    RSA_free(src);
    meth = RSA_meth_new("arremon-external-rsa", RSA_METHOD_FLAG_NO_CHECK);
    if (!meth ||
        RSA_meth_set_priv_enc(meth, ext_rsa_priv_enc) != 1 ||
        RSA_meth_set_priv_dec(meth, ext_rsa_priv_dec) != 1) {
        RSA_meth_free(meth);
        RSA_free(rsa);
        if (error && error_len) snprintf(error, error_len, "cannot create RSA method");
        return NULL;
    }
    RSA_set_method(rsa, meth);
    RSA_set_flags(rsa, RSA_FLAG_EXT_PKEY);
    if (g_ext_rsa_ex_index < 0)
        g_ext_rsa_ex_index = RSA_get_ex_new_index(0, NULL, NULL, NULL,
                                                  ext_rsa_ex_free_cb);
    if (g_ext_rsa_ex_index < 0) {
        RSA_meth_free(meth);
        RSA_free(rsa);
        if (error && error_len) snprintf(error, error_len, "cannot allocate RSA ex_data index");
        return NULL;
    }
    uridup = strdup(uri);
    if (!uridup || RSA_set_ex_data(rsa, g_ext_rsa_ex_index, uridup) != 1) {
        free(uridup);
        RSA_free(rsa);
        if (error && error_len) snprintf(error, error_len, "cannot attach external key URI");
        return NULL;
    }
    out = EVP_PKEY_new();
    if (!out || EVP_PKEY_assign_RSA(out, rsa) != 1) {
        EVP_PKEY_free(out);
        RSA_free(rsa);
        if (error && error_len) snprintf(error, error_len, "cannot build external RSA EVP_PKEY");
        return NULL;
    }
    return out;
}

static EVP_PKEY *load_external_pkey(X509 *x509, const char *uri,
                                    char *error, size_t error_len) {
    EVP_PKEY *pub = NULL, *out = NULL;
    EC_KEY *ec = NULL, *ec2 = NULL;
    EC_KEY_METHOD *meth = NULL;
    char *uridup = NULL;
    char provider[32];
    const char *key_uri = NULL;
    if (ext_split_uri(uri, provider, sizeof(provider), &key_uri)) {
        if (error && error_len)
            snprintf(error, error_len,
                     "external TLS key URI must use pkcs11: or provider: scheme");
        return NULL;
    }
    pub = X509_get_pubkey(x509);
    if (!pub) {
        if (error && error_len) snprintf(error, error_len, "certificate has no public key");
        return NULL;
    }
    if (EVP_PKEY_base_id(pub) == EVP_PKEY_RSA) {
        EVP_PKEY_free(pub);
        return load_external_rsa_pkey(x509, uri, error, error_len);
    }
    if (EVP_PKEY_is_a(pub, "ML-DSA-44") || EVP_PKEY_is_a(pub, "ML-DSA-65") ||
        EVP_PKEY_is_a(pub, "ML-DSA-87")) {
        EVP_PKEY_free(pub);
        return mf_hsm_mldsa_key_from_uri(x509, uri, error, error_len);
    }
    if (EVP_PKEY_base_id(pub) != EVP_PKEY_EC) {
        EVP_PKEY_free(pub);
        if (error && error_len)
            snprintf(error, error_len,
                     "external TLS key provider supports RSA, EC and ML-DSA certificates");
        return NULL;
    }
    ec = EVP_PKEY_get1_EC_KEY(pub);
    EVP_PKEY_free(pub);
    if (!ec) {
        if (error && error_len) snprintf(error, error_len, "cannot extract EC public key");
        return NULL;
    }
    ec2 = EC_KEY_dup(ec);
    EC_KEY_free(ec);
    if (!ec2) {
        if (error && error_len) snprintf(error, error_len, "cannot duplicate EC key");
        return NULL;
    }
    if (g_ext_ec_ex_index < 0)
        g_ext_ec_ex_index = EC_KEY_get_ex_new_index(0, NULL, NULL, NULL, ext_key_ex_free);
    if (g_ext_ec_ex_index < 0) {
        EC_KEY_free(ec2);
        if (error && error_len) snprintf(error, error_len, "cannot allocate key ex_data index");
        return NULL;
    }
    uridup = strdup(uri);
    if (!uridup || EC_KEY_set_ex_data(ec2, g_ext_ec_ex_index, uridup) != 1) {
        free(uridup); EC_KEY_free(ec2);
        if (error && error_len) snprintf(error, error_len, "cannot attach external key URI");
        return NULL;
    }
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    meth = EC_KEY_METHOD_new(EC_KEY_get_method(ec2));
    if (meth) {
        EC_KEY_METHOD_set_sign(meth, ext_ec_sign, NULL, ext_ec_sign_sig);
        EC_KEY_set_method(ec2, meth);
    }
#else
    {
        const EC_KEY_METHOD *orig = EC_KEY_get_method(ec2);
        meth = EC_KEY_METHOD_new(orig);
        if (meth) {
            EC_KEY_METHOD_set_sign(meth, ext_ec_sign, NULL, ext_ec_sign_sig);
            EC_KEY_set_method(ec2, meth);
        }
    }
#endif
    out = EVP_PKEY_new();
    if (!out || EVP_PKEY_assign_EC_KEY(out, ec2) != 1) {
        EVP_PKEY_free(out);
        EC_KEY_free(ec2);
        if (error && error_len) snprintf(error, error_len, "cannot build external EVP_PKEY");
        return NULL;
    }
    return out;
}
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

int mf_tls_context_add_cert(MfTlsContext *ctx, const MfTlsCertSource *source,
                            char *error, size_t error_len) {
    SiteTlsMaterial *mat;
    X509 *x509;
    EVP_PKEY *pkey;
    X509 *pq_x509 = NULL;
    EVP_PKEY *pq_pkey = NULL;
    X509_STORE *client_store = NULL;
    STACK_OF(X509_NAME) *client_names = NULL;
    int want_pq;
    int is_external;
    unsigned k;

    if (!ctx || !source) {
        if (error && error_len) snprintf(error, error_len, "null context or source");
        return -1;
    }
    if (source->site_index >= MF_MAX_SITES) {
        if (error && error_len) snprintf(error, error_len, "site index out of range");
        return -1;
    }
#if OPENSSL_VERSION_MAJOR < 4
    if (source->cert_compression) {
        if (error && error_len)
            snprintf(error, error_len,
                     "tls_cert_compression requires OpenSSL 4.0+ with zlib support");
        return -1;
    }
#endif
    if (!source->cert_path[0] || !source->key_path[0]) {
        if (error && error_len) snprintf(error, error_len, "missing cert or key path");
        return -1;
    }
    want_pq = source->pq_cert_path[0] || source->pq_key_path[0];
    if (want_pq) {
        if (!source->pq_cert_path[0] || !source->pq_key_path[0]) {
            if (error && error_len)
                snprintf(error, error_len,
                         "tls_cert_pq and tls_key_pq must be specified together");
            return -1;
        }
#if OPENSSL_VERSION_NUMBER < 0x30500000L
        if (error && error_len)
            snprintf(error, error_len,
                     "tls_cert_pq/tls_key_pq (ML-DSA) require OpenSSL 3.5 or newer");
        return -1;
#endif
    }
    mat = &ctx->site_mat[source->site_index];
    if (mat->loaded) {
        if (error && error_len) snprintf(error, error_len, "duplicate certificate for site %u",
                                         source->site_index);
        return -1;
    }
    {
        STACK_OF(X509) *loaded_chain = NULL;
        if (load_cert_file_chain(source->cert_path, &x509, &loaded_chain) != 0) {
            if (error && error_len)
                snprintf(error, error_len, "failed to parse certificate %s",
                         source->cert_path);
            return -1;
        }
        if (loaded_chain) {
            /* Keep chain on the material only once; assigned below on success. */
            mat->chain = loaded_chain;
        }
    }
    if (!x509) {
        if (error && error_len)
            snprintf(error, error_len, "failed to parse certificate %s",
                     source->cert_path);
        return -1;
    }
    is_external = !strncmp(source->key_path, "pkcs11:", 7) ||
                  !strncmp(source->key_path, "provider:", 9);
    if (is_external) {
        pkey = load_external_pkey(x509, source->key_path, error, error_len);
        if (!pkey) {
            X509_free(x509);
            return -1;
        }
    } else {
        pkey = load_key_file(source->key_path);
        if (!pkey) {
            if (error && error_len)
                snprintf(error, error_len, "failed to parse private key %s",
                         source->key_path);
            X509_free(x509);
            return -1;
        }
        if (X509_check_private_key(x509, pkey) != 1) {
            if (error && error_len)
                snprintf(error, error_len, "certificate and private key do not match for site %u",
                         source->site_index);
            X509_free(x509);
            EVP_PKEY_free(pkey);
            return -1;
        }
    }
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    if (want_pq) {
        pq_x509 = load_cert_file(source->pq_cert_path);
        if (!pq_x509) {
            if (error && error_len)
                snprintf(error, error_len,
                         "failed to parse tls_cert_pq certificate %s",
                         source->pq_cert_path);
            X509_free(x509);
            EVP_PKEY_free(pkey);
            return -1;
        }
        if (!is_mldsa_cert(pq_x509)) {
            if (error && error_len)
                snprintf(error, error_len,
                         "tls_cert_pq certificate %s is not an ML-DSA certificate",
                         source->pq_cert_path);
            X509_free(pq_x509);
            X509_free(x509);
            EVP_PKEY_free(pkey);
            return -1;
        }
        pq_pkey = load_key_file(source->pq_key_path);
        if (!pq_pkey) {
            if (error && error_len)
                snprintf(error, error_len,
                         "failed to parse tls_key_pq private key %s",
                         source->pq_key_path);
            X509_free(pq_x509);
            X509_free(x509);
            EVP_PKEY_free(pkey);
            return -1;
        }
        if (!is_mldsa_pkey(pq_pkey)) {
            if (error && error_len)
                snprintf(error, error_len,
                         "tls_key_pq private key %s is not an ML-DSA key",
                         source->pq_key_path);
            EVP_PKEY_free(pq_pkey);
            X509_free(pq_x509);
            X509_free(x509);
            EVP_PKEY_free(pkey);
            return -1;
        }
        if (X509_check_private_key(pq_x509, pq_pkey) != 1) {
            if (error && error_len)
                snprintf(error, error_len,
                         "tls_cert_pq certificate and tls_key_pq private key "
                         "do not match for site %u",
                         source->site_index);
            EVP_PKEY_free(pq_pkey);
            X509_free(pq_x509);
            X509_free(x509);
            EVP_PKEY_free(pkey);
            return -1;
        }
    }
#endif
    if (source->client_ca_path[0]) {
        if (tls_load_client_ca(source->client_ca_path, &client_store,
                               &client_names, error, error_len) != 0) {
            EVP_PKEY_free(pq_pkey);
            X509_free(pq_x509);
            X509_free(x509);
            EVP_PKEY_free(pkey);
            return -1;
        }
    }
    if (source->crl_path[0]) {
        X509_CRL *crl = load_crl_file(source->crl_path);
        if (!crl) {
            if (error && error_len)
                snprintf(error, error_len, "failed to parse CRL %s",
                         source->crl_path);
            sk_X509_NAME_pop_free(client_names, X509_NAME_free);
            X509_STORE_free(client_store);
            EVP_PKEY_free(pq_pkey);
            X509_free(pq_x509);
            X509_free(x509);
            EVP_PKEY_free(pkey);
            return -1;
        }
        if (!client_store) client_store = X509_STORE_new();
        if (!client_store ||
            X509_STORE_add_crl(client_store, crl) != 1 ||
            X509_STORE_set_flags(client_store,
                                 X509_V_FLAG_CRL_CHECK |
                                     X509_V_FLAG_CRL_CHECK_ALL) != 1) {
            if (error && error_len)
                snprintf(error, error_len, "failed to stage CRL %s",
                         source->crl_path);
            X509_CRL_free(crl);
            sk_X509_NAME_pop_free(client_names, X509_NAME_free);
            X509_STORE_free(client_store);
            EVP_PKEY_free(pq_pkey);
            X509_free(pq_x509);
            X509_free(x509);
            EVP_PKEY_free(pkey);
            return -1;
        }
        X509_CRL_free(crl);
    }
    mat->x509 = x509;
    mat->pkey = pkey;
    mat->pq_x509 = pq_x509;
    mat->pq_pkey = pq_pkey;
    mat->has_pq = (pq_x509 != NULL && pq_pkey != NULL);
    mat->name_count = 0;
    for (k = 0; k < source->name_count && k < MF_MAX_NAMES; k++) {
        mat->names[k] = source->names[k];
        /* Defensive normalization: config already sets is_wildcard. */
        if (mat->names[k].name[0] == '*' && mat->names[k].name[1] == '.')
            mat->names[k].is_wildcard = 1;
        mat->name_count++;
    }
    snprintf(mat->cert_path, sizeof(mat->cert_path), "%s", source->cert_path);
    mat->is_default = source->is_default ? 1 : 0;
    for (k = 0; k < mat->name_count; k++)
        if (mat->names[k].is_default) mat->is_default = 1;
    mat->min_minor = (source->min_minor == 3) ? 3 : 2;
    mat->cert_compression = source->cert_compression ? 1 : 0;
    mat->cert_comp_line = source->cert_comp_line;
    mat->external_key = is_external;
    if (is_external)
        ctx->external_site_mask |= (uint64_t)1 << source->site_index;
    mat->verify_client = source->verify_client > 2 ? 2 : source->verify_client;
    free(mat->alpn_wire);
    if (copy_alpn_wire(source->alpn, &mat->alpn_wire,
                        &mat->alpn_wire_len) != 0) {
        sk_X509_NAME_pop_free(client_names, X509_NAME_free);
        X509_STORE_free(client_store);
        if (error && error_len)
            snprintf(error, error_len, "invalid ALPN list for site %u",
                     source->site_index);
        return -1;
    }
    mat->client_store = client_store;
    mat->client_ca_names = client_names;
    mat->loaded = 1;
    ctx->any_cert = 1;
    return 0;
}

int mf_tls_context_add_crl(MfTlsContext *ctx, const char *path,
                           char *error, size_t error_len) {
    X509_CRL *crl;
    if (!ctx || !path || !path[0]) {
        if (error && error_len) snprintf(error, error_len, "null context or CRL path");
        return -1;
    }
    crl = load_crl_file(path);
    if (!crl) {
        if (error && error_len)
            snprintf(error, error_len, "failed to parse CRL %s", path);
        return -1;
    }
    /* The CTX store takes its own reference (X509_STORE_add_crl up-refs);
     * keep ours for the destroy path. Context-wide CRL API; per-site mTLS
     * verification loads CRLs into the site's client_store in add_cert. */
    if (X509_STORE_add_crl(SSL_CTX_get_cert_store(ctx->ssl_ctx), crl) != 1) {
        X509_CRL_free(crl);
        if (error && error_len)
            snprintf(error, error_len, "failed to stage CRL %s", path);
        return -1;
    }
    if (ctx->crl && ctx->crl != crl) X509_CRL_free(ctx->crl);
    ctx->crl = crl;
    ctx->crl_loaded = 1;
    return 0;
}

/* ---------- automatic OCSP fetching (tls_ocsp_staple auto) ---------- */

/* Minimal blocking HTTP POST with short timeouts, used only by the OCSP
 * fetch (startup or a detached refresh thread, never the event loop). */
static int ocsp_http_post(const char *url, const unsigned char *req,
                          long reqlen, unsigned char **body_out,
                          long *body_len_out) {
    const char *p;
    char host[256], port[8] = "80", path[512], hdr[512];
    const char *slash, *colon;
    struct addrinfo hints, *res = NULL, *ai;
    int fd = -1, rc;
    unsigned char *buf = NULL;
    size_t cap = 0, len = 0, hdr_end = 0;
    long content_len = -1;
    if (strncmp(url, "http://", 7) != 0) return -1;
    p = url + 7;
    slash = strchr(p, '/');
    if (slash) {
        size_t hl = (size_t)(slash - p);
        if (hl == 0 || hl >= sizeof(host)) return -1;
        memcpy(host, p, hl); host[hl] = 0;
        snprintf(path, sizeof(path), "%s", slash);
    } else {
        if (!*p || strlen(p) >= sizeof(host)) return -1;
        strcpy(host, p);
        strcpy(path, "/");
    }
    colon = strrchr(host, ':');
    if (colon) {
        size_t pl = strlen(colon + 1);
        if (pl == 0 || pl >= sizeof(port)) return -1;
        memcpy(port, colon + 1, pl + 1);
        ((char *)colon)[0] = 0;
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) return -1;
    for (ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno != EINPROGRESS) { close(fd); fd = -1; continue; }
        {
            struct pollfd pf = { fd, POLLOUT, 0 };
            int so_err = 0; socklen_t sl = sizeof(so_err);
            if (poll(&pf, 1, 3000) <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &sl) != 0 || so_err) {
                close(fd); fd = -1; continue;
            }
        }
        break;
    }
    freeaddrinfo(res);
    if (fd < 0) return -1;
    snprintf(hdr, sizeof(hdr),
             "POST %s HTTP/1.0\r\nHost: %s\r\nContent-Type: application/ocsp-request\r\n"
             "Content-Length: %ld\r\nConnection: close\r\n\r\n", path, host, reqlen);
    {
        size_t hlen = strlen(hdr), off = 0;
        while (off < hlen) {
            ssize_t w = send(fd, hdr + off, hlen - off, MSG_NOSIGNAL);
            if (w > 0) { off += (size_t)w; continue; }
            if (w < 0 && (errno == EAGAIN || errno == EINTR)) {
                struct pollfd pf = { fd, POLLOUT, 0 };
                if (poll(&pf, 1, 3000) > 0) continue;
            }
            close(fd); return -1;
        }
        off = 0;
        while (off < (size_t)reqlen) {
            ssize_t w = send(fd, req + off, (size_t)reqlen - off, MSG_NOSIGNAL);
            if (w > 0) { off += (size_t)w; continue; }
            if (w < 0 && (errno == EAGAIN || errno == EINTR)) {
                struct pollfd pf = { fd, POLLOUT, 0 };
                if (poll(&pf, 1, 3000) > 0) continue;
            }
            close(fd); return -1;
        }
    }
    for (;;) {
        struct pollfd pf = { fd, POLLIN, 0 };
        ssize_t n;
        if (cap == 0) { cap = 8192; buf = malloc(cap); if (!buf) break; }
        if (len + 4096 > cap) {
            unsigned char *nb;
            if (cap >= (1u << 20)) break;
            nb = realloc(buf, cap * 2);
            if (!nb) break;
            buf = nb; cap *= 2;
        }
        if (poll(&pf, 1, 5000) <= 0) { free(buf); buf = NULL; break; }
        n = recv(fd, buf + len, cap - len, 0);
        if (n > 0) {
            size_t scan;
            len += (size_t)n;
            if (!hdr_end) {
                for (scan = 0; scan + 3 < len; scan++)
                    if (buf[scan] == '\r' && buf[scan + 1] == '\n' &&
                        buf[scan + 2] == '\r' && buf[scan + 3] == '\n') {
                        hdr_end = scan + 4; break;
                    }
                if (hdr_end) {
                    unsigned char *cl = memmem(buf, hdr_end, "Content-Length:", 15);
                    if (cl) content_len = strtol((const char *)cl + 15, NULL, 10);
                    else {
                        cl = memmem(buf, hdr_end, "Content-length:", 15);
                        if (cl) content_len = strtol((const char *)cl + 15, NULL, 10);
                    }
                }
            }
            if (hdr_end && content_len >= 0 &&
                len >= hdr_end + (size_t)content_len) break;
            continue;
        }
        if (n == 0) break;
        if (errno == EAGAIN || errno == EINTR) continue;
        free(buf); buf = NULL; break;
    }
    close(fd);
    if (!buf) return -1;
    if (!hdr_end || len <= hdr_end ||
        (len < 12 || memcmp(buf, "HTTP/1.", 7) != 0)) {
        free(buf); return -1;
    }
    {
        unsigned char *body;
        long blen;
        if (content_len >= 0) blen = content_len;
        else blen = (long)(len - hdr_end);
        if (blen <= 0 || (size_t)blen > len - hdr_end) { free(buf); return -1; }
        body = malloc((size_t)blen);
        if (!body) { free(buf); return -1; }
        memcpy(body, buf + hdr_end, (size_t)blen);
        free(buf);
        *body_out = body;
        *body_len_out = blen;
    }
    return 0;
}

/* Fetch a validated OCSP response for leaf from the certificate's AIA URL.
 * Returns 0 with malloc'ed DER in *der_out, -1 on any failure. */
static int tls_ocsp_fetch(const char *cert_path, X509 *leaf,
                          unsigned char **der_out, long *der_len_out) {
    BIO *bio = NULL;
    X509 *issuer = NULL, *cand;
    AUTHORITY_INFO_ACCESS *aia = NULL;
    char url[512] = "";
    OCSP_REQUEST *req = NULL;
    OCSP_CERTID *id = NULL;
    unsigned char *reqder = NULL, *body = NULL, *der = NULL;
    unsigned char *q;
    long reqlen, blen = 0;
    int i, ok = 0;
    if (!leaf || !cert_path || !cert_path[0]) return -1;
    /* Chain file: the issuer is the certificate that issued the leaf. */
    bio = BIO_new_file(cert_path, "r");
    if (!bio) return -1;
    while ((cand = PEM_read_bio_X509(bio, NULL, deny_password_cb, NULL)) != NULL) {
        if (cand == leaf) { X509_free(cand); continue; }
        if (!issuer && X509_check_issued(cand, leaf) == X509_V_OK) {
            issuer = cand;
        } else {
            X509_free(cand);
        }
    }
    BIO_free(bio);
    if (!issuer) return -1;
    aia = X509_get_ext_d2i(leaf, NID_info_access, NULL, NULL);
    if (aia) {
        for (i = 0; i < sk_ACCESS_DESCRIPTION_num(aia); i++) {
            ACCESS_DESCRIPTION *ad = sk_ACCESS_DESCRIPTION_value(aia, i);
            if (ad && OBJ_obj2nid(ad->method) == NID_ad_OCSP &&
                ad->location && ad->location->type == GEN_URI) {
                const unsigned char *u = ASN1_STRING_get0_data(ad->location->d.uniformResourceIdentifier);
                int ul = ASN1_STRING_length(ad->location->d.uniformResourceIdentifier);
                if (u && ul > 0 && (size_t)ul < sizeof(url)) {
                    memcpy(url, u, (size_t)ul);
                    url[ul] = 0;
                }
                break;
            }
        }
    }
    if (!url[0]) { AUTHORITY_INFO_ACCESS_free(aia); X509_free(issuer); return -1; }
    req = OCSP_REQUEST_new();
    id = OCSP_cert_to_id(NULL, leaf, issuer);
    if (!req || !id || !OCSP_request_add0_id(req, id)) goto done;
    id = NULL; /* owned by req now */
    reqlen = i2d_OCSP_REQUEST(req, NULL);
    if (reqlen <= 0) goto done;
    reqder = malloc((size_t)reqlen);
    if (!reqder) goto done;
    q = reqder;
    i2d_OCSP_REQUEST(req, &q);
    if (ocsp_http_post(url, reqder, reqlen, &body, &blen) != 0 || blen <= 0 ||
        blen > (1L << 20)) goto done;
    {
        const unsigned char *p = body;
        OCSP_RESPONSE *resp = d2i_OCSP_RESPONSE(NULL, &p, blen);
        OCSP_BASICRESP *bs = NULL;
        X509_STORE *store = NULL;
        int st = -1, reason = 0;
        ASN1_GENERALIZEDTIME *rev = NULL, *thisupd = NULL, *nextupd = NULL;
        if (!resp || OCSP_response_status(resp) != OCSP_RESPONSE_STATUS_SUCCESSFUL) {
            if (resp) OCSP_RESPONSE_free(resp);
            goto done;
        }
        bs = OCSP_response_get1_basic(resp);
        store = X509_STORE_new();
        if (store && issuer) X509_STORE_add_cert(store, issuer);
        id = OCSP_cert_to_id(NULL, leaf, issuer);
        if (!bs || !store || !id || OCSP_basic_verify(bs, NULL, store, 0) != 1 ||
            OCSP_resp_find_status(bs, id, &st, &reason, &rev, &thisupd, &nextupd) != 1 ||
            st != V_OCSP_CERTSTATUS_GOOD) {
            if (id) OCSP_CERTID_free(id);
            if (store) X509_STORE_free(store);
            if (bs) OCSP_BASICRESP_free(bs);
            OCSP_RESPONSE_free(resp);
            goto done;
        }
        OCSP_CERTID_free(id);
        id = NULL;
        X509_STORE_free(store);
        OCSP_BASICRESP_free(bs);
        {
            int dlen = i2d_OCSP_RESPONSE(resp, NULL);
            if (dlen > 0) {
                der = malloc((size_t)dlen);
                if (der) {
                    unsigned char *w = der;
                    i2d_OCSP_RESPONSE(resp, &w);
                    *der_out = der;
                    *der_len_out = dlen;
                    der = NULL;
                    ok = 1;
                }
            }
        }
        OCSP_RESPONSE_free(resp);
    }
done:
    if (id) OCSP_CERTID_free(id);
    if (req) OCSP_REQUEST_free(req);
    free(reqder);
    free(body);
    if (aia) AUTHORITY_INFO_ACCESS_free(aia);
    if (issuer) X509_free(issuer);
    return ok ? 0 : -1;
}

typedef struct { MfTlsContext *ctx; unsigned site; } OcspFetchArg;

static void *ocsp_refresh_thread(void *argp) {
    OcspFetchArg *a = (OcspFetchArg *)argp;
    SiteTlsMaterial *mat = &a->ctx->site_mat[a->site];
    unsigned char *der = NULL;
    long dlen = 0;
    if (!mat->ocsp_fetching) { /* ctx is process-global and outlives workers */ }
    if (tls_ocsp_fetch(mat->cert_path, mat->x509, &der, &dlen) == 0) {
        if (a->ctx->ocsp_mu_inited) pthread_mutex_lock(&a->ctx->ocsp_mu);
        free(mat->ocsp_der);
        mat->ocsp_der = der;
        mat->ocsp_len = (size_t)dlen;
        if (a->ctx->ocsp_mu_inited) pthread_mutex_unlock(&a->ctx->ocsp_mu);
        mat->ocsp_next_fetch_ms = (uint64_t)time(NULL) * 1000ull + 1800000ull;
    } else {
        mat->ocsp_next_fetch_ms = (uint64_t)time(NULL) * 1000ull + 60000ull;
    }
    mat->ocsp_fetching = 0;
    free(a);
    return NULL;
}

static unsigned char *tls_read_ocsp_file(const char *path, long *size_out,
                                         int64_t *mtime_ns_out) {
    FILE *f;
    unsigned char *buf;
    long n;
    struct stat st;
    if (!path || !path[0]) return NULL;
    f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 ||
        fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    if (n == 0 || n > (1L << 20)) {
        fclose(f);
        return NULL;
    }
    buf = malloc((size_t)n);
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    {
        const unsigned char *p = buf;
        OCSP_RESPONSE *resp = d2i_OCSP_RESPONSE(NULL, &p, n);
        if (!resp || p != buf + (size_t)n) {
            if (resp) OCSP_RESPONSE_free(resp);
            free(buf);
            return NULL;
        }
        OCSP_RESPONSE_free(resp);
    }
    if (stat(path, &st) == 0) {
        *mtime_ns_out = (int64_t)st.st_mtim.tv_sec * 1000000000ll +
                        (int64_t)st.st_mtim.tv_nsec;
        *size_out = (long)st.st_size;
    } else {
        *mtime_ns_out = 0;
        *size_out = n;
    }
    return buf;
}

int mf_tls_context_add_ocsp(MfTlsContext *ctx, unsigned site_index,
                            const char *path,
                            char *error, size_t error_len) {
    unsigned char *buf;
    long n = 0;
    int64_t mtime_ns = 0;
    if (!ctx || !path || !path[0] || site_index >= MF_MAX_SITES) {
        if (error && error_len) snprintf(error, error_len, "null context or OCSP path");
        return -1;
    }
    if (!strcmp(path, "auto")) {
        SiteTlsMaterial *mat = &ctx->site_mat[site_index];
        unsigned char *der = NULL;
        long dlen = 0;
        if (!mat->loaded || !mat->x509) {
            if (error && error_len)
                snprintf(error, error_len, "tls_ocsp_staple auto requires a loaded certificate");
            return -1;
        }
        if (tls_ocsp_fetch(mat->cert_path, mat->x509, &der, &dlen) != 0) {
            if (error && error_len)
                snprintf(error, error_len,
                         "tls_ocsp_staple auto: OCSP fetch failed for %s", path);
            return -1;
        }
        free(mat->ocsp_der);
        mat->ocsp_der = der;
        mat->ocsp_len = (size_t)dlen;
        snprintf(mat->ocsp_path, sizeof(mat->ocsp_path), "auto");
        mat->ocsp_auto = 1;
        mat->ocsp_next_fetch_ms = (uint64_t)time(NULL) * 1000ull + 1800000ull;
        return 0;
    }
    buf = tls_read_ocsp_file(path, &n, &mtime_ns);
    if (!buf) {
        if (error && error_len)
            snprintf(error, error_len, "failed to load OCSP response %s", path);
        return -1;
    }
    free(ctx->site_mat[site_index].ocsp_der);
    ctx->site_mat[site_index].ocsp_der = buf;
    ctx->site_mat[site_index].ocsp_len = (size_t)n;
    snprintf(ctx->site_mat[site_index].ocsp_path,
             sizeof(ctx->site_mat[site_index].ocsp_path), "%s", path);
    ctx->site_mat[site_index].ocsp_mtime_ns = mtime_ns;
    ctx->site_mat[site_index].ocsp_size = n;
    return 0;
}

int mf_tls_context_refresh_ocsp(MfTlsContext *ctx) {
    unsigned i;
    int changed = 0;
    if (!ctx || !ctx->site_mat) return -1;
    for (i = 0; i < MF_MAX_SITES; i++) {
        SiteTlsMaterial *mat = &ctx->site_mat[i];
        struct stat st;
        int64_t mtime_ns;
        unsigned char *buf;
        long n = 0;
        if (!mat->loaded || !mat->ocsp_path[0]) continue;
        if (mat->ocsp_auto) {
            uint64_t now_ms = (uint64_t)time(NULL) * 1000ull;
            if (!mat->ocsp_fetching && now_ms >= mat->ocsp_next_fetch_ms) {
                OcspFetchArg *a = malloc(sizeof(*a));
                pthread_t th;
                if (a) {
                    a->ctx = ctx;
                    a->site = i;
                    mat->ocsp_fetching = 1;
                    if (pthread_create(&th, NULL, ocsp_refresh_thread, a) == 0)
                        pthread_detach(th);
                    else
                        { mat->ocsp_fetching = 0; free(a); }
                }
            }
            continue;
        }
        if (stat(mat->ocsp_path, &st) != 0) continue;
        mtime_ns = (int64_t)st.st_mtim.tv_sec * 1000000000ll +
                   (int64_t)st.st_mtim.tv_nsec;
        if (mtime_ns == mat->ocsp_mtime_ns &&
            (int64_t)st.st_size == mat->ocsp_size)
            continue;
        buf = tls_read_ocsp_file(mat->ocsp_path, &n, &mtime_ns);
        if (!buf) continue; /* keep last valid cached staple */
        free(mat->ocsp_der);
        mat->ocsp_der = buf;
        mat->ocsp_len = (size_t)n;
        mat->ocsp_mtime_ns = mtime_ns;
        mat->ocsp_size = n;
        changed++;
    }
    return changed;
}

int mf_tls_context_update_site_names(MfTlsContext *ctx, unsigned site_index,
                                     const SiteName *names,
                                     unsigned name_count, int is_default) {
    SiteTlsMaterial *mat;
    unsigned k;
    if (!ctx || site_index >= MF_MAX_SITES || !ctx->site_mat) return -1;
    mat = &ctx->site_mat[site_index];
    if (!mat->loaded || (!names && name_count)) return -1;
    mat->name_count = 0;
    for (k = 0; k < name_count && k < MF_MAX_NAMES; k++)
        mat->names[mat->name_count++] = names[k];
    mat->is_default = is_default ? 1 : 0;
    return 0;
}

int mf_tls_context_set_min_version(MfTlsContext *ctx, unsigned major,
                                   unsigned minor) {
    if (!ctx) return -1;
    if (major != 1 || (minor != 2 && minor != 3)) return -1;
    ctx->min_major = major;
    ctx->min_minor = minor;
    SSL_CTX_set_min_proto_version(ctx->ssl_ctx,
        minor == 3 ? TLS1_3_VERSION : TLS1_2_VERSION);
    return 0;
}

/* Server-preference ALPN selection: walk our wire-format preference list
 * ([len][bytes] series, no total prefix) and pick the first protocol the
 * client also offered. Mirrors the mbedTLS backend's conf_alpn_protocols
 * ordering. NOACK when nothing matches behaves like "no ALPN selected". */
static int alpn_select_cb(SSL *s, const unsigned char **out,
                         unsigned char *outlen, const unsigned char *in,
                         unsigned int inlen, void *arg) {
    MfTlsContext *ctx = (MfTlsContext *)arg;
    const MfTlsConn *conn = (const MfTlsConn *)SSL_get_app_data(s);
    const unsigned char *wire = ctx->alpn_wire;
    size_t wlen = ctx->alpn_wire_len;
    size_t i = 0;
    /* QUIC connections require ALPN "h3" (RFC 9001 §8.1 / HTTP/3). */
    {
        if (conn && conn->site >= 0 && conn->site < MF_MAX_SITES &&
            ctx->site_mat[conn->site].alpn_wire) {
            wire = ctx->site_mat[conn->site].alpn_wire;
            wlen = ctx->site_mat[conn->site].alpn_wire_len;
        }
        if (conn && conn->is_quic) {
            size_t j = 0;
            while (j < inlen) {
                unsigned clen = in[j];
                if (j + 1 + clen > inlen) break;
                if (clen == 2 && in[j + 1] == 'h' && in[j + 2] == '3') {
                    *out = in + j + 1;
                    *outlen = 2;
                    return SSL_TLSEXT_ERR_OK;
                }
                j += clen + 1;
            }
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }
    }
    if (conn && conn->mod_tls_alpn[0]) {
        size_t j = 0, plen = strlen(conn->mod_tls_alpn);
        while (j < inlen) {
            unsigned clen = in[j];
            if (j + 1 + clen > inlen) break;
            if (clen == plen && !memcmp(in + j + 1, conn->mod_tls_alpn, plen)) {
                *out = in + j + 1;
                *outlen = (unsigned char)plen;
                return SSL_TLSEXT_ERR_OK;
            }
            j += clen + 1;
        }
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    if (!ctx || !wire || !wlen) return SSL_TLSEXT_ERR_NOACK;
    while (i < wlen) {
        unsigned plen = wire[i];
        const unsigned char *proto = wire + i + 1;
        size_t j = 0;
        int found = 0;
        while (j < inlen) {
            unsigned clen = in[j];
            if (j + 1 + clen > inlen) break;
            if (clen == plen && !memcmp(in + j + 1, proto, plen)) {
                found = 1;
                break;
            }
            j += clen + 1;
        }
        if (found) {
            *out = proto;
            *outlen = (unsigned char)plen;
            return SSL_TLSEXT_ERR_OK;
        }
        i += plen + 1;
    }
    /* RFC 7301 section 3.2 / mbedTLS parity: no overlap between the client's
     * ALPN offer and our list is a fatal no_application_protocol alert, not a
     * silent empty ALPN result. */
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

int mf_tls_context_set_alpn(MfTlsContext *ctx, const char *protocols,
                            char *error, size_t error_len) {
    size_t len, i, count = 1, pos = 0;
    unsigned char *wire;
    if (!ctx || !protocols || !protocols[0]) {
        if (error && error_len) snprintf(error, error_len, "empty ALPN protocol list");
        return -1;
    }
    len = strlen(protocols);
    if (len > 4096) {
        if (error && error_len) snprintf(error, error_len, "ALPN protocol list too long");
        return -1;
    }
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)protocols[i];
        if (c == ',') count++;
        if (c < 0x21 || c > 0x7e) {
            if (error && error_len)
                snprintf(error, error_len, "invalid character in ALPN protocol list");
            return -1;
        }
    }
    for (i = 0; i <= len; i++) {
        if (i == len || protocols[i] == ',') {
            size_t tlen = i - pos;
            if (tlen == 0 || tlen > 255) {
                if (error && error_len)
                    snprintf(error, error_len, "invalid ALPN protocol length");
                return -1;
            }
            pos = i + 1;
        }
    }
    /* Duplicate check against the original comma-separated list. */
    {
        const char *toks[256];
        size_t tok_lens[256];
        unsigned nt = 0;
        const char *p = protocols;
        const char *end = protocols + len;
        while (p < end && nt < 256) {
            const char *comma = memchr(p, ',', (size_t)(end - p));
            size_t tl = comma ? (size_t)(comma - p) : (size_t)(end - p);
            size_t x;
            if (tl == 0 || tl > 255) {
                if (error && error_len)
                    snprintf(error, error_len, "invalid ALPN protocol length");
                return -1;
            }
            for (x = 0; x < nt; x++) {
                if (tok_lens[x] == tl && !memcmp(toks[x], p, tl)) {
                    if (error && error_len)
                        snprintf(error, error_len,
                                 "duplicate ALPN protocol \"%.*s\"", (int)tl, p);
                    return -1;
                }
            }
            toks[nt] = p;
            tok_lens[nt] = tl;
            nt++;
            p = comma ? comma + 1 : end;
        }
        if (nt != count) {
            if (error && error_len) snprintf(error, error_len, "too many ALPN protocols");
            return -1;
        }
    }
    /* Build the OpenSSL wire format: [len][bytes] per protocol, in order.
     * Each comma separator is replaced 1-for-1 by a length octet, so wire
     * size is count + sum(tl) = count + (len - (count - 1)) = len + 1. */
    wire = malloc(len + 1);
    if (!wire) {
        if (error && error_len) snprintf(error, error_len, "out of memory");
        return -1;
    }
    {
        size_t w = 0;
        const char *p = protocols;
        const char *end = protocols + len;
        while (p < end) {
            const char *comma = memchr(p, ',', (size_t)(end - p));
            size_t tl = comma ? (size_t)(comma - p) : (size_t)(end - p);
            wire[w++] = (unsigned char)tl;
            memcpy(wire + w, p, tl);
            w += tl;
            p = comma ? comma + 1 : end;
        }
        if (w != len + 1) {
            free(wire);
            if (error && error_len) snprintf(error, error_len, "ALPN wire build failed");
            return -1;
        }
    }
    free(ctx->alpn_wire);
    ctx->alpn_wire = wire;
    ctx->alpn_wire_len = len + 1;
    SSL_CTX_set_alpn_select_cb(ctx->ssl_ctx, alpn_select_cb, ctx);
    return 0;
}

int mf_tls_context_set_handshake_offload(MfTlsContext *ctx, int mode) {
    if (!ctx) return -1;
    if (mode < 0 || mode > 2) return -1;
    ctx->handshake_offload = mode;
    return 0;
}

int mf_tls_context_set_ktls(MfTlsContext *ctx, int enabled) {
    if (!ctx) return -1;
    ctx->ktls = enabled ? 1 : 0;
#if defined(SSL_OP_ENABLE_KTLS) && !defined(OPENSSL_NO_KTLS)
    if (ctx->ktls) {
        SSL_CTX_set_options(ctx->ssl_ctx, SSL_OP_ENABLE_KTLS);
#if defined(SSL_OP_ENABLE_KTLS_TX_ZEROCOPY_SENDFILE) && OPENSSL_VERSION_MAJOR >= 4
        SSL_CTX_set_options(ctx->ssl_ctx,
                            SSL_OP_ENABLE_KTLS_TX_ZEROCOPY_SENDFILE);
#endif
    } else {
        SSL_CTX_clear_options(ctx->ssl_ctx, SSL_OP_ENABLE_KTLS);
    }
#else
    (void)enabled;
#endif
    return 0;
}

int mf_tls_context_set_tickets(MfTlsContext *ctx, int enabled) {
    if (!ctx) return -1;
    if (enabled) {
        if (!ctx->ticket_ready) return -1;
        /* Context defaults: stateful/stateless tickets enabled (TLS 1.2
         * tickets + 2 TLS 1.3 NewSessionTicket messages) and a server-side
         * session cache for session-ID resumption. */
        ctx->tickets_enabled = 1;
    } else {
        /* SSL_OP_NO_TICKET alone does not stop TLS 1.3 NewSessionTicket
         * messages (it only makes them stateful); num_tickets governs those.
         * The session cache would also still allow session-ID resumption, so
         * disable all three to match the mbedTLS backend's tickets-off
         * behavior (no resumption of any kind). */
        SSL_CTX_set_options(ctx->ssl_ctx, SSL_OP_NO_TICKET);
        SSL_CTX_set_num_tickets(ctx->ssl_ctx, 0);
        SSL_CTX_set_session_cache_mode(ctx->ssl_ctx, SSL_SESS_CACHE_OFF);
        ctx->tickets_enabled = 0;
    }
    return 0;
}

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
/* Ticket-age + bounded anti-replay gate for TLS 1.3 early data (QUIC 0-RTT).
 * OpenSSL calls this after verifying the PSK binder and ticket age; failing
 * closed rejects early data and continues with a full handshake. */
static int tls_early_data_allow_cb(SSL *s, void *arg) {
    SSL_SESSION *sess;
    const unsigned char *id;
    unsigned int idlen = 0;
    unsigned char fp[32];
    struct timespec ts;
    uint64_t now_ms;
    time_t issued, now;
    (void)arg;
    if (!s) return 0;
    sess = SSL_get_session(s);
    if (!sess) return 0;
    id = SSL_SESSION_get_id(sess, &idlen);
    if (!id || idlen == 0) return 0;
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
    issued = SSL_SESSION_get_time_ex(sess);
#else
    issued = SSL_SESSION_get_time(sess);
#endif
    now = time(NULL);
    if (issued <= 0 || now < issued) return 0;
    if ((uint64_t)(now - issued) > (uint64_t)MF_TLS_EARLY_DATA_MAX_AGE_SEC)
        return 0;
    sha256_buf(id, idlen, fp);
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    now_ms = (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
    return mf_replay_check_record(
               fp, now_ms,
               (uint64_t)MF_TLS_EARLY_DATA_MAX_AGE_SEC * 1000u) == 0 ? 1 : 0;
}

int mf_tls_context_set_early_data(MfTlsContext *ctx, int enabled) {
    if (!ctx || !ctx->ssl_ctx) return -1;
    ctx->early_data = enabled ? 1 : 0;
    if (SSL_CTX_set_max_early_data(ctx->ssl_ctx,
                                   enabled ? 0xffffffffu : 0u) != 1)
        return -1;
    if (SSL_CTX_set_recv_max_early_data(ctx->ssl_ctx,
                                        enabled ? 0xffffffffu : 0u) != 1)
        return -1;
    if (enabled) {
        /* Stateless tickets across workers; anti-replay is enforced above by
         * the fail-closed bounded cache. OpenSSL still verifies ticket age. */
        SSL_CTX_set_options(ctx->ssl_ctx, SSL_OP_NO_ANTI_REPLAY);
        SSL_CTX_set_allow_early_data_cb(ctx->ssl_ctx,
                                        tls_early_data_allow_cb, ctx);
    } else {
        SSL_CTX_clear_options(ctx->ssl_ctx, SSL_OP_NO_ANTI_REPLAY);
        SSL_CTX_set_allow_early_data_cb(ctx->ssl_ctx, NULL, NULL);
    }
    return 0;
}
#else
int mf_tls_context_set_early_data(MfTlsContext *ctx, int enabled) {
    (void)ctx;
    (void)enabled;
    return -1;
}
#endif

int mf_tls_context_add_ech(MfTlsContext *ctx, const char *path,
                           char *error, size_t error_len) {
    if (!ctx || !path || !ctx->ssl_ctx) {
        if (error && error_len) snprintf(error, error_len, "invalid ECH arguments");
        return -1;
    }
#if OPENSSL_VERSION_MAJOR >= 4 && !defined(OPENSSL_NO_ECH)
    {
        BIO *in = NULL;
        int ok = 0, nkeys = 0;
        if (!ctx->ech_store)
            ctx->ech_store = OSSL_ECHSTORE_new(NULL, NULL);
        if (!ctx->ech_store) {
            if (error && error_len) snprintf(error, error_len, "ECH store allocation failed");
            return -1;
        }
        in = BIO_new_file(path, "r");
        if (in) {
            if (OSSL_ECHSTORE_read_pem(ctx->ech_store, in,
                                       OSSL_ECH_FOR_RETRY) == 1) {
                ok = 1;
            } else {
                ERR_clear_error();
                BIO_free(in);
                in = BIO_new_file(path, "r");
                if (in &&
                    OSSL_ECHSTORE_read_echconfiglist(ctx->ech_store, in) == 1)
                    ok = 1;
            }
            BIO_free(in);
        }
        if (!ok) {
            if (error && error_len)
                snprintf(error, error_len,
                         "failed to read ECH PEM/ECHConfigList file '%s'",
                         path);
            return -1;
        }
        if (OSSL_ECHSTORE_num_keys(ctx->ech_store, &nkeys) != 1 || nkeys <= 0) {
            if (error && error_len)
                snprintf(error, error_len,
                         "ECH file '%s' contains no private key", path);
            return -1;
        }
        if (SSL_CTX_set1_echstore(ctx->ssl_ctx, ctx->ech_store) != 1) {
            if (error && error_len)
                snprintf(error, error_len, "SSL_CTX_set1_echstore failed");
            return -1;
        }
        return 0;
    }
#else
    (void)path;
    if (error && error_len)
        snprintf(error, error_len, "ECH is not supported by this OpenSSL build");
    return -1;
#endif
}



#if OPENSSL_VERSION_MAJOR >= 4
/* Compress one CERT_PKEY slot with our own zlib compressor (src/deflate.c) and
 * attach via SSL_CTX_set1_compressed_cert. Uncompressed plaintext for RFC 8879
 * zlib is the TLS 1.3 Certificate message body (0x00 context length +
 * u24 certificate_list length + [u24 der_len + DER + u16 ext_len(0)] entries),
 * matching OpenSSL's ssl_get_cert_to_compress() byte-for-byte. Also handles
 * provider slots (ML-DSA at index >= SSL_PKEY_NUM) that OpenSSL's built-in
 * SSL_CTX_compress_certs() loop skips. */
static int tls_comp_build_slot(SSL_CTX *sc, X509 *x509, EVP_PKEY *pkey, char *why, size_t why_len) {
    unsigned char *der = NULL, *q;
    Buffer raw = {0}, gz = {0};
    uint8_t hdr[7];
    static const uint8_t ext0[2] = {0x00, 0x00};
    int dlen, d2, ok = -1;

    if (SSL_CTX_use_PrivateKey(sc, pkey) != 1 ||
        SSL_CTX_use_certificate(sc, x509) != 1) {
        snprintf(why, why_len, "failed to install cert/key on compression context");
        return -1;
    }
    dlen = i2d_X509(x509, NULL);
    if (dlen <= 0 || (uint32_t)dlen > 0xFFFFFCu - 8u) {
        snprintf(why, why_len, "i2d_X509 length error");
        return -1;
    }
    der = (unsigned char *)OPENSSL_malloc((size_t)dlen);
    if (!der) {
        snprintf(why, why_len, "out of memory serializing certificate");
        return -1;
    }
    q = der;
    d2 = i2d_X509(x509, &q);
    if (d2 != dlen) {
        OPENSSL_free(der);
        snprintf(why, why_len, "i2d_X509 encode mismatch");
        return -1;
    }
    {
        uint32_t list_len = (uint32_t)dlen + 5u;
        hdr[0] = 0x00;
        hdr[1] = (uint8_t)(list_len >> 16);
        hdr[2] = (uint8_t)(list_len >> 8);
        hdr[3] = (uint8_t)list_len;
        hdr[4] = (uint8_t)((uint32_t)dlen >> 16);
        hdr[5] = (uint8_t)((uint32_t)dlen >> 8);
        hdr[6] = (uint8_t)(uint32_t)dlen;
    }
    if (buffer_append(&raw, hdr, sizeof(hdr)) != 0 ||
        buffer_append(&raw, der, (size_t)dlen) != 0 ||
        buffer_append(&raw, ext0, sizeof(ext0)) != 0) {
        OPENSSL_free(der);
        buffer_free(&raw);
        snprintf(why, why_len, "out of memory building certificate_list");
        return -1;
    }
    OPENSSL_free(der);
    ERR_clear_error();

    if (mf_zlib_compress(raw.data, raw.len, &gz, 9) == 0 && gz.len > 0 &&
        gz.len < raw.len) {
        if (SSL_CTX_set1_compressed_cert(sc, TLSEXT_comp_cert_zlib,
                                         (unsigned char *)gz.data, gz.len,
                                         raw.len) == 1)
            ok = 0;
        else {
            snprintf(why, why_len, "SSL_CTX_set1_compressed_cert rejected compressed cert");
            ok = -1;
        }
    } else {
        /* Not smaller than uncompressed: leave comp_cert unset for this slot
         * so clients receive normal uncompressed Certificate. */
        ok = 0;
    }
    free(gz.data);
    buffer_free(&raw);
    ERR_clear_error();
    return ok;
}
#endif

int mf_tls_context_finalize(MfTlsContext *ctx, char *error, size_t error_len) {
    int def = -1, first = -1;
    unsigned i;
    if (!ctx) {
        if (error && error_len) snprintf(error, error_len, "null TLS context");
        return -1;
    }
    if (!ctx->any_cert) {
        if (error && error_len) snprintf(error, error_len, "no TLS certificate configured");
        return -1;
    }
    for (i = 0; i < MF_MAX_SITES; i++) {
        if (!ctx->site_mat[i].loaded) continue;
        if (first < 0) first = (int)i;
        if (ctx->site_mat[i].is_default && def < 0) def = (int)i;
    }
    if (def < 0) def = first;
    if (def < 0) {
        if (error && error_len) snprintf(error, error_len, "no usable TLS certificate");
        return -1;
    }
    /* Install the default site's material on the CTX as the baseline cert
     * (connections without SNI get it even before the servername callback
     * runs; the callback then overrides per-SSL when SNI selects a site).
     * Both the classical and optional ML-DSA certs go into their key-type
     * slots so clients pick by signature_algorithms. */
    {
        SiteTlsMaterial *defmat = &ctx->site_mat[def];
        if (SSL_CTX_use_certificate(ctx->ssl_ctx, defmat->x509) != 1 ||
            SSL_CTX_use_PrivateKey(ctx->ssl_ctx, defmat->pkey) != 1 ||
            tls_install_ctx_chain(ctx->ssl_ctx, defmat->chain) != 0 ||
            (defmat->has_pq &&
             (SSL_CTX_use_certificate(ctx->ssl_ctx, defmat->pq_x509) != 1 ||
              SSL_CTX_use_PrivateKey(ctx->ssl_ctx, defmat->pq_pkey) != 1))) {
            if (error && error_len)
                snprintf(error, error_len, "failed to install default certificate");
            return -1;
        }
        if (tls_apply_ctx_verify(ctx->ssl_ctx, defmat) != 0) {
            if (error && error_len)
                snprintf(error, error_len,
                         "failed to configure default client certificate verification");
            return -1;
        }
    }
#if OPENSSL_VERSION_MAJOR >= 4
    for (i = 0; i < MF_MAX_SITES; i++) {
        SiteTlsMaterial *m = &ctx->site_mat[i];
        SSL_CTX *sc;
        int algs[2] = {TLSEXT_comp_cert_zlib, 0};
        unsigned long orig_opts;
        char why[200];
        if (!m->loaded || !m->cert_compression) continue;
        sc = SSL_CTX_new(TLS_server_method());
        if (!sc) {
            if (error && error_len)
                snprintf(error, error_len, "out of memory creating tls_cert_compression context");
            return -1;
        }
        orig_opts = SSL_CTX_get_options(ctx->ssl_ctx);
        SSL_CTX_clear_options(sc, 0xffffffffUL);
        SSL_CTX_set_options(sc, orig_opts);
        SSL_CTX_set_min_proto_version(sc, SSL_CTX_get_min_proto_version(ctx->ssl_ctx));
        SSL_CTX_set_max_proto_version(sc, SSL_CTX_get_max_proto_version(ctx->ssl_ctx));
        SSL_CTX_set_cipher_list(sc, TLS12_CIPHER_LIST);
        SSL_CTX_set_ciphersuites(sc, TLS13_CIPHER_LIST);
        SSL_CTX_set1_groups_list(sc, TLS_GROUP_LIST);
        /* Mirror the main context's ticket/session state so tickets issued
         * after the SNI switch to this carrier context are interchangeable
         * with the main context and other workers (same keys, ticket count,
         * session-cache mode and 0-RTT limits). */
        if (ctx->ticket_ready &&
            SSL_CTX_set_tlsext_ticket_keys(sc, ctx->ticket_keys,
                                           sizeof(ctx->ticket_keys)) != 1) {
            SSL_CTX_free(sc);
            if (error && error_len)
                snprintf(error, error_len,
                         "site %u: tls_cert_compression failed to share session ticket keys",
                         i);
            return -1;
        }
        SSL_CTX_set_num_tickets(sc, SSL_CTX_get_num_tickets(ctx->ssl_ctx));
        SSL_CTX_set_session_cache_mode(sc,
                                       SSL_CTX_get_session_cache_mode(ctx->ssl_ctx));
        if (ctx->early_data) {
            if (SSL_CTX_set_max_early_data(sc, 0xffffffffu) != 1 ||
                SSL_CTX_set_recv_max_early_data(sc, 0xffffffffu) != 1) {
                SSL_CTX_free(sc);
                if (error && error_len)
                    snprintf(error, error_len,
                             "site %u: tls_cert_compression failed to mirror early-data limits",
                             i);
                return -1;
            }
            SSL_CTX_set_options(sc, SSL_OP_NO_ANTI_REPLAY);
            SSL_CTX_set_allow_early_data_cb(sc, tls_early_data_allow_cb, ctx);
        }
#if !defined(OPENSSL_NO_ECH)
        if (ctx->ech_store && SSL_CTX_set1_echstore(sc, ctx->ech_store) != 1) {
            SSL_CTX_free(sc);
            if (error && error_len)
                snprintf(error, error_len,
                         "site %u: tls_cert_compression failed to mirror ECH config",
                         i);
            return -1;
        }
#endif
        if (tls_apply_ctx_verify(sc, m) != 0) {
            SSL_CTX_free(sc);
            if (error && error_len)
                snprintf(error, error_len,
                         "site %u: tls_cert_compression failed to configure client verification",
                         i);
            return -1;
        }
        SSL_CTX_set_alpn_select_cb(sc, alpn_select_cb, ctx);
        SSL_CTX_set_tlsext_status_cb(sc, ocsp_status_callback);
        SSL_CTX_set_tlsext_status_arg(sc, ctx);
        SSL_CTX_set_tlsext_servername_callback(sc, sni_callback);
        if (SSL_CTX_set1_cert_comp_preference(sc, algs, 1) != 1) {
            SSL_CTX_free(sc);
            if (error && error_len)
                snprintf(error, error_len,
                         "site %u (config line %u): tls_cert_compression requires OpenSSL built with zlib support (BIO_f_zlib unavailable)",
                         i, m->cert_comp_line);
            return -1;
        }
        if (tls_comp_build_slot(sc, m->x509, m->pkey, why, sizeof(why)) != 0 ||
            (m->has_pq && tls_comp_build_slot(sc, m->pq_x509, m->pq_pkey,
                                              why, sizeof(why)) != 0)) {
            SSL_CTX_free(sc);
            if (error && error_len)
                snprintf(error, error_len,
                         "site %u (config line %u): tls_cert_compression: %s",
                         i, m->cert_comp_line, why);
            return -1;
        }
        /* Restore deterministic default key pointer to the classical slot. */
        if (SSL_CTX_use_PrivateKey(sc, m->pkey) != 1 ||
            SSL_CTX_use_certificate(sc, m->x509) != 1) {
            SSL_CTX_free(sc);
            if (error && error_len)
                snprintf(error, error_len, "tls_cert_compression default slot restore failed");
            return -1;
        }
        ctx->site_comp_ctx[i] = sc;
    }
#endif
    ctx->default_site = def;
    return 0;
}

int mf_tls_context_reseed(MfTlsContext *ctx) {
    /* OpenSSL 3.0's default DRBG tracks fork ids and auto-reseeds; poll the
     * system RNG anyway so each worker starts from fresh entropy. */
    (void)ctx;
    return RAND_poll() == 1 ? 0 : -1;
}

void mf_tls_context_destroy(MfTlsContext *ctx) {
    unsigned i;
    if (!ctx) return;
    if (ctx->site_mat) {
        for (i = 0; i < MF_MAX_SITES; i++) {
            if (ctx->site_mat[i].loaded) {
                X509_free(ctx->site_mat[i].x509);
                EVP_PKEY_free(ctx->site_mat[i].pkey);
                if (ctx->site_mat[i].chain)
                    sk_X509_pop_free(ctx->site_mat[i].chain, X509_free);
                X509_free(ctx->site_mat[i].pq_x509);
                EVP_PKEY_free(ctx->site_mat[i].pq_pkey);
                free(ctx->site_mat[i].alpn_wire);
                free(ctx->site_mat[i].ocsp_der);
                X509_STORE_free(ctx->site_mat[i].client_store);
                sk_X509_NAME_pop_free(ctx->site_mat[i].client_ca_names,
                                      X509_NAME_free);
            }
        }
    }
    free(ctx->site_mat);
    for (i = 0; i < MF_MAX_SITES; i++) {
        if (ctx->site_comp_ctx[i]) {
            SSL_CTX_free(ctx->site_comp_ctx[i]);
            ctx->site_comp_ctx[i] = NULL;
        }
    }
    free(ctx->alpn_wire);
    if (ctx->crl) X509_CRL_free(ctx->crl);
#if OPENSSL_VERSION_MAJOR >= 4 && !defined(OPENSSL_NO_ECH)
    if (ctx->ech_store) OSSL_ECHSTORE_free(ctx->ech_store);
#endif
    if (ctx->ocsp_mu_inited) pthread_mutex_destroy(&ctx->ocsp_mu);
    if (ctx->ssl_ctx) SSL_CTX_free(ctx->ssl_ctx);
    if (ctx->bio_meth) BIO_meth_free(ctx->bio_meth);
    free(ctx);
}

/* ---------- per-connection ---------- */

/* Queue input BIO: reads drain conn->in (raw ciphertext fed by mf_tls_feed)
 * and report WANT_READ (BIO_set_retry_read + -1) when empty, or EOF (0)
 * after mf_tls_feed_eof; writes go straight to the nonblocking fd and report
 * WANT_WRITE (BIO_set_retry_write + -1) on EAGAIN. The record layer clears
 * retry flags and buffers partially written records, so the socket-BIO
 * contract holds unchanged. */

static int bio_q_read(BIO *b, char *out, int outl) {
    MfTlsConn *c = (MfTlsConn *)BIO_get_data(b);
    size_t avail, n;
    BIO_clear_retry_flags(b);
    if (!c || c->dead || outl <= 0) return -1;
    avail = c->in.len - c->in_off;
    if (!avail) {
        c->in.len = 0;
        c->in_off = 0;
        if (c->input_eof) {
            c->want_read = 0;
            return 0; /* transport EOF */
        }
        c->want_read = 1;
        BIO_set_retry_read(b);
        return -1;
    }
    n = avail < (size_t)outl ? avail : (size_t)outl;
    memcpy(out, c->in.data + c->in_off, n);
    c->in_off += n;
    if (c->in_off == c->in.len) {
        c->in.len = 0;
        c->in_off = 0;
    }
    return (int)n;
}

static int bio_q_write(BIO *b, const char *in, int inl) {
    MfTlsConn *c = (MfTlsConn *)BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (!c || c->dead) return -1;
    if (inl <= 0) return 0;
    for (;;) {
        ssize_t n = write(c->fd, in, (size_t)inl);
        if (n > 0) return (int)n;
        if (n == 0) {
            c->want_write = 1;
            BIO_set_retry_write(b);
            return -1;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            c->want_write = 1;
            BIO_set_retry_write(b);
            return -1;
        }
        return -1;
    }
}

static int bio_q_create(BIO *b) {
    BIO_set_init(b, 1);
    return 1;
}

static int bio_q_destroy(BIO *b) {
    (void)b;
    return 1;
}

static long bio_q_ctrl(BIO *b, int cmd, long num, void *ptr) {
    MfTlsConn *c = (MfTlsConn *)BIO_get_data(b);
    (void)num; (void)ptr;
    switch (cmd) {
    case BIO_CTRL_FLUSH: return 1;
    case BIO_CTRL_PENDING: return c ? (long)(c->in.len - c->in_off) : 0;
    case BIO_CTRL_WPENDING: return 0;
    case BIO_CTRL_EOF: return c ? c->input_eof : 0;
    default: return 0;
    }
}

static BIO_METHOD *queue_bio_method(void) {
    BIO_METHOD *m = BIO_meth_new(0, "mf_tls_queue");
    if (!m) return NULL;
    if (BIO_meth_set_write(m, bio_q_write) != 1 ||
        BIO_meth_set_read(m, bio_q_read) != 1 ||
        BIO_meth_set_ctrl(m, bio_q_ctrl) != 1 ||
        BIO_meth_set_create(m, bio_q_create) != 1 ||
        BIO_meth_set_destroy(m, bio_q_destroy) != 1) {
        BIO_meth_free(m);
        return NULL;
    }
    return m;
}

enum {
    HS_RES_WANT_READ = 0,
    HS_RES_OK = 1,
    HS_RES_WANT_WRITE = 2,
    HS_RES_ERROR = -1
};

typedef struct MfTlsHsJob {
    MfTlsConn *conn;
    int result;
} MfTlsHsJob;

static void tls_conn_free_now(MfTlsConn *c);

static int tls_hs_complete(MfTlsConn *conn) {
    unsigned req_minor = 2;
    /* Per-site minimum (the context-wide floor handled the common case;
     * shared-IP SNI sites may ask for 1.3 while another site allows 1.2).
     * OpenSSL has no public per-connection alert API, so the connection is
     * marked dead and the server closes the TCP stream. */
    if (conn->site >= 0 && conn->site < (int)MF_MAX_SITES &&
        conn->ctx->site_mat[conn->site].loaded)
        req_minor = conn->ctx->site_mat[conn->site].min_minor;
    if (req_minor > 2 && SSL_version(conn->ssl) < TLS1_3_VERSION) {
        conn->dead = 1;
        return MF_TLS_ERROR;
    }
    /* Capture the negotiated ALPN (NUL-terminated copy; the SSL-owned buffer
     * is not NUL-terminated). */
    {
        const unsigned char *alpn = NULL;
        unsigned alen = 0;
        SSL_get0_alpn_selected(conn->ssl, &alpn, &alen);
        if (alpn && alen > 0 && alen < sizeof(conn->alpn)) {
            memcpy(conn->alpn, alpn, alen);
            conn->alpn[alen] = 0;
        } else {
            conn->alpn[0] = 0;
        }
    }
#if defined(SSL_OP_ENABLE_KTLS) && !defined(OPENSSL_NO_KTLS)
    if (conn->direct_io) {
        conn->ktls_send = BIO_get_ktls_send(SSL_get_wbio(conn->ssl)) ? 1 : 0;
        conn->ktls_recv = BIO_get_ktls_recv(SSL_get_rbio(conn->ssl)) ? 1 : 0;
        conn->ktls_active = conn->ktls_send || conn->ktls_recv;
    }
#endif
    conn->want_read = conn->want_write = 0;
    conn->handshake_done = 1;
    return MF_TLS_OK;
}

static void tls_hs_async_work(void *arg) {
    MfTlsHsJob *j = (MfTlsHsJob *)arg;
    int r, e;
    ERR_clear_error();
    r = SSL_do_handshake(j->conn->ssl);
    if (r == 1) {
        j->result = HS_RES_OK;
        return;
    }
    e = SSL_get_error(j->conn->ssl, r);
    if (e == SSL_ERROR_WANT_READ) {
        j->result = HS_RES_WANT_READ;
    } else if (e == SSL_ERROR_WANT_WRITE) {
        j->result = HS_RES_WANT_WRITE;
    } else {
        j->result = HS_RES_ERROR;
        ERR_clear_error();
    }
}

static void tls_hs_async_done(void *arg) {
    MfTlsHsJob *j = (MfTlsHsJob *)arg;
    MfTlsConn *c = j->conn;
    if (!c) {
        free(j);
        return;
    }
    if (c->destroy_pending) {
        c->hs_job = NULL;
        c->hs_busy = 0;
        tls_conn_free_now(c);
        free(j);
        return;
    }
    c->hs_job = NULL;
    c->hs_busy = 0;
    c->hs_result = j->result;
    c->hs_have_result = 1;
    free(j);
    if (c->notify)
        c->notify(c->notify_arg);
}

/* Drain pending handshake ciphertext from the memory write BIO into hs_out. */
static int tls_mem_drain_wbio(MfTlsConn *c) {
    BIO *wb = SSL_get_wbio(c->ssl);
    char buf[4096];
    int n;
    if (!wb) return -1;
    for (;;) {
        n = BIO_read(wb, buf, sizeof(buf));
        if (n <= 0) break;
        if (buffer_append(&c->hs_out, buf, (size_t)n) != 0) return -1;
    }
    return 0;
}

/* Write queued handshake ciphertext to the nonblocking fd.
 * Returns 1 fully flushed, 0 would block, -1 fatal. */
static int tls_hs_flush_out(MfTlsConn *c) {
    while (c->hs_out_off < c->hs_out.len) {
        ssize_t n = write(c->fd, c->hs_out.data + c->hs_out_off,
                          c->hs_out.len - c->hs_out_off);
        if (n > 0) {
            c->hs_out_off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            c->want_write = 1;
            return 0;
        }
        return -1;
    }
    c->hs_out.len = 0;
    c->hs_out_off = 0;
    return 1;
}

/* Move queued raw input into the memory read BIO. */
static int tls_hs_feed_input(MfTlsConn *c) {
    BIO *rb = SSL_get_rbio(c->ssl);
    if (!rb) return -1;
    if (c->in.len > c->in_off) {
        size_t avail = c->in.len - c->in_off;
        while (avail > 0) {
            int chunk = avail > (size_t)INT_MAX ? INT_MAX : (int)avail;
            int w = BIO_write(rb, c->in.data + c->in_off, chunk);
            if (w <= 0) return -1;
            c->in_off += (size_t)w;
            avail -= (size_t)w;
        }
    }
    if (c->in_off >= c->in.len) {
        c->in.len = 0;
        c->in_off = 0;
    }
    return 0;
}

/* Handshake succeeded over memory BIOs: preserve any unread ciphertext,
 * switch to the normal queue BIOs and finish the shared post-handshake
 * validation. */
static int tls_hs_finish(MfTlsConn *c) {
    BIO *rb = SSL_get_rbio(c->ssl);
    char buf[4096];
    int n;
    if (rb) {
        Buffer left = {0};
        while ((n = BIO_read(rb, buf, sizeof(buf))) > 0) {
            if (buffer_append(&left, buf, (size_t)n) != 0) {
                buffer_free(&left);
                return -1;
            }
        }
        if (left.len) {
            Buffer combined = {0};
            size_t cur = c->in.len > c->in_off
                             ? c->in.len - c->in_off : 0;
            if (buffer_append(&combined, left.data, left.len) != 0 ||
                (cur && buffer_append(&combined, c->in.data + c->in_off,
                                      cur) != 0)) {
                buffer_free(&left);
                buffer_free(&combined);
                return -1;
            }
            buffer_free(&left);
            buffer_free(&c->in);
            c->in = combined;
            c->in_off = 0;
        } else {
            buffer_free(&left);
        }
    }
    {
        BIO *qrb = BIO_new(c->ctx->bio_meth);
        BIO *qwb = BIO_new(c->ctx->bio_meth);
        if (!qrb || !qwb) {
            BIO_free(qrb);
            BIO_free(qwb);
            return -1;
        }
        BIO_set_data(qrb, c);
        BIO_set_data(qwb, c);
        SSL_set_bio(c->ssl, qrb, qwb);
    }
    c->mem_hs = 0;
    c->hs_job = NULL;
    c->hs_busy = 0;
    c->hs_have_result = 0;
    c->hs_ok_pending = 0;
    c->hs_need_step = 0;
    c->want_read = c->want_write = 0;
    if (c->mod_set_ref) {
        mf_modules_release_set(c->mod_set_ref);
        c->mod_set_ref = NULL;
    }
    return tls_hs_complete(c);
}

static int tls_setup_mem_bio(MfTlsConn *c) {
    BIO *rb = BIO_new(BIO_s_mem());
    BIO *wb = BIO_new(BIO_s_mem());
    if (!rb || !wb) {
        BIO_free(rb);
        BIO_free(wb);
        return -1;
    }
    /* Nonblocking memory BIO: empty reads report retry instead of EOF. */
    BIO_set_mem_eof_return(rb, -1);
    BIO_set_mem_eof_return(wb, -1);
    SSL_set_bio(c->ssl, rb, wb);
    c->mem_hs = 1;
    return 0;
}

static int tls_setup_direct_bio(MfTlsConn *c) {
    BIO *rb = BIO_new_socket(c->fd, BIO_NOCLOSE);
    BIO *wb = BIO_new_socket(c->fd, BIO_NOCLOSE);
    if (!rb || !wb) {
        BIO_free(rb);
        BIO_free(wb);
        return -1;
    }
    SSL_set_bio(c->ssl, rb, wb);
    c->direct_io = 1;
    return 0;
}

MfTlsConn *mf_tls_conn_create(MfTlsContext *ctx, int fd, uint64_t site_mask,
                              int default_site) {
    MfTlsConn *c;
    int initial_site;
    int want_offload;
    if (!ctx || !ctx->ssl_ctx || fd < 0) return NULL;
    if (!ctx->bio_meth) {
        ctx->bio_meth = queue_bio_method();
        if (!ctx->bio_meth) return NULL;
    }
    c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->ctx = ctx;
    c->fd = fd;
    c->site_mask = site_mask ? site_mask : ~(uint64_t)0;
    c->default_site = default_site;
    initial_site = select_site(ctx, NULL, c->site_mask, default_site);
    if (initial_site < 0) {
        free(c);
        return NULL;
    }
    c->site = initial_site;
    c->mod_tls_site = -1;
    c->ssl = SSL_new(ctx->ssl_ctx);
    if (!c->ssl) {
        free(c);
        return NULL;
    }
    SSL_set_app_data(c->ssl, c);
    /* Pre-install the listener's default site material; the servername
     * callback replaces it when SNI selects another site. */
    if (SSL_use_certificate(c->ssl, ctx->site_mat[initial_site].x509) != 1 ||
        SSL_use_PrivateKey(c->ssl, ctx->site_mat[initial_site].pkey) != 1 ||
        tls_install_ssl_chain(c->ssl, ctx->site_mat[initial_site].chain) != 0) {
        ERR_clear_error();
        SSL_free(c->ssl);
        free(c);
        return NULL;
    }
    want_offload = (ctx->handshake_offload == 1) ||
                   (ctx->handshake_offload == 2 &&
                    (ctx->external_site_mask & c->site_mask) != 0);
    if (want_offload) {
        /* Kernel TLS cannot be negotiated over memory BIOs; external-key
         * offloaded handshakes fall back to userspace records. */
        SSL_clear_options(c->ssl, SSL_OP_ENABLE_KTLS);
        if (tls_setup_mem_bio(c) != 0) {
            SSL_free(c->ssl);
            free(c);
            return NULL;
        }
        c->hs_need_step = 0;
        c->mod_set_ref = mf_modules_acquire_active();
    } else if (ctx->ktls && ctx->ktls_supported) {
        if (tls_setup_direct_bio(c) != 0) {
            SSL_free(c->ssl);
            free(c);
            return NULL;
        }
        SSL_set_options(c->ssl, SSL_OP_ENABLE_KTLS);
        SSL_set_mode(c->ssl, SSL_MODE_ENABLE_PARTIAL_WRITE |
                             SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    } else {
        BIO *rbio = BIO_new(ctx->bio_meth);
        BIO *wbio = BIO_new(ctx->bio_meth);
        if (!rbio || !wbio) {
            BIO_free(rbio);
            BIO_free(wbio);
            SSL_free(c->ssl);
            free(c);
            return NULL;
        }
        BIO_set_data(rbio, c);
        BIO_set_data(wbio, c);
        /* SSL_set_bio takes ownership of both BIOs. */
        SSL_set_bio(c->ssl, rbio, wbio);
    }
    SSL_set_accept_state(c->ssl);
    ctx->refs++;
    return c;
}

int mf_tls_feed(MfTlsConn *conn, const void *data, size_t len) {
    size_t pending;
    if (!conn || conn->dead || (!data && len)) return -1;
    if (!len) return 0;
    if (conn->direct_io) return -1;
    if (conn->input_eof) return -1;
    pending = conn->in.len - conn->in_off;
    if (len > MF_TLS_INPUT_MAX - pending) return -1;
    if (conn->in_off && conn->in_off == conn->in.len) {
        conn->in.len = 0;
        conn->in_off = 0;
    }
    if (buffer_append(&conn->in, data, len) != 0) return -1;
    return 0;
}

int mf_tls_feed_eof(MfTlsConn *conn) {
    if (!conn || conn->dead) return -1;
    if (conn->direct_io) return 0;
    conn->input_eof = 1;
    return 0;
}

int mf_tls_handshake(MfTlsConn *conn) {
    int r, e;
    if (!conn || conn->dead) return MF_TLS_ERROR;
    if (conn->handshake_done) return MF_TLS_OK;
    conn->want_read = conn->want_write = 0;

    if (!conn->mem_hs) {
        ERR_clear_error();
        r = SSL_do_handshake(conn->ssl);
        if (r != 1) {
            e = SSL_get_error(conn->ssl, r);
            if (e == SSL_ERROR_WANT_READ) {
                conn->want_read = 1;
                return MF_TLS_WANT_READ;
            }
            if (e == SSL_ERROR_WANT_WRITE) {
                conn->want_write = 1;
                return MF_TLS_WANT_WRITE;
            }
            conn->dead = 1;
            ERR_clear_error();
            return MF_TLS_ERROR;
        }
        return tls_hs_complete(conn);
    }

    /* Async offloaded handshake: flush any ciphertext produced by the last
     * worker step before doing anything else. */
    if (conn->hs_out.len > conn->hs_out_off) {
        int f = tls_hs_flush_out(conn);
        if (f < 0) { conn->dead = 1; return MF_TLS_ERROR; }
        if (f == 0) return MF_TLS_WANT_WRITE;
    }
    if (conn->hs_ok_pending) {
        conn->hs_ok_pending = 0;
        r = tls_hs_finish(conn);
        if (r < 0) {
            conn->dead = 1;
            ERR_clear_error();
            return MF_TLS_ERROR;
        }
        return r;
    }
    if (conn->hs_busy) {
        conn->want_read = 1;
        return MF_TLS_WANT_READ;
    }
    if (conn->hs_have_result) {
        int res = conn->hs_result;
        conn->hs_have_result = 0;
        if (res == HS_RES_ERROR) {
            conn->dead = 1;
            ERR_clear_error();
            return MF_TLS_ERROR;
        }
        if (tls_mem_drain_wbio(conn) != 0) {
            conn->dead = 1;
            return MF_TLS_ERROR;
        }
        if (res == HS_RES_OK) {
            int f = tls_hs_flush_out(conn);
            if (f < 0) { conn->dead = 1; return MF_TLS_ERROR; }
            if (f == 0) {
                conn->hs_ok_pending = 1;
                conn->want_write = 1;
                return MF_TLS_WANT_WRITE;
            }
            r = tls_hs_finish(conn);
            if (r < 0) {
                conn->dead = 1;
                ERR_clear_error();
                return MF_TLS_ERROR;
            }
            return r;
        }
        if (conn->hs_out.len > conn->hs_out_off) {
            int f = tls_hs_flush_out(conn);
            if (f < 0) { conn->dead = 1; return MF_TLS_ERROR; }
            if (f == 0) {
                if (conn->in.len > conn->in_off ||
                    res == HS_RES_WANT_WRITE)
                    conn->hs_need_step = 1;
                conn->want_write = 1;
                return MF_TLS_WANT_WRITE;
            }
        }
        if (conn->in.len > conn->in_off || res == HS_RES_WANT_WRITE)
            conn->hs_need_step = 1;
    }

    if (conn->in.len > conn->in_off) {
        if (tls_hs_feed_input(conn) != 0) {
            conn->dead = 1;
            return MF_TLS_ERROR;
        }
        conn->hs_need_step = 1;
    }
    if (!conn->hs_need_step) {
        if (conn->input_eof) {
            conn->dead = 1;
            ERR_clear_error();
            return MF_TLS_ERROR;
        }
        conn->want_read = 1;
        return MF_TLS_WANT_READ;
    }

    conn->hs_need_step = 0;
    {
        MfTlsHsJob *job = malloc(sizeof(*job));
        if (job) {
            job->conn = conn;
            job->result = HS_RES_ERROR;
            conn->hs_job = job;
            conn->hs_busy = 1;
            if (mf_offload_submit(tls_hs_async_work, tls_hs_async_done,
                                  job) == 0) {
                conn->want_read = 1;
                return MF_TLS_WANT_READ;
            }
            conn->hs_job = NULL;
            conn->hs_busy = 0;
            free(job);
        }
        /* Offload unavailable: fall back to an inline step on this thread. */
        {
            MfTlsHsJob local;
            local.conn = conn;
            local.result = HS_RES_ERROR;
            tls_hs_async_work(&local);
            conn->hs_result = local.result;
            conn->hs_have_result = 1;
            return mf_tls_handshake(conn);
        }
    }
}

int mf_tls_read(MfTlsConn *conn, Buffer *out) {
    unsigned char buf[16384];
    int r, e;
    if (!conn || conn->dead || !conn->handshake_done || !out)
        return MF_TLS_ERROR;
    conn->want_read = conn->want_write = 0;
    r = SSL_read(conn->ssl, buf, (int)sizeof(buf));
    if (r > 0) {
        if (buffer_append(out, buf, (size_t)r) != 0) {
            conn->dead = 1;
            return MF_TLS_ERROR;
        }
        return r;
    }
    e = SSL_get_error(conn->ssl, r);
    if (e == SSL_ERROR_ZERO_RETURN)
        return MF_TLS_IO_EOF;
    if (e == SSL_ERROR_WANT_READ) {
        conn->want_read = 1;
        return 0;
    }
    if (e == SSL_ERROR_WANT_WRITE) {
        conn->want_write = 1;
        return 0;
    }
    /* Transport EOF without close_notify (mbedTLS maps bare EOF to EOF). */
    if (e == SSL_ERROR_SYSCALL && r == 0)
        return MF_TLS_IO_EOF;
    conn->dead = 1;
    ERR_clear_error();
    return MF_TLS_ERROR;
}

int mf_tls_write(MfTlsConn *conn, const void *data, size_t len) {
    int r, e;
    if (!conn || conn->dead || !conn->handshake_done || (!data && len))
        return MF_TLS_ERROR;
    if (!len) return 0;
    conn->want_read = conn->want_write = 0;
    r = SSL_write(conn->ssl, data, (int)len);
    if (r > 0) return r;
    e = SSL_get_error(conn->ssl, r);
    if (e == SSL_ERROR_WANT_WRITE) {
        conn->want_write = 1;
        return 0;
    }
    if (e == SSL_ERROR_WANT_READ) {
        conn->want_read = 1;
        return 0;
    }
    conn->dead = 1;
    ERR_clear_error();
    return MF_TLS_ERROR;
}

void mf_tls_conn_set_async_notify(MfTlsConn *conn, MfTlsAsyncNotify cb,
                                  void *arg) {
    if (!conn) return;
    conn->notify = cb;
    conn->notify_arg = arg;
}

int mf_tls_direct_io(const MfTlsConn *conn) {
    return conn && conn->direct_io ? 1 : 0;
}

int mf_tls_ktls_active(const MfTlsConn *conn) {
    return conn && conn->ktls_active ? 1 : 0;
}

long mf_tls_sendfile(MfTlsConn *conn, int file_fd, uint64_t offset,
                     size_t len) {
    if (!conn || conn->dead || !conn->handshake_done) return -1;
    if (!conn->ktls_active) return -2;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    {
        ossl_ssize_t r;
        int e;
        if (!len) return 0;
        conn->want_read = conn->want_write = 0;
        ERR_clear_error();
        r = SSL_sendfile(conn->ssl, file_fd, (off_t)offset, len, 0);
        if (r > 0) return (long)r;
        e = SSL_get_error(conn->ssl, (int)r);
        if (e == SSL_ERROR_WANT_WRITE) {
            conn->want_write = 1;
            return 0;
        }
        if (e == SSL_ERROR_WANT_READ) {
            conn->want_read = 1;
            return 0;
        }
        conn->dead = 1;
        ERR_clear_error();
        return -1;
    }
#else
    (void)file_fd; (void)offset; (void)len;
    return -2;
#endif
}

const char *mf_tls_version(MfTlsConn *conn) {
    if (!conn || !conn->handshake_done) return NULL;
    return SSL_get_version(conn->ssl);
}

const char *mf_tls_ciphersuite(MfTlsConn *conn) {
    if (!conn || !conn->handshake_done) return NULL;
    return SSL_get_cipher_name(conn->ssl);
}

const char *mf_tls_alpn(MfTlsConn *conn) {
    if (!conn || !conn->handshake_done) return NULL;
    return conn->alpn[0] ? conn->alpn : NULL;
}

int mf_tls_conn_site(const MfTlsConn *conn) {
    return conn ? conn->site : -1;
}

int mf_tls_want_read(MfTlsConn *conn) {
    return (conn && conn->want_read) ? 1 : 0;
}

int mf_tls_want_write(MfTlsConn *conn) {
    return (conn && conn->want_write) ? 1 : 0;
}

void mf_tls_close_notify(MfTlsConn *conn) {
    if (!conn || conn->dead || !conn->handshake_done || !conn->ssl) return;
    /* Best-effort, ignores EAGAIN: the fd is nonblocking and the caller is
     * closing the connection immediately afterwards. */
    (void)SSL_shutdown(conn->ssl);
    ERR_clear_error();
}

static void tls_conn_free_now(MfTlsConn *c) {
    MfTlsContext *ctx;
    if (!c) return;
    ctx = c->ctx;
    if (c->mod_set_ref) {
        mf_modules_release_set(c->mod_set_ref);
        c->mod_set_ref = NULL;
    }
    if (c->ssl) { SSL_free(c->ssl); c->ssl = NULL; }
    buffer_free(&c->in);
    buffer_free(&c->hs_out);
    free(c);
    if (ctx && --ctx->refs <= 0 && ctx->retired)
        mf_tls_context_destroy(ctx);
}

void mf_tls_conn_destroy(MfTlsConn *conn) {
    if (!conn) return;
    conn->dead = 1;
    conn->notify = NULL;
    conn->notify_arg = NULL;
    if (conn->hs_job) {
        /* Worker still owns the SSL/memory BIOs; free on completion. */
        conn->destroy_pending = 1;
        return;
    }
    tls_conn_free_now(conn);
}

void mf_tls_context_retire(MfTlsContext *ctx) {
    if (!ctx) return;
    ctx->retired = 1;
    if (ctx->refs <= 0) mf_tls_context_destroy(ctx);
}

/* ---------- RFC 9001 QUIC TLS callbacks (OpenSSL >= 3.5) ---------- */

#if OPENSSL_VERSION_NUMBER >= 0x30500000L

struct MfQuicTls {
    MfTlsContext *ctx;
    SSL *ssl;
    MfTlsConn fake_conn;        /* supplies ctx/site_mask to sni_callback */
    MfQuicTlsCb cb;
    int wlevel, rlevel;         /* protection levels (MF_QUIC_ENC_*) */
    Buffer in[4];               /* queued CRYPTO input per read level */
    int aead, hash;
    int done;
    int failed;
    int alerted;
    char alpn[256];
    /* OpenSSL's QUIC transport-parameter setter retains the caller pointer
     * until the handshake message is encoded; keep an owned copy for the
     * lifetime of the connection. */
    unsigned char *local_params;
    size_t local_params_len;
};

static int quic_cipher_to_algs(SSL *s, int *aead, int *hash) {
    const SSL_CIPHER *c = SSL_get_current_cipher(s);
    uint16_t id;
    if (!c) return -1;
    id = SSL_CIPHER_get_protocol_id(c);
    switch (id) {
    case 0x1301: /* TLS_AES_128_GCM_SHA256 */
        *aead = QUIC_AEAD_AES128GCM; *hash = QUIC_HASH_SHA256; return 0;
    case 0x1302: /* TLS_AES_256_GCM_SHA384 */
        *aead = QUIC_AEAD_AES256GCM; *hash = QUIC_HASH_SHA384; return 0;
    case 0x1303: /* TLS_CHACHA20_POLY1305_SHA256 */
        *aead = QUIC_AEAD_CHACHA20POLY1305; *hash = QUIC_HASH_SHA256; return 0;
    default:
        return -1;
    }
}

static int quic_crypto_send_cb(SSL *s, const unsigned char *buf, size_t buf_len,
                               size_t *consumed, void *arg) {
    MfQuicTls *qt = (MfQuicTls *)arg;
    (void)s;
    if (!qt || qt->wlevel < 0 || qt->wlevel > 3) return 0;
    if (buf_len && qt->cb.send_crypto)
        qt->cb.send_crypto(qt->cb.arg, qt->wlevel, buf, buf_len);
    *consumed = buf_len;
    return 1;
}

static int quic_crypto_recv_rcd_cb(SSL *s, const unsigned char **buf,
                                   size_t *bytes_read, void *arg) {
    MfQuicTls *qt = (MfQuicTls *)arg;
    (void)s;
    if (!qt || qt->rlevel < 0 || qt->rlevel > 3) return 0;
    *bytes_read = qt->in[qt->rlevel].len;
    *buf = qt->in[qt->rlevel].len
               ? (const unsigned char *)qt->in[qt->rlevel].data
               : NULL;
    return 1;
}

static int quic_crypto_release_rcd_cb(SSL *s, size_t bytes_read, void *arg) {
    MfQuicTls *qt = (MfQuicTls *)arg;
    (void)s;
    (void)bytes_read;
    if (!qt || qt->rlevel < 0 || qt->rlevel > 3) return 0;
    qt->in[qt->rlevel].len = 0;
    return 1;
}

static int quic_yield_secret_cb(SSL *s, uint32_t prot_level, int direction,
                                const unsigned char *secret, size_t secret_len,
                                void *arg) {
    MfQuicTls *qt = (MfQuicTls *)arg;
    int aead = 0, hash = 0;
    if (!qt || prot_level > 3 || (direction != 0 && direction != 1)) return 0;
    if (quic_cipher_to_algs(s, &aead, &hash) != 0) return 0;
    qt->aead = aead;
    qt->hash = hash;
    if (direction == 0) qt->rlevel = (int)prot_level;
    else qt->wlevel = (int)prot_level;
    if (qt->cb.yield_secret)
        qt->cb.yield_secret(qt->cb.arg, (int)prot_level, direction,
                            aead, hash, secret, secret_len);
    return 1;
}

static int quic_got_transport_params_cb(SSL *s, const unsigned char *params,
                                        size_t params_len, void *arg) {
    MfQuicTls *qt = (MfQuicTls *)arg;
    (void)s;
    if (!qt) return 0;
    if (qt->cb.got_transport_params)
        qt->cb.got_transport_params(qt->cb.arg, params, params_len);
    return 1;
}

static int quic_alert_cb(SSL *s, unsigned char alert_code, void *arg) {
    MfQuicTls *qt = (MfQuicTls *)arg;
    (void)s;
    if (!qt) return 0;
    qt->alerted = 1;
    if (qt->cb.alert) qt->cb.alert(qt->cb.arg, (int)alert_code);
    return 1;
}

static const OSSL_DISPATCH quic_tls_dispatch[] = {
    { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND, (void (*)(void))quic_crypto_send_cb },
    { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD,
      (void (*)(void))quic_crypto_recv_rcd_cb },
    { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD,
      (void (*)(void))quic_crypto_release_rcd_cb },
    { OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET, (void (*)(void))quic_yield_secret_cb },
    { OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS,
      (void (*)(void))quic_got_transport_params_cb },
    { OSSL_FUNC_SSL_QUIC_TLS_ALERT, (void (*)(void))quic_alert_cb },
    { 0, NULL }
};

MfQuicTls *mf_quic_tls_new(MfTlsContext *ctx, const MfQuicTlsCb *cb,
                           const unsigned char *local_params,
                           size_t local_params_len,
                           char *error, size_t error_len) {
    MfQuicTls *qt;

    if (!ctx || !cb || !cb->send_crypto || !cb->yield_secret) {
        if (error && error_len)
            snprintf(error, error_len, "invalid QUIC TLS arguments");
        return NULL;
    }
    qt = mf_aligned_calloc(64, sizeof(*qt));
    if (!qt) {
        if (error && error_len) snprintf(error, error_len, "out of memory");
        return NULL;
    }
    qt->ctx = ctx;
    qt->cb = *cb;
    qt->wlevel = MF_QUIC_ENC_INITIAL;
    qt->rlevel = MF_QUIC_ENC_INITIAL;
    qt->ssl = SSL_new(ctx->ssl_ctx);
    if (!qt->ssl) {
        if (error && error_len)
            snprintf(error, error_len, "SSL_new failed for QUIC TLS");
        goto fail;
    }
    qt->fake_conn.ctx = ctx;
    qt->fake_conn.site_mask = ((uint64_t)1 << MF_MAX_SITES) - 1;
    qt->fake_conn.default_site = ctx->default_site >= 0 ? ctx->default_site : 0;
    qt->fake_conn.site = -1;
    qt->fake_conn.is_quic = 1;
    SSL_set_app_data(qt->ssl, &qt->fake_conn);
    /* RFC 9001 §4.2: QUIC uses TLS 1.3 exclusively. */
    if (SSL_set_min_proto_version(qt->ssl, TLS1_3_VERSION) != 1 ||
        SSL_set_max_proto_version(qt->ssl, TLS1_3_VERSION) != 1) {
        if (error && error_len)
            snprintf(error, error_len, "cannot pin QUIC TLS to TLS 1.3");
        goto fail;
    }
    SSL_set_accept_state(qt->ssl);
    if (SSL_set_quic_tls_cbs(qt->ssl, quic_tls_dispatch, qt) != 1) {
        if (error && error_len)
            snprintf(error, error_len, "SSL_set_quic_tls_cbs failed");
        goto fail;
    }
    if (local_params && local_params_len) {
        qt->local_params = malloc(local_params_len);
        if (!qt->local_params) {
            if (error && error_len)
                snprintf(error, error_len, "out of memory");
            goto fail;
        }
        memcpy(qt->local_params, local_params, local_params_len);
        qt->local_params_len = local_params_len;
        if (SSL_set_quic_tls_transport_params(qt->ssl, qt->local_params,
                                              qt->local_params_len) != 1) {
            if (error && error_len)
                snprintf(error, error_len,
                         "SSL_set_quic_tls_transport_params failed");
            goto fail;
        }
    }
    if (ctx->early_data &&
        SSL_set_quic_tls_early_data_enabled(qt->ssl, 1) != 1) {
        if (error && error_len)
            snprintf(error, error_len,
                     "SSL_set_quic_tls_early_data_enabled failed");
        goto fail;
    }
    ctx->refs++;
    return qt;
fail:
    mf_quic_tls_destroy(qt);
    return NULL;
}

void mf_quic_tls_destroy(MfQuicTls *qt) {
    int i;
    MfTlsContext *ctx;
    if (!qt) return;
    ctx = qt->ctx;
    if (qt->ssl) SSL_free(qt->ssl);
    for (i = 0; i < 4; i++) buffer_free(&qt->in[i]);
    free(qt->local_params);
    free(qt);
    if (ctx && --ctx->refs <= 0 && ctx->retired)
        mf_tls_context_destroy(ctx);
}

int mf_quic_tls_feed(MfQuicTls *qt, int level,
                     const unsigned char *data, size_t len) {
    if (!qt || level < 0 || level > 3 || (!data && len)) return -1;
    if (len == 0) return 0;
    return buffer_append(&qt->in[level], data, len) == 0 ? 0 : -1;
}

int mf_quic_tls_handshake(MfQuicTls *qt) {
    int r, err;
    if (!qt || !qt->ssl) return -1;
    if (qt->done) {
        /* Re-enter SSL_do_handshake so post-flight CRYPTO (client Finished in
         * the early-data-capable server path) can still yield secrets. */
    }
    if (qt->failed) return -1;
    ERR_clear_error();
    r = SSL_do_handshake(qt->ssl);
    if (r == 1) {
        const unsigned char *alpn = NULL;
        unsigned int alen = 0;
        qt->done = 1;
        SSL_get0_alpn_selected(qt->ssl, &alpn, &alen);
        if (alpn && alen > 0 && alen < sizeof(qt->alpn)) {
            memcpy(qt->alpn, alpn, alen);
            qt->alpn[alen] = 0;
        }
        return 1;
    }
    err = SSL_get_error(qt->ssl, r);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
        return 0;
    qt->failed = 1;
    ERR_clear_error();
    return -1;
}

int mf_quic_tls_done(const MfQuicTls *qt) {
    return qt && qt->done;
}

const char *mf_quic_tls_alpn(const MfQuicTls *qt) {
    return (qt && qt->alpn[0]) ? qt->alpn : NULL;
}

#else /* OpenSSL < 3.5: no SSL_set_quic_tls_cbs */

struct MfQuicTls { int unused; };

MfQuicTls *mf_quic_tls_new(MfTlsContext *ctx, const MfQuicTlsCb *cb,
                           const unsigned char *local_params,
                           size_t local_params_len,
                           char *error, size_t error_len) {
    (void)ctx; (void)cb; (void)local_params; (void)local_params_len;
    if (error && error_len)
        snprintf(error, error_len,
                 "QUIC TLS requires OpenSSL >= 3.5 (SSL_set_quic_tls_cbs)");
    return NULL;
}
void mf_quic_tls_destroy(MfQuicTls *qt) { (void)qt; }
int mf_quic_tls_feed(MfQuicTls *qt, int level, const unsigned char *data, size_t len) {
    (void)qt; (void)level; (void)data; (void)len; return -1;
}
int mf_quic_tls_handshake(MfQuicTls *qt) { (void)qt; return -1; }
int mf_quic_tls_done(const MfQuicTls *qt) { (void)qt; return 0; }
const char *mf_quic_tls_alpn(const MfQuicTls *qt) { (void)qt; return NULL; }
#endif

/* ---------- Client-side TLS (upstream proxy connections) ---------- */
struct MfTlsClient {
    SSL_CTX *ctx;
    SSL *ssl;
    int fd;
    int want_read;
    int want_write;
    int handshake_done;
    char alpn[256];
};

void mf_tls_client_free(MfTlsClient *c) {
    if (!c) return;
    if (c->ssl) SSL_free(c->ssl);
    if (c->ctx) SSL_CTX_free(c->ctx);
    free(c);
}

MfTlsClient *mf_tls_client_new(int fd, const char *host, int verify,
                               const char *ca_file, char *err, size_t err_len) {
    MfTlsClient *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->fd = fd;
    c->ctx = SSL_CTX_new(TLS_client_method());
    if (!c->ctx) goto fail;
    SSL_CTX_set_min_proto_version(c->ctx, TLS1_2_VERSION);
    if (verify) {
        SSL_CTX_set_verify(c->ctx, SSL_VERIFY_PEER, NULL);
        if (ca_file && ca_file[0]) {
            if (SSL_CTX_load_verify_locations(c->ctx, ca_file, NULL) != 1)
                goto fail;
        } else {
            SSL_CTX_set_default_verify_paths(c->ctx);
        }
    } else {
        SSL_CTX_set_verify(c->ctx, SSL_VERIFY_NONE, NULL);
    }
    c->ssl = SSL_new(c->ctx);
    if (!c->ssl) goto fail;
    if (host && host[0]) {
        SSL_set_tlsext_host_name(c->ssl, host);
        if (verify) SSL_set1_host(c->ssl, host);
    }
    SSL_set_fd(c->ssl, fd);
    return c;
fail:
    if (err && err_len) snprintf(err, err_len, "tls client setup failed");
    mf_tls_client_free(c);
    return NULL;
}

int mf_tls_client_set_client_cert(MfTlsClient *c, const char *cert_file,
                                  const char *key_file, char *err,
                                  size_t err_len) {
    unsigned long e;
    if (!c || !c->ctx || !cert_file || !cert_file[0] || !key_file ||
        !key_file[0]) {
        if (err && err_len) snprintf(err, err_len, "client cert/key not configured");
        return -1;
    }
    /* The SSL handle is already bound to its context in mf_tls_client_new, so
     * apply the client identity directly to SSL (ctx changes would not
     * propagate to the existing SSL object). */
    if (SSL_use_certificate_chain_file(c->ssl, cert_file) != 1) {
        e = ERR_get_error();
        if (err && err_len)
            snprintf(err, err_len, "load client certificate %s: %s", cert_file,
                     e ? ERR_error_string(e, NULL) : "failed");
        return -1;
    }
    if (SSL_use_PrivateKey_file(c->ssl, key_file, SSL_FILETYPE_PEM) != 1) {
        e = ERR_get_error();
        if (err && err_len)
            snprintf(err, err_len, "load client private key %s: %s", key_file,
                     e ? ERR_error_string(e, NULL) : "failed");
        return -1;
    }
    if (SSL_check_private_key(c->ssl) != 1) {
        if (err && err_len)
            snprintf(err, err_len, "client certificate and private key do not match");
        return -1;
    }
    return 0;
}

int mf_tls_client_set_alpn(MfTlsClient *c, const char *protocols) {
    const char *p, *end;
    size_t len, w = 0;
    unsigned char *wire;
    if (!c || !c->ssl || !protocols || !protocols[0]) return -1;
    len = strlen(protocols);
    wire = malloc(len + 1);
    if (!wire) return -1;
    p = protocols;
    end = protocols + len;
    while (p < end) {
        const char *comma = memchr(p, ',', (size_t)(end - p));
        size_t tl = comma ? (size_t)(comma - p) : (size_t)(end - p);
        if (tl == 0 || tl > 255) {
            free(wire);
            return -1;
        }
        wire[w++] = (unsigned char)tl;
        memcpy(wire + w, p, tl);
        w += tl;
        p = comma ? comma + 1 : end;
    }
    {
        int rc = SSL_set_alpn_protos(c->ssl, wire, (unsigned int)w);
        free(wire);
        return rc == 0 ? 0 : -1;
    }
}

const char *mf_tls_client_alpn(const MfTlsClient *c) {
    if (!c || !c->handshake_done) return NULL;
    return c->alpn[0] ? c->alpn : NULL;
}

int mf_tls_client_handshake(MfTlsClient *c) {
    int r, e;
    if (!c) return -1;
    c->want_read = c->want_write = 0;
    r = SSL_connect(c->ssl);
    if (r == 1) {
        const unsigned char *alpn = NULL;
        unsigned alen = 0;
        c->handshake_done = 1;
        SSL_get0_alpn_selected(c->ssl, &alpn, &alen);
        if (alpn && alen > 0 && alen < sizeof(c->alpn)) {
            memcpy(c->alpn, alpn, alen);
            c->alpn[alen] = 0;
        } else {
            c->alpn[0] = 0;
        }
        return 0;
    }
    e = SSL_get_error(c->ssl, r);
    if (e == SSL_ERROR_WANT_READ) { c->want_read = 1; return 1; }
    if (e == SSL_ERROR_WANT_WRITE) { c->want_write = 1; return 1; }
    return -1;
}

int mf_tls_client_want_read(const MfTlsClient *c) {
    return c ? c->want_read : 0;
}

int mf_tls_client_want_write(const MfTlsClient *c) {
    return c ? c->want_write : 0;
}

ssize_t mf_tls_client_write(MfTlsClient *c, const void *data, size_t len) {
    int r, e;
    if (!c) return -1;
    c->want_read = c->want_write = 0;
    r = SSL_write(c->ssl, data, (int)(len > (size_t)INT_MAX ? INT_MAX : len));
    if (r > 0) return r;
    e = SSL_get_error(c->ssl, r);
    if (e == SSL_ERROR_WANT_READ) { c->want_read = 1; return 0; }
    if (e == SSL_ERROR_WANT_WRITE) { c->want_write = 1; return 0; }
    return -1;
}

ssize_t mf_tls_client_read(MfTlsClient *c, void *buf, size_t len) {
    int r, e;
    if (!c) return -1;
    c->want_read = c->want_write = 0;
    r = SSL_read(c->ssl, buf, (int)(len > (size_t)INT_MAX ? INT_MAX : len));
    if (r > 0) return r;
    e = SSL_get_error(c->ssl, r);
    if (e == SSL_ERROR_WANT_READ) { c->want_read = 1; return 0; }
    if (e == SSL_ERROR_WANT_WRITE) { c->want_write = 1; return 0; }
    if (e == SSL_ERROR_ZERO_RETURN) return -2;
    if (e == SSL_ERROR_SYSCALL && r == 0) return -2;
    return -1;
}
