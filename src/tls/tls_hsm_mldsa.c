/* OpenSSL 3+/4+ built-in provider exposing ML-DSA keys whose signatures are
 * performed by a Arremon generic crypto provider (e.g. PKCS#11/SoftHSM).
 *
 * Consumers (TLS in tls_openssl.c, ACME CSR builder) only see a standard
 * OpenSSL EVP_PKEY / EVP_DigestSign API. The provider is generic: it invokes
 * mf_modules_crypto_sign(provider, key_uri, "ML-DSA-xx", ...) and knows
 * nothing about PKCS#11, ACME or TLS policy.
 */
#define _GNU_SOURCE
#include "tls_hsm_mldsa.h"
#include "module_sys.h"
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HSM_MLDSA_44_PUB 1312
#define HSM_MLDSA_65_PUB 1952
#define HSM_MLDSA_87_PUB 2592
#define HSM_MLDSA_44_SIG 2420
#define HSM_MLDSA_65_SIG 3309
#define HSM_MLDSA_87_SIG 4627

typedef struct { int unused; } HsmProvCtx;

typedef struct {
    int alg;                    /* 44, 65 or 87 */
    char provider[64];
    char uri[768];
    unsigned char pub[HSM_MLDSA_87_PUB];
    size_t pub_len;
    int has_priv;
} HsmMlDsaKey;

typedef struct {
    HsmMlDsaKey *key;
    unsigned char *buf;
    size_t len;
    size_t cap;
} HsmMlDsaSigCtx;

static const char *alg_name(int alg) {
    return alg == 44 ? "ML-DSA-44" : alg == 65 ? "ML-DSA-65" :
           alg == 87 ? "ML-DSA-87" : "ML-DSA-65";
}
static size_t alg_pub_len(int alg) {
    return alg == 44 ? HSM_MLDSA_44_PUB : alg == 65 ? HSM_MLDSA_65_PUB : HSM_MLDSA_87_PUB;
}
static size_t alg_sig_len(int alg) {
    return alg == 44 ? HSM_MLDSA_44_SIG : alg == 65 ? HSM_MLDSA_65_SIG : HSM_MLDSA_87_SIG;
}
static int alg_security_bits(int alg) { return alg == 44 ? 128 : alg == 65 ? 192 : 256; }

static HsmMlDsaKey *key_new(int alg) {
    HsmMlDsaKey *k = OPENSSL_zalloc(sizeof(*k));
    if (k) { k->alg = alg; k->pub_len = alg_pub_len(alg); }
    return k;
}
static void key_free(void *v) { OPENSSL_free(v); }
static void *key_dup(const void *v, int selection) {
    const HsmMlDsaKey *k = v;
    HsmMlDsaKey *n;
    (void)selection;
    if (!k) return NULL;
    n = OPENSSL_malloc(sizeof(*n));
    if (n) memcpy(n, k, sizeof(*n));
    return n;
}

static int key_has(const void *v, int selection) {
    const HsmMlDsaKey *k = v;
    if (!k) return 0;
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) return k->has_priv;
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) return k->pub_len != 0 && k->uri[0] != 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) return 1;
    return 1;
}
static int key_match(const void *a, const void *b, int selection) {
    const HsmMlDsaKey *ka = a, *kb = b;
    if (!ka || !kb || ka->alg != kb->alg) return 0;
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        if (ka->pub_len != kb->pub_len) return 0;
        if (ka->pub_len && memcmp(ka->pub, kb->pub, ka->pub_len) != 0) return 0;
        return 1;
    }
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)
        return ka->has_priv && kb->has_priv &&
               !strcmp(ka->provider, kb->provider) && !strcmp(ka->uri, kb->uri);
    return 1;
}
static int key_validate(const void *v, int selection, int checktype) {
    (void)checktype;
    return key_has(v, selection);
}
static int key_import(void *keydata, int selection, const OSSL_PARAM params[]) {
    HsmMlDsaKey *k = keydata;
    const OSSL_PARAM *p;
    if (!k) return 0;
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
        if (p) {
            void *dst = k->pub;
            size_t used = 0;
            if (!OSSL_PARAM_get_octet_string(p, &dst, sizeof(k->pub), &used)) return 0;
            if (used != alg_pub_len(k->alg)) return 0;
            k->pub_len = used;
        }
    }
    p = OSSL_PARAM_locate_const(params, "arremon-provider");
    if (p) {
        char *dst = k->provider;
        if (!OSSL_PARAM_get_utf8_string(p, &dst, sizeof(k->provider))) return 0;
    }
    p = OSSL_PARAM_locate_const(params, "arremon-uri");
    if (p) {
        char *dst = k->uri;
        if (!OSSL_PARAM_get_utf8_string(p, &dst, sizeof(k->uri))) return 0;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) && k->provider[0] && k->uri[0])
        k->has_priv = 1;
    return (k->uri[0] != 0 && k->provider[0] != 0) || (k->pub_len != 0);
}
static const OSSL_PARAM *key_import_types(int selection) {
    (void)selection;
    static const OSSL_PARAM types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_utf8_string("arremon-provider", NULL, 0),
        OSSL_PARAM_utf8_string("arremon-uri", NULL, 0),
        OSSL_PARAM_END
    };
    return types;
}
static int key_export(void *keydata, int selection, OSSL_CALLBACK *param_cb,
                      void *cbarg) {
    HsmMlDsaKey *k = keydata;
    OSSL_PARAM params[2];
    if (!k) return 0;
    /* Never export private material; force the caller to use this provider's
     * signature implementation for private operations. */
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) return 0;
    if (!(selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) || !k->pub_len) return 0;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                  k->pub, k->pub_len);
    params[1] = OSSL_PARAM_construct_end();
    return param_cb(params, cbarg);
}
static const OSSL_PARAM *key_export_types(int selection) {
    (void)selection;
    static const OSSL_PARAM types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_END
    };
    return types;
}
static int key_get_params(void *keydata, OSSL_PARAM params[]) {
    HsmMlDsaKey *k = keydata;
    OSSL_PARAM *p;
    if (!k) return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS)) != NULL &&
        !OSSL_PARAM_set_int(p, (int)(8 * k->pub_len))) return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS)) != NULL &&
        !OSSL_PARAM_set_int(p, alg_security_bits(k->alg))) return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE)) != NULL &&
        !OSSL_PARAM_set_int(p, (int)alg_sig_len(k->alg))) return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST)) != NULL &&
        !OSSL_PARAM_set_utf8_string(p, "")) return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL) {
        if (!k->pub_len ||
            !OSSL_PARAM_set_octet_string(p, k->pub, k->pub_len)) return 0;
    }
    return 1;
}
static const OSSL_PARAM *key_gettable_params(void *provctx) {
    (void)provctx;
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_END
    };
    return params;
}

static void *sig_newctx(void *provctx, const char *propq) {
    HsmMlDsaSigCtx *ctx;
    (void)provctx; (void)propq;
    ctx = OPENSSL_zalloc(sizeof(*ctx));
    return ctx;
}
static void sig_freectx(void *vctx) {
    HsmMlDsaSigCtx *ctx = vctx;
    if (!ctx) return;
    OPENSSL_free(ctx->buf);
    OPENSSL_free(ctx);
}
static void *sig_dupctx(void *vctx) {
    HsmMlDsaSigCtx *src = vctx, *dst;
    if (!src) return NULL;
    dst = OPENSSL_zalloc(sizeof(*dst));
    if (!dst) return NULL;
    dst->key = src->key;
    if (src->len) {
        dst->buf = OPENSSL_malloc(src->len);
        if (!dst->buf) { OPENSSL_free(dst); return NULL; }
        memcpy(dst->buf, src->buf, src->len);
        dst->len = src->len;
        dst->cap = src->len;
    }
    return dst;
}
static int sig_sign_init(void *vctx, void *vkey, const OSSL_PARAM params[]) {
    HsmMlDsaSigCtx *ctx = vctx;
    (void)params;
    if (!ctx) return 0;
    ctx->key = (HsmMlDsaKey *)vkey;
    ctx->len = 0;
    return ctx->key != NULL;
}
static int sig_digest_sign_init(void *vctx, const char *mdname, void *vkey,
                                const OSSL_PARAM params[]) {
    HsmMlDsaSigCtx *ctx = vctx;
    if (!ctx) return 0;
    if (mdname && mdname[0]) return 0;
    return sig_sign_init(vctx, vkey, params);
}
static int sig_do_sign(HsmMlDsaSigCtx *ctx, unsigned char *sig, size_t *siglen,
                       size_t sigsize, const unsigned char *msg, size_t msglen) {
    HsmMlDsaKey *k;
    size_t need, out;
    char eb[256] = "";
    if (!ctx || !siglen || !(k = ctx->key) || !k->has_priv || !k->uri[0]) return 0;
    need = alg_sig_len(k->alg);
    *siglen = need;
    if (!sig) return 1;
    if (sigsize < need) return 0;
    out = sigsize;
    if (mf_modules_crypto_sign(k->provider, k->uri, alg_name(k->alg), msg, msglen,
                               sig, &out, sigsize, eb, sizeof(eb)) != 0)
        return 0;
    *siglen = out;
    return out > 0;
}
static int sig_digest_sign(void *vctx, unsigned char *sig, size_t *siglen,
                           size_t sigsize, const unsigned char *tbs, size_t tbslen) {
    return sig_do_sign(vctx, sig, siglen, sigsize, tbs, tbslen);
}
static int sig_sign(void *vctx, unsigned char *sig, size_t *siglen,
                    size_t sigsize, const unsigned char *tbs, size_t tbslen) {
    return sig_do_sign(vctx, sig, siglen, sigsize, tbs, tbslen);
}
static int sig_update(void *vctx, const unsigned char *data, size_t len) {
    HsmMlDsaSigCtx *ctx = vctx;
    if (!ctx) return 0;
    if (ctx->len + len > ctx->cap) {
        size_t nc = ctx->cap ? ctx->cap : 256;
        unsigned char *nb;
        while (nc < ctx->len + len) nc *= 2;
        nb = OPENSSL_realloc(ctx->buf, nc);
        if (!nb) return 0;
        ctx->buf = nb;
        ctx->cap = nc;
    }
    if (len) memcpy(ctx->buf + ctx->len, data, len);
    ctx->len += len;
    return 1;
}
static int sig_digest_sign_final(void *vctx, unsigned char *sig, size_t *siglen,
                                 size_t sigsize) {
    HsmMlDsaSigCtx *ctx = vctx;
    if (!ctx) return 0;
    return sig_do_sign(ctx, sig, siglen, sigsize, ctx->buf, ctx->len);
}
static int sig_get_ctx_params(void *vctx, OSSL_PARAM params[]) {
    HsmMlDsaSigCtx *ctx = vctx;
    OSSL_PARAM *p;
    unsigned char oid[13] = { 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86,
                              0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x00 };
    (void)ctx;
    if (!ctx || !ctx->key) return 0;
    oid[12] = (unsigned char)(ctx->key->alg == 44 ? 0x11 :
                              ctx->key->alg == 65 ? 0x12 : 0x13);
    if ((p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID)) != NULL) {
        /* OpenSSL expects the AlgorithmIdentifier without outer SEQUENCE for
         * signature params? Use full DER AlgorithmIdentifier; harmless if
         * unused by TLS for ML-DSA. */
        if (!OSSL_PARAM_set_octet_string(p, oid, sizeof(oid))) return 0;
    }
    return 1;
}
static const OSSL_PARAM *sig_gettable_ctx_params(void *vctx, void *provctx) {
    (void)vctx; (void)provctx;
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
        OSSL_PARAM_END
    };
    return params;
}
static int sig_set_ctx_params(void *vctx, const OSSL_PARAM params[]) {
    (void)vctx; (void)params;
    return 1;
}
static const OSSL_PARAM *sig_settable_ctx_params(void *vctx, void *provctx) {
    (void)vctx; (void)provctx;
    static const OSSL_PARAM params[] = { OSSL_PARAM_END };
    return params;
}

#define KEYMGMT_DISPATCH(prefix, alg) \
    static void *prefix##_new(void *provctx) { (void)provctx; return key_new(alg); } \
    static const OSSL_DISPATCH prefix##_keymgmt_functions[] = { \
        { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))prefix##_new }, \
        { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))key_free }, \
        { OSSL_FUNC_KEYMGMT_DUP, (void (*)(void))key_dup }, \
        { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))key_has }, \
        { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))key_match }, \
        { OSSL_FUNC_KEYMGMT_VALIDATE, (void (*)(void))key_validate }, \
        { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))key_import }, \
        { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))key_import_types }, \
        { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))key_export }, \
        { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (void (*)(void))key_export_types }, \
        { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))key_get_params }, \
        { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))key_gettable_params }, \
        { 0, NULL } \
    }

KEYMGMT_DISPATCH(hsm_ml_dsa_44, 44);
KEYMGMT_DISPATCH(hsm_ml_dsa_65, 65);
KEYMGMT_DISPATCH(hsm_ml_dsa_87, 87);

static const OSSL_DISPATCH hsm_ml_dsa_sig_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))sig_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))sig_freectx },
    { OSSL_FUNC_SIGNATURE_DUPCTX, (void (*)(void))sig_dupctx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))sig_sign_init },
    { OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))sig_sign },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (void (*)(void))sig_digest_sign_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void (*)(void))sig_digest_sign },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, (void (*)(void))sig_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, (void (*)(void))sig_digest_sign_final },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void (*)(void))sig_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (void (*)(void))sig_gettable_ctx_params },
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void (*)(void))sig_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (void (*)(void))sig_settable_ctx_params },
    { 0, NULL }
};

static const OSSL_ALGORITHM hsm_keymgmt_algorithms[] = {
    { "ML-DSA-44:MLDSA44:2.16.840.1.101.3.4.3.17:id-ml-dsa-44",
      "provider=arremon-hsm", hsm_ml_dsa_44_keymgmt_functions,
      "Arremon HSM ML-DSA-44 keymgmt" },
    { "ML-DSA-65:MLDSA65:2.16.840.1.101.3.4.3.18:id-ml-dsa-65",
      "provider=arremon-hsm", hsm_ml_dsa_65_keymgmt_functions,
      "Arremon HSM ML-DSA-65 keymgmt" },
    { "ML-DSA-87:MLDSA87:2.16.840.1.101.3.4.3.19:id-ml-dsa-87",
      "provider=arremon-hsm", hsm_ml_dsa_87_keymgmt_functions,
      "Arremon HSM ML-DSA-87 keymgmt" },
    { NULL, NULL, NULL, NULL }
};
static const OSSL_ALGORITHM hsm_signature_algorithms[] = {
    { "ML-DSA-44:MLDSA44:2.16.840.1.101.3.4.3.17:id-ml-dsa-44",
      "provider=arremon-hsm", hsm_ml_dsa_sig_functions,
      "Arremon HSM ML-DSA-44 signature" },
    { "ML-DSA-65:MLDSA65:2.16.840.1.101.3.4.3.18:id-ml-dsa-65",
      "provider=arremon-hsm", hsm_ml_dsa_sig_functions,
      "Arremon HSM ML-DSA-65 signature" },
    { "ML-DSA-87:MLDSA87:2.16.840.1.101.3.4.3.19:id-ml-dsa-87",
      "provider=arremon-hsm", hsm_ml_dsa_sig_functions,
      "Arremon HSM ML-DSA-87 signature" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *prov_query(void *provctx, int operation_id, int *no_store) {
    (void)provctx;
    if (no_store) *no_store = 0;
    switch (operation_id) {
    case OSSL_OP_KEYMGMT: return hsm_keymgmt_algorithms;
    case OSSL_OP_SIGNATURE: return hsm_signature_algorithms;
    default: return NULL;
    }
}
static void prov_teardown(void *provctx) { OPENSSL_free(provctx); }

static const OSSL_DISPATCH provider_functions[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))prov_teardown },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))prov_query },
    { 0, NULL }
};

static int hsm_provider_init(const OSSL_CORE_HANDLE *handle,
                             const OSSL_DISPATCH *in,
                             const OSSL_DISPATCH **out, void **provctx) {
    HsmProvCtx *ctx;
    (void)handle; (void)in;
    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (!ctx) return 0;
    *provctx = ctx;
    *out = provider_functions;
    return 1;
}

static pthread_mutex_t g_prov_mu = PTHREAD_MUTEX_INITIALIZER;
static OSSL_PROVIDER *g_hsm_provider;

static int ensure_provider(void) {
    int ok = 0;
    pthread_mutex_lock(&g_prov_mu);
    if (!g_hsm_provider) {
        if (!OSSL_PROVIDER_add_builtin(NULL, "arremon-hsm", hsm_provider_init)) {
            ERR_clear_error();
        }
        g_hsm_provider = OSSL_PROVIDER_load(NULL, "arremon-hsm");
    }
    if (g_hsm_provider) ok = 1;
    pthread_mutex_unlock(&g_prov_mu);
    return ok;
}

static int split_provider_uri(const char *uri, char *provider, size_t pcap,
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
        memcpy(provider, p, n);
        provider[n] = 0;
        *key_uri = colon + 1;
        return 0;
    }
    return -1;
}

EVP_PKEY *mf_hsm_mldsa_key_from_uri(X509 *x509, const char *uri,
                                    char *error, size_t error_len) {
    EVP_PKEY *pub = NULL, *out = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    OSSL_PARAM params[4];
    char provider[64] = "";
    const char *key_uri = NULL;
    const char *name = NULL;
    int alg = 65;
    unsigned char *spki = NULL, *q;
    const unsigned char *p;
    int spki_len, der_len;
    size_t pub_len;
    unsigned char pubbuf[HSM_MLDSA_87_PUB];
    if (!x509 || !uri) return NULL;
    if (split_provider_uri(uri, provider, sizeof(provider), &key_uri) != 0) {
        if (error && error_len) snprintf(error, error_len, "ML-DSA external key URI must be pkcs11: or provider:");
        return NULL;
    }
    pub = X509_get_pubkey(x509);
    if (!pub) {
        if (error && error_len) snprintf(error, error_len, "certificate has no public key");
        return NULL;
    }
    if (EVP_PKEY_is_a(pub, "ML-DSA-44")) { alg = 44; name = "ML-DSA-44"; }
    else if (EVP_PKEY_is_a(pub, "ML-DSA-65")) { alg = 65; name = "ML-DSA-65"; }
    else if (EVP_PKEY_is_a(pub, "ML-DSA-87")) { alg = 87; name = "ML-DSA-87"; }
    else {
        EVP_PKEY_free(pub);
        if (error && error_len) snprintf(error, error_len,
            "external key certificate is not an ML-DSA certificate");
        return NULL;
    }
    pub_len = alg_pub_len(alg);
    der_len = i2d_PUBKEY(pub, NULL);
    if (der_len <= (int)pub_len) {
        EVP_PKEY_free(pub);
        if (error && error_len) snprintf(error, error_len, "cannot encode certificate public key");
        return NULL;
    }
    spki = OPENSSL_malloc((size_t)der_len);
    if (!spki) { EVP_PKEY_free(pub); return NULL; }
    q = spki;
    spki_len = i2d_PUBKEY(pub, &q);
    EVP_PKEY_free(pub);
    if (spki_len != der_len) {
        OPENSSL_free(spki);
        if (error && error_len) snprintf(error, error_len, "certificate public key encode mismatch");
        return NULL;
    }
    p = spki + (spki_len - (int)pub_len);
    memcpy(pubbuf, p, pub_len);
    OPENSSL_free(spki);
    if (!ensure_provider()) {
        if (error && error_len) snprintf(error, error_len, "cannot load Arremon HSM ML-DSA provider");
        return NULL;
    }
    pctx = EVP_PKEY_CTX_new_from_name(NULL, name, "provider=arremon-hsm");
    if (!pctx) {
        if (error && error_len) snprintf(error, error_len, "cannot create ML-DSA key context");
        return NULL;
    }
    params[0] = OSSL_PARAM_construct_utf8_string("arremon-provider", provider, 0);
    params[1] = OSSL_PARAM_construct_utf8_string("arremon-uri", (char *)key_uri, 0);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                  pubbuf, pub_len);
    params[3] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata_init(pctx) <= 0 ||
        EVP_PKEY_fromdata(pctx, &out, EVP_PKEY_KEYPAIR, params) <= 0) {
        if (error && error_len) snprintf(error, error_len,
            "cannot build external ML-DSA key from provider URI");
        EVP_PKEY_CTX_free(pctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(pctx);
    return out;
}
