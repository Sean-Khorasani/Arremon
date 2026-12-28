/* Minnow PKCS#11 crypto provider module (pure crypto interface).
 *
 * Registers a generic "pkcs11" external crypto provider with the Minnow host.
 * It knows nothing about ACME, OIDC or TLS: callers resolve a key URI and ask
 * for sign/verify/random operations through the host crypto API.
 *
 * Config:
 *   module pkcs11 {
 *       library /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
 *       token minnow            # informational; slots are probed
 *       pin 1234                # or: pin_file /run/secrets/hsm-pin
 *   }
 * Key URIs: pkcs11:object=web-key  |  pkcs11:id=01  |  object=label
 */
#define _GNU_SOURCE
#include <minnow/module.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "../common/modcfg.h"

typedef unsigned long CK_ULONG;
typedef unsigned char CK_BYTE;
typedef CK_ULONG CK_RV;
typedef CK_ULONG CK_SLOT_ID;
typedef CK_ULONG CK_SESSION_HANDLE;
typedef CK_ULONG CK_OBJECT_HANDLE;
typedef CK_ULONG CK_MECHANISM_TYPE;
typedef CK_ULONG CK_ATTRIBUTE_TYPE;
typedef CK_ULONG CK_FLAGS;
typedef CK_ULONG CK_OBJECT_CLASS;
typedef CK_ULONG CK_KEY_TYPE;

typedef struct { CK_ATTRIBUTE_TYPE type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_MECHANISM_TYPE mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;

#define CKF_SERIAL_SESSION 0x4UL
#define CKF_RW_SESSION 0x2UL
#define CKU_USER 1UL
#define CKR_OK 0UL
#define CKR_CRYPTOKI_ALREADY_INITIALIZED 0x191UL
#define CKA_CLASS 0x0UL
#define CKA_LABEL 0x3UL
#define CKA_ID 0x102UL
#define CKO_PUBLIC_KEY 2UL
#define CKO_PRIVATE_KEY 3UL
#define CKM_RSA_PKCS 0x1UL
#define CKM_RSA_X_509 0x3UL
#define CKM_SHA256_RSA_PKCS 0x40UL
#define CKM_SHA384_RSA_PKCS 0x41UL
#define CKM_SHA512_RSA_PKCS 0x42UL
#define CKM_SHA256_RSA_PKCS_PSS 0x43UL
#define CKM_ECDSA 0x1041UL
#define CKM_SHA256 0x250UL
#define CKG_MGF1_SHA256 0x2UL

typedef struct { CK_MECHANISM_TYPE hashAlg; CK_MECHANISM_TYPE mgf; CK_ULONG sLen; } CK_RSA_PKCS_PSS_PARAMS;

typedef CK_RV (*fn_Initialize)(void *);
typedef CK_RV (*fn_Finalize)(void *);
typedef CK_RV (*fn_GetSlotList)(CK_BYTE, CK_SLOT_ID *, CK_ULONG *);
typedef CK_RV (*fn_OpenSession)(CK_SLOT_ID, CK_FLAGS, void *, void *, CK_SESSION_HANDLE *);
typedef CK_RV (*fn_CloseSession)(CK_SESSION_HANDLE);
typedef CK_RV (*fn_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE *, CK_ULONG);
typedef CK_RV (*fn_Logout)(CK_SESSION_HANDLE);
typedef CK_RV (*fn_FindObjectsInit)(CK_SESSION_HANDLE, CK_ATTRIBUTE *, CK_ULONG);
typedef CK_RV (*fn_FindObjects)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE *, CK_ULONG, CK_ULONG *);
typedef CK_RV (*fn_FindObjectsFinal)(CK_SESSION_HANDLE);
typedef CK_RV (*fn_GetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE *, CK_ULONG);
typedef CK_RV (*fn_SignInit)(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
typedef CK_RV (*fn_Sign)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
typedef CK_RV (*fn_VerifyInit)(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
typedef CK_RV (*fn_Verify)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG);
typedef CK_RV (*fn_GenerateRandom)(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG);

typedef struct {
    const mf_host_api *host;
    pthread_mutex_t lock;
    void *dl;
    fn_Initialize C_Initialize; fn_Finalize C_Finalize;
    fn_GetSlotList C_GetSlotList; fn_OpenSession C_OpenSession;
    fn_CloseSession C_CloseSession; fn_Login C_Login; fn_Logout C_Logout;
    fn_FindObjectsInit C_FindObjectsInit; fn_FindObjects C_FindObjects;
    fn_FindObjectsFinal C_FindObjectsFinal; fn_GetAttributeValue C_GetAttributeValue;
    fn_SignInit C_SignInit; fn_Sign C_Sign;
    fn_VerifyInit C_VerifyInit; fn_Verify C_Verify;
    fn_GenerateRandom C_GenerateRandom;
    int initialized;   /* library loaded + C_Initialize + session logged in */
    int init_failed;
    char library[512];
    char pin[256];
    char token[128];
    CK_SLOT_ID slot;
    CK_SESSION_HANDLE session;
} P11;

static void set_err(mf_error *err, const char *msg) {
    if (err) { err->code = -1; snprintf(err->message, sizeof(err->message), "%s", msg); }
}

static int load_library(P11 *p, mf_error *err) {
    if (p->dl) return 0;
    if (!p->library[0]) { set_err(err, "pkcs11: no library configured"); return -1; }
    p->dl = dlopen(p->library, RTLD_NOW | RTLD_LOCAL);
    if (!p->dl) { set_err(err, dlerror()); return -1; }
#define LOAD(name) do { *(void **)(&p->name) = dlsym(p->dl, #name); \
    if (!p->name) { set_err(err, "pkcs11: missing symbol " #name); dlclose(p->dl); p->dl = NULL; return -1; } } while (0)
    LOAD(C_Initialize); LOAD(C_Finalize); LOAD(C_GetSlotList);
    LOAD(C_OpenSession); LOAD(C_CloseSession); LOAD(C_Login); LOAD(C_Logout);
    LOAD(C_FindObjectsInit); LOAD(C_FindObjects); LOAD(C_FindObjectsFinal);
    LOAD(C_GetAttributeValue); LOAD(C_SignInit); LOAD(C_Sign);
    LOAD(C_VerifyInit); LOAD(C_Verify); LOAD(C_GenerateRandom);
#undef LOAD
    return 0;
}

static void close_session(P11 *p) {
    if (p->session) {
        if (p->C_Logout) p->C_Logout(p->session);
        if (p->C_CloseSession) p->C_CloseSession(p->session);
        p->session = 0;
    }
}

static int ensure_session(P11 *p, mf_error *err) {
    CK_SLOT_ID slots[32];
    CK_ULONG nslots = 32, i;
    int have = 0;
    if (p->initialized) return 0;
    if (p->init_failed) { set_err(err, "pkcs11: initialization previously failed"); return -1; }
    if (load_library(p, err)) { p->init_failed = 1; return -1; }
    if (!p->initialized) {
        CK_RV rv = p->C_Initialize(NULL);
        if (rv != CKR_OK && rv != CKR_CRYPTOKI_ALREADY_INITIALIZED) {
            char b[64]; snprintf(b, sizeof(b), "pkcs11: C_Initialize failed 0x%lx", rv);
            set_err(err, b); p->init_failed = 1; return -1;
        }
    }
    if (p->C_GetSlotList(1, slots, &nslots) != CKR_OK || nslots == 0) {
        set_err(err, "pkcs11: no token slots"); p->init_failed = 1; return -1;
    }
    if (nslots > 32) nslots = 32;
    for (i = 0; i < nslots; i++) {
        CK_SESSION_HANDLE s = 0;
        CK_RV rv = p->C_OpenSession(slots[i], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                                    NULL, NULL, &s);
        if (rv != CKR_OK) continue;
        rv = p->C_Login(s, CKU_USER, (CK_BYTE *)(p->pin[0] ? p->pin : ""),
                        (CK_ULONG)strlen(p->pin));
        if (rv != CKR_OK) { p->C_CloseSession(s); continue; }
        p->slot = slots[i];
        p->session = s;
        p->initialized = 1;
        have = 1;
        break;
    }
    if (!have) {
        set_err(err, "pkcs11: could not open/login to any token slot");
        p->init_failed = 1;
        return -1;
    }
    return 0;
}

/* Parse key URI: accept "pkcs11:object=label;id=01" or bare "label". */
static int parse_key_uri(const char *uri, char *label, size_t lcap,
                         unsigned char *id, size_t *idlen) {
    const char *p = uri;
    *label = 0; *idlen = 0;
    if (!uri) return -1;
    if (!strncasecmp(p, "pkcs11:", 7)) p += 7;
    if (!strchr(p, '=')) {
        if (strlen(p) >= lcap) return -1;
        snprintf(label, lcap, "%s", p);
        return 0;
    }
    while (*p) {
        const char *semi = strchr(p, ';');
        size_t len = semi ? (size_t)(semi - p) : strlen(p);
        const char *eq = memchr(p, '=', len);
        if (eq) {
            size_t kl = (size_t)(eq - p);
            const char *v = eq + 1;
            size_t vl = len - kl - 1;
            if (kl == 6 && !strncasecmp(p, "object", 6)) {
                if (vl >= lcap) return -1;
                memcpy(label, v, vl); label[vl] = 0;
            } else if (kl == 5 && !strncasecmp(p, "label", 5)) {
                if (vl >= lcap) return -1;
                memcpy(label, v, vl); label[vl] = 0;
            } else if (kl == 2 && !strncasecmp(p, "id", 2)) {
                /* hex decode, max 32 bytes */
                size_t n = 0;
                const char *q;
                for (q = v; q + 1 < v + vl && n < 32; q += 2) {
                    char h[3] = { q[0], q[1], 0 };
                    char *ep = NULL; long bv = strtol(h, &ep, 16);
                    if (ep != h + 2) return -1;
                    id[n++] = (unsigned char)bv;
                }
                *idlen = n;
            }
        }
        if (!semi) break;
        p = semi + 1;
    }
    return (*label || *idlen) ? 0 : -1;
}

static int find_object(P11 *p, CK_OBJECT_CLASS cls, const char *uri,
                       CK_OBJECT_HANDLE *out, mf_error *err) {
    char label[128]; unsigned char id[32]; size_t idlen = 0;
    CK_ATTRIBUTE tmpl[3];
    CK_ULONG nt = 0;
    CK_OBJECT_HANDLE objs[4];
    CK_ULONG n = 0;
    CK_RV rv;
    if (parse_key_uri(uri, label, sizeof(label), id, &idlen)) {
        set_err(err, "pkcs11: invalid key URI"); return -1;
    }
    tmpl[nt].type = CKA_CLASS; tmpl[nt].pValue = &cls; tmpl[nt].ulValueLen = sizeof(cls); nt++;
    if (label[0]) {
        tmpl[nt].type = CKA_LABEL; tmpl[nt].pValue = label; tmpl[nt].ulValueLen = strlen(label); nt++;
    } else if (idlen) {
        tmpl[nt].type = CKA_ID; tmpl[nt].pValue = id; tmpl[nt].ulValueLen = idlen; nt++;
    }
    rv = p->C_FindObjectsInit(p->session, tmpl, nt);
    if (rv != CKR_OK) { set_err(err, "pkcs11: FindObjectsInit failed"); return -1; }
    rv = p->C_FindObjects(p->session, objs, 4, &n);
    p->C_FindObjectsFinal(p->session);
    if (rv != CKR_OK || n == 0) {
        set_err(err, "pkcs11: object not found"); return -1;
    }
    *out = objs[0];
    return 0;
}

static int alg_to_mech(P11 *p, const char *alg, int verify_op,
                       CK_MECHANISM *mech, CK_RSA_PKCS_PSS_PARAMS *pss,
                       const unsigned char **data, size_t *dlen,
                       unsigned char *digest, const unsigned char *in,
                       size_t inlen, mf_error *err) {
    if (!strcasecmp(alg, "RS256")) {
        mech->mechanism = CKM_SHA256_RSA_PKCS;
    } else if (!strcasecmp(alg, "RS384")) {
        mech->mechanism = CKM_SHA384_RSA_PKCS;
    } else if (!strcasecmp(alg, "RS512")) {
        mech->mechanism = CKM_SHA512_RSA_PKCS;
    } else if (!strcasecmp(alg, "PS256")) {
        memset(pss, 0, sizeof(*pss));
        pss->hashAlg = CKM_SHA256; pss->mgf = CKG_MGF1_SHA256; pss->sLen = 32;
        mech->mechanism = CKM_SHA256_RSA_PKCS_PSS;
        mech->pParameter = pss; mech->ulParameterLen = sizeof(*pss);
    } else if (!strcasecmp(alg, "RSA-RAW")) {
        mech->mechanism = CKM_RSA_X_509;
    } else if (!strcasecmp(alg, "ECDSA-RAW")) {
        mech->mechanism = CKM_ECDSA;
    } else if (!strcasecmp(alg, "ES256")) {
        if (p->host->sha256(in, inlen, digest)) { set_err(err, "pkcs11: hash failed"); return -1; }
        mech->mechanism = CKM_ECDSA;
        *data = digest; *dlen = 32;
    } else {
        set_err(err, "pkcs11: unsupported algorithm (use RS256/RS384/RS512/PS256/ES256/RSA-RAW/ECDSA-RAW)");
        return -1;
    }
    (void)verify_op;
    return 0;
}

static mf_status p11_sign(mf_module *m, const char *key_uri, const char *alg,
                          const unsigned char *data, size_t data_len,
                          unsigned char *sig, size_t *sig_len, size_t sig_cap,
                          mf_error *err) {
    P11 *p = (P11 *)m;
    CK_MECHANISM mech; CK_RSA_PKCS_PSS_PARAMS pss;
    CK_OBJECT_HANDLE key = 0;
    CK_ULONG slen = (CK_ULONG)sig_cap;
    CK_RV rv;
    unsigned char digest[32];
    const unsigned char *in = data;
    size_t inlen = data_len;
    if (!p || !sig_len) return MF_STATUS_ERR;
    memset(&mech, 0, sizeof(mech));
    pthread_mutex_lock(&p->lock);
    if (ensure_session(p, err) ||
        alg_to_mech(p, alg, 0, &mech, &pss, &in, &inlen, digest, data, data_len, err) ||
        find_object(p, CKO_PRIVATE_KEY, key_uri, &key, err)) {
        pthread_mutex_unlock(&p->lock);
        return MF_STATUS_ERR;
    }
    rv = p->C_SignInit(p->session, &mech, key);
    if (rv == CKR_OK)
        rv = p->C_Sign(p->session, (CK_BYTE *)in, (CK_ULONG)inlen, sig, &slen);
    pthread_mutex_unlock(&p->lock);
    if (rv != CKR_OK) {
        char b[96]; snprintf(b, sizeof(b), "pkcs11: C_Sign failed 0x%lx", rv);
        set_err(err, b); return MF_STATUS_ERR;
    }
    *sig_len = (size_t)slen;
    return MF_STATUS_OK;
}

static mf_status p11_verify(mf_module *m, const char *key_uri, const char *alg,
                            const unsigned char *data, size_t data_len,
                            const unsigned char *sig, size_t sig_len,
                            mf_error *err) {
    P11 *p = (P11 *)m;
    CK_MECHANISM mech; CK_RSA_PKCS_PSS_PARAMS pss;
    CK_OBJECT_HANDLE key = 0;
    CK_RV rv;
    unsigned char digest[32];
    const unsigned char *in = data;
    size_t inlen = data_len;
    if (!p) return MF_STATUS_ERR;
    memset(&mech, 0, sizeof(mech));
    pthread_mutex_lock(&p->lock);
    if (ensure_session(p, err) ||
        alg_to_mech(p, alg, 1, &mech, &pss, &in, &inlen, digest, data, data_len, err) ||
        find_object(p, CKO_PUBLIC_KEY, key_uri, &key, err)) {
        pthread_mutex_unlock(&p->lock);
        return MF_STATUS_ERR;
    }
    rv = p->C_VerifyInit(p->session, &mech, key);
    if (rv == CKR_OK)
        rv = p->C_Verify(p->session, (CK_BYTE *)in, (CK_ULONG)inlen,
                         (CK_BYTE *)sig, (CK_ULONG)sig_len);
    pthread_mutex_unlock(&p->lock);
    if (rv != CKR_OK) { set_err(err, "pkcs11: signature verification failed"); return MF_STATUS_ERR; }
    return MF_STATUS_OK;
}

static mf_status p11_random(mf_module *m, unsigned char *out, size_t len,
                            mf_error *err) {
    P11 *p = (P11 *)m;
    CK_RV rv;
    if (!p || !out) return MF_STATUS_ERR;
    pthread_mutex_lock(&p->lock);
    if (ensure_session(p, err)) { pthread_mutex_unlock(&p->lock); return MF_STATUS_ERR; }
    rv = p->C_GenerateRandom(p->session, out, (CK_ULONG)len);
    pthread_mutex_unlock(&p->lock);
    if (rv != CKR_OK) { set_err(err, "pkcs11: C_GenerateRandom failed"); return MF_STATUS_ERR; }
    return MF_STATUS_OK;
}

static mf_status mod_configure(mf_module *m, uint32_t scope_index,
                               const char *text, size_t len, mf_error *err) {
    P11 *p = (P11 *)m;
    ModCfg it;
    char line[1024];
    (void)scope_index;
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[4];
        int n = modcfg_split(line, a, 4);
        if (n < 2) continue;
        if (!strcmp(a[0], "library")) {
            snprintf(p->library, sizeof(p->library), "%s", a[1]);
        } else if (!strcmp(a[0], "pin")) {
            snprintf(p->pin, sizeof(p->pin), "%s", a[1]);
        } else if (!strcmp(a[0], "pin_file")) {
            FILE *f = fopen(a[1], "r");
            if (!f) { set_err(err, "pkcs11: cannot read pin_file"); return MF_STATUS_ERR; }
            if (fgets(p->pin, sizeof(p->pin), f)) {
                size_t l = strlen(p->pin);
                while (l && (p->pin[l-1] == '\n' || p->pin[l-1] == '\r')) p->pin[--l] = 0;
            }
            fclose(f);
        } else if (!strcmp(a[0], "token")) {
            snprintf(p->token, sizeof(p->token), "%s", a[1]);
        } else {
            char b[160]; snprintf(b, sizeof(b), "pkcs11: unknown directive '%s'", a[0]);
            set_err(err, b); return MF_STATUS_ERR;
        }
    }
    return MF_STATUS_OK;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    P11 *p = calloc(1, sizeof(*p));
    mf_crypto_provider_ops ops;
    if (!p) return MF_STATUS_ERR;
    p->host = host;
    pthread_mutex_init(&p->lock, NULL);
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops); ops.version = 1; ops.name = "pkcs11";
    ops.sign = p11_sign; ops.verify = p11_verify; ops.random = p11_random;
    if (host->register_crypto((mf_module *)p, &ops, err) != MF_STATUS_OK) {
        pthread_mutex_destroy(&p->lock); free(p); return MF_STATUS_ERR;
    }
    *out = (mf_module *)p;
    return MF_STATUS_OK;
}
static void mod_shutdown(mf_module *m) {
    P11 *p = (P11 *)m;
    if (!p) return;
    pthread_mutex_lock(&p->lock);
    close_session(p);
    if (p->C_Finalize && p->dl) p->C_Finalize(NULL);
    if (p->dl) dlclose(p->dl);
    pthread_mutex_unlock(&p->lock);
    pthread_mutex_destroy(&p->lock);
    free(p);
}

static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.minnow.pkcs11", .name = "pkcs11", .version = "1.0.0",
    .description = "PKCS#11 external crypto provider (generic sign/verify/random)",
    .license = "Apache-2.0", .flags = 0, .init = mod_init,
    .shutdown = mod_shutdown, .configure = mod_configure
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
