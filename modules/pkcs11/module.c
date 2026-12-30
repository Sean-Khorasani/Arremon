/* Arremon PKCS#11 crypto provider module (generic crypto/HSM interface).
 *
 * Registers a generic "pkcs11" external crypto provider with the Arremon host.
 * It knows nothing about ACME, OIDC or TLS: callers resolve a key URI and ask
 * for keygen/public-key/sign/verify/random operations through the host crypto
 * API.
 *
 * Config:
 *   module pkcs11 {
 *       library /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
 *       token arremon            # default token label selector
 *       pin 1234                # or: pin_file /run/secrets/hsm-pin
 *       # optional default slot selection:
 *       # slot 0              # 0-based index in token-present slot list
 *       # slot_id 12345       # exact PKCS#11 slot id
 *   }
 *
 * Key URIs (semicolon-separated attributes, case-insensitive):
 *   pkcs11:token=web-ca;id=01;label=web-key
 *   pkcs11:token=web-ca;object=web-key
 *   pkcs11:slot=0;id=01            # slot index (0-based)
 *   pkcs11:slot_id=0x1234;id=01    # exact slot id
 *   pkcs11:id=01
 *   object-name                    # legacy bare label
 * Supported keygen algorithms: EC-P256, EC-P384, EC-P521, RSA-2048,
 * RSA-3072, RSA-4096, ML-DSA-44, ML-DSA-65, ML-DSA-87.
 * Sign/verify: RS256/RS384/RS512/PS256, ES256, ECDSA-RAW, RSA-RAW and
 * ML-DSA-44/65/87 (FIPS 204 raw-message signatures on PQC SoftHSM builds).
 */
#define _GNU_SOURCE
#include <arremon/module.h>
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
typedef CK_BYTE CK_BBOOL;

typedef struct { CK_ATTRIBUTE_TYPE type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_MECHANISM_TYPE mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct { CK_BYTE major, minor; } CK_VERSION;
typedef struct {
    CK_BYTE label[32];
    CK_BYTE manufacturerID[32];
    CK_BYTE model[16];
    CK_BYTE serialNumber[16];
    CK_FLAGS flags;
    CK_ULONG ulMaxSessionCount, ulSessionCount, ulMaxRwSessionCount, ulRwSessionCount;
    CK_ULONG ulMaxPinLen, ulMinPinLen;
    CK_ULONG ulTotalPublicMemory, ulFreePublicMemory;
    CK_ULONG ulTotalPrivateMemory, ulFreePrivateMemory;
    CK_VERSION hardwareVersion, firmwareVersion;
    CK_BYTE utcTime[16];
} CK_TOKEN_INFO;

#define CKF_TOKEN_PRESENT 0x1UL
#define CKF_TOKEN_INITIALIZED 0x400UL
#define CKF_SERIAL_SESSION 0x4UL
#define CKF_RW_SESSION 0x2UL
#define CKU_USER 1UL
#define CK_TRUE 1
#define CK_FALSE 0
#define CKR_OK 0UL
#define CKR_USER_ALREADY_LOGGED_IN 0x100UL
#define CKR_CRYPTOKI_ALREADY_INITIALIZED 0x191UL

#define CKA_CLASS 0x0UL
#define CKA_TOKEN 0x1UL
#define CKA_PRIVATE 0x2UL
#define CKA_LABEL 0x3UL
#define CKA_VALUE 0x11UL
#define CKA_KEY_TYPE 0x100UL
#define CKA_ID 0x102UL
#define CKA_SIGN 0x108UL
#define CKA_VERIFY 0x10aUL
#define CKA_MODULUS 0x120UL
#define CKA_MODULUS_BITS 0x121UL
#define CKA_PUBLIC_EXPONENT 0x122UL
#define CKA_EC_PARAMS 0x180UL
#define CKA_EC_POINT 0x181UL
#define CKA_PARAMETER_SET 0x61DUL

#define CKO_PUBLIC_KEY 2UL
#define CKO_PRIVATE_KEY 3UL
#define CKK_RSA 0UL
#define CKK_EC 3UL
#define CKK_ML_DSA 0x4aUL
#define CKM_RSA_PKCS_KEY_PAIR_GEN 0UL
#define CKM_RSA_PKCS 0x1UL
#define CKM_RSA_X_509 0x3UL
#define CKM_SHA256_RSA_PKCS 0x40UL
#define CKM_SHA384_RSA_PKCS 0x41UL
#define CKM_SHA512_RSA_PKCS 0x42UL
#define CKM_SHA256_RSA_PKCS_PSS 0x43UL
#define CKM_ML_DSA_KEY_PAIR_GEN 0x1cUL
#define CKM_ML_DSA 0x1dUL
#define CKM_SHA256 0x250UL
#define CKM_EC_KEY_PAIR_GEN 0x1040UL
#define CKM_ECDSA 0x1041UL
#define CKG_MGF1_SHA256 0x2UL
#define CKP_ML_DSA_44 1UL
#define CKP_ML_DSA_65 2UL
#define CKP_ML_DSA_87 3UL

typedef struct { CK_MECHANISM_TYPE hashAlg; CK_MECHANISM_TYPE mgf; CK_ULONG sLen; } CK_RSA_PKCS_PSS_PARAMS;

typedef CK_RV (*fn_Initialize)(void *);
typedef CK_RV (*fn_Finalize)(void *);
typedef CK_RV (*fn_GetSlotList)(CK_BYTE, CK_SLOT_ID *, CK_ULONG *);
typedef CK_RV (*fn_GetTokenInfo)(CK_SLOT_ID, CK_TOKEN_INFO *);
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
typedef CK_RV (*fn_GenerateKeyPair)(CK_SESSION_HANDLE, CK_MECHANISM *, CK_ATTRIBUTE *, CK_ULONG,
                                    CK_ATTRIBUTE *, CK_ULONG, CK_OBJECT_HANDLE *, CK_OBJECT_HANDLE *);
typedef CK_RV (*fn_DestroyObject)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE);

#define P11_MAX_SESSIONS 16

typedef struct {
    CK_SLOT_ID slot;
    CK_SESSION_HANDLE session;
} P11SlotSession;

typedef struct {
    const mf_host_api *host;
    pthread_mutex_t lock;
    void *dl;
    fn_Initialize C_Initialize; fn_Finalize C_Finalize;
    fn_GetSlotList C_GetSlotList; fn_GetTokenInfo C_GetTokenInfo;
    fn_OpenSession C_OpenSession; fn_CloseSession C_CloseSession;
    fn_Login C_Login; fn_Logout C_Logout;
    fn_FindObjectsInit C_FindObjectsInit; fn_FindObjects C_FindObjects;
    fn_FindObjectsFinal C_FindObjectsFinal; fn_GetAttributeValue C_GetAttributeValue;
    fn_SignInit C_SignInit; fn_Sign C_Sign;
    fn_VerifyInit C_VerifyInit; fn_Verify C_Verify;
    fn_GenerateRandom C_GenerateRandom;
    fn_GenerateKeyPair C_GenerateKeyPair;
    fn_DestroyObject C_DestroyObject;
    int initialized;   /* library loaded + C_Initialize */
    char library[512];
    char pin[256];
    char token[128];
    int default_slot_index; /* -1 = unset */
    int have_default_slot_id;
    CK_SLOT_ID default_slot_id;
    P11SlotSession sessions[P11_MAX_SESSIONS];
    unsigned nsessions;
} P11;

typedef struct {
    char label[128];
    unsigned char id[64];
    size_t idlen;
    char token[128];
    int have_slot_index;
    unsigned long slot_index;
    int have_slot_id;
    CK_SLOT_ID slot_id;
} P11Uri;

static void set_err(mf_error *err, const char *msg) {
    if (err) { err->code = -1; snprintf(err->message, sizeof(err->message), "%s", msg); }
}

static void set_err_code(mf_error *err, const char *prefix, CK_RV rv) {
    if (err) {
        err->code = -1;
        snprintf(err->message, sizeof(err->message), "%s 0x%lx", prefix, rv);
    }
}

static int load_library(P11 *p, mf_error *err) {
    if (p->dl) return 0;
    if (!p->library[0]) { set_err(err, "pkcs11: no library configured"); return -1; }
    p->dl = dlopen(p->library, RTLD_NOW | RTLD_LOCAL);
    if (!p->dl) { set_err(err, dlerror()); return -1; }
#define LOAD(name) do { *(void **)(&p->name) = dlsym(p->dl, #name); \
    if (!p->name) { set_err(err, "pkcs11: missing symbol " #name); dlclose(p->dl); p->dl = NULL; return -1; } } while (0)
    LOAD(C_Initialize); LOAD(C_Finalize); LOAD(C_GetSlotList);
    LOAD(C_GetTokenInfo);
    LOAD(C_OpenSession); LOAD(C_CloseSession); LOAD(C_Login); LOAD(C_Logout);
    LOAD(C_FindObjectsInit); LOAD(C_FindObjects); LOAD(C_FindObjectsFinal);
    LOAD(C_GetAttributeValue); LOAD(C_SignInit); LOAD(C_Sign);
    LOAD(C_VerifyInit); LOAD(C_Verify); LOAD(C_GenerateRandom);
    LOAD(C_GenerateKeyPair);
    LOAD(C_DestroyObject);
#undef LOAD
    return 0;
}

static int ensure_initialized(P11 *p, mf_error *err) {
    if (p->initialized) return 0;
    if (load_library(p, err)) return -1;
    {
        CK_RV rv = p->C_Initialize(NULL);
        if (rv != CKR_OK && rv != CKR_CRYPTOKI_ALREADY_INITIALIZED) {
            set_err_code(err, "pkcs11: C_Initialize failed", rv);
            return -1;
        }
    }
    p->initialized = 1;
    return 0;
}

static void trim_token_label(const CK_BYTE label[32], char *out, size_t cap) {
    size_t n = 32;
    while (n && label[n - 1] == ' ') n--;
    if (n >= cap) n = cap - 1;
    memcpy(out, label, n);
    out[n] = 0;
}

static int parse_key_uri(const char *uri, P11Uri *u) {
    const char *p = uri;
    memset(u, 0, sizeof(*u));
    if (!uri) return -1;
    if (!strncasecmp(p, "pkcs11:", 7)) p += 7;
    if (!strchr(p, '=')) {
        if (strlen(p) >= sizeof(u->label)) return -1;
        snprintf(u->label, sizeof(u->label), "%s", p);
        return u->label[0] ? 0 : -1;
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
                if (vl >= sizeof(u->label)) return -1;
                memcpy(u->label, v, vl); u->label[vl] = 0;
            } else if (kl == 5 && !strncasecmp(p, "label", 5)) {
                if (vl >= sizeof(u->label)) return -1;
                memcpy(u->label, v, vl); u->label[vl] = 0;
            } else if (kl == 5 && !strncasecmp(p, "token", 5)) {
                if (vl >= sizeof(u->token)) return -1;
                memcpy(u->token, v, vl); u->token[vl] = 0;
            } else if (kl == 4 && !strncasecmp(p, "slot", 4)) {
                char tmp[32];
                char *ep = NULL;
                if (vl == 0 || vl >= sizeof(tmp)) return -1;
                memcpy(tmp, v, vl); tmp[vl] = 0;
                u->slot_index = strtoul(tmp, &ep, 0);
                if (!ep || *ep) return -1;
                u->have_slot_index = 1;
            } else if (kl == 7 && !strncasecmp(p, "slot_id", 7)) {
                char tmp[32];
                char *ep = NULL;
                if (vl == 0 || vl >= sizeof(tmp)) return -1;
                memcpy(tmp, v, vl); tmp[vl] = 0;
                u->slot_id = (CK_SLOT_ID)strtoul(tmp, &ep, 0);
                if (!ep || *ep) return -1;
                u->have_slot_id = 1;
            } else if (kl == 8 && !strncasecmp(p, "slot_idx", 8)) {
                char tmp[32];
                char *ep = NULL;
                if (vl == 0 || vl >= sizeof(tmp)) return -1;
                memcpy(tmp, v, vl); tmp[vl] = 0;
                u->slot_index = strtoul(tmp, &ep, 0);
                if (!ep || *ep) return -1;
                u->have_slot_index = 1;
            } else if (kl == 2 && !strncasecmp(p, "id", 2)) {
                size_t n = 0;
                const char *q = v;
                if (vl == 0 || (vl & 1) || vl / 2 > sizeof(u->id)) return -1;
                for (; q + 1 < v + vl; q += 2) {
                    char h[3] = { q[0], q[1], 0 };
                    char *ep = NULL; long bv = strtol(h, &ep, 16);
                    if (ep != h + 2) return -1;
                    u->id[n++] = (unsigned char)bv;
                }
                u->idlen = n;
            }
        }
        if (!semi) break;
        p = semi + 1;
    }
    return (u->label[0] || u->idlen) ? 0 : -1;
}

static int resolve_slot(P11 *p, const P11Uri *u, CK_SLOT_ID *out, mf_error *err) {
    CK_SLOT_ID raw[64], slots[64];
    CK_ULONG nraw = 64, nslots = 0, i;
    const char *want_token = u->token[0] ? u->token : p->token;
    if (ensure_initialized(p, err)) return -1;
    if (p->C_GetSlotList(CKF_TOKEN_PRESENT, raw, &nraw) != CKR_OK || nraw == 0) {
        set_err(err, "pkcs11: no token slots");
        return -1;
    }
    if (nraw > 64) nraw = 64;
    /* Slot indexes count initialized tokens only (ignore SoftHSM free slots). */
    for (i = 0; i < nraw; i++) {
        CK_TOKEN_INFO ti;
        memset(&ti, 0, sizeof(ti));
        if (p->C_GetTokenInfo(raw[i], &ti) != CKR_OK) continue;
        if (!(ti.flags & CKF_TOKEN_INITIALIZED)) continue;
        slots[nslots++] = raw[i];
    }
    if (nslots == 0) {
        set_err(err, "pkcs11: no initialized token slots");
        return -1;
    }
    if (want_token[0]) {
        for (i = 0; i < nslots; i++) {
            CK_TOKEN_INFO ti;
            char label[64];
            memset(&ti, 0, sizeof(ti));
            if (p->C_GetTokenInfo(slots[i], &ti) != CKR_OK) continue;
            trim_token_label(ti.label, label, sizeof(label));
            if (!strcmp(label, want_token)) { *out = slots[i]; return 0; }
        }
        if (err) {
            err->code = -1;
            snprintf(err->message, sizeof(err->message),
                     "pkcs11: no token labelled '%s'", want_token);
        }
        return -1;
    }
    if (u->have_slot_index) {
        if (u->slot_index >= nslots) {
            if (err) {
                err->code = -1;
                snprintf(err->message, sizeof(err->message),
                         "pkcs11: slot index %lu out of range (%lu initialized token slots)",
                         u->slot_index, (unsigned long)nslots);
            }
            return -1;
        }
        *out = slots[u->slot_index];
        return 0;
    }
    if (u->have_slot_id) {
        for (i = 0; i < nslots; i++)
            if (slots[i] == u->slot_id) { *out = slots[i]; return 0; }
        set_err(err, "pkcs11: configured slot_id not present");
        return -1;
    }
    if (p->have_default_slot_id) {
        for (i = 0; i < nslots; i++)
            if (slots[i] == p->default_slot_id) { *out = slots[i]; return 0; }
        set_err(err, "pkcs11: default slot_id not present");
        return -1;
    }
    if (p->default_slot_index >= 0) {
        if ((unsigned)p->default_slot_index >= nslots) {
            set_err(err, "pkcs11: default slot index out of range");
            return -1;
        }
        *out = slots[(unsigned)p->default_slot_index];
        return 0;
    }
    *out = slots[0];
    return 0;
}

static int get_session(P11 *p, CK_SLOT_ID slot, CK_SESSION_HANDLE *out, mf_error *err) {
    unsigned i;
    for (i = 0; i < p->nsessions; i++) {
        if (p->sessions[i].slot == slot) {
            *out = p->sessions[i].session;
            return 0;
        }
    }
    {
        CK_SESSION_HANDLE s = 0;
        CK_RV rv = p->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                                    NULL, NULL, &s);
        if (rv != CKR_OK) { set_err_code(err, "pkcs11: C_OpenSession failed", rv); return -1; }
        rv = p->C_Login(s, CKU_USER, (CK_BYTE *)(p->pin[0] ? p->pin : ""),
                        (CK_ULONG)strlen(p->pin));
        if (rv != CKR_OK && rv != CKR_USER_ALREADY_LOGGED_IN) {
            p->C_CloseSession(s);
            set_err_code(err, "pkcs11: C_Login failed (check token PIN)", rv);
            return -1;
        }
        if (p->nsessions >= P11_MAX_SESSIONS) {
            p->C_CloseSession(s);
            set_err(err, "pkcs11: too many token sessions");
            return -1;
        }
        p->sessions[p->nsessions].slot = slot;
        p->sessions[p->nsessions].session = s;
        p->nsessions++;
        *out = s;
        return 0;
    }
}

static int find_object(P11 *p, CK_SESSION_HANDLE s, CK_OBJECT_CLASS cls,
                       const P11Uri *u, CK_OBJECT_HANDLE *out, mf_error *err) {
    CK_ATTRIBUTE tmpl[3];
    CK_ULONG nt = 0;
    CK_OBJECT_HANDLE objs[4];
    CK_ULONG n = 0;
    CK_RV rv;
    tmpl[nt].type = CKA_CLASS; tmpl[nt].pValue = &cls; tmpl[nt].ulValueLen = sizeof(cls); nt++;
    if (u->label[0]) {
        tmpl[nt].type = CKA_LABEL; tmpl[nt].pValue = (void *)u->label;
        tmpl[nt].ulValueLen = (CK_ULONG)strlen(u->label); nt++;
    }
    if (u->idlen) {
        tmpl[nt].type = CKA_ID; tmpl[nt].pValue = (void *)u->id;
        tmpl[nt].ulValueLen = (CK_ULONG)u->idlen; nt++;
    }
    rv = p->C_FindObjectsInit(s, tmpl, nt);
    if (rv != CKR_OK) { set_err_code(err, "pkcs11: C_FindObjectsInit failed", rv); return -1; }
    rv = p->C_FindObjects(s, objs, 4, &n);
    p->C_FindObjectsFinal(s);
    if (rv != CKR_OK || n == 0) {
        set_err(err, "pkcs11: object not found");
        return -1;
    }
    *out = objs[0];
    return 0;
}

static int get_attr(P11 *p, CK_SESSION_HANDLE s, CK_OBJECT_HANDLE obj,
                    CK_ATTRIBUTE_TYPE type, void *buf, size_t cap,
                    size_t *out_len, mf_error *err) {
    CK_ATTRIBUTE a;
    CK_RV rv;
    a.type = type;
    a.pValue = buf;
    a.ulValueLen = (CK_ULONG)cap;
    rv = p->C_GetAttributeValue(s, obj, &a, 1);
    if (rv != CKR_OK) {
        set_err_code(err, "pkcs11: C_GetAttributeValue failed", rv);
        return -1;
    }
    if (out_len) *out_len = (size_t)a.ulValueLen;
    return 0;
}

static int get_attr_ulong(P11 *p, CK_SESSION_HANDLE s, CK_OBJECT_HANDLE obj,
                          CK_ATTRIBUTE_TYPE type, CK_ULONG *out, mf_error *err) {
    size_t len = 0;
    if (get_attr(p, s, obj, type, out, sizeof(*out), &len, err)) return -1;
    if (len != sizeof(*out)) { set_err(err, "pkcs11: unexpected attribute length"); return -1; }
    return 0;
}

static int alg_to_mech(P11 *p, const char *alg, CK_MECHANISM *mech,
                       CK_RSA_PKCS_PSS_PARAMS *pss,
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
    } else if (!strcasecmp(alg, "ML-DSA-44") || !strcasecmp(alg, "ML-DSA-65") ||
               !strcasecmp(alg, "ML-DSA-87") || !strcasecmp(alg, "ML-DSA")) {
        mech->mechanism = CKM_ML_DSA;
    } else {
        set_err(err, "pkcs11: unsupported algorithm (use RS256/RS384/RS512/PS256/ES256/"
                     "ECDSA-RAW/RSA-RAW/ML-DSA-44/65/87)");
        return -1;
    }
    return 0;
}

static mf_status p11_sign(mf_module *m, const char *key_uri, const char *alg,
                          const unsigned char *data, size_t data_len,
                          unsigned char *sig, size_t *sig_len, size_t sig_cap,
                          mf_error *err) {
    P11 *p = (P11 *)m;
    P11Uri u;
    CK_MECHANISM mech; CK_RSA_PKCS_PSS_PARAMS pss;
    CK_OBJECT_HANDLE key = 0;
    CK_SLOT_ID slot;
    CK_SESSION_HANDLE s;
    CK_ULONG slen = (CK_ULONG)sig_cap;
    CK_RV rv;
    unsigned char digest[32];
    const unsigned char *in = data;
    size_t inlen = data_len;
    if (!p || !sig_len) return MF_STATUS_ERR;
    if (parse_key_uri(key_uri, &u)) { set_err(err, "pkcs11: invalid key URI"); return MF_STATUS_ERR; }
    memset(&mech, 0, sizeof(mech));
    pthread_mutex_lock(&p->lock);
    if (resolve_slot(p, &u, &slot, err) ||
        get_session(p, slot, &s, err) ||
        alg_to_mech(p, alg, &mech, &pss, &in, &inlen, digest, data, data_len, err) ||
        find_object(p, s, CKO_PRIVATE_KEY, &u, &key, err)) {
        pthread_mutex_unlock(&p->lock);
        return MF_STATUS_ERR;
    }
    rv = p->C_SignInit(s, &mech, key);
    if (rv == CKR_OK)
        rv = p->C_Sign(s, (CK_BYTE *)in, (CK_ULONG)inlen, sig, &slen);
    pthread_mutex_unlock(&p->lock);
    if (rv != CKR_OK) {
        set_err_code(err, "pkcs11: C_Sign failed", rv);
        return MF_STATUS_ERR;
    }
    *sig_len = (size_t)slen;
    return MF_STATUS_OK;
}

static mf_status p11_verify(mf_module *m, const char *key_uri, const char *alg,
                            const unsigned char *data, size_t data_len,
                            const unsigned char *sig, size_t sig_len,
                            mf_error *err) {
    P11 *p = (P11 *)m;
    P11Uri u;
    CK_MECHANISM mech; CK_RSA_PKCS_PSS_PARAMS pss;
    CK_OBJECT_HANDLE key = 0;
    CK_SLOT_ID slot;
    CK_SESSION_HANDLE s;
    CK_RV rv;
    unsigned char digest[32];
    const unsigned char *in = data;
    size_t inlen = data_len;
    if (!p) return MF_STATUS_ERR;
    if (parse_key_uri(key_uri, &u)) { set_err(err, "pkcs11: invalid key URI"); return MF_STATUS_ERR; }
    memset(&mech, 0, sizeof(mech));
    pthread_mutex_lock(&p->lock);
    if (resolve_slot(p, &u, &slot, err) ||
        get_session(p, slot, &s, err) ||
        alg_to_mech(p, alg, &mech, &pss, &in, &inlen, digest, data, data_len, err) ||
        find_object(p, s, CKO_PUBLIC_KEY, &u, &key, err)) {
        pthread_mutex_unlock(&p->lock);
        return MF_STATUS_ERR;
    }
    rv = p->C_VerifyInit(s, &mech, key);
    if (rv == CKR_OK)
        rv = p->C_Verify(s, (CK_BYTE *)in, (CK_ULONG)inlen,
                         (CK_BYTE *)sig, (CK_ULONG)sig_len);
    pthread_mutex_unlock(&p->lock);
    if (rv != CKR_OK) { set_err(err, "pkcs11: signature verification failed"); return MF_STATUS_ERR; }
    return MF_STATUS_OK;
}

static mf_status p11_random(mf_module *m, unsigned char *out, size_t len,
                            mf_error *err) {
    P11 *p = (P11 *)m;
    P11Uri u;
    CK_SLOT_ID slot;
    CK_SESSION_HANDLE s;
    CK_RV rv;
    if (!p || !out) return MF_STATUS_ERR;
    memset(&u, 0, sizeof(u));
    pthread_mutex_lock(&p->lock);
    if (resolve_slot(p, &u, &slot, err) || get_session(p, slot, &s, err)) {
        pthread_mutex_unlock(&p->lock);
        return MF_STATUS_ERR;
    }
    rv = p->C_GenerateRandom(s, out, (CK_ULONG)len);
    pthread_mutex_unlock(&p->lock);
    if (rv != CKR_OK) { set_err_code(err, "pkcs11: C_GenerateRandom failed", rv); return MF_STATUS_ERR; }
    return MF_STATUS_OK;
}

/* ---------- minimal DER writer (SubjectPublicKeyInfo) ---------- */

static int der_len_enc(size_t len, unsigned char out[5]) {
    if (len < 0x80) { out[0] = (unsigned char)len; return 1; }
    if (len <= 0xff) { out[0] = 0x81; out[1] = (unsigned char)len; return 2; }
    if (len <= 0xffff) { out[0] = 0x82; out[1] = (unsigned char)(len >> 8); out[2] = (unsigned char)len; return 3; }
    if (len <= 0xffffff) { out[0] = 0x83; out[1] = (unsigned char)(len >> 16);
        out[2] = (unsigned char)(len >> 8); out[3] = (unsigned char)len; return 4; }
    out[0] = 0x84; out[1] = (unsigned char)(len >> 24); out[2] = (unsigned char)(len >> 16);
    out[3] = (unsigned char)(len >> 8); out[4] = (unsigned char)len;
    return 5;
}

static unsigned char *der_wrap(unsigned char tag, const unsigned char *a, size_t alen,
                               const unsigned char *b, size_t blen, size_t *outlen) {
    unsigned char lb[5];
    int ln = der_len_enc(alen + blen, lb);
    unsigned char *out = malloc((size_t)ln + 1 + alen + blen);
    if (!out) return NULL;
    out[0] = tag;
    memcpy(out + 1, lb, (size_t)ln);
    if (alen) memcpy(out + 1 + ln, a, alen);
    if (blen) memcpy(out + 1 + ln + alen, b, blen);
    *outlen = 1 + (size_t)ln + alen + blen;
    return out;
}

static unsigned char *der_integer(const unsigned char *v, size_t len, size_t *outlen) {
    unsigned char *tmp;
    size_t off = 0;
    if (len && (v[0] & 0x80)) {
        tmp = malloc(len + 1);
        if (!tmp) return NULL;
        tmp[0] = 0;
        memcpy(tmp + 1, v, len);
        len++;
        off = 1;
    } else {
        tmp = malloc(len ? len : 1);
        if (!tmp) return NULL;
        if (len) memcpy(tmp, v, len);
    }
    (void)off;
    {
        unsigned char *out = der_wrap(0x02, tmp, len, NULL, 0, outlen);
        free(tmp);
        return out;
    }
}

static int build_spki_ec(const unsigned char *params, size_t params_len,
                         const unsigned char *point_raw, size_t point_len,
                         unsigned char *out, size_t cap, size_t *out_len, mf_error *err) {
    static const unsigned char oid_ec[] = { 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
    const unsigned char *point = point_raw;
    size_t plen = point_len;
    unsigned char *alg = NULL, *bit = NULL, *spki = NULL;
    size_t bit_cont_len, alg_len = 0, bit_len = 0, spki_len = 0, tmp_len;
    unsigned char *bit_cont = NULL;
    size_t alg_len2;
    if (plen >= 2 && point[0] == 0x04 && (size_t)point[1] + 2 == plen &&
        (plen - 2 == 65 || plen - 2 == 97 || plen - 2 == 133)) {
        point += 2;
        plen -= 2;
    }
    alg = der_wrap(0x30, oid_ec, sizeof(oid_ec), params, params_len, &alg_len);
    bit_cont_len = 1 + plen;
    bit_cont = malloc(bit_cont_len);
    if (!alg || !bit_cont) { free(alg); free(bit_cont); set_err(err, "pkcs11: out of memory"); return -1; }
    bit_cont[0] = 0;
    memcpy(bit_cont + 1, point, plen);
    bit = der_wrap(0x03, bit_cont, bit_cont_len, NULL, 0, &bit_len);
    free(bit_cont);
    if (!bit) { free(alg); set_err(err, "pkcs11: out of memory"); return -1; }
    alg_len2 = alg_len;
    spki = der_wrap(0x30, alg, alg_len2, bit, bit_len, &spki_len);
    free(alg); free(bit);
    if (!spki) { set_err(err, "pkcs11: out of memory"); return -1; }
    *out_len = spki_len;
    if (spki_len > cap) {
        free(spki);
        set_err(err, "pkcs11: public key buffer too small");
        return -1;
    }
    memcpy(out, spki, spki_len);
    free(spki);
    (void)tmp_len;
    return 0;
}

static int build_spki_rsa(const unsigned char *mod, size_t mod_len,
                          const unsigned char *exp, size_t exp_len,
                          unsigned char *out, size_t cap, size_t *out_len, mf_error *err) {
    static const unsigned char oid_rsa[] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };
    static const unsigned char null_der[] = { 0x05, 0x00 };
    unsigned char *ni = NULL, *ei = NULL, *rsapub = NULL, *alg = NULL, *bit = NULL, *spki = NULL;
    unsigned char *bit_cont = NULL;
    size_t ni_len = 0, ei_len = 0, rsapub_len = 0, alg_len = 0, bit_len = 0, spki_len = 0;
    ni = der_integer(mod, mod_len, &ni_len);
    ei = der_integer(exp, exp_len, &ei_len);
    if (!ni || !ei) goto oom;
    {
        unsigned char *inner = malloc(ni_len + ei_len);
        if (!inner) goto oom;
        memcpy(inner, ni, ni_len);
        memcpy(inner + ni_len, ei, ei_len);
        rsapub = der_wrap(0x30, inner, ni_len + ei_len, NULL, 0, &rsapub_len);
        free(inner);
        if (!rsapub) goto oom;
    }
    alg = der_wrap(0x30, oid_rsa, sizeof(oid_rsa), null_der, sizeof(null_der), &alg_len);
    if (!alg) goto oom;
    bit_cont = malloc(1 + rsapub_len);
    if (!bit_cont) goto oom;
    bit_cont[0] = 0;
    memcpy(bit_cont + 1, rsapub, rsapub_len);
    bit = der_wrap(0x03, bit_cont, 1 + rsapub_len, NULL, 0, &bit_len);
    if (!bit) goto oom;
    spki = der_wrap(0x30, alg, alg_len, bit, bit_len, &spki_len);
    if (!spki) goto oom;
    *out_len = spki_len;
    if (spki_len > cap) { set_err(err, "pkcs11: public key buffer too small"); goto fail; }
    memcpy(out, spki, spki_len);
    free(ni); free(ei); free(rsapub); free(alg); free(bit_cont); free(bit); free(spki);
    return 0;
oom:
    set_err(err, "pkcs11: out of memory");
fail:
    free(ni); free(ei); free(rsapub); free(alg); free(bit_cont); free(bit); free(spki);
    return -1;
}

static int build_spki_mldsa(CK_ULONG param_set, size_t key_len,
                            const unsigned char *pub, size_t pub_len,
                            unsigned char *out, size_t cap, size_t *out_len, mf_error *err) {
    unsigned char oid[11] = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x00 };
    unsigned char *alg = NULL, *bit = NULL, *spki = NULL, *bit_cont = NULL;
    size_t alg_len = 0, bit_len = 0, spki_len = 0;
    unsigned char last;
    if (param_set == CKP_ML_DSA_44 || (!param_set && key_len == 1312)) last = 0x11;
    else if (param_set == CKP_ML_DSA_65 || (!param_set && key_len == 1952)) last = 0x12;
    else if (param_set == CKP_ML_DSA_87 || (!param_set && key_len == 2592)) last = 0x13;
    else { set_err(err, "pkcs11: unsupported ML-DSA parameter set"); return -1; }
    oid[10] = last;
    alg = der_wrap(0x30, oid, sizeof(oid), NULL, 0, &alg_len);
    if (!alg) { set_err(err, "pkcs11: out of memory"); return -1; }
    bit_cont = malloc(1 + pub_len);
    if (!bit_cont) { free(alg); set_err(err, "pkcs11: out of memory"); return -1; }
    bit_cont[0] = 0;
    memcpy(bit_cont + 1, pub, pub_len);
    bit = der_wrap(0x03, bit_cont, 1 + pub_len, NULL, 0, &bit_len);
    if (!bit) { free(alg); free(bit_cont); set_err(err, "pkcs11: out of memory"); return -1; }
    spki = der_wrap(0x30, alg, alg_len, bit, bit_len, &spki_len);
    if (!spki) { free(alg); free(bit_cont); free(bit); set_err(err, "pkcs11: out of memory"); return -1; }
    *out_len = spki_len;
    if (spki_len > cap) {
        free(alg); free(bit_cont); free(bit); free(spki);
        set_err(err, "pkcs11: public key buffer too small");
        return -1;
    }
    memcpy(out, spki, spki_len);
    free(alg); free(bit_cont); free(bit); free(spki);
    return 0;
}

static mf_status p11_public_key(mf_module *m, const char *key_uri,
                                unsigned char *der, size_t *der_len,
                                size_t der_cap, mf_error *err) {
    P11 *p = (P11 *)m;
    P11Uri u;
    CK_SLOT_ID slot;
    CK_SESSION_HANDLE s;
    CK_OBJECT_HANDLE obj = 0;
    CK_ULONG key_type = 0;
    int rc = -1;
    if (!p || !der || !der_len) return MF_STATUS_ERR;
    if (parse_key_uri(key_uri, &u)) { set_err(err, "pkcs11: invalid key URI"); return MF_STATUS_ERR; }
    pthread_mutex_lock(&p->lock);
    if (resolve_slot(p, &u, &slot, err) || get_session(p, slot, &s, err) ||
        find_object(p, s, CKO_PUBLIC_KEY, &u, &obj, err) ||
        get_attr_ulong(p, s, obj, CKA_KEY_TYPE, &key_type, err)) {
        pthread_mutex_unlock(&p->lock);
        return MF_STATUS_ERR;
    }
    if (key_type == CKK_EC) {
        unsigned char params[64], point[512];
        size_t params_len = 0, point_len = 0;
        if (get_attr(p, s, obj, CKA_EC_PARAMS, params, sizeof(params), &params_len, err) ||
            get_attr(p, s, obj, CKA_EC_POINT, point, sizeof(point), &point_len, err)) {
            pthread_mutex_unlock(&p->lock);
            return MF_STATUS_ERR;
        }
        rc = build_spki_ec(params, params_len, point, point_len, der, der_cap, der_len, err);
    } else if (key_type == CKK_RSA) {
        unsigned char mod[1024], exp[64];
        size_t mod_len = 0, exp_len = 0;
        if (get_attr(p, s, obj, CKA_MODULUS, mod, sizeof(mod), &mod_len, err) ||
            get_attr(p, s, obj, CKA_PUBLIC_EXPONENT, exp, sizeof(exp), &exp_len, err)) {
            pthread_mutex_unlock(&p->lock);
            return MF_STATUS_ERR;
        }
        rc = build_spki_rsa(mod, mod_len, exp, exp_len, der, der_cap, der_len, err);
    } else if (key_type == CKK_ML_DSA) {
        unsigned char pub[8192];
        size_t pub_len = 0;
        CK_ULONG pset = 0;
        if (get_attr(p, s, obj, CKA_VALUE, pub, sizeof(pub), &pub_len, err)) {
            pthread_mutex_unlock(&p->lock);
            return MF_STATUS_ERR;
        }
        (void)get_attr_ulong(p, s, obj, CKA_PARAMETER_SET, &pset, NULL);
        rc = build_spki_mldsa(pset, pub_len, pub, pub_len, der, der_cap, der_len, err);
    } else {
        set_err(err, "pkcs11: unsupported public key type");
    }
    pthread_mutex_unlock(&p->lock);
    return rc ? MF_STATUS_ERR : MF_STATUS_OK;
}

static mf_status p11_generate_key(mf_module *m, const char *key_uri,
                                  const char *alg, mf_error *err) {
    P11 *p = (P11 *)m;
    P11Uri u;
    CK_SLOT_ID slot;
    CK_SESSION_HANDLE s;
    CK_MECHANISM mech;
    CK_OBJECT_HANDLE pub = 0, priv = 0;
    CK_RV rv;
    CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
    CK_BYTE label[128];
    CK_ATTRIBUTE pubt[10], privt[8];
    CK_ULONG npub = 0, npriv = 0;
    unsigned char ec_p256[] = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
    unsigned char ec_p384[] = { 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22 };
    unsigned char ec_p521[] = { 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23 };
    unsigned char rsa_exp[] = { 0x01, 0x00, 0x01 };
    CK_ULONG bits = 0, pset = 0;
    const unsigned char *ec_params = NULL;
    size_t ec_params_len = 0;
    if (!p) return MF_STATUS_ERR;
    if (parse_key_uri(key_uri, &u) || (!u.idlen && !u.label[0])) {
        set_err(err, "pkcs11: keygen URI needs token/slot plus id and/or label");
        return MF_STATUS_ERR;
    }
    memset(&mech, 0, sizeof(mech));
    if (!strcasecmp(alg, "EC-P256") || !strcasecmp(alg, "ECDSA-P256") || !strcasecmp(alg, "P-256")) {
        mech.mechanism = CKM_EC_KEY_PAIR_GEN;
        ec_params = ec_p256; ec_params_len = sizeof(ec_p256);
    } else if (!strcasecmp(alg, "EC-P384") || !strcasecmp(alg, "ECDSA-P384") || !strcasecmp(alg, "P-384")) {
        mech.mechanism = CKM_EC_KEY_PAIR_GEN;
        ec_params = ec_p384; ec_params_len = sizeof(ec_p384);
    } else if (!strcasecmp(alg, "EC-P521") || !strcasecmp(alg, "ECDSA-P521") || !strcasecmp(alg, "P-521")) {
        mech.mechanism = CKM_EC_KEY_PAIR_GEN;
        ec_params = ec_p521; ec_params_len = sizeof(ec_p521);
    } else if (!strcasecmp(alg, "RSA-2048")) {
        mech.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN; bits = 2048;
    } else if (!strcasecmp(alg, "RSA-3072")) {
        mech.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN; bits = 3072;
    } else if (!strcasecmp(alg, "RSA-4096")) {
        mech.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN; bits = 4096;
    } else if (!strcasecmp(alg, "ML-DSA-44")) {
        mech.mechanism = CKM_ML_DSA_KEY_PAIR_GEN; pset = CKP_ML_DSA_44;
    } else if (!strcasecmp(alg, "ML-DSA-65")) {
        mech.mechanism = CKM_ML_DSA_KEY_PAIR_GEN; pset = CKP_ML_DSA_65;
    } else if (!strcasecmp(alg, "ML-DSA-87")) {
        mech.mechanism = CKM_ML_DSA_KEY_PAIR_GEN; pset = CKP_ML_DSA_87;
    } else {
        set_err(err, "pkcs11: unsupported keygen algorithm (use EC-P256/EC-P384/EC-P521/"
                     "RSA-2048/RSA-3072/RSA-4096/ML-DSA-44/ML-DSA-65/ML-DSA-87)");
        return MF_STATUS_ERR;
    }
    snprintf((char *)label, sizeof(label), "%s", u.label[0] ? u.label : key_uri);
    pthread_mutex_lock(&p->lock);
    if (resolve_slot(p, &u, &slot, err) || get_session(p, slot, &s, err)) {
        pthread_mutex_unlock(&p->lock);
        return MF_STATUS_ERR;
    }
    {
        CK_OBJECT_HANDLE existing = 0;
        if (find_object(p, s, CKO_PRIVATE_KEY, &u, &existing, NULL) == 0) {
            set_err(err, "pkcs11: key already exists for URI");
            pthread_mutex_unlock(&p->lock);
            return MF_STATUS_ERR;
        }
    }
    pubt[npub++] = (CK_ATTRIBUTE){ CKA_TOKEN, &yes, sizeof(yes) };
    pubt[npub++] = (CK_ATTRIBUTE){ CKA_VERIFY, &yes, sizeof(yes) };
    privt[npriv++] = (CK_ATTRIBUTE){ CKA_TOKEN, &yes, sizeof(yes) };
    privt[npriv++] = (CK_ATTRIBUTE){ CKA_PRIVATE, &yes, sizeof(yes) };
    privt[npriv++] = (CK_ATTRIBUTE){ CKA_SIGN, &yes, sizeof(yes) };
    if (mech.mechanism == CKM_EC_KEY_PAIR_GEN) {
        pubt[npub++] = (CK_ATTRIBUTE){ CKA_EC_PARAMS, (void *)ec_params, (CK_ULONG)ec_params_len };
    } else if (mech.mechanism == CKM_RSA_PKCS_KEY_PAIR_GEN) {
        pubt[npub++] = (CK_ATTRIBUTE){ CKA_MODULUS_BITS, &bits, sizeof(bits) };
        pubt[npub++] = (CK_ATTRIBUTE){ CKA_PUBLIC_EXPONENT, rsa_exp, sizeof(rsa_exp) };
    } else {
        pubt[npub++] = (CK_ATTRIBUTE){ CKA_PARAMETER_SET, &pset, sizeof(pset) };
    }
    if (u.label[0]) {
        pubt[npub++] = (CK_ATTRIBUTE){ CKA_LABEL, label, (CK_ULONG)strlen((char *)label) };
        privt[npriv++] = (CK_ATTRIBUTE){ CKA_LABEL, label, (CK_ULONG)strlen((char *)label) };
    }
    if (u.idlen) {
        pubt[npub++] = (CK_ATTRIBUTE){ CKA_ID, u.id, (CK_ULONG)u.idlen };
        privt[npriv++] = (CK_ATTRIBUTE){ CKA_ID, u.id, (CK_ULONG)u.idlen };
    }
    (void)no;
    rv = p->C_GenerateKeyPair(s, &mech, pubt, npub, privt, npriv, &pub, &priv);
    pthread_mutex_unlock(&p->lock);
    if (rv != CKR_OK) {
        set_err_code(err, "pkcs11: C_GenerateKeyPair failed", rv);
        return MF_STATUS_ERR;
    }
    return MF_STATUS_OK;
}

static int parse_ulong_arg(const char *s, CK_ULONG *out) {
    char *ep = NULL;
    if (!s || !*s) return -1;
    *out = (CK_ULONG)strtoul(s, &ep, 0);
    return (ep && *ep == 0) ? 0 : -1;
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
        } else if (!strcmp(a[0], "slot")) {
            CK_ULONG v;
            if (parse_ulong_arg(a[1], &v) || v > 0x7fffffffUL) {
                set_err(err, "pkcs11: invalid slot index");
                return MF_STATUS_ERR;
            }
            p->default_slot_index = (int)v;
        } else if (!strcmp(a[0], "slot_id")) {
            if (parse_ulong_arg(a[1], &p->default_slot_id)) {
                set_err(err, "pkcs11: invalid slot_id");
                return MF_STATUS_ERR;
            }
            p->have_default_slot_id = 1;
        } else {
            char b[160]; snprintf(b, sizeof(b), "pkcs11: unknown directive '%s'", a[0]);
            set_err(err, b);
            return MF_STATUS_ERR;
        }
    }
    return MF_STATUS_OK;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    P11 *p = calloc(1, sizeof(*p));
    mf_crypto_provider_ops ops;
    if (!p) return MF_STATUS_ERR;
    p->host = host;
    p->default_slot_index = -1;
    pthread_mutex_init(&p->lock, NULL);
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops); ops.version = 1; ops.name = "pkcs11";
    ops.sign = p11_sign; ops.verify = p11_verify; ops.random = p11_random;
    ops.public_key = p11_public_key;
    ops.generate_key = p11_generate_key;
    if (host->register_crypto((mf_module *)p, &ops, err) != MF_STATUS_OK) {
        pthread_mutex_destroy(&p->lock); free(p); return MF_STATUS_ERR;
    }
    *out = (mf_module *)p;
    return MF_STATUS_OK;
}

static void mod_shutdown(mf_module *m) {
    P11 *p = (P11 *)m;
    unsigned i;
    if (!p) return;
    pthread_mutex_lock(&p->lock);
    for (i = 0; i < p->nsessions; i++) {
        if (p->C_Logout) p->C_Logout(p->sessions[i].session);
        if (p->C_CloseSession) p->C_CloseSession(p->sessions[i].session);
    }
    p->nsessions = 0;
    if (p->initialized && p->C_Finalize && p->dl) p->C_Finalize(NULL);
    if (p->dl) dlclose(p->dl);
    pthread_mutex_unlock(&p->lock);
    pthread_mutex_destroy(&p->lock);
    free(p);
}

static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.arremon.pkcs11", .name = "pkcs11", .version = "1.1.0",
    .description = "PKCS#11 external crypto provider (multi-slot keygen, public key, sign/verify/random)",
    .license = "Apache-2.0", .flags = 0, .init = mod_init,
    .shutdown = mod_shutdown, .configure = mod_configure
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
