/* OIDC / JWT bearer validation module.
 *
 * Validates compact JWS tokens against a JWKS (file or URL) or PEM public
 * key: RS256/RS384/RS512, ES256/ES384/ES512. Enforces iss/aud/exp/nbf and
 * required claims, maps claims to upstream headers. Pure authn filter — no
 * coupling to PKCS#11 or TLS providers (key provider modules are separate).
 */
#define _GNU_SOURCE
#include <minnow/module.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include "../common/modcfg.h"

#define MAX_KEYS 16
#define MAX_HMAP 8
#define MAX_REQ 4
#define MAX_ALLOW 8

typedef struct { char kid[96]; EVP_PKEY *pkey; } JwkKey;
typedef struct { char claim[64], header[64]; } HeaderMap;
typedef struct { char claim[64], value[128]; } ReqClaim;

struct mf_site_cfg {
    char issuer[256];
    char audience[256];
    char jwks_file[512];
    char jwks_url[768];
    char header[64];
    char cookie[64];
    char user_claim[64];
    int skew;
    char allow_path[MAX_ALLOW][192];
    int nallow;
    HeaderMap hmap[MAX_HMAP];
    int nhmap;
    ReqClaim reqc[MAX_REQ];
    int nreqc;
    JwkKey keys[MAX_KEYS];
    int nkeys;
};
typedef struct { const mf_host_api *host; } Ctx;

static char *jstrndup(const char *p, size_t n) {
    char *s = malloc(n + 1);
    if (!s) return NULL;
    memcpy(s, p, n); s[n] = 0;
    return s;
}

/* find "key": "string" within [p,end); returns malloc'd unescaped value */
static char *json_get_string(const char *p, const char *end, const char *key) {
    char pat[128];
    size_t kl = strlen(key);
    const char *q;
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    for (q = p; q + strlen(pat) < end; q++) {
        if (!strncmp(q, pat, strlen(pat))) {
            const char *v = q + strlen(pat);
            char out[1024]; size_t o = 0;
            while (v < end && (*v == ' ' || *v == '\t' || *v == '\n' || *v == '\r' || *v == ':')) v++;
            if (v >= end || *v != '"') continue;
            v++;
            while (v < end && *v != '"' && o + 1 < sizeof(out)) {
                if (*v == '\\' && v + 1 < end) {
                    v++;
                    if (*v == 'n') out[o++] = '\n';
                    else if (*v == 't') out[o++] = '\t';
                    else if (*v == 'r') out[o++] = '\r';
                    else out[o++] = *v;
                    v++;
                } else out[o++] = *v++;
            }
            out[o] = 0;
            (void)kl;
            return jstrndup(out, o);
        }
    }
    return NULL;
}

static int json_get_number(const char *p, const char *end, const char *key, double *out) {
    char pat[128], *ep;
    const char *q;
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    for (q = p; q + strlen(pat) < end; q++) {
        if (!strncmp(q, pat, strlen(pat))) {
            const char *v = q + strlen(pat);
            while (v < end && (*v == ' ' || *v == '\t' || *v == '\n' || *v == '\r' || *v == ':')) v++;
            {
                char tmp[64]; size_t n = 0;
                while (v < end && n + 1 < sizeof(tmp) && (isdigit((unsigned char)*v) || *v == '-' || *v == '.' || *v == 'e' || *v == 'E' || *v == '+'))
                    tmp[n++] = *v++;
                tmp[n] = 0;
                if (!n) continue;
                *out = strtod(tmp, &ep);
                if (ep != tmp) return 0;
            }
        }
    }
    return -1;
}

/* Verify aud equals or array contains expected */
static int json_aud_matches(const char *p, const char *end, const char *aud) {
    char pat[] = "\"aud\"";
    const char *q;
    for (q = p; q + 5 < end; q++) {
        if (!strncmp(q, pat, 5)) {
            const char *v = q + 5;
            while (v < end && (*v == ' ' || *v == ':' || *v == '\t' || *v == '\n' || *v == '\r')) v++;
            if (v < end && *v == '"') {
                char *s = json_get_string(q, end, "aud");
                int r = s && !strcmp(s, aud);
                free(s);
                return r;
            }
            if (v < end && *v == '[') {
                const char *e = v;
                int depth = 0, instr = 0;
                for (; e < end; e++) {
                    if (*e == '"' && (e == v || e[-1] != '\\')) instr = !instr;
                    if (instr) continue;
                    if (*e == '[') depth++;
                    else if (*e == ']') { depth--; if (!depth) { e++; break; } }
                }
                while (v < e) {
                    if (*v == '"') {
                        char out[512]; size_t o = 0;
                        v++;
                        while (v < e && *v != '"' && o + 1 < sizeof(out)) {
                            if (*v == '\\' && v + 1 < e) v++;
                            out[o++] = *v++;
                        }
                        out[o] = 0;
                        if (!strcmp(out, aud)) return 1;
                    }
                    v++;
                }
                return 0;
            }
        }
    }
    return 0;
}

static EVP_PKEY *pkey_from_rsa_jwk(const char *n_b64, const char *e_b64) {
    unsigned char nb[1024], eb[64];
    long nl = 0, el = 0;
    BIGNUM *n = NULL, *e = NULL;
    RSA *rsa = NULL;
    EVP_PKEY *pk = NULL;
    /* host not available here; use static base64 decode helper below */
    extern long mf_oidc_b64url_decode(const char *, size_t, unsigned char *, size_t);
    nl = mf_oidc_b64url_decode(n_b64, strlen(n_b64), nb, sizeof(nb));
    el = mf_oidc_b64url_decode(e_b64, strlen(e_b64), eb, sizeof(eb));
    if (nl <= 0 || el <= 0) return NULL;
    n = BN_bin2bn(nb, (int)nl, NULL);
    e = BN_bin2bn(eb, (int)el, NULL);
    if (!n || !e) goto done;
    rsa = RSA_new();
    if (!rsa || RSA_set0_key(rsa, n, e, NULL) != 1) goto done;
    n = e = NULL;
    pk = EVP_PKEY_new();
    if (!pk || EVP_PKEY_assign_RSA(pk, rsa) != 1) goto done;
    return pk;
done:
    BN_free(n); BN_free(e); RSA_free(rsa); EVP_PKEY_free(pk);
    return NULL;
}

long mf_oidc_b64url_decode(const char *in, size_t len, unsigned char *out,
                           size_t cap) {
    static const signed char t[256] = {
        ['A']=0,['B']=1,['C']=2,['D']=3,['E']=4,['F']=5,['G']=6,['H']=7,
        ['I']=8,['J']=9,['K']=10,['L']=11,['M']=12,['N']=13,['O']=14,['P']=15,
        ['Q']=16,['R']=17,['S']=18,['T']=19,['U']=20,['V']=21,['W']=22,['X']=23,
        ['Y']=24,['Z']=25,['a']=26,['b']=27,['c']=28,['d']=29,['e']=30,['f']=31,
        ['g']=32,['h']=33,['i']=34,['j']=35,['k']=36,['l']=37,['m']=38,['n']=39,
        ['o']=40,['p']=41,['q']=42,['r']=43,['s']=44,['t']=45,['u']=46,['v']=47,
        ['w']=48,['x']=49,['y']=50,['z']=51,['0']=52,['1']=53,['2']=54,['3']=55,
        ['4']=56,['5']=57,['6']=58,['7']=59,['8']=60,['9']=61,['-']=62,['_']=63,
        ['+']=62,['/']=63
    };
    size_t i = 0, o = 0;
    while (len && in[len - 1] == '=') len--;
    while (i < len) {
        int a = (unsigned char)in[i] < 128 ? t[(unsigned char)in[i]] : -1; i++;
        int b = i < len ? ((unsigned char)in[i] < 128 ? t[(unsigned char)in[i]] : -1) : -1; if (i < len) i++;
        int c = i < len ? ((unsigned char)in[i] < 128 ? t[(unsigned char)in[i]] : -1) : -1; if (i < len) i++;
        int d = i < len ? ((unsigned char)in[i] < 128 ? t[(unsigned char)in[i]] : -1) : -1; if (i < len) i++;
        unsigned v;
        if (a < 0 || b < 0) return -1;
        v = ((unsigned)a << 18) | ((unsigned)b << 12);
        if (c >= 0) v |= (unsigned)c << 6;
        if (d >= 0) v |= (unsigned)d;
        if (o >= cap) return -1;
        out[o++] = (unsigned char)(v >> 16);
        if (c >= 0) { if (o >= cap) return -1; out[o++] = (unsigned char)(v >> 8); }
        if (d >= 0) { if (o >= cap) return -1; out[o++] = (unsigned char)v; }
    }
    return (long)o;
}

static EVP_PKEY *pkey_from_ec_jwk(const char *crv, const char *x_b64, const char *y_b64) {
    unsigned char x[96], y[96];
    long xl, yl;
    int nid = NID_X9_62_prime256v1;
    EC_KEY *ec;
    EC_POINT *pt;
    EC_GROUP *grp;
    BIGNUM *bx, *by;
    EVP_PKEY *pk;
    if (!strcmp(crv, "P-256")) nid = NID_X9_62_prime256v1;
#ifdef NID_secp384r1
    else if (!strcmp(crv, "P-384")) nid = NID_secp384r1;
#endif
#ifdef NID_secp521r1
    else if (!strcmp(crv, "P-521")) nid = NID_secp521r1;
#endif
    else return NULL;
    xl = mf_oidc_b64url_decode(x_b64, strlen(x_b64), x, sizeof(x));
    yl = mf_oidc_b64url_decode(y_b64, strlen(y_b64), y, sizeof(y));
    if (xl <= 0 || yl <= 0) return NULL;
    ec = EC_KEY_new_by_curve_name(nid);
    if (!ec) return NULL;
    grp = (EC_GROUP *)EC_KEY_get0_group(ec);
    pt = EC_POINT_new(grp);
    bx = BN_bin2bn(x, (int)xl, NULL);
    by = BN_bin2bn(y, (int)yl, NULL);
    if (pt && bx && by && EC_POINT_set_affine_coordinates(grp, pt, bx, by, NULL) == 1 &&
        EC_KEY_set_public_key(ec, pt) == 1) {
        pk = EVP_PKEY_new();
        if (pk && EVP_PKEY_assign_EC_KEY(pk, ec) == 1) {
            EC_POINT_free(pt); BN_free(bx); BN_free(by);
            return pk;
        }
        EVP_PKEY_free(pk);
    }
    EC_POINT_free(pt); BN_free(bx); BN_free(by); EC_KEY_free(ec);
    return NULL;
}

static int load_jwks(struct mf_site_cfg *c, const mf_host_api *host, mf_error *err) {
    char *data = NULL; size_t len = 0;
    if (c->jwks_file[0]) {
        FILE *f = fopen(c->jwks_file, "rb");
        long sz;
        if (!f) { snprintf(err->message, sizeof(err->message), "oidc: cannot open %.180s", c->jwks_file); return -1; }
        fseek(f, 0, SEEK_END); sz = ftell(f); fseek(f, 0, SEEK_SET);
        if (sz < 0 || sz > 2 * 1024 * 1024) { fclose(f); snprintf(err->message, sizeof(err->message), "oidc: jwks_file too large"); return -1; }
        data = malloc((size_t)sz + 1);
        if (!data) { fclose(f); return -1; }
        len = fread(data, 1, (size_t)sz, f); data[len] = 0; fclose(f);
    } else if (c->jwks_url[0]) {
        mf_http_response r; mf_error e;
        memset(&r, 0, sizeof(r)); memset(&e, 0, sizeof(e));
        if (host->http_request("GET", c->jwks_url, NULL, 0, NULL, 0, 5000, &r, &e) != MF_STATUS_OK) {
            snprintf(err->message, sizeof(err->message), "oidc: jwks fetch failed: %.180s", e.message);
            return -1;
        }
        if (r.status != 200 || !r.body) {
            snprintf(err->message, sizeof(err->message), "oidc: jwks fetch status %d", r.status);
            host->http_response_free(&r); return -1;
        }
        data = malloc(r.body_len + 1);
        if (!data) { host->http_response_free(&r); return -1; }
        memcpy(data, r.body, r.body_len); data[r.body_len] = 0; len = r.body_len;
        host->http_response_free(&r);
    } else {
        snprintf(err->message, sizeof(err->message), "oidc: jwks_file or jwks_url required");
        return -1;
    }
    if (!strncmp(data, "-----BEGIN", 10)) {
        BIO *bio = BIO_new_mem_buf(data, (int)len);
        EVP_PKEY *pk = bio ? PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL) : NULL;
        if (bio) BIO_free(bio);
        if (!pk) { free(data); snprintf(err->message, sizeof(err->message), "oidc: cannot parse PEM public key"); return -1; }
        c->keys[c->nkeys].kid[0] = 0;
        c->keys[c->nkeys].pkey = pk;
        c->nkeys++;
        free(data);
        return 0;
    }
    {
        const char *p, *end = data + len;
        const char *keys = strstr(data, "\"keys\"");
        if (keys) {
            const char *lb = strchr(keys, '[');
            if (lb) p = lb + 1; else p = keys + 6;
        } else p = data;
        while (p < end && c->nkeys < MAX_KEYS) {
            const char *ob = memchr(p, '{', (size_t)(end - p));
            if (!ob) break;
            {
                const char *oe = ob;
                int depth = 0, instr = 0;
                for (; oe < end; oe++) {
                    if (*oe == '"' && (oe == ob || oe[-1] != '\\')) instr = !instr;
                    if (instr) continue;
                    if (*oe == '{') depth++;
                    else if (*oe == '}') { depth--; if (!depth) { oe++; break; } }
                }
                if (oe > end) break;
                {
                    char *kty = json_get_string(ob, oe, "kty");
                    char *kid = json_get_string(ob, oe, "kid");
                    EVP_PKEY *pk = NULL;
                    if (kty && !strcmp(kty, "RSA")) {
                        char *n = json_get_string(ob, oe, "n");
                        char *e = json_get_string(ob, oe, "e");
                        if (n && e) pk = pkey_from_rsa_jwk(n, e);
                        free(n); free(e);
                    } else if (kty && !strcmp(kty, "EC")) {
                        char *crv = json_get_string(ob, oe, "crv");
                        char *x = json_get_string(ob, oe, "x");
                        char *y = json_get_string(ob, oe, "y");
                        if (crv && x && y) pk = pkey_from_ec_jwk(crv, x, y);
                        free(crv); free(x); free(y);
                    }
                    free(kty);
                    if (pk) {
                        /* skip top-level keys array object itself: only add if kid or n present */
                        c->keys[c->nkeys].kid[0] = 0;
                        if (kid) snprintf(c->keys[c->nkeys].kid, sizeof(c->keys[c->nkeys].kid), "%s", kid);
                        c->keys[c->nkeys].pkey = pk;
                        c->nkeys++;
                    }
                    free(kid);
                }
                p = oe;
            }
        }
        if (c->nkeys == 0) {
            snprintf(err->message, sizeof(err->message), "oidc: no usable keys in JWKS");
            free(data); return -1;
        }
    }
    free(data);
    return 0;
}

static void parse_block(const char *t, size_t len, struct mf_site_cfg *c, mf_error *err) {
    ModCfg it; char line[1024];
    modcfg_init(&it, t, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[5]; int n = modcfg_split(line, a, 5);
        if (n < 1) continue;
        if (!strcmp(a[0], "issuer") && n >= 2) snprintf(c->issuer, sizeof(c->issuer), "%s", a[1]);
        else if (!strcmp(a[0], "audience") && n >= 2) snprintf(c->audience, sizeof(c->audience), "%s", a[1]);
        else if (!strcmp(a[0], "jwks_file") && n >= 2) snprintf(c->jwks_file, sizeof(c->jwks_file), "%s", a[1]);
        else if (!strcmp(a[0], "jwks_url") && n >= 2) snprintf(c->jwks_url, sizeof(c->jwks_url), "%s", a[1]);
        else if (!strcmp(a[0], "header") && n >= 2) snprintf(c->header, sizeof(c->header), "%s", a[1]);
        else if (!strcmp(a[0], "cookie") && n >= 2) snprintf(c->cookie, sizeof(c->cookie), "%s", a[1]);
        else if (!strcmp(a[0], "user_claim") && n >= 2) snprintf(c->user_claim, sizeof(c->user_claim), "%s", a[1]);
        else if (!strcmp(a[0], "skew") && n >= 2) c->skew = atoi(a[1]);
        else if (!strcmp(a[0], "allow_path") && n >= 2 && c->nallow < MAX_ALLOW)
            snprintf(c->allow_path[c->nallow++], 192, "%s", a[1]);
        else if (!strcmp(a[0], "header_map") && n >= 3 && c->nhmap < MAX_HMAP) {
            snprintf(c->hmap[c->nhmap].claim, 64, "%s", a[1]);
            snprintf(c->hmap[c->nhmap].header, 64, "%s", a[2]);
            c->nhmap++;
        } else if (!strcmp(a[0], "required_claim") && n >= 3 && c->nreqc < MAX_REQ) {
            snprintf(c->reqc[c->nreqc].claim, 64, "%s", a[1]);
            snprintf(c->reqc[c->nreqc].value, 128, "%s", a[2]);
            c->nreqc++;
        } else if (err && !err->message[0]) {
            snprintf(err->message, sizeof(err->message), "oidc: unknown directive %s", a[0]);
        }
    }
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    Ctx *ctx = (Ctx *)m;
    struct mf_site_cfg *c;
    mf_error e;
    (void)site;
    memset(&e, 0, sizeof(e));
    c = calloc(1, sizeof(*c));
    if (!c) return MF_STATUS_ERR;
    snprintf(c->header, sizeof(c->header), "Authorization");
    c->skew = 60;
    if (g && gl) parse_block(g, gl, c, &e);
    if (s && sl) parse_block(s, sl, c, &e);
    if (!e.message[0] && load_jwks(c, ctx->host, &e)) { /* error filled */ }
    if (e.message[0]) {
        int i;
        if (err) *err = e;
        for (i = 0; i < c->nkeys; i++) EVP_PKEY_free(c->keys[i].pkey);
        free(c);
        return MF_STATUS_ERR;
    }
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
}
static void free_cfg(mf_module *m, mf_site_cfg *cfgp) {
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    int i;
    (void)m;
    if (!c) return;
    for (i = 0; i < c->nkeys; i++) EVP_PKEY_free(c->keys[i].pkey);
    free(c);
}

static int ct_alg_hash(const char *alg, const EVP_MD **md) {
    if (!strcmp(alg, "RS256")) { *md = EVP_sha256(); return 1; }
    if (!strcmp(alg, "RS384")) { *md = EVP_sha384(); return 1; }
    if (!strcmp(alg, "RS512")) { *md = EVP_sha512(); return 1; }
    if (!strcmp(alg, "ES256")) { *md = EVP_sha256(); return 2; }
    if (!strcmp(alg, "ES384")) { *md = EVP_sha384(); return 2; }
    if (!strcmp(alg, "ES512")) { *md = EVP_sha512(); return 2; }
    return 0;
}

static int verify_jws(struct mf_site_cfg *c, const char *hdr_txt, size_t hl,
                      const char *payload_txt, size_t pl,
                      const char *signing_in, size_t signing_len_in,
                      const char *sig_b64, size_t sl, char **hdr_json,
                      char **pay_json) {
    unsigned char sigbuf[1024];
    long slen;
    char alg[16] = "", kid[96] = "";
    int kind, i, verified = 0;
    const EVP_MD *md = NULL;
    EVP_PKEY *pkey = NULL;
    *hdr_json = jstrndup(hdr_txt, hl);
    *pay_json = jstrndup(payload_txt, pl);
    if (!*hdr_json || !*pay_json) return -1;
    {
        char *a = json_get_string(*hdr_json, *hdr_json + hl, "alg");
        char *k = json_get_string(*hdr_json, *hdr_json + hl, "kid");
        if (a) { snprintf(alg, sizeof(alg), "%s", a); free(a); }
        if (k) { snprintf(kid, sizeof(kid), "%s", k); free(k); }
    }
    kind = ct_alg_hash(alg, &md);
    if (!kind) return 0;
    slen = mf_oidc_b64url_decode(sig_b64, sl, sigbuf, sizeof(sigbuf));
    if (slen <= 0) return 0;
    for (i = 0; i < c->nkeys; i++) {
        if (kid[0] && c->keys[i].kid[0] && strcmp(kid, c->keys[i].kid)) continue;
        pkey = c->keys[i].pkey;
        if (kind == 1) {
            EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
            if (mdctx && EVP_DigestVerifyInit(mdctx, NULL, md, NULL, pkey) == 1 &&
                EVP_DigestVerifyUpdate(mdctx, signing_in, signing_len_in) == 1 &&
                EVP_DigestVerifyFinal(mdctx, sigbuf, (size_t)slen) == 1)
                verified = 1;
            EVP_MD_CTX_free(mdctx);
        } else {
            /* ECDSA JWS sig is raw r||s; convert to DER for EVP */
            ECDSA_SIG *es = ECDSA_SIG_new();
            int ok = 0;
            if (es && slen % 2 == 0) {
                BIGNUM *r = BN_bin2bn(sigbuf, (int)(slen / 2), NULL);
                BIGNUM *s = BN_bin2bn(sigbuf + slen / 2, (int)(slen / 2), NULL);
                if (r && s && ECDSA_SIG_set0(es, r, s) == 1) {
                    unsigned char *der = NULL;
                    int dl = i2d_ECDSA_SIG(es, &der);
                    if (dl > 0) {
                        EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
                        if (mdctx && EVP_DigestVerifyInit(mdctx, NULL, md, NULL, pkey) == 1 &&
                            EVP_DigestVerifyUpdate(mdctx, signing_in, signing_len_in) == 1 &&
                            EVP_DigestVerifyFinal(mdctx, der, (size_t)dl) == 1)
                            ok = 1;
                        EVP_MD_CTX_free(mdctx);
                        OPENSSL_free(der);
                    }
                } else { BN_free(r); BN_free(s); }
            }
            ECDSA_SIG_free(es);
            if (ok) { verified = 1; }
        }
        if (verified) break;
        if (!kid[0] && c->nkeys == 1) break;
    }
    return verified;
}

static const char *cookie_value(const mf_host_api *h, mf_request *req,
                                const char *name, size_t *vlen) {
    size_t cl = 0;
    const char *ck = h->req_header_get(req, "Cookie", &cl);
    size_t nl = strlen(name);
    if (!ck) return NULL;
    while (cl) {
        const char *p = ck, *end = ck + cl, *semi = memchr(p, ';', cl);
        size_t ll = semi ? (size_t)(semi - p) : (size_t)(end - p);
        while (ll && (*p == ' ' || *p == '\t')) { p++; ll--; }
        if (ll > nl && !strncmp(p, name, nl) && p[nl] == '=') {
            *vlen = ll - nl - 1;
            return p + nl + 1;
        }
        if (!semi) break;
        cl -= (size_t)(semi - p) + 1;
        ck = semi + 1;
    }
    return NULL;
}

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    Ctx *ctx = (Ctx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    const char *path, *tok = NULL;
    size_t tl = 0, vlen = 0;
    char *hdr_json = NULL, *pay_json = NULL;
    const char *p1, *p2, *p3, *end;
    size_t l1, l2, l3;
    unsigned char dec1[8192], dec2[16384];
    long d1, d2;
    int ok = 0, i;
    double exp = 0, nbf = 0;
    if (!c) return MF_FLOW_CONTINUE;
    path = ctx->host->req_path(req);
    for (i = 0; i < c->nallow; i++)
        if (!strncmp(path, c->allow_path[i], strlen(c->allow_path[i]))) return MF_FLOW_CONTINUE;
    {
        const char *h = ctx->host->req_header_get(req, c->header[0] ? c->header : "Authorization", &vlen);
        if (h && vlen > 7 && !strncasecmp(h, "Bearer ", 7)) { tok = h + 7; tl = vlen - 7; }
        if (!tok && c->cookie[0]) {
            tok = cookie_value(ctx->host, req, c->cookie, &tl);
        }
    }
    if (tok) {
        end = tok + tl;
        p1 = tok; p2 = memchr(p1, '.', (size_t)(end - p1));
        if (p2) {
            p3 = memchr(p2 + 1, '.', (size_t)(end - (p2 + 1)));
            if (p3) {
                l1 = (size_t)(p2 - p1); l2 = (size_t)(p3 - p2 - 1); l3 = (size_t)(end - p3 - 1);
                d1 = mf_oidc_b64url_decode(p1, l1, dec1, sizeof(dec1) - 1);
                d2 = mf_oidc_b64url_decode(p2 + 1, l2, dec2, sizeof(dec2) - 1);
                if (d1 > 0 && d2 > 0) {
                    dec1[d1] = 0; dec2[d2] = 0;
                    if (verify_jws(c, (const char *)dec1, (size_t)d1, (const char *)dec2,
                                   (size_t)d2, tok, (size_t)(p3 - tok), p3 + 1, l3,
                                   &hdr_json, &pay_json) == 1) {
                        const char *endp = pay_json + strlen(pay_json);
                        int claims_ok = 1;
                        long now = (long)time(NULL);
                        if (json_get_number(pay_json, endp, "exp", &exp) == 0) {
                            if ((double)now > exp + c->skew) claims_ok = 0;
                        } else claims_ok = 0;
                        if (json_get_number(pay_json, endp, "nbf", &nbf) == 0) {
                            if ((double)now + c->skew < nbf) claims_ok = 0;
                        }
                        if (c->issuer[0]) {
                            char *iss = json_get_string(pay_json, endp, "iss");
                            if (!iss || strcmp(iss, c->issuer)) claims_ok = 0;
                            free(iss);
                        }
                        if (c->audience[0] && !json_aud_matches(pay_json, endp, c->audience)) claims_ok = 0;
                        for (i = 0; i < c->nreqc && claims_ok; i++) {
                            char *v = json_get_string(pay_json, endp, c->reqc[i].claim);
                            double nv;
                            if (v) {
                                if (strcmp(v, c->reqc[i].value)) claims_ok = 0;
                                free(v);
                            } else if (json_get_number(pay_json, endp, c->reqc[i].claim, &nv) == 0) {
                                char nb[64]; snprintf(nb, sizeof(nb), "%.0f", nv);
                                if (strcmp(nb, c->reqc[i].value)) claims_ok = 0;
                            } else claims_ok = 0;
                        }
                        if (claims_ok) ok = 1;
                    }
                }
            }
        }
    }
    if (!ok) {
        if (hdr_json) free(hdr_json);
        if (pay_json) free(pay_json);
        ctx->host->log(MF_LOGLEVEL_WARN, "oidc: unauthorized request");
        ctx->host->req_response_header(req, "WWW-Authenticate", "Bearer realm=\"minnow\"");
        ctx->host->req_respond(req, 401, "text/plain; charset=utf-8",
                               "Unauthorized\n", 13);
        return MF_FLOW_DENY;
    }
    {
        const char *endp = pay_json + strlen(pay_json);
        for (i = 0; i < c->nhmap; i++) {
            char *v = json_get_string(pay_json, endp, c->hmap[i].claim);
            if (v) {
                ctx->host->req_header_set(req, c->hmap[i].header, v);
                free(v);
            }
        }
        if (c->user_claim[0]) {
            char *u = json_get_string(pay_json, endp, c->user_claim);
            if (u) { ctx->host->req_header_set(req, "X-Auth-User", u); free(u); }
        }
    }
    free(hdr_json); free(pay_json);
    return MF_FLOW_MODIFIED;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    Ctx *ctx = calloc(1, sizeof(*ctx));
    mf_filter_ops ops;
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops); ops.version = 1; ops.name = "oidc";
    ops.phases = MF_FILTER_PHASE_AUTHN; ops.priority = 35;
    ops.on_authn = on_request;
    ops.compile = compile_cfg; ops.free_site_cfg = free_cfg; ops.on_request = on_request;
    if (host->register_filter((mf_module *)ctx, &ops, err) != MF_STATUS_OK) { free(ctx); return MF_STATUS_ERR; }
    *out = (mf_module *)ctx;
    return MF_STATUS_OK;
}
static void mod_shutdown(mf_module *m) { free(m); }
static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.minnow.oidc", .name = "oidc", .version = "1.0.0",
    .description = "OIDC/JWT bearer token validation (JWKS, RS/ES, claims)",
    .license = "Apache-2.0", .init = mod_init, .shutdown = mod_shutdown
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
