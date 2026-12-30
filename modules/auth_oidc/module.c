/* OIDC / JWT authentication module.
 *
 * Bearer mode validates compact JWS tokens against a JWKS (file or URL) or
 * PEM public key: RS256/RS384/RS512, ES256/ES384/ES512. Enforces
 * iss/aud/exp/nbf and required claims, maps claims to upstream headers.
 *
 * Browser mode (enabled when authorize_url/token_url are configured) adds an
 * Authorization Code + PKCE (S256) login flow with state/nonce validation,
 * AEAD-encrypted session/state cookies (AES-256-GCM) and server-side session
 * storage through the host session-store API (e.g. session_redis). Pure auth
 * module — no coupling to PKCS#11 or TLS providers.
 */
#define _GNU_SOURCE
#include <arremon/module.h>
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
    /* Browser Authorization Code + PKCE flow (disabled unless configured). */
    int browser;
    char authorize_url[768];
    char token_url[768];
    char client_id[256];
    char client_secret[256];
    char redirect_uri[768];
    char scopes[256];
    char login_path[192];
    char callback_path[192];
    char logout_path[192];
    char session_cookie[64];
    char state_cookie[64];
    char cookie_secret[256];
    char default_redirect[256];
    int session_ttl;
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
            char out[4096]; size_t o = 0;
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
        else if (!strcmp(a[0], "browser") && n >= 2) c->browser = atoi(a[1]) != 0;
        else if (!strcmp(a[0], "authorize_url") && n >= 2) snprintf(c->authorize_url, sizeof(c->authorize_url), "%s", a[1]);
        else if (!strcmp(a[0], "token_url") && n >= 2) snprintf(c->token_url, sizeof(c->token_url), "%s", a[1]);
        else if (!strcmp(a[0], "client_id") && n >= 2) snprintf(c->client_id, sizeof(c->client_id), "%s", a[1]);
        else if (!strcmp(a[0], "client_secret") && n >= 2) snprintf(c->client_secret, sizeof(c->client_secret), "%s", a[1]);
        else if (!strcmp(a[0], "redirect_uri") && n >= 2) snprintf(c->redirect_uri, sizeof(c->redirect_uri), "%s", a[1]);
        else if (!strcmp(a[0], "scopes") && n >= 2) snprintf(c->scopes, sizeof(c->scopes), "%s", a[1]);
        else if (!strcmp(a[0], "login_path") && n >= 2) snprintf(c->login_path, sizeof(c->login_path), "%s", a[1]);
        else if (!strcmp(a[0], "callback_path") && n >= 2) snprintf(c->callback_path, sizeof(c->callback_path), "%s", a[1]);
        else if (!strcmp(a[0], "logout_path") && n >= 2) snprintf(c->logout_path, sizeof(c->logout_path), "%s", a[1]);
        else if (!strcmp(a[0], "session_cookie") && n >= 2) snprintf(c->session_cookie, sizeof(c->session_cookie), "%s", a[1]);
        else if (!strcmp(a[0], "state_cookie") && n >= 2) snprintf(c->state_cookie, sizeof(c->state_cookie), "%s", a[1]);
        else if (!strcmp(a[0], "cookie_secret") && n >= 2) snprintf(c->cookie_secret, sizeof(c->cookie_secret), "%s", a[1]);
        else if (!strcmp(a[0], "default_redirect") && n >= 2) snprintf(c->default_redirect, sizeof(c->default_redirect), "%s", a[1]);
        else if (!strcmp(a[0], "session_ttl") && n >= 2) c->session_ttl = atoi(a[1]);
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
    snprintf(c->scopes, sizeof(c->scopes), "openid profile email");
    snprintf(c->login_path, sizeof(c->login_path), "/oauth2/login");
    snprintf(c->callback_path, sizeof(c->callback_path), "/oauth2/callback");
    snprintf(c->logout_path, sizeof(c->logout_path), "/oauth2/logout");
    snprintf(c->session_cookie, sizeof(c->session_cookie), "arremon_session");
    snprintf(c->state_cookie, sizeof(c->state_cookie), "arremon_oidc_state");
    snprintf(c->default_redirect, sizeof(c->default_redirect), "/");
    c->session_ttl = 3600;
    if (g && gl) parse_block(g, gl, c, &e);
    if (s && sl) parse_block(s, sl, c, &e);
    if (!e.message[0] && (c->browser || c->authorize_url[0] || c->token_url[0])) {
        c->browser = 1;
        if (!c->authorize_url[0] || !c->token_url[0] || !c->client_id[0] ||
            !c->redirect_uri[0] || !c->cookie_secret[0]) {
            snprintf(e.message, sizeof(e.message),
                     "oidc: browser flow requires authorize_url, token_url, client_id, redirect_uri and cookie_secret");
        } else if (strlen(c->cookie_secret) < 16) {
            snprintf(e.message, sizeof(e.message),
                     "oidc: cookie_secret must be at least 16 bytes");
        } else if (c->login_path[0] != '/' || c->callback_path[0] != '/' ||
                   c->logout_path[0] != '/' ||
                   c->default_redirect[0] != '/' ||
                   !strncmp(c->default_redirect, "//", 2)) {
            snprintf(e.message, sizeof(e.message),
                     "oidc: browser paths/default_redirect must be relative");
        } else if (c->session_ttl < 60 || c->session_ttl > 86400 * 30) {
            snprintf(e.message, sizeof(e.message),
                     "oidc: session_ttl must be 60..2592000 seconds");
        } else if (strstr(c->session_cookie, ";") || strchr(c->session_cookie, ' ') ||
                   strstr(c->state_cookie, ";") || strchr(c->state_cookie, ' ')) {
            snprintf(e.message, sizeof(e.message),
                     "oidc: invalid cookie name");
        }
    }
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

/* ---------------- browser Authorization Code + PKCE flow ---------------- */

#define OIDC_STATE_TTL 300
#define OIDC_COOKIE_MAX 3072
#define OIDC_HTTP_TIMEOUT_MS 5000

typedef struct OidcJob {
    const mf_host_api *host;
    mf_module *mod;
    struct mf_site_cfg *c;
    mf_request *req;
    char state_id[128];
    char nonce[128];
    char verifier[128];
    char challenge[128];
    char redirect[512];
    char code[1024];
    char sid[128];
    char state_key[256];
    char sess_key[256];
    char token_url[768];
    int exp;
    char *claims;
    char *form;
    int http_status;
    char *http_body;
    size_t http_body_len;
} OidcJob;

static int oidc_ct_equal(const char *a, size_t alen, const char *b, size_t blen) {
    unsigned char diff = 0;
    size_t i;
    if (alen != blen) return 0;
    for (i = 0; i < alen; i++)
        diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

static int oidc_random_token(const mf_host_api *h, char *out, size_t cap,
                             size_t bytes) {
    unsigned char raw[64];
    size_t n;
    if (!h || !h->rand_bytes || !h->b64url_encode || bytes > sizeof(raw) ||
        cap < bytes * 2 + 2)
        return -1;
    if (h->rand_bytes(raw, bytes) != 0) return -1;
    n = h->b64url_encode(raw, bytes, out, cap);
    if (!n) return -1;
    while (n && out[n - 1] == '=') out[--n] = 0;
    return n ? 0 : -1;
}

static char *oidc_b64url_dup(const mf_host_api *h, const void *data, size_t len) {
    size_t cap = ((len + 2) / 3) * 4 + 2;
    char *out = malloc(cap);
    size_t n;
    if (!out) return NULL;
    n = h->b64url_encode((const unsigned char *)data, len, out, cap);
    if (!n) {
        free(out);
        return NULL;
    }
    while (n && out[n - 1] == '=') out[--n] = 0;
    return out;
}

static int oidc_cookie_key(Ctx *ctx, struct mf_site_cfg *c,
                           unsigned char key[32]) {
    return ctx->host->sha256(c->cookie_secret, strlen(c->cookie_secret), key);
}

static char *oidc_cookie_seal(Ctx *ctx, struct mf_site_cfg *c,
                              const char *plain, size_t plen) {
    const mf_host_api *h = ctx->host;
    unsigned char key[32];
    unsigned char *raw = NULL;
    char *out = NULL;
    EVP_CIPHER_CTX *ec = NULL;
    int outl = 0, outl2 = 0, ok = 0;
    size_t rawlen = 12 + plen + 16, cap;
    if (plen > 1024 || oidc_cookie_key(ctx, c, key) != 0) return NULL;
    raw = malloc(rawlen);
    if (!raw) return NULL;
    if (h->rand_bytes(raw, 12) != 0) goto done;
    ec = EVP_CIPHER_CTX_new();
    if (!ec) goto done;
    if (EVP_EncryptInit_ex(ec, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ec, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ||
        EVP_EncryptInit_ex(ec, NULL, NULL, key, raw) != 1 ||
        EVP_EncryptUpdate(ec, raw + 12, &outl, (const unsigned char *)plain,
                          (int)plen) != 1 ||
        EVP_EncryptFinal_ex(ec, raw + 12 + outl, &outl2) != 1 ||
        EVP_CIPHER_CTX_ctrl(ec, EVP_CTRL_GCM_GET_TAG, 16,
                            raw + 12 + plen) != 1)
        goto done;
    cap = ((rawlen + 2) / 3) * 4 + 2;
    out = malloc(cap);
    if (!out) goto done;
    {
        size_t n = h->b64url_encode(raw, rawlen, out, cap);
        if (!n) {
            free(out);
            out = NULL;
            goto done;
        }
        while (n && out[n - 1] == '=') out[--n] = 0;
    }
    ok = 1;
done:
    if (ec) EVP_CIPHER_CTX_free(ec);
    if (raw) {
        h->wipe(raw, rawlen);
        free(raw);
    }
    h->wipe(key, sizeof(key));
    return ok ? out : NULL;
}

static char *oidc_cookie_open(Ctx *ctx, struct mf_site_cfg *c,
                              const char *b64, size_t blen) {
    const mf_host_api *h = ctx->host;
    unsigned char key[32];
    unsigned char *raw = NULL;
    char *plain = NULL;
    EVP_CIPHER_CTX *ec = NULL;
    long n;
    size_t rawcap = (blen / 4 + 2) * 3;
    int outl = 0, outl2 = 0;
    if (!blen || blen > 4096 || oidc_cookie_key(ctx, c, key) != 0) return NULL;
    raw = malloc(rawcap);
    if (!raw) return NULL;
    n = h->b64url_decode(b64, blen, raw, rawcap);
    if (n < 28) goto done;
    ec = EVP_CIPHER_CTX_new();
    if (!ec) goto done;
    if (EVP_DecryptInit_ex(ec, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ec, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ||
        EVP_DecryptInit_ex(ec, NULL, NULL, key, raw) != 1)
        goto done;
    plain = malloc((size_t)n - 27);
    if (!plain) goto done;
    if (EVP_DecryptUpdate(ec, (unsigned char *)plain, &outl,
                          raw + 12, (int)n - 28) != 1 ||
        EVP_CIPHER_CTX_ctrl(ec, EVP_CTRL_GCM_SET_TAG, 16,
                            raw + (size_t)n - 16) != 1 ||
        EVP_DecryptFinal_ex(ec, (unsigned char *)plain + outl, &outl2) != 1) {
        free(plain);
        plain = NULL;
        goto done;
    }
    plain[outl + outl2] = 0;
done:
    if (ec) EVP_CIPHER_CTX_free(ec);
    if (raw) {
        h->wipe(raw, rawcap);
        free(raw);
    }
    h->wipe(key, sizeof(key));
    return plain;
}

static int oidc_get_cookie(const mf_host_api *h, mf_request *req,
                           const char *name, char *out, size_t cap) {
    size_t vl = 0;
    const char *v = cookie_value(h, req, name, &vl);
    if (!v) return 0;
    if (!vl || vl >= cap) return -1;
    memcpy(out, v, vl);
    out[vl] = 0;
    return 1;
}

static void oidc_add_cookie(const mf_host_api *h, mf_request *req,
                            const char *name, const char *value, int max_age) {
    char buf[OIDC_COOKIE_MAX];
    int n;
    if (max_age <= 0) {
        n = snprintf(buf, sizeof(buf),
                     "%s=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; "
                     "Expires=Thu, 01 Jan 1970 00:00:00 GMT%s",
                     name, h->req_is_tls(req) ? "; Secure" : "");
    } else {
        n = snprintf(buf, sizeof(buf),
                     "%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d%s",
                     name, value ? value : "", max_age,
                     h->req_is_tls(req) ? "; Secure" : "");
    }
    if (n > 0 && (size_t)n < sizeof(buf))
        h->req_response_header(req, "Set-Cookie", buf);
}

static int oidc_parse_exp_value(char *plain, char *id, size_t idcap, int *exp) {
    char *bar = strchr(plain, '|');
    char *end = NULL;
    long v;
    if (!bar || bar == plain) return -1;
    *bar = 0;
    if (strlen(plain) >= idcap) return -1;
    snprintf(id, idcap, "%s", plain);
    v = strtol(bar + 1, &end, 10);
    if (!end || *end || v <= 0 || v > 2000000000L) return -1;
    *exp = (int)v;
    return 0;
}

static int oidc_buf_append(char *buf, size_t cap, size_t *off, const char *s) {
    size_t n = strlen(s);
    if (*off + n >= cap) return -1;
    memcpy(buf + *off, s, n);
    *off += n;
    buf[*off] = 0;
    return 0;
}

static int oidc_buf_append_enc(char *buf, size_t cap, size_t *off,
                               const char *s) {
    static const char hx[] = "0123456789ABCDEF";
    const unsigned char *p = (const unsigned char *)s;
    for (; *p; p++) {
        unsigned char c = *p;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
            c == '~') {
            if (*off + 2 >= cap) return -1;
            buf[(*off)++] = (char)c;
        } else {
            if (*off + 4 >= cap) return -1;
            buf[(*off)++] = '%';
            buf[(*off)++] = hx[c >> 4];
            buf[(*off)++] = hx[c & 15];
        }
    }
    buf[*off] = 0;
    return 0;
}

static int oidc_hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int oidc_query_get(const char *query, const char *name,
                          char *out, size_t cap) {
    size_t nl = strlen(name), qlen;
    const char *p;
    if (!query) return 0;
    qlen = strlen(query);
    p = query;
    while ((size_t)(p - query) < qlen) {
        const char *amp = strchr(p, '&');
        size_t seglen = amp ? (size_t)(amp - p) : strlen(p);
        const char *eq = memchr(p, '=', seglen);
        size_t klen = eq ? (size_t)(eq - p) : seglen;
        if (klen == nl && !memcmp(p, name, nl)) {
            const char *v = eq ? eq + 1 : p + seglen;
            size_t vlen = eq ? seglen - klen - 1 : 0;
            size_t o = 0, i = 0;
            while (i < vlen && o + 1 < cap) {
                if (v[i] == '%' && i + 2 < vlen) {
                    int hi = oidc_hexval(v[i + 1]);
                    int lo = oidc_hexval(v[i + 2]);
                    if (hi < 0 || lo < 0) return -1;
                    if (((hi << 4) | lo) == 0) return -1;
                    out[o++] = (char)((hi << 4) | lo);
                    i += 3;
                } else if (v[i] == '+') {
                    out[o++] = ' ';
                    i++;
                } else {
                    out[o++] = v[i++];
                }
            }
            if (i != vlen) return -1;
            out[o] = 0;
            return 1;
        }
        if (!amp) break;
        p = amp + 1;
    }
    return 0;
}

static void oidc_sanitize_redirect(const struct mf_site_cfg *c,
                                   const char *target, char *out, size_t cap) {
    size_t n;
    int ok = 1;
    const char *src;
    if (!c->default_redirect[0] || c->default_redirect[0] != '/') {
        snprintf(out, cap, "/");
        return;
    }
    src = target ? target : c->default_redirect;
    if (src[0] != '/' || src[1] == '/' || src[1] == '\\')
        src = c->default_redirect;
    n = strlen(src);
    if (!n || n >= cap || n > 480) ok = 0;
    if (ok) {
        size_t i;
        for (i = 0; i < n; i++)
            if ((unsigned char)src[i] < 0x20 || src[i] == 0x7f) ok = 0;
    }
    if (!ok) src = c->default_redirect;
    snprintf(out, cap, "%s", src);
}

static int oidc_validate_claims(struct mf_site_cfg *c, const char *pay_json,
                                const char *expected_nonce) {
    const char *endp = pay_json + strlen(pay_json);
    double exp = 0, nbf = 0;
    long now = (long)time(NULL);
    int i;
    if (json_get_number(pay_json, endp, "exp", &exp) != 0) return 0;
    if ((double)now > exp + c->skew) return 0;
    if (json_get_number(pay_json, endp, "nbf", &nbf) == 0) {
        if ((double)now + c->skew < nbf) return 0;
    }
    if (c->issuer[0]) {
        char *iss = json_get_string(pay_json, endp, "iss");
        int ok = iss && !strcmp(iss, c->issuer);
        free(iss);
        if (!ok) return 0;
    }
    {
        const char *aud = c->audience[0] ? c->audience : c->client_id;
        if (aud[0] && !json_aud_matches(pay_json, endp, aud)) return 0;
    }
    if (expected_nonce) {
        char *nonce = json_get_string(pay_json, endp, "nonce");
        int ok = nonce && !strcmp(nonce, expected_nonce);
        free(nonce);
        if (!ok) return 0;
    }
    {
        char *sub = json_get_string(pay_json, endp, "sub");
        int ok = sub && sub[0];
        free(sub);
        if (!ok) return 0;
    }
    for (i = 0; i < c->nreqc; i++) {
        char *v = json_get_string(pay_json, endp, c->reqc[i].claim);
        double nv;
        int ok = 0;
        if (v) {
            ok = !strcmp(v, c->reqc[i].value);
            free(v);
        } else if (json_get_number(pay_json, endp, c->reqc[i].claim,
                                   &nv) == 0) {
            char nb[64];
            snprintf(nb, sizeof(nb), "%.0f", nv);
            ok = !strcmp(nb, c->reqc[i].value);
        }
        if (!ok) return 0;
    }
    return 1;
}

static int oidc_validate_token(struct mf_site_cfg *c, const char *tok,
                               size_t tl, const char *expected_nonce,
                               char **pay_out) {
    const char *p1, *p2, *p3, *end;
    size_t l1, l2, l3;
    unsigned char dec1[8192], dec2[16384];
    long d1, d2;
    char *hdr_json = NULL, *pay_json = NULL;
    int ok = 0;
    if (!tok || tl < 8 || tl > 20000) return 0;
    end = tok + tl;
    p1 = tok;
    p2 = memchr(p1, '.', (size_t)(end - p1));
    if (!p2) return 0;
    p3 = memchr(p2 + 1, '.', (size_t)(end - (p2 + 1)));
    if (!p3) return 0;
    l1 = (size_t)(p2 - p1);
    l2 = (size_t)(p3 - p2 - 1);
    l3 = (size_t)(end - p3 - 1);
    d1 = mf_oidc_b64url_decode(p1, l1, dec1, sizeof(dec1) - 1);
    d2 = mf_oidc_b64url_decode(p2 + 1, l2, dec2, sizeof(dec2) - 1);
    if (d1 <= 0 || d2 <= 0) return 0;
    dec1[d1] = 0;
    dec2[d2] = 0;
    if (verify_jws(c, (const char *)dec1, (size_t)d1,
                   (const char *)dec2, (size_t)d2, tok, (size_t)(p3 - tok),
                   p3 + 1, l3, &hdr_json, &pay_json) == 1 &&
        oidc_validate_claims(c, pay_json, expected_nonce))
        ok = 1;
    if (hdr_json) free(hdr_json);
    if (ok) {
        *pay_out = pay_json;
        return 1;
    }
    if (pay_json) free(pay_json);
    return 0;
}

static void oidc_apply_claims(const mf_host_api *h, struct mf_site_cfg *c,
                              mf_request *req, const char *pay_json) {
    const char *endp = pay_json + strlen(pay_json);
    int i;
    for (i = 0; i < c->nhmap; i++) {
        char *v = json_get_string(pay_json, endp, c->hmap[i].claim);
        if (v) {
            h->req_header_set(req, c->hmap[i].header, v);
            free(v);
        }
    }
    {
        const char *uc = c->user_claim[0] ? c->user_claim : "sub";
        char *u = json_get_string(pay_json, endp, uc);
        if (u) {
            h->req_header_set(req, "X-Auth-User", u);
            free(u);
        }
    }
}

static void oidc_job_free(OidcJob *j) {
    if (!j) return;
    if (j->claims) {
        j->host->wipe(j->claims, strlen(j->claims));
        free(j->claims);
    }
    free(j->form);
    free(j->http_body);
    free(j);
}

static void oidc_async_finish(OidcJob *j, int status, const char *ctype,
                              const char *body, size_t blen) {
    int alive = j->host->req_is_alive(j->req);
    if (alive) {
        j->host->req_respond(j->req, status, ctype, body, blen);
        j->host->req_resume(j->req, MF_FLOW_DENY);
    } else {
        j->host->req_resume(j->req, MF_FLOW_CONTINUE);
    }
    oidc_job_free(j);
}

static void oidc_async_continue(OidcJob *j, mf_flow flow) {
    if (j->host->req_is_alive(j->req))
        j->host->req_resume(j->req, flow);
    else
        j->host->req_resume(j->req, MF_FLOW_CONTINUE);
    oidc_job_free(j);
}

static void oidc_sync_finish(OidcJob *j, int status, const char *ctype,
                             const char *body, size_t blen) {
    j->host->req_respond(j->req, status, ctype, body, blen);
    oidc_job_free(j);
}

static void oidc_state_set_cb(void *ud, int ok) {
    OidcJob *j = (OidcJob *)ud;
    struct mf_site_cfg *c = j->c;
    const mf_host_api *h = j->host;
    char url[8192], plain[256], *cookie = NULL;
    size_t off = 0;
    if (!ok) {
        oidc_add_cookie(h, j->req, c->state_cookie, NULL, 0);
        oidc_async_finish(j, 503, "text/plain; charset=utf-8",
                          "OIDC session store unavailable\n", sizeof("OIDC session store unavailable\n") - 1);
        return;
    }
    if (oidc_buf_append(url, sizeof(url), &off, c->authorize_url) ||
        oidc_buf_append(url, sizeof(url), &off,
                        strchr(c->authorize_url, '?') ? "&" : "?") ||
        oidc_buf_append(url, sizeof(url), &off,
                        "response_type=code&client_id=") ||
        oidc_buf_append_enc(url, sizeof(url), &off, c->client_id) ||
        oidc_buf_append(url, sizeof(url), &off, "&redirect_uri=") ||
        oidc_buf_append_enc(url, sizeof(url), &off, c->redirect_uri) ||
        oidc_buf_append(url, sizeof(url), &off, "&scope=") ||
        oidc_buf_append_enc(url, sizeof(url), &off, c->scopes) ||
        oidc_buf_append(url, sizeof(url), &off, "&state=") ||
        oidc_buf_append_enc(url, sizeof(url), &off, j->state_id) ||
        oidc_buf_append(url, sizeof(url), &off, "&nonce=") ||
        oidc_buf_append_enc(url, sizeof(url), &off, j->nonce) ||
        oidc_buf_append(url, sizeof(url), &off, "&code_challenge=") ||
        oidc_buf_append_enc(url, sizeof(url), &off, j->challenge) ||
        oidc_buf_append(url, sizeof(url), &off,
                        "&code_challenge_method=S256")) {
        oidc_add_cookie(h, j->req, c->state_cookie, NULL, 0);
        oidc_async_finish(j, 500, "text/plain; charset=utf-8",
                          "OIDC authorize URL too long\n", sizeof("OIDC authorize URL too long\n") - 1);
        return;
    }
    snprintf(plain, sizeof(plain), "%s|%d", j->state_id, j->exp);
    cookie = oidc_cookie_seal((Ctx *)j->mod, c, plain, strlen(plain));
    if (!cookie) {
        oidc_add_cookie(h, j->req, c->state_cookie, NULL, 0);
        oidc_async_finish(j, 500, "text/plain; charset=utf-8",
                          "OIDC cookie encryption failed\n", sizeof("OIDC cookie encryption failed\n") - 1);
        return;
    }
    h->req_response_header(j->req, "Location", url);
    h->req_response_header(j->req, "Cache-Control", "no-store");
    oidc_add_cookie(h, j->req, c->state_cookie, cookie, OIDC_STATE_TTL);
    oidc_add_cookie(h, j->req, c->session_cookie, NULL, 0);
    free(cookie);
    oidc_async_finish(j, 302, "text/html; charset=utf-8", "", 0);
}

static int oidc_initiate_login(OidcJob *j) {
    struct mf_site_cfg *c = j->c;
    const mf_host_api *h = j->host;
    unsigned char digest[32];
    char record[1024], *rb64;
    size_t n = 0;
    int k;
    if (!j->redirect[0])
        oidc_sanitize_redirect(c, NULL, j->redirect, sizeof(j->redirect));
    if (oidc_random_token(h, j->state_id, sizeof(j->state_id), 32) != 0 ||
        oidc_random_token(h, j->nonce, sizeof(j->nonce), 32) != 0 ||
        oidc_random_token(h, j->verifier, sizeof(j->verifier), 32) != 0)
        return -1;
    if (h->sha256(j->verifier, strlen(j->verifier), digest) != 0) return -1;
    n = h->b64url_encode(digest, 32, j->challenge, sizeof(j->challenge));
    if (!n) return -1;
    while (n && j->challenge[n - 1] == '=') j->challenge[--n] = 0;
    rb64 = oidc_b64url_dup(h, j->redirect, strlen(j->redirect));
    if (!rb64) return -1;
    j->exp = (int)time(NULL) + OIDC_STATE_TTL;
    k = snprintf(record, sizeof(record), "v1|%s|%s|%s|%d", j->nonce,
                 j->verifier, rb64, j->exp);
    free(rb64);
    if (k <= 0 || (size_t)k >= sizeof(record)) return -1;
    k = snprintf(j->state_key, sizeof(j->state_key), "oidc:state:%s",
                 j->state_id);
    if (k <= 0 || (size_t)k >= sizeof(j->state_key)) return -1;
    if (h->session_set(j->mod, j->state_key, strlen(j->state_key),
                       (const unsigned char *)record, strlen(record),
                       OIDC_STATE_TTL, oidc_state_set_cb, j) != 0)
        return -1;
    return 0;
}

static int oidc_parse_state_record(const mf_host_api *h, const char *rec,
                                   OidcJob *j) {
    char buf[1024];
    char *f[5];
    int nf = 0, k;
    char *p;
    size_t rlen = strlen(rec);
    if (!rlen || rlen >= sizeof(buf)) return -1;
    memcpy(buf, rec, rlen + 1);
    p = buf;
    while (nf < 5) {
        char *bar = strchr(p, '|');
        f[nf++] = p;
        if (!bar) break;
        *bar = 0;
        p = bar + 1;
    }
    if (nf != 5 || strcmp(f[0], "v1")) return -1;
    {
        char *end = NULL;
        long exp = strtol(f[4], &end, 10);
        if (!end || *end || exp <= (long)time(NULL) ||
            exp > (long)time(NULL) + 3600)
            return -1;
    }
    if (!f[1][0] || !f[2][0]) return -1;
    if (strlen(f[1]) >= sizeof(j->nonce) ||
        strlen(f[2]) >= sizeof(j->verifier))
        return -1;
    snprintf(j->nonce, sizeof(j->nonce), "%s", f[1]);
    snprintf(j->verifier, sizeof(j->verifier), "%s", f[2]);
    {
        unsigned char raw[512];
        long rn = h->b64url_decode(f[3], strlen(f[3]), raw, sizeof(raw) - 1);
        if (rn <= 0) return -1;
        raw[rn] = 0;
        if (raw[0] != '/' || raw[1] == '/' || raw[1] == '\\') return -1;
        for (k = 1; k < rn; k++)
            if (raw[k] < 0x20 || raw[k] == 0x7f) return -1;
        if (rn >= (long)sizeof(j->redirect)) return -1;
        memcpy(j->redirect, raw, (size_t)rn + 1);
    }
    return 0;
}

static void oidc_token_work(void *arg) {
    OidcJob *j = (OidcJob *)arg;
    const mf_host_api *h = j->host;
    const char *hdrs[2] = {"Content-Type: application/x-www-form-urlencoded",
                           "Accept: application/json"};
    mf_http_response resp;
    mf_error err;
    memset(&resp, 0, sizeof(resp));
    memset(&err, 0, sizeof(err));
    j->http_status = 0;
    if (h->http_request("POST", j->token_url, hdrs, 2, j->form,
                        strlen(j->form), OIDC_HTTP_TIMEOUT_MS, &resp,
                        &err) == MF_STATUS_OK) {
        j->http_status = resp.status;
        if (resp.body && resp.body_len && resp.body_len <= 65536) {
            j->http_body = malloc(resp.body_len + 1);
            if (j->http_body) {
                memcpy(j->http_body, resp.body, resp.body_len);
                j->http_body[resp.body_len] = 0;
                j->http_body_len = resp.body_len;
            }
        }
        h->http_response_free(&resp);
    }
}

static void oidc_session_set_cb(void *ud, int ok) {
    OidcJob *j = (OidcJob *)ud;
    struct mf_site_cfg *c = j->c;
    const mf_host_api *h = j->host;
    char plain[256], *cookie;
    if (!ok) {
        oidc_add_cookie(h, j->req, c->state_cookie, NULL, 0);
        oidc_async_finish(j, 503, "text/plain; charset=utf-8",
                          "OIDC session store unavailable\n", sizeof("OIDC session store unavailable\n") - 1);
        return;
    }
    snprintf(plain, sizeof(plain), "%s|%d", j->sid, j->exp);
    cookie = oidc_cookie_seal((Ctx *)j->mod, c, plain, strlen(plain));
    if (!cookie) {
        oidc_async_finish(j, 500, "text/plain; charset=utf-8",
                          "OIDC cookie encryption failed\n", sizeof("OIDC cookie encryption failed\n") - 1);
        return;
    }
    h->req_response_header(j->req, "Location", j->redirect);
    h->req_response_header(j->req, "Cache-Control", "no-store");
    oidc_add_cookie(h, j->req, c->session_cookie, cookie, c->session_ttl);
    oidc_add_cookie(h, j->req, c->state_cookie, NULL, 0);
    free(cookie);
    oidc_async_finish(j, 302, "text/html; charset=utf-8", "", 0);
}

static void oidc_token_done(void *ud) {
    OidcJob *j = (OidcJob *)ud;
    struct mf_site_cfg *c = j->c;
    const mf_host_api *h = j->host;
    char *idtok;
    int k;
    if (j->http_status != 200 || !j->http_body) {
        oidc_add_cookie(h, j->req, c->state_cookie, NULL, 0);
        oidc_async_finish(j, 502, "text/plain; charset=utf-8",
                          "OIDC token exchange failed\n", sizeof("OIDC token exchange failed\n") - 1);
        return;
    }
    idtok = json_get_string(j->http_body, j->http_body + j->http_body_len,
                            "id_token");
    if (!idtok) {
        oidc_add_cookie(h, j->req, c->state_cookie, NULL, 0);
        oidc_async_finish(j, 502, "text/plain; charset=utf-8",
                          "OIDC token response missing id_token\n", sizeof("OIDC token response missing id_token\n") - 1);
        return;
    }
    if (!oidc_validate_token(c, idtok, strlen(idtok), j->nonce, &j->claims)) {
        free(idtok);
        oidc_add_cookie(h, j->req, c->state_cookie, NULL, 0);
        oidc_async_finish(j, 401, "text/plain; charset=utf-8",
                          "OIDC authentication failed\n", sizeof("OIDC authentication failed\n") - 1);
        return;
    }
    free(idtok);
    if (oidc_random_token(h, j->sid, sizeof(j->sid), 32) != 0) {
        oidc_async_finish(j, 500, "text/plain; charset=utf-8",
                          "OIDC session generation failed\n", sizeof("OIDC session generation failed\n") - 1);
        return;
    }
    k = snprintf(j->sess_key, sizeof(j->sess_key), "oidc:sess:%s", j->sid);
    if (k <= 0 || (size_t)k >= sizeof(j->sess_key)) {
        oidc_async_finish(j, 500, "text/plain; charset=utf-8",
                          "OIDC session key error\n", sizeof("OIDC session key error\n") - 1);
        return;
    }
    j->exp = (int)time(NULL) + c->session_ttl;
    if (h->session_set(j->mod, j->sess_key, strlen(j->sess_key),
                       (const unsigned char *)j->claims, strlen(j->claims),
                       (uint32_t)c->session_ttl, oidc_session_set_cb, j) != 0) {
        oidc_async_finish(j, 503, "text/plain; charset=utf-8",
                          "OIDC session store unavailable\n", sizeof("OIDC session store unavailable\n") - 1);
    }
}

static void oidc_session_get_cb(void *ud, int found,
                                const unsigned char *value, size_t vlen) {
    OidcJob *j = (OidcJob *)ud;
    struct mf_site_cfg *c = j->c;
    const mf_host_api *h = j->host;
    if (found == 1 && value && vlen && vlen < 16384) {
        char *claims = malloc(vlen + 1);
        if (claims) {
            memcpy(claims, value, vlen);
            claims[vlen] = 0;
            if (oidc_validate_claims(c, claims, NULL)) {
                oidc_apply_claims(h, c, j->req, claims);
                free(claims);
                oidc_async_continue(j, MF_FLOW_MODIFIED);
                return;
            }
            free(claims);
        }
    }
    if (found < 0) {
        oidc_async_finish(j, 503, "text/plain; charset=utf-8",
                          "OIDC session store unavailable\n", sizeof("OIDC session store unavailable\n") - 1);
        return;
    }
    if (oidc_initiate_login(j) != 0) {
        oidc_async_finish(j, 503, "text/plain; charset=utf-8",
                          "OIDC session store unavailable\n", sizeof("OIDC session store unavailable\n") - 1);
    }
}

static void oidc_state_delete_cb(void *ud, int ok) {
    OidcJob *j = (OidcJob *)ud;
    struct mf_site_cfg *c = j->c;
    const mf_host_api *h = j->host;
    char *form;
    size_t cap = 8192, off = 0;
    int n;
    if (!ok) {
        oidc_add_cookie(h, j->req, c->state_cookie, NULL, 0);
        oidc_async_finish(j, 503, "text/plain; charset=utf-8",
                          "OIDC session store unavailable\n", sizeof("OIDC session store unavailable\n") - 1);
        return;
    }
    form = malloc(cap);
    if (!form) {
        oidc_async_finish(j, 500, "text/plain; charset=utf-8",
                          "OIDC allocation failed\n", sizeof("OIDC allocation failed\n") - 1);
        return;
    }
    form[0] = 0;
    if (oidc_buf_append(form, cap, &off,
                        "grant_type=authorization_code&code=") ||
        oidc_buf_append_enc(form, cap, &off, j->code) ||
        oidc_buf_append(form, cap, &off, "&redirect_uri=") ||
        oidc_buf_append_enc(form, cap, &off, c->redirect_uri) ||
        oidc_buf_append(form, cap, &off, "&client_id=") ||
        oidc_buf_append_enc(form, cap, &off, c->client_id) ||
        oidc_buf_append(form, cap, &off, "&code_verifier=") ||
        oidc_buf_append_enc(form, cap, &off, j->verifier) ||
        (c->client_secret[0] &&
         (oidc_buf_append(form, cap, &off, "&client_secret=") ||
          oidc_buf_append_enc(form, cap, &off, c->client_secret)))) {
        free(form);
        oidc_add_cookie(h, j->req, c->state_cookie, NULL, 0);
        oidc_async_finish(j, 500, "text/plain; charset=utf-8",
                          "OIDC token request too long\n", sizeof("OIDC token request too long\n") - 1);
        return;
    }
    j->form = form;
    n = snprintf(j->token_url, sizeof(j->token_url), "%s", c->token_url);
    if (n <= 0 || (size_t)n >= sizeof(j->token_url)) {
        oidc_async_finish(j, 500, "text/plain; charset=utf-8",
                          "OIDC token URL error\n", sizeof("OIDC token URL error\n") - 1);
        return;
    }
    if (h->async_submit(j->mod, oidc_token_work, oidc_token_done, j) != 0) {
        oidc_async_finish(j, 502, "text/plain; charset=utf-8",
                          "OIDC token exchange unavailable\n", sizeof("OIDC token exchange unavailable\n") - 1);
    }
}

static void oidc_state_get_cb(void *ud, int found,
                              const unsigned char *value, size_t vlen) {
    OidcJob *j = (OidcJob *)ud;
    struct mf_site_cfg *c = j->c;
    const mf_host_api *h = j->host;
    char rec[1024];
    if (found != 1 || !value || !vlen || vlen >= sizeof(rec)) {
        oidc_add_cookie(h, j->req, c->state_cookie, NULL, 0);
        oidc_async_finish(j, 400, "text/plain; charset=utf-8",
                          "OIDC invalid or expired state\n", sizeof("OIDC invalid or expired state\n") - 1);
        return;
    }
    memcpy(rec, value, vlen);
    rec[vlen] = 0;
    if (oidc_parse_state_record(h, rec, j) != 0) {
        oidc_add_cookie(h, j->req, c->state_cookie, NULL, 0);
        oidc_async_finish(j, 400, "text/plain; charset=utf-8",
                          "OIDC invalid or expired state\n", sizeof("OIDC invalid or expired state\n") - 1);
        return;
    }
    if (h->session_delete(j->mod, j->state_key, strlen(j->state_key),
                          oidc_state_delete_cb, j) != 0) {
        oidc_add_cookie(h, j->req, c->state_cookie, NULL, 0);
        oidc_async_finish(j, 503, "text/plain; charset=utf-8",
                          "OIDC session store unavailable\n", sizeof("OIDC session store unavailable\n") - 1);
    }
}

static void oidc_logout_delete_cb(void *ud, int ok) {
    OidcJob *j = (OidcJob *)ud;
    const mf_host_api *h = j->host;
    oidc_add_cookie(h, j->req, j->c->session_cookie, NULL, 0);
    h->req_response_header(j->req, "Cache-Control", "no-store");
    if (!ok) {
        oidc_async_finish(j, 503, "text/plain; charset=utf-8",
                          "OIDC session store unavailable\n", sizeof("OIDC session store unavailable\n") - 1);
        return;
    }
    h->req_response_header(j->req, "Location", j->c->default_redirect);
    oidc_async_finish(j, 302, "text/html; charset=utf-8", "", 0);
}

static mf_flow on_browser_request(Ctx *ctx, struct mf_site_cfg *c,
                                  mf_request *req) {
    const mf_host_api *h = ctx->host;
    const char *path = h->req_path(req);
    const char *query = h->req_query(req);
    OidcJob *j;
    char cookie[2048], id[128];
    int cr, exp, i;
    if (!path) path = "/";
    j = calloc(1, sizeof(*j));
    if (!j) {
        {
            static const char msg[] = "OIDC allocation failed\n";
            h->req_respond(req, 500, "text/plain; charset=utf-8", msg,
                           sizeof(msg) - 1);
        }
        return MF_FLOW_DENY;
    }
    j->host = h;
    j->mod = (mf_module *)ctx;
    j->c = c;
    j->req = req;
    if (!strcmp(path, c->logout_path)) {
        cr = oidc_get_cookie(h, req, c->session_cookie, cookie, sizeof(cookie));
        if (cr == 1) {
            char *p = oidc_cookie_open(ctx, c, cookie, strlen(cookie));
            if (p) {
                if (oidc_parse_exp_value(p, id, sizeof(id), &exp) == 0 &&
                    exp > (int)time(NULL)) {
                    snprintf(j->sess_key, sizeof(j->sess_key),
                             "oidc:sess:%s", id);
                    h->wipe(p, strlen(p));
                    free(p);
                    if (h->session_delete(j->mod, j->sess_key,
                                          strlen(j->sess_key),
                                          oidc_logout_delete_cb, j) == 0)
                        return MF_FLOW_PAUSE;
                    free(j);
                    h->req_response_header(req, "Location", c->default_redirect);
                    h->req_response_header(req, "Cache-Control", "no-store");
                    oidc_add_cookie(h, req, c->session_cookie, NULL, 0);
                    h->req_respond(req, 302, "text/html; charset=utf-8", "", 0);
                    return MF_FLOW_DENY;
                }
                h->wipe(p, strlen(p));
                free(p);
            }
        }
        h->req_response_header(req, "Location", c->default_redirect);
        h->req_response_header(req, "Cache-Control", "no-store");
        oidc_add_cookie(h, req, c->session_cookie, NULL, 0);
        oidc_sync_finish(j, 302, "text/html; charset=utf-8", "", 0);
        return MF_FLOW_DENY;
    }
    if (!strcmp(path, c->callback_path)) {
        char code[1024], state[128], errtmp[256];
        int qe, qc, qs;
        errtmp[0] = 0;
        qe = oidc_query_get(query, "error", errtmp, sizeof(errtmp));
        if (qe != 0) {
            oidc_add_cookie(h, req, c->state_cookie, NULL, 0);
            oidc_sync_finish(j, 400, "text/plain; charset=utf-8",
                             "OIDC authorization error\n", sizeof("OIDC authorization error\n") - 1);
            return MF_FLOW_DENY;
        }
        code[0] = state[0] = 0;
        qc = oidc_query_get(query, "code", code, sizeof(code));
        qs = oidc_query_get(query, "state", state, sizeof(state));
        if (qc != 1 || qs != 1 || !code[0] || !state[0]) {
            oidc_add_cookie(h, req, c->state_cookie, NULL, 0);
            oidc_sync_finish(j, 400, "text/plain; charset=utf-8",
                             "OIDC invalid callback request\n", sizeof("OIDC invalid callback request\n") - 1);
            return MF_FLOW_DENY;
        }
        cr = oidc_get_cookie(h, req, c->state_cookie, cookie, sizeof(cookie));
        if (cr != 1) {
            oidc_add_cookie(h, req, c->state_cookie, NULL, 0);
            oidc_sync_finish(j, 400, "text/plain; charset=utf-8",
                             "OIDC missing state cookie\n", sizeof("OIDC missing state cookie\n") - 1);
            return MF_FLOW_DENY;
        }
        {
            char *p = oidc_cookie_open(ctx, c, cookie, strlen(cookie));
            if (!p) {
                oidc_add_cookie(h, req, c->state_cookie, NULL, 0);
                oidc_sync_finish(j, 400, "text/plain; charset=utf-8",
                                 "OIDC invalid state cookie\n", sizeof("OIDC invalid state cookie\n") - 1);
                return MF_FLOW_DENY;
            }
            if (oidc_parse_exp_value(p, id, sizeof(id), &exp) != 0 ||
                exp <= (int)time(NULL) ||
                !oidc_ct_equal(id, strlen(id), state, strlen(state))) {
                h->wipe(p, strlen(p));
                free(p);
                oidc_add_cookie(h, req, c->state_cookie, NULL, 0);
                oidc_sync_finish(j, 400, "text/plain; charset=utf-8",
                                 "OIDC state mismatch\n", sizeof("OIDC state mismatch\n") - 1);
                return MF_FLOW_DENY;
            }
            h->wipe(p, strlen(p));
            free(p);
        }
        snprintf(j->state_id, sizeof(j->state_id), "%s", state);
        snprintf(j->state_key, sizeof(j->state_key), "oidc:state:%s", state);
        snprintf(j->code, sizeof(j->code), "%s", code);
        if (h->session_get(j->mod, j->state_key, strlen(j->state_key),
                           oidc_state_get_cb, j) != 0) {
            oidc_sync_finish(j, 503, "text/plain; charset=utf-8",
                             "OIDC session store unavailable\n", sizeof("OIDC session store unavailable\n") - 1);
            return MF_FLOW_DENY;
        }
        return MF_FLOW_PAUSE;
    }
    for (i = 0; i < c->nallow; i++)
        if (!strncmp(path, c->allow_path[i], strlen(c->allow_path[i]))) {
            oidc_job_free(j);
            return MF_FLOW_CONTINUE;
        }
    if (!strcmp(path, c->login_path)) {
        oidc_sanitize_redirect(c, NULL, j->redirect, sizeof(j->redirect));
        if (oidc_initiate_login(j) != 0) {
            oidc_sync_finish(j, 503, "text/plain; charset=utf-8",
                             "OIDC session store unavailable\n", sizeof("OIDC session store unavailable\n") - 1);
            return MF_FLOW_DENY;
        }
        return MF_FLOW_PAUSE;
    }
    oidc_sanitize_redirect(c, h->req_target(req), j->redirect,
                           sizeof(j->redirect));
    cr = oidc_get_cookie(h, req, c->session_cookie, cookie, sizeof(cookie));
    if (cr == 1) {
        char *p = oidc_cookie_open(ctx, c, cookie, strlen(cookie));
        if (p) {
            if (oidc_parse_exp_value(p, id, sizeof(id), &exp) == 0 &&
                exp > (int)time(NULL)) {
                snprintf(j->sid, sizeof(j->sid), "%s", id);
                snprintf(j->sess_key, sizeof(j->sess_key), "oidc:sess:%s", id);
                h->wipe(p, strlen(p));
                free(p);
                if (h->session_get(j->mod, j->sess_key, strlen(j->sess_key),
                                   oidc_session_get_cb, j) == 0)
                    return MF_FLOW_PAUSE;
                oidc_sync_finish(j, 503, "text/plain; charset=utf-8",
                                 "OIDC session store unavailable\n", sizeof("OIDC session store unavailable\n") - 1);
                return MF_FLOW_DENY;
            }
            h->wipe(p, strlen(p));
            free(p);
        }
    }
    if (oidc_initiate_login(j) != 0) {
        oidc_sync_finish(j, 503, "text/plain; charset=utf-8",
                         "OIDC session store unavailable\n", sizeof("OIDC session store unavailable\n") - 1);
        return MF_FLOW_DENY;
    }
    return MF_FLOW_PAUSE;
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
    if (c->browser) return on_browser_request(ctx, c, req);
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
        ctx->host->req_response_header(req, "WWW-Authenticate", "Bearer realm=\"arremon\"");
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
    if (!host || !host->session_get || !host->session_set ||
        !host->session_delete || !host->async_submit || !host->req_resume ||
        !host->req_is_alive || !host->req_response_header ||
        !host->http_request || !host->http_response_free || !host->rand_bytes ||
        !host->b64url_encode || !host->b64url_decode || !host->sha256) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "oidc: host API too old (needs ABI v1.11 session/async APIs)");
        free(ctx);
        return MF_STATUS_ERR;
    }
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
    .id = "org.arremon.oidc", .name = "oidc", .version = "1.0.0",
    .description = "OIDC/JWT bearer validation and browser Authorization Code + PKCE flow",
    .license = "Apache-2.0", .init = mod_init, .shutdown = mod_shutdown
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
