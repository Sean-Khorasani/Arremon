/* Built-in ACME (RFC 8555) HTTP-01 client.
 *
 * Command: minnow --acme-issue <directory-url> <domain> <challenge-webroot>
 *                         <cert-out> <key-out> [account-key.pem]
 *
 * Flow: directory discovery, account creation (ES256 JWS, JWK), order,
 * http-01 challenge (token written into the webroot served by Minnow's
 * acme_challenge_dir), authorization polling, CSR finalization and
 * certificate download. The account key is ECDSA P-256 and persisted in
 * [account-key.pem] (default <cert-out>.account.pem) for reuse.
 *
 * Requires an OpenSSL build (TLS_BACKEND=openssl). Environment:
 *   MF_ACME_INSECURE=1   do not verify the ACME server TLS certificate
 *   MF_ACME_CA=<file>    PEM CA bundle used to verify the ACME server
 */
#include "acme_client.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef MF_ACME_OPENSSL

int acme_issue_main(int argc, char **argv) {
    (void)argc; (void)argv;
    fprintf(stderr, "minnow: --acme-issue needs an OpenSSL build "
                    "(make TLS_BACKEND=openssl)\n");
    return 2;
}

#else

#include <errno.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

typedef struct {
    int status;
    char *body;
    size_t body_len;
    char nonce[256];
    char location[768];
} AcmeResp;

/* ---------- small helpers ---------- */

static char *b64url_enc(const unsigned char *in, size_t len) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t olen = ((len + 2) / 3) * 4;
    char *out = malloc(olen + 1);
    size_t i = 0, o = 0;
    if (!out) return NULL;
    while (i + 2 < len) {
        unsigned v = ((unsigned)in[i] << 16) | ((unsigned)in[i + 1] << 8) |
                     in[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
        out[o++] = tbl[v & 63];
        i += 3;
    }
    if (i < len) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < len) v |= (unsigned)in[i + 1] << 8;
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        if (i + 1 < len) out[o++] = tbl[(v >> 6) & 63];
    }
    out[o] = 0;
    return out;
}

static int json_find_str(const char *json, const char *from, const char *key,
                         char *out, size_t cap) {
    char pat[128];
    const char *p, *q, *e;
    size_t n = 0;
    if (!json || !key) return -1;
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(from ? from : json, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != ':') return -1;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '"') return -1;
    p++;
    e = p;
    while (*e && *e != '"') {
        if (*e == '\\' && e[1]) e++;
        e++;
    }
    if (!*e) return -1;
    n = (size_t)(e - p);
    if (n >= cap) n = cap - 1;
    q = p;
    for (size_t i = 0; i < n; i++) {
        if (q[i] == '\\' && i + 1 < n) i++;
        out[i] = q[i];
    }
    out[n] = 0;
    return 0;
}

static int mkdirs_for(const char *file) {
    char tmp[1024];
    char *p;
    snprintf(tmp, sizeof(tmp), "%s", file);
    p = strrchr(tmp, '/');
    if (!p) return 0;
    *p = 0;
    for (p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = 0;
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    mkdir(tmp, 0755);
    return 0;
}

static int write_file_mode(const char *path, const void *data, size_t len,
                           int mode) {
    FILE *f;
    mkdirs_for(path);
    f = fopen(path, "wb");
    if (!f) return -1;
    if (len && fwrite(data, 1, len, f) != len) {
        fclose(f);
        return -1;
    }
    fclose(f);
    chmod(path, mode);
    return 0;
}

/* ---------- HTTP(S) client ---------- */

static int acme_http(const char *url, const char *method, const char *body,
                     size_t body_len, const char *content_type,
                     const char *accept, AcmeResp *resp) {
    const char *p;
    char host[256], port[16] = "443", path[1024], authority[300];
    const char *slash, *colon;
    int use_tls = 1, fd = -1, rc = -1;
    struct addrinfo hints, *ai = NULL, *res = NULL;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    char reqhdr[2048];
    int hn;
    char *raw = NULL;
    size_t raw_cap = 0, raw_len = 0;
    memset(resp, 0, sizeof(*resp));
    if (!strncmp(url, "https://", 8)) {
        p = url + 8;
        strcpy(port, "443");
    } else if (!strncmp(url, "http://", 7)) {
        p = url + 7;
        use_tls = 0;
        strcpy(port, "80");
    } else {
        return -1;
    }
    slash = strchr(p, '/');
    if (slash) {
        size_t hl = (size_t)(slash - p);
        if (hl == 0 || hl >= sizeof(host)) return -1;
        memcpy(host, p, hl);
        host[hl] = 0;
        snprintf(path, sizeof(path), "%s", slash);
    } else {
        if (strlen(p) >= sizeof(host)) return -1;
        strcpy(host, p);
        strcpy(path, "/");
    }
    snprintf(authority, sizeof(authority), "%s", host);
    colon = strrchr(host, ':');
    if (colon && strchr(colon, ':') == colon) {
        size_t pl = strlen(colon + 1);
        if (pl == 0 || pl >= sizeof(port)) return -1;
        memcpy(port, colon + 1, pl + 1);
        ((char *)colon)[0] = 0;
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0) return -1;
    for (ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, 0);
        if (fd < 0) continue;
        {
            struct timeval tv = { 10, 0 };
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        }
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return -1;
    if (use_tls) {
        const char *insecure = getenv("MF_ACME_INSECURE");
        const char *cafile = getenv("MF_ACME_CA");
        ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) goto done;
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        if (insecure && !strcmp(insecure, "1")) {
            SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
        } else {
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
            if (cafile && cafile[0]) SSL_CTX_load_verify_locations(ctx, cafile, NULL);
            else SSL_CTX_set_default_verify_paths(ctx);
        }
        ssl = SSL_new(ctx);
        if (!ssl) goto done;
        SSL_set_tlsext_host_name(ssl, host);
        SSL_set_fd(ssl, fd);
        if (SSL_connect(ssl) != 1) goto done;
    }
    hn = snprintf(reqhdr, sizeof(reqhdr),
                  "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n"
                  "User-Agent: minnow-acme/1\r\n",
                  method, path, authority);
    if (hn <= 0 || (size_t)hn >= sizeof(reqhdr)) goto done;
    if (content_type && content_type[0])
        hn += snprintf(reqhdr + hn, sizeof(reqhdr) - (size_t)hn,
                       "Content-Type: %s\r\n", content_type);
    if (accept && accept[0])
        hn += snprintf(reqhdr + hn, sizeof(reqhdr) - (size_t)hn,
                       "Accept: %s\r\n", accept);
    if (body && body_len)
        hn += snprintf(reqhdr + hn, sizeof(reqhdr) - (size_t)hn,
                       "Content-Length: %zu\r\n", body_len);
    hn += snprintf(reqhdr + hn, sizeof(reqhdr) - (size_t)hn, "\r\n");
    if (hn <= 0 || (size_t)hn >= sizeof(reqhdr)) goto done;
    {
        size_t off = 0;
        while (off < (size_t)hn) {
            int w = use_tls ? SSL_write(ssl, reqhdr + off, (int)((size_t)hn - off))
                            : (int)send(fd, reqhdr + off, (size_t)hn - off, 0);
            if (w <= 0) goto done;
            off += (size_t)w;
        }
        off = 0;
        while (body && off < body_len) {
            int w = use_tls ? SSL_write(ssl, body + off, (int)(body_len - off))
                            : (int)send(fd, body + off, body_len - off, 0);
            if (w <= 0) goto done;
            off += (size_t)w;
        }
    }
    for (;;) {
        ssize_t n;
        if (raw_len + 8192 > raw_cap) {
            char *nb;
            size_t nc = raw_cap ? raw_cap * 2 : 16384;
            if (nc > (8u << 20)) break;
            nb = realloc(raw, nc);
            if (!nb) break;
            raw = nb;
            raw_cap = nc;
        }
        n = use_tls ? SSL_read(ssl, raw + raw_len, (int)(raw_cap - raw_len))
                    : recv(fd, raw + raw_len, raw_cap - raw_len, 0);
        if (n <= 0) break;
        raw_len += (size_t)n;
    }
    if (!raw || raw_len < 12) goto done;
    {
        char *hdr_end = NULL, *h;
        char *line;
        size_t i;
        for (i = 0; i + 3 < raw_len; i++)
            if (raw[i] == '\r' && raw[i + 1] == '\n' &&
                raw[i + 2] == '\r' && raw[i + 3] == '\n') {
                hdr_end = raw + i;
                break;
            }
        if (!hdr_end) goto done;
        if (sscanf(raw, "HTTP/%*s %d", &resp->status) != 1) goto done;
        line = memchr(raw, '\n', (size_t)(hdr_end - raw));
        while (line && line < hdr_end) {
            char *next = memchr(line + 1, '\n',
                                (size_t)(hdr_end - line));
            char *e = next ? next : hdr_end;
            size_t ll = (size_t)(e - (line + 1));
            while (ll && (line[1 + ll - 1] == '\r' ||
                          line[1 + ll - 1] == ' ' || line[1 + ll - 1] == '\t'))
                ll--;
            h = line + 1;
            if (ll > 13 && !strncasecmp(h, "replay-nonce:", 13)) {
                const char *v = h + 13;
                size_t vl = ll - 13;
                while (vl && (*v == ' ' || *v == '\t')) { v++; vl--; }
                if (vl >= sizeof(resp->nonce)) vl = sizeof(resp->nonce) - 1;
                memcpy(resp->nonce, v, vl);
                resp->nonce[vl] = 0;
            } else if (ll > 9 && !strncasecmp(h, "location:", 9)) {
                const char *v = h + 9;
                size_t vl = ll - 9;
                while (vl && (*v == ' ' || *v == '\t')) { v++; vl--; }
                if (vl >= sizeof(resp->location)) vl = sizeof(resp->location) - 1;
                memcpy(resp->location, v, vl);
                resp->location[vl] = 0;
            }
            line = next;
        }
        {
            size_t blen = (size_t)(raw + raw_len - (hdr_end + 4));
            resp->body = malloc(blen + 1);
            if (!resp->body) goto done;
            memcpy(resp->body, hdr_end + 4, blen);
            resp->body[blen] = 0;
            resp->body_len = blen;
        }
    }
    rc = 0;
done:
    if (getenv("MF_ACME_DEBUG"))
        fprintf(stderr, "acme-debug: %s %s -> rc=%d status=%d body=%zu nonce=%s loc=%s\n",
                method, url, rc, resp->status, resp->body_len,
                resp->nonce, resp->location);
    if (ssl) SSL_free(ssl);
    if (ctx) SSL_CTX_free(ctx);
    if (fd >= 0) close(fd);
    free(raw);
    if (rc != 0) {
        free(resp->body);
        resp->body = NULL;
    }
    return rc;
}

/* ---------- JWS / keys ---------- */

static EVP_PKEY *gen_ec_p256(void) {
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    EVP_PKEY *key = NULL;
    if (!pctx) return NULL;
    if (EVP_PKEY_keygen_init(pctx) != 1 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) != 1 ||
        EVP_PKEY_keygen(pctx, &key) != 1)
        key = NULL;
    EVP_PKEY_CTX_free(pctx);
    return key;
}

static EVP_PKEY *load_or_create_key(const char *path) {
    FILE *f = fopen(path, "r");
    EVP_PKEY *key = NULL;
    if (f) {
        key = PEM_read_PrivateKey(f, NULL, NULL, NULL);
        fclose(f);
        if (key) return key;
    }
    key = gen_ec_p256();
    if (!key) return NULL;
    mkdirs_for(path);
    f = fopen(path, "w");
    if (!f) { EVP_PKEY_free(key); return NULL; }
    if (!PEM_write_PrivateKey(f, key, NULL, NULL, 0, NULL, NULL)) {
        fclose(f);
        EVP_PKEY_free(key);
        return NULL;
    }
    fclose(f);
    chmod(path, 0600);
    return key;
}

/* Returns JWK JSON and (optionally) the RFC 7638 thumbprint (base64url). */
static char *jwk_build(EVP_PKEY *key, char **thumb_out) {
    BIGNUM *x = NULL, *y = NULL;
    unsigned char xb[32], yb[32];
    char *xs = NULL, *ys = NULL, *json = NULL;
    unsigned char dig[32];
    unsigned int dlen = 0;
    char canon[512];
    if (EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_X, &x) != 1 ||
        EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_Y, &y) != 1 ||
        BN_bn2binpad(x, xb, 32) != 32 || BN_bn2binpad(y, yb, 32) != 32) {
        BN_free(x); BN_free(y);
        return NULL;
    }
    BN_free(x);
    BN_free(y);
    xs = b64url_enc(xb, 32);
    ys = b64url_enc(yb, 32);
    if (!xs || !ys) { free(xs); free(ys); return NULL; }
    snprintf(canon, sizeof(canon), "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"%s\",\"y\":\"%s\"}",
             xs, ys);
    if (thumb_out) {
        EVP_Digest(canon, strlen(canon), dig, &dlen, EVP_sha256(), NULL);
        *thumb_out = b64url_enc(dig, 32);
    }
    json = strdup(canon);
    free(xs);
    free(ys);
    return json;
}

static int ec_sign_raw(EVP_PKEY *key, const unsigned char *msg, size_t len,
                       unsigned char raw[64]) {
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    unsigned char *sig = NULL;
    size_t siglen = 0;
    int ok = -1;
    if (!md) return -1;
    if (EVP_DigestSignInit(md, NULL, EVP_sha256(), NULL, key) != 1 ||
        EVP_DigestSign(md, NULL, &siglen, msg, len) != 1)
        goto done;
    sig = malloc(siglen);
    if (!sig) goto done;
    if (EVP_DigestSign(md, sig, &siglen, msg, len) != 1) goto done;
    {
        const unsigned char *p = sig;
        ECDSA_SIG *es = d2i_ECDSA_SIG(NULL, &p, (long)siglen);
        const BIGNUM *r, *s;
        if (!es) goto done;
        ECDSA_SIG_get0(es, &r, &s);
        if (BN_bn2binpad(r, raw, 32) != 32 ||
            BN_bn2binpad(s, raw + 32, 32) != 32) {
            ECDSA_SIG_free(es);
            goto done;
        }
        ECDSA_SIG_free(es);
    }
    ok = 0;
done:
    free(sig);
    EVP_MD_CTX_free(md);
    return ok;
}

/* Build a JWS (ES256) for a POST request. payload_json == NULL means
 * POST-as-GET (empty payload). */
static char *jws_make(EVP_PKEY *key, const char *jwk, const char *kid,
                      const char *nonce, const char *url,
                      const char *payload_json) {
    char hdr[1024];
    char *hb = NULL, *pb = NULL, *sb = NULL, *out = NULL;
    char *input = NULL;
    unsigned char raw[64];
    size_t ilen;
    if (kid && kid[0])
        snprintf(hdr, sizeof(hdr),
                 "{\"alg\":\"ES256\",\"kid\":\"%s\",\"nonce\":\"%s\",\"url\":\"%s\"}",
                 kid, nonce, url);
    else
        snprintf(hdr, sizeof(hdr),
                 "{\"alg\":\"ES256\",\"jwk\":%s,\"nonce\":\"%s\",\"url\":\"%s\"}",
                 jwk, nonce, url);
    hb = b64url_enc((const unsigned char *)hdr, strlen(hdr));
    pb = payload_json
             ? b64url_enc((const unsigned char *)payload_json,
                          strlen(payload_json))
             : strdup("");
    if (!hb || !pb) goto done;
    ilen = strlen(hb) + 1 + strlen(pb);
    input = malloc(ilen + 1);
    if (!input) goto done;
    snprintf(input, ilen + 1, "%s.%s", hb, pb);
    if (ec_sign_raw(key, (const unsigned char *)input, ilen, raw) != 0)
        goto done;
    sb = b64url_enc(raw, 64);
    if (!sb) goto done;
    {
        size_t olen = strlen(hb) + strlen(pb) + strlen(sb) + 64;
        out = malloc(olen);
        if (out)
            snprintf(out, olen,
                     "{\"protected\":\"%s\",\"payload\":\"%s\",\"signature\":\"%s\"}",
                     hb, pb, sb);
    }
done:
    free(hb);
    free(pb);
    free(sb);
    free(input);
    return out;
}

/* ---------- CSR ---------- */

static unsigned char *make_csr_der(EVP_PKEY *key, const char *domain,
                                   size_t *out_len) {
    X509_REQ *req = X509_REQ_new();
    X509_NAME *name = NULL;
    X509_EXTENSION *ext = NULL;
    STACK_OF(X509_EXTENSION) *exts = NULL;
    X509V3_CTX vctx;
    char san[512];
    unsigned char *der = NULL, *p;
    int n;
    if (!req) return NULL;
    X509_REQ_set_version(req, 0);
    name = X509_NAME_new();
    if (!name ||
        !X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                    (const unsigned char *)domain, -1, -1, 0)) {
        X509_NAME_free(name);
        X509_REQ_free(req);
        return NULL;
    }
    X509_REQ_set_subject_name(req, name);
    X509_NAME_free(name);
    if (!X509_REQ_set_pubkey(req, key)) goto fail;
    snprintf(san, sizeof(san), "DNS:%s", domain);
    X509V3_set_ctx_nodb(&vctx);
    X509V3_set_ctx(&vctx, NULL, NULL, req, NULL, 0);
    ext = X509V3_EXT_conf_nid(NULL, &vctx, NID_subject_alt_name, san);
    exts = sk_X509_EXTENSION_new_null();
    if (!ext || !exts) {
        X509_EXTENSION_free(ext);
        sk_X509_EXTENSION_free(exts);
        goto fail;
    }
    sk_X509_EXTENSION_push(exts, ext);
    X509_REQ_add_extensions(req, exts);
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    if (!X509_REQ_sign(req, key, EVP_sha256())) goto fail;
    n = i2d_X509_REQ(req, NULL);
    if (n <= 0) goto fail;
    der = malloc((size_t)n);
    if (!der) goto fail;
    p = der;
    i2d_X509_REQ(req, &p);
    *out_len = (size_t)n;
    X509_REQ_free(req);
    return der;
fail:
    X509_REQ_free(req);
    return NULL;
}

/* ---------- ACME protocol helpers ---------- */

typedef struct {
    EVP_PKEY *key;
    char *jwk;
    char *thumb;
    char *kid;
    char *dir_url;
    char *new_nonce;
    char *new_account;
    char *new_order;
    char nonce[256];
    char error[256];
} AcmeCtx;

static int acme_post(AcmeCtx *a, const char *url, const char *payload,
                     int use_jwk, AcmeResp *r) {
    int attempt;
    for (attempt = 0; attempt < 3; attempt++) {
        char *jws;
        if (!a->nonce[0]) {
            AcmeResp nr;
            if (acme_http(a->new_nonce, "HEAD", NULL, 0, NULL, NULL, &nr) != 0)
                return -1;
            snprintf(a->nonce, sizeof(a->nonce), "%s", nr.nonce);
            free(nr.body);
            if (!a->nonce[0]) return -1;
        }
        jws = jws_make(a->key, a->jwk, use_jwk ? NULL : a->kid, a->nonce,
                       url, payload);
        if (!jws) return -1;
        if (acme_http(url, "POST", jws, strlen(jws),
                      "application/jose+json", NULL, r) != 0) {
            free(jws);
            return -1;
        }
        free(jws);
        if (r->nonce[0]) snprintf(a->nonce, sizeof(a->nonce), "%s", r->nonce);
        else a->nonce[0] = 0;
        if (r->status == 400 && r->body && strstr(r->body, "badNonce")) {
            free(r->body);
            r->body = NULL;
            a->nonce[0] = 0;
            continue;
        }
        return 0;
    }
    return -1;
}

static int sleep_ms(unsigned ms) {
    struct timespec ts = { (time_t)(ms / 1000), (long)(ms % 1000) * 1000000L };
    return nanosleep(&ts, NULL) == 0 ? 0 : -1;
}

int acme_issue_main(int argc, char **argv) {
    AcmeCtx a;
    AcmeResp r;
    const char *dir_url, *domain, *webroot, *cert_out, *key_out, *acct_path;
    char acct_default[1200];
    char *order_url = NULL, *finalize_url = NULL, *authz_url = NULL;
    char *challenge_url = NULL, *token = NULL, *cert_url = NULL;
    char challenge_file[1400], ka[512];
    FILE *f = NULL;
    EVP_PKEY *cert_key = NULL;
    unsigned char *csr = NULL;
    size_t csr_len = 0;
    int exit_code = 1;
    if (argc < 5) {
        fprintf(stderr, "usage: minnow --acme-issue <directory-url> <domain> "
                        "<challenge-webroot> <cert-out> <key-out> "
                        "[account-key.pem]\n");
        return 2;
    }
    dir_url = argv[0];
    domain = argv[1];
    webroot = argv[2];
    cert_out = argv[3];
    key_out = argv[4];
    if (argc >= 6 && argv[5][0]) {
        acct_path = argv[5];
    } else {
        snprintf(acct_default, sizeof(acct_default), "%s.account.pem", cert_out);
        acct_path = acct_default;
    }
    memset(&a, 0, sizeof(a));
    memset(&r, 0, sizeof(r));
    a.dir_url = (char *)dir_url;
    a.key = load_or_create_key(acct_path);
    if (!a.key) {
        fprintf(stderr, "acme: cannot load/create account key %s\n", acct_path);
        goto done;
    }
    a.jwk = jwk_build(a.key, &a.thumb);
    if (!a.jwk || !a.thumb) {
        fprintf(stderr, "acme: cannot build JWK\n");
        goto done;
    }
    /* Directory discovery. */
    if (acme_http(dir_url, "GET", NULL, 0, NULL, NULL, &r) != 0 ||
        r.status != 200) {
        fprintf(stderr, "acme: directory request failed\n");
        goto done;
    }
    {
        char nb[512], ab[512], ob[512];
        if (json_find_str(r.body, NULL, "newNonce", nb, sizeof(nb)) != 0 ||
            json_find_str(r.body, NULL, "newAccount", ab, sizeof(ab)) != 0 ||
            json_find_str(r.body, NULL, "newOrder", ob, sizeof(ob)) != 0) {
            fprintf(stderr, "acme: incomplete directory response\n");
            free(r.body); r.body = NULL;
            goto done;
        }
        a.new_nonce = strdup(nb);
        a.new_account = strdup(ab);
        a.new_order = strdup(ob);
        if (getenv("MF_ACME_DEBUG"))
            fprintf(stderr, "acme-debug: newNonce=%s newAccount=%s newOrder=%s\n",
                    a.new_nonce, a.new_account, a.new_order);
    }
    free(r.body);
    r.body = NULL;
    {
        AcmeResp nr;
        if (acme_http(a.new_nonce, "HEAD", NULL, 0, NULL, NULL, &nr) != 0 ||
            !nr.nonce[0]) {
            fprintf(stderr, "acme: cannot get a nonce\n");
            free(nr.body);
            goto done;
        }
        free(nr.body);
        snprintf(a.nonce, sizeof(a.nonce), "%s", nr.nonce);
    }
    /* Account registration (returns the kid in Location). */
    if (acme_post(&a, a.new_account, "{\"termsOfServiceAgreed\":true}", 1, &r) != 0 ||
        (r.status != 200 && r.status != 201) || !r.location[0]) {
        fprintf(stderr, "acme: account registration failed (status %d)%s%s\n",
                r.status, r.body ? ": " : "", r.body ? r.body : "");
        free(r.body); r.body = NULL;
        goto done;
    }
    a.kid = strdup(r.location);
    free(r.body);
    r.body = NULL;
    /* New order. */
    {
        char payload[1024];
        snprintf(payload, sizeof(payload),
                 "{\"identifiers\":[{\"type\":\"dns\",\"value\":\"%s\"}]}",
                 domain);
        if (acme_post(&a, a.new_order, payload, 0, &r) != 0 ||
            (r.status != 201 && r.status != 200)) {
            fprintf(stderr, "acme: newOrder failed (status %d)%s%s\n", r.status,
                    r.body ? ": " : "", r.body ? r.body : "");
            free(r.body); r.body = NULL;
            goto done;
        }
        if (r.location[0]) order_url = strdup(r.location);
        {
            char fb[512], ab[512];
            if (json_find_str(r.body, NULL, "finalize", fb, sizeof(fb)) == 0)
                finalize_url = strdup(fb);
            {
                /* "authorizations" is an array: take its first URL string. */
                const char *p = r.body ? strstr(r.body, "\"authorizations\"") : NULL;
                const char *br = p ? strchr(p, '[') : NULL;
                const char *q1 = br ? strchr(br, '"') : NULL;
                const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
                if (q1 && q2 && (size_t)(q2 - (q1 + 1)) < sizeof(ab)) {
                    memcpy(ab, q1 + 1, (size_t)(q2 - (q1 + 1)));
                    ab[q2 - (q1 + 1)] = 0;
                    authz_url = strdup(ab);
                }
            }
        }
        free(r.body);
        r.body = NULL;
        if (!order_url || !finalize_url || !authz_url) {
            fprintf(stderr, "acme: order response missing fields\n");
            goto done;
        }
    }
    /* Fetch the authorization and find the http-01 challenge. */
    if (acme_post(&a, authz_url, NULL, 0, &r) != 0 || r.status != 200) {
        fprintf(stderr, "acme: authorization fetch failed (status %d)\n", r.status);
        free(r.body); r.body = NULL;
        goto done;
    }
    {
        const char *ch = r.body ? strstr(r.body, "\"http-01\"") : NULL;
        char tb[256], ub[512];
        if (!ch ||
            json_find_str(r.body, ch, "url", ub, sizeof(ub)) != 0 ||
            json_find_str(r.body, ch, "token", tb, sizeof(tb)) != 0) {
            fprintf(stderr, "acme: no http-01 challenge offered\n");
            free(r.body); r.body = NULL;
            goto done;
        }
        challenge_url = strdup(ub);
        token = strdup(tb);
    }
    free(r.body);
    r.body = NULL;
    /* Write the key authorization into the served webroot. */
    snprintf(ka, sizeof(ka), "%s.%s", token, a.thumb);
    snprintf(challenge_file, sizeof(challenge_file), "%s/%s", webroot, token);
    if (write_file_mode(challenge_file, ka, strlen(ka), 0644) != 0) {
        fprintf(stderr, "acme: cannot write challenge file %s\n", challenge_file);
        goto done;
    }
    /* Trigger validation. */
    if (acme_post(&a, challenge_url, "{}", 0, &r) != 0 ||
        (r.status != 200 && r.status != 202)) {
        fprintf(stderr, "acme: challenge response failed (status %d)%s%s\n",
                r.status, r.body ? ": " : "", r.body ? r.body : "");
        free(r.body); r.body = NULL;
        goto done;
    }
    free(r.body);
    r.body = NULL;
    /* Poll the authorization until it is valid. */
    {
        int ok = 0;
        for (int i = 0; i < 60 && !ok; i++) {
            char st[64];
            sleep_ms(500);
            if (acme_post(&a, authz_url, NULL, 0, &r) != 0 || r.status != 200) {
                fprintf(stderr, "acme: authorization poll failed\n");
                free(r.body); r.body = NULL;
                goto done;
            }
            if (json_find_str(r.body, NULL, "status", st, sizeof(st)) == 0) {
                if (!strcmp(st, "valid")) ok = 1;
                else if (!strcmp(st, "invalid") || !strcmp(st, "revoked") ||
                         !strcmp(st, "deactivated")) {
                    fprintf(stderr, "acme: authorization %s\n", st);
                    free(r.body); r.body = NULL;
                    goto done;
                }
            }
            free(r.body);
            r.body = NULL;
        }
        if (!ok) {
            fprintf(stderr, "acme: authorization timed out\n");
            goto done;
        }
    }
    /* Finalize with a fresh CSR. */
    cert_key = gen_ec_p256();
    if (!cert_key) { fprintf(stderr, "acme: cannot generate certificate key\n"); goto done; }
    csr = make_csr_der(cert_key, domain, &csr_len);
    if (!csr) { fprintf(stderr, "acme: cannot build CSR\n"); goto done; }
    {
        char *csrb = b64url_enc(csr, csr_len);
        char *payload;
        size_t plen;
        if (!csrb) goto done;
        plen = strlen(csrb) + 64;
        payload = malloc(plen);
        if (!payload) { free(csrb); goto done; }
        snprintf(payload, plen, "{\"csr\":\"%s\"}", csrb);
        free(csrb);
        if (acme_post(&a, finalize_url, payload, 0, &r) != 0 ||
            (r.status != 200 && r.status != 201)) {
            fprintf(stderr, "acme: finalize failed (status %d)%s%s\n", r.status,
                    r.body ? ": " : "", r.body ? r.body : "");
            free(payload);
            free(r.body); r.body = NULL;
            goto done;
        }
        free(payload);
        free(r.body);
        r.body = NULL;
    }
    /* Poll the order for the certificate URL. */
    {
        int ok = 0;
        for (int i = 0; i < 60 && !ok; i++) {
            char st[64], cb[768];
            sleep_ms(500);
            if (acme_post(&a, order_url, NULL, 0, &r) != 0 || r.status != 200) {
                fprintf(stderr, "acme: order poll failed\n");
                free(r.body); r.body = NULL;
                goto done;
            }
            if (json_find_str(r.body, NULL, "status", st, sizeof(st)) == 0 &&
                !strcmp(st, "valid") &&
                json_find_str(r.body, NULL, "certificate", cb, sizeof(cb)) == 0) {
                cert_url = strdup(cb);
                ok = 1;
            } else if (!strcmp(st, "invalid")) {
                fprintf(stderr, "acme: order became invalid\n");
                free(r.body); r.body = NULL;
                goto done;
            }
            free(r.body);
            r.body = NULL;
        }
        if (!ok || !cert_url) {
            fprintf(stderr, "acme: order did not produce a certificate\n");
            goto done;
        }
    }
    /* Download the certificate chain. */
    if (acme_post(&a, cert_url, NULL, 0, &r) != 0 || r.status != 200 ||
        !r.body || !r.body_len) {
        fprintf(stderr, "acme: certificate download failed (status %d)\n", r.status);
        free(r.body); r.body = NULL;
        goto done;
    }
    if (write_file_mode(cert_out, r.body, r.body_len, 0644) != 0) {
        fprintf(stderr, "acme: cannot write %s\n", cert_out);
        free(r.body); r.body = NULL;
        goto done;
    }
    free(r.body);
    r.body = NULL;
    f = fopen(key_out, "w");
    if (!f || !PEM_write_PrivateKey(f, cert_key, NULL, NULL, 0, NULL, NULL)) {
        fprintf(stderr, "acme: cannot write %s\n", key_out);
        if (f) fclose(f);
        goto done;
    }
    fclose(f);
    chmod(key_out, 0600);
    unlink(challenge_file);
    fprintf(stderr, "acme: issued certificate for %s (%s, %s)\n",
            domain, cert_out, key_out);
    exit_code = 0;
done:
    free(r.body);
    free(order_url);
    free(finalize_url);
    free(authz_url);
    free(challenge_url);
    free(token);
    free(cert_url);
    free(a.jwk);
    free(a.thumb);
    free(a.kid);
    free(a.new_nonce);
    free(a.new_account);
    free(a.new_order);
    if (a.key) EVP_PKEY_free(a.key);
    if (cert_key) EVP_PKEY_free(cert_key);
    free(csr);
    return exit_code;
}

#endif /* MF_ACME_OPENSSL */
