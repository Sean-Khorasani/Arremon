/* Fixture external crypto provider with a configurable sign latency.
 *
 * Registers a generic crypto provider named "testcrypto" so tests can
 * exercise TLS external-key handshake offload without SoftHSM2. The provider
 * knows nothing about TLS: it only implements raw ECDSA/RSA sign operations
 * against a PEM private key loaded from its module config.
 *
 * Config:
 *   key_file /path/to/private.pem
 *   delay_ms 250
 */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    const mf_host_api *host;
    pthread_mutex_t lock;
    EVP_PKEY *pkey;
    int is_rsa;
    int is_ec;
    int delay_ms;
    char key_file[512];
} TestCrypto;

static void set_err(mf_error *err, const char *msg) {
    if (err) {
        err->code = -1;
        snprintf(err->message, sizeof(err->message), "%s", msg);
    }
}

static void trim(char *s) {
    size_t n = strlen(s), i;
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
                 s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = 0;
    for (i = 0; s[i] == ' ' || s[i] == '\t'; i++) {}
    if (i) memmove(s, s + i, strlen(s + i) + 1);
}

static int load_key(TestCrypto *p, mf_error *err) {
    BIO *bio;
    EVP_PKEY *pk;
    int base;
    if (!p->key_file[0]) {
        set_err(err, "testcrypto: key_file is required");
        return -1;
    }
    bio = BIO_new_file(p->key_file, "r");
    if (!bio) {
        set_err(err, "testcrypto: cannot open key_file");
        return -1;
    }
    pk = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!pk) {
        set_err(err, "testcrypto: cannot parse private key");
        return -1;
    }
    base = EVP_PKEY_base_id(pk);
    if (base != EVP_PKEY_RSA && base != EVP_PKEY_EC) {
        EVP_PKEY_free(pk);
        set_err(err, "testcrypto: key_file must contain an RSA or EC key");
        return -1;
    }
    pthread_mutex_lock(&p->lock);
    EVP_PKEY_free(p->pkey);
    p->pkey = pk;
    p->is_rsa = base == EVP_PKEY_RSA;
    p->is_ec = base == EVP_PKEY_EC;
    pthread_mutex_unlock(&p->lock);
    return 0;
}

static void sleep_ms(int ms) {
    struct timespec ts;
    if (ms <= 0) return;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) == -1) {}
}

static mf_status tc_sign(mf_module *m, const char *key_uri, const char *alg,
                         const unsigned char *data, size_t data_len,
                         unsigned char *sig, size_t *sig_len, size_t sig_cap,
                         mf_error *err) {
    TestCrypto *p = (TestCrypto *)m;
    int ok = 0;
    (void)key_uri;
    if (!p || !alg || !data || !sig || !sig_len) {
        set_err(err, "testcrypto: invalid sign arguments");
        return MF_STATUS_ERR;
    }
    sleep_ms(p->delay_ms);
    pthread_mutex_lock(&p->lock);
    if (!p->pkey) {
        pthread_mutex_unlock(&p->lock);
        set_err(err, "testcrypto: no key configured");
        return MF_STATUS_ERR;
    }
    if (!strcmp(alg, "ECDSA-RAW") && p->is_ec) {
        EC_KEY *ec = EVP_PKEY_get1_EC_KEY(p->pkey);
        if (ec) {
            int bits = EC_GROUP_get_degree(EC_KEY_get0_group(ec));
            size_t half = (size_t)(bits + 7) / 8;
            if (half && data_len <= 128 && sig_cap >= half * 2) {
                ECDSA_SIG *es = ECDSA_do_sign(data, (int)data_len, ec);
                if (es) {
                    const BIGNUM *r = NULL, *s = NULL;
                    ECDSA_SIG_get0(es, &r, &s);
                    if (r && s &&
                        BN_bn2binpad(r, sig, (int)half) == (int)half &&
                        BN_bn2binpad(s, sig + half, (int)half) == (int)half) {
                        *sig_len = half * 2;
                        ok = 1;
                    }
                    ECDSA_SIG_free(es);
                }
            }
            EC_KEY_free(ec);
        }
    } else if (!strcmp(alg, "RSA-RAW") && p->is_rsa) {
        RSA *rsa = EVP_PKEY_get1_RSA(p->pkey);
        if (rsa) {
            int size = RSA_size(rsa);
            if (size > 0 && data_len <= (size_t)size &&
                sig_cap >= (size_t)size) {
                int n = RSA_private_encrypt((int)data_len, data, sig, rsa,
                                            RSA_NO_PADDING);
                if (n > 0 && n == size) {
                    *sig_len = (size_t)n;
                    ok = 1;
                }
            }
            RSA_free(rsa);
        }
    }
    pthread_mutex_unlock(&p->lock);
    if (!ok) {
        set_err(err, "testcrypto: unsupported algorithm or key operation failed");
        return MF_STATUS_ERR;
    }
    return MF_STATUS_OK;
}

static mf_status tc_verify(mf_module *m, const char *key_uri, const char *alg,
                           const unsigned char *data, size_t data_len,
                           const unsigned char *sig, size_t sig_len,
                           mf_error *err) {
    TestCrypto *p = (TestCrypto *)m;
    int ok = 0;
    (void)key_uri;
    if (!p || !alg || !data || !sig) {
        set_err(err, "testcrypto: invalid verify arguments");
        return MF_STATUS_ERR;
    }
    pthread_mutex_lock(&p->lock);
    if (!p->pkey) {
        pthread_mutex_unlock(&p->lock);
        set_err(err, "testcrypto: no key configured");
        return MF_STATUS_ERR;
    }
    if (!strcmp(alg, "ECDSA-RAW") && p->is_ec && (sig_len & 1) == 0) {
        EC_KEY *ec = EVP_PKEY_get1_EC_KEY(p->pkey);
        if (ec) {
            size_t half = sig_len / 2;
            ECDSA_SIG *es = ECDSA_SIG_new();
            BIGNUM *r = BN_bin2bn(sig, (int)half, NULL);
            BIGNUM *s = BN_bin2bn(sig + half, (int)half, NULL);
            if (es && r && s && ECDSA_SIG_set0(es, r, s) == 1) {
                if (ECDSA_do_verify(data, (int)data_len, es, ec) == 1)
                    ok = 1;
            } else {
                BN_free(r);
                BN_free(s);
            }
            ECDSA_SIG_free(es);
            EC_KEY_free(ec);
        }
    } else if (!strcmp(alg, "RSA-RAW") && p->is_rsa) {
        RSA *rsa = EVP_PKEY_get1_RSA(p->pkey);
        if (rsa) {
            int size = RSA_size(rsa);
            if (size > 0 && sig_len == (size_t)size &&
                data_len <= (size_t)size) {
                unsigned char *out = malloc((size_t)size);
                if (out) {
                    int n = RSA_public_decrypt((int)sig_len, sig, out, rsa,
                                               RSA_NO_PADDING);
                    if (n == (int)data_len &&
                        memcmp(out + ((size_t)size - data_len), data,
                               data_len) == 0)
                        ok = 1;
                    free(out);
                }
            }
            RSA_free(rsa);
        }
    }
    pthread_mutex_unlock(&p->lock);
    if (!ok) {
        set_err(err, "testcrypto: verification failed");
        return MF_STATUS_ERR;
    }
    return MF_STATUS_OK;
}

static mf_status tc_random(mf_module *m, unsigned char *out, size_t len,
                           mf_error *err) {
    (void)m;
    if (!out || !len || RAND_bytes(out, (int)len) != 1) {
        set_err(err, "testcrypto: random failed");
        return MF_STATUS_ERR;
    }
    return MF_STATUS_OK;
}

static mf_status mod_configure(mf_module *m, uint32_t scope_index,
                               const char *text, size_t len, mf_error *err) {
    TestCrypto *p = (TestCrypto *)m;
    const char *linep = text;
    size_t left = len;
    (void)scope_index;
    while (left) {
        const char *nl = memchr(linep, '\n', left);
        size_t ll = nl ? (size_t)(nl - linep) : left;
        char line[1024], kw[64], arg[768];
        if (ll >= sizeof(line)) ll = sizeof(line) - 1;
        memcpy(line, linep, ll);
        line[ll] = 0;
        trim(line);
        if (line[0] && line[0] != '#') {
            kw[0] = arg[0] = 0;
            if (sscanf(line, "%63s %767[^\n]", kw, arg) == 2) {
                trim(arg);
                if (!strcmp(kw, "key_file"))
                    snprintf(p->key_file, sizeof(p->key_file), "%s", arg);
                else if (!strcmp(kw, "delay_ms"))
                    p->delay_ms = atoi(arg);
                else {
                    set_err(err, "testcrypto: unknown directive");
                    return MF_STATUS_ERR;
                }
            } else if (line[0]) {
                set_err(err, "testcrypto: invalid config line");
                return MF_STATUS_ERR;
            }
        }
        if (!nl) break;
        left -= (size_t)(nl - linep) + 1;
        linep = nl + 1;
    }
    if (p->key_file[0] && !p->pkey && load_key(p, err) != 0)
        return MF_STATUS_ERR;
    return MF_STATUS_OK;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    TestCrypto *p = calloc(1, sizeof(*p));
    mf_crypto_provider_ops ops;
    if (!p) return MF_STATUS_ERR;
    p->host = host;
    p->delay_ms = 0;
    pthread_mutex_init(&p->lock, NULL);
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "testcrypto";
    ops.sign = tc_sign;
    ops.verify = tc_verify;
    ops.random = tc_random;
    if (host->register_crypto((mf_module *)p, &ops, err) != MF_STATUS_OK) {
        pthread_mutex_destroy(&p->lock);
        free(p);
        return MF_STATUS_ERR;
    }
    *out = (mf_module *)p;
    return MF_STATUS_OK;
}

static void mod_shutdown(mf_module *m) {
    TestCrypto *p = (TestCrypto *)m;
    if (!p) return;
    pthread_mutex_lock(&p->lock);
    EVP_PKEY_free(p->pkey);
    p->pkey = NULL;
    pthread_mutex_unlock(&p->lock);
    pthread_mutex_destroy(&p->lock);
    free(p);
}

static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.arremon.test.crypto", .name = "test_crypto", .version = "1.0.0",
    .description = "test external crypto provider with configurable sign latency",
    .license = "MIT", .flags = 0, .init = mod_init,
    .shutdown = mod_shutdown, .configure = mod_configure
};

MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj,
                                                   uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
