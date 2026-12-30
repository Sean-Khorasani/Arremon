#ifndef MF_ACME_CLIENT_H
#define MF_ACME_CLIENT_H
#include <stddef.h>

/* Built-in ACME (RFC 8555) HTTP-01 client, OpenSSL backend only.
 * Usage: arremon --acme-issue <directory-url> <domain> <challenge-webroot>
 *                 <cert-out> <key-out> [account-key.pem]
 * Returns 0 when a certificate was written, non-zero on failure. */

/* Optional external certificate-key callbacks (e.g. PKCS#11 HSM via the
 * generic Arremon crypto-provider host API). When key_ops is supplied, the
 * ACME client obtains the CSR public key and signs the CSR through these
 * callbacks and does not generate or write a software private key file. */
typedef struct {
    void *ctx;
    const char *alg;  /* EC-P256, EC-P384 or ML-DSA-44/65/87 */
    int (*public_key)(void *ctx, unsigned char *der, size_t *len, size_t cap);
    int (*sign)(void *ctx, const char *alg, const unsigned char *data,
                size_t len, unsigned char *sig, size_t *siglen, size_t cap);
} AcmeKeyOps;

int acme_issue_ex(int argc, char **argv, const AcmeKeyOps *key_ops);
int acme_issue_main(int argc, char **argv);

#endif
