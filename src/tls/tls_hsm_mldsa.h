#ifndef MF_TLS_HSM_MLDSA_H
#define MF_TLS_HSM_MLDSA_H

#include <openssl/evp.h>
#include <openssl/x509.h>
#include <stddef.h>

/* Build an EVP_PKEY for an ML-DSA private key held by a Arremon generic
 * crypto provider (uri is a pkcs11:/provider: URI). The matching public key
 * is taken from the certificate. Returns NULL and fills error on failure. */
EVP_PKEY *mf_hsm_mldsa_key_from_uri(X509 *x509, const char *uri,
                                    char *error, size_t error_len);

#endif
