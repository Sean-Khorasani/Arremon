#ifndef MF_ED25519_H
#define MF_ED25519_H

#include <stddef.h>

/* Verify an RFC 8032 Ed25519 signature over msg with a 32-byte public key.
 * Returns 1 when valid, 0 otherwise. Pure C (no TLS backend dependency). */
int mf_ed25519_verify(const unsigned char sig[64],
                      const unsigned char *msg, size_t msg_len,
                      const unsigned char pub[32]);

/* SHA-512 helper (also exposed for tests/signing checks). */
void mf_sha512(const unsigned char *data, size_t len, unsigned char out[64]);

#endif
