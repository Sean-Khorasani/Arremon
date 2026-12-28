# ADR 0004: Generic external crypto providers first, TLS key offload next

Status: Accepted; crypto provider implemented, external EC TLS key handshake implemented on OpenSSL builds (RSA/async offload pending).

External crypto is modelled as a consumer-neutral provider interface
(`mf_crypto_provider_ops`: sign/verify/random/public_key) with key URIs.
`mod-pkcs11` only implements this interface and is verified with SoftHSM2 via
`minnow crypto sign|verify`. Core's OpenSSL adapter consumes the generic crypto-provider API for TLS
handshake signatures (ECDSA raw-digest signing) using `EC_KEY_METHOD`; the
PKCS#11 module remains a consumer-agnostic crypto provider. RSA external keys,
async handshake offload and kTLS remain implementation items; ACME/OIDC must
not embed PKCS#11-specific code.
