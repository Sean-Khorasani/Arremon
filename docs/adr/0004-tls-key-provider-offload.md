# ADR 0004: Generic external crypto providers first, TLS key offload next

Status: Accepted; crypto provider implemented, TLS handshake integration pending.

External crypto is modelled as a consumer-neutral provider interface
(`mf_crypto_provider_ops`: sign/verify/random/public_key) with key URIs.
`mod-pkcs11` only implements this interface and is verified with SoftHSM2 via
`minnow crypto sign|verify`. TLS external-key handshake integration, async
handshake offload and kTLS remain implementation items; ACME/OIDC must not
embed PKCS#11-specific code.
