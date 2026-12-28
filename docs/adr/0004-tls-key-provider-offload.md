# ADR 0004: Generic external crypto providers first, TLS key offload next

Status: Accepted; crypto provider, external EC/RSA TLS keys, async handshake
offload and kTLS option implemented.

External crypto is modelled as a consumer-neutral provider interface
(`mf_crypto_provider_ops`: sign/verify/random/public_key) with key URIs.
`mod-pkcs11` only implements this interface and is verified with SoftHSM2 via
`minnow crypto sign|verify`. Core's OpenSSL adapter consumes the generic
crypto-provider API for TLS handshake signatures (`ECDSA-RAW` raw-digest
signing via `EC_KEY_METHOD`, `RSA-RAW` encoded-block signing via `RSA_METHOD`);
the PKCS#11 module remains a consumer-agnostic crypto provider. ACME/OIDC must
not embed PKCS#11-specific code.

External-key TLS handshakes are moved to the shared per-worker offload pool
(`tls_handshake_offload auto|1`, `offload_threads`) using OpenSSL memory BIOs:
the event loop owns socket I/O and ciphertext buffering while worker jobs run
`SSL_do_handshake` (including slow provider signatures); `header_timeout`
bounds the handshake and disconnects/timeouts cancel heads safely without
use-after-free. Provider callbacks therefore execute off the event-loop thread
and must synchronize shared key/session state; the active module generation is
pinned for the handshake so module hot reload cannot unload a provider mid-call.
A synchronous inline path remains for `tls_handshake_offload 0` and as a
failure fallback if the pool cannot be started. QUIC external-key handshakes
remain synchronous for now.

`tls_ktls on|1` enables Linux kTLS (OpenSSL socket BIO mode) where both the
OpenSSL build and kernel support it; large static files use `SSL_sendfile`.
Compile-time or kernel lack of kTLS falls back cleanly to userspace TLS and is
reported via `--tls-features` (`ktls=0|1`, `offload=0|1`). Memory-BIO offloaded
handshakes use userspace TLS records.
