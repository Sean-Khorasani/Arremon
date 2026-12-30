---
title: "Keeping TLS private keys in PKCS#11 tokens — and adding post-quantum algorithms"
date: 2026-12-18
summary: Arremon treats PKCS#11 as a generic crypto provider, so TLS, ACME, and admin signing can share HSM-held keys, including ML-DSA on capable OpenSSL builds.
tags: [tls, pkcs11, hsm, post-quantum]
---

A private key file on disk is a liability: it can be copied, backed up, or accidentally committed. Arremon's optional `pkcs11` module lets TLS listeners, ACME issuance, and administrative signing use keys held in a PKCS#11 token instead. The module is deliberately narrow—it registers a generic crypto provider named `pkcs11`, and other parts of the server reach it through the host crypto API rather than containing PKCS#11-specific code.

## One provider, several consumers

The module exposes sign, verify, random, public-key export, and key-generation operations. Consumers include:

- TLS listeners using `tls_key pkcs11:...` (or `provider:<name>:<uri>`) on OpenSSL builds;
- ACME certificate issuance signing a CSR with a provider-held key;
- admin commands such as `crypto keygen`, `crypto public-key`, `crypto sign`, and `crypto sign-hex`.

Configuration is small:

```nginx
module pkcs11 {
    library /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
    token arremon
    pin 1234
}

server {
    tls_listen 0.0.0.0:443
    tls_cert /etc/arremon/cert.pem
    tls_key  pkcs11:object=web-ec-key
}
```

Key URIs can select a token or slot and an object: `pkcs11:token=<label>;id=<hex>`, `slot=<index>;id=<hex>`, `slot_id=<id>;id=<hex>`, `label=<label>`, or `object=<label>`. The provider supports RS256/384/512, PS256, ES256, raw `RSA-RAW` and `ECDSA-RAW` for TLS, and ML-DSA-44/65/87 via `CKM_ML_DSA` where the token supports it. Key generation covers `EC-P256/384/521`, `RSA-2048/3072/4096`, and `ML-DSA-44/65/87`, storing pairs under the URI's `CKA_ID` and label. Sessions open lazily per worker behind a mutex, and provider failures fail closed.

For local development and tests, SoftHSM is a PKCS#11 crypto simulator, not hardware. Arremon works with market PKCS#11 HSMs such as SafeNet/Gemalto Luna, Bull/Eviden, Utimaco, etc.; the module only needs the vendor's PKCS#11 shared library and mechanism support for the chosen algorithms.

## External keys without stalling the event loop

An HSM signature can take milliseconds or tens of milliseconds. On OpenSSL builds, the default `tls_handshake_offload auto` moves handshakes for external-key sites onto the per-worker offload pool using memory BIOs (`offload_threads`, default 2). The event loop keeps owning socket I/O while a worker job runs the handshake and provider call under `header_timeout`; late completions after disconnect or timeout are discarded. Setting `tls_handshake_offload 0` forces synchronous inline provider calls for fallback or testing; `1`/`on` offloads every handshake.

Two consequences matter operationally. Provider callbacks and active `TLS_HELLO` filters may run on worker threads, so modules must synchronize shared key/session state—the `pkcs11` module uses a mutex. And `tls_ktls 1` works on supported OpenSSL builds and kernels for userspace TLS, but kTLS is not negotiated over memory-BIO offloaded handshakes. External-key QUIC handshakes stay synchronous. The vendored mbedTLS backend rejects external-key URIs with a clear configuration error rather than silently falling back to a software key.

## ACME with provider-held keys

The `acme` module supports HTTP-01 issuance with `key_provider pkcs11` and `key_uri pkcs11:...`:

```nginx
module acme {
    directory https://acme-v02.api.letsencrypt.org/directory
    domain example.com
    webroot /var/www/acme
    cert /etc/arremon/cert.pem
    key_provider pkcs11
    key_uri pkcs11:token=web-acme-ec;id=02
    key_alg EC-P256
    account_key /etc/arremon/account.pem
}
```

The CSR is built from `crypto_public_key` and signed through the provider (`ECDSA-RAW` + SHA-256/384 for EC, raw ML-DSA for ML-DSA), so the private key never leaves the token. Renewal reuses valid authorizations when the CA offers them. When the certificate file is rewritten, the core certificate watcher triggers a zero-downtime reload and `acme_renew_hook`; in the example, that hook re-imports the renewed chain into the token as an X.509 object with the same `CKA_ID`. ACME HTTP-01 is the module's scope; DNS-01 and TLS-ALPN-01 are not implemented.

## Post-quantum algorithms and backend limits

Arremon supports ML-KEM key exchange and ML-DSA signatures/certificates according to the selected TLS backend:

| Backend | ML-KEM | ML-DSA | QUIC/HTTP3 | OCSP stapling |
|---|---|---|---|---|
| Vendored mbedTLS 3.6.5 | Yes | No | No | No |
| System OpenSSL 3.x | No | No | No | Yes |
| OpenSSL 3.5+ / 4.x | Yes | Yes | Yes | Yes |

ECH and server certificate compression require OpenSSL 4.x; ML-DSA requires OpenSSL 3.5+. HSM-held ML-DSA TLS 1.3 keys also need a token exposing the relevant ML-DSA mechanisms and an OpenSSL build that supports them. That combination is newer than classical ECDSA/RSA deployments, so check the token vendor's mechanism list before assuming support.

## The full lab

[`examples/pkcs11-hsm/`](../../examples/pkcs11-hsm/README.md) is an end-to-end demonstration using the bundled SoftHSM 2.7.0 runtime (a PKCS#11 crypto simulator, not hardware): seven tokens with distinct slots, ECDSA and ML-DSA-65 keys, manual CSR → demo CA → X.509 HSM import, and local Pebble ACME issuance/renewal. The bundled SoftHSM build links OpenSSL 3.5 for ML-DSA, and the Pebble build requests Go 1.27 for ML-DSA CSRs. On top of the web app it runs active and passive WAF reverse proxies with their own HSM keys. Setup, key generation, and verification are scripted in `scripts/setup.sh` and `scripts/probe.sh`; expect OpenSSL 3.5+ tooling, Go, the bundled runtime, and `pkcs11-tool`.

For a hybrid classical/post-quantum TLS showcase without the ACME steps, [`examples/tls_pq_demo/`](../../examples/tls_pq_demo/README.md) covers SNI, redirects, and ML-KEM/ML-DSA configurations. The module reference is in [`docs/MODULES.md`](../MODULES.md), ACME details and limits in [`docs/ACME.md`](../ACME.md), and provider/handshake architecture in [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md).
