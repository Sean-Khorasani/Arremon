# TLS Backends and Production Profile

Arremon ships two TLS backends selected at build time with
`make TLS_BACKEND=<mbedtls|openssl>`. Both are exercised by CI; choose the
backend that matches your deployment's capability and packaging requirements.

## Capability matrix

| Capability | Vendored mbedTLS 3.6.5 (`TLS_BACKEND=mbedtls`) | OpenSSL (`TLS_BACKEND=openssl`) |
|---|---|---|
| TLS 1.2 / 1.3, SNI, ALPN, mTLS, CRL | Yes | Yes |
| Fully static executable / minimal image | Yes (release `mbedtls` variant) | Dynamic `libssl`/`libcrypto` |
| HTTP/3 over QUIC | No (use OpenSSL build) | Yes with QUIC-capable OpenSSL (3.5+/4.x recommended) |
| ML-KEM / ML-DSA TLS groups and signatures | Up to vendored backend support | Native OpenSSL 3.5+/4.x support |
| ECH, certificate compression, kTLS | No | OpenSSL build dependent (`./arremon --tls-features` reports actual support) |
| OCSP stapling (`tls_ocsp_staple auto`) | No | Yes |
| PKCS#11/HSM external keys and ML-DSA command keys | mbedTLS build lacks HSM integration | Yes (`--tls-features` / HSM build flags) |
| ACME HTTP-01 | Yes | Yes |

Always check the compiled binary instead of assuming: `./arremon --tls-features`
prints the active backend and enabled capabilities.

## Production quick start (OpenSSL + HSM-ready)

For internet-facing edge deployments, build against OpenSSL 3.5+ (4.x adds the
broadest QUIC/ECH/ML-KEM/ML-DSA support and supports external PKCS#11 keys):

```sh
# System OpenSSL (ensure headers/libs are installed)
make TLS_BACKEND=openssl -j"$(nproc)"
./arremon --tls-features

# Non-system / pinned OpenSSL prefix (RUNPATH baked into the binary)
make TLS_BACKEND=openssl OPENSSL_PREFIX=/opt/openssl-4 \
  -j"$(nproc)"

# Release variants (static mbedTLS + dynamic system OpenSSL + discovered prefixes)
EXTRA_OPENSSL_PREFIXES="/opt/openssl-4" scripts/build_releases.sh
```

Production configuration checklist:

- Terminate TLS with `tls_cert`/`tls_key` files replaced atomically, and enable
  `tls_ocsp_staple auto` plus `tls_crl` for client-certificate revocation where
  applicable.
- Use `tls_verify_client 1` and `tls_client_ca` for agent or upstream mTLS;
  invalid certificates fail closed.
- For HSM-backed keys, load the vendor PKCS#11 provider/module using the TLS
  backend's external-key mechanism; run `./arremon --tls-features` and the
  repository's HSM lab probe before production rollout.
- Enable `tls_ktls 1` and handshake offload only where the kernel/backing device
  supports them, and validate with your load profile.
- Put `admin_listen` on a mode-0600 Unix socket outside the chroot, configure
  `admin_token` or socket permissions, and keep the server behind a trusted
  reverse proxy chain with `trusted_proxies`/`real_ip_header`.
- For FIPS-required environments, use a FIPS-validated OpenSSL provider/install
  and validate the specific algorithm policy and module combination with your
  compliance process; Arremon itself does not certify a FIPS module.

## Docker and release notes

The default `Dockerfile` and `Dockerfile.full` images build the minimal static
**mbedTLS** core for small, self-contained demos and module labs.

For production containers use
[`Dockerfile.openssl`](../Dockerfile.openssl) (`-openssl` GHCR tags): it builds
on Debian trixie with OpenSSL 3.5.x, installs all first-party modules including
`pkcs11`, and advertises `quic_tls=1`, `mldsa=1`, `mtls=1`, `early_data=1`,
`ktls=1` and `offload=1` from `--tls-features`. ECH and zlib certificate
compression require an OpenSSL 4.x/custom base or the release
`system-openssl`/pinned-prefix variant; verify with `arremon --tls-features`
before rollout.

```sh
docker build -f Dockerfile.openssl -t arremon:x.y.z-openssl .
docker run --rm --entrypoint /usr/local/bin/arremon arremon:x.y.z-openssl --tls-features
sh scripts/docker_smoke.sh openssl
```

The [Docker guide](DOCKER.md#openssl-production-image-and-hsm-runbook) includes
the container HSM/PKCS#11 runbook (read-only library/cert mounts, `pin_file`,
OCSP/CRL/kTLS configuration) and verification commands. HSM crypto-provider
and external-key TLS handshakes are also exercised by `test/module_probe.py`
with SoftHSM2 in CI.

Release script variants are labelled by backend/version in each variant's
`README.md`; run `scripts/verify_release.sh` or compare `SHA256SUMS` before
deploying. See [`OPERATIONS.md`](OPERATIONS.md) for reload/OCSP/CRL/HSM
operations and [`CONFIG.md`](CONFIG.md) for directive syntax.