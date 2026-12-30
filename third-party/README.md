# Third-Party Components

This directory contains vendored third-party components used by Arremon's TLS
backend, ACME/PKI examples and test suites. Source snapshots are included with
nested repository metadata removed. Build outputs are generated on demand in
ignored local build directories.

| Directory | Project | Version | Role |
|---|---|---|---|
| `mbedTLS/` | Mbed TLS (minimal server profile) | 3.6.5 | Default TLS backend for `make`. Provides TLS 1.2/1.3, ALPN and session resumption; ML-DSA/PQ signing is not supported by this configuration. |
| `pebble/` | Let's Encrypt Pebble | v2 (`go.mod` Go 1.25.0) | Local ACME test CA used by `test/acme_probe.sh`. Includes classical ECDSA and ML-DSA configurations (ports 14000/15000 and 14001/15001). |
| `lego/` | go-acme/lego | v5.10.2 (`377f9d9`) | Reference Go ACME client with ML-DSA key support; used to validate ACME client design. Not linked into Arremon. |
| `acme.sh/` | acme.sh | `f5e0d74` | Reference POSIX shell ACME client. Not linked into Arremon. |
| `step-ca/` | smallstep/certificates | `066a86c` | Reference ACME CA implementation used to cross-check post-quantum certificate paths. Not linked into Arremon. |

## Local test builds

- **Pebble (classical CA):** build from `third-party/pebble` (for example
  `go build -o ../../local/pebble-classical ./cmd/pebble`). Run it with
  `third-party/pebble` as the working directory because its configuration
  references test certificates by relative path; `test/acme_probe.sh` handles
  this automatically.
- **Pebble (ML-DSA CA):** requires a Go 1.27+ toolchain
  (`GOTOOLCHAIN=go1.27.0`); Pebble gates `crypto/mldsa` behind a Go 1.27 build
  tag. The ACME probe builds it on demand.
- **OpenSSL-backend Arremon:** for example
  `make TLS_BACKEND=openssl OPENSSL_PREFIX=/path/to/openssl TARGET=local/arremon-openssl`.
  OpenSSL 3.5+ is required for ML-DSA signature negotiation.

## ACME test coverage

`test/acme_probe.sh` starts the classical and ML-DSA Pebble CAs, serves ACME
HTTP-01 challenges from Arremon, issues ECDSA/RSA and ML-DSA certificates with
`test/acme-client`, checks negative cases, renewal, certificate-change reload
and `acme_renew_hook`, and verifies post-quantum TLS serving with classical
fallback. See [`docs/ACME.md`](../docs/ACME.md) for prerequisites and direct
client usage.
