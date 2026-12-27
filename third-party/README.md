# Third-party components

Vendored third-party components used by Minnow's tests and TLS backends.
The source snapshots are included in this repository with nested git metadata
removed; pinned versions are recorded below. Build outputs (such as the
Pebble binaries) are generated on demand under `/tmp/opencode`.

| Directory | Project | Pinned | Role |
|-----------|---------|--------|------|
| `mbedTLS/` | Mbed TLS 3.6.5 (minimal server profile) | 3.6.5 release | Default TLS backend (`make`, produces `./minnow`). Supports TLS 1.3, ALPN, session resumption. No PQ signature support — `tls_cert_pq` config is rejected with a clear error. |
| `pebble/` | Pebble (letsencrypt/pebble v2) | go.mod `go 1.25.0` | ACME test CA used by `test/acme_probe.sh`. Two configs: `test/config/pebble-config.json` (classical ECDSA CA, ports 14000/15000, blocklists `blocked-domain.example`) and `test/config/pebble-mldsa-config.json` (ML-DSA CA, ports 14001/15001, requires a Go 1.27+ toolchain via `GOTOOLCHAIN=go1.27.0`). Pebble is the de-facto standard ACME CA (used by Certbot's own test suite) and validates ACME semantics (badCSR, rejectedIdentifier, renewals) without touching public CAs. |
| `lego/` | go-acme/lego | v5.10.2 (`377f9d9`) | Reference Go ACME client library. 5.10.x adds ML-DSA key support; used to validate that our ACME client design (separate ECDSA account key + ML-DSA CSR key) matches the ecosystem's approach. Not linked into Minnow. |
| `acme.sh/` | neilpang/acme.sh | `f5e0d74` | Reference shell-based ACME client. Useful for comparing challenge-solving and renewal-hook ergonomics; pure POSIX sh, no deps. Not linked into Minnow. |
| `step-ca/` | smallstep/certificates | `066a86c` | Reference full ACME CA implementation. Supports ML-DSA certificates and (with Go 1.27+) ML-DSA ACME account keys. Kept for cross-checking the PQ cert paths Minnow serves via the OpenSSL backend. Not linked into Minnow. |

## Build notes

- **pebble (classical CA):** `cd third-party/pebble && go build -o /tmp/opencode/pebble-classical ./cmd/pebble`.
  Its config references test certs by relative path, so run it with
  `third-party/pebble` as the cwd — `test/acme_probe.sh` handles this and
  builds `/tmp/opencode/pebble-classical` on demand.
- **pebble (ML-DSA CA):** requires `GOTOOLCHAIN=go1.27.0`; Pebble gates
  `crypto/mldsa` behind a `go1.27` build tag. Built to
  `/tmp/opencode/pebble-mldsa` by the probe script.
- **OpenSSL-backend Minnow:** `make TLS_BACKEND=openssl
  OPENSSL_PREFIX=$HOME/.local/openssl-4.1.1 TARGET=/tmp/opencode/minnow-openssl`.
  OpenSSL >= 3.5 is required for ML-DSA sig alg negotiation.

## Probe

`test/acme_probe.sh` drives the whole simulation end-to-end: starts both
Pebble CAs, serves ACME HTTP-01 challenges from Minnow's `acme_challenge`
webroot, issues ec256/ec384/ec521/rsa2048/rsa4096 and mldsa44/65/87
certificates with `test/acme-client/`, checks negative paths (Ed25519 CSR
rejected, blocklisted domain rejected), renewal serial rotation, TLS serving,
mtime-based cert auto-reload + `acme_renew_hook`, and PQ serving with
classical fallback. Requires `acme.test -> 127.0.0.1` in `/etc/hosts`
(the probe adds it if possible).