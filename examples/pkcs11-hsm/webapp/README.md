# Vulnerable web app behind HSM-backed TLS (`webapp/`)

Lab-only Python app (`app.py`, stdlib HTTP server + SQLite) with deliberate
SQL injection, auth bypass, reflected XSS, path traversal, command injection,
SSRF, unsafe `eval` template rendering and response secret/stack-trace leaks.
It is served by Arremon with all TLS private keys held in distinct SoftHSM
tokens loaded through the PKCS#11 module.

See the master walkthrough in [`../README.md`](../README.md) for the complete
setup, manual CSR/demo CA and ACME flows, configuration and verification.

## Setup and start

```sh
cd examples/pkcs11-hsm
sh scripts/setup.sh        # tokens, keys, manual certs, ACME bootstrap
sh webapp/start.sh         # backend :9100 + 4 TLS listeners
sh webapp/stop.sh          # stops Arremon, backend and demo ACME CA
```

TLS listeners (all keys in SoftHSM; matching X.509 certs imported with the
same CKA_ID):

| URL / port | Identity (token / CKA_ID / alg) | Issuance | Verify with |
|---|---|---|---|
| `https://app.hsm.test:8443/` | `web-manual-ec` / `01` / EC-P256 | manual CSR → demo CA | `runtime/demo-ca/demo-ca.crt` |
| `https://acme.test:8444/` | `web-acme-ec` / `02` / EC-P256 | ACME HTTP-01 | `runtime/certs/acme-ca-root.pem` |
| `https://app.hsm.test:8445/` | `web-manual-mldsa` / `03` / ML-DSA-65 | manual CSR → demo CA | `runtime/demo-ca/demo-ca.crt` + OpenSSL ≥ 3.5 TLS 1.3 client |
| `https://localhost:8446/` | `web-acme-mldsa` / `04` / ML-DSA-65 | ACME HTTP-01 | `runtime/certs/acme-ca-root.pem` + OpenSSL ≥ 3.5 TLS 1.3 client |

Also: HTTP→HTTPS redirect on `127.0.0.1:8480`, ACME HTTP-01 webroot responder
on `127.0.0.1:15002`, admin socket `/tmp/arremon-hsm/webapp.sock`, logs under
`runtime/logs/webapp.log`.

The rendered config is `runtime/conf/webapp.conf` from `arremon.conf.in`
(plus one-shot `acme-bootstrap.conf.in` and admin-only `bootstrap.conf.in`).
Two ACME jobs run in the background and renew certificates; the configured
`acme_renew_hook` imports renewed certificate chains back into the HSM as
X.509 objects with the same CKA_IDs. Certificate changes are hot-reloaded by
core without restarting Arremon.

## Manual commands

```sh
. ../scripts/env.sh
# Generate/recheck keys, issue manual certificates, import into HSM
sh ../scripts/keygen.sh
sh ../scripts/manual-issue.sh
# Inspect HSM objects and certificates
pkcs11-tool --module "$HSM_LIB" --token-label web-manual-ec --login --pin "$HSM_PIN" -O
"$DEMO_OPENSSL" x509 -in runtime/certs/web-manual-mldsa.crt -noout -text | grep -E 'Public Key Algorithm|DNS:'
# Sign/verify via the admin crypto provider API
"$ARREMON_BIN" --admin "$WEBAPP_ADMIN" crypto public-key pkcs11 "$WEB_MANUAL_MLDSA_URI"
```

The vulnerable endpoints and sample payloads are listed in
[`../README.md`](../README.md#web-app-tls-listeners-and-vulnerable-endpoints).
Never expose this backend outside localhost.
