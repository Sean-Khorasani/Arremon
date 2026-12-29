# PKCS#11 / SoftHSM TLS web app + WAF reverse proxy

Two coupled, fully local labs built on the **copied Janus CryptoBOM SoftHSM
runtime** and Minnow's generic PKCS#11 crypto provider:

1. **`webapp/`** — an intentionally vulnerable Python web application served
   by Minnow over four TLS listeners whose ECDSA and ML-DSA-65 private keys
   live in **different SoftHSM tokens/slots**. Certificates are obtained both
   through a **manual CSR → demo CA → X.509 HSM import** flow and through
   **ACME HTTP-01 issuance/auto-renewal** from a local Pebble demo CA.
2. **`waf-proxy/`** — a Minnow reverse proxy acting as a commercial-style L7
   WAF between a browser and the first app. The WAF has its own HSM-resident
   TLS key pairs (ECDSA for active/passive proxies, ML-DSA-65 for the active
   proxy's TLS 1.3 listener) and ships 15 structured rules with severities,
   alert-only vs block actions, JSONL SOC audit logs, Prometheus counters and
   proper `403` JSON block responses. Active mode blocks/logs; passive mode
   alerts/logs without blocking.

Everything is configurable from [`config.env`](config.env): SoftHSM token
labels/slots, CKA IDs/labels, key algorithms, certificate/CSR paths, domains,
ports, demo CA/ACME endpoints, renewal interval, admin socket directory and
the Minnow/OpenSSL build prefixes.

> **Lab only.** The web app deliberately contains SQL injection, auth bypass,
> reflected XSS, path traversal, command injection, SSRF and unsafe template
> evaluation. The demo CA, Pebble ACME CA, SoftHSM PINs and local HTTP-01
> challenge port are test fixtures only. Never expose this app or its keys to
> a real network.

## Layout

```text
examples/pkcs11-hsm/
├── config.env                 # all knobs (tokens, IDs, algorithms, ports, paths)
├── hsm/                       # curated copy of Janus_CryptoBOM/HSM Linux runtime
│   ├── runtime/               # SoftHSM 2.7.0 PQC module + tools + OpenSSL 3.5 libcrypto
│   ├── linux-tokens/          # original JanusTestToken token store
│   ├── config/                # original Janus softhsm2*.conf files
│   ├── README.janus.md        # original Janus HSM documentation
│   └── README.md              # what was copied and why
├── demo-ca/
│   ├── init-ca.sh             # local ECDSA P-384 root CA for manual issuance
│   ├── sign-csr.sh            # signs ECDSA or ML-DSA CSRs with OpenSSL >= 3.5
│   └── acme/                  # Pebble RFC 8555 demo CA (build/start/stop)
├── scripts/
│   ├── setup.sh               # one-shot end-to-end setup
│   ├── init-hsm.sh            # reset/copy Janus token store + init 7 tokens
│   ├── keygen.sh              # Minnow PKCS#11 keygen for all 7 identities
│   ├── make-csr.py            # CSR built/signed through Minnow admin socket
│   ├── manual-issue.sh        # CSR -> demo CA -> HSM X.509 object
│   ├── import-cert.sh         # CKO_CERTIFICATE import with same CKA_ID
│   ├── acme-bootstrap.sh      # initial ACME issuance + HSM import
│   ├── acme-post-renew.sh     # acme_renew_hook: re-import renewed certs
│   ├── render-conf.sh/.py     # renders runtime/conf/*.conf from config.env
│   ├── hsm-info.sh, pkcs11_slots.py
│   ├── build-minnow.sh        # OpenSSL-backend Minnow in runtime/bin/minnow
│   ├── bootstrap-server.sh    # short-lived admin-only Minnow for key/CSR ops
│   ├── soc-summary.py         # aggregates WAF SOC alert JSONL logs
│   ├── probe.sh / probe.py    # 77-check end-to-end verification
│   └── stop-all.sh
├── webapp/                    # vulnerable app + Minnow TLS front (4 listeners)
├── waf-proxy/                 # WAF proxy configs, start/stop, 15 rules
└── runtime/                   # generated state (git-ignored): tokens, certs, logs
```

## Prerequisites

- Linux x86_64 (the copied Janus SoftHSM binaries are x86_64) with
  `pkcs11-tool`, Python 3, `curl`, `sha256sum` and standard build tools.
- **OpenSSL ≥ 3.5 CLI with ML-DSA support** for the manual demo CA and CSR
  checks. `scripts/env.sh` auto-detects `$HOME/.local/bin/openssl`,
  `$HOME/.local/openssl-4.1.1/bin/openssl`, `/usr/local/bin/openssl` and the
  system `openssl`, and can be overridden with `DEMO_OPENSSL=...`.
- **OpenSSL ≥ 3.5 development files** for Minnow's OpenSSL backend (the example
  defaults to `MINNOW_OPENSSL_PREFIX=$HOME/.local/openssl-4.1.1`, override it
  for your install). ML-DSA TLS listeners require OpenSSL with ML-DSA support;
  the example is verified with OpenSSL 4.1.1 and system OpenSSL 3.0.13 also
  builds/tests the classical paths.
- **Go** for the vendored Pebble ACME CA. The script requests
  `GOTOOLCHAIN=go1.27.0` (the default `ACME_PEBBLE_VERSION`, required for
  Pebble to accept ML-DSA CSRs); `build.sh` falls back to a cached
  `<repo>/local/pebble-mldsa` when that toolchain is unavailable.
- The repo's `third-party/pebble` source snapshot (vendored in this tree).

## Quick start

```sh
cd examples/pkcs11-hsm

# 1) Reset tokens from the copied Janus store, build Minnow (OpenSSL backend)
#    + modules, render configs, create demo CA, generate all 7 HSM key pairs,
#    issue 5 manual certs and import X.509 objects, bootstrap 2 ACME certs.
sh scripts/setup.sh

# 2) Start the vulnerable app behind 4 HSM-backed TLS listeners
sh webapp/start.sh
#    manual ECDSA  https://app.hsm.test:8443/       (HSM key/CKA_ID 01)
#    ACME   ECDSA  https://acme.test:8444/          (HSM key/CKA_ID 02)
#    manual ML-DSA https://app.hsm.test:8445/       (HSM key/CKA_ID 03, TLS 1.3)
#    ACME   ML-DSA https://localhost:8446/          (HSM key/CKA_ID 04, TLS 1.3)

# 3) Start the WAF reverse proxy (auto-starts webapp if needed)
sh waf-proxy/start.sh
#    active  ECDSA  https://waf.hsm.test:9443/      (HSM key/CKA_ID 11)
#    passive ECDSA  https://waf.hsm.test:9444/      (HSM key/CKA_ID 12)
#    active  ML-DSA https://waf-mldsa.hsm.test:9445/ (HSM key/CKA_ID 13, TLS 1.3)

# 4) Stop everything (webapp, WAFs, demo ACME CA, helper servers)
sh scripts/stop-all.sh
```

Or run the automated end-to-end verification (resets tokens, runs setup,
starts/stops everything and checks 77 invariants):

```sh
sh scripts/probe.sh
# PROBE_SKIP_SETUP=1 sh scripts/probe.sh   # reuse existing setup/slots
# PROBE_KEEP=1 sh scripts/probe.sh         # leave services running for inspection
# PROBE_ACME_RENEW_INTERVAL=5 sh scripts/probe.sh
```

The probe writes `HSM-PASS ...` / `HSM-FAIL ...` lines and ends with
`HSM probe: 77 passed, 0 failed`.

## HSM layout (tokens = separate SoftHSM slots)

`scripts/init-hsm.sh` copies the original `JanusTestToken` token store from
`hsm/linux-tokens/` into `runtime/tokens/` and initializes seven additional
tokens (one per identity, so every key pair is isolated in its own slot).
`scripts/hsm-info.sh` prints the live 0-based initialized slot table:

| Identity | SoftHSM token (slot) | CKA_ID | Key alg | Purpose | Cert / domain |
|---|---|---|---|---|---|
| `WEB_MANUAL_EC` | `web-manual-ec` | `01` | EC-P256 | Webapp manual CSR → demo CA; TLS `:8443` | `web-manual-ec.crt` / `app.hsm.test` |
| `WEB_ACME_EC` | `web-acme-ec` | `02` | EC-P256 | Webapp ACME HTTP-01; TLS `:8444` | `web-acme-ec.crt` / `acme.test` |
| `WEB_MANUAL_MLDSA` | `web-manual-mldsa` | `03` | ML-DSA-65 | Webapp manual CSR → demo CA; TLS `:8445` | `web-manual-mldsa.crt` / `app.hsm.test` |
| `WEB_ACME_MLDSA` | `web-acme-mldsa` | `04` | ML-DSA-65 | Webapp ACME HTTP-01; TLS `:8446` | `web-acme-mldsa.crt` / `localhost` |
| `WAF_ACTIVE_EC` | `waf-active-ec` | `11` | EC-P256 | Active WAF TLS `:9443` | `waf-active-ec.crt` / `waf.hsm.test` |
| `WAF_PASSIVE_EC` | `waf-passive-ec` | `12` | EC-P256 | Passive WAF TLS `:9444` | `waf-passive-ec.crt` / `waf.hsm.test` |
| `WAF_MLDSA` | `waf-mldsa` | `13` | ML-DSA-65 | Active WAF ML-DSA TLS `:9445` | `waf-mldsa.crt` / `waf-mldsa.hsm.test` |

All tokens use user PIN `1234` and SO PIN `5678` by default. Key generation
uses Minnow's admin commands through the `pkcs11` module
(`crypto keygen pkcs11 pkcs11:token=<token>;id=<id>;<label> <alg>`), so private
keys never leave the SoftHSM token. The matching X.509 certificates are
written back into the token as `CKO_CERTIFICATE` objects with the **same
CKA_ID** as the private/public key pair (`scripts/import-cert.sh`).

### Using slot indexes instead of token labels

By default `PKCS11_SLOT_MODE=token` and key URIs select tokens by stable
label: `pkcs11:token=web-manual-ec;id=01`. Set `PKCS11_SLOT_MODE=slot` (or a
per-identity override such as `WAF_ACTIVE_EC_SLOT=4`) to emit
`pkcs11:slot=<n>;id=<id>` URIs based on the live initialized-slot table.
`id=`, `label=`, `token=`, `slot=` and `slot_id=` are all understood by the
PKCS#11 provider; values for all identities are rendered into
`runtime/conf/pkcs11.env` after every `render-conf.sh` run.

### Copied Janus SoftHSM runtime

The original `/home/shahin/src/Janus_CryptoBOM/HSM` tree is ~4.9 GB because it
also contains full OpenSSL/SoftHSM build trees and Windows binaries. This
example copies the curated Linux runtime needed for PQC:

- `hsm/runtime/lib/softhsm/libsofthsm2.so` — SoftHSM **2.7.0** built against
  OpenSSL 3.5 with ML-DSA (`CKM_ML_DSA_KEY_PAIR_GEN`, `CKM_ML_DSA`).
- `hsm/runtime/bin/softhsm2-util`, `softhsm2-keyconv` — matching tools.
- `hsm/runtime/lib/libcrypto.so.3` — the OpenSSL 3.5 runtime that the copied
  module links against (loaded with `LD_LIBRARY_PATH` by `scripts/env.sh`).
- `hsm/linux-tokens/` — the original `JanusTestToken` token directory.
- `hsm/config/` and `hsm/README.janus.md` — original config/documentation for
  provenance. See [`hsm/README.md`](hsm/README.md) for details.

`runtime/` is generated per checkout and ignored by git; `setup.sh` resets it
from `hsm/` when `RESET_TOKENS=1` (the default).

## Manual CSR → demo CA → HSM X.509 flow

`sh scripts/setup.sh` runs this for the five manual identities:

1. **Key pair in HSM.** `scripts/keygen.sh` starts a short-lived admin-only
   Minnow (`scripts/bootstrap-server.sh`), loads the `pkcs11` module and runs
   `crypto keygen pkcs11 <uri>;label=<label> <alg>` (e.g. `EC-P256` or
   `ML-DSA-65`). It verifies the public key is readable with
   `crypto public-key`.
2. **Minnow-signed CSR.** `scripts/make-csr.py` asks the same admin socket
   for `crypto public-key pkcs11 <uri>` and signs the DER `CertificationRequestInfo`
   via `crypto sign-hex pkcs11 <uri> ECDSA-RAW|ML-DSA-65 <hex-tbs>`.
   It encodes CN + DNS/IP SANs and writes `runtime/csr/<name>.csr.{der,pem}`.
   The private key never leaves the token.
3. **Demo CA issuance.** `demo-ca/init-ca.sh` creates a local ECDSA P-384
   root CA (`runtime/demo-ca/demo-ca.crt`); `demo-ca/sign-csr.sh` signs the
   ECDSA or ML-DSA CSR using OpenSSL ≥ 3.5 with serverAuth EKU and SANs.
4. **X.509 object in HSM.** `scripts/import-cert.sh` converts the PEM
   certificate to DER and uses `pkcs11-tool --write-object --type cert --id
   <CKA_ID>` to store it as `CKO_CERTIFICATE` in the same token, replacing any
   previous object with that ID, then verifies the listing.

You can repeat the manual flow alone (e.g. after editing a domain/ID/token and
rerunning `render-conf.sh`):

```sh
sh scripts/keygen.sh
sh scripts/manual-issue.sh
pkcs11-tool --module hsm/runtime/lib/softhsm/libsofthsm2.so \
  --token-label web-manual-ec --login --pin 1234 -O
```

The Minnow TLS listeners use `tls_key pkcs11:token=...;id=...` with
`tls_cert runtime/certs/<name>.crt`. For ML-DSA certificates, core's OpenSSL
backend uses the built-in `tls_hsm_mldsa.c` provider to route TLS 1.3
signature operations through the generic
`mf_modules_crypto_sign(..., "ML-DSA-65", ...)` host API; no PKCS#11 code is
linked into core.

## ACME issuance and renewal from the local demo CA

`demo-ca/acme/` builds and runs **Pebble** (RFC 8555) with an ephemeral CA
root under `runtime/acme-ca/`, publishing the current root PEM to
`runtime/certs/acme-ca-root.pem` (and its SHA-256 in
`runtime/certs/acme-issued-root.sha256`). Pebble validates HTTP-01 challenges
against port `ACME_CHALLENGE_PORT` (`15002` default).

- `scripts/acme-bootstrap.sh` starts Pebble, runs a one-shot Minnow config
  (`runtime/conf/acme-bootstrap.conf`) with **two independent `module acme`
  blocks**:
  - `web-acme-ec` — domain `acme.test`, key `pkcs11:token=web-acme-ec;id=02`,
    ECDSA P-256, CSR signed in HSM.
  - `web-acme-mldsa` — domain `localhost`, key
    `pkcs11:token=web-acme-mldsa;id=04`, ML-DSA-65, CSR signed in HSM.
  It then calls `scripts/acme-post-renew.sh`, which imports the issued
  certificate chains into the matching SoftHSM tokens as X.509 objects with
  the same CKA_IDs.
- The regular webapp config (`webapp/minnow.conf`) keeps both `module acme`
  jobs running with `renew_interval_s ${ACME_RENEW_INTERVAL}` (default 20 s).
  When a certificate file is rewritten, core's mtime watcher reloads the TLS
  context without downtime and runs `acme_renew_hook`, which re-imports the
  renewed certificates into the HSM as X.509 objects. The ACME client
  tolerates Pebble reusing an already-valid authorization during renewal.
- Because the Pebble CA root is regenerated on each process start,
  `webapp/start.sh` ensures the CA is running and `acme-bootstrap.sh`
  re-issues certificates whenever the current root hash differs from
  `acme-issued-root.sha256`.
- `demo-ca/acme/stop.sh` (and `scripts/stop-all.sh`) stops Pebble.

Two different ACME domains are used intentionally: Pebble serializes
authorizations per identifier and `localhost` vs `acme.test` avoids a
challenge race between the two concurrent HSM jobs.

## Web app TLS listeners and vulnerable endpoints

`webapp/start.sh` starts the Python backend on `127.0.0.1:9100` (stdlib
`http.server` + SQLite) and Minnow on:

| URL | Certificate/key | Verification |
|---|---|---|
| `https://app.hsm.test:8443/` | manual ECDSA cert, HSM key ID `01` | `--cacert runtime/demo-ca/demo-ca.crt` |
| `https://acme.test:8444/` | ACME ECDSA chain, HSM key ID `02` | `--cacert runtime/certs/acme-ca-root.pem` |
| `https://app.hsm.test:8445/` | manual ML-DSA-65 cert, HSM key ID `03` | OpenSSL ≥ 3.5 client, TLS 1.3 |
| `https://localhost:8446/` | ACME ML-DSA-65 chain, HSM key ID `04` | OpenSSL ≥ 3.5 client, TLS 1.3 |

Plain HTTP on `127.0.0.1:8480` redirects to `https://app.hsm.test:8443/`, and
`127.0.0.1:15002` serves the ACME HTTP-01 webroot. Admin socket:
`/tmp/minnow-hsm/webapp.sock`. Stop with `sh webapp/stop.sh` (also stops the
demo ACME CA).

Intentional vulnerabilities (see [`webapp/app.py`](webapp/app.py)):

| Route | Vulnerability | Example payload |
|---|---|---|
| `GET /search?q=` | SQLite string-interpolated SQL injection + verbose SQL error | `' UNION SELECT 1,2,3,4 --` |
| `POST /login` (form or JSON) | SQL injection auth bypass (`admin'--`) | `username=admin'--&password=x` |
| `GET /profile?name=` | Reflected XSS (unescaped HTML) | `<script>alert(1)</script>` |
| `GET /download?file=` | Path traversal / arbitrary file read | `../../etc/passwd` |
| `GET /ping?host=` | OS command injection via `/bin/sh -c` | `127.0.0.1;cat /etc/passwd` |
| `GET /fetch?url=` | SSRF (including localhost/file URLs) | `http://127.0.0.1:9100/api/hello` |
| `GET /render?tpl=` | Unsafe template/`eval` (SSTI-like) | `{{7*7}}` |
| `GET /debug/config` | Verbose secret/stack-trace leak (`AKIA...`, passwords) | response inspected by WAF |
| `GET /api/hello`, `/healthz` | Benign JSON endpoints for WAF allow tests | — |

## WAF reverse proxy (`waf-proxy/`)

`waf-proxy/start.sh [active|passive|all]` starts up to two Minnow instances
in front of `https://127.0.0.1:8443` (upstream TLS verified against the demo
CA with `proxy_tls_verify 1` / `proxy_tls_ca`). Each instance uses its own
SoftHSM token/key for TLS: active ECDSA on `:9443`, passive ECDSA on `:9444`,
and active ML-DSA-65 on `:9445`. Upstream request `Host`/scheme is handled by
`proxy`; logs are JSONL access logs plus JSONL SOC audit alerts:

- Active: `runtime/logs/waf-active-access.jsonl`,
  `runtime/logs/waf-active-alerts.jsonl`, admin
  `/tmp/minnow-hsm/waf-active.sock`.
- Passive: `runtime/logs/waf-passive-access.jsonl`,
  `runtime/logs/waf-passive-alerts.jsonl`, admin
  `/tmp/minnow-hsm/waf-passive.sock`.

`waf-proxy/rules.conf` defines 15 rules with the structured syntax:

```nginx
rule <id> <severity> <block|alert> <body|regex|response_body|response_regex> "<pattern>" "<message>"
```

| ID | Severity | Action (active mode) | Detection |
|---|---|---|---|
| 1001 | critical | block | SQL injection (UNION/error/time-based) |
| 1002 | critical | block | SQL auth bypass/comment (`or 1=1`, `admin'--`) |
| 1003 | high | block | XSS (`<script>`, `javascript:`, event handlers, `alert(`) |
| 1004 | critical | block | Path traversal / LFI (`../`, `%2e%2e`, `/etc/passwd`, `file://`) |
| 1005 | critical | block | OS command injection (`;cat`, `;id`, `|sh`, backticks) |
| 1006 | high | block | SSRF (metadata IP, localhost/127.0.0.1 URLs, `gopher://`) |
| 1007 | medium | alert | Scanner tool user-agent (`sqlmap`, `nikto`, `nmap`, ...) |
| 1008 | critical | block | Log4Shell / JNDI lookups (`${jndi:ldap:...}`) |
| 1009 | high | block | SSTI / unsafe template markers (`{{...}}`, `<%`) |
| 1010 | high | block | XXE (`<!ENTITY`, `SYSTEM file:`) |
| 1011 | critical | block | Response DLP: secret/credential leak (`AKIA...`, private key headers) |
| 1012 | medium | alert | Response: verbose traceback/stack-trace disclosure |
| 1013 | high | block | CRLF/header injection (`%0d%0aSet-Cookie:` etc.) |
| 1014 | medium | alert | Sensitive/debug endpoint probe (`/debug/`, `/actuator/env`, ...) |
| 1015 | high | block | Debug marker request body (`X-Debug-Internal: true`) |

Behavior:

- **Passive (`mode detect`)**: all rules evaluate and write `waf_alert`
  audit events + logs; nothing is blocked, so vulnerable responses (SQL data,
  reflected XSS, leaked secrets) are returned to the client for SOC triage.
- **Active (`mode block`)**: `action=block` rules return `403 Forbidden` with
  configurable JSON `deny_body`
  (`{"error":"blocked_by_waf",...}`), `Content-Type: application/json`,
  `X-WAF-Engine: Minnow-WAF/1.1`, `X-WAF-Policy: pkcs11-hsm-lab-block`,
  `X-WAF-Mode: block`, `X-WAF-Rule: <id>`; `action=alert` rules (1007, 1012,
  1014) still pass through while logging/auditing/alerting. All benign
  responses carry `X-WAF-Engine` / `X-WAF-Mode` headers.
- Audit events are emitted through Minnow's `audit_log` JSONL sink and
  include fields such as `module`, `event` (`waf_alert` / `waf_block`),
  `detail` (`id=... severity=... phase=... rule_action=... enforcement=...`) and `waf_blocked_response` audit events for blocked requests, `method`, `path`,
  `client_ip`. Prometheus counters on `/__minnow_metrics` include
  `minnow_module_waf_requests_total`, `minnow_module_waf_alerts_total`,
  `minnow_module_waf_blocked_total`.

Try it:

```sh
cd examples/pkcs11-hsm
. scripts/env.sh
# Active WAF: benign request
curl --cacert runtime/demo-ca/demo-ca.crt \
  --resolve waf.hsm.test:9443:127.0.0.1 https://waf.hsm.test:9443/api/hello
# Active WAF: SQLi is blocked with 403 JSON + X-WAF-Rule: 1001
curl -i --cacert runtime/demo-ca/demo-ca.crt \
  --resolve waf.hsm.test:9443:127.0.0.1 \
  'https://waf.hsm.test:9443/search?q=%27%20UNION%20SELECT%201,2,3,4%20--'
# Passive WAF: same request is allowed (200) but alerted
curl -i --cacert runtime/demo-ca/demo-ca.crt \
  --resolve waf.hsm.test:9444:127.0.0.1 \
  'https://waf.hsm.test:9444/search?q=%27%20UNION%20SELECT%201,2,3,4%20--'
# Active WAF ML-DSA-65 TLS listener (OpenSSL >= 3.5 client)
printf 'GET /api/hello HTTP/1.1\r\nHost: waf-mldsa.hsm.test\r\nConnection: close\r\n\r\n' | \
  "$DEMO_OPENSSL" s_client -connect 127.0.0.1:9445 \
    -servername waf-mldsa.hsm.test -tls1_3 \
    -CAfile runtime/demo-ca/demo-ca.crt -sigalgs mldsa65 -quiet
# SOC summary over both JSONL alert logs
python3 scripts/soc-summary.py \
  runtime/logs/waf-active-alerts.jsonl runtime/logs/waf-passive-alerts.jsonl
```

## Configuration

All values in [`config.env`](config.env) can also be overridden in the
environment before running a script, e.g.
`WAF_ACTIVE_TLS_PORT=10443 ACME_RENEW_INTERVAL=5 sh scripts/setup.sh`.
After changing configuration, rerun `sh scripts/setup.sh` (or
`sh scripts/render-conf.sh` for config-only edits) and restart the examples.

| Variable(s) | Default | Meaning |
|---|---|---|
| `HSM_PIN`, `HSM_SO_PIN` | `1234`, `5678` | SoftHSM user/SO PINs used by `init-hsm.sh`, `pkcs11-tool` and Minnow |
| `PKCS11_SLOT_MODE` | `token` | `token` = URI `pkcs11:token=<label>;id=<id>`; `slot` = `pkcs11:slot=<index>;id=<id>` |
| `*_TOKEN`, `*_SLOT`, `*_ID`, `*_LABEL`, `*_ALG`, `*_CERT`, `*_DOMAIN` | see table above | Per-identity token/slot override, CKA_ID, key label, algorithm (`EC-P256`, `EC-P384`, `EC-P521`, `RSA-2048/3072/4096`, `ML-DSA-44/65/87`), cert file and domain |
| `RESET_TOKENS` | `1` | Reset `runtime/tokens` from `hsm/linux-tokens` and re-init tokens |
| `DEMO_OPENSSL` | auto-detected ≥3.5 | OpenSSL CLI with ML-DSA for demo CA/CSR checks |
| `MINNOW_OPENSSL_PREFIX` | `$HOME/.local/openssl-4.1.1` | OpenSSL prefix used to build `runtime/bin/minnow` |
| `MINNOW_MODULE_DIR` | `<repo>/build/modules` | Minnow module shared libraries |
| `ACME_DOMAIN`, `ACME_CA_LISTEN`, `ACME_CA_MANAGEMENT`, `ACME_CA_TLS_PORT`, `ACME_CA_DIRECTORY` | `acme.test`, `127.0.0.1:14020`, `127.0.0.1:15020`, `15003`, `https://127.0.0.1:14020/dir` | Pebble demo CA listener/management/directory |
| `ACME_CHALLENGE_PORT` | `15002` | HTTP-01 challenge responder port Pebble validates |
| `ACME_RENEW_INTERVAL` | `20` | Seconds between ACME renewal attempts in the running webapp |
| `ACME_PEBBLE_VERSION` | `go1.27.0` | Go toolchain used to build Pebble (`local/pebble-mldsa` fallback) |
| `WEBAPP_BIND`, `WEBAPP_BACKEND_PORT`, `WEBAPP_HTTP_PORT` | `127.0.0.1`, `9100`, `8480` | Bind/backend/redirect ports |
| `WEB_TLS_PORT_MANUAL_EC`, `WEB_TLS_PORT_ACME_EC`, `WEB_TLS_PORT_MANUAL_MLDSA`, `WEB_TLS_PORT_ACME_MLDSA` | `8443`, `8444`, `8445`, `8446` | Webapp TLS listeners |
| `WAF_ACTIVE_TLS_PORT`, `WAF_PASSIVE_TLS_PORT`, `WAF_MLDSA_TLS_PORT` | `9443`, `9444`, `9445` | WAF TLS listeners |
| `BOOTSTRAP_HTTP_PORT` | `18090` | Helper admin server HTTP port |
| `SOCKET_DIR`, `WEBAPP_ADMIN`, `WAF_ACTIVE_ADMIN`, `WAF_PASSIVE_ADMIN`, `BOOTSTRAP_ADMIN`, `ACME_BOOTSTRAP_ADMIN` | `/tmp/minnow-hsm/*.sock` | Unix admin sockets (kept under `/tmp`; WSL mounts may reject bind on `/mnt/*`) |

WAF rules, severity/action/response body/headers live in
[`waf-proxy/rules.conf`](waf-proxy/rules.conf) and
[`waf-proxy/minnow.conf.in`](waf-proxy/minnow.conf.in).

## Verification evidence

`scripts/probe.sh` (77 checks) verifies end-to-end:

- setup succeeds; copied Janus token + 7 example tokens initialized; distinct
  token slots per identity;
- each of the 7 tokens contains private key + public key + X.509 certificate
  objects with the expected CKA_ID (same ID for key/cert);
- manual certs verify against the demo CA; ACME chains verify against the
  demo ACME root; manual CSRs verify with OpenSSL and carry DNS+IP SANs;
- HSM provider public keys match X.509 certificate public keys (all 7
  identities); ML-DSA-65 certificates carry ML-DSA-65 SPKIs;
- HSM ML-DSA-65 signature verifies with the cert public key via
  OpenSSL 4.1.1 `pkeyutl -verify`, and a tampered signature is rejected;
- all four webapp TLS listeners serve HTTP (EC + ML-DSA, manual + ACME),
  ML-DSA handshakes negotiate `Peer signature type: mldsa65` over TLS 1.3 and
  verify against the right CA; HTTP `:8480` redirects to HTTPS;
- WAF active (:9443) returns 200 for benign traffic, blocks SQLi/auth
  bypass/XSS/traversal/cmdi/SSRF/JNDI/SSTI/response-DLP with 403 + JSON +
  `X-WAF-Rule`, allows alert-only scanner UA; WAF ML-DSA (:9445) uses its own
  HSM key and proxies 200; passive (:9444) allows SQLi/XSS/DLP while logging;
- SOC JSONL logs contain active `waf_block` events for rules 1001–1006,
  1008, 1009, 1011 and `waf_alert` for 1007, plus passive alerts with no
  blocks; `soc-summary.py` aggregates them; Prometheus WAF metrics expose
  counters with nonzero blocked count;
- ACME auto-renewal produces new ECDSA and ML-DSA serials, imports renewed
  certs into HSM as X.509 objects with the same CKA_IDs, and after admin
  `reload` both TLS listeners serve the renewed certificate serials.

Useful manual inspection commands:

```sh
. scripts/env.sh
sh scripts/hsm-info.sh
pkcs11-tool --module "$HSM_LIB" --token-label web-acme-mldsa --login --pin "$HSM_PIN" -O
"$DEMO_OPENSSL" x509 -in runtime/certs/web-acme-mldsa.crt -noout -serial -issuer -subject -ext subjectAltName
"$MINNOW_BIN" --admin "$WEBAPP_ADMIN" list
"$MINNOW_BIN" --admin "$WEBAPP_ADMIN" crypto public-key pkcs11 "$WEB_MANUAL_MLDSA_URI"
"$MINNOW_BIN" --admin "$WEBAPP_ADMIN" reload
ps -ef | grep -E 'minnow|pebble|webapp/app.py' | grep -v grep
```

## Troubleshooting

- **`bind` failed for Unix socket under `/mnt/d/...`** — WSL/DrvFs mount
  restrictions; keep `SOCKET_DIR=/tmp/minnow-hsm` (default) or another local
  filesystem.
- **Port already in use** — stop other examples (`examples/tls_demo`,
  `tls_pq_demo`, `microservices_gateway`, `http2_demo` share 8443–8446) or
  override the `*_TLS_PORT` variables in `config.env`; `scripts/stop-all.sh`
  stops this example's processes only.
- **`demo-ca: OpenSSL >= 3.5 CLI with ML-DSA support not found`** — install
  OpenSSL 4.x (or 3.5+) and point `DEMO_OPENSSL` / `MINNOW_OPENSSL_PREFIX` at
  it.
- **Pebble build fails** — ensure Go is installed and `GOTOOLCHAIN=go1.27.0`
  can be downloaded, or place a prebuilt ML-DSA-capable Pebble at
  `local/pebble-mldsa` in the repo root.
- **Stale tokens/ports after aborted run** — `sh scripts/stop-all.sh`, then
  rerun `RESET_TOKENS=1 sh scripts/setup.sh`.
- **`tls_key` ML-DSA start fails on an older OpenSSL build** — the OpenSSL
  backend needs ML-DSA certificate support (OpenSSL ≥ 3.5+); the default
  mbedTLS core build does not support external ML-DSA TLS keys.
