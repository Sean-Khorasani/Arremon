# Third-party WAF lab: ModSecurity + Coraza behind Minnow + SoftHSM

This example demonstrates how **Minnow offloads two real third-party open-source
WAF engines through its native module ABI**, while keeping TLS/SSL termination
and private keys on a **SoftHSM HSM**:

- **ModSecurity v3.0.19** (`libmodsecurity.so.3`) + **OWASP CRS 4.32.0**
- **OWASP Coraza v3.9.0** (`libcoraza.so`, the Go engine's C ABI) + **OWASP CRS 4.32.0**

In front of a deliberately vulnerable, user-interactive web app, Minnow runs
five HTTPS listeners:

| Listener | URL | HSM token / CKA_ID | WAF policy |
|---|---|---|---|
| Direct app | `https://localhost:10443/` | `app-direct-ec` / `25` | none (vulnerable baseline) |
| ModSecurity active | `https://localhost:10444/` | `waf-modsec-active-ec` / `21` | **block** exploit rules, log/audit, 403/400 |
| Coraza active | `https://localhost:10445/` | `waf-coraza-active-ec` / `23` | **block** exploit rules, log/audit, 403/400 |
| ModSecurity detect-only | `https://localhost:10446/` | `waf-modsec-detect-ec` / `22` | **detect + alert only**, pass traffic |
| Coraza detect-only | `https://localhost:10447/` | `waf-coraza-detect-ec` / `24` | **detect + alert only**, pass traffic |

All five private keys live in separate **SoftHSM tokens** (user PIN `1234`,
SO PIN `5678`) from the Janus CryptoBOM SoftHSM 2.7.0 PQC runtime shared with
[`../pkcs11-hsm/hsm`](../pkcs11-hsm/hsm). The matching X.509 certificates are
issued by a local demo CA from HSM-signed CSRs and imported back into the
same token with the **same CKA_ID**. No TLS private-key file exists on disk.

## Research: top 5 open-source WAFs and why these two

The full research report is in [`docs/waf-research.md`](docs/waf-research.md)
(snapshot 2026-12-29, with repository/release metrics and references). Summary:

| Rank | Project | Why it matters | Fit for this example |
|---|---|---|---|
| 1 | **ModSecurity + OWASP CRS** | Classic C++ engine + reference SecLang/CRS ecosystem, standalone `libmodsecurity3` C API | **Selected** — embeddable via Minnow `modsecurity` module |
| 2 | **OWASP Coraza + OWASP CRS** | Modern Go engine, 100% CRS-v4-compatible, connectors (Caddy/Envoy/HAProxy) + `libcoraza` C ABI | **Selected** — embeddable via new Minnow `coraza` module |
| 3 | **SafeLine** | Productised self-hosted WAF/reverse proxy with dashboard, semantic engine, bot challenges (~24k stars) | Not embedded: it replaces the front proxy/TLS layer instead of offloading only WAF inspection |
| 4 | **BunkerWeb** | Full NGINX security server with ModSecurity/CRS, UI, Let's Encrypt, ban/bot plugins (AGPL-3.0) | Not embedded: it is a whole proxy platform, not a WAF library |
| 5 | **open-appsec** | ML-based engine + NGINX/Kong/K8s agents (Apache-2.0 engine, advanced model separate license) | Not CRS/SecLang-centric; deterministic rule mapping and embedding are less direct |

**Why ModSecurity + Coraza:** they are the two strongest CRS-native engines,
genuinely different implementations (C++17 vs Go) with different observability
APIs, permissively Apache-2.0 licensed, and both have compact C ABIs ideal for
Minnow `dlopen` modules. SafeLine/BunkerWeb would duplicate/replace Minnow's
proxy and HSM TLS role; open-appsec is ML/agent-oriented rather than CRS-rule
based. NAXSI is archived upstream (community fork active).

## Architecture

```text
                 HTTPS (demo CA; TLS 1.2/1.3; HSM private keys)
Browser / curl ────────────────┬───────────────────────────────────────────┐
/ built-in web UI             │                                           │
                              ▼                                           ▼
                 Minnow direct listener :10443              Minnow WAF listeners :10444..10447
                 (module pkcs11 + HSM key)                  (module pkcs11 + HSM key +
                              │                              module modsecurity OR coraza)
                              │                                           │
                              │                     ┌─────────────────────┴───────────────────┐
                              │                     │ ModSecurity active :10444 (block)       │
                              │                     │ ModSecurity detect :10446 (DetectionOnly)│
                              │                     │ Coraza active      :10445 (block)       │
                              │                     │ Coraza detect      :10447 (DetectionOnly)│
                              │                     └─────────────────────┬───────────────────┘
                              └──────────────┬─────────────────────────────┘
                                             ▼ HTTP 127.0.0.1:9200
                              Vulnerable Python lab app + /lab/run test console
                                             │
                       JSONL access/audit logs + Prometheus metrics
                       runtime/logs/*-{access,audit}.jsonl, /__minnow_metrics
```

- **HSM TLS offload:** Minnow is built with the OpenSSL backend. `tls_key
  pkcs11:token=<token>;id=<id>` resolves through the generic `pkcs11` crypto
  provider; TLS handshakes sign outside the event loop via Minnow's external
  key handshake offload (memory BIO worker pool by default). The three WAF
  engines never see private keys — Minnow decrypts TLS and hands decrypted
  HTTP requests/responses to the WAF modules through the filter ABI.
- **ModSecurity module:** existing `modules/modsecurity` dlopens
  `libmodsecurity3`, loads `runtime/waf/modsec-{block,detect}.conf` (engine
  config + CRS + custom rules), inspects request headers/body and buffered
  response headers/body, emits `modsecurity_match` + `modsecurity` audit
  events and `minnow_module_modsecurity_*` metrics.
- **Coraza module:** new `modules/coraza` dlopens `libcoraza`, loads
  `runtime/waf/coraza-{block,detect}.conf`, registers matched-rule callbacks,
  inspects request/response phases, emits `coraza_match` + `coraza` audit
  events, `X-WAF-Engine: Coraza` / `X-WAF-Rule: <id>` on blocks, and
  `minnow_module_coraza_*` metrics.
- **Rules:** full unmodified OWASP CRS 4.32.0 (`waf/rules/coreruleset/`) plus
  a small lab rule layer `waf/conf/custom-rules.conf` (response DLP 900100,
  SSTI 900101, SSRF 900102, CRLF 900103, scanner alert 900104). Engine
  recommended configs and `unicode.mapping` are vendored under `waf/conf/`.
- **TLS/HSM credentials:** five separate tokens (`app-direct-ec`,
  `waf-modsec-active-ec`, `waf-modsec-detect-ec`, `waf-coraza-active-ec`,
  `waf-coraza-detect-ec`) in `runtime/tokens/`, copied from the Janus token
  store and initialized fresh. Keygen uses Minnow's admin
  `crypto keygen pkcs11 ... EC-P256`; CSRs are signed by Minnow's PKCS#11
  provider via `crypto sign-hex pkcs11 ... ECDSA-RAW`; the local ECDSA P-384
  demo CA signs them; `pkcs11-tool` imports each X.509 cert into the token
  with the same `CKA_ID`.

## Prerequisites

- Linux x86_64, Python 3, `curl`, `pkcs11-tool`, system `openssl` CLI and
  development headers for Minnow's OpenSSL backend.
- The shared SoftHSM runtime from [`../pkcs11-hsm/hsm`](../pkcs11-hsm/hsm)
  (already in this repository; override `HSM_SHARED_DIR` if moved).
- For building the third-party libraries from source on first run (cached
  under the git-ignored `local/third-party-waf/`; this workspace already has
  them built as `prefix/lib/libmodsecurity.so.3` and
  `prefix/lib/libcoraza.so`):
  - C/C++ compiler, CMake, Make, `pkg-config`, `libpcre2-dev`, `libxml2-dev`,
    `autoconf`/`automake`/`libtool`;
  - Go 1.26+ (libcoraza `go.mod` requires Go 1.26) and network access to
    download pinned sources (`yajl 2.1.0`, `ModSecurity v3.0.19`,
    `libcoraza v1.9.0`) and Go modules.
- OpenSSL 4.1.1 prefix at `$HOME/.local/openssl-4.1.1` by default (override
  `MINNOW_OPENSSL_PREFIX` for another OpenSSL; a system OpenSSL ≥ 3 build also
  works for the external HSM EC keys).
- Loopback ports free: `9200`, `10443`–`10447`, `18092`; admin sockets under
  `/tmp/minnow-tpwaf/`.

## Quick start

```sh
cd examples/third-party-waf

# 1) Build/find libmodsecurity + libcoraza, build Minnow (OpenSSL backend +
#    modules), copy/init SoftHSM tokens, create 5 HSM keys, CSR -> demo CA ->
#    X.509 import into HSM, render runtime configs.
sh scripts/setup.sh

# 2) Start the vulnerable app backend + 5 HSM TLS listeners
sh scripts/start.sh

# 3) Open the lab UI in a browser (demo CA is runtime/demo-ca/demo-ca.crt):
#    https://localhost:10443/  direct        https://localhost:10444/  ModSec active
#    https://localhost:10445/  Coraza active https://localhost:10446/  ModSec detect
#    https://localhost:10447/  Coraza detect
#    Browsers will warn about the local demo CA; trust/import
#    runtime/demo-ca/demo-ca.crt or use curl --cacert.

# 4) Automatic end-to-end verification (156 checks; resets + starts + stops):
sh scripts/probe.sh

# Stop everything:
sh scripts/stop-all.sh
```

The UI works through any of the five listeners. Loaded through
`https://localhost:10444/` (ModSecurity active), the built-in “Run all tests”
matrix sends the same 15 attacks through all five endpoints and shows which
engine blocked vs detected them; the forms let you exercise the app directly
through the listener you are on (forms open results in a new tab or inline).
Try loading the same dashboard via Coraza active (`:10445`), detect-only
(`:10446`/`:10447`), and direct (`:10443`) to compare.

## Built-in web app and user-facing test console

`app/app.py` is a stdlib-only Python app with SQLite and a polished dashboard
(`app/static/index.html`, `app.css`, `app.js`):

- **App features** deliberately vulnerable in the lab (never expose publicly):
  - `/search?q=` — SQL injection in SQLite `LIKE` query
  - `POST /login` — SQL injection authentication bypass
  - `/profile?name=` — reflected XSS
  - `GET/POST /comments` — stored XSS guestbook
  - `/download?file=` — path traversal / arbitrary local file read
  - `/ping?host=` — OS command injection via `/bin/sh -c`
  - `/fetch?url=` — SSRF / arbitrary URL fetch
  - `POST /xml` — XXE via `SYSTEM` entity expansion
  - `/render?tpl=` — unsafe `eval()` (SSTI-like RCE)
  - `POST /upload` — multipart upload preserving filename/content (PHP
    webshell payload test)
  - `/redirect?next=` — open redirect + CRLF/header injection
  - `/debug/config` — returns fake AWS key, DB password, traceback (response DLP)
  - `POST /api/items` — JSON-body SQL injection
- **Test console APIs:** `GET /lab/cases` returns the 15 shared cases and
  endpoint metadata; `GET /lab/run[?case=<id>]` server-side sends the case(s)
  to all five listeners and returns statuses, blocked flags, matched markers,
  `X-WAF-Engine`/`X-WAF-Rule` headers and snippets. These API paths plus
  `/static/` are in the WAF `allow_path` list so the console works through
  active WAF listeners while attack requests are still inspected normally.
- Shared matrix definitions live in `app/lab_cases.py` (used by UI, console
  API and `scripts/probe.py`).

### Vulnerability coverage (15 cases)

| Case | Category | CRS / custom rules observed (detect/active) |
|---|---|---|
| `sqli_search` | SQL injection (UNION) | 942100, 942190, 949110 |
| `sqli_login_bypass` | SQL injection auth bypass | 942100, 949110 |
| `xss_reflected` | Reflected XSS | 941100, 941110, 941160, 941390 |
| `xss_stored` | Stored XSS | 941100, 941110, 941160, 941390 |
| `lfi_traversal` | Path traversal / LFI | 930110 |
| `cmdi_ping` | Command injection | 932235 |
| `ssrf_fetch` | SSRF | 934110, 931100, custom 900102 |
| `xxe_xml` | XXE / malicious DTD | engine XML body parser rule 200002 (blocks with 400) |
| `ssti_render` | SSTI / unsafe eval | 933160, custom 900101 |
| `jndi_log4shell` | Log4Shell / JNDI | 932130, 933135, 944150, custom 900101 |
| `php_webshell_upload` | Webshell upload | 933110 |
| `crlf_redirect` | CRLF / response splitting | 921120, 921160 (plus custom 900103 available) |
| `dlp_response_secret` | Response data leakage | custom phase-4 900100 |
| `scanner_ua` | Scanner / recon | 913100 + custom 900104 alert |
| `json_sqli` | JSON body SQL injection | 942100, 942190 |

All 15 attacks are **blocked** by active ModSecurity and active Coraza
(`Blocked by ModSecurity`/`Blocked by Coraza`, HTTP 403, or 400 for the XML
body-processor reject), and **allowed but logged** (matched rule IDs in JSONL
audit logs) by the two detect-only listeners. The direct listener exposes
each vulnerability. Benign flows (9 checks) pass through all five listeners.

## Configuration (`config.env`)

All values in [`config.env`](config.env) can be overridden in the environment
before running scripts, e.g. `CORAZA_ACTIVE_TLS_PORT=11445 sh scripts/start.sh`.

| Variable | Default | Meaning |
|---|---|---|
| `HSM_SHARED_DIR` | `../pkcs11-hsm/hsm` | Shared SoftHSM runtime copied from Janus CryptoBOM |
| `HSM_PIN`, `HSM_SO_PIN` | `1234`, `5678` | SoftHSM user/SO PINs |
| `RESET_TOKENS` | `1` | Reset `runtime/tokens` and recreate tokens in setup |
| `PKCS11_SLOT_MODE` | `token` | `token` (`pkcs11:token=...;id=...`) or `slot` (`pkcs11:slot=N;id=...`) |
| `APP_DIRECT_*`, `MODSEC_ACTIVE_*`, `MODSEC_DETECT_*`, `CORAZA_ACTIVE_*`, `CORAZA_DETECT_*` | tokens/IDs above | Per-identity token, optional `*_SLOT` override, CKA_ID, label, algorithm, cert path, domain |
| `WAF_BUILD_CACHE`, `WAF_PREFIX`, `WAF_MODSECURITY_LIB`, `WAF_CORAZA_LIB` | `local/third-party-waf/...` | Third-party build cache / library overrides |
| `BUILD_WAF_LIBS` | `auto` | `auto` builds missing libs; `never` requires prebuilt libs |
| `WAF_MODSECURITY_VERSION`, `WAF_CORAZA_VERSION`, `WAF_YAJL_VERSION` | `v3.0.19`, `v1.9.0`, `2.1.0` | Pinned upstream builds |
| `MINNOW_OPENSSL_PREFIX`, `MINNOW_BIN`, `MINNOW_MODULE_DIR` | `$HOME/.local/openssl-4.1.1`, `runtime/bin/minnow`, `build/modules` | Minnow build/runtime overrides |
| `APP_BACKEND_PORT`, `APP_DIRECT_TLS_PORT`, `MODSEC_ACTIVE_TLS_PORT`, `CORAZA_ACTIVE_TLS_PORT`, `MODSEC_DETECT_TLS_PORT`, `CORAZA_DETECT_TLS_PORT` | `9200`, `10443`–`10447` | Backend and five TLS listeners |
| `BOOTSTRAP_HTTP_PORT` | `18092` | Short-lived admin PKCS#11 helper server |
| `SOCKET_DIR`, `*_ADMIN` | `/tmp/minnow-tpwaf/*.sock` | Unix admin sockets (must be on local fs, not WSL `/mnt`) |
| `WAF_ALLOW_PATHS` | `/lab/ /static/ /__minnow_health /__minnow_metrics` | Console/static prefixes skipped by WAF |

WAF policy is in the two module blocks rendered from
`waf/conf/waf-proxy.conf.in` and `waf/conf/modsec-rules.conf.in` /
`coraza-rules.conf.in`; CRS and custom rules are under `waf/rules/` and
`waf/conf/`.

## Manual verification examples

```sh
cd examples/third-party-waf
. scripts/env.sh

# 1) HSM slots and objects (X.509 cert + key pair share CKA_ID)
sh scripts/hsm-info.sh
pkcs11-tool --module "$HSM_LIB" --token-label waf-coraza-active-ec \
  --login --pin "$HSM_PIN" -O

# 2) HSM public key matches the served certificate
"$MINNOW_BIN" --admin "$CORAZA_ACTIVE_ADMIN" \
  crypto public-key pkcs11 "$CORAZA_ACTIVE_URI"
"$DEMO_OPENSSL" x509 -in "$CORAZA_ACTIVE_CERT" -pubkey -noout | \
  "$DEMO_OPENSSL" pkey -pubin -outform DER | xxd -p -c 200

# 3) Active vs detect WAF on the same SQLi payload
curl -i --noproxy '*' --cacert "$DEMO_CA_CERT" \
  'https://localhost:10444/search?q=%27%20UNION%20SELECT%2099%2C%27x%27%2C%27admin%27%2C%27FLAG%27%20--%20'
# -> HTTP 403 + "Blocked by ModSecurity"
curl -i --noproxy '*' --cacert "$DEMO_CA_CERT" \
  'https://localhost:10446/search?q=%27%20UNION%20SELECT%2099%2C%27x%27%2C%27admin%27%2C%27FLAG%27%20--%20'
# -> HTTP 200 vulnerable response (and modsec-detect audit alert)
curl -i --noproxy '*' --cacert "$DEMO_CA_CERT" \
  'https://localhost:10445/debug/config'
# -> HTTP 403 Blocked by Coraza + X-WAF-Engine: Coraza / X-WAF-Rule: 900100

# 4) SOC logs + Prometheus metrics
python3 scripts/soc-summary.py runtime/logs/*-audit.jsonl
curl -sS --noproxy '*' --cacert "$DEMO_CA_CERT" \
  https://localhost:10445/__minnow_metrics | grep minnow_module_coraza
curl -sS --noproxy '*' --cacert "$DEMO_CA_CERT" \
  https://localhost:10444/__minnow_metrics | grep minnow_module_modsecurity

# 5) Built-in console API through active Coraza
curl -sS --noproxy '*' --cacert "$DEMO_CA_CERT" \
  'https://localhost:10445/lab/run?case=sqli_search' | python3 -m json.tool
```

## Logging: where to find what

All generated logs live under `runtime/logs/` (reset on `RESET_TOKENS=1`
setup). Minnow uses three distinct outputs per listener plus the Python app
log:

| Component | Minnow access + module log | Startup/stdout log | Structured SOC audit log |
|---|---|---|---|
| Direct web app (`:10443`) | `runtime/logs/app-direct-access.jsonl` | `runtime/logs/app-direct-stdout.log` | — (no WAF) |
| ModSecurity active (`:10444`) | `runtime/logs/modsec-active-access.jsonl` | `runtime/logs/modsec-active-stdout.log` | `runtime/logs/modsec-active-audit.jsonl` |
| ModSecurity detect-only (`:10446`) | `runtime/logs/modsec-detect-access.jsonl` | `runtime/logs/modsec-detect-stdout.log` | `runtime/logs/modsec-detect-audit.jsonl` |
| Coraza active (`:10445`) | `runtime/logs/coraza-active-access.jsonl` | `runtime/logs/coraza-active-stdout.log` | `runtime/logs/coraza-active-audit.jsonl` |
| Coraza detect-only (`:10447`) | `runtime/logs/coraza-detect-access.jsonl` | `runtime/logs/coraza-detect-stdout.log` | `runtime/logs/coraza-detect-audit.jsonl` |
| Vulnerable Python backend (`:9200`) | — | `runtime/logs/backend.log` | — |
| Setup helper/build logs | — | `bootstrap.log`, `build-minnow.log`, `build-modules.log` | — |

What each file contains:

- **`*-access.jsonl`** — Minnow's configured `log_file` for that instance:
  JSON access records (`req_id`, `client`, `method`, `target`, `proto`,
  `status`, `bytes`, `latency_ms`, `ua`, …) interleaved with plain-text
  Minnow module log lines from `host->log`, such as
  `module: modsecurity: match`, `module: modsecurity: intervention`,
  `module: coraza: match id=... severity=... phase=... msg=...`,
  `module: coraza: request blocked` and the startup preamble.
- **`*-stdout.log`** — process stdout/stderr for the Minnow process: TLS
  backend/version line, module load diagnostics (e.g. `module: coraza:
  loaded libcoraza ... rules=692 mode=block`), and startup/fatal errors.
  Normal per-request and module-match logging goes to `log_file`, not
  stdout.
- **`*-audit.jsonl`** — structured SOC JSONL emitted through Minnow's
  `audit_log` / `host->audit_event` by the WAF modules:
  - `modsecurity_match` / `coraza_match` for every matched `log` rule
    (`id=... severity=... phase=... msg=...`);
  - `modsecurity` / `coraza` for interventions
    (`status=... blocked=1|0 rule_id=...`);
  - every record includes `ts`, `module`, `event`, `detail`, `client_ip`,
    `method`, `path`.
- **`backend.log`** — the intentionally vulnerable Python app's startup and
  per-request access log (`127.0.0.1 - "GET /... HTTP/1.1" 200 -`).
- **Third-party WAF engine logs** — there are no separate ModSecurity or
  Coraza log files (the rendered rule configs set `SecAuditEngine Off`).
  Both engines are loaded as Minnow modules and their matches/blocks are
  surfaced through the module log lines in `*-access.jsonl`, the structured
  events in `*-audit.jsonl`, and Prometheus metrics on `/__minnow_metrics`
  (`minnow_module_modsecurity_*` / `minnow_module_coraza_*`).

Useful commands:

```sh
cd examples/third-party-waf

# Tail live requests through ModSecurity active and all SOC audit events
tail -f runtime/logs/modsec-active-access.jsonl
tail -f runtime/logs/*-audit.jsonl

# Grep module-specific lines (engine name, rule match, block)
grep '^module: modsecurity' runtime/logs/modsec-active-access.jsonl
grep '^module: coraza' runtime/logs/coraza-active-access.jsonl

# Aggregate SOC events by module/rule/action
python3 scripts/soc-summary.py runtime/logs/*-audit.jsonl

# Prometheus counters per active WAF listener
curl -sS --noproxy '*' --cacert runtime/demo-ca/demo-ca.crt \
  https://localhost:10444/__minnow_metrics | grep minnow_module_modsecurity
curl -sS --noproxy '*' --cacert runtime/demo-ca/demo-ca.crt \
  https://localhost:10445/__minnow_metrics | grep minnow_module_coraza
```

## Automatic end-to-end probe

`sh scripts/probe.sh` (156 checks; ~30–60 s with libs already built; longer on
first library compile) runs setup unless `PROBE_SKIP_SETUP=1`, starts all
listeners and verifies:

- **HSM:** copied Janus token + 5 tokens on distinct slots; each token has
  private key + public key + X.509 cert with matching CKA_ID; certs verify
  against the demo CA and carry `localhost`/`127.0.0.1` SANs; HSM
  `crypto public-key` equals each cert's public key; no `.key` files under
  `runtime/certs`; all listener configs use `tls_key pkcs11:...`.
- **TLS:** each of 5 listeners returns `/healthz` 200 over a CA-verified TLS
  connection and serves exactly the expected demo-CA certificate stored in
  its HSM token.
- **Vulnerability matrix:** for all 15 cases: direct app exposes the
  vulnerability; both detect-only listeners return the vulnerable behavior
  while logging expected OWASP CRS/custom rule IDs in JSONL; both active
  listeners block the exploit with the engine's block body/status, audit
  blocked interventions with rule IDs, and do not leak markers (Coraza also
  checks `X-WAF-Engine`/`X-WAF-Rule` headers).
- **Benign use:** 9 benign interactions (UI, hello, search, profile, render,
  file read, ping, XML, login) pass through all 5 endpoints.
- **UI/console:** dashboard + static assets load through direct and active
  ModSecurity; `/lab/cases` returns 15 cases/5 endpoints; single-case and full
  75-probe `/lab/run` matrix work through active WAFs.
- **Observability:** JSONL audit logs schema/events (`modsecurity`,
  `modsecurity_match`, `coraza`, `coraza_match`), blocked rule IDs,
  `soc-summary.py` output, Prometheus request/match/blocked counters > 0, and
  JSON access logs.

Useful options: `PROBE_KEEP=1` leaves services running; `PROBE_SKIP_SETUP=1`
reuses existing HSM/certs/setup.

## Building third-party libraries

`scripts/build-third-party-waf.sh` is idempotent and cached under
`local/third-party-waf/` (git-ignored). On a clean machine it downloads and
verifies pinned SHA-256 tarballs, builds **yajl 2.1.0**, installs
**ModSecurity v3.0.19** (`libmodsecurity.so.3`) and builds/installs
**libcoraza v1.9.0** (`libcoraza.so`, Go shared library). Set
`BUILD_WAF_LIBS=never` to force using preinstalled paths via
`WAF_MODSECURITY_LIB` / `WAF_CORAZA_LIB`, or `REBUILD_WAF_LIBS=1` to rebuild.

## Limitations and production notes

- This is a **lab**: `app/app.py` intentionally contains command execution,
  file reads, SQLi, XSS, XXE, SSRF, unsafe eval, uploads and secret leaks;
  the demo CA, SoftHSM PINs and HTTP backend are local test fixtures. Do not
  expose them.
- WAF request/response body inspection is buffered; streaming/long-lived
  responses (SSE/WebSocket or >~256 KiB streamed proxy responses) are not
  response-body-inspected. Set CRS paranoia/anomaly thresholds and exclusions
  per real application; the lab uses CRS defaults at PL1 plus custom rules.
- ModSecurity and Coraza have different engine internals: e.g., ModSecurity
  stops later phase-2 rules after a disruptive action, while Coraza continues
  rule evaluation within a phase; both callbacks/audit events capture the
  matched rules. XML bodies that CRS's body-processor rule rejects return
  HTTP 400 rather than 403 but are still blocked with the engine's block
  body.
- `libcoraza` is a Go c-shared library; Minnow keeps it loaded for worker
  lifetime (Go runtime is not safely unloadable). Module configs are
  per-process; all WAF listeners are separate Minnow instances here.
- Tolerate certificate warnings in a browser by importing
  `runtime/demo-ca/demo-ca.crt` as a trusted CA (or use `curl --cacert`).
