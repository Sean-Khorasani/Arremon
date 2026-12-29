# Open-source WAF research and selection

**Research date:** 2026-12-29
**Scope:** top open-source web application firewall (WAF) projects suitable for
deployment in front of a web application, with emphasis on projects that can be
integrated with Minnow as a TLS/HSM reverse proxy through Minnow modules.

## 1. Methodology

The shortlist was built from current 2026 surveys, OWASP project pages,
project repositories/releases, CRS deployment guidance and hands-on build
compatibility checks:

- GitHub repository/release metadata queried on 2026-12-29 (stars, forks,
  license, language, latest release, archived state);
- official docs/project pages (ModSecurity, OWASP CRS, Coraza, SafeLine,
  BunkerWeb, open-appsec);
- OWASP CRS "Engine and integration options" guidance;
- practical build/test feasibility against Minnow's native module ABI
  (`dlopen` C ABI, request/response body inspection, streaming limits).

Star counts move daily; the numbers below are a snapshot for relative
ecosystem comparison, not a quality score by themselves.

## 2. Top five open-source WAF projects (2026)

| # | Project | Engine / language | License | Snapshot (2026-12-29) | CRS-compatible | Deployment model |
|---|---|---|---|---|---|---|
| 1 | **ModSecurity v3 + OWASP CRS** (`owasp-modsecurity/ModSecurity`, `coreruleset/coreruleset`) | C++17 (`libmodsecurity` C library + web-server/connector plugins); rules in SecLang | Apache-2.0 | ModSecurity: ~9.9k stars, 1.8k forks, latest **v3.0.19**; CRS: ~3.4k stars, latest **v4.32.0** | Yes (reference engine) | Embedded library with Apache/NGINX connectors or custom connectors; no bundled dashboard |
| 2 | **OWASP Coraza + OWASP CRS** (`corazawaf/coraza`, `corazawaf/libcoraza`) | Go engine (`coraza/v3` **v3.9.0**), C ABI via `libcoraza` **v1.9.0** | Apache-2.0 | Coraza: ~4.2k stars, 417 forks; libcoraza: ~33 stars (new C bridge, active) | Yes (project states 100% CRS v4-compatible; passes CRS v4 test suite) | Go library, Caddy/Envoy/HAProxy connectors, Proxy-Wasm, or C shared library for custom proxies |
| 3 | **SafeLine** (`chaitin/SafeLine`) | Go-based self-hosted WAF/reverse proxy; semantic analysis engine | GPL-3.0 (community repo) | ~23.8k stars, 1.7k forks, latest **v9.5.0-beta.2** (stable CE 9.4.x line reported Nov 2026) | Not primarily CRS-based | Docker/Compose all-in-one gateway with web UI, bot challenges, rate limits, dynamic protection |
| 4 | **BunkerWeb** (`bunkerity/bunkerweb`) | NGINX + ModSecurity/CRS, Python orchestration, plugins | AGPL-3.0 | ~11.6k stars, 699 forks, latest **v1.6.20** | Yes (bundles ModSecurity + CRS) | Full "secure by default" NGINX web server / reverse proxy with web UI, Let's Encrypt, bans, bot challenges, Kubernetes/Docker integrations |
| 5 | **open-appsec** (`openappsec/openappsec`) | C++ ML security engine + NGINX/Kong/ingress agents | Apache-2.0 engine & basic model; advanced ML model has separate license | ~1.8k stars, 149 forks, latest **v1.1.38** | Not CRS-centric | Agent + nano-services for NGINX/Kong/Kubernetes; supervised + environment-trained unsupervised ML, management console |

Honourable mentions / notable context:

- **NAXSI** (`nbs-system/naxsi`, ~4.8k stars, GPL-3.0): NGINX-native rule
  scoring engine, but the upstream repository is **archived** (last push
  2023-11; community fork `wargio/naxsi` continues). Not recommended for a new
  2026 deployment.
- **SamWaf** (~1.7k stars, Apache-2.0): single-binary self-hosted WAF with a
  UI and Coraza rules; promising, but a younger project than the five above.
- **CrowdSec** (~16k stars, MIT): behavioural detection + remediation bouncer
  ecosystem / AppSec component rather than a standalone CRS inline engine;
  complementary to ModSecurity/Coraza rather than a replacement.
- Legacy products (IronBee, Shadow Daemon, WebKnight, ModSecurity v2 for
  Apache) are either inactive or in maintenance; they were not shortlisted.

## 3. Detailed comparison

### 3.1 ModSecurity v3 + OWASP CRS

**Strengths**
- The de-facto open-source rule-engine standard and the origin of the
  ModSecurity SecLang rule language; extensive documentation and community
  rule examples.
- `libmodsecurity3` is a standalone C++ library with a C API
  (`msc_init`, `msc_new_transaction`, `msc_process_request_headers`,
  `msc_process_request_body`, response phases, intervention and logging), so
  it can be embedded into non-Apache/NGINX proxies without writing an NGINX
  module.
- Bundles critical operators/dependencies: PCRE2 regex, libinjection
  (`@detectSQLi`/`@detectXSS`), XML/JSON request body processors, YAJL JSON
  logging, multipart parsing.
- Full OWASP CRS 4.32.0 compatibility; CRS anomaly scoring/paranoia levels,
  custom rule IDs, per-phase blocking.
- Apache-2.0; very broad production deployment history and troubleshooting
  knowledge base.

**Weaknesses / trade-offs**
- No native management UI; operators work with rule files, logs and external
  SIEM/SOC tooling.
- v3 is in a security/maintenance-focused phase; dependencies and build
  (Autotools, yajl, PCRE2, optional XML) are heavier than a single Go binary.
- Tuning CRS anomaly thresholds and exclusions is essential; default PL1 can
  still false-positive on unusual applications.
- Disruptive rules can stop later rules in the same phase (order matters for
  custom rules after CRS; see the lab's rule-ordering notes in README).

### 3.2 OWASP Coraza + OWASP CRS

**Strengths**
- Modern Go implementation of the same SecLang/CRS model; OWASP flagship
  project with active 2026 releases (engine v3.9.0, C library v1.9.0).
- CRS compatibility is a first-class goal; CRS documentation lists Coraza as
  an alternative engine, and the project reports passing the CRS v4 test
  suite.
- Highly embeddable: native Go library, Caddy module, Envoy/Proxy-Wasm
  connector, HAProxy SPOA (`coraza-spoa`), and `libcoraza` C shared library
  for C/C++/Python/Java/Rust/etc. applications/proxies.
- Single static-ish Go runtime artifact; no PCRE2/yajl/libxml build chain
  needed for the C library; reasonable performance (Coraza's published Go
  benchmarks and independent proxy benchmarks show it is in the same class as
  ModSecurity, with results depending on body shape and connector).
- Apache-2.0.

**Weaknesses / trade-offs**
- Younger ecosystem than ModSecurity; connector maturity and edge-case
  behaviour vary by connector (e.g., some CRS regression tests differ on
  protocol/multipart edge cases depending on connector).
- No bundled management UI.
- `libcoraza` C ABI exposes interventions and matched-rule callbacks, but
  high-level features (e.g., rich audit log formatting, custom rule
  observability) require the embedder to wire callbacks (as Minnow's module
  does).

### 3.3 SafeLine

**Strengths**
- The most productised open-source option: web UI, dashboard, semantic
  analysis engine, bot/human challenges, rate limiting, dynamic HTML/JS
  protection, site management.
- Large community (~24k stars), frequent releases, easy Docker installation
  for point-and-click WAF evaluation.

**Why not selected for this Minnow example**
- It is an all-in-one reverse proxy/WAF that replaces the front proxy; using
  it with Minnow would mean chaining two reverse proxies or letting SafeLine
  take over TLS/HSM termination, which contradicts the goal of demonstrating
  ModSecurity/Coraza engines offloaded by Minnow modules.
- Rules are primarily SafeLine's semantic engine, not OWASP CRS SecLang;
  harder to compare apples-to-apples with CRS vulnerability coverage.
- GPL-3.0 community repository and a much heavier Docker stack (~several
  containers) for a local lab; not a small embeddable library.

### 3.4 BunkerWeb

**Strengths**
- Complete "secure by default" NGINX-based web server with a UI, automatic
  HTTPS, security headers, ModSecurity + CRS, connection/request limits, IP
  reputation and bot challenges.
- Strong Docker/Kubernetes/Ansible ecosystem; useful as a standalone
  replacement for an insecure web server.

**Why not selected**
- It **is** a full NGINX proxy/security platform, not a library or sidecar
  engine; adopting it replaces Minnow's edge role and TLS/HSM offload.
- AGPL-3.0 adds redistribution/compliance considerations for some users.
- Many moving parts for a self-contained Minnow example; ModSecurity/Coraza
  are already the WAF engines inside BunkerWeb.

### 3.5 open-appsec

**Strengths**
- ML-driven WAF/API security: supervised model for known attacks plus an
  unsupervised per-environment model; strong at behavioural anomalies without
  hand-writing rules.
- Apache-2.0 engine; NGINX/Kong/Kubernetes agent integrations and management
  UI/console.

**Why not selected**
- Not CRS/SecLang-centric: deterministic mapping to OWASP CRS rule IDs and
  "almost all supported vulnerability" categories is less direct.
- Requires an agent/nano-service architecture and training/learning
  operations; the advanced ML model has a separate license from the
  Apache-2.0 engine.
- Less convenient to embed directly in Minnow's C module ABI than the two
  CRS engines with C libraries.

## 4. Selection: ModSecurity + Coraza

The two selected projects are **ModSecurity v3 + OWASP CRS** and **OWASP
Coraza + OWASP CRS**:

1. They are the two most established, production-grade **CRS-native** open
   source WAF engines (ranked 1 and 2 above by ecosystem fit for an embeddable
   engine).
2. They are genuinely **different implementations**: C++17/libmodsecurity vs
   Go/Coraza + `libcoraza` C ABI, with different rule evaluation internals and
   observability APIs. Running both against the same OWASP CRS 4.32.0 rule
   set demonstrates rule portability and lets us compare engine behaviour
   (e.g., different anomaly/block timing and matched-rule logging).
3. Both have permissive **Apache-2.0** licenses and small embeddable C ABI
   surfaces well suited to Minnow's `dlopen` module architecture.
4. They preserve **Minnow as the edge reverse proxy** and TLS/HSM offload
   point: the WAF engines are loaded as Minnow modules and inspect already
   decrypted requests/responses, while HSM private keys stay in SoftHSM.
5. SafeLine and BunkerWeb replace the proxy layer, and open-appsec's ML model
   is not CRS/SecLang-based; they are better evaluated as standalone
   gateways/platforms rather than embedded engines in this objective.

## 5. Vulnerability coverage mapping in this lab

The lab app implements vulnerabilities across the categories both engines
and OWASP CRS 4.32.0 detect. Active listeners prevent them; detect-only
listeners allow but log/audit matched rules.

| Lab case | Category | Representative CRS/custom rules observed |
|---|---|---|
| `sqli_search` | SQL injection (UNION) | 942100 libinjection SQLi, 942190 SQL code execution, 949110 anomaly threshold |
| `sqli_login_bypass` | SQL injection auth bypass | 942100, 949110 |
| `json_sqli` | JSON-body SQL injection | 942100, 942190 (JSON processor init rule 200001) |
| `xss_reflected` | Reflected XSS | 941100 libinjection XSS, 941110 script tag, 941160 HTML injection, 941390 JS method |
| `xss_stored` | Stored XSS | 941100/941110/941160/941390 |
| `lfi_traversal` | Path traversal / LFI | 930110 path traversal |
| `cmdi_ping` | OS command injection | 932235 Unix shell command injection |
| `ssrf_fetch` | SSRF | 934110 SSRF detection, custom 900102 loopback/link-local/file scheme |
| `xxe_xml` | XXE | CRS/engine XML body processor error rule 200002 (denies malformed/DTD XML) |
| `ssti_render` | SSTI / eval | 933160 PHP/eval-style injection, custom 900101 template markers |
| `jndi_log4shell` | Log4Shell/JNDI | 932130 shell expression, 933135 PHP variable access, 944150 Log4Shell, custom 900101 |
| `php_webshell_upload` | Webshell upload | 933110 PHP injection (multipart processor) |
| `crlf_redirect` | CRLF/header injection | 921120/921160 HTTP splitting/response splitting |
| `dlp_response_secret` | Response data leakage | custom 900100 phase-4 response DLP (AWS key / private key / traceback) |
| `scanner_ua` | Scanner/recon | 913100 scanner detection, custom 900104 alert rule |

Benign flows (home UI, API hello, benign search/profile/render/file/ping/XML/
login) pass through all five endpoints without blocking.

## 6. Integration architecture in Minnow

```text
Browser / curl / built-in UI
        │  HTTPS (demo CA, TLS 1.2/1.3)
        ▼
Minnow reverse proxy listeners (one process per policy, HSM external keys)
  ├─ :10443 direct app (HSM key app-direct-ec, no WAF)       ─┐
  ├─ :10444 ModSecurity ACTIVE  (block, audit)  ── module modsecurity
  ├─ :10446 ModSecurity DETECT  (alert, audit)  ── module modsecurity
  ├─ :10445 Coraza ACTIVE       (block, audit)  ── module coraza
  └─ :10447 Coraza DETECT       (alert, audit)  ── module coraza
        │  HTTP (localhost:9200)
        ▼
Vulnerable lab app + /lab/run test console backend
        │
        ├─ JSONL access logs + SOC audit logs (runtime/logs/*-audit.jsonl)
        └─ Prometheus metrics (/__minnow_metrics)
```

- **TLS/SSL on HSM:** Minnow is built with the OpenSSL backend and uses
  `tls_key pkcs11:token=<tok>;id=<id>` for all five listeners. SoftHSM 2.7.0
  (copied from Janus CryptoBOM in `examples/pkcs11-hsm/hsm`) stores five
  EC P-256 private keys in separate tokens (IDs 21–25). Certificates are
  generated through HSM-signed CSRs (`scripts/make-csr.py` → OpenSSL demo
  CA) and imported into the same token as X.509 objects with matching CKA_ID.
  No private key file exists under `runtime/certs`.
- **WAF offload as Minnow modules:** `modules/modsecurity` dlopens
  `libmodsecurity.so.3`; the new `modules/coraza` dlopens `libcoraza.so`.
  Both implement Minnow's request/response filter ABI with buffered request
  and response inspection, block/detect policy, `allow_path`, JSONL audit
  events and Prometheus counters. Minnow's generic filter layer owns
  TLS/HSM, routing, access logs and metrics; each engine remains a separate
  upstream project.
- **Detection vs prevention:** active listeners run the engine with
  `SecRuleEngine On` and module `mode block` and return HTTP 403 (or 400 when
  CRS's body-processor/parser rule rejects malformed XML) with a clear
  `Blocked by ModSecurity` / `Blocked by Coraza` body; Coraza responses also
  include `X-WAF-Engine: Coraza` and `X-WAF-Rule: <id>`. Detect-only listeners
  use `SecRuleEngine DetectionOnly` and module `mode detect`, so the app
  response is returned while matched rules are logged/audited.
- **User-facing lab:** the app UI (`/`) presents a live 15-case × 5-endpoint
  matrix, an interactive vulnerable-app form playground, and links to open the
  same dashboard through direct/ModSecurity/Coraza active/detect endpoints.
  The same matrix is exercised by the automatic 156-check probe.
- **Streaming caveat:** WAF inspection runs on buffered request/response
  bodies (Minnow streams responses above ~256 KiB and long-lived SSE/WebSocket
  connections without response-body WAF inspection). The lab app responses
  are small JSON/HTML to keep inspection deterministic.

## 7. References

- ModSecurity repository/releases: <https://github.com/owasp-modsecurity/ModSecurity>
- OWASP CRS: <https://coreruleset.org/> and <https://github.com/coreruleset/coreruleset>
- CRS engine integration options: <https://coreruleset.org/docs/deployment/engine_integration_options>
- OWASP Coraza: <https://coraza.io/> and <https://github.com/corazawaf/coraza>
- libcoraza C library: <https://github.com/corazawaf/libcoraza>
- Coraza benchmarks: <https://coraza.io/docs/reference/benchmarks>
- SafeLine: <https://github.com/chaitin/SafeLine>
- BunkerWeb: <https://github.com/bunkerity/bunkerweb>
- open-appsec: <https://github.com/openappsec/openappsec>
- NAXSI: <https://github.com/nbs-system/naxsi>
- 2026 open-source WAF comparisons:
  <https://sekin.in/6-best-free-and-open-source-web-application-firewalls-in-2026>,
  <https://revisit.tech/blog/web-application-firewalls-in-2026-revisit-modsecurity-owasp-coraza-and-bunkerweb-before-you-put-another-waf-in-front-of-your-app>,
  <https://www.zenarmor.com/docs/network-security-tutorials/best-open-source-web-application-firewalls>,
  <https://wafwiki.com/compare/modsecurity-vs-coraza>
