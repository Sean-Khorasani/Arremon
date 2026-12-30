# Third-Party WAF Integration Architecture

This document describes how the `examples/third-party-waf` lab embeds
ModSecurity and OWASP Coraza as Arremon modules with HSM-backed TLS. For the
operational walkthrough, UI and test console see [`../README.md`](../README.md).

## Components

| Component | Version | Integration |
|---|---|---|
| OWASP ModSecurity | v3.0.19 (`libmodsecurity.so.3`) | `modules/modsecurity` `dlopen` bridge |
| OWASP Coraza | v3.9.0 (`libcoraza.so`, C ABI) | `modules/coraza` `dlopen` bridge |
| OWASP Core Rule Set | v4.32.0 | Loaded by both engines; unmodified CRS plus lab custom rules |
| SoftHSM / PKCS#11 | SoftHSM 2.7.0 PQC runtime (OpenSSL 3.5) | Bundled runtime, tokens and tools |
| Arremon | OpenSSL backend | TLS termination, HSM external keys, module host and proxy |
| Lab application | Python standard library + SQLite | Deliberately vulnerable test application and `/lab/run` console |

## Data path

```text
Browser / curl / built-in UI
        │  HTTPS (local demo CA; TLS 1.2/1.3; HSM private keys)
        ▼
Arremon listeners (one process per policy)
  ├─ :10443 direct app         (HSM key, no WAF)
  ├─ :10444 ModSecurity active (block + audit)
  ├─ :10446 ModSecurity detect (log/audit only)
  ├─ :10445 Coraza active      (block + audit)
  └─ :10447 Coraza detect      (log/audit only)
        │  HTTP 127.0.0.1:9200
        ▼
Vulnerable Python lab app + /lab/run test console
        │
        ├─ JSONL access and audit logs (runtime/logs/*.jsonl)
        └─ Prometheus metrics (/__arremon_metrics)
```

### TLS and HSM offload

- Arremon is built with the OpenSSL backend.
- Each listener uses
  `tls_key pkcs11:token=<token>;id=<id>` resolved through the generic
  `pkcs11` crypto provider.
- TLS handshakes use Arremon's external-key handshake offload (memory BIO
  worker pool), so HSM signatures do not block the event loop.
- The WAF engines inspect decrypted HTTP requests and responses through the
  module filter ABI. Private keys never enter engine processes or module
  memory.

### Engine modules

- `modules/modsecurity` loads `libmodsecurity.so.3` at runtime, loads the
  rendered ModSecurity configuration and CRS/custom rules per worker, and
  processes request headers/body and buffered response headers/body. It emits
  `modsecurity_match` and `modsecurity` audit events plus
  `arremon_module_modsecurity_*` metrics.
- `modules/coraza` loads `libcoraza.so` at runtime, loads the rendered Coraza
  configuration and rules, invokes matched-rule callbacks and processes
  request/response phases. It emits `coraza_match` and `coraza` audit events,
  `X-WAF-Engine: Coraza` / `X-WAF-Rule: <id>` headers on interventions, and
  `arremon_module_coraza_*` metrics.
- Both engines run in `block` mode for active listeners and `detect` mode for
  logging-only listeners. `allow_path` excludes the console/static/health/
  metrics paths from inspection while attack requests are still evaluated.
- Missing runtime libraries or invalid rule files fail configuration compile
  with a module diagnostic instead of disabling inspection silently.

### HSM identities

Five separate SoftHSM tokens hold EC P-256 private keys and matching X.509
certificates with the same `CKA_ID`:

| Listener | Token | CKA_ID |
|---|---|---:|
| Direct app | `app-direct-ec` | 25 |
| ModSecurity active | `waf-modsec-active-ec` | 21 |
| ModSecurity detect | `waf-modsec-detect-ec` | 22 |
| Coraza active | `waf-coraza-active-ec` | 23 |
| Coraza detect | `waf-coraza-detect-ec` | 24 |

Keys are generated through Arremon's PKCS#11 provider. CSRs are signed inside
the token, issued by the local demo CA, and imported back into the same token
as `CKO_CERTIFICATE` objects. No TLS private-key file is written to disk.

## Rule model

The lab loads unmodified OWASP CRS 4.32.0 plus a small local rule layer:

- response DLP rule 900100;
- SSTI detection 900101;
- SSRF refinement 900102;
- CRLF injection 900103;
- scanner alert 900104.

The lab exercises 15 vulnerability families:

| Case | Category | Representative rules |
|---|---|---|
| `sqli_search` | SQL injection (UNION) | 942100, 942190, 949110 |
| `sqli_login_bypass` | SQL authentication bypass | 942100, 949110 |
| `json_sqli` | JSON-body SQL injection | 942100, 942190 |
| `xss_reflected` | Reflected XSS | 941100, 941110, 941160, 941390 |
| `xss_stored` | Stored XSS | 941100, 941110, 941160, 941390 |
| `lfi_traversal` | Path traversal / LFI | 930110 |
| `cmdi_ping` | OS command injection | 932235 |
| `ssrf_fetch` | SSRF | 934110, 931100, 900102 |
| `xxe_xml` | XXE / malicious DTD | Engine XML body-processor rule 200002 (HTTP 400) |
| `ssti_render` | Template injection / unsafe eval | 933160, 900101 |
| `jndi_log4shell` | Log4Shell / JNDI | 932130, 933135, 944150, 900101 |
| `php_webshell_upload` | Webshell upload | 933110 |
| `crlf_redirect` | CRLF / response splitting | 921120, 921160 |
| `dlp_response_secret` | Response data leakage | 900100 |
| `scanner_ua` | Scanner/reconnaissance | 913100, 900104 |

Active listeners block exploit cases and return engine-specific block bodies
(`Blocked by ModSecurity` or `Blocked by Coraza`). Detect-only listeners
return the vulnerable application response while recording matched-rule audit
events. Benign requests pass through all listeners.

## Observability

- **Access logs:** JSONL access logs per listener under `runtime/logs/`.
- **Audit logs:** `*-audit.jsonl` contains structured `modsecurity`,
  `modsecurity_match`, `coraza` and `coraza_match` events with timestamp,
  module, event, detail, client, method and path.
- **Metrics:** Prometheus counters on `/__arremon_metrics` report request,
  match, intervention and blocked totals for each engine.
- **SOC summary:** `scripts/soc-summary.py` aggregates audit JSONL events by
  module, rule, action and severity.

## Limitations

- Request and response body inspection is bounded by the engine body limits
  and Arremon's buffering rules. Long-lived/streaming responses are not
  full-body inspected by these engines.
- ModSecurity and Coraza differ in phase evaluation details; for example,
  ModSecurity stops later rules in a phase after a disruptive action while
  Coraza continues evaluation within the phase. Both emit matched-rule audit
  events.
- The lab uses a local demo CA and test PINs (`1234`/`5678`) and deliberately
  vulnerable application endpoints. It must not be exposed to untrusted
  networks.
- CRS paranoia levels, rule exclusions and anomaly thresholds must be tuned
  for a production application; the lab runs CRS at its default paranoia
  level with custom lab rules layered on top.
