# WAF: Embedded `waf`, ModSecurity and Coraza

## Goal

Protect an HTTP application with request/response inspection. Choose between
Arremon’s in-tree `waf` module and the optional third-party engine bridges
`modsecurity` (libmodsecurity3) and `coraza` (OWASP Coraza).

## Prerequisites

- Built Arremon and modules: `make && make modules`.
- For the embedded example: Python 3, `curl`, free ports `8086`–`8088`, `9210`.
- For the third-party example: its `scripts/setup.sh` builds/caches pinned
  `yajl`, ModSecurity, libcoraza and OWASP CRS 4.32.0 (requires compiler,
  CMake, Go 1.26+, network access for first build, and OpenSSL headers). The
  lab also uses SoftHSM (a PKCS#11 crypto simulator, not hardware) for demo TLS
  keys.

## Option A — embedded `waf` module

The in-tree module is an L7 rule engine with structured rules and legacy
inline matchers. It is **not** a ModSecurity/SecLang or CRS-compatible engine.

Run the interactive lab:

```sh
cd examples/embedded-waf
sh scripts/start.sh
# direct app      http://localhost:8088/
# WAF active      http://localhost:8086/
# WAF passive     http://localhost:8087/
sh scripts/stop-all.sh
```

Typical active-mode configuration (`examples/embedded-waf/waf-proxy/active.conf.in`,
rendered into `runtime/conf/active.conf`):

```nginx
module waf {
    mode block
    preset off
    deny_status 403
    deny_content_type "application/json"
    deny_body "{\"error\":\"blocked_by_waf\"}"
    deny_header X-WAF-Engine Arremon-Embedded-WAF
    allow_path /lab/
    allow_path /static/
    allow_path /__arremon_health
    allow_path /__arremon_metrics
    max_scan 1048576

    rule 2001 critical block regex "(union[[:space:]]+select|sleep\()" "SQL injection"
    rule 2012 critical block response_regex "(AKIA[0-9A-Z]{16}|db_password)" "Response secret leak"
    rule 2013 medium alert regex "(sqlmap|nikto|nmap)" "Scanner user-agent"
}
```

Structured `rule` syntax is
`<id> <severity> <block|alert> <matcher> "<pattern>" "<message>"` with matchers
`body`, `regex`, `response_body`, `response_regex`. Legacy directives
(`block_body`, `block_regex`, `block_response_body`, `replace_response`) still
work. `mode detect` (aliases `detection`, `passive`) only logs/alerts.

Verify the active/passive difference:

```sh
# active blocks
curl -i 'http://127.0.0.1:8086/search?q=%27%20UNION%20SELECT%2099%2C%27x%27%20--%20'
# passive allows while logging
curl -i 'http://127.0.0.1:8087/search?q=%27%20UNION%20SELECT%2099%2C%27x%27%20--%20'
# direct exposes the vulnerable app
curl -i 'http://127.0.0.1:8088/search?q=%27%20UNION%20SELECT%2099%2C%27x%27%20--%20'
```

Logs/audit JSONL are under `examples/embedded-waf/runtime/logs/` (for example
`active-alerts.jsonl`); metrics are on `/__arremon_metrics` with
`arremon_module_waf_*` counters.

## Option B — ModSecurity and Coraza bridges

Both modules are `dlopen` bridges loaded at configuration compile time:

```nginx
module modsecurity {
    library /path/to/libmodsecurity.so.3   # optional default search
    rules_file /etc/arremon/modsecurity/crs.conf
    mode block                             # block | detect
    allow_path /healthz
}

module coraza {
    library /path/to/libcoraza.so
    rules_file /etc/arremon/coraza/crs.conf
    mode detect                            # block | detect
    allow_path /healthz
}
```

`rules_file` is required and contains SecLang rules (the example composes
engine config + OWASP CRS + custom rules). Missing libraries or unreadable
rules fail configuration compile with a clear error. In `block` mode a
disruptive rule answers with the engine’s block body/status (`Blocked by
ModSecurity` / `Blocked by Coraza`, usually 403, 400 for some body-processor
rejections); `detect` allows traffic while logging/auditing matched rules.

Run the full lab:

```sh
cd examples/third-party-waf
sh scripts/setup.sh   # build/cache engines, init tokens, issue certs
sh scripts/start.sh   # backend :9200 + HTTPS listeners :10443-:10447
sh scripts/probe.sh   # automated verification (setup skipped if already done)
```

Listeners: direct `:10443`, ModSecurity active `:10444`, Coraza active
`:10445`, ModSecurity detect `:10446`, Coraza detect `:10447`. The setup uses
a local demo CA; verify with `curl --cacert runtime/demo-ca/demo-ca.crt`:

```sh
curl -i --cacert runtime/demo-ca/demo-ca.crt \
  'https://localhost:10444/search?q=%27%20UNION%20SELECT%2099%2C%27x%27%20--%20'
curl -i --cacert runtime/demo-ca/demo-ca.crt \
  'https://localhost:10446/search?q=%27%20UNION%20SELECT%2099%2C%27x%27%20--%20'
python3 scripts/soc-summary.py runtime/logs/*-audit.jsonl
```

Stop with `sh scripts/stop-all.sh`. Logs, audit JSONL and metrics
(`arremon_module_modsecurity_*`, `arremon_module_coraza_*`) are documented in
the example README.

## Notes and troubleshooting

- WAF request/response body inspection is buffered; streaming/long-lived
  responses (SSE, WebSocket, large streamed proxy bodies) are not fully
  response-body inspected. Plan limits and CRS paranoia thresholds accordingly.
- The lab apps are deliberately vulnerable; never expose them or the demo
  CA/PINs publicly.
- If a bridge module fails to load, check `ldd`/library path, rules file
  readability and `arremon -t`; use `allow_path` for health/metrics/static
  assets you do not want inspected.
- Use `audit_log` globally to collect JSONL SOC events, and put WAF counters
  behind `metrics_path` on a restricted listener where appropriate.

## Related

- [Modules reference](../MODULES.md) (`waf`, `modsecurity`, `coraza`)
- [Embedded WAF example](../../examples/embedded-waf/README.md)
- [Third-party WAF example](../../examples/third-party-waf/README.md)
- [PKCS#11/HSM TLS tutorial](pkcs11-hsm.md)
- [Operations guide](../OPERATIONS.md) (audit logs and metrics)
