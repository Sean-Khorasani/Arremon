# Arremon WAF reverse proxy (`waf-proxy/`)

Reverse proxy between a browser and [`../webapp/`](../webapp/README.md) using
Arremon's `waf` module in two operating modes, with its own SoftHSM-resident
TLS key pairs on separate tokens:

| Mode | URL / port | HSM identity (token / CKA_ID / alg) | Behavior |
|---|---|---|---|
| active | `https://waf.hsm.test:9443/` | `waf-active-ec` / `11` / EC-P256 | `mode block`: block `action=block` rules with 403 JSON + `X-WAF-*` headers, log/audit everything, proxy benign/alert-only traffic |
| passive | `https://waf.hsm.test:9444/` | `waf-passive-ec` / `12` / EC-P256 | `mode detect`: allow everything, log/audit alerts for SOC tuning |
| active ML-DSA | `https://waf-mldsa.hsm.test:9445/` | `waf-mldsa` / `13` / ML-DSA-65 | TLS 1.3 ML-DSA listener (OpenSSL ≥ 3.5 client) with the same active rules |

The upstream is `https://127.0.0.1:8443` (webapp manual ECDSA listener),
verified with `proxy_tls_verify 1` and the demo CA (`proxy_tls_ca`).

## Start / stop

```sh
cd examples/pkcs11-hsm
sh waf-proxy/start.sh            # active + passive (auto-starts webapp if needed)
sh waf-proxy/start.sh active     # active only (also :9445)
sh waf-proxy/start.sh passive    # passive only
sh waf-proxy/stop.sh all         # or: active|passive
```

Admin sockets: `/tmp/arremon-hsm/waf-active.sock`,
`/tmp/arremon-hsm/waf-passive.sock`. Logs:

- `runtime/logs/waf-active-access.jsonl` / `waf-active-alerts.jsonl`
- `runtime/logs/waf-passive-access.jsonl` / `waf-passive-alerts.jsonl`

The rules live in [`rules.conf`](rules.conf) (15 rules: SQLi, auth bypass,
XSS, traversal/LFI, command injection, SSRF, JNDI/Log4Shell, SSTI, XXE,
response secret DLP, CRLF injection, request-body debug marker; some are
alert-only: scanner UA 1007, response traceback 1012, debug endpoint probe
1014). The config template is [`arremon.conf.in`](arremon.conf.in); rendered
configs are `runtime/conf/waf-active.conf` and `waf-passive.conf`.

Blocking in active mode returns `403 Forbidden`,
`Content-Type: application/json`,
`X-WAF-Engine: Arremon-WAF/1.1`,
`X-WAF-Policy: pkcs11-hsm-lab-block`,
`X-WAF-Mode: block`, `X-WAF-Rule: <rule-id>`, and the configurable JSON deny
body. Passive mode returns the real upstream response (including vulnerable
data) while recording `waf_alert` audit events.

SOC audit JSONL and Prometheus metrics (`/__arremon_metrics` on each WAF
instance: `arremon_module_waf_requests_total`,
`arremon_module_waf_alerts_total`, `arremon_module_waf_blocked_total`) are emitted through the module host APIs.

## Quick checks

```sh
. ../scripts/env.sh
# Active benign request -> 200 + X-WAF-Mode: block
curl -i --cacert runtime/demo-ca/demo-ca.crt \
  --resolve waf.hsm.test:9443:127.0.0.1 https://waf.hsm.test:9443/api/hello
# Active SQLi -> 403 JSON + X-WAF-Rule: 1001
curl -i --cacert runtime/demo-ca/demo-ca.crt \
  --resolve waf.hsm.test:9443:127.0.0.1 \
  'https://waf.hsm.test:9443/search?q=%27%20UNION%20SELECT%201,2,3,4%20--'
# Passive same request -> 200 (data leaked) and JSONL alert
curl -i --cacert runtime/demo-ca/demo-ca.crt \
  --resolve waf.hsm.test:9444:127.0.0.1 \
  'https://waf.hsm.test:9444/search?q=%27%20UNION%20SELECT%201,2,3,4%20--'
python3 ../scripts/soc-summary.py \
  runtime/logs/waf-active-alerts.jsonl runtime/logs/waf-passive-alerts.jsonl
```

The full end-to-end probe (`sh ../scripts/probe.sh`) verifies active blocking,
passive alerting, ML-DSA WAF TLS, SOC JSONL contents and Prometheus counters.
See [`../README.md`](../README.md) for configuration, architecture and
verification details.
