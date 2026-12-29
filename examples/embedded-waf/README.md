# Embedded Minnow WAF lab

A lightweight companion to [`../third-party-waf/`](../third-party-waf/README.md)
showing Minnow's **embedded (in-tree) WAF module** (`modules/waf`) in active
(block) and passive (detect) modes in front of the same user-interactive
vulnerable lab app and browser test matrix.

- **Direct**: `http://localhost:8088/`
- **Embedded WAF active (block)**: `http://localhost:8086/`
- **Embedded WAF passive (detect)**: `http://localhost:8087/`
- Backend API: `http://127.0.0.1:9210/`

The bundled app covers 15 vulnerability families (SQLi, auth bypass, reflected/
stored XSS, traversal/LFI, command injection, SSRF, XXE, SSTI/eval, Log4Shell,
PHP webshell upload, CRLF/response splitting, response DLP, scanner UA, JSON
SQLi). Active mode returns `403` JSON `{"error":"blocked_by_waf",...}` with
`X-WAF-Engine: Minnow-Embedded-WAF` / `X-WAF-Policy: embedded-active`; passive
mode allows traffic while logging alerts. Logs are JSONL under `runtime/logs/`
and metrics on `/__minnow_metrics`.

## Run from the repository

```sh
cd examples/embedded-waf
sh scripts/start.sh
# open http://localhost:8086/ (active), :8087/ (passive), :8088/ (direct)
sh scripts/stop-all.sh
```

Requires a built Minnow binary (`make`) and modules (`make modules`). All
ports/tokens are configurable in `config.env`. Rules live in
`waf-proxy/rules.conf`. The log matrix is documented in
`../third-party-waf/README.md` and the app's own logs are under `runtime/logs/`.

See the release bundle built by `scripts/build_releases.sh` as
`minnow-<version>-embedded-waf-<platform>.zip` for a self-contained copy with
`minnow`, `modules/`, app, rules, start/stop scripts and README.
