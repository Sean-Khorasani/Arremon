---
title: "Running ModSecurity and OWASP Coraza behind a C reverse proxy"
date: 2026-12-09
summary: Two optional native modules bridge libmodsecurity3 and libcoraza into Arremon's filter pipeline without adding either engine to the core binary.
tags: [waf, modsecurity, coraza, modules]
---

Arremon's core does not ship a SecLang engine. It ships an optional `waf` module with its own rule model and, separately, two `dlopen` bridges to established engines: ModSecurity v3 (`libmodsecurity3`) and OWASP Coraza (`libcoraza`). Both are loaded only when configured, and both inspect decrypted traffic at the C reverse proxy boundary.

## How the bridge is put together

The `modsecurity` and `coraza` modules are native shared libraries built against the public headers in `include/arremon/`. They link only `-ldl`; the engines are resolved at runtime, so neither Arremon's core binary nor the module build needs compile-time headers for them. If a library or rule file is missing, configuration compile fails with a module error rather than starting with inspection disabled.

Both modules use the same filter ABI as any other native module. During per-worker configuration compile they load the rules file, then inspect request connection/URI/headers/body and buffered response status/headers/body. A config/module reload creates a fresh engine and ruleset atomically; requests already in flight keep the pinned transaction they started with. A crash or bad update in one generation does not swap half the workers onto it.

Minimal examples:

```nginx
module modsecurity {
    library /usr/local/lib/libmodsecurity3.so.3
    rules_file /etc/arremon/modsecurity/crs.conf
    mode block
    allow_path /health
}

module coraza {
    library /usr/local/lib/libcoraza.so
    rules_file /etc/arremon/coraza/crs.conf
    mode detect
    allow_path /__arremon_metrics
}
```

When `library` is omitted, the modules search their standard names (`libmodsecurity3.so.3`, `libcoraza.so`, and similar). In `block` mode a disruptive intervention rewrites the response to `Blocked by ModSecurity` or `Blocked by Coraza`, using the rule's status (403 by default; some body-processor errors return 400). Coraza also sets `X-WAF-Engine: Coraza` and `X-WAF-Rule: <id>`. ModSecurity redirect interventions can set `Location`. In `detect` mode traffic is allowed while matches are logged, audited, and counted.

## Observability and rule portability

Both bridges emit structured JSONL audit events through the host `audit_event` API: `modsecurity_match`/`coraza_match` for logged rules, and `modsecurity`/`coraza` for interventions. Prometheus counters are registered as `arremon_module_modsecurity_*` and `arremon_module_coraza_*` (requests, matches, interventions, blocked). Secrets and raw request bodies are not copied into audit details; match details carry rule metadata.

Running the same OWASP CRS 4.32.0 ruleset through both engines is useful because their internals differ. ModSecurity stops evaluating later phase-2 rules after a disruptive action, while Coraza continues within the phase; both callbacks and audit records capture the matched rules. That difference matters when comparing alert counts or tuning paranoia levels.

## The runnable lab

[`examples/third-party-waf/`](../../examples/third-party-waf/README.md) wires five TLS listeners in front of an intentionally vulnerable Python app: a direct baseline on `:10443`, ModSecurity active on `:10444`, Coraza active on `:10445`, and detect-only listeners on `:10446` and `:10447`. Private keys are held in distinct tokens in the bundled SoftHSM runtime (a PKCS#11 crypto simulator, not hardware) and resolved through Arremon's `pkcs11` provider; the same provider works with market PKCS#11 HSMs such as SafeNet/Gemalto Luna, Bull/Eviden, Utimaco, etc.

The lab loads ModSecurity v3.0.19 and OWASP Coraza v3.9.0 with full CRS 4.32.0 plus a few lab-specific custom rules, then runs 15 attack cases and 9 benign interactions across all five listeners. Setup, start, and verification are scripted:

```sh
sh scripts/setup.sh
sh scripts/start.sh
sh scripts/probe.sh
```

The probe checks that active engines block, detect-only listeners allow and log expected rule IDs, benign flows pass, JSONL audit schemas are sane, and Prometheus counters move. It also validates that no TLS private-key files exist under the example's cert directory—the listeners reference `tls_key pkcs11:...` instead.

## Tradeoffs and limitations

- **Buffered inspection.** Body inspection uses the buffered request/response path. Streaming or long-lived responses (SSE, WebSocket, or large streamed proxy responses) are not response-body-inspected. The example README notes streamed proxy responses above roughly 256 KiB are not buffered for response inspection.
- **Engine semantics leak through.** XML body-processor rejects are 400 rather than 403; ModSecurity and Coraza differ in rule continuation after a disruptive match; rule IDs in logs come from the engine's chosen match reporting.
- **Coraza unload behavior.** `libcoraza` is a Go c-shared library. Arremon reloads its WAF instance and ruleset, but the Go runtime shared library stays loaded for process lifetime because Go runtimes are not safely unloadable. Configs are per-process; the example runs one Arremon instance per listener.
- **Trust and tuning.** Native WAF modules run with worker privileges, so use signed manifests and trusted library/rule paths. CRS defaults at PL1 are a starting point, not a policy—expect to tune exclusions and anomaly thresholds for real applications.
- Treat this as a lab: the example app contains deliberate SQL injection, XSS, XXE, SSTI, and command execution. Do not expose it or its demo CA, SoftHSM PINs, or backend.

For module directives, audit event names, and metrics, see [`docs/MODULES.md`](../MODULES.md). The architecture and module lifecycle are described in [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md), and the HSM side is covered in [`examples/pkcs11-hsm/`](../../examples/pkcs11-hsm/README.md).
