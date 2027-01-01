# Arremon Modules

Arremon supports hot-pluggable optional modules while keeping the core binary
small and single-purpose. A module is a shared library loaded from
`module_dir` and enabled with a `module <name> { ... }` configuration block.
Modules provide capabilities such as WAF inspection, LLM/MCP API guardrails,
ACME issuance, OIDC/JWT and browser authentication, LDAP integration, PKCS#11
crypto providers, OpenTelemetry export, forward-auth sidecars, regex routing,
dynamic compression, WebTransport handlers, load balancing, caching, session
storage, upstream protocols and sandboxed WebAssembly filters.

A core-only build (`make`) has no module dependencies. `make modules` builds
the first-party modules into `build/modules/`:

```sh
make                      # core binary (vendored mbedTLS by default)
make modules              # build shared modules and manifests
make module-wasm          # build the optional sandboxed WebAssembly host
make module-wasmtime      # optional wasmtime component/Proxy-Wasm helper (Rust/Cargo)
make test                 # run core, module and example test suites
```

## Core-only vs modular examples

The core binary works by itself with no modules, and the same binary loads
native modules at runtime when a config contains `module` blocks. Three small,
runnable examples under [`examples/`](../examples/README.md) show the boundary:

| Example | Config | What it demonstrates |
|---|---|---|
| [`examples/core-only/`](../examples/core-only/README.md) | no `module` blocks | Arremon alone: static site, cache/ETag, `/healthz`, `/metrics`, admin socket and graceful stop on `:8099` |
| [`examples/with-modules/`](../examples/with-modules/README.md) | `auth_basic`, `waf`, `ratelimit_shared` | Three native modules without rebuilding core: `401` Basic auth, `403` WAF block, cross-worker `429` rate limit on `:8097` |
| [`examples/proxy-pool-cache/`](../examples/proxy-pool-cache/README.md) | `lb_policy`, `cache_disk`, `cache_policy` | Provider hooks in the proxy path: `least_conn` pool over two Python upstreams, disk-backed response cache and Cache-Control/Set-Cookie/Vary policy on `:8093` |

```sh
make                                   # stripped core binary (~1.24 MB, mbedTLS default)
sh examples/core-only/start.sh         # no modules required
sh examples/core-only/stop.sh

make modules                           # optional first-party shared libraries
sh examples/with-modules/start.sh      # script exports MF_MODULE_DIR for you
sh examples/with-modules/stop.sh

sh examples/proxy-pool-cache/start.sh  # starts two small backends too
sh examples/proxy-pool-cache/stop.sh

python3 test/examples_probe.py ./arremon  # automated smoke test of all three
```

The example scripts honor `ARREMON_BIN=/path/to/arremon` (default
`<repo>/arremon`) and only free the ports they own. Self-contained release
bundles are also available for `core-only`, `modular-static`, `embedded-waf`,
`third-party-waf`, `llm-guard`, `pkcs11-hsm`, `static-site`, `web-app`,
`api-gateway`, `reverse-proxy`, `tls-pq-demo`, `dict-delta-demo` and
`zero-downtime-reload`.

## Build artifacts

Each module is a shared library plus a hash manifest:

```
build/modules/libarremon_mod_<name>.so
build/modules/libarremon_mod_<name>.so.manifest   # name=<name>, sha256=<hex> [sig=... key_id=...]
```

Set `MODULE_SIGNING_KEY=/path/to/ed25519.pem` (and optionally
`MODULE_SIGNING_KEY_ID=...`) when running `make modules` to sign manifests with
`scripts/sign_module_manifest.sh`.

Modules include only the public ABI headers under `include/arremon/`. Optional
libraries are dependencies of individual modules, never core:

| Module | Source | Dependency / notes |
|---|---|---|
| `waf` | `modules/waf` | Built-in rule engine; no third-party dependency |
| `llm_guard` | `modules/llm_guard` | LLM/MCP prompt-injection and sensitive-data guardrail; libc/regex only |
| `acme` | `modules/acme` | OpenSSL `libssl`/`libcrypto` |
| `auth_basic` | `modules/auth_basic` | None |
| `oidc` | `modules/auth_oidc` | `libcrypto` for JWT/JWKS verification |
| `auth_ldap` | `modules/auth_ldap` | Runtime `dlopen("libldap.so.2")` |
| `pkcs11` | `modules/pkcs11` | Runtime PKCS#11 provider library (for example SoftHSM2) |
| `otel` | `modules/otel` | None |
| `extproc` | `modules/extproc` | None |
| `codec_brotli`, `codec_zstd` | `modules/codec_*` | Runtime `dlopen` of `libbrotlienc` / `libzstd` |
| `regex` | `modules/regex` | `libpcre2-8` |
| `geoip` | `modules/geoip` | None (static CIDR/geo policy file) |
| `log_http` | `modules/log_http` | `pthread` (background HTTP webhook sender) |
| `lb_policy` | `modules/lb_policy` | None (`least_conn` and `hash` proxy-pool policies) |
| `cache_disk` | `modules/cache_disk` | `pthread` (disk-backed proxy cache with async writer) |
| `cache_policy` | `modules/cache_policy` | None (`Cache-Control`/`Set-Cookie`/`Vary` policies) |
| `modsecurity` | `modules/modsecurity` | Runtime `dlopen("libmodsecurity3.so.3")`; `-ldl` only |
| `coraza` | `modules/coraza` | Runtime `dlopen("libcoraza.so")`; `-ldl` only |
| `secret_vault` | `modules/secret_vault` | None (Vault KV provider over host HTTP client) |
| `ratelimit_shared` | `modules/ratelimit_shared` | None (cross-worker shared-memory rate limiter) |
| `wt_proxy` | `modules/wt_proxy` | None (WebTransport stream/datagram UDP proxy) |
| `session_redis` | `modules/session_redis` | `libssl`, `libcrypto`, `pthread` |
| `scgi`, `uwsgi`, `ajp` | `modules/{scgi,uwsgi,ajp}` | None (upstream protocol providers) |
| `wt_echo` | `modules/wt_echo` | None |
| `wasm` | `modules/wasm` | None for interpreter; optional `libarremon_wasmtime.so` helper for components and Proxy-Wasm |

The build also produces development-only `test_*` fixture modules used by the
integration suite. They are not required in production deployments.


## Configuration

Global directives:

```nginx
module_dir /usr/lib/arremon/modules       # repeatable; search order first
module_trust_dir /etc/arremon/trusted-keys.d  # Ed25519 trust keys; repeatable
require_signed_modules 0                 # 1 = require signed manifests
allow_unsigned_modules 0                 # 1 = permit missing/unsigned manifests (dev)
module_timeout 5000                      # async hook timeout in ms (504 on expiry)

module waf {
    mode block
}

server {
    listen 0.0.0.0:8080
    root /srv/www

    # Site-scoped module configuration merges over the global block:
    module waf {
        mode detect
    }
}
```

* `module <name> { ... }` may appear at global scope or inside `server { }`.
  The block body is raw text passed to the module's configuration parser.
  Global blocks apply to every site; site blocks apply to that site only.
  Both are passed when a module compiles per-site configuration.
* Module library lookup: `<module_dir>/libarremon_mod_<name>.so`, then
  `<module_dir>/<name>.so`, `<module_dir>/lib<name>.so`, then
  `<module_dir>/<name>/<name>.so`. Default search also includes
  `$MF_MODULE_DIR` (colon-separated), `build/modules`, `modules` and
  `/usr/lib/arremon/modules`.
* Manifests: with `allow_unsigned_modules 0` (default) every module must have
  a sibling `.manifest` with matching `name=` and `sha256=`. `make modules`
  generates hash manifests. Optional `sig=ed25519:<base64>` and `key_id=<id>`
  fields are verified against Ed25519 trust keys in `module_trust_dir`,
  `$MF_MODULE_TRUST_DIR`, or `/etc/arremon/trusted-keys.d`; an invalid
  signature is always rejected. Set `require_signed_modules 1` to reject
  unsigned manifests as well; `allow_unsigned_modules 1` is the explicit
  development override for missing/unsigned manifests. Sign with
  `scripts/sign_module_manifest.sh <module.so> <key_id> <key.pem>`.
* `arremon -t <config>` loads and validates module blocks (and runs module
  threads/background work if configured; use a test config where relevant).
  `--dump-config` prints core configuration only and omits raw module blocks,
  so module secrets cannot leak through it.

## Hot reload and lifecycle

* The master process never loads module code. Workers load and initialize
  modules after `fork()`; `arremon -t` validates in its own process and server
  startup performs a forked validation child before workers start.
* `arremon reload [path]` / the admin `reload` command runs a two-phase
  transaction across all workers. Each worker stages a new config + module set
  (verify manifest/signature, copy the library to
  `/tmp/arremon-modules-<uid>/<sha256>.so` — or under
  `$ARREMON_MODULE_TMPDIR`/`$TMPDIR` when set — then `dlopen` with
  `RTLD_NOW|RTLD_LOCAL`, `init`, `configure`, per-site `compile`, new TLS
  context) without touching live state and acks in shared memory. The master
  (which never runs module code) coordinates: if all workers ack, it publishes
  commit; if any worker fails, it publishes abort. Workers swap atomically on
  commit or discard staged resources on abort. The admin command returns only
  after the transaction decision (commit applied or error reported), so a
  module compile error leaves the previous config/modules active everywhere.
* Requests hold a reference to the module generation that started them; a
  retired generation is shut down and unloaded when its in-flight requests
  finish. Modules may spawn threads; `shutdown` must stop/join them.
* Add/remove/change a `module` block and run `reload` to hot-plug or unplug a
  module.
* Admin module verbs: `module list [--json]` (loaded modules/versions/hashes/
  configured flag, filters, codecs/crypto and active sites), `module info
  <name|id>` (ABI, path, flags, per-filter phases/priority/sites/codecs/
  crypto/WT), `module validate <path>` (manifest hash/Ed25519 signature,
  ABI/descriptor checks and metadata/filter registration; does not activate
  the module), `module reload [config-path]` (alias for the atomic two-phase
  config/module reload, picking up rebuilt module binaries/manifests),
  `module reload <name> <path>` (atomically replaces a module binary and
  recompiles the current config in every worker, rolling back on failure),
  `module load <path>` (validates/loads an unreferenced module into every
  worker registry without activating its hooks) and `module unload <name>`
  (unloads an unreferenced admin-loaded module across all workers). Loading
  is staged in a SHM overlay committed with the same all-worker STAGE/COMMIT/
  ABORT transaction: admin-loaded modules appear as `configured=false`, stay
  available across config reloads and worker restarts, and are resolved by
  name if a later `module <name> { ... }` block references them. `unload`
  refuses modules referenced by configuration; relative paths are resolved to
  absolute paths and manifest/hash/signature verification is repeated in each
  worker. The CLI `arremon module ...` routes to the running admin socket.
* Verification: libraries are copied to content-addressed paths so overwriting
  the original file cannot change a mapped module. Unsigned modules without a
  manifest are rejected unless `allow_unsigned_modules 1`.

## Filter phases and shared KV

`MF_FILTER_PHASE_REQUEST`, `AUTHN`, `AUTHZ`, `UPSTREAM`, `STREAM`, `TLS_HELLO`,
`REQUEST_BODY`, `RESPONSE` and `LOG` give modules distinct pipeline points. The request,
authn and authz phases run in priority order and support async pause/resume;
`auth_basic`, `oidc` and `auth_ldap` register on `AUTHN`. The `UPSTREAM` phase
runs after routing and before a backend request is constructed
(request/path/header mutation or deny). The `STREAM` phase inspects/rewrites
streaming HTTP response bodies (SSE, gRPC, streamed proxy/FastCGI over
HTTP/1.1, HTTP/2 and HTTP/3) and decoded WebSocket frames (HTTP/1.1 upgrade and
HTTP/3 extended CONNECT); the `waf` module uses it for streamed response rewrites and blocking.
The `TLS_HELLO` phase receives SNI and the client's offered ALPN list during
the TLS handshake, can select another loaded site/certificate on both TLS
backends and select an offered ALPN protocol on OpenSSL. `REQUEST_BODY` runs
chunk-by-chunk on HTTP/2 and HTTP/3 DATA frames without requiring a buffered
body, supporting same-length in-place rewrites or denial with 403; the WAF
uses it for incremental request inspection. HTTP/2 extended-CONNECT WebSocket
tunnels are handled by the STREAM phase alongside HTTP/1.1 and HTTP/3
tunnels.

Host `kv_get`/`kv_set`/`kv_delete`/`kv_incr` expose a small shared-memory
namespace/key store (256-byte maximum value, optional TTL and atomic int64
increment) that is consistent across workers and survives configuration
reloads.

## Module reference

### `waf` — inline L7 WAF and response rewriting

```nginx
module waf {
    mode block              # block (active) | detect/detection/passive (alert-only)
    preset on               # built-in SQLi/XSS/traversal/scanner signatures
    max_scan 1048576
    allow_path /health
    # Structured rules: <id> <severity> <block|alert> <matcher> "<pattern>" "<message>"
    rule 1001 critical block regex "(union[[:space:]]+select|sleep\()" "SQL injection"
    rule 1007 medium alert regex "(sqlmap|nikto|nmap)" "Scanner user-agent"
    rule 1011 critical block response_regex "(AKIA[0-9A-Z]{16})" "Secret leak"
    deny_status 403
    deny_content_type "application/json"
    deny_body "{\"error\":\"blocked_by_waf\"}"
    deny_header X-WAF-Engine Arremon-WAF/1.1
    add_response_header X-WAF active
    # Legacy inline matchers remain supported:
    block_body "union select"            # request patterns (case-insensitive substring)
    block_regex "^/private/.*"           # POSIX ERE, case-insensitive, on request target/headers/body
    block_response_body "secret-token"   # block response when body contains pattern
    replace_response "hello world" "hello WAF"   # literal body rewrite
    add_request_header X-WAF-Checked yes
    remove_request_header X-Debug
}
```

* Request inspection runs before routing on path+query (raw and percent-
  decoded), selected headers (including URL-decoded request bodies). Blocking
  returns `deny_status` (default `403`).
* Structured `rule` directives support matchers `body`, `regex`,
  `response_body` and `response_regex` with an `id`, `severity` and action
  `block` or `alert`. In active mode (`mode block`) `action=block` rules deny
  with the configured `deny_status`/`deny_content_type`/`deny_body` body,
  `X-WAF-Rule`/`X-WAF-Severity`/`X-WAF-Action`/`X-WAF-Mode` response headers
  and any `deny_header` values; `action=alert` rules still log/audit without
  blocking. Passive/detection mode (`mode detect`, aliases `detection`,
  `passive`) logs/audits every rule without blocking.
* Every match logs a warning plus a SOC `audit_log` JSONL event (`waf_alert`
  for detect/alert-only, `waf_block` + `waf_blocked_response` for blocks) via
  the host audit API, and increments Prometheus
  `arremon_module_waf_requests_total`, `arremon_module_waf_alerts_total` and
  `arremon_module_waf_blocked_total` when metrics are available.
* Response inspection runs on buffered proxy/FastCGI responses: it can block
  with `deny_status`, rewrite body strings, add/remove headers, and updates
  `Content-Length` automatically. Modified responses drop `ETag`/`Content-MD5`.
* **TLS-terminating reverse proxy (MITM) mode:** Arremon terminates browser TLS
  with `tls_listen`/`tls_cert`/`tls_key` and forwards through `proxy /api
  https://127.0.0.1:8443`. The WAF module sees decrypted request and upstream
  response bodies and can rewrite or block them. Upstream certificate
  verification is controlled by `proxy_tls_verify` / `proxy_tls_ca` (never set
  `proxy_tls_verify 0` in production; use `proxy_tls_ca` with the real CA).
  See [`examples/pkcs11-hsm/`](../examples/pkcs11-hsm/README.md) for a
  complete example with 15 structured rules, active/passive WAF proxies, SOC
  JSONL logs and Prometheus metrics.
* Response inspection applies to buffered responses and to streamed response
  bodies when configured through the streaming filter phase; bodies requiring
  full buffering are subject to the core/proxy buffering thresholds. This
  module implements Arremon's structured WAF rule model and is not a
  ModSecurity/CRS SecLang engine; use `modsecurity` or `coraza` for CRS rule
  compatibility.

### `llm_guard` — LLM/MCP API guardrail and sensitive-data redaction

```nginx
module llm_guard {
    mode enforce                # enforce|block|active | observe|detect|passive|alert
    request_action block        # block (default) | alert
    response_action redact      # redact (default) | block | alert
    preset on                   # built-in OWASP LLM01 + LLM02 rules
    protect_path /v1/           # optional; only inspect matching path prefixes
    protect_path /mcp
    allow_path /health          # always skip matching prefixes
    max_scan 1048576
    deny_status 403
    deny_content_type "application/json"
    # deny_body "{\"error\":\"blocked\"}"  # optional fixed override
    redact_mask "[REDACTED]"
    mcp_validate_headers on     # validate Mcp-Method / Mcp-Name vs JSON-RPC body
    mcp_deny_method sampling/createMessage
    mcp_deny_tool shell_exec
    # mcp_allow_tool search_docs # non-empty allowlist; deny still wins
    # Custom regex rule:
    # rule <id> <llm01|llm02> <severity> <request|response|both> <block|alert> "<regex>" "<message>"
    rule LLM02-X1 llm02 high request block "(confidential board memo)" "Custom confidential-business rule"
}
```

`llm_guard` is an in-process reverse-proxy guardrail for OpenAI-compatible
chat APIs and MCP Streamable HTTP JSON-RPC endpoints, covering parts of OWASP
LLM01 (Prompt Injection) and LLM02 (Sensitive Information Disclosure). It has
no third-party dependency beyond libc/regex.

* **LLM01 rules** (`preset on`): `LLM01-001` instruction override, `LLM01-002`
  role hijack/jailbreak persona, `LLM01-003` system-prompt extraction,
  `LLM01-004` prompt delimiter/role spoofing, `LLM01-005` safety-filter bypass,
  `LLM01-006` data exfiltration/tool-abuse instruction, `LLM01-007` hidden or
  bidirectional Unicode controls (byte-level UTF-8 check), and `LLM01-008`
  base64-obfuscated injection (decodes printable base64 runs and scans them
  with LLM01 regexes).
* **LLM02 rules** (`preset on`): `LLM02-001` PEM private-key blocks,
  `LLM02-002` OpenAI/Anthropic-style `sk-` keys, `LLM02-003` AWS access key IDs,
  `LLM02-004` GitHub/GitLab/Slack tokens, `LLM02-005` Google API keys,
  `LLM02-006` JWTs, `LLM02-007` credential assignments, `LLM02-008` email
  addresses, `LLM02-009` US SSN-like IDs, `LLM02-010` payment-card-like
  numbers and `LLM02-011` credentials embedded in URLs/connection strings.
* **Scanning** decodes JSON string values (`\uXXXX`, escapes), scans a
  whitespace-normalized and invisible-Unicode-stripped view, and skips JSON
  object keys. Non-JSON bodies are scanned as raw text. `max_scan` caps the
  inspected prefix (default 1 MiB; range 1024–8388608 bytes).
* **Enforce mode** blocks unsafe requests with a JSON error envelope and
  `X-LLM-Guard-*` headers; the backend is never called. In
  `response_action redact`, blocking LLM01 content in a JSON string replaces
  the whole string with the mask, while blocking LLM02 matches are masked
  span-by-span so surrounding context remains. Modified JSON is re-encoded and
  valid; Arremon updates `Content-Length` and removes
  `Content-Encoding`/`ETag`/`Content-MD5`. `response_action block` replaces the
  response instead. If redaction cannot be applied for a blocking finding,
  enforcement fails closed with a block.
* **Observe mode** (`mode observe`) never blocks or modifies traffic; it adds
  the evidence headers, writes audit events and increments finding metrics so
  rules can be tuned before enforcement.
* **MCP policy** applies to `/mcp` paths. `mcp_deny_method`, `mcp_deny_tool` and
  `mcp_allow_tool` produce `MCP-001`/`MCP-002`/`MCP-003` findings with HTTP 403
  and JSON-RPC error `-32001` in enforce mode. With `mcp_validate_headers on`,
  `Mcp-Method` must match body `method` and `Mcp-Name` must match
  `params.name` (`tools/call`) or `params.uri` (`resources/read`), including the
  MCP `=?base64?...?=` header encoding; mismatches produce `MCP-004` with HTTP
  400 and JSON-RPC error `-32020`. MCP block responses preserve the JSON-RPC
  request `id`.
* **Response headers** on guarded responses: `X-LLM-Guard-Engine:
  Arremon-LLM-Guard`, `X-LLM-Guard-Mode: enforce|observe`,
  `X-LLM-Guard-Action: blocked|redacted|observed|passed`, and when findings
  exist `X-LLM-Guard-Rule` and `X-LLM-Guard-Category`.
* **Audit and metrics**: one JSONL event per unique finding/phase via
  `audit_log` (`llm_guard_block`, `llm_guard_redact`, `llm_guard_alert`) with
  rule/category/severity/scope/action/path but never matched text or secrets.
  Counters: `arremon_module_llm_guard_requests_total`,
  `arremon_module_llm_guard_findings_total`,
  `arremon_module_llm_guard_blocked_total`,
  `arremon_module_llm_guard_redacted_total`,
  `arremon_module_llm_guard_llm01_total` and
  `arremon_module_llm_guard_llm02_total`. Observe mode leaves blocked/redacted
  at zero.
* **Streaming** uses the module's `on_stream` filter for best-effort per-chunk
  inspection of regex rules (same-length `*` masking for redaction, stream
  abort for block action); cross-chunk buffering, JSON-aware rewriting,
  hidden-Unicode and base64 checks are not applied to streamed chunks.
  Non-streaming buffered JSON receives full inspection.
* **Limitations**: this is a heuristic rule engine, not an ML classifier or a
  complete LLM security suite. It partially mitigates selected LLM01/LLM02
  risks only; combine it with model safety, least-privilege tools, auth,
  output validation and tuned rules. MCP policy is not an OAuth/authorization
  server, and the module is not a multi-provider AI gateway router. PII and
  secret patterns need local tuning. See
  [`examples/llm-guard/`](../examples/llm-guard/README.md) for a runnable
  18-case lab comparing direct, enforce and observe listeners.

### `modsecurity` — optional native libmodsecurity3 bridge

```nginx
module modsecurity {
    library /usr/local/lib/libmodsecurity3.so.3  # optional; default search names below
    rules_file /etc/arremon/modsecurity/crs.conf  # required SecRule rules file
    mode block                                   # block (default) | detect
    allow_path /health                           # skip inspection (repeatable, max 8)
}
```

`modsecurity` is an optional `dlopen` bridge to the ModSecurity v3 C API with
no compile-time or core dependency. When `library` is omitted it searches
`libmodsecurity3.so.3`, `libmodsecurity3.so`, and `libmodsecurity.so.3`.
Rules are loaded per worker during config compile (`msc_rules_add_file`);
config/module reload creates a fresh engine/ruleset atomically, while
in-flight requests keep their pinned transaction. Request connection/URI/
headers/body and buffered response status/body are processed through the
public filter ABI; disruptive interventions block with the rule status
(default 403) and rewrite the response to `Blocked by ModSecurity\n` in
`block` mode, or are logged/audited/counted in `detect` mode. Redirect
interventions with a rule URL set `Location`. `allow_path` skips inspection.
Interventions emit `modsecurity` audit events (`status=... blocked=... rule_id=...`);
when `msc_set_log_cb` is available, every matched `log` rule is also emitted as
a compact `modsecurity_match` audit event (`phase=... id=... severity=... msg=...`),
and stderr fallback logging from libmodsecurity is suppressed. Prometheus
counters `arremon_module_modsecurity_requests_total`,
`arremon_module_modsecurity_matches_total`,
`arremon_module_modsecurity_interventions_total` and
`arremon_module_modsecurity_blocked_total` are registered when the host metrics
API is available. Missing libraries or unreadable rules fail config compile
with a clear module error. See [`examples/third-party-waf/`](../examples/third-party-waf/README.md) for
a complete ModSecurity + OWASP CRS 4.32.0 HSM-TLS example with ModSecurity and
Coraza.

### `coraza` — optional native libcoraza (OWASP Coraza) bridge

```nginx
module coraza {
    library /usr/local/lib/libcoraza.so      # optional; default search names below
    rules_file /etc/arremon/coraza/crs.conf   # required Coraza/SecLang rules file
    mode block                               # block (default) | detect
    allow_path /health                       # skip inspection (repeatable, max 8)
}
```

`coraza` is an optional `dlopen` bridge to the OWASP Coraza C ABI
(`libcoraza`, built from `github.com/corazawaf/libcoraza` / `coraza/v3`) with
no compile-time or core dependency. When `library` is omitted it searches
`libcoraza.so`, `libcoraza.so.1`, and `libcoraza.so.0`. Rules are loaded per
worker during config compile (`coraza_rules_add_file`); config/module reload
creates a fresh WAF instance while in-flight requests keep pinned
transactions (the Go runtime shared library stays loaded for process lifetime).
Request connection/URI/headers/body and buffered response status/headers/body
are processed through the public filter ABI.

In `block` mode a disruptive intervention (default status 403; body-processor
errors may carry 400) rewrites the response to `Blocked by Coraza
` with
`X-WAF-Engine: Coraza` and `X-WAF-Rule: <id>`; `detect` mode allows traffic
while logging and auditing matched rules. `allow_path` skips inspection.
Every matched rule with `log` emits a `coraza_match` JSONL audit event
(`id=... severity=... phase=... msg=...`) and increments
`arremon_module_coraza_matches_total`; interventions emit a `coraza` event
(`status=... blocked=... rule_id=...`) and counters
`arremon_module_coraza_requests_total` / `arremon_module_coraza_blocked_total`.
Use `SecRuleEngine On` in rules for blocking listeners and `DetectionOnly` for
passive sensors (the module mode also suppresses answers in `detect` mode).
Missing libraries or unreadable rule files fail config compile clearly. A
real libcoraza + OWASP CRS 4.32.0 lab with active/detect HSM-TLS listeners is
in [`examples/third-party-waf/`](../examples/third-party-waf/README.md);
Integration tests run against a real `libcoraza` installation when one is
available in the test environment.

### `acme` — ACME HTTP-01 issuance

```nginx
module acme {
    directory https://acme-v02.api.letsencrypt.org/directory
    domain example.com
    webroot /var/www/acme          # tokens written here and served at /.well-known/acme-challenge/*
    cert /etc/arremon/cert.pem
    key /etc/arremon/key.pem        # generated key (when not using key_provider)
    key_provider pkcs11            # optional: HSM/provider-held key (no key file)
    key_uri pkcs11:token=web-acme-ec;id=02
    key_alg EC-P256                # EC-P256/EC-P384 or ML-DSA-44/65/87
    account_key /etc/arremon/account.pem
    insecure 0                     # 1 only for local test ACME CAs
    ca_file /path/ca.pem           # trust bundle for the ACME directory server
    delay_ms 500                   # wait for server reachability before issuing
    renew_interval_s 0             # 0 = issue once; >0 repeat (for tests/demo)
}
```

* A background thread (started after config compile) runs the ACME HTTP-01
  order and writes `cert` (leaf + issuer chain) and `key`; the request filter
  serves the challenge token from `webroot` on
  `/.well-known/acme-challenge/<token>`.
* **Multiple jobs:** repeat `module acme { ... }` blocks (global or per-site)
  to run independent orders/domains concurrently.
* **HSM/external keys:** `key_provider <name>` + `key_uri <uri>` + `key_alg`
  builds the CSR with `crypto_public_key` and provider signing
  (`ECDSA-RAW` + SHA-256/384 for EC, raw ML-DSA for ML-DSA) so the private key
  never leaves the token/HSM. `key_alg` defaults to EC-P256 with key_provider.
  Requires Arremon built with OpenSSL (`MF_ACME_OPENSSL`); for ML-DSA also an
  ML-DSA-capable provider/token and ACME CA (Pebble with Go 1.27).
* Renewal reuses provided valid authorizations (skips solving a challenge
  when the CA returns an already-valid authorization) and handles ephemeral
  local CA roots; certificate mtime changes trigger core's zero-downtime
  reload and `acme_renew_hook` (used by the example to re-import renewed
  certs into SoftHSM as X.509 objects with the same CKA_ID).
* HTTP-01 is supported by this module; DNS-01 and TLS-ALPN-01 are outside its
scope. The core `arremon --acme-issue` client remains available for direct
issuance. See [`examples/pkcs11-hsm/`](../examples/pkcs11-hsm/README.md) for
a complete HSM-backed ECDSA/ML-DSA ACME demo CA and auto-renewal example.

### `auth_basic` — HTTP Basic authentication

```nginx
module auth_basic {
    realm "Restricted Area"
    allow_path /health
    header X-Auth-User
    user alice secret
    user_sha256 bob <sha256-hex-of-password>
}
```

Wrong/missing credentials return `401` with `WWW-Authenticate: Basic
realm="..."`; valid credentials inject `header` (default `X-Auth-User`) into
the request passed to upstreams.

### `oidc` — OIDC/JWT bearer validation and browser login

```nginx
module oidc {
    issuer https://sso.example.com/realms/main
    audience arremon-api
    jwks_file /etc/arremon/jwks.json   # or jwks_url http://... (fetched at compile)
    header Authorization              # default; accepts "Bearer <jwt>"
    cookie session                    # optional fallback cookie name
    user_claim sub
    skew 60
    allow_path /health
    header_map email X-Auth-Email
    header_map groups X-Auth-Groups
    required_claim role admin
}
```

* Validates compact JWS signatures against RSA/EC JWKS (`RS256/RS384/RS512`,
  `ES256/ES384/ES512`) or a PEM public key; enforces `exp`, `nbf`, `iss`,
  `aud`, and `required_claim` values; maps claims to upstream headers.
* `allow_path` bypasses auth for a prefix. Cookies and Authorization headers
  are compared without logging token contents.

**Browser Authorization Code + PKCE login flow** (enabled automatically when
`authorize_url`/`token_url` are configured, or with `browser 1`):

```nginx
module session_redis {
    host 127.0.0.1
    port 6379
    prefix arremon:sess:
}
module oidc {
    issuer https://sso.example.com/realms/main
    audience arremon-web
    jwks_file /etc/arremon/jwks.json   # or jwks_url
    authorize_url https://sso.example.com/realms/main/protocol/openid-connect/auth
    token_url https://sso.example.com/realms/main/protocol/openid-connect/token
    client_id arremon-web
    client_secret "client-secret"      # optional for public PKCE clients
    redirect_uri https://app.example.com/oauth2/callback
    cookie_secret "at-least-16-byte-random-secret"
    scopes "openid profile email"      # default
    login_path /oauth2/login           # default
    callback_path /oauth2/callback     # default
    logout_path /oauth2/logout         # default
    session_cookie arremon_session      # default
    state_cookie arremon_oidc_state     # default
    default_redirect /                 # default post-login/logout target
    session_ttl 3600                   # seconds (60..2592000)
    user_claim sub
    header_map email X-Auth-Email
    required_claim role admin
    allow_path /health
}
session_store redis
```

* Protected browser requests without a valid session receive a `302` to the
  IdP `authorize_url` with `response_type=code`, `client_id`, `redirect_uri`,
  `scope`, random `state`/`nonce`, and S256 PKCE `code_challenge`. State
  (nonce, PKCE verifier, sanitized same-origin return path, expiry) is stored
  server-side through the host session-store API (`session_store`, e.g.
  `session_redis`) under `oidc:state:<id>` with a 300s TTL and bound to an
  AEAD-encrypted `state_cookie`.
* The callback validates the state cookie against the query `state`, loads
  and deletes the one-time state record, exchanges the code at `token_url`
  from the host offload pool (blocking HTTP client, never the event loop),
  and requires a matching S256 `code_verifier`. The returned `id_token` is
  verified with the configured JWKS and must match `iss`, `aud`, `nonce`,
  `exp`/`nbf`, required claims and a non-empty `sub`.
* Sessions are stored server-side under `oidc:sess:<random>` with
  `session_ttl`; the `session_cookie` is authenticated/encrypted with
  AES-256-GCM (key derived from SHA-256 of `cookie_secret`) and set with
  `HttpOnly; SameSite=Lax; Path=/` plus `Secure` on TLS requests. Subsequent
  requests load the session record asynchronously, apply
  `header_map`/`user_claim` headers (`X-Auth-User` defaults to `sub`), and
  continue to the proxy/static pipeline.
* `logout_path` deletes the server session and clears the cookie; state
  replay, tampered/mismatched cookies and bad nonce/signature/audience claims
  are rejected. Tokens and secrets are never logged. `cookie_secret` (at
  least 16 bytes) is required; use separate random values per deployment.
* Browser mode requires a configured session store provider (`session_store`,
  e.g. `session_redis`); bearer-only mode needs none. The existing bearer JWT
  mode remains active when browser options are not configured.

### `auth_ldap` — LDAP / Active Directory HTTP Basic auth

```nginx
module auth_ldap {
    uri ldap://127.0.0.1:389         # ldaps://... also accepted by libldap
    base dc=example,dc=test
    bind_dn cn=admin,dc=example,dc=test
    bind_password secret
    search_filter "(uid=%s)"          # %s is escaped per RFC 4515
    required_group cn=admins,dc=example,dc=com
    header X-Auth-User
    header_map mail X-Auth-Email
    allow_path /health
    starttls 0
    timeout_ms 3000
}
```

Service bind → search user DN/attributes (`uid`, `mail`, `memberOf`) → user
bind to verify password → optional required-group check. Uses `dlopen` of
`libldap.so.2` at runtime (no link dependency on core or module build).
LDAP calls are blocking in the request hook; use a local, low-latency LDAP
server and monitor latency. TLS options for `ldaps://` come from the system
libldap configuration (`/etc/openldap/ldap.conf`).

### `secret_vault` — Vault KV secret provider

```nginx
module secret_vault {
    address https://vault.internal:8200
    token "s.your-token"          # never logged
    prefix secret/data/           # KV v2 mount (default)
    timeout_ms 2000               # 50..10000
}
```

Registers the ABI v1.13 secret scheme `vault`. Modules (or config-time
helpers) call `host->secret_resolve(m, "vault:<path>#<field>", out, cap,
&len)` to read a field from Vault KV v2 (`data.data.<field>`) or KV v1
(`data.<field>`) via a synchronous host HTTP GET to
`<address>/v1/<prefix>/<path>` with `X-Vault-Token`; failures are generic
(no token/body leakage) and secrets are returned for caller-side `wipe`.
Path/field characters are allowlisted and `..` is rejected. The core also
resolves `file:<path>` (trailing CR/LF stripped) and `env:<NAME>` built-ins
through `secret_resolve`; unknown schemes fail. Resolution uses the blocking
host HTTP client and is intended for startup/config compile/background use,
not high-rate per-request calls. Integration tests cover `file:`, `env:`,
Vault KV v2 field selection, missing path/field/unknown scheme and
missing-token configuration rejection.

### `ratelimit_shared` — cross-worker fixed-window rate limiter

```nginx
module ratelimit_shared {
    limit 100                    # requests per window (1..1000000, required)
    window 60                    # seconds (1..86400, required)
    scope ip                     # ip | api_key | global (default ip)
    key_header X-API-Key         # header for api_key scope
    action block                 # block (429, default) | detect
    allow_path /health           # bypass prefix (repeatable, max 8)
    namespace ratelimit          # shared KV namespace
}
```

Uses `host->kv_incr_ttl()` on the shared-memory KV store with a window-bucket
key and TTL equal to the remaining window, so all workers enforce one atomic
quota. Blocking returns `429`
with `Retry-After`, `X-RateLimit-Limit` and `X-RateLimit-Remaining: 0`, and
writes a `ratelimit_shared` audit event; detect mode logs/audits without
blocking. Prometheus counters `arremon_module_ratelimit_requests_total` and
`arremon_module_ratelimit_blocked_total` are registered when host metrics are
available. Shared KV exhaustion fails open with a warning. Global and site
module blocks are supported (site values override/merge global).

### `pkcs11` — generic external crypto provider

The PKCS#11 module is **only a crypto interface**: it registers a provider
named `pkcs11` exposing sign/verify/random/key-generation/public-key export
through the generic host crypto API. It is not coupled to ACME, OIDC or any
other consumer; consumers call the generic crypto provider API.

```nginx
module pkcs11 {
    library /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
    token arremon                 # default token label for URIs without one
    pin 1234                     # or: pin_file /run/secrets/hsm-pin
}
```

Key URIs select token/slot and object:

* `pkcs11:token=<label>;id=<hex>`, `pkcs11:slot=<index>;id=<hex>`
  (0-based initialized-token index from `pkcs11_slots.py`/`softhsm2-util`),
  `pkcs11:slot_id=<id>;id=<hex>`, `pkcs11:label=<label>` or `object=<label>`;
  a bare label is also accepted for legacy configs. `token=`/`slot=`/
  `slot_id=` choose the token, `id=`/`label=`/`object=` choose the key pair.
* Supported provider algorithms: `RS256/384/512`, `PS256`, `ES256`, raw
  `RSA-RAW`/`ECDSA-RAW` for TLS, and ML-DSA signing (`ML-DSA-44/65/87`,
  `CKM_ML_DSA` on a PQC-enabled SoftHSM built against OpenSSL 3.5+).
  RSA/ECDSA/EdDSA tokens work according to the mechanisms they expose.
* Key generation (`crypto keygen`) supports `EC-P256/EC-P384/EC-P521`,
  `RSA-2048/3072/4096` and `ML-DSA-44/65/87`, storing key pairs with the URI's
  CKA_ID and label. `crypto public-key` exports DER SubjectPublicKeyInfo for
  EC/RSA/ML-DSA.

Administrative crypto commands:

```sh
arremon module list
arremon crypto sign pkcs11 'pkcs11:object=web-key' RS256 'hello'
arremon crypto verify pkcs11 'pkcs11:object=web-key' RS256 'hello' <hex-signature>
arremon crypto keygen pkcs11 'pkcs11:token=web-manual-ec;id=01;label=web-manual-ec-key' EC-P256
arremon crypto public-key pkcs11 'pkcs11:token=web-manual-ec;id=01'
arremon crypto sign-hex pkcs11 'pkcs11:token=web-manual-ec;id=01' ECDSA-RAW <hex-sha256-digest>
arremon crypto verify-hex pkcs11 'pkcs11:token=web-manual-ec;id=01' ECDSA-RAW <hex-digest> <hex-signature>
```

Raw provider algorithms `RSA-RAW` (CKM_RSA_X_509) and `ECDSA-RAW`
(CKM_ECDSA) are used by core TLS/ACME adapters for external keys. ML-DSA
signatures use the provider's `CKM_ML_DSA` path.

Sessions are opened lazily per worker, protected by a mutex, and each
operation is fail-closed. Multiple tokens/slots can be addressed by URIs in
one worker.

**External TLS keys (SSL offload):** on OpenSSL builds (system OpenSSL or
OpenSSL 4), a site can reference an EC, RSA or ML-DSA private key held in a
PKCS#11 token without putting any key file on disk:

```nginx
module pkcs11 {
    library /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
    token arremon
    pin 1234
}
server {
    tls_listen 0.0.0.0:443
    tls_cert /etc/arremon/cert.pem          # public certificate chain
    tls_key  pkcs11:object=web-ec-key      # private key stays in SoftHSM/HSM
}
```

Core's OpenSSL TLS adapter uses the generic host crypto-provider API for
handshake signatures (`ECDSA-RAW`, `RSA-RAW`, and `ML-DSA-xx` via the built-in
`src/tls/tls_hsm_mldsa.c` OpenSSL provider); no PKCS#11-specific code is
present in core. Requires an OpenSSL build (mbedTLS reports a clear
configuration error). EC keys (P-256/P-384/P-521 per token/OpenSSL support) and RSA keys
(TLS 1.2 PKCS#1/PSS and TLS 1.3 PSS) are supported. HSM-held ML-DSA TLS 1.3
keys require OpenSSL ≥ 3.5 and are exercised in `examples/pkcs11-hsm`.

With the default `tls_handshake_offload auto`, external-key handshakes run on
the shared per-worker offload pool using OpenSSL memory BIOs
(`offload_threads`, default 2). A slow HSM/PKCS#11 sign call therefore does not
block the event loop; `header_timeout` bounds the handshake and late
completions after disconnect/timeout are discarded. `tls_handshake_offload 0`
keeps synchronous inline handshakes for testing/fallback, while `1`/`on`
offloads every TLS handshake. The generic provider callbacks (and `TLS_HELLO`
filters active during an offloaded handshake) may execute on worker threads,
so providers must synchronize shared key/session state (the `pkcs11` module
uses a mutex). External-key QUIC handshakes stay synchronous.

`tls_ktls 1` enables Linux kernel TLS on OpenSSL builds that advertise
`ktls=1` in `--tls-features`; large static files use `SSL_sendfile` when the
kernel negotiates kTLS TX. Unsupported OpenSSL builds (for example a build
configured `no-ktls`), kernels without TLS ULP, and mbedTLS fall back cleanly
to userspace TLS. kTLS is not negotiated over memory-BIO offloaded external-key
handshakes. See [`examples/pkcs11-hsm/`](../examples/pkcs11-hsm/README.md) for a full
multi-slot SoftHSM example with ECDSA/ML-DSA key generation, manual CSR/demo
CA/X.509 import and ACME.

### `extproc` — forward-auth / external authorization client

```nginx
module extproc {
    url http://127.0.0.1:4180/auth
    method GET
    timeout_ms 2000
    fail_open 0              # 0 = 502 when auth service is unavailable
    send_body 0
    allow_path /health
    copy_header Authorization X-User
}
```

Sends `X-Original-Method`, `X-Original-URI`, `X-Original-Host`, selected client
headers (`Authorization`, `Cookie`, `Content-Type` and `copy_header` sources)
to the auth service. `2xx` allows the request; response headers named like the
`copy_header` fields are copied into the upstream request under the second
name. Other statuses return the auth service's status/body plus
`WWW-Authenticate`/`Location`/`Retry-After` headers.

Use for Authelia/Authentik/oauth2-proxy/OPA/custom authz sidecars. The HTTP
call runs on the host worker thread pool via `host->async_submit`, so a slow
sidecar does not block the worker event loop; results are applied and the
request resumed on the event-loop thread. The blocking HTTP call is fine for
an offload-pool job; modules needing HTTP/2, connection pooling, streaming
callbacks or cancellation can use `host->http_request_ex` (`h2c://`, `h2://`
with TLS ALPN h2, `MF_HTTP_FLAG_HTTP2`, `MF_HTTP_FLAG_INSECURE`/`ca_file`,
pooled connections, HPACK, flow control, GOAWAY retirement, streaming
status/header/body/trailer callbacks and `cancel_flag`).

### `otel` — OpenTelemetry metrics and traces exporter

```nginx
module otel {
    endpoint http://127.0.0.1:4318/v1/metrics   # OTLP/HTTP JSON
    traces_endpoint http://127.0.0.1:4318/v1/traces  # optional
    service_name arremon
    interval_ms 1000
    timeout_ms 2000
}
```

Counts requests, 4xx/5xx errors, response bytes, latency and exporter
success/failure via the log hook and posts OTLP/HTTP JSON metrics from a
background thread with a bounded timeout. Exporter never runs on the event
loop. Each worker exports its own counters.

When `traces_endpoint` is configured (or derived automatically from an
`endpoint` ending in `/v1/metrics` by replacing the suffix with `/v1/traces`;
set `traces_endpoint off` to disable), the module also exports OTLP/HTTP JSON
spans (`resourceSpans`/`scopeSpans`, HTTP `POST` with `application/json`).
Each sampled request emits a `SPAN_KIND_SERVER` span using the request W3C
trace context (incoming `traceparent`/`tracestate` or generated context) with
method/path/status/body-size attributes and OK/ERROR status; child spans
created by modules through the host tracing API are exported as
`SPAN_KIND_INTERNAL` spans parented to the request span. Spans are buffered in
a bounded per-worker queue (64 spans per export batch, 128 queued; overflow
drops new spans rather than blocking the event loop) and failed exports are
retried on the next interval. Metrics and traces share the same timeout and
background thread.

### `codec_brotli`, `codec_zstd` — dynamic compression modules

```nginx
module codec_brotli {
}
module codec_zstd {
}
```

Register the `br` and `zstd` content codecs with the core static-cache
compression path. Libraries are loaded with `dlopen` (`libbrotlienc`,
`libzstd`); if missing the request falls back to gzip/precompressed/identity.
Precompressed `.br`/`.zst` sidecars and gzip remain core features and work
without these modules.

### `regex` — PCRE2 URL rewriting and denial

```nginx
module regex {
    rewrite "^/old/(.*)$" "/api/new/$1"   # $1-style captures (PCRE2 extended substitute)
    deny "^/admin(?:/|$)"
    allow_path /health
}
```

Rewrites the decoded request path before routing (query string preserved;
upstream request line updated through `req_set_path`) and denies matching
paths with `403`. Regexes are compiled once per site; invalid patterns fail
configuration compile.

### `geoip` — static CIDR / geo-label access policy

```nginx
module geoip {
    geo_file /etc/arremon/geo/cidrs.txt   # lines: <cidr> <label>
    cidr 10.0.0.0/8 INTERNAL             # inline rule (repeatable)
    deny_label BLOCKED                   # 403 for matching label
    deny_default 0                       # 1 = deny unmatched clients
    default_label EXTERNAL
    header_name X-Geo-Label              # request header set to matched label
}
```

`geoip` performs bounded IPv4/IPv6 longest-prefix CIDR matching against the
client IP on the `REQUEST` phase and adds a configurable upstream request
header. Denied labels (or unmatched clients with `deny_default 1`) receive
`403 geo denied`. The policy file is read during config compile (max 1 MiB /
4096 rules) and reloaded atomically with the module generation; invalid
CIDRs/labels fail validation. The module has no third-party dependency and is
separate from auth/ACL modules (combine with `ip` allowlists or `gateway` as
needed).

### `log_http` — HTTP webhook log sink

```nginx
module log_http {
    endpoint https://logs.example.com/ingest
    timeout_ms 2000          # blocking HTTP timeout on the module thread
    queue_size 256           # bounded ring queue
    header "X-Log-Token: abc123"  # optional custom header, repeatable (max 4)
}
```

`log_http` observes the `LOG` phase and forwards one JSON event per request
(`module`, `method`, `path`, `host`, `client`, `status`, `bytes`,
`latency_us`) via the host blocking HTTP client from a module-owned background
thread. The loop thread never blocks: events are copied into a bounded ring
queue (drops under overload) and flushed asynchronously. `shutdown` stops and
joins the worker after draining queued events. `endpoint` is required and must
be `http://` or `https://`; custom headers are limited to 4. Combine with
`audit_log` for local JSONL or `otel` for OTLP metrics.

### `lb_policy` — proxy load-balancer policies

```nginx
module lb_policy {
}
lb_policy least_conn        # round_robin (default) | least_conn | hash
server {
    proxy /api 127.0.0.1:9001
    proxy /api 127.0.0.1:9002
    proxy /api 127.0.0.1:9003
}
```

`lb_policy` registers named upstream-selection policies through the public
ABI v1.9 `register_lb_policy` interface. The global `lb_policy` directive
selects the policy for proxy routes that have multiple upstreams (repeated
`proxy <prefix> <addr>` lines, max 16 candidates). Built-in `round_robin` (and
`rr`/empty) remains the default and is unchanged; `least_conn` chooses the
healthy candidate with the fewest in-flight proxy requests in the worker
(deterministic earliest tie-break); `hash` consistently maps client IP + host
+ path + target to a healthy candidate. Candidates expose address, health,
active count and reserved weight; if a module policy errors or returns an
invalid/down candidate the core logs a warning and falls back to healthy
round-robin. Unknown policy names fail config compile. The policy callback is
synchronous on the event loop and must not block.

### `cache_disk` — disk-backed proxy response cache store

```nginx
module cache_disk {
    dir /var/cache/arremon/proxy
    max_bytes 64M
    max_entry 2M
}
cache_store disk
server {
    proxy_cache 30
    proxy_cache_max 1M
    proxy /api 127.0.0.1:9001
}
```

`cache_disk` registers the ABI v1.10 `disk` cache store selected by the
global `cache_store` directive. Cached proxy responses are kept in a bounded
in-worker memory index for O(1) lookups and persisted as atomically renamed
files (`s<site>-<hash>.mfc`, header carries expiry/site/key) by a module
background writer thread; request-path callbacks never wait on disk writes.
`dir` (absolute path, created with mode 0700) is required; `max_bytes`
(64K..1G, default 16M) bounds the in-memory/active entry set and `max_entry`
(1K..64M, <= max_bytes, default 1M) rejects oversized responses. Existing
unexpired files are loaded at worker startup/config reload, so cache entries
survive restarts and worker replacement. `cache flush` and `cache flush
<site>` clear memory immediately and queued purge operations remove matching
disk files in order. Under sustained write pressure the bounded write queue
drops stale persistence jobs while keeping the in-memory cache authoritative.

### `cache_policy` — response cache policies

```nginx
module cache_policy {
}
cache_policy respect_headers   # | no_set_cookie
```

`cache_policy` registers ABI v1.10 cache policies. `respect_headers` refuses
responses with `Set-Cookie`, `Vary: *`, `Cache-Control: no-store/no-cache/
private`, `Pragma: no-cache` or `max-age=0`, and caps the cache TTL by
`Cache-Control: max-age`/`s-maxage` (never exceeding the site
`proxy_cache` value). `no_set_cookie` only refuses `Set-Cookie`/`Vary: *` and
otherwise caches with the site TTL. Policies run synchronously on the event
loop before storage; returning an error falls back to the core default (cache
HTTP 200 with the site TTL). Both modules use only public `include/arremon`
headers plus the shared module config helper.

### `session_redis` — Redis session store provider

```nginx
module session_redis {
    host 127.0.0.1
    port 6379
    timeout_ms 1000
    prefix arremon:sess:
    # username app                 # optional ACL AUTH user
    # password "secret"            # optional AUTH password (quoted)
    tls 0                          # 1 = TLS (OpenSSL client in module)
    tls_verify 1                   # verify peer + hostname when tls 1
    # tls_ca /etc/ssl/redis-ca.pem # optional PEM CA bundle
}
session_store redis
```

`session_redis` implements the ABI v1.11 `redis` session store provider
(`register_session_store`). Keys are prefixed with `prefix` and stored via
RESP `GET`/`SET [EX ttl]`/`DEL`; optional `AUTH` supports password or
username+password. Every operation runs on the host offload pool (blocking
sockets bounded by `timeout_ms`) and completes on the event-loop thread, so
slow or unavailable Redis never blocks request handling; connection failures
surface as found/ok errors to the consumer. TLS uses an OpenSSL client with
TLS 1.2+, system or custom CA and hostname verification by default. The
provider module generation is pinned until the async operation finishes.
The shared configuration block is global-only; secrets are never logged.
Downstream modules consume the store through host `session_get`,
`session_set` and `session_delete` (see the module test suite).

### `scgi`, `uwsgi`, `ajp` — module upstream protocols

```nginx
module scgi {
}
module uwsgi {
}
module ajp {
}
server {
    upstream scgi /php-app /run/php/scgi.sock
    upstream uwsgi /py-app 127.0.0.1:3031
    upstream ajp /java-app 127.0.0.1:8009
}
```

These modules register ABI v1.12 upstream protocol providers
(`register_upstream_protocol`) for the `upstream <protocol> <prefix> <address>`
route directive. Each request is encoded into native protocol bytes by the
module (SCGI netstring CGI environment, uWSGI packet variables, AJP/1.3
Forward Request with header codes/query attribute and body packets), sent by
the core `src/upstream.c` backend over TCP/Unix sockets, and the upstream
response is decoded into a complete HTTP/1.1 response with normalized
`Content-Length`/`Connection` framing. Modules are declared with global empty
blocks; unknown protocol names fail config compile. Request bodies are
buffered for these routes and upstream responses are buffered by the core
backend (32 MiB response cap); FastCGI/HTTP/1/HTTP/2/WS remain core backends.

### `wt_echo` — WebTransport handler

```nginx
module wt_echo {
}
```

Registers a WebTransport handler for draft-17 HTTP/3 sessions: echoes
bidirectional streams and datagrams and supports the `open-uni:` /
`open-bidi:` server-initiated stream markers. When no WebTransport handler
module is active, core keeps a small built-in echo fallback for compatibility;
loading `wt_echo` exercises the public handler ABI (`register_wt`,
`wt_open_stream`, `wt_send_stream`, `wt_send_datagram`).

### `wt_proxy` — WebTransport stream/datagram UDP upstream proxy

```nginx
module wt_proxy {
    udp_upstream 127.0.0.1:9000   # IPv4/IPv6/hostname UDP backend (required)
    timeout_ms 100                # 5..1000, default 100
}
```

Registers the WebTransport handler ABI (`register_wt`). Client bidirectional
stream chunks are sent as UDP datagrams to `udp_upstream` and the bounded
reply (up to 8192 bytes) is written back on the same stream; client
unidirectional stream chunks are forwarded one-way (echo replies are drained
to keep the socket queue clean); client datagrams are proxied to the UDP
backend and the reply returned via `wt_send_datagram`; FIN propagates on
bidirectional streams. Server-initiated `open-uni:`/`open-bidi:` demo markers
are preserved for protocol compatibility. The UDP exchange is synchronous
with `poll()` bounded by `timeout_ms` (intended for local or trusted
low-latency backends). Configuration is global-only; missing `udp_upstream` or
invalid values fail configuration compile, and missing UDP connector setup
fails cleanly. Integration tests exercise `wt_proxy` against an in-process
UDP backend over HTTP/3.

### `wasm` — sandboxed WebAssembly filter host

```nginx
module wasm {
    wasm_path /etc/arremon/filters/filter.wasm   # core wasm, component, or .cwasm
    backend auto            # auto | interpreter | component | proxy_wasm
    fuel 200000             # per-call instruction/fuel budget
    memory_pages 32         # memory cap in 64 KiB pages (1..64; default 32)
    max_wasm_bytes 1048576  # max .wasm file size (64..4194304)
    timeout_ms 5000         # component hook wall timeout (ms)
    max_instances 4         # per-site wasmtime instance pool size
    cache_dir /var/cache/arremon/wasm   # optional .cwasm AOT cache directory
    allow request_headers request_body respond response_headers response_body \
          kv log time metrics async
}
```

`wasm` is an optional native module hosting untrusted filter logic. It has
three backends, selected automatically or with `backend`:

* **`interpreter`** (also `mvp`): compact dependency-free WebAssembly 1.0
  MVP-subset interpreter (`wasm_exec.c/h`). Supports i32/i64, structured
  control flow, direct calls, locals/globals, integer arithmetic and bounded
  linear memory. Floats, tables/`call_indirect`, bulk memory, SIMD, threads,
  start functions and non-function imports are rejected at compile time.
  Guest exports `on_request_headers()` / `on_response_headers()` returning
  `i32` flow (`0` continue, `1` modified, `2` deny, `3` error); imports use
  the `arremon` module namespace with fixed signatures.
* **`component`**: WASI 0.3 / Component Model guests implementing
  `sdk/wit/arremon-filter.wit` (`arremon:filter@1.0.0`), built for
  `wasm32-wasip2` or another component toolchain. Requires the optional
  `libarremon_wasmtime.so` helper (`make module-wasmtime`). WASI is linked with
  an empty context: no filesystem preopens, environment, arguments or network
  access unless explicitly granted by the host integration (none are granted
  by default).
* **`proxy_wasm`**: core WebAssembly modules using the Proxy-Wasm ABI v0.2.x
  (`proxy_on_request_headers`, `proxy_on_request_body`,
  `proxy_on_response_headers`, `proxy_on_response_body`, `proxy_on_log`, …).
  The helper translates common header/body/local-response/metrics hostcalls
  onto Arremon callbacks; Envoy-only async/callout hostcalls are fail-closed
  stubs.

`auto` detects component binaries by their Component Model magic/version,
`.cwasm` by extension, Proxy-Wasm modules by their hostcalls/exports, and
otherwise uses the dependency-free interpreter. `make module-wasm` keeps
working offline without Cargo; install the optional helper and test fixtures
with:

```sh
rustup target add wasm32-wasip2 wasm32-unknown-unknown
make module-wasmtime      # builds build/modules/libarremon_wasmtime.so + build/wasm/*.wasm
```

`ARREMON_WASMTIME_LIB` may point at an alternate helper location. If the helper
is absent, interpreter-only configurations still load; component/Proxy-Wasm
configs fail config compile with an explicit install hint.

Config directives may be global or in a site `module wasm` block; site blocks
override `wasm_path`/numeric limits and add to the `allow` set. Capabilities
are deny-by-default:

| Capability | Allows guest hostcalls |
|---|---|
| `request_headers` | request metadata, header get/set/add/remove/enumeration, `req_set_path` |
| `request_body` | buffered body read (`req_body`, bounded 1 MiB) and streaming request-body chunk hooks |
| `respond` | synthetic response + response headers (`req_respond`, `req_response_header`) |
| `response_headers` | status/header get/set/add/remove |
| `response_body` | buffered response body get/set (1 MiB) and streaming response-body chunk hooks |
| `kv` | shared KV get/set/delete/incr |
| `log` | host log messages |
| `time` | monotonic milliseconds and Proxy-Wasm timestamps |
| `metrics` | shared `arremon_module_*` counter/gauge/histogram updates |
| `async` | async component `wait-ms` host import (worker-pool await) |

**Component hooks** (`sdk/wit/arremon-filter.wit`): all exports are WASI 0.3
async functions returning `result<flow, string>`:

* `on-request-headers` runs on the worker offload pool while the request is
  paused (`MF_FLOW_PAUSE`); host imports available include headers/body/path,
  KV, log, metrics, time, `req-respond`, response headers, and async
  `wait-ms`. Mutations are replayed on the event loop before `req_resume()`,
  so a slow guest wait never blocks the server. Bounded by `timeout_ms` and
  `module_timeout`.
* `on-request-body-chunk(data, end-of-stream)` maps to the host
  `REQUEST_BODY` phase for HTTP/2 and HTTP/3 uploads; return a same-length
  replacement chunk, `deny`, or `error` (403/stream abort).
* `on-response-headers` runs on buffered responses; use `resp-body` /
  `resp-body-set` imports for buffered response replacement.
* `on-response-body-chunk(data, end-of-stream)` maps to the host `STREAM`
  phase for streaming HTTP response bodies (SSE, streamed proxy/FastCGI):
  same-length in-place transforms.
* `on-response-end(status, bytes, latency-us)` runs at request completion
  (log/audit/metrics).

**AOT cache**: when `cache_dir` is set and a `.wasm` component is loaded, the
helper compiles it once into `<sha256>.cwasm` (atomic write/rename) and reuses
it on subsequent loads/reloads. A `.cwasm` path is deserialized directly after
wasmtime engine/version validation; corrupt or incompatible artifacts fail
config compile. Replacing the source `.wasm` produces a new hash entry; hot
reload follows the normal two-phase all-worker transaction and failed reloads
keep the previous generation active. Only use trusted `.cwasm` files because
serialized native code is not re-validated as wasm.

**Limits and containment**: each component instance is limited by
`memory_pages`, `StoreLimits` table/memory caps, per-call fuel, `timeout_ms`
and the per-site `max_instances` pool. Traps, out-of-bounds accesses, fuel
exhaustion, timeouts and guest-returned errors become HTTP 500 (or stream
abort/403 as appropriate) with a warning log; a poisoned pool slot is dropped
and the worker stays alive. Guest hostcalls denied by `allow` return
`false`/`None`/`-1` rather than trapping. Proxy-Wasm execution is
bounds-checked, fuel-limited and synchronous; unsupported async stop states
fail closed.

**Example template**: `sdk/examples/rust-filter/` is a complete Rust guest
implementing all hooks, async `wait-ms`, streaming body transforms, KV/log/
metrics and response replacement. `sdk/examples/js-filter/` documents the
optional jco/ComponentizeJS workflow. Module integration tests build and run
the component and Proxy-Wasm fixtures when `make module-wasmtime` has been
run and skip them with an explicit message otherwise.

See [`WASM.md`](WASM.md) for the complete host ABI, backend details,
limits and SDK information.

## Security and trust model

* Native modules run in-process with worker privileges. Treat them as trusted
  code: use signed manifests (`require_signed_modules 1` + key-only
  `module_trust_dir`) and restrict `module_dir` to root-owned paths.
  `allow_unsigned_modules 1` is for development/testing only.
* Modules never run in the master process; a module crash kills only the
  worker serving it (master restarts the worker).
* Module secrets (PINs, bind passwords, API keys) are read from the module
  configuration block or explicit secret files; keep configuration and secret
  file permissions tight. Do not put secrets in logs;
  module log calls are explicit messages only.
* Worker privilege drop (`user`/`group`/`chroot`) applies to module workers.
  Files a module needs (HSM library, cert/key paths, ACME webroot) must remain
  accessible after the drop/chroot.
* Untrusted third-party logic belongs in the optional `wasm` filter host
  (bounded interpreter with capability allowlists) or a sidecar (`extproc`),
  not in an unsigned native module. The `wasm` host module itself is still a
  native module and must be installed from a trusted, preferably signed
  manifest like the other first-party modules.

## Verification

```sh
make modules
arremon -t path/to/with-modules.conf
python3 test/module_probe.py ./arremon
```

The module test suite covers the public ABI, loader and signed-manifest
verification, two-phase multi-worker reload and rollback, filter phases,
async request handling and timeouts, WAF and third-party WAF bridges, auth
modules, PKCS#11/SoftHSM, external-key TLS and handshake offload, kTLS
fallback, HTTP/2 module client, observability APIs, codecs, regex, WASM
backends and ACME issuance. Optional tools and libraries are skipped with an
explicit message when unavailable. See [`TESTING.md`](TESTING.md) for the full
test matrix and prerequisites.

## ABI for module developers

Public headers: `include/arremon/abi.h`, `module.h`, and umbrella headers.
Entry symbol:

```c
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t host_abi_major,
                                                   uint32_t host_abi_minor);
```

`init(host, &ctx, err)` registers interfaces via `host->register_filter`,
`register_codec`, `register_crypto`, `register_wt` and the provider
registration APIs; `configure` receives each raw `module <name> { ... }` block;
filter `compile` receives the global and site blocks and returns an opaque
per-site configuration. Hooks run on the event-loop thread unless an
interface explicitly permits async/offload execution; memory is allocated
through host functions; `free_site_cfg` and `shutdown` must release
everything. See [`ABI.md`](ABI.md), [`ARCHITECTURE.md`](ARCHITECTURE.md) and
the example modules under `modules/`.

### Host observability and SHM APIs

Modules can allocate and share state across workers through the SHM arena
(global `module_shm_size`, default `8m`; `shm_alloc`/`shm_free`/`shm_offset`/
`shm_ptr`/`shm_lock`/`shm_unlock`), register shared counters, gauges and
histograms (`metric_*`, rendered on `metrics_path` as
`arremon_module_<name>`), extract/generate W3C trace context and child spans
(`trace_*`, including `trace_inject_upstream` for proxy/FastCGI upstreams),
and append audit JSONL records with `audit_event` to the global `audit_log`
file. All are accessed through the public `include/arremon/` API; see
[`ABI.md`](ABI.md) for signatures and semantics.

## Scope and limitations

- Envoy `ext_authz` gRPC and streaming `ext_proc` protocols are not
  implemented by `extproc`; it uses the documented HTTP forward-auth model.
- The WASM interpreter supports the WebAssembly 1.0 MVP subset described in
  [`WASM.md`](WASM.md). Component, Proxy-Wasm and optional JavaScript tooling
  follow the limits documented there; Envoy-only Proxy-Wasm async/control-plane
  calls fail closed.
- ACME module issuance uses HTTP-01. DNS-01 and TLS-ALPN-01 are not part of
  the module.
- External-key QUIC handshakes execute synchronously; kTLS is not used for
  memory-BIO offloaded handshakes.
- Kubernetes/Gateway API control-plane integration is outside Arremon itself.
