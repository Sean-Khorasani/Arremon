# Examples

Twenty-three self-contained sample projects that exercise `Arremon` from a
core-only static server up to full multi-module deployments. Each folder has
its own README, config and run scripts; nothing depends on npm packages being
installed (prebuilt frontend assets are included where needed).

## Start here: standalone vs modules

| Goal | Example | Modules | Front door | Backend |
|---|---|---|---|---|
| **Arremon alone** (core binary, no modules) | [`core-only/`](core-only/README.md) | none | `:8099` | none |
| **Arremon + a few modules** (static site) | [`with-modules/`](with-modules/README.md) | `auth_basic`, `waf`, `ratelimit_shared` | `:8097` | none |
| **Arremon + provider modules** (proxy pool + disk cache) | [`proxy-pool-cache/`](proxy-pool-cache/README.md) | `lb_policy`, `cache_disk`, `cache_policy` | `:8093` | two Python backends `:9111`, `:9112` |

These three are the recommended first examples because they show the core
boundary explicitly:

- **Core-only** (`core-only/`): `make` builds the stripped `./arremon` binary
  (about 1.24 MB on x86_64 with vendored mbedTLS); no `module` blocks exist in
  the config and `make modules` is not required. Static caching, range/ETag
  requests, `/healthz`, `/metrics` and the admin socket all work out of the
  box.
- **Few modules** (`with-modules/`): the same core binary loads three native
  libraries from `build/modules/` via `MF_MODULE_DIR` (or `module_dir
  build/modules`): Basic auth protects the site, the WAF blocks `/blocked`,
  and the shared-memory fixed-window limiter returns `429` over quota across
  workers.
- **Provider modules** (`proxy-pool-cache/`): `lb_policy least_conn` spreads
  concurrent slow requests over two upstreams, `cache_disk` persists GET
  responses under `/tmp/arremon-proxy-pool-cache/disk-cache`, and
  `cache_policy respect_headers` applies Cache-Control/Set-Cookie/Vary rules.

```sh
# From the repository root:
make                       # core binary (stripped ~1.2 MB with mbedTLS)
sh examples/core-only/start.sh
sh examples/core-only/stop.sh

sh examples/with-modules/start.sh          # builds modules on demand
sh examples/with-modules/stop.sh

sh examples/proxy-pool-cache/start.sh     # starts two Python backends too
sh examples/proxy-pool-cache/stop.sh

# Automated smoke test for all three:
python3 test/examples_probe.py ./arremon
```

For a hardware-security-module deployment, see
[`pkcs11-hsm/`](pkcs11-hsm/README.md): a bundled SoftHSM 2.7.0 PQC runtime,
ECDSA and ML-DSA keys generated through Arremon's PKCS#11 module in seven
separate slots, manual CSR → demo CA → X.509 HSM objects plus local Pebble
ACME issuance/renewal, and a Arremon WAF reverse proxy with active (block + SOC
log) and passive (alert + SOC log) modes. It has its own
`scripts/setup.sh` and `scripts/probe.sh` because it needs an OpenSSL ≥ 3.5
CLI/toolchain, Go for Pebble and the bundled SoftHSM runtime;
`examples/run_all.sh` does not auto-start it.

For third-party WAF offload, see
[`third-party-waf/`](third-party-waf/README.md): a user-interactive,
deliberately vulnerable app behind Arremon TLS listeners whose private keys are
in SoftHSM, protected by **ModSecurity 3** (`libmodsecurity`) and **OWASP
Coraza** (`libcoraza`) modules loaded through Arremon's native module ABI, each
with active (block) and detect-only (alert/log) listeners running OWASP CRS
4.32.0. The folder includes an integration architecture document
([`docs/architecture.md`](third-party-waf/docs/architecture.md)), a built-in
live test matrix UI, JSONL SOC logs, Prometheus metrics and automated probe.
Third-party libraries are built or cached in the git-ignored local build
cache; the example provides `setup.sh`, `start.sh` and `stop-all.sh`. The
paired [`embedded-waf/`](embedded-waf/README.md) example runs the same 15-case
browser test matrix against Arremon's in-tree `waf` module active/passive with
no third-party engine or HSM dependency. For an LLM/MCP API gateway, see
[`llm-guard/`](llm-guard/README.md): a deterministic mock OpenAI-compatible
chat API and MCP Streamable HTTP endpoint behind Arremon's native
`llm_guard` module, comparing direct, enforce and observe listeners against
OWASP LLM01 prompt injection, OWASP LLM02 sensitive-data disclosure and MCP
policy, with an 18-case browser matrix, audit JSONL, Prometheus counters and
an end-to-end probe.

For fronting a real Go + React web application, see
[`janus/`](janus/README.md): the Janus CryptoBOM control plane (kept in its
own repository and still runnable standalone) behind Arremon TLS, with a
two-replica API/WebSocket pool over shared PostgreSQL, SPA hosting with
history fallback, optional SoftHSM/PKCS#11 TLS keys, optional Janus HSM
command signing, agent setup for Linux/Windows, failover checks and a real
WebSocket upgrade probe. It needs the Janus repo plus Go/Node/Docker (or
PostgreSQL) and is therefore not auto-started by `examples/run_all.sh`. The
general pattern for Python/Go/Node apps is documented in
[`docs/tutorials/fronting-web-apps.md`](../docs/tutorials/fronting-web-apps.md).

Each `start.sh` frees only the ports it owns (via `fuser -k <port>/tcp`),
starts its process detached with `setsid nohup`, waits until the port answers,
and is safe to re-run. Runtime logs go to `/tmp/arremon/`. `stop.sh` asks
Arremon to quit through its admin socket before falling back to `fuser`.

## Full example catalog

| Example | Type | Front door | Backend | Scripts |
|---|---|---|---|---|
| [`core-only/`](core-only/README.md) | Core-only static quickstart | C server `:8099` | none | `start.sh`, `stop.sh` |
| [`with-modules/`](with-modules/README.md) | Static + 3 modules | C server `:8097` | none | `start.sh`, `stop.sh` |
| [`proxy-pool-cache/`](proxy-pool-cache/README.md) | Proxy pool + disk cache | C server `:8093` | two Python `:9111`, `:9112` | `start.sh`, `stop.sh` |
| [`webui/`](webui/README.md) | Web app | C server `:8080` | Node.js LLM proxy `:3999` | `start-backend.sh`, `start-frontend.sh` |
| [`php-guestbook/`](php-guestbook/README.md) | Web app | C server `:8081` | PHP 8.3 via php-fpm/FastCGI `:9001` | `start-backend.sh`, `start-frontend.sh` |
| [`cgi-retro/`](cgi-retro/README.md) | Web app | C server `:8082` | C CGI/1.1 via fcgiwrap `:9003` | `start-backend.sh`, `start-frontend.sh` |
| [`ws-chat/`](ws-chat/README.md) | Web app | C server `:8083` | Node.js raw WebSocket frames `:4000` | `start-backend.sh`, `start-frontend.sh` |
| [`sse-dashboard/`](sse-dashboard/README.md) | Web app | C server `:8084` | Node.js SSE source `:4001` | `start-backend.sh`, `start-frontend.sh` |
| [`fastapi-inventory/`](fastapi-inventory/README.md) | Web app | C server `:8086` | Python 3.12 FastAPI + Uvicorn (SQLite) `:4002` | `start-backend.sh`, `start-frontend.sh` |
| [`sinatra-linkloom/`](sinatra-linkloom/README.md) | Web app | C server `:8087` | Ruby 3.2 Sinatra + WEBrick (SQLite) `:4003` | `start-backend.sh`, `start-frontend.sh` |
| [`static-gallery/`](static-gallery/README.md) | Static multi-page showcase | C server `:8085` | none | `start.sh` |
| [`tls_demo/`](tls_demo/README.md) | HTTPS + SNI demo | C server `:8443` (TLS) | none | `start.sh` |
| [`tls_pq_demo/`](tls_pq_demo/README.md) | HTTP→HTTPS + classical/PQC TLS | C server `:8094` → redirect, `:8444` (TLS) | none | `start.sh`, `probe.sh`, `gen-certs.sh` |
| [`http2_demo/`](http2_demo/README.md) | HTTP/2 multiplexing demo | C server `:8096` (h2c) / `:8446` (TLS ALPN h2) | none | `start.sh` |
| [`pkcs11-hsm/`](pkcs11-hsm/README.md) | PKCS#11/SoftHSM TLS + WAF lab (manual CA + ACME, ECDSA + ML-DSA) | C server `:8443`–`:8446` (TLS), WAF `:9443`–`:9445` | Python vulnerable app `:9100` | `scripts/setup.sh`, `scripts/probe.sh`, `webapp/start.sh`, `waf-proxy/start.sh`, `scripts/stop-all.sh` |
| [`third-party-waf/`](third-party-waf/README.md) | Third-party WAF offload lab: ModSecurity + OWASP Coraza (active/detect) + OWASP CRS 4.32, TLS on SoftHSM, interactive app + test console | C server `:10443` direct / `:10444` ModSec active / `:10445` Coraza active / `:10446` ModSec detect / `:10447` Coraza detect (TLS) | Python lab app + `/lab/run` backend `:9200` | `scripts/setup.sh`, `scripts/start.sh`, `scripts/probe.sh`, `scripts/stop-all.sh` |
| [`embedded-waf/`](embedded-waf/README.md) | Embedded Arremon WAF lab (active block + passive detect) with interactive vulnerable app + test matrix | C server `:8086` active / `:8087` passive / `:8088` direct (HTTP) | Python lab app + `/lab/run` backend `:9210` | `scripts/start.sh`, `scripts/stop-all.sh` |
| [`llm-guard/`](llm-guard/README.md) | LLM/MCP API guardrail gateway (OWASP LLM01 prompt injection, LLM02 sensitive-data redaction, MCP policy) with 18-case matrix + manual playground | C server `:8100` enforce / `:8101` observe / `:8102` direct (HTTP) | Python mock OpenAI + MCP backend `:9220` | `scripts/start.sh`, `scripts/probe.sh`, `scripts/stop-all.sh` |
| [`janus/`](janus/README.md) | Janus CryptoBOM behind Arremon: TLS + SPA + API/WebSocket pool, HA/failover, optional PKCS#11/SoftHSM, agent docs | C server `:18443` (TLS, PEM or PKCS#11) | two Janus replicas `:18081`/`:18082` + PostgreSQL `:55432` | `scripts/setup.sh`, `scripts/start.sh`, `scripts/probe.py`, `scripts/bench.py`, `scripts/stop-all.sh` |
| [`dict_delta_demo/`](dict_delta_demo/README.md) | RFC 9842 compression dictionary delta (`dcb`/`dcz`) | C server `:8098` (HTTP) | none (Python ctypes uses system libzstd/libbrotli offline) | `start.sh`, `probe.py`, `make_sidecars.py` |
| [`microservices_gateway/`](microservices_gateway/README.md) | API gateway + canary | C server `:8095` → redirect, `:8445` (TLS) | two Python JSON microservices `:9101`, `:9102` | `start.sh` |
| [`zero_downtime_reload/`](zero_downtime_reload/README.md) | Zero-downtime reload | C server `:8092` | none | `start.sh`, `reload.sh`, `reload-demo.sh` |
| [`all-in-one/`](all-in-one/README.md) | Multi-site demo | C server `:8080`-`:8087`, `:8090`, `:8091` | all app backends above | `start.sh` |

`examples/run_all.sh` starts the front doors from every example directory in
the background (best-effort; see each README for its exact ports and
dependencies).

## Using modules from an example

Modules are shared libraries built by `make modules` into `build/modules/`.
A config enables them with `module <name> { ... }` blocks; the loader searches
`module_dir` directories, `$MF_MODULE_DIR` (colon-separated), `build/modules`,
`modules` and `/usr/lib/arremon/modules`. The `with-modules` and
`proxy-pool-cache` start scripts export `MF_MODULE_DIR` automatically so they
work from any directory. When launching `arremon` yourself from the repository
root, `build/modules` is already on the default search path.

The complete module catalog (WAF, ModSecurity/Coraza bridges, LLM/MCP guardrail, OIDC login, LDAP,
PKCS#11 crypto, Vault secrets, Redis sessions, upstream protocols, rate limiter,
WebTransport proxy, codecs, WASM host, etc.) and every directive are
documented in [`../docs/MODULES.md`](../docs/MODULES.md).

## Logging in examples

- `tls_pq_demo` and `microservices_gateway` configure per-site logging
  (`log_format json` on one vhost, `common` on the rest); edit `log_level` /
  `log_format` globally or inside a `server { }` block and restart or `reload`.
  `common` lines have no `-` placeholder columns; absent headers log as `""`.
- `with-modules`, `proxy-pool-cache`, `microservices_gateway`, `tls_pq_demo`
  and `zero_downtime_reload` expose an admin socket; target it explicitly
  with `./arremon --admin <socket> log_level ...` / `log_format ...` (or set
  `MFWS_ADMIN=<socket>` first — without either, CLI verbs try the default
  `/tmp/mfws-admin-<uid>.sock`, which can be stale or another server's socket).
  Commands override per-site config across all workers until restart.
  `./arremon --admin <socket> status <site>` prints resolved per-site config.
- `zero_downtime_reload` switches `log_format common` → `json` via config
  reload (`arremon-reloaded.conf`).

Run `sh examples/tls_pq_demo/start.sh pq` only with Arremon built against
OpenSSL ≥ 3.5 (`make clean && make TLS_BACKEND=openssl
OPENSSL_PREFIX=/path/to/openssl`); the default `start.sh` mode uses classical
certificates and works on either TLS backend. `tls_pq_demo` and
`microservices_gateway` generate or ship self-signed certificates for local
demos; use `--cacert` or `-k` with curl.

Stop an example by its ports, for example:

```sh
sh examples/core-only/stop.sh                                  # :8099
sh examples/with-modules/stop.sh                               # :8097
sh examples/proxy-pool-cache/stop.sh                           # :8093, :9111, :9112
fuser -k 8083/tcp 4000/tcp                  # ws-chat frontend + backend
fuser -k 8095/tcp 8445/tcp 9101/tcp 9102/tcp # gateway + microservices
fuser -k 8094/tcp 8444/tcp                  # tls_pq_demo
fuser -k 8092/tcp                           # zero_downtime_reload
```
