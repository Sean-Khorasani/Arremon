# Janus CryptoBOM behind Arremon

Front the **Janus CryptoBOM** control plane — Go API server, React dashboard
and Rust agent — with Arremon for HTTPS/TLS, SPA hosting, HSM/PKCS#11 keys,
high availability, HTTP/WebSocket proxying and an mTLS-terminated HTTP/2
streaming gRPC edge for agents. Janus stays fully runnable standalone; this
example adds only Arremon configs/scripts/docs and never forks or copies Janus
application source.

```
browser ──HTTPS──► Arremon :28443 (TLS, HTTP/1.1+WS)
  (SPA + /api/ws)    ├── static SPA root
                     └── proxy /api (round-robin pool)
                                │
agent (Linux/Windows) TLS+mTLS │
  gRPC+HTTP heartbeat ─► Arremon :28444 (HTTP/2, client cert required)
                        └── proxy / h2c streaming pool
                                │
                    ┌────────────┐  ┌────────────┐
                    │ Janus :28081 │  │ Janus :28082 │  replicas:
                    │ gRPC :29443  │  │ gRPC :29444  │  same signing/JWT keys
                    └────────────┘  └────────────┘   (gRPC loopback-only)
                           └──────────┘
                          PostgreSQL :25432 (shared state,
                          schema, sessions, WebSocket tickets)
```

The agent's gRPC stream goes through Arremon's mTLS HTTP/2 listener on
`:28444` (default), which pools the two Janus gRPC backends over loopback
`h2c://` with incremental request/response streaming and trailers. Janus gRPC
is bound to `127.0.0.1` only.

The Arremon front door serves the Janus `ui/dist` SPA (history fallback,
ETag/304, gzip, cache headers) and proxies `/api/*` over a two-replica
round-robin pool with active health checks. Arremon proxies HTTP/1.1
`Upgrade` handshakes end-to-end, so the dashboard's `/api/ws` WebSocket (short
lived ticket flow) works through the same pool and displays **Live** instead
of falling back to polling. The Janus servers also have `JANUS_UI_DIR` set and
serve the same SPA themselves, demonstrating standalone operation.

## Prerequisites

- Linux with Arremon sources (this repository); `gcc`/`make` for the default
  mbedTLS build.
- A checkout of [Janus CryptoBOM](https://github.com/Sean-Khorasani/Janus_CryptoBOM)
  next to Arremon (`../Janus_CryptoBOM`) or `JANUS_REPO=/path/to/Janus_CryptoBOM`.
  - Go toolchain for `server/` (`go build`), Node.js/npm for `ui/` if a built
    `ui/dist/index.html` is not present.
  - Docker (default, starts a disposable PostgreSQL 16 container) **or** an
    existing PostgreSQL via `JANUS_DATABASE_URL=postgres://...`.
- `openssl`, `curl`, Python 3 for the scripts/probe.
- Optional HSM/PKCS#11 mode: SoftHSM2 (`softhsm2-util`,
  `libsofthsm2.so`), `pkcs11-tool`, and an OpenSSL 3.5+/4.x development prefix
  (`ARREMON_OPENSSL_PREFIX`, default `~/.local/openssl-4.1.1`) to build the
  OpenSSL-backend Arremon binary. System SoftHSM works; the sibling
  `examples/pkcs11-hsm` bundled runtime is also detected if present.
- Optional Linux agent run: Rust/Cargo or an existing `janus-agent` binary.

## Quick start

Run from the Arremon repository root:

```sh
sh examples/janus/scripts/setup.sh --pem
sh examples/janus/scripts/start.sh
```

`setup.sh` copies/builds Janus UI and server into `examples/janus/runtime/`,
generates fresh local secrets (signing key, JWT key, agent key master, admin
password, DB password) under `runtime/secrets/` (gitignored, chmod 600), generates a local
self-signed TLS certificate for `localhost`/`127.0.0.1`, an agent-edge mTLS
PKI (demo CA, server cert and client cert under `runtime/tls/agent-*`),
starts PostgreSQL, and renders Arremon + agent configs. Nothing is hardcoded
as a default login.

Start output lists the dashboard URL and admin password path:

```sh
cat examples/janus/runtime/secrets/admin.password   # local demo login for user "admin"
```

Open `https://localhost:28443/` (accept the local self-signed certificate) or
use `curl`:

```sh
curl --cacert examples/janus/runtime/tls/server.crt \
     https://localhost:28443/api/health
```

The example creates a small sample source file under `runtime/scan/`; when the
agent runs, the dashboard shows a real registered asset and cryptographic
finding.

### Verify everything

```sh
python3 examples/janus/scripts/probe.py            # 24 checks (TLS, SPA, API, WS, standalone, client-IP audit)
python3 examples/janus/scripts/probe.py --failover # also kills replica 1, checks failover, restarts stack
python3 examples/janus/scripts/bench.py            # rough local keep-alive benchmark
```

`probe.py` uses real TLS connections and a real RFC 6455 handshake through
Arremon. It verifies SPA fallback, ETag/304, gzip, auth rejection, login,
authenticated API, forged `X-Forwarded-For` handling in login audit,
`/api/ws` ticket + websocket upgrade, single-use ticket replay rejection,
direct standalone UI/API on both Janus replicas, and cross-replica ticket
redemption (ticket issued by replica 2, redeemed on replica 1). With
`--failover`, it terminates replica 1, confirms the API keeps answering
through replica 2, and restarts the stack.

The Arremon `ci.yml` workflow runs this example end to end in CI
(`janus-example` job): it checks out Janus CryptoBOM, builds both projects,
starts the two-replica stack with a disposable PostgreSQL container, runs
`probe.py --failover`, and removes the stack afterwards.

### Stop

```sh
sh examples/janus/scripts/stop-all.sh              # stops services + PostgreSQL container (keeps data)
sh examples/janus/scripts/stop-all.sh --remove-db  # also deletes the demo DB container/data
```

## Modes

### Default PEM TLS

`setup.sh --pem` generates `runtime/tls/server.key` / `server.crt`. Arremon
uses the core binary (`./arremon`, mbedTLS) with `tls_cert`/`tls_key`.

### HSM / PKCS#11 TLS (`setup.sh --hsm`)

```sh
sh examples/janus/scripts/setup.sh --hsm
sh examples/janus/scripts/start.sh
```

This builds an OpenSSL-backend Arremon into `runtime/bin/arremon-openssl`
(without replacing the default `./arremon`) and enables Arremon's `pkcs11`
module. `scripts/hsm-setup.sh` initializes a SoftHSM token
(`arremon-janus-tls`), generates an EC P-256 key pair in the token through
Arremon's admin crypto provider, creates a CSR signed through the token, and
signs the server certificate with a local demo CA. Arremon's `tls_key` is the
`pkcs11:token=arremon-janus-tls;id=01` URI; the private key never leaves the
token. `probe.py` works unchanged (using `runtime/tls/hsm-ca.crt` as trust
anchor). You can verify the issuer/key protection:

```sh
openssl s_client -connect 127.0.0.1:28443 -servername localhost \
  -CAfile examples/janus/runtime/tls/hsm-ca.crt </dev/null | grep -E 'Protocol|issuer=|subject='
```

### Optional Janus HSM command signing (`--janus-hsm`)

Janus itself supports PKCS#11-backed server keys (`JANUS_HSM_MODE=pkcs11`).

```sh
sh examples/janus/scripts/setup.sh --pem --janus-hsm
sh examples/janus/scripts/start.sh
```

`janus-hsm-setup.sh` initializes a separate SoftHSM token and writes
`runtime/janus-hsm.env`; `start.sh` sources it for both Janus replicas. Startup
logs report `HSM backend ready mode=pkcs11` and `migration-command signing is
HSM-resident (HMAC)`. The generated Janus binary must be cgo-enabled for
PKCS#11 (Go's default on Linux). This is independent of Arremon's TLS mode, so
`--hsm --janus-hsm` uses SoftHSM for both layers.

## High availability and failover

Both Janus replicas share:

- PostgreSQL (`runtime/database.url`) including the schema, sessions/state and
  single-use WebSocket tickets;
- the command-signing key and JWT secret files (`runtime/secrets/`).

Arremon runs a round-robin pool over both replicas with active TCP health
checks (`health_check_interval 2`, `health_check_failures 1`,
`health_check_cooldown 5`). Test failover:

```sh
python3 examples/janus/scripts/probe.py --failover
# or manually:
kill "$(cat examples/janus/runtime/run/janus-1.pid)"
sleep 5
for i in $(seq 1 10); do
  curl -sk --noproxy '*' -o /dev/null -w '%{http_code} ' https://127.0.0.1:28443/api/health
done; echo
sh examples/janus/scripts/start.sh   # restore both replicas
```

Notes:

- Requests routed to the dead replica between its failure and the next active
  health probe can get `502`; the probe marks it down within a couple of
  seconds (or tune `health_check_interval` for your SLO). Established
  WebSocket tunnels remain pinned to their replica.
- WebSocket tickets are stored in PostgreSQL with atomic single-use deletion,
  so the ticket POST and WebSocket upgrade can land on different replicas.
  Janus also publishes events over PostgreSQL `LISTEN/NOTIFY`, so events
  ingested by one replica fan out to dashboard clients connected to the other.
- Janus `EnsureSchema` runs migrations under a PostgreSQL advisory lock, so
  simultaneous replica startup against an empty database is safe.
- Arremon overwrites inbound `X-Forwarded-For`/`X-Real-IP` with the effective
  client IP and the example sets `JANUS_TRUSTED_PROXIES=127.0.0.0/8,::1/128`
  plus `JANUS_API_RATE_LIMIT_PER_MIN=600`, so Janus rate limits, login audit
  and request logs use the real client IP (forged headers from the edge are
  ignored; `probe.py` checks this). If another load balancer sits in front of
  Arremon, configure Arremon `trusted_proxies`/`real_ip_header` and set Janus
  `JANUS_TRUSTED_PROXIES` to include the proxy addresses that connect to Janus.

## Janus standalone (without Arremon)

The Janus server works without Arremon. With `JANUS_UI_DIR` set it serves the
built SPA itself with history fallback, and with `JANUS_UI_DIR` unset it serves
API/gRPC only (host `ui/dist` with any SPA-capable static server). For example,
after `setup.sh`, run one replica directly against the PostgreSQL container:

```sh
cd "$JANUS_REPO"
JANUS_DATABASE_URL="$(cat /path/to/Arremon/examples/janus/runtime/database.url)" \
JANUS_COMMAND_SIGNING_KEY_FILE=/path/to/Arremon/examples/janus/runtime/secrets/command-signing.key \
JANUS_JWT_SECRET_FILE=/path/to/Arremon/examples/janus/runtime/secrets/jwt.key \
JANUS_ADMIN_PASSWORD="$(cat /path/to/Arremon/examples/janus/runtime/secrets/admin.password)" \
JANUS_UI_DIR=/path/to/Arremon/examples/janus/runtime/ui \
JANUS_HTTP_ADDR=127.0.0.1:8080 JANUS_GRPC_ADDR=127.0.0.1:9443 \
./server/janus-server
```

Open `http://127.0.0.1:8080/` for the dashboard (same UI, served by Janus
itself). The Janus `docker-compose.yml` in the Janus repo also builds an image
with `JANUS_UI_DIR=/ui/dist` and serves the UI directly.

## Janus agent

The agent's gRPC endpoint (`controller_endpoint`) points at Arremon's
mTLS HTTP/2 listener (`https://<host>:28444` by default) with
`tls_ca_cert`, `tls_client_cert` and `tls_client_key` from
`runtime/tls/agent-*`; Arremon requires the client certificate and proxies the
HTTP/2 stream over loopback `h2c://` to both Janus gRPC replicas. Janus gRPC
is not exposed on `JANUS_BIND`; the HTTP API/control endpoint
(`http_controller_endpoint`) still targets port `28081` directly in this demo.
For production, keep Janus gRPC on a private network and rotate the agent-edge
CA/client certificates (see `docs/CONFIG.md` and Janus `docs/GUIDE.md`).

### Linux (local)

```sh
(cd "$JANUS_REPO/agent" && cargo build --release)
mkdir -p examples/janus/runtime/bin
cp "$JANUS_REPO/agent/target/release/janus-agent" examples/janus/runtime/bin/janus-agent
examples/janus/runtime/bin/janus-agent \
  --config examples/janus/runtime/janus-agent.toml
# one-shot scan + upload:
examples/janus/runtime/bin/janus-agent \
  --config examples/janus/runtime/janus-agent.toml --once
```

`runtime/janus-agent.toml` is generated by `render-conf.py` and references the
runtime signing key file (`runtime/secrets/command-signing.key`, mode 600)
instead of embedding the secret, plus the agent-edge CA/client certificate and
key (`runtime/tls/agent-ca.crt`, `agent-client.crt`, `agent-client.key`), with
passive execution mode and the `runtime/scan` root. Run `probe.py` or open the
dashboard; **Overview** shows the registered asset and finding after the
upload, and telemetry/registration traverse Arremon's mTLS gRPC edge.

### Windows agent

1. Get a Windows agent binary: either build from the Janus repo in PowerShell
   (`cd agent; cargo build --release` → `agent\target\release\janus-agent.exe`)
   or use the Windows portable agent bundle/release produced by Janus.
2. Make the controller reachable from Windows. On the Arremon host, set
   `JANUS_BIND=0.0.0.0` and `JANUS_PUBLIC_HOST=<host-ip-or-wsl-ip>` before
   `setup.sh`/`start.sh` (the default binds loopback for safety), and allow
   TCP ports `28444` (agent gRPC mTLS), `28081` (agent HTTP) and `28443`
   (dashboard) through the firewall. Janus's own gRPC ports stay on loopback.
   For WSL2, either use the WSL IP (`hostname -I`) or ensure Windows
   localhost forwarding reaches the WSL ports.
3. `render-conf.py` also writes a ready-to-copy Windows config at
   `examples/janus/runtime/janus-agent.windows.toml` (contains the shared
   signing key; chmod 600, never commit it). Copy it to
   `C:\ProgramData\JanusAgent\janus-agent.toml`, copy
   `runtime/tls/agent-ca.crt`, `agent-client.crt` and `agent-client.key` to
   `C:\ProgramData\JanusAgent\tls\` (restrict the key to the agent account),
   and adjust `scan_roots` if desired - or create the file manually with the
   shared key from `examples/janus/runtime/secrets/command-signing.key` (64
   hex chars):

```toml
controller_endpoint = "https://<HOST>:28444"
http_controller_endpoint = "http://<HOST>:28081"
tls_ca_cert = "C:\\ProgramData\\JanusAgent\\tls\\agent-ca.crt"
tls_client_cert = "C:\\ProgramData\\JanusAgent\\tls\\agent-client.crt"
tls_client_key = "C:\\ProgramData\\JanusAgent\\tls\\agent-client.key"
execution_mode = "passive"
cache_path = "C:\\ProgramData\\JanusAgent\\agent.sqlite3"
host_uuid_path = "C:\\ProgramData\\JanusAgent\\host-id"
report_path = "C:\\ProgramData\\JanusAgent\\report.html"
sarif_path = "C:\\ProgramData\\JanusAgent\\report.sarif"
scan_interval_seconds = 900
max_file_bytes = 2097152
max_binary_bytes = 16777216
command_signing_key = "<PASTE-SHARED-COMMAND-SIGNING-KEY>"
scan_roots = ["C:\\Users\\Public\\Documents"]
exclude_dirs = [".git", "node_modules", "target", "dist", ".venv", "__pycache__"]
network_targets = []
enable_runtime_discovery = false
enable_process_memory_scraping = false
enable_plugin_discovery = false
enable_active_tls_probing = false
plugin_dirs = []

[active]
allowed_services = ["windows-trust-store", "windows-schannel-policy"]
allowed_config_roots = ["C:\\Users\\Public\\Documents"]
backup_dir = "C:\\ProgramData\\JanusAgent\\backups"
```

4. Run it from an elevated PowerShell (or install the Janus Windows service
   with `scripts\install-agent-windows-service.ps1` from the Janus repo):

```powershell
New-Item -ItemType Directory -Force C:\ProgramData\JanusAgent | Out-Null
cd C:\path\to\Janus_CryptoBOM\agent
cargo build --release
.\target\release\janus-agent.exe --config C:\ProgramData\JanusAgent\janus-agent.toml --once
# then run continuously (or install as a service):
.\target\release\janus-agent.exe --config C:\ProgramData\JanusAgent\janus-agent.toml
```

5. Verify on the dashboard (`https://<HOST>:28443/`, **Overview / Fleet
   Command**) that a Windows asset appears with a recent heartbeat and scan
   results; Janus logs show `/api/agent/heartbeat` and telemetry ingest.

The generated Linux `runtime/janus-agent.toml` contains the same fields with
local paths and is a useful reference (copy its signing key and agent-edge
TLS files into the Windows config rather than the reverse). Re-run `setup.sh`
after changing `JANUS_PUBLIC_HOST` so the agent-edge server certificate SAN
matches the reachable host/IP.

## Performance notes

Arremon offloads static SPA files (`sendfile`, in-memory cache, ETag/304,
gzip/precompressed sidecars), TLS termination and upstream keep-alive pooling
from Janus. In this example `cache_max_age 3600` lets browsers reuse hashed
UI assets; `gzip 1` compresses JS/JSON/HTML; `workers 2` spreads load across
two workers. Run `python3 scripts/bench.py` for real measurements on your
machine (it compares Arremon HTTPS with direct Janus HTTP on loopback). It is
a rough Python-threaded check, not a substitute for `wrk`/`h2load` capacity
testing.

For production tuning see [`docs/CONFIG.md`](../../docs/CONFIG.md):

- size `workers`, `max_connections`, `cache_size`/`cache_entries` for your host;
- keep `proxy_cache` off for authenticated API responses;
- terminate TLS in Arremon with PEM/ACME or PKCS#11 external keys;
- add `waf`, rate-limit, auth modules as needed (see `docs/MODULES.md`);
- use the admin socket and graceful reload for certificate/config changes;
- monitor Arremon `/__arremon_metrics` and Janus `/metrics` (optionally front
  metrics on an internal listener).

## General guidance: using Arremon in front of Python/Go/Node apps

This pattern is not Janus-specific. Any application that serves HTTP itself
(Go `net/http`, FastAPI/Uvicorn, Flask, Express, Rails, Spring, ...) can stay
independently runnable while Arremon provides the public front door. The
cookbook guide
[`docs/tutorials/fronting-web-apps.md`](../../docs/tutorials/fronting-web-apps.md)
covers the recipes in detail; the short version:

- **SPA + API + WebSocket**: serve `ui/dist` with `root` + `try_files
  /index.html`; `proxy /api host:port` (repeat for a pool). Arremon forwards
  HTTP/1.1 `Upgrade` handshakes end-to-end, so standard WebSocket servers work;
  use the `ws` route only for raw `MFWS/1` backends (`examples/ws-chat`).
- **Whole app passthrough**: `proxy / 127.0.0.1:8080` and keep the app bound
  to loopback; it remains standalone on its own port.
- **TLS/HSM**: PEM `tls_cert`/`tls_key`, ACME HTTP-01, or `module pkcs11` with
  `tls_key pkcs11:...` on an OpenSSL build; mTLS/CRL/OCSP are available.
- **HA**: repeat `proxy` lines for a round-robin pool with active health
  checks; shared DB/session keys and shared single-use WS tickets are required
  for cross-replica correctness. Beware per-IP limits behind a proxy.
- **Streaming**: SSE and large/chunked responses stream automatically through
  `proxy`; gzip and buffering rules apply only to buffered responses.
- **Operations**: use `health_path`/`metrics_path`, `admin_listen` (put Unix
  sockets under `/tmp` if your workspace filesystem rejects `AF_UNIX`, as WSL
  `/mnt/*` does), log files and `arremon reload`; see `docs/CONFIG.md`,
  `docs/MODULES.md`, `docs/OPERATIONS.md`.

## Files and scripts

| Path | Purpose |
|---|---|
| `config.env` | Defaults for ports, bind address, DB container, TLS mode, rate limit |
| `configs/arremon.conf.in` | Arremon PEM-template: browser TLS/SPA/`/api` pool + mTLS HTTP/2 agent gRPC edge |
| `configs/arremon-hsm.conf.in` | Same with `pkcs11` module and `pkcs11:` TLS key URI for the browser listener |
| `configs/janus-agent.toml.in` | Linux agent config template (references the runtime key file, mode 600) |
| `scripts/setup.sh` | Build/copy Janus UI/server, generate secrets/certs, DB, render configs |
| `scripts/hsm-setup.sh` | Optional SoftHSM token + key + CSR/cert + OpenSSL Arremon build |
| `scripts/janus-hsm-setup.sh` | Optional Janus PKCS#11 command-signing token + env file |
| `scripts/start.sh` | Start two Janus replicas + Arremon, wait for health |
| `scripts/stop-all.sh` | Stop services and (keep or remove) demo PostgreSQL container |
| `scripts/probe.py` | Real TLS/API/WebSocket/failover/standalone checks |
| `scripts/bench.py` | Lightweight local keep-alive benchmark |
| `scripts/render-conf.py` | Render runtime configs/state from templates + env |
| `scripts/env.sh` | Shared path/discovery defaults (including `JANUS_REPO`) |

## Troubleshooting

- **`Janus repo not found`** — clone Janus next to Arremon or set
  `JANUS_REPO=/path/to/Janus_CryptoBOM`.
- **Port already in use** — override ports in `config.env` or run
  `scripts/stop-all.sh`.
- **`npm` missing when UI dist absent** — build Janus UI (`cd ui && npm ci &&
  npm run build`) or point `JANUS_REPO` at a checkout/release with `ui/dist`.
- **PostgreSQL external** — set `JANUS_DATABASE_URL` before `setup.sh`; it is
  saved to `runtime/database.url` and no Docker container is started.
- **Admin socket not created** — on WSL `/mnt/*` filesystems `AF_UNIX` bind can
  return `EOPNOTSUPP`; the example already places admin sockets under
  `/tmp/arremon-janus`, override with `JANUS_EXAMPLE_SOCK_DIR`.
- **Arremon config validation** — run
  `./arremon -t examples/janus/runtime/conf/arremon.conf` (or the built
  `runtime/bin/arremon-openssl` for HSM mode); avoid adding global `gzip_types`
  with more than four MIME types (global directive parser accepts up to five
  whitespace-separated tokens; the defaults already cover HTML/CSS/JS/JSON/XML/SVG).
- **Windows agent can't connect** - confirm `JANUS_BIND=0.0.0.0`, firewall on
  `28444`/`28081`/`28443`, the agent-edge SAN matches the host/IP in
  `controller_endpoint`, and `C:\ProgramData\JanusAgent\tls\` contains the CA
  plus client certificate/key. The agent's `http_controller_endpoint` must
  include the HTTP port (`28081`), not gRPC, because the demo uses non-default
  ports.
- **Agent gRPC TLS errors** - `controller_endpoint` must be
  `https://<host>:28444` with `tls_ca_cert` = `runtime/tls/agent-ca.crt` and
  the matching `agent-client.crt`/`.key`; verify with
  `./arremon -t examples/janus/runtime/conf/arremon.conf` after `setup.sh`.
