# Arremon with a few modules

This example adds three first-party modules to a static site — **without
rebuilding the core binary** or running any backend:

```
client ──► Arremon :8097 ──► static public/
             ├── auth_basic        : 401 unless logged in; /public is open
             ├── waf               : blocks /blocked (403)
             └── ratelimit_shared  : 10 protected requests / 60 s / IP (429)
```

Modules are native shared libraries under `build/modules/` loaded by each
worker. The start script builds them if missing and exports
`MF_MODULE_DIR="$ROOT/build/modules"`; if you launch `arremon` yourself from the
repository root, add `module_dir build/modules` at the top of the config (or
export `MF_MODULE_DIR`).

## Run

```sh
# From repository root:
sh examples/with-modules/start.sh

# 1) Public path is exempt from auth and rate limit:
curl -s http://127.0.0.1:8097/public/

# 2) Protected path demands HTTP Basic auth (alice / secret):
curl -i http://127.0.0.1:8097/                       # 401 + WWW-Authenticate
curl -i -u alice:secret http://127.0.0.1:8097/       # 200

# 3) WAF blocks the path before static lookup:
curl -i -u alice:secret http://127.0.0.1:8097/blocked # 403

# 4) Shared fixed-window limiter (10 protected requests per 60 s per IP):
for i in $(seq 1 12); do
  curl -s -o /dev/null -w '%{http_code} ' -u alice:secret http://127.0.0.1:8097/
done; echo                                              # ends with 429s

# 5) Inspect loaded modules and live counters:
./arremon --admin /tmp/arremon-with-modules-admin.sock module list
./arremon --admin /tmp/arremon-with-modules-admin.sock status 0
curl -s -u alice:secret http://127.0.0.1:8097/metrics | grep ratelimit

sh examples/with-modules/stop.sh
```

The limiter and WAF also work with `workers 2`: `ratelimit_shared` stores its
fixed-window counters in the shared-memory KV store, so the quota is global
across workers rather than per worker. Logs go to
`/tmp/arremon/with-modules.log`.

## Module configuration notes

| Module | Directives used | Behavior |
|---|---|---|
| `auth_basic` | `realm`, `allow_path`, `header`, `user` | `401` with `WWW-Authenticate`; on success sets `X-Auth-User: alice` on the request passed to upstreams |
| `waf` | `mode block`, `preset on`, `block_regex "^/blocked"` | Request-phase inspection; blocks matching paths with `403` |
| `ratelimit_shared` | `limit 10`, `window 60`, `scope ip`, `action block`, `allow_path` | `429` with `Retry-After`, `X-RateLimit-Limit`, `X-RateLimit-Remaining: 0` |

Try `action detect` for logging without blocking, `scope global`/`api_key`, or
add another module block such as `geoip`, `cache_policy`, `log_http` or
`modsecurity` (see [`docs/MODULES.md`](../../docs/MODULES.md)). Every module
can be removed independently; removing all blocks returns to the
[`core-only`](../core-only/README.md) setup.

## Files

| File | Purpose |
|---|---|
| `arremon.conf` | Core + `auth_basic` + `waf` + `ratelimit_shared` config |
| `public/index.html` | Protected landing page |
| `public/public/index.html` | Public allow_path page |
| `public/blocked/index.html` | Path matched by the WAF regex |
| `start.sh` / `stop.sh` | Build/load helpers + lifecycle |
| `README.md` | This walkthrough |
