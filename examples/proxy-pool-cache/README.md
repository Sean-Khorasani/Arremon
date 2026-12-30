# Arremon proxy pool + disk response cache

This example demonstrates the provider-hook modules working together behind
the core reverse proxy:

```
client ──► Arremon :8093 ──► /api pool (least_conn)
                              ├── backend A :9111  (Python stdlib)
                              └── backend B :9112  (Python stdlib)
           cache_disk ────────► /tmp/arremon-proxy-pool-cache/disk-cache/*.mfc
           cache_policy ─────── honor Cache-Control / Set-Cookie / Vary
```

## Modules used

| Module | Global directive | What it provides |
|---|---|---|
| `lb_policy` | `lb_policy least_conn` | Selects the healthy upstream with the fewest in-flight requests across repeated `proxy /api` targets |
| `cache_disk` | `cache_store disk` | Memory-indexed, disk-persisted proxy cache store with async atomic writes and restart loading |
| `cache_policy` | `cache_policy respect_headers` | Refuses `Cache-Control: no-store/private/no-cache`, `Set-Cookie`, `Vary: *`; caps TTL by `max-age` |

No module code is compiled into the core; `start.sh` builds the three shared
libraries if needed and exports `MF_MODULE_DIR="$ROOT/build/modules"`.

## Run

```sh
sh examples/proxy-pool-cache/start.sh

# 1) Cached GET: first request may go to A or B with count=1; the second
#    identical request is served from cache_disk with the same body/count:
curl -s http://127.0.0.1:8093/api/hello
curl -s http://127.0.0.1:8093/api/hello
ls /tmp/arremon-proxy-pool-cache/disk-cache

# 2) Least-connections pool: two concurrent slow requests go to different
#    backends (A and B) because least_conn sees the first as active:
for i in 1 2; do
  curl -s "http://127.0.0.1:8093/api/slow?slow=1&n=$i" &
done; wait

# 3) Bypass the cache lookup with Cache-Control: no-cache (body shows a new count):
curl -s -H 'Cache-Control: no-cache' 'http://127.0.0.1:8093/api/hello?fresh=1'

# 4) Admin operations and metrics:
./arremon --admin /tmp/arremon-proxy-pool-cache-admin.sock module list
./arremon --admin /tmp/arremon-proxy-pool-cache-admin.sock cache flush
curl -s http://127.0.0.1:8093/metrics | head

sh examples/proxy-pool-cache/stop.sh
```

The disk cache directory survives Arremon restarts; remove
`/tmp/arremon-proxy-pool-cache` or run `cache flush` to clear it. Logs are in
`/tmp/arremon/proxy-pool-cache*.log`.

## Files

| File | Purpose |
|---|---|
| `arremon.conf` | Core pool + disk cache + policy configuration |
| `backend.py` | Two-instance stdlib JSON backend (`A :9111`, `B :9112`) |
| `public/index.html` | Demo landing page on `/` |
| `start.sh` / `stop.sh` | Build/start/stop Arremon and both backends |
| `README.md` | This walkthrough |
