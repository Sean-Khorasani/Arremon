# Arremon core-only quickstart

The smallest useful standalone Arremon setup: **one binary, one static
directory, no modules and no backend**. The default `make` build produces a
stripped core binary (about 1.24 MB on x86_64 with the vendored mbedTLS
backend; OpenSSL release builds are roughly 0.5 MB).

```
browser/curl ──► Arremon :8099 ──► public/index.html (cached)
                    ├── /healthz  (built-in health response)
                    ├── /metrics  (Prometheus text metrics)
                    └── workers: 2 + optional admin socket
```

## Run

```sh
# From the repository root:
make                   # builds ./arremon (core only; no module build required)
sh examples/core-only/start.sh
# open http://127.0.0.1:8099/ or:
curl -i http://127.0.0.1:8099/
curl -i http://127.0.0.1:8099/healthz
curl -s http://127.0.0.1:8099/metrics | head
sh examples/core-only/stop.sh
```

The script is idempotent, owns only port `8099`, logs to
`/tmp/arremon/core-only.log`, and uses `/tmp/arremon-core-only-admin.sock` for
graceful shutdown and `arremon --admin ... status 0`.

## Configuration walkthrough

`arremon.conf` is deliberately flat and minimal:

| Directive | What it does |
|---|---|
| `workers 2` | Two worker processes share the preloaded static cache copy-on-write |
| `admin_listen /tmp/arremon-core-only-admin.sock` | Local control socket for status/reload/quit |
| `listen 127.0.0.1:8099` | Single HTTP/1.1 listener (HTTP/2 prior-knowledge works with `http2 1` / `http2_prior_knowledge 1`) |
| `root public`, `index index.html` | Serve files relative to `examples/core-only/public` |
| `cache_size` / `cache_file_max` / `cache_entries` | Bounded static cache sizing |
| `cache_revalidate 1` | Re-stat cached files every second so edits appear without restart |
| `cache_max_age 60` | Sends `Cache-Control: public, max-age=60` |
| `health_path /healthz` | Built-in health endpoint |
| `metrics_path /metrics` | Built-in Prometheus endpoint |

There is **no** `module` directive and no `module_dir`; core rejects a module
block referring to a library that is not installed, so this example proves
the core runs by itself. `make modules` is not required.

## Verify the binary and add features later

- `./arremon --version` prints the version and TLS backend.
- `./arremon --tls-features` prints compiled capabilities (QUIC/kTLS/offload).
- `ls build/modules` may be empty; this example never loads it.
- To add optional behavior without rebuilding core, continue with
  [`../with-modules/`](../with-modules/README.md) (auth + WAF + shared rate
  limit) or [`../proxy-pool-cache/`](../proxy-pool-cache/README.md) (least-conn
  pool + disk cache + cache policy).

## Files

| File | Purpose |
|---|---|
| `arremon.conf` | Annotated core-only configuration |
| `public/index.html` | Self-contained static landing page |
| `start.sh` / `stop.sh` | Start and graceful-stop the demo |
| `README.md` | This walkthrough |
