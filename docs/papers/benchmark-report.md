---
title: "Arremon 0.8.1 Benchmark Report: Reproducible Local Comparison vs nginx"
subtitle: "Measured with scripts/bench_compare.py — 2026-12-30"
date: "December 2026"
---

# Arremon 0.8.1 Benchmark Report: Reproducible Local Comparison vs nginx

**Project:** Arremon 0.8.1 (formerly Minnow) · **Measured:** 2026-12-30 UTC ·
**Harness:** [`scripts/bench_compare.py`](../../scripts/bench_compare.py) ·
**Raw data:** [`data/bench.json`](data/bench.json), [`data/bench.csv`](data/bench.csv),
[`data/raw/`](data/raw/) · **Chart:** [`press/assets/benchmark-throughput.png`](../../press/assets/benchmark-throughput.png)

## Abstract

This report records a reproducible local comparison between Arremon 0.8.1
(default vendored mbedTLS 3.6.5 build) and nginx 1.24.0 (Ubuntu package,
linked against OpenSSL 3.0.13) on a single WSL2 x86_64 host over loopback,
using `wrk` 4.2.0 as a closed-loop load generator. Nine scenarios cover
static keep-alive (1 KiB at concurrency 1/20/100), connection churn, 64 KiB
and 1 MiB files, dynamic gzip, TLS 1.3 keep-alive and a reverse proxy to a
local Node.js HTTP backend. Three 2-second measured rounds (1-second warm-up)
were run per scenario/server; medians are reported with per-round ranges and
raw `wrk` output retained.

Caddy was not installed on the measurement host and is explicitly recorded as
unavailable; no Caddy values are estimated or imported. All figures below come
from the committed raw outputs.

## Environment and configurations

| Item | Value |
|---|---|
| Host CPU | 12th Gen Intel(R) Core(TM) i9-12900K (16 logical CPUs visible) |
| Kernel / platform | Linux 6.18.33.1-microsoft-standard-WSL2 x86_64 |
| Memory | 23 GiB total, ~19 GiB available at start |
| Network | loopback (`127.0.0.1` / `localhost`) |
| Arremon | 0.8.1, TLS: mbedTLS 3.6.5 (default build, local `./arremon`, sha256 `2381dd57750f177524200312da5c6ca0f6601b0364e621ccb688c497ea432bb0`) |
| nginx | 1.24.0 (Ubuntu), built with OpenSSL 3.0.13 |
| Caddy | not installed / not provided — recorded unavailable |
| Load generator | wrk 4.2.0 (epoll), 4 threads for concurrency > 1, 1 thread for c=1; `--latency` |
| Backend | Node.js v22.23.2 HTTP server returning `200 OK`, body `ok` |
| TLS certificate | Self-signed ECDSA P-256 (`prime256v1`) certificate generated per run with SAN `localhost`/`127.0.0.1` |
| Arremon config | 1 worker, 4096 max connections, `log_level silent`, gzip enabled from 256 B, proxy route to backend, HTTP + TLS listeners |
| nginx config | `worker_processes 1`, `access_log off`, `sendfile/tcp_nopush/tcp_nodelay on`, `gzip on` + `gzip_min_length 256` + `text/plain application/octet-stream`, upstream `keepalive 64` with HTTP/1.1 proxy requests |
| Run parameters | 3 rounds × 2 s, 1 s warm-up, 4 wrk threads (c > 1), loopback, logging disabled |

Generated configurations are preserved in
[`data/config/arremon.conf.txt`](data/config/arremon.conf.txt) and
[`data/config/nginx.conf.txt`](data/config/nginx.conf.txt). Endpoint checks
(static 1 KiB 200, `Content-Encoding: gzip`, proxy `ok`, TLS 200) passed for
both servers before measurement; results are recorded in `verification` in
`bench.json`.

Reproduce on a similar Linux host:

```sh
python3 scripts/bench_compare.py \
  --arremon ./arremon --nginx "$(command -v nginx)" \
  --rounds 3 --duration 2 --warmup 1 \
  --output-dir docs/papers/data
python3 scripts/build_press_assets.py   # regenerates benchmark chart from bench.json
```

Absent comparators (for example `--caddy /path/to/caddy`) are accepted if
provided; otherwise the harness records them as unavailable and never
fabricates rows.

## Results

Throughput medians are requests per second (`Requests/sec`) across three
rounds; "Round range" shows the minimum–maximum round throughput to make
dispersion visible. Latency values are medians of the per-round `wrk --latency`
p50/p99 values (closed-loop, include queueing at the client). "Arremon / nginx"
is the ratio of the median throughputs (>1 means Arremon higher in this run).

| Scenario | Server | Requests/sec (median) | Round range | p50 ms | p99 ms | Errors | Arremon / nginx |
|---|---|---:|---:|---:|---:|---:|---:|
| Static 1 KiB keep-alive, c=1 | Arremon | 32,850.9 | 32,754–33,015 | 0.03 | 0.09 | 0 | 1.17× |
| Static 1 KiB keep-alive, c=1 | nginx | 28,112.2 | 15,359–29,349 | 0.03 | 0.14 | 0 | 1.00× |
| Static 1 KiB keep-alive, c=20 | Arremon | 171,194.0 | 169,222–172,892 | 0.10 | 0.26 | 0 | 1.67× |
| Static 1 KiB keep-alive, c=20 | nginx | 102,781.2 | 101,268–102,809 | 0.19 | 0.32 | 0 | 1.00× |
| Static 1 KiB keep-alive, c=100 | Arremon | 230,445.6 | 215,877–248,612 | 0.42 | 0.80 | 0 | 2.27× |
| Static 1 KiB keep-alive, c=100 | nginx | 101,530.9 | 54,833–102,403 | 0.95 | 3.09 | 0 | 1.00× |
| Connection churn, c=20 | Arremon | 94,918.9 | 92,301–95,598 | 0.18 | 0.48 | 0 | 1.41× |
| Connection churn, c=20 | nginx | 67,169.2 | 66,601–69,508 | 0.27 | 0.51 | 0 | 1.00× |
| Static 64 KiB, c=20 | Arremon | 90,538.6 | 88,898–91,713 | 0.20 | 0.46 | 0 | 1.16× |
| Static 64 KiB, c=20 | nginx | 78,361.6 | 76,478–79,749 | 0.25 | 26.85 | 0 | 1.00× |
| Static 1 MiB, c=8 | Arremon | 27,349.5 | 27,052–27,506 | 0.26 | 0.47 | 0 | 1.06× |
| Static 1 MiB, c=8 | nginx | 25,745.1 | 25,174–25,756 | 0.30 | 0.49 | 0 | 1.00× |
| Dynamic gzip 1 KiB, c=20 | Arremon | 132,764.9 | 131,548–143,133 | 0.13 | 0.35 | 0 | 1.91× |
| Dynamic gzip 1 KiB, c=20 | nginx | 69,690.0 | 68,848–69,792 | 0.28 | 0.52 | 0 | 1.00× |
| TLS 1.3 keep-alive, c=20 | Arremon | 92,746.2 | 53,599–102,012 | 0.19 | 0.48 | 0 | 1.20× |
| TLS 1.3 keep-alive, c=20 | nginx | 77,155.4 | 76,833–77,932 | 0.25 | 0.47 | 0 | 1.00× |
| Reverse proxy, c=20 | Arremon | 60,298.7 | 60,222–60,414 | 0.33 | 0.57 | 0 | 0.93× |
| Reverse proxy, c=20 | nginx | 64,857.7 | 64,505–66,304 | 0.30 | 0.55 | 0 | 1.00× |

No errors were recorded by `wrk` (socket or non-2xx) in any measured round.

![Arremon vs nginx static 1 KiB keep-alive c=20 throughput](../../press/assets/benchmark-throughput.png)

## Interpretation and observations

- **Static keep-alive and gzip:** Arremon's default mbedTLS build delivered
  higher median throughput in these loopback scenarios (1.67× at c=20 and
  2.27× at c=100 for 1 KiB; 1.91× for dynamic 1 KiB gzip). The 1 KiB static
  file and gzip input fit comfortably in memory; both servers serve identical
  payloads from the same document root.
- **TLS:** Arremon used vendored mbedTLS 3.6.5 while nginx used OpenSSL 3.0.13
  from Ubuntu 24.04 packages. Median TLS keep-alive throughput was higher for
  Arremon (92.7k vs 77.2k req/s), but one Arremon round was much lower
  (53.6k req/s) — see dispersion below. This scenario does not compare the
  OpenSSL 4.1.1 Arremon build or HTTP/2/HTTP/3 (see `docs/BENCHMARKS.md` for
  the broader historical matrix).
- **Reverse proxy:** nginx was slightly faster (64.9k vs 60.3k req/s, about
  7.6% higher) in this minimal single-worker proxy-to-Node scenario. Arremon
  and nginx both used upstream connection reuse (`upstream keepalive` on
  nginx; pooled proxy connections on Arremon).
- **Connection churn and large files:** Arremon led connection churn
  (94.9k vs 67.2k req/s) and was marginally faster for 64 KiB/1 MiB static
  transfers (1.16× / 1.06×). Large-file figures are loopback memory-copy
  numbers and do not represent WAN throughput.
- **Latency:** p50/p99 values are closed-loop `wrk` observations. In
  particular nginx's 64 KiB p99 (~27 ms) was consistently higher than its p50
  (~0.25 ms) across all three rounds, while Arremon's p99 stayed below 0.5 ms;
  this may reflect scheduling, buffer/backpressure or loopback behavior and is
  reported as observed rather than explained away.
- **Outlier rounds:** WSL2 is a shared/virtualized environment. Visible
  outliers in the raw data include nginx c=1 round (15,359 req/s), nginx c=100
  round (54,833 req/s with p99 1,550 ms), and Arremon TLS round 1 (53,599
  req/s with p99 1,500 ms). Medians are used throughout; the full round-level
  values and raw outputs are preserved in `bench.json` and `data/raw/`.
  Load average on the host was around 3–5 at the start of the run.

## Limitations

- **Single host, single short run:** measurements were collected on one
  virtualized WSL2 host over loopback with 3 rounds of 2 s. They are useful as
  a reproducible sanity check, not as universal performance claims. Results
  vary with CPU scheduling, kernel/network stack, compiler and TLS backend.
- **Only nginx compared in this run:** Caddy, HAProxy and Envoy/Traefik were
  unavailable here. No values are inferred for them.
- **Build differences:** Arremon used the default vendored mbedTLS 3.6.5
  build; nginx used its packaged OpenSSL 3.0.13. The earlier
  [`docs/BENCHMARKS.md`](../BENCHMARKS.md) snapshot used an OpenSSL 4.1.1 zlib
  Arremon release build, a different harness/matrix and different round
  parameters; do not compare absolute numbers across those snapshots as if
  they were one controlled run.
- **Default-ish configurations:** both servers used one worker, logging off,
  gzip enabled and upstream keepalive. Features such as WAF modules, API
  gateway, HTTP/2, HTTP/3, sidecars, precompressed sidecars, cache tuning,
  sendfile/kTLS nuances and multi-worker scaling were not part of this
  harness run.
- **Closed-loop load:** `wrk` is a closed-loop generator; latency percentiles
  include client-side queueing and are not coordinated-omission corrected.
  Use a production-like workload and open-loop/soak testing before making
  capacity decisions.
- **Small payloads:** the gzip and keep-alive scenarios use synthetic
  compressible ASCII payloads; real workloads differ in size, entropy,
  cacheability and connection reuse.

## Reproducibility and data inventory

- `data/bench.json` — environment, server versions, configs' run parameters,
  endpoint verification results, and per-round measured values with command
  lines.
- `data/bench.csv` — flat table of median results.
- `data/bench.md` — generated human-readable summary.
- `data/raw/` — raw `wrk` stdout/stderr for every measured round (54 files:
  9 scenarios × 2 servers × 3 rounds; warm-up outputs are not saved).
- `data/config/` — generated Arremon and nginx configuration snapshots used
  for the run (temporary certificate paths removed with the temp directory).
- `scripts/bench_compare.py` — harness source; missing comparators are
  recorded as unavailable and never fabricated.

This report intentionally avoids a "winner" claim beyond the observed local
table. Benchmark claims in announcements or press material should cite this report
with its environment and limitations; the project welcomes independent
reproduction with `scripts/bench_compare.py`.
