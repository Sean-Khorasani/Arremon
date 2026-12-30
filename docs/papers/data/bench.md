# Arremon benchmark comparison — 2026-12-30T20:49:47Z

Environment: 12th Gen Intel(R) Core(TM) i9-12900K (16 logical CPUs), Linux 6.18.33.1-microsoft-standard-WSL2 x86_64, wrk 4.2.0 [epoll] Copyright (C) 2012 Will Glozer; rounds=3, duration=2s, warmup=1s, workers=1, loopback, logging disabled.

Servers:
- **arremon**: `/mnt/d/src/minimal_fast_webserver/arremon` — arremon 0.8.1 (TLS: mbedTLS 3.6.5)
- **nginx**: `/usr/sbin/nginx` — nginx version: nginx/1.24.0 (Ubuntu)
- **caddy**: unavailable (not installed / not provided on this host)

| Scenario | Conc. | Server | Requests/sec (median) | p50 ms | p99 ms | Errors |
|---|---:|---|---:|---:|---:|---:|
| Static 1 KiB keep-alive c=1 | 1 | arremon | 32,850.9 | 0.03 | 0.09 | 0 |
| Static 1 KiB keep-alive c=1 | 1 | nginx | 28,112.2 | 0.03 | 0.14 | 0 |
| Static 1 KiB keep-alive c=20 | 20 | arremon | 171,194.0 | 0.10 | 0.26 | 0 |
| Static 1 KiB keep-alive c=20 | 20 | nginx | 102,781.2 | 0.19 | 0.32 | 0 |
| Static 1 KiB keep-alive c=100 | 100 | arremon | 230,445.6 | 0.42 | 0.80 | 0 |
| Static 1 KiB keep-alive c=100 | 100 | nginx | 101,530.9 | 0.95 | 3.09 | 0 |
| Connection churn c=20 | 20 | arremon | 94,918.9 | 0.18 | 0.48 | 0 |
| Connection churn c=20 | 20 | nginx | 67,169.2 | 0.27 | 0.51 | 0 |
| Static 64 KiB keep-alive c=20 | 20 | arremon | 90,538.6 | 0.20 | 0.46 | 0 |
| Static 64 KiB keep-alive c=20 | 20 | nginx | 78,361.6 | 0.25 | 26.85 | 0 |
| Static 1 MiB keep-alive c=8 | 8 | arremon | 27,349.5 | 0.26 | 0.47 | 0 |
| Static 1 MiB keep-alive c=8 | 8 | nginx | 25,745.1 | 0.30 | 0.49 | 0 |
| Dynamic gzip 1 KiB c=20 | 20 | arremon | 132,764.9 | 0.13 | 0.35 | 0 |
| Dynamic gzip 1 KiB c=20 | 20 | nginx | 69,690.0 | 0.28 | 0.52 | 0 |
| TLS 1.3 keep-alive c=20 | 20 | arremon | 92,746.2 | 0.19 | 0.48 | 0 |
| TLS 1.3 keep-alive c=20 | 20 | nginx | 77,155.4 | 0.25 | 0.47 | 0 |
| Reverse proxy to HTTP backend c=20 | 20 | arremon | 60,298.7 | 0.33 | 0.57 | 0 |
| Reverse proxy to HTTP backend c=20 | 20 | nginx | 64,857.7 | 0.30 | 0.55 | 0 |

Raw wrk outputs are in `raw/`; machine-readable results are in `bench.json` and `bench.csv`.
