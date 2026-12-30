---
title: "Arremon versus nginx and Caddy: where the numbers come from"
date: 2026-12-12
summary: A careful look at the published benchmark matrix, what the numbers actually measure, and where Arremon is not the right tool.
tags: [benchmarks, nginx, caddy, performance]
---

Every web server project eventually gets asked how it compares with nginx and Caddy. Arremon's repository includes a benchmark methodology and raw results in [`docs/BENCHMARKS.md`](../BENCHMARKS.md). This post summarizes the relevant comparisons, explains the conditions, and is explicit about where the measurements stop being useful.

## What was measured

The snapshot was collected with the OpenSSL 4.1.1 zlib release build on a single WSL2 x86_64 host (16 logical CPUs visible), over loopback, against nginx 1.24.0 and Caddy 2.11.9. Access logging was disabled on all servers and document roots were identical. Unless noted, one worker was used, caches and connections were warmed up, and repeated rounds are summarized by median. Load tools were `ab` 2.3, `wrk` 4.2.0, `h2load` 1.64.0, and the OpenSSL QUIC client.

## HTTP/1.1 static results

From the published one-worker comparison:

| Scenario | Arremon | nginx 1.24.0 | Caddy 2.11.9 |
|---|---:|---:|---:|
| Static 1 KiB, c=1 | 31,566 | 30,699 | 14,174 |
| Static 1 KiB, c=20 | 359,720 | 172,686 | 110,860 |
| Static 1 KiB, c=100 | 337,445 | 207,015 | 131,495 |
| Connection churn, c=20 | 55,517 | 45,421 | 41,846 |
| 64 KiB cached, c=20 | 123,141 | 111,172 | 62,802 |
| 1 MiB, single `ab`, c=8 | 9,191 | 9,689 | 6,888 |
| 1 MiB, 4×`ab -c8` | 25,257 | 21,682 | 7,882 |
| 404, c=20 | 234,706 | 175,123 | 130,511 |
| 206 range, c=20 | 243,771 | 155,743 | 108,852 |
| 304 conditional, c=20 | 227,327 | 143,749 | 103,091 |

The 1 MiB single-`ab` row is client-bound: one load-generator process saturates the loopback path while the worker uses little CPU. That is why the docs report both it and a four-client non-client-bound run; the latter favors Arremon by 1.16x over nginx and 3.20x over Caddy. A multi-threaded `wrk -t4 -c8 -d2s` run measured 26,151 req/s versus nginx's 23,021. The honest summary is that Arremon leads these tested loopback HTTP/1.1 cases, not that it wins every workload or real network.

## TLS, HTTP/2, HTTP/3 and footprint

- HTTP/2 over TLS (ALPN `h2`), 1 KiB, `h2load` c=20: Arremon 237,658 req/s vs nginx 131,038 (1.81x); 64 KiB: 29,696 vs 21,740; 1 MiB c=8: 1,976 vs 1,532.
- HTTP/2 cleartext (h2c), 1 KiB, c=20: 282,172 req/s.
- HTTP/3 over QUIC, one connection with 8 streams (one worker), 1 KiB: Arremon 63,203 req/s vs Caddy 32,230 (1.96x); 64 KiB: 11,218 vs 8,563; 1 MiB: 780 vs 685. With four workers and eight connections, the comparable 1 KiB rates are 147,718 vs 46,123.
- Release binary sizes on x86_64: OpenSSL 4.1.1 dynamic 752,280 bytes; OpenSSL 3.0.13 dynamic 715,416 bytes; fully static mbedTLS 2,170,704 bytes. Idle RSS for the full TLS/HTTP2/QUIC configuration is about 9,800 KiB.

Two caveats are important. Caddy's Go QUIC stack uses multiple cores for a single connection while Arremon's single-connection run uses one worker on one core. And all results are loopback on one virtualized host; host scheduling moves short runs by several percent, and nothing here predicts WAN, NIC, NUMA, or multi-tenant behavior. Tail-latency numbers in the docs come from closed-loop `wrk` and are not coordinated-omission-corrected.

## Where nginx and Caddy remain stronger

Arremon is pre-1.0 and deliberately narrower. nginx has decades of operational knowledge, a huge module ecosystem, and tuning surface; if your team depends on an nginx module that has no Arremon equivalent, that is a real migration cost. Caddy offers a very ergonomic automatic-HTTPS and config-API experience, and its Go ecosystem may fit teams better than a C11 server plus optional shared libraries.

Arremon's own tradeoffs are visible in the docs:

- Configuration is a focused, line-oriented subset, not full nginx syntax. `server` nesting is one level, and process-wide directives must be top-level.
- Features that need external libraries are optional native modules (`codec_brotli`, `codec_zstd`, `modsecurity`, `coraza`, `pkcs11`, `oidc`, and others). Core-only builds keep the dependency surface small but do not include them.
- TLS capability depends on the backend. The vendored mbedTLS 3.6.5 build has ML-KEM but no ML-DSA, OCSP stapling, QUIC/HTTP3, ECH, or server certificate compression. HTTP/3 needs an OpenSSL build with QUIC support; ECH and certificate compression require OpenSSL 4.x; ML-DSA requires OpenSSL 3.5+.
- Reloads are extensive but not universal: listener layout, worker count, cache/timing limits, and TLS policy stay unchanged until restart.
- Native modules are trusted code with worker privileges. Untrusted filters belong in the WebAssembly host or a sidecar, with the corresponding limits.
- Linux is the primary platform.

## How to use the comparison

If you want a compact single binary for static delivery, TLS, proxy/FastCGI, API-gateway features, and in-process filters, Arremon is worth benchmarking on your hardware and traffic mix. If you need a mature third-party module or an existing nginx configuration, measure the porting cost first. The benchmark details, exact commands, limitations, and module overhead figures (including live reload testing) are in [`docs/BENCHMARKS.md`](../BENCHMARKS.md) and [`docs/TESTING.md`](../TESTING.md). Configuration syntax lives in [`docs/CONFIG.md`](../CONFIG.md), and runnable examples are indexed in [`examples/README.md`](../../examples/README.md).
