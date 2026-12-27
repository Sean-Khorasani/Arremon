# Changelog

## 0.5 (current)

- ACME and PKI: HTTP-01 challenge serving (`acme_challenge`,
  `acme_challenge_dir`), certificate-change auto-reload (master polls the
  first site's `tls_cert` mtime every 60 s), `acme_renew_hook`, admin
  `acme [list|clear]`, `scripts/acme_provision.sh`, and a local ACME/PKI
  simulation (`test/acme_probe.sh`, `test/acme-client`, Pebble classical and
  ML-DSA CAs) covering ECDSA/RSA/ML-DSA issuance, negative paths, renewal,
  TLS serving and ML-DSA dual-certificate serving with classical fallback.
- Directives and features: `shutdown_grace`, `admin_token`,
  `max_requests_per_conn`, `error_page`, `deny_ip`, `deny_path`,
  `route_rate_limit`, `route_mirror`, `log_rotate_size`/`log_rotate_count`,
  HTTP/2 server push (`http2_push`, `http2_push_resource`), `workers 0`
  auto-detection of CPUs, shared global connection cap across workers.
- Hardening and fixes: global-only directives rejected inside `server { }`
  blocks; unset or empty `${ENV}` gateway secrets fail closed; negative sizes
  rejected; malformed/duplicate/conflicting upstream framing returns `502`;
  WebSocket subprotocol answer and bounded backend-to-client backlog;
  generated `traceparent` for proxied requests; gRPC/gRPC-Web responses are
  streamed; cache entry refresh falls back to streaming on allocation
  failure; HTTP/3 stream bounds and facade header-name checks; admin CLI joins
  multi-word commands (`cache flush`, `acme list`, `token <secret> ...`);
  HTTP/1 header-count limit (128); removed the unused io_uring module.
- Tests and packaging: `test/session_features_probe.py`, ACME simulation in
  `test/run_qa.sh`, libFuzzer dispatch covers config/WebSocket/DEFLATE/address/
  gateway with a seed corpus, CI workflow, Debian/RPM packaging scripts
  (packages written to `release/<platform>/packages/` and included in
  `release/SHA256SUMS`), systemd unit, Dockerfile, man page.
- Vendored ACME reference sources (`third-party/pebble`, `lego`, `acme.sh`,
  `step-ca`) are included in the repository so the ACME simulation can be
  rebuilt from a clone.
- Review fixes: HTTP/2 push now respects connection/stream flow-control
  windows, never pushes on HEAD or after END_STREAM and uses the request
  authority; `shutdown_grace` now controls the worker drain deadline;
  keep-alive continuations use the shared global `max_connections` limit;
  fixed a Priority-header parser over-read; synchronized proxy health state;
  `--dump-config` now emits a config that validates again; the cert-mtime
  watcher covers every site and `tls_cert_pq`; ACME challenge state is
  atomically shared with the admin thread; generated `traceparent` IDs use a
  CSPRNG; route mirroring uses a bounded worker pool; `log_rotate_count`
  requires 1..100; non-x86_64 builds omit the x86 assembly scanner.
- Config additions: `include <path|glob>`, `add_header` alias for
  `response_header_set`, CIDR prefixes in `deny_ip`, and `MF_ADMIN_TOKEN`
  for the admin CLI.
- Configuration language: `try_files`, `alias`, `rewrite`, `return` and
  `expires` directives with dump-config round-trip and probe coverage.
- Proxy upstream pools: repeated `proxy` lines with the same prefix form a
  round-robin pool (up to 5 targets); `health_check_interval`,
  `health_check_failures` and `health_check_cooldown` make upstream health
  probing configurable.
- Docs: `README.md`, `docs/CONFIG.md`, `docs/ACME.md`, `docs/TESTING.md`,
  `CHANGELOG.md`.

## 0.4

- HTTP/1.1, HTTP/2, HTTP/3 over QUIC, TLS 1.2/1.3, reverse proxy, FastCGI,
  WebSocket/SSE, compression, API gateway, runtime control, zero-downtime reload.
- Post-quantum TLS: ML-KEM (mbedTLS/OpenSSL), ML-DSA (OpenSSL).
- Audit fixes: H3 facade header-length checks for `if-unmodified-since` and
  `x-request-id`; TCP_FASTOPEN; shared (global) connection cap across workers;
  `workers 0` auto-detects CPU count; `shutdown_grace` directive;
  `${ENV}` expansion in gateway secrets; HTTP/1 header-count limit (128);
  removed unused io_uring module.
- CI workflow added.

## 0.3

- See git history.
