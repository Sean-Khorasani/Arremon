# Enterprise and Multi-Tenant Edge Handbook

This handbook covers running Arremon as a shared, multi-tenant TLS edge in
front of internal applications and the Janus CryptoBOM control plane. It
describes the supported building blocks, reference topologies, capacity and
operational practices; it is not a commercial support contract (see
[`SUPPORT.md`](../SUPPORT.md)).

## Reference topologies

### Single-org web/API edge

```
Internet/LB ──TLS──▶ Arremon (multi-worker) ──▶ app pool (HTTP/HTTPS/h2c)
                              │
                              └── ACME/TLS certs + OCSP/CRL + metrics endpoint
```

- One `server { ... }` block per hostname or department; `server_name`,
  `strict_host 1`, `tls_listen`, `tls_cert`/`tls_key`.
- `proxy /api ...` routes to multiple upstreams with active health checks;
  `rate_limit` and `api_auth` protect APIs; `trusted_proxies` +
  `real_ip_header` preserve real client IPs behind an L4/H7 load balancer.

### Janus CryptoBOM control plane

See the dedicated tutorial
[`docs/tutorials/janus-crypto-bom-edge.md`](tutorials/janus-crypto-bom-edge.md)
and the runnable [`examples/janus`](../examples/janus/README.md). Arremon serves
the SPA and pools two Janus API replicas behind one HTTPS endpoint, including
WebSocket upgrades on `/api/ws` with Janus's short-lived ticket auth.

### Department isolation with shared certificates/ACME

Each department can have its own `server` block and upstream pool in one
Arremon process using a config generated/rendered per department (the
repository's `include` directive and templates make this manageable):

```nginx
include /etc/arremon/sites/*.conf
```

Use distinct `api_key`/`signing_key` sets, per-site `rate_limit` and
`route_rate_limit` rules, and per-site `deny_ip`/`deny_path` restrictions.
Arremon is not a per-request tenant-identity database: for strict tenant data
isolation, pair the edge with the application's own row-level authorization
(for example Janus tenant claims and tokens) and don't rely on the proxy alone.

## TLS, PKI and HSM

- Build the OpenSSL profile for production capabilities (HTTP/3/QUIC, ECH,
  OCSP stapling, ML-KEM/ML-DSA, kTLS, PKCS#11/HSM external keys); see
  [`TLS_PROFILES.md`](TLS_PROFILES.md).
- Keep private keys in mode-0600 files or PKCS#11 tokens. Use `tls_crl`,
  `tls_verify_client 1` + `tls_client_ca` for mTLS-protected internal/API
  endpoints, and atomic certificate file replacement for zero-downtime
  rotation.
- ACME HTTP-01 is built in (`tls_acme_*`/challenge webroot); use DNS-01 with
  your ACME client or pre-issued certificates when port 80 is unavailable.

## Identity, access and abuse controls

- `api_auth 1` + `api_key`/`api_key_header` or HMAC `request_signing 1` for
  service APIs; `auth_basic`/OIDC modules where human SSO is required.
- Per-site `rate_limit` supports `ip`, `api_key` and `client` scopes; combine
  with `route_rate_limit` for expensive endpoints. With a trusted front proxy,
  configure `trusted_proxies` so limits apply to the real client IP, not the
  proxy socket.
- Forwarding headers are overwritten with the effective client IP; spoofed
  `X-Forwarded-For`/`X-Real-IP`/`Forwarded` values from untrusted peers are
  stripped. Review [`CONFIG.md`](CONFIG.md) for exact semantics.
- ModSecurity/Coraza/WAF and `llm_guard` modules add defense-in-depth for HTTP
  API and LLM/MCP traffic; they are heuristic and documented with limitations.

## Operations, observability and capacity

- Built-in `metrics_path /metrics` exposes request/latency/route/rate-limit
  metrics; the optional `otel` module exports OTLP metrics. Ship logs to
  stdout/journald or a file with rotation; redact URLs/secrets at the edge.
- Use the admin Unix socket with `admin_token` (or socket permissions) for
  `stats`, `conns`, `pause`/`drain`, live `reload` and `module` operations.
  `reload` preserves site count/listener layout/TLS policy; plan listener or
  topology changes as controlled restarts.
- Size workers to CPU cores, set `max_connections`/timeouts per site, and load
  test with `perf_suite.py`/`bench_probe.py`. The proxy cache is per-worker
  (memory); for shared caching use a cache-store module.
- For HA, place two Arremon instances behind a VIP/L4 load balancer and share
  certificates/config via your configuration pipeline; ACME state and
  in-memory rate-limit buckets are host-local unless a shared module store is
  enabled.

## Multi-tenant Janus + Arremon checklist

1. Terminate browser TLS at Arremon; keep Janus HTTP/API on a private
   network and expose agent gRPC through a dedicated Arremon listener with
   `proxy /grpc h2s://janus-grpc:port` plus `proxy_tls_ca` and (when Janus
   requires client certificates) `proxy_tls_client_cert`/`proxy_tls_client_key`
   so HTTP/2 streaming runs over verified TLS/mTLS.
2. Configure Janus tenants/users/OIDC/API tokens and set per-tenant policies,
   retention, notifications and quotas (`/api/tenant/settings`).
3. Front the Janus SPA and `/api` pool with Arremon round-robin health checks;
   `/api/ws` WebSocket upgrades and SSE passthrough work through the proxy.
4. Configure `trusted_proxies` if another L4/L7 proxy sits in front of Arremon;
   give Janus the real client IP via the forwarded headers.
5. Enable `/metrics`, log rotation and the admin socket, then run the
   repository probes (`examples/janus/scripts/probe.py`, `--failover`) before
   production traffic.

## Known limitations / non-goals

- Arremon is a compact C11 edge, not a full Kubernetes ingress controller,
  Envoy replacement or multi-tenant identity provider. Dynamic xDS control
  planes, shared Redis limiters and live listener topology reload are not
  built in.
- mbedTLS builds lack OCSP stapling, ECH, H3 and PKCS#11 integration; use the
  OpenSSL profile for those requirements.
- No commercial SLA/LTS is currently offered; see [`SUPPORT.md`](../SUPPORT.md).
