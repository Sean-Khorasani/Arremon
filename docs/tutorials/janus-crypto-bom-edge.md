# Fronting Janus CryptoBOM with Arremon

This tutorial explains how to put Arremon in front of the Janus CryptoBOM
control plane for HTTPS termination, SPA delivery, API/WebSocket pooling and
optional PKCS#11/HSM-backed TLS. A complete runnable lab lives in
[`examples/janus`](../../examples/janus/README.md).

## Architecture

```
browser ──HTTPS──► Arremon :28443 ──┬── SPA (ui/dist history fallback)
                                 └── /api pool ─► Janus replica 1 :28081
                                                    Janus replica 2 :28082
agent (mTLS) ──gRPC──► Arremon :28444 ──h2c stream──► Janus gRPC :29443/:29444
                                                        (loopback only)
                              │
                              └── PostgreSQL (shared state, notifications, WS tickets)
```

Arremon serves the React dashboard and proxies `/api/*` to multiple Janus
replicas with active health checks; WebSocket `/api/ws` upgrades are proxied
end-to-end using Janus's short-lived ticket auth. Agents connect to Arremon's
separate HTTP/2 listener (`:28444` in the lab) with TLS and a required client
certificate; Arremon streams the gRPC calls (registration, telemetry,
control/migration commands) to the loopback Janus gRPC replicas over `h2c://`,
including incremental request/response data and trailers.

## Quick lab

```sh
# from the Arremon checkout
sh examples/janus/scripts/setup.sh --pem
sh examples/janus/scripts/start.sh
python3 examples/janus/scripts/probe.py
# failover check (stops one Janus replica, verifies Arremon health-checks it out)
python3 examples/janus/scripts/probe.py --failover
```

The setup script builds/copies the Janus UI and server, generates secrets
under `runtime/secrets` (mode 0600, never passed in process env — Janus reads
`*_FILE` variables), starts a disposable PostgreSQL container (or uses
`JANUS_DATABASE_URL`), renders Arremon and agent configs, and starts both
services. `stop-all.sh` stops them (keep or remove the database container).

## Minimal Arremon config

```nginx
workers 2
admin_listen /run/arremon/admin.sock

server {
    tls_listen 0.0.0.0:28443
    server_name janus.local
    tls_cert /etc/arremon/tls/janus.crt
    tls_key  /etc/arremon/tls/janus.key
    root /opt/janus/ui/dist
    index index.html
    try_files $uri /index.html

    # Browser API + WebSocket pool; health checks remove failed replicas.
    proxy /api 127.0.0.1:28081
    proxy /api 127.0.0.1:28082
    health_path /__arremon_health
    metrics_path /metrics
    # Add trusted_proxies/real_ip_header if another load balancer is in front.
}
```

For production TLS, build Arremon with the OpenSSL backend and enable
`tls_ocsp_staple auto`, CRL checks, mTLS where applicable, and PKCS#11 keys;
see [`TLS_PROFILES.md`](../TLS_PROFILES.md) and
[`ENTERPRISE.md`](../ENTERPRISE.md).

## Identity and tenant configuration

- Janus users, roles, local users, TOTP MFA, API tokens (`jn_…`) and
  per-tenant OIDC SSO are configured through Janus's `/api/admin/*` and
  `/api/auth/oidc/*` endpoints or CLI.
- Tenant branding/quotas are managed via `GET/PUT /api/tenant/settings`;
  per-tenant retention, notifications, SIEM webhooks, fleet config and policy
  profiles keep tenant A's changes isolated from tenant B.
- Do not expose the Janus gRPC ports to the public internet. The local example
  binds Janus gRPC to loopback and routes agents through Arremon's mTLS HTTP/2
  listener (`proxy / h2c://127.0.0.1:29443` / `:29444`), so the agent never
  needs plaintext gRPC access to Janus.

## Verification checklist

1. `python3 examples/janus/scripts/probe.py` — SPA, TLS, API pool, login and
   WebSocket ticket flow through Arremon.
2. `--failover` — one Janus replica is stopped and Arremon routes to the
   remaining healthy replica.
3. `/metrics` on Arremon exposes request/route/rate-limit metrics; Janus
   `/metrics` exposes fleet/auth/queue/ingest metrics.
4. Optional: register an agent with a one-time enrollment token, verify
   telemetry and scan config in the dashboard.

## Troubleshooting

- **WebSocket falls back to polling**: confirm the proxy routes `/api` and
  doesn't strip `Upgrade`/`Connection` headers; Arremon proxies Upgrade
  handshakes end-to-end.
- **Login fails behind Arremon**: Janus credentials are fail-closed; set
  `JANUS_ADMIN_PASSWORD_FILE` (or local user) and check `CORS` origin.
- **Real client IP shows the proxy IP**: Arremon sends the effective client IP
  in `X-Forwarded-For`; set Janus `JANUS_TRUSTED_PROXIES` to the proxy
  address(es) that connect to Janus (the local example trusts `127.0.0.0/8`
  and `::1`). If another load balancer sits in front of Arremon, also add its
  CIDRs to Arremon `trusted_proxies` and choose `real_ip_header`.
- **TLS handshake fails from agents**: confirm the agent `tls_ca_cert` matches
  the CA that issued Janus's gRPC certificate (or use the example's CA file).
