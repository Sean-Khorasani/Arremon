# Comparisons

These notes compare Arremon 0.8.1 with mature projects that overlap part of
its scope. They are engineering guidance, not benchmarks or compatibility
promises. nginx, Caddy, HAProxy, Envoy and Traefik each span multiple versions,
build options and module ecosystems; confirm the exact capabilities of the
version you deploy in that project's documentation.

Arremon is not a drop-in replacement for every nginx module, Caddy plugin,
HAProxy ACL or Envoy filter. It is a focused Linux server: one C11 binary with
a modern protocol core, reverse proxy/FastCGI/WebSocket/SSE, an API gateway,
optional verifiable native modules, a bounded WebAssembly filter host and
zero-downtime staged reloads.

## At a glance

| Area | Arremon | nginx | Caddy | HAProxy | Envoy / Traefik |
|---|---|---|---|---|---|
| Primary role | Compact Linux web server and reverse proxy | General web server and reverse proxy | Automatic-HTTPS web server and reverse proxy | L4/L7 proxy and load balancer | Envoy: L7 proxy/data plane; Traefik: cloud-native ingress proxy |
| Static files and FastCGI | Yes | Yes | Yes | Not its focus | Not its focus |
| HTTP/1.1, HTTP/2, HTTP/3 | Yes; HTTP/3 requires a QUIC-capable OpenSSL build | Recent builds support HTTP/3 | Yes | Depends on version/build | Envoy and Traefik support HTTP/3 |
| TLS and PKCS#11 | mbedTLS or OpenSSL; OCSP/PQ/ECH/QUIC depend on backend; PKCS#11 external keys on OpenSSL builds | Broad TLS ecosystem and modules | Automatic ACME, including DNS-01 via modules | Broad TLS termination/offload options | Broad TLS, mTLS and SDS/xDS integration |
| Dynamic configuration | Static config, admin Unix socket and staged reloads | Static config; commercial API where available | Caddyfile and JSON admin API | Runtime API and seamless reload | Envoy xDS; Traefik provider discovery and dashboard |
| API gateway and guardrails | API keys, rate limits, HMAC signing, transforms, WAF and LLM/MCP guard modules | Features via modules/Lua/njs and ecosystem | Middlewares and plugins | ACLs, auth and LB features; not a WAF suite | Envoy authz/WASM filters; Traefik middlewares |
| Extensibility | C native modules, optional WASM filters, HTTP `extproc` | Large C module ecosystem, Lua/njs, commercial products | Go modules/plugins | Lua, runtime API, commercial offerings | Envoy filters and Proxy-Wasm; Traefik plugins/middlewares |
| Production platform | Linux | Broad, including Windows builds | Cross-platform binaries | Linux/Unix | Linux and containers |

For PKCS#11 and HSM work, Arremon works with HSMs exposing PKCS#11 shared
libraries (SafeNet/Gemalto Luna, Bull/Eviden, Utimaco, etc.). The repository's
examples use SoftHSM, a PKCS#11 crypto simulator, not hardware.

## Detailed comparisons

- [Arremon vs nginx](comparisons/nginx.md)
- [Arremon vs Caddy](comparisons/caddy.md)
- [Arremon vs HAProxy](comparisons/haproxy.md)
- [Arremon vs Envoy and Traefik](comparisons/envoy-traefik.md)
- [When not to use Arremon](comparisons/when-not-to-use-arremon.md)

## Migration guides

- [Migrating from nginx to Arremon](comparisons/migration-nginx.md)
- [Migrating from Caddy to Arremon](comparisons/migration-caddy.md)

## How to choose

Choose Arremon when you want a compact single-host Linux deployment with
HTTP/2/HTTP/3, TLS, static delivery, application offload, API-gateway features
or in-process guardrails in one binary, and when static file configuration with
explicit reloads fits your operations. Keep nginx when you depend on its
configuration dialect, Lua/njs or a specific third-party module; keep Caddy
when automatic HTTPS, ACME DNS-01 and a JSON admin API are central; keep
HAProxy for advanced L4/L7 load balancing, ACLs and stick tables; keep Envoy
when a service mesh, xDS control plane or full `ext_authz`/`ext_proc` filters
are required; keep Traefik for Kubernetes/container-native dynamic discovery.

Performance results belong to a workload, machine and methodology. The
repository's measurements are documented with their WSL2 loopback setup and
limitations in [BENCHMARKS.md](BENCHMARKS.md); reproduce them on your own host
before making capacity decisions. Configuration details are in
[CONFIG.md](CONFIG.md), module capabilities and limits in
[MODULES.md](MODULES.md), and architecture in
[ARCHITECTURE.md](ARCHITECTURE.md).
