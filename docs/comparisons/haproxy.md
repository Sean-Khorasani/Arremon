# Arremon vs HAProxy

HAProxy is a mature, high-performance L4/L7 proxy and load balancer. Its
strengths are advanced routing ACLs, stick tables, connection and health
management, TCP/HTTP proxying, seamless reloads and a runtime API, with
commercial support available. Arremon includes a reverse proxy with active
TCP health checks and small upstream pools, but it is primarily a web server
and application front door rather than a general L4/L7 load-balancing
platform.

## Feature comparison

| Area | Arremon 0.8.1 | HAProxy |
|---|---|---|
| Primary role | Web server, reverse proxy, FastCGI/WebSocket/SSE front door, API gateway | L4/L7 proxy and load balancer |
| Static files and FastCGI | Yes, with bounded cache and ranges | Not a static-file server or FastCGI application gateway |
| HTTP/1.1, HTTP/2, HTTP/3 | Yes; HTTP/3 requires a QUIC-capable OpenSSL build | HTTP/1.1 and HTTP/2; HTTP/3 support depends on version/build |
| L4 TCP/UDP proxying | No general-purpose L4 proxy (WebTransport UDP proxying is a specialized module) | Core capability |
| Routing and ACLs | Longest-prefix routes for proxy, FastCGI, WebSocket and upstream protocols; CIDR/path deny lists | Rich ACL language, content switching and multi-backend routing |
| Load balancing | Up to 5 targets per proxy prefix; round-robin built in, `least_conn`/`hash` via module; active TCP health probes | Broad balancing algorithms, stickiness, stick tables and health checks |
| TLS and PKCS#11 | mbedTLS or OpenSSL; SNI, ALPN, mTLS/CRL; OCSP/PQ/ECH/QUIC depend on backend; PKCS#11 external keys on OpenSSL builds | TLS termination/offload, passthrough and mTLS with mature tuning options |
| API gateway and guardrails | API keys, rate limits, HMAC signing, transforms; WAF and LLM guard modules | Authentication/ACL features and Lua; WAF/guardrails via external services |
| Operations | Admin Unix socket, staged config/module reload, pause/drain, metrics | Runtime API, seamless reload, extensive stats and operational tooling |
| Extensibility | Native C modules, optional WASM filters, HTTP `extproc` | Lua scripting, runtime API, commercial modules |
| Platform | Linux | Linux and other Unix-like systems |

Arremon works with HSMs exposing PKCS#11 shared libraries (SafeNet/Gemalto
Luna, Bull/Eviden, Utimaco, etc.). SoftHSM is a PKCS#11 crypto simulator, not
hardware, and is used in repository examples.

## When to choose which

Choose Arremon when you need a web server and modest application front door:
static delivery, TLS, HTTP/2/HTTP/3, FastCGI, WebSocket/SSE, API-gateway rules
and optional WAF/guardrail modules on one Linux host. Its proxy supports
repeated targets per prefix and policy modules, but it does not expose
HAProxy's ACL language, stick tables, generic TCP/UDP proxying or runtime
traffic-policy controls.

Keep HAProxy when load balancing, L4 proxying, stickiness, sophisticated ACL
routing, connection-level tuning, runtime reconfiguration or a proven
high-scale proxy platform is the requirement. A common combined deployment is
HAProxy (or a cloud L4 load balancer) in front of Arremon for web serving,
TLS termination or application routing; Arremon also supports `proxy_tls_verify`
and `proxy_tls_ca` for verified HTTPS upstreams.

Arremon's proxy limits and provider policies are documented in
[CONFIG.md](../CONFIG.md) and [MODULES.md](../MODULES.md), including the
`lb_policy`, `cache_disk` and `cache_policy` modules. See
[when not to use Arremon](when-not-to-use-arremon.md) for the broader scope
boundaries.
