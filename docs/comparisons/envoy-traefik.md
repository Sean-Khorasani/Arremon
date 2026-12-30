# Arremon vs Envoy and Traefik

Envoy is a C++ L7 proxy and service-mesh data plane driven by xDS control
planes, with a large filter model, first-class gRPC and HTTP/3 support, and
`ext_authz`/`ext_proc` integration. Traefik is a Go cloud-native ingress and
reverse proxy that discovers services from providers such as Docker,
Kubernetes, Consul or etcd, and offers automatic ACME, middlewares, a dashboard
and an API. Arremon is neither an xDS data plane nor an ingress controller; it
is a compact single-host web server and reverse proxy configured from files.

## Feature comparison

| Area | Arremon 0.8.1 | Envoy | Traefik |
|---|---|---|---|
| Primary role | Web server, reverse proxy, FastCGI/WebSocket/SSE front door, API gateway | L7 proxy and service-mesh data plane | Cloud-native ingress and reverse proxy |
| Configuration and control plane | Local config file, admin Unix socket, staged reloads | xDS APIs from a control plane; static bootstrap | Provider discovery plus dynamic config, dashboard and API |
| Service discovery | DNS hostnames only in core resolver; no SRV/Kubernetes/Gateway API integration | xDS cluster/endpoint discovery (EDS, etc.) | Built-in Docker/Kubernetes/Consul/etcd providers |
| HTTP/1.1, HTTP/2, HTTP/3 | Yes; HTTP/3 requires a QUIC-capable OpenSSL build | Yes, including gRPC/HTTP/3 | HTTP/1.1, HTTP/2 and HTTP/3 |
| TLS and PKCS#11 | mbedTLS or OpenSSL; SNI, ALPN, mTLS/CRL, backend-dependent OCSP/PQ/ECH; PKCS#11 external keys on OpenSSL builds | Rich TLS, mTLS and certificate discovery via xDS/SDS | Automatic ACME (DNS-01/TLS-ALPN-01/HTTP-01) and TLS/mTLS configuration |
| Static files, FastCGI, WebSocket, SSE | Yes, with FastCGI and bounded static cache | Not a static-file or FastCGI application gateway | Not a static-file or FastCGI application gateway; reverse proxy focus |
| Load balancing and resilience | Up to 5 targets per prefix; round-robin, `least_conn`/`hash` via module; active TCP health checks | Advanced balancing, retries, timeouts, circuit breaking and outlier detection | Load balancing, health checks and middleware chains |
| API gateway and guardrails | API keys, rate limits, HMAC signing, transforms; WAF and LLM guard modules | Filters, external authorization and WASM; policy assembled by the control plane | Middlewares and plugins |
| Extensibility | Native C modules with signed manifests, optional WASM host, HTTP `extproc` | Rich HTTP/L7 filters and Proxy-Wasm (including async/control-plane hostcalls) | Go plugins and middleware ecosystem |
| Platform | Linux | Linux and containers | Linux and containers |

Arremon's `extproc` module implements an HTTP forward-auth model, not Envoy
`ext_authz` gRPC or streaming `ext_proc`. Its optional WASM host supports an
MVP interpreter, WASI 0.3 components and a synchronous Proxy-Wasm v0.2.x
subset; Envoy-only async/control-plane hostcalls fail closed. See
[MODULES.md](../MODULES.md) and [WASM.md](../WASM.md).

Arremon works with HSMs exposing PKCS#11 shared libraries (SafeNet/Gemalto
Luna, Bull/Eviden, Utimaco, etc.). SoftHSM is a PKCS#11 crypto simulator, not
hardware, and is used in repository examples.

## When to choose which

Choose Arremon for a self-contained Linux endpoint: static delivery, TLS,
FastCGI, reverse-proxy routes, API-gateway features and optional inline
guardrails without a control plane. It can sit behind Envoy, Traefik or a cloud
load balancer when those systems handle discovery, mesh policy or global
routing.

Keep Envoy when you need xDS-driven configuration, mesh mTLS and policy,
advanced resilience features, gRPC traffic management or full `ext_authz`/
`ext_proc` integration. Keep Traefik when container/Kubernetes provider
discovery, automatic HTTPS with DNS-01, dashboards or its middleware ecosystem
are primary requirements. Arremon has no Kubernetes/Gateway API control plane
and no service-mesh discovery; see
[when not to use Arremon](when-not-to-use-arremon.md) for the complete list of
boundaries.
