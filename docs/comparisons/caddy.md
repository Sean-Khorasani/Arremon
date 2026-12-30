# Arremon vs Caddy

Caddy is a Go-based web server and reverse proxy best known for automatic
HTTPS, its Caddyfile and JSON configuration/admin API, and a plugin ecosystem
built as Go modules. Arremon is a C11 server with a static line-oriented
configuration, explicit TLS material and optional native or WebAssembly
modules. Both support HTTP/1.1, HTTP/2 and HTTP/3, static file delivery,
reverse proxying, FastCGI and automatic certificate workflows, but their
configuration and extension models are unrelated.

## Feature comparison

| Area | Arremon 0.8.1 | Caddy |
|---|---|---|
| Runtime | Single C11 binary with no application runtime dependency | Go binary with Go module plugins |
| Configuration | Config file + Unix admin socket; staged reload | Caddyfile and JSON config with HTTP admin API |
| Automatic HTTPS | Not automatic; explicit `tls_cert`/`tls_key`, or ACME HTTP-01 module/client | Automatic certificate provisioning and renewal; DNS-01 via modules |
| ACME challenges | HTTP-01 only; DNS-01 and TLS-ALPN-01 are not supported | HTTP-01, TLS-ALPN-01 and DNS-01 (provider-dependent) |
| TLS and PKCS#11 | mbedTLS or OpenSSL; OCSP, PQ, ECH and QUIC depend on backend; PKCS#11 external keys on OpenSSL builds | Go TLS with ecosystem modules |
| HTTP/1.1, HTTP/2, HTTP/3 | Yes; HTTP/3 requires a QUIC-capable OpenSSL build | HTTP/1.1, HTTP/2 and HTTP/3 |
| Static files and FastCGI | Yes, with bounded cache, precompressed sidecars and ranges | Yes |
| Reverse proxy and load balancing | HTTP/HTTPS/h2c; up to 5 targets per prefix; round-robin, plus `least_conn`/`hash` modules; active TCP health checks | Reverse proxy with health checks, load-balancing policies and streaming |
| API gateway and guardrails | Built-in API keys, rate limits, HMAC signing, transforms; WAF and LLM guard modules | Middlewares/plugins; guardrails via ecosystem or external services |
| Extensibility | C ABI modules with signed manifests, optional WASM host, HTTP `extproc` | Go module plugins |
| Platform | Linux | Cross-platform binaries |

Arremon works with HSMs exposing PKCS#11 shared libraries (SafeNet/Gemalto
Luna, Bull/Eviden, Utimaco, etc.). SoftHSM is a PKCS#11 crypto simulator, not
hardware, and is used in repository examples.

## When to choose which

Choose Arremon when a compact C11 core, native module ABI, explicit
configuration and in-process WAF/LLM guardrail options matter more than
automatic HTTPS. It supports ACME HTTP-01 challenge serving and, on OpenSSL
builds, built-in issuance through the `acme` module or `arremon --acme-issue`;
see [ACME.md](../ACME.md) for the supported workflow.

Keep Caddy when automatic HTTPS, DNS-01 issuance, a JSON admin API or its Go
plugin ecosystem are central to your deployment. Arremon does not implement
Caddy's JSON API or plugin model, and its reload path validates a local config
file rather than accepting live API updates.

The repository's benchmark snapshot includes one-worker HTTP/1.1 and HTTP/3
measurements against Caddy; read the methodology, multi-core QUIC notes and
single-host limitations in [BENCHMARKS.md](../BENCHMARKS.md) before drawing
conclusions for your workload. See also the [Caddy migration guide](migration-caddy.md).
