# Arremon vs nginx

nginx is a mature, widely deployed web server and reverse proxy with a large
configuration surface, a broad third-party module ecosystem, Lua/njs scripting
options and commercial support offerings. Arremon overlaps its core web-server
and reverse-proxy role but is a separate C11 implementation with its own
configuration, module ABI and operational model. Configurations are similar in
spirit (`workers`, `listen`, `server { ... }`, route prefixes) but are not
interchangeable; see the [migration guide](migration-nginx.md).

## Feature comparison

| Area | Arremon 0.8.1 | nginx |
|---|---|---|
| Static files, caching, ranges, conditionals | Yes; bounded in-memory cache, precompressed sidecars, RFC 9842 dictionaries | Yes; mature caching and static feature set |
| HTTP/1.1, HTTP/2, HTTP/3 | Yes; HTTP/3 requires a QUIC-capable OpenSSL build | Recent builds support HTTP/2 and HTTP/3 |
| TLS backends and PKCS#11 | mbedTLS or OpenSSL; PKCS#11 external keys on OpenSSL builds | OpenSSL and other TLS modules; PKCS#11 via OpenSSL engines/providers or modules |
| Reverse proxy and load balancing | HTTP/HTTPS/h2c upstreams; up to 5 targets per prefix; round-robin built in, `least_conn`/`hash` via module; active TCP health checks | Broad proxy and upstream balancing options |
| FastCGI, WebSocket, SSE | Core FastCGI, WebSocket and SSE; SCGI/uWSGI/AJP via modules | Core support, including third-party protocol modules |
| Compression | Built-in gzip; dynamic Brotli/Zstd via modules; precompressed sidecars | gzip core with Brotli/Zstd through builds/modules |
| Rewrites and access control | Prefix `rewrite`/routes, PCRE2 `regex` module, CIDR/IP and path deny lists | Rich `location`, regex, maps, `if`, ACL and rewrite language |
| API gateway and guardrails | Built-in API keys, rate limits, HMAC signing, transforms; WAF and LLM guard modules | Assembled from auth modules, Lua/njs, third-party WAF or commercial products |
| Extensibility | Native C ABI modules with optional signed manifests, WASM host, HTTP `extproc` | Large C module ecosystem, dynamic modules, Lua/njs and commercial modules |
| Configuration and reload | Line-oriented global + `server` blocks; staged zero-downtime reload | Mature config language; reload semantics vary by module |
| Platform | Linux | Broad platform support |

Arremon works with HSMs exposing PKCS#11 shared libraries (SafeNet/Gemalto
Luna, Bull/Eviden, Utimaco, etc.). SoftHSM is a PKCS#11 crypto simulator, not
hardware, and is used in repository examples.

## When to choose which

Choose Arremon when you want one compact Linux binary covering modern
protocols, static delivery, reverse proxy/FastCGI, API-gateway features and
optional guardrails, with explicit configuration and fail-closed validation.
Its optional-module model keeps the core small, and the [examples](../../examples/README.md)
cover common deployments.

Keep nginx when you depend on its configuration dialect, a specific third-party
module, Lua/njs scripting, complex rewrite/map logic, or its wider ecosystem
and support options. Arremon does not load nginx modules and does not aim to
reproduce every nginx directive; port configurations deliberately and test
them with `arremon -t` before deployment.

The repository benchmark snapshot compares one-worker HTTP/1.1, HTTP/2 and
HTTP/3 cases against nginx and Caddy, with methodology and limits in
[BENCHMARKS.md](../BENCHMARKS.md). Those loopback results are useful for
reproducible comparison, not a guarantee for other hardware or workloads.
