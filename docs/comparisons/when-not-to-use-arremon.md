# When Not to Use Arremon

Arremon is a focused Linux web server and reverse proxy, not a universal
replacement for mature server ecosystems. Consider another project if these
apply.

## Compatibility and ecosystem

- **You need a drop-in nginx, Apache or Caddy replacement.** Arremon's
  configuration syntax is its own and is not compatible with nginx `location`
  blocks, `upstream` blocks, Caddyfile/JSON or Apache modules. It does not
  load nginx modules or run Lua/njs/Go plugins. Port configurations
  deliberately and test them; see the [nginx migration guide](migration-nginx.md)
  and [Caddy migration guide](migration-caddy.md).
- **You depend on a large third-party module ecosystem or commercial
  support.** Arremon's extension surface is its native C ABI, optional
  WebAssembly host and HTTP sidecar; the catalog is smaller than nginx,
  Caddy or Envoy ecosystems.
- **You need rich scripting or rewrite logic.** Arremon has prefix routes, a
  PCRE2 `regex` module and bounded transforms, but no general-purpose
  scripting or maps.
- **You need an application runtime.** Arremon runs no PHP, Python, Ruby or
  Java itself; it proxies to FastCGI, module-provided SCGI/uWSGI/AJP or HTTP
  backends.

## Platform and deployment model

- **You need Windows production support.** Arremon targets Linux (epoll,
  nonblocking sockets, `sendfile`); Windows is not a supported production
  platform.
- **You need Kubernetes Ingress/Gateway API, a service mesh or dynamic
  discovery.** Arremon uses local files plus an admin Unix socket and reloads;
  it has no xDS, provider integration or Gateway API control plane, and its
  core resolver lacks SRV/service discovery.
- **You need advanced L4/L7 load balancing.** Arremon has prefix routes, five
  targets per proxy prefix, round-robin plus optional `least_conn`/`hash`
  modules, and active TCP health probes. For generic TCP/UDP proxying, stick
  tables, HAProxy-style ACLs, Envoy `ext_authz` gRPC or streaming `ext_proc`,
  keep HAProxy or Envoy.
- **You rely on Envoy-specific or async/control-plane Proxy-Wasm hostcalls.**
  Arremon's optional WASM host offers a bounded interpreter, WASI 0.3
  components and a synchronous Proxy-Wasm v0.2.x subset; unsupported Envoy
  calls fail closed.

## TLS, ACME and protocol requirements

- **You need automatic HTTPS with DNS-01 or TLS-ALPN-01.** Arremon supports
  ACME HTTP-01 challenge serving and issuance (on OpenSSL builds), not DNS-01
  or TLS-ALPN-01, and does not provision certificates automatically.
  Certificate Transparency (`tls_sct`) is not supported.
- **Your TLS/HTTP3 policy must run on the default mbedTLS backend.** mbedTLS
  builds do not provide HTTP/3/QUIC, ML-DSA, OCSP stapling, ECH or server
  certificate compression. HTTP/3 requires an OpenSSL build with QUIC support;
  ECH and certificate compression require OpenSSL 4.x; ML-DSA requires
  OpenSSL 3.5+. External-key QUIC handshakes are synchronous.
- **You need HSM support on mbedTLS.** External PKCS#11 keys require an
  OpenSSL build. Arremon works with HSMs exposing PKCS#11 shared libraries
  (SafeNet/Gemalto Luna, Bull/Eviden, Utimaco, etc.). SoftHSM is a PKCS#11
  crypto simulator, not hardware.

## Security and AI guardrail expectations

- **You need an ML classifier or complete LLM security suite.** `llm_guard`
  is a heuristic rule engine for selected OWASP LLM01/LLM02 risks and MCP
  method/tool/header policy. It is not an ML classifier, MCP authorization
  server or multi-provider AI gateway router. Streamed
  responses receive best-effort per-chunk inspection without cross-chunk
  buffering or JSON-aware rewriting.
- **You need ModSecurity/CRS SecLang natively.** Arremon's `waf` uses its own
  structured/legacy rules, not SecLang. For CRS compatibility use the optional
  `modsecurity` or `coraza` bridge modules, which require the corresponding
  external shared libraries.
- **You require vendor certifications, an SLA or a long independent security
  track record.** Arremon is a young pre-1.0 project with extensive repository tests
  and verification tooling ([TESTING.md](../TESTING.md)), but claims no
  third-party certifications or independent audits. Check procurement and risk
  requirements against a mature vendor.

If none of these constraints apply, Arremon may be a good fit; see
[POSITIONING.md](../POSITIONING.md) and [COMPARISONS.md](../COMPARISONS.md)
for its intended use cases and alternatives.
