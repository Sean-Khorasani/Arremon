# Arremon Positioning

## What Arremon is

Arremon is a compact, event-driven web server and reverse proxy written in C11
for Linux. One binary provides HTTP/1.1, HTTP/2 (h2/h2c), HTTP/3 over QUIC
(on QUIC-capable OpenSSL builds), TLS 1.2/1.3 through vendored mbedTLS or
OpenSSL, static file delivery with a bounded cache, reverse proxy, FastCGI,
WebSocket/SSE, an API gateway, runtime control, and optional native modules,
WebAssembly filters and external-authorization sidecars. The core runs without
modules; module libraries are loaded only when referenced by configuration.

Version 0.8.1. Design goals, process model and extension boundaries are
documented in [ARCHITECTURE.md](ARCHITECTURE.md), directives in
[CONFIG.md](CONFIG.md), and modules in [MODULES.md](MODULES.md).

## Audience

- Platform, infrastructure and operations engineers running Linux services on
  a VM, bare-metal host or container.
- Teams that need static delivery, TLS termination, reverse proxy/FastCGI and
  modest API-gateway features without adding a language runtime.
- Security and platform teams that want inline WAF rules, LLM/MCP guardrails,
  certificate automation or HSM-backed TLS keys alongside the web server.
- Module authors working in C against the public ABI, or in WebAssembly against
  the optional `wasm` host.

## Ideal use cases

- **Front door for a small Linux deployment:** static files, TLS, HTTP/2 and
  HTTP/3, health and Prometheus endpoints in one process
  ([core-only](../examples/core-only/README.md),
  [tls_pq_demo](../examples/tls_pq_demo/README.md)).
- **Application offload:** reverse proxy, FastCGI, WebSocket or SSE routing to
  local backends ([php-guestbook](../examples/php-guestbook/README.md),
  [ws-chat](../examples/ws-chat/README.md),
  [sse-dashboard](../examples/sse-dashboard/README.md)).
- **API gateway:** API keys, per-IP/API-key/client rate limits, HMAC-SHA256
  request signing with replay protection, and header/body transforms
  ([microservices_gateway](../examples/microservices_gateway/README.md)).
- **Inline protection:** the embedded WAF, optional ModSecurity/Coraza
  bridges, and the heuristic `llm_guard` module for LLM/MCP traffic
  ([embedded-waf](../examples/embedded-waf/README.md),
  [third-party-waf](../examples/third-party-waf/README.md),
  [llm-guard](../examples/llm-guard/README.md)).
- **PKCS#11-backed TLS and ACME HTTP-01:** external keys on OpenSSL builds and
  certificate reload ([pkcs11-hsm](../examples/pkcs11-hsm/README.md)).
- **Live configuration changes:** staged multi-worker reloads that keep the
  previous configuration active if validation fails
  ([zero_downtime_reload](../examples/zero_downtime_reload/README.md)).

## Non-goals

- Drop-in compatibility with nginx/Apache configuration syntax, third-party
  module ABIs or Lua/njs scripting.
- Windows production support; Linux is the supported platform.
- Kubernetes Ingress/Gateway API control planes, xDS config distribution,
  service discovery or a service-mesh data plane.
- Full HAProxy/Envoy breadth in L4 routing, ACL languages, stick tables,
  gRPC `ext_authz`/streaming `ext_proc`, or Proxy-Wasm async hostcalls.
- An application runtime: PHP/Python/Ruby/Java apps are reached through
  FastCGI, module-provided upstream protocols or HTTP proxy routes.
- An ML classifier or complete AI-security suite; `llm_guard` is a heuristic
  rule engine covering selected OWASP LLM01/LLM02 risks and MCP policy.
- ACME DNS-01 or TLS-ALPN-01 issuance, automatic HTTPS, or Certificate
  Transparency (`tls_sct` is rejected).

## Differentiation

- A small C11 core with a protocol stack spanning HTTP/1.1, HTTP/2, HTTP/3/QUIC,
  WebSocket, SSE and WebTransport draft-17.
- Optional capabilities are genuinely optional: native modules are verified
  against hash/signed manifests before loading, and untrusted filters can run
  in the bounded WebAssembly host or an `extproc` sidecar.
- In-process API gateway, WAF and LLM guardrails avoid an extra hop when a
  process boundary is not required.
- Fail-closed validation and an all-worker staged reload transaction preserve
  the previous configuration if any worker rejects a new generation.
- Explicit platform and backend trade-offs are documented rather than hidden;
  see the scope section of the [README](../README.md) and
  [BENCHMARKS.md](BENCHMARKS.md).

## Proof points

- The default stripped mbedTLS build measures about 1.24 MB; stripped OpenSSL
  4.1.1 release binaries measure about 752 KB, and the fully static mbedTLS
  release about 2.17 MB ([BENCHMARKS.md](BENCHMARKS.md)).
- Idle RSS for the full TLS/HTTP2/QUIC benchmark configuration is about
  9,800 KiB; the documented live-reload test completed 1,000 configuration and
  module reload cycles under load with 1,441,975 requests and zero failed
  responses.
- The benchmark snapshot covers static, TLS, HTTP/2 and HTTP/3 workloads with
  stated methodology and limits. Results were collected on one WSL2 host over
  loopback; they are evidence for reproducible testing, not a universal
  performance guarantee.
- Verification tooling includes integration, module, protocol and example
  probes, fuzzing, sanitizers, static analysis and release checks
  ([TESTING.md](TESTING.md)).
- HSM-backed TLS uses PKCS#11 external keys on OpenSSL builds. Arremon works
  with HSMs exposing PKCS#11 shared libraries (SafeNet/Gemalto Luna,
  Bull/Eviden, Utimaco, etc.). The repository examples use SoftHSM, a PKCS#11
  crypto simulator, not hardware.

## Boilerplate

**25 words:** Arremon is a compact C11 Linux web server and reverse proxy with
HTTP/1.1, HTTP/2, HTTP/3, TLS, FastCGI, WebSocket/SSE, API gateway, native
modules, and zero-downtime reloads.

**50 words:** Arremon is a compact, event-driven C11 web server and reverse
proxy for Linux. It combines HTTP/1.1, HTTP/2, HTTP/3/QUIC, TLS with mbedTLS or
OpenSSL, static delivery, FastCGI, WebSocket/SSE, an API gateway, optional
native or WebAssembly modules, and zero-downtime configuration and module
reloads in one small binary with no application runtime dependency.

**100 words:** Arremon is a compact, event-driven C11 web server and reverse
proxy for Linux servers. It combines HTTP/1.1, HTTP/2 and HTTP/3 over QUIC, TLS
1.2/1.3 through vendored mbedTLS or system OpenSSL, static file delivery,
reverse proxy, FastCGI, WebSocket and SSE, an API gateway, and runtime control
in one small binary. Optional native C modules and sandboxed WebAssembly
filters add WAF, ModSecurity/Coraza bridges, OIDC/LDAP authentication, ACME
HTTP-01, PKCS#11 external TLS keys, rate limiting, compression codecs and
guardrails. Configuration and module changes use fail-closed validation and
staged zero-downtime reloads. Arremon targets explicit single-host Linux
deployments rather than drop-in compatibility with larger server ecosystems.

## Taglines

- Modern protocols, one compact C11 binary.
- HTTP/1.1 to HTTP/3, TLS to FastCGI, without an application runtime.
- A small Linux web server and reverse proxy with optional, verifiable modules.
- Static delivery, reverse proxy, API gateway and guardrails in one binary.
- Compact core. Optional modules. Zero-downtime reloads.
