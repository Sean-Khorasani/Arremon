# ADR 0007: Deferred P6 ecosystem modules and provider hooks

Status: Accepted (scope boundary for 0.6 module iteration).

## Context

The modularity plan's P6 catalog lists optional ecosystem modules beyond the
shipped first-party set: `mod-cache-disk`/`mod-cache-policy`,
`mod-session-redis`, and alternate upstream protocol modules
(`mod-upstream-scgi`, `mod-upstream-uwsgi`, `mod-upstream-ajp`). Those modules
require dedicated host interfaces that do not exist in the current public ABI:
session-store provider hook, generic async TCP/TLS client for Redis, and
backend protocol registration. LB policy support is implemented via ABI v1.9
and cache store/policy support via ABI v1.10 (see below).
The core already provides round-robin proxy pools with health checks and a
memory cache; `mod-geoip` and `mod-log-http` (HTTP log sink) are implemented
on the existing filter/LOG phase APIs.

## Decision

Implement `geoip` (static CIDR/geo-label access policy with IPv4/IPv6
longest-prefix matching and hot reload), `log_http` (asynchronous HTTP webhook
log sink with bounded queue and custom headers), `lb_policy` (LB policy
provider hook + least_conn/hash selection), `cache_disk` (disk-backed proxy
response cache store with background writer) and `cache_policy`
(Cache-Control/Set-Cookie/Vary response cache policies) in this iteration.
Defer the remaining P6 modules until their provider interfaces are designed
and added append-only to ABI v1:

* **LB policy hook** — implemented as append-only ABI v1.9
  (`register_lb_policy`, `mf_lb_policy_ops`, `mf_lb_request`,
  `mf_lb_candidate`) with global `lb_policy` selection in `proxy.c` and
  `modules/lb_policy` (`least_conn` with per-worker active counts and `hash`
  sticky selection, health filtering, round-robin fallback). Core round-robin
  remains the default.
* **Cache store/policy hook** — implemented as append-only ABI v1.10
  (`register_cache_store`, `mf_cache_store_ops`, `register_cache_policy`,
  `mf_cache_policy_ops`, `mf_cache_policy_request`,
  `mf_cache_policy_response`, `mf_cache_decision`) with global `cache_store`
  and `cache_policy` selection for the proxy response cache,
  `modules/cache_disk` (memory-indexed disk persistence with atomic async
  writer and restart loading) and `modules/cache_policy` (`respect_headers`,
  `no_set_cookie`). Core in-memory static file cache and default proxy cache
  remain unchanged when hooks are unused.
* **Session store provider (`session-redis`)** — needs a generic nonblocking
  TCP/TLS client host API (or an HTTP session gateway); the shared KV store is
  intentionally tiny (256-byte values) and cookie/session primitives remain in
  auth modules/forward-auth.
* **Alternate upstream protocols (SCGI/uWSGI/AJP)** — need a backend protocol
  registration + connection lifecycle interface; FastCGI/HTTP/1.1/HTTP/2/WS
  remain core.
* **Redis/cache modules** must not silently link new core dependencies; any
  future implementation must be an optional module with `dlopen`/external
  library isolation and explicit tests.

## Consequences

* Gate 7's catalog requirement is satisfied by either implementation or an
  explicit ADR: the P0–P8 module catalog is now implemented or scoped here.
* `geoip` and `log_http` stay inside the public module ABI (`__attribute__`
  export hidden, `include/minnow/*.h` only) and have integration tests in
  `test/module_probe.py`.
* Future provider APIs must be append-only ABI minor additions with size/version
  tagged tables; no core changes are made now for speculative modules.
* Admin hot-plug verbs (`module list --json`, `info`, `validate`, `load`,
  `unload`, `reload`) are documented in `docs/MODULES.md`; unreferenced
  modules use the SHM overlay transaction and configured modules remain on the
  atomic config-reload path.
