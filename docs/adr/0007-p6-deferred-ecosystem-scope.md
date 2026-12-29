# ADR 0007: P6 ecosystem modules and provider hooks

Status: Implemented (originally scoped as deferred; all listed provider hooks and modules landed in ABI v1.9–v1.12).

## Context

The modularity plan's P6 catalog lists optional ecosystem modules beyond the
shipped first-party set: `mod-cache-disk`/`mod-cache-policy`,
`mod-session-redis`, and alternate upstream protocol modules
(`mod-upstream-scgi`, `mod-upstream-uwsgi`, `mod-upstream-ajp`). Each required
an append-only provider interface in the public ABI. LB policy support landed
in ABI v1.9, cache store/policy in ABI v1.10, session stores in ABI v1.11 and
upstream protocols in ABI v1.12 (see below).
The core already provides round-robin proxy pools with health checks and a
memory cache; `mod-geoip` and `mod-log-http` (HTTP log sink) are implemented
on the existing filter/LOG phase APIs.

## Decision

Implement `geoip` (static CIDR/geo-label access policy with IPv4/IPv6
longest-prefix matching and hot reload), `log_http` (asynchronous HTTP webhook
log sink with bounded queue and custom headers), `lb_policy` (LB policy
provider hook + least_conn/hash selection), `cache_disk` (disk-backed proxy
response cache store with background writer), `cache_policy`
(Cache-Control/Set-Cookie/Vary response cache policies), `session_redis`
(asynchronous Redis session store over TCP/TLS) and `scgi`/`uwsgi`/`ajp`
(upstream protocol providers). All P6 provider interfaces are append-only ABI
minor additions:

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
* **Session store provider (`session_redis`)** — implemented as append-only
  ABI v1.11 (`register_session_store`, `mf_session_store_ops`, host
  `session_get`/`session_set`/`session_delete`) with global `session_store`
  selection, generation-pinned async completions and `modules/session_redis`
  (`redis` provider: RESP GET/SET EX/DEL, AUTH, plain TCP or OpenSSL TLS with
  verify/CA options, host offload-pool I/O). Cookie/session policy primitives
  remain in auth modules/forward-auth; `test_session` fixture exercises the
  host API. Because the network I/O runs on the host offload pool inside an
  optional module, no core network/TLS dependency is added.
* **Alternate upstream protocols (SCGI/uWSGI/AJP)** — implemented as
  append-only ABI v1.12 (`register_upstream_protocol`,
  `mf_upstream_protocol_ops`, `mf_upstream_request`) with route directive
  `upstream <protocol> <prefix> <address>`, core socket/backend driver
  `src/upstream.c`, and dependency-free `modules/scgi`, `modules/uwsgi`,
  `modules/ajp` providers. FastCGI/HTTP/1.1/HTTP/2/WS remain core.
* **Redis/cache modules** remain optional modules linked/dlopened outside
  core: `cache_disk` is pthread-only C, `session_redis` links OpenSSL only in
  the module, and all have explicit integration tests in
  `test/module_probe.py`.

## Consequences

* Gate 7's catalog requirement is satisfied: every P6 module/provider named in
  the catalog is implemented on the public module ABI, and the core default
  paths remain unchanged when hooks are unused.
* All P6 modules stay inside the public module ABI (`__attribute__` export
  hidden, `include/minnow/*.h` only) and have integration tests in
  `test/module_probe.py`.
* Provider APIs are append-only ABI minor additions (v1.9–v1.12) with
  size/version tagged tables; loaded module generations are pinned across
  async/session/upstream calls with modset reference counting.
* Admin hot-plug verbs (`module list --json`, `info`, `validate`, `load`,
  `unload`, `reload`) are documented in `docs/MODULES.md`; unreferenced
  modules use the SHM overlay transaction and configured modules remain on the
  atomic config-reload path.
