# ADR 0008: Scope closure for P5 WAF/OIDC boundaries and P7 hardening artifacts

Status: Accepted (0.6 module-system release scope).

## Context

The P5/P6/P7 checklists in `docs/MODULARITY_PLAN.md` name third-party
integrations and provider hooks. The native C++ `libmodsecurity3` bridge (via
optional dlopen), browser OIDC Authorization Code/PKCE flow,
load-balancer/cache/session/upstream-protocol provider hooks, optional P6
ecosystem modules (`mod-wt-proxy`, Vault secret provider, cross-worker shared
rate limiter) and reproducible hardening artifacts are implemented and tested.
All P0–P7 catalog modules are now present; no phase-scope deferral remains.
The shipped modules cover the security/functionality paths with
dependency-isolated implementations:

* `modules/waf` is a native request/response/body/stream inspection engine
  (detection/block modes, presets, PCRE rules, response rewrite) and can act
  as a TLS-terminating HTTPS reverse proxy (MITM) to real HTTPS upstreams;
  `modules/extproc` provides a forward-auth/ext_authz sidecar path
  (`examples/sidecars`/any HTTP policy service such as OPA/Coraza) using the
  host HTTP/1.1+HTTP/2 client.
* `modules/auth_oidc` validates bearer JWTs with JWKS files/URLs and claim
  enforcement, and implements browser Authorization Code + PKCE login with
  state/nonce/PKCE validation, AEAD session/state cookies and server-side
  sessions through the host session-store API (tested against a mock IdP and
  `session_redis`); `modules/extproc` + an IdP/reverse-proxy remains an
  alternative browser SSO path.
* `modules/pkcs11` is intentionally only a generic external crypto provider
  (no ACME/consumer coupling); ACME/OIDC/TLS use the generic host crypto
  provider interface.

## Decision

Close the release scope explicitly:

1. **WAF/OIDC:** `modules/auth_oidc` implements both bearer JWT validation and
   the browser Authorization Code + PKCE flow (P5-03) using the ABI v1.11
   session-store API with AEAD cookies; integration tests cover redirect,
   PKCE exchange, ID-token validation, session mapping, replay/tamper
   rejection, logout and nonce failure. `modules/modsecurity` (P5-06)
   implements the optional native `libmodsecurity3` bridge via `dlopen` with
   no build-time/core dependency, rules-file loading per worker, request and
   buffered response inspection, block/detect modes, allow_path, audit and
   Prometheus metrics; integration tests use a mock `libmodsecurity3.so.3`
   fixture, while the native WAF rule engine and `extproc` sidecar remain
   supported alternatives. Missing `libmodsecurity3` never breaks core
   builds; the module fails config compile with a clear error when referenced
   without a loadable library.
2. **P6 provider hooks and ecosystem modules:** all implemented — LB policy
   (ABI v1.9 + `lb_policy`), cache store/policy (ABI v1.10 + `cache_disk`/
   `cache_policy`), session store (ABI v1.11 + `session_redis`), upstream
   protocols (ABI v1.12 + `scgi`/`uwsgi`/`ajp`), secret providers and shared
   KV TTL increment (ABI v1.13 + `secret_vault`/`test_secret`), shared
   rate limiter (`ratelimit_shared`) and WebTransport UDP proxy (`wt_proxy`);
   `geoip` and `log_http` use the stable filter/LOG APIs. No P6 catalog
   module remains deferred.
3. **P7 hardening artifacts:** Ship reproducible hardening checks rather than
   one-off manual notes:
   * `test/hardening_probe.sh` runs deterministic ASan/UBSan fuzz-lite (now
     including module config parser fuzzing), static analysis over core +
     modules, valgrind module load/unload/reload leak checks, and a
     ThreadSanitizer async/admin acknowledge/load smoke.
   * `test/hardening_probe.py`, `test/tsan_probe.sh`, and
     `make test-hardening` expose the individual stages.
   * CI includes a dedicated `hardening` job and the optional wasm-backend job.
   * Module reload soak: 1000 live config/module reload cycles with a
     continuous client (1.44M requests, zero failures) and worker-kill/SHM
     overlay restart tests are recorded in `docs/MODULARITY_PLAN.md` and
     `docs/BENCHMARKS.md`.
4. **Performance/release evidence:** `test/module_bench_gate.py` gates the
   header-filter throughput ratio and reload zero-failure invariant; final
   release verification (`scripts/build_releases.sh`) and SBOM generation are
   retained in the recorded verification snapshot.

## Consequences and explicit deferrals

* The P0–P7 module-system program is complete for the catalog: every
  checklist module/provider is implemented and tested. Optional long-duration
  nightly fuzz/soak expansion beyond the reproducible `make test-hardening`
  smoke is operational hardening, not a deferred phase deliverable.
* The ModSecurity bridge keeps its optional library strictly runtime-isolated
  (`dlopen` in workers), with mock-library tests in `test/module_probe.py`;
  browser OIDC ships in `modules/auth_oidc` with `-lcrypto` only
  (AES-256-GCM from libcrypto).
* TSan/valgrind/fuzz scripts remain optional CI hardening gates because their
  runtime support and wall-clock cost vary by host; the scripts skip/report
  clearly when a tool is unavailable.
