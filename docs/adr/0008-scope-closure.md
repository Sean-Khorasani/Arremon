# ADR 0008: Scope closure for P5 WAF/OIDC boundaries and P7 hardening artifacts

Status: Accepted (0.6 module-system release scope).

## Context

The P5/P6/P7 checklists in `docs/MODULARITY_PLAN.md` name optional
third-party integrations that are not required to make the extension system
complete: a C++ `libmodsecurity3` bridge, a full browser OIDC Authorization
Code/PKCE login flow, load-balancer/cache/session/upstream-protocol provider
hooks, and long-running hardening artifacts. The shipped modules already cover
the security/functionality paths with tested, dependency-isolated
implementations:

* `modules/waf` is a native request/response/body/stream inspection engine
  (detection/block modes, presets, PCRE rules, response rewrite) and can act
  as a TLS-terminating HTTPS reverse proxy (MITM) to real HTTPS upstreams;
  `modules/extproc` provides a forward-auth/ext_authz sidecar path
  (`examples/sidecars`/any HTTP policy service such as OPA/Coraza) using the
  host HTTP/1.1+HTTP/2 client.
* `modules/auth_oidc` validates bearer JWTs with JWKS files/URLs and claim
  enforcement; `modules/extproc` + an IdP/reverse-proxy covers browser SSO
  without embedding a full OIDC client in the default module set.
* `modules/pkcs11` is intentionally only a generic external crypto provider
  (no ACME/consumer coupling); ACME/OIDC/TLS use the generic host crypto
  provider interface.

## Decision

Close the release scope explicitly:

1. **WAF/OIDC:** Keep the native WAF rule engine + `extproc` sidecar path and
   OIDC bearer validation + `extproc` browser SSO delegation as the supported
   0.6 stack. A `libmodsecurity3` C++ bridge and full browser OIDC login flow
   remain optional future modules; they must stay isolated in modules with
   `dlopen`/external libraries and never become core dependencies. This
   supersedes the unchecked P5-06/P5-03 stretch items for this release.
2. **P6 provider hooks:** all implemented — LB policy (ABI v1.9 + `lb_policy`),
   cache store/policy (ABI v1.10 + `cache_disk`/`cache_policy`), session store
   (ABI v1.11 + `session_redis`) and upstream protocols (ABI v1.12 + `scgi`/
   `uwsgi`/`ajp`); `geoip` and `log_http` use the stable filter/LOG APIs.
   The only P6 catalog stretch items left are explicitly optional future
   modules (`mod-wt-proxy`, cert-source secret stores, shared rate-limit
   module) outside the 0.6 release catalog.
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

* The P0–P7 module-system program is complete for the implemented catalog;
  remaining stretch items are explicitly accepted/deferred above and in ADR
  0007, not hidden as unfinished core work.
* Any future native ModSecurity bridge or full browser OIDC module must add
  its own manifest, tests, docs, isolated dependencies and CI lane per the
  module acceptance checklist.
* TSan/valgrind/fuzz scripts remain optional CI hardening gates because their
  runtime support and wall-clock cost vary by host; the scripts skip/report
  clearly when a tool is unavailable.
