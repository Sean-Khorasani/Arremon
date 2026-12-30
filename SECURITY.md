# Security Policy

## Supported versions

Arremon is pre-1.0 software. Security fixes are made on the latest `main`
branch and the newest release line.

| Version | Supported |
|---|---|
| 0.8.x (latest: 0.8.1) | Yes |
| < 0.8 | No (historical Minnow releases; upgrade to Arremon) |

## Reporting a vulnerability

**Do not open a public GitHub issue for suspected vulnerabilities.**

Use GitHub private vulnerability reporting:

<https://github.com/Sean-Khorasani/Arremon/security/advisories/new>

If private reporting is unavailable, open a minimal public issue asking the
maintainer for a private contact channel without including exploit details.

Please include:

- affected version/commit, TLS backend (mbedTLS or OpenSSL) and platform;
- build flags and relevant configuration (redact secrets and private keys);
- a minimal reproduction or proof of concept;
- impact assessment and any suggested mitigation;
- whether the issue affects core, a first-party module, an example or a
  packaged bundle.

## Response expectations

This is a volunteer-maintained project. The maintainer aims to:

1. acknowledge a report within a few business days;
2. provide an initial triage/severity assessment within seven days;
3. coordinate a fix and disclosure, normally within 90 days for confirmed
   issues, faster for actively exploited or critical issues.

Timelines are best-effort and may depend on report quality and maintainer
availability. Credit is offered unless you prefer to remain anonymous.

## In scope

- `src/` core server, parsers, TLS adapters, gateway, admin socket and proxy.
- First-party modules under `modules/` (including `waf`, `llm_guard`,
  `pkcs11`, `acme`, `modsecurity`, `coraza`, `wasm`, auth and gateway
  modules) and the public module ABI.
- Packaging/release scripts and shipped example configurations where the
  issue affects safe default deployment.

## Out of scope

- Vulnerabilities in third-party system libraries or vendored dependencies
  should be reported upstream (and to the maintainer if Arremon's usage makes
  it exploitable).
- The intentionally vulnerable/ synthetic lab applications under `examples/`
  and the `llm_guard` example's mock backend. These are local labs and must
  not be exposed to untrusted networks.
- Missing optional hardening (for example running without TLS, weak passwords
  in example configs, exposing the admin socket) without a concrete exploit
  beyond the documented deployment guidance.
- Volumetric denial-of-service, social engineering and physical attacks.
- The `llm_guard` ruleset is heuristic and not claimed to detect every prompt
  injection or sensitive-data disclosure; bypasses of heuristic rules alone
  are not treated as security vulnerabilities unless they also break a
  documented enforcement guarantee (for example invalid JSON after redaction).
- The PKCS#11 simulator (SoftHSM) bundled in an example/bundle is not hardware;
  report simulator bugs upstream.

## Safe research expectations

Good-faith security research is welcome. Test against local instances you
control, avoid accessing or modifying others' data, do not run destructive
tests against public infrastructure, and give the maintainer reasonable time
to fix before public disclosure.

## Security documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- [`docs/OPERATIONS.md`](docs/OPERATIONS.md)
- [`docs/MODULES.md`](docs/MODULES.md)
- [`docs/ABI.md`](docs/ABI.md)
- [`docs/papers/security-whitepaper.md`](docs/papers/security-whitepaper.md)
- [`docs/TESTING.md`](docs/TESTING.md)
