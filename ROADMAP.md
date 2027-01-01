# Arremon Roadmap

This roadmap is directional, not a promise of dates. Priorities may change
based on security, user feedback and maintainer capacity. Owners are the
maintainer roles listed in [`MAINTAINERS.md`](MAINTAINERS.md); milestones are
reviewed each minor release (see [`SUPPORT.md`](SUPPORT.md) for support and
backport policy).

## Milestones

| Milestone | Themes / workstreams | Owner | Status |
|---|---|---|---|
| 0.8.x | Arremon rename, `llm_guard` + lab, website/docs/papers, Docker/Compose, packaging recipes | Lead maintainer | Shipped (current line) |
| Next minor (0.9) | Signed multi-arch release automation, OpenSSL/FIPS/HSM runbooks, observability/OTel expansion, enterprise/Janus integration docs, trusted-proxy hardening | Lead maintainer | In progress |
| 1.0 readiness | Stable config/ABI compatibility, full install/upgrade matrix, published security review, second release reviewer/signer, LTS support policy | Lead maintainer + reviewers | Planned |

## Current: 0.8.x (Arremon rename + LLM/MCP guardrail)

- The 0.8.x line is the first Arremon release line (renamed from Minnow),
  adding the `llm_guard` native module and 18-case `examples/llm-guard`
  lab/bundle.
- Promotion/distribution foundations: static docs website, Docker/Compose
  images, packaging recipes, reproducible benchmarks and technical papers.

## Near term (0.8.x → 0.9)

- **Distribution:** GHCR multi-arch images, Linux packaging coverage
  (Homebrew, AUR, Alpine, Nix, local apt/yum repos), signed checksums and
  release automation.
- **Documentation:** website with search, tested cookbook tutorials, honest
  comparison/migration guides, FAQ and security whitepaper.
- **LLM/MCP guardrail:** tune `llm_guard` rules, expand benign/adversarial
  regression cases, document false-positive/negative behavior; keep it a
  transparent heuristic layer, not an ML classifier.
- **Benchmarks:** reproducible competitor comparison harness and published raw
  results with methodology/limitations.
- **Platforms:** validate additional Linux architectures (arm64) and improve
  OpenSSL/HTTP3 feature coverage where the backend supports it.
- **Observability/operations:** broader Prometheus examples, OpenTelemetry
  module improvements, Kubernetes starter manifests.

## Medium term

- Broader native module SDK examples and third-party module ecosystem.
- More WASM/component examples and conformance tests.
- Expanded fuzzing, long-duration stability/performance CI and supply-chain
  hardening (SBOM, provenance, signed releases).
- Additional package registries and curated deployment guides.

## Non-goals

- Becoming a large multi-provider AI gateway, Kubernetes ingress controller or
  complete application runtime.
- Replacing nginx/Envoy/HAProxy in every feature area; Arremon prioritizes a
  small dependency-light core with optional modules.
- Guaranteeing heuristic prompt-injection detection or full MCP authorization;
  those remain defense-in-depth components with documented limitations.
- Windows production builds (Linux is the supported platform; portability
  guards are kept where practical).
