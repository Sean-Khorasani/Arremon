# Governance

Arremon is a small, maintainer-led open-source project. This document
describes how decisions are made today and how that can evolve.

## Current model

- **Maintainer:** Sean-Khorasani acts as lead maintainer and has final
  responsibility for releases, security response and repository access.
- **Decisions:** day-to-day changes use lazy consensus on issues/PRs. Larger
  changes (ABI changes, new core dependencies, security-sensitive behavior,
  licensing changes) require explicit maintainer approval and should document
  alternatives, compatibility and testing.
- **Releases:** releases follow semantic versioning for the core/CLI where
  practical. The native module ABI is versioned separately and is
  append-only within a major ABI version. Security fixes may be backported at
  the maintainer's discretion.
- **Architecture decisions:** significant design choices should be documented
  in public docs or ADR-style notes; internal scratch documents are not
  project governance.

## Becoming a maintainer

Regular contributors who demonstrate good judgment, sustained high-quality
contributions and constructive review behavior may be invited as reviewers or
maintainers by the lead maintainer. Areas of ownership can include core,
TLS/PKI, modules, WASM, documentation, examples, packaging or security.

## Changes to governance

This document may be updated by a PR approved by the lead maintainer after
reasonable public notice. Forks are welcome under the Apache-2.0 license; see
[TRADEMARKS.md](TRADEMARKS.md) for name/logo usage.
