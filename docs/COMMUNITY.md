# Community Guide

Arremon is maintained in public on GitHub. This guide explains how to get
involved and how maintainers triage work.

## Ways to contribute

- **Bug reports** with minimal reproductions and environment details.
- **Code:** core, TLS/protocol work, modules, examples, tests, packaging.
- **Docs and tutorials:** tested cookbook guides, comparison/migration notes,
  diagrams and corrections.
- **Benchmarks:** reproducible scripts, raw data and methodology reviews.
- **Security research:** private reports via [SECURITY.md](../SECURITY.md).
- **Community support:** answering questions, triaging issues and reviewing
  PRs.

Start with [docs/GOOD_FIRST_ISSUES.md](GOOD_FIRST_ISSUES.md) or issues
labelled `good first issue` / `help wanted`.

## Communication

- GitHub Issues: actionable bugs and feature requests (use templates).
- GitHub Discussions (when enabled): Q&A, ideas, show-and-tell, polls.
- Pull requests: focused changes with tests and docs; see
  [CONTRIBUTING.md](../CONTRIBUTING.md).
- Security: private advisory only; never post exploit details publicly.

## Triage and labels

Suggested labels: `bug`, `enhancement`, `documentation`, `good first issue`,
`help wanted`, `security`, `performance`, `module`, `example`, `packaging`,
`docker`, `website`, `needs-repro`, `needs-decision`, `blocked`.

Maintainers aim to acknowledge new issues/PRs within a few days and provide
clear next steps (repro needed, accepted, needs design, duplicate, out of
scope). Response templates live in
[docs/launch/community-templates.md](launch/community-templates.md).

## Release cadence

Releases are tagged `vX.Y.Z` with GitHub release assets and notes. Security
fixes may ship out of band. See [ROADMAP.md](../ROADMAP.md) and
[CHANGELOG.md](../CHANGELOG.md).

## Recognition

Contributors are credited in release notes and the repository history. There
is no CLA; contributions are accepted under Apache-2.0.

## Response templates

Short, factual replies keep triage consistent. Adapt to the specific report;
never include credentials or private report details in public threads.

- **Acknowledgement:** "Thanks for the report. We can reproduce this on
  [commit/version, TLS backend, OS]. Next step: [repro confirmation / fix /
  design discussion] by [best-effort date]."
- **Needs reproduction:** "Thanks — could you share the minimal config, exact
  command/request, `./arremon --version` output and which TLS backend/build
  you used? Please redact secrets and private keys."
- **Security redirect:** "Thanks for flagging this. Suspected vulnerabilities
  should not be discussed in a public issue; please report privately via
  <https://github.com/Sean-Khorasani/Arremon/security/advisories/new> and we
  can continue there."
- **Out of scope / roadmap:** "This is outside the current documented scope
  (see `ROADMAP.md` / `docs/POSITIONING.md`) because [reason]. If you want to
  propose a module, example or docs change, a focused issue/PR is welcome."
- **PR review:** "Thanks for the PR! Please add [test/docs/benchmark] and
  confirm `make test` on [backend/platform]. Module ABI changes also need an
  entry in `docs/ABI.md` and compatibility notes."
- **Duplicate/closed:** "This overlaps with #N; closing in favour of that
  issue so discussion stays in one place. Reopen if you have new
  reproduction details."
- **Benchmark question:** "Please see `docs/BENCHMARKS.md` and
  `docs/papers/benchmark-report.md` for methodology, environment and limits;
  numbers are host/configuration-specific, so we recommend measuring your
  workload with `scripts/bench_compare.py`."

See [`docs/launch/community-templates.md`](launch/community-templates.md) for
Discussions/announcement/issue templates and longer examples.
