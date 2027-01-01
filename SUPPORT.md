# Support

Arremon is a volunteer-maintained open-source project. Please use the channel
that best matches your question so maintainers can help efficiently.

## Documentation first

- [README](README.md) — overview, build, quickstart and feature map
- [docs/](docs/) — configuration, operations, modules, ABI, WASM, testing,
  benchmarks, ACME, Docker, tutorials and comparisons
- [examples/](examples/README.md) — 22 runnable examples with start/stop
  scripts and probes
- [docs/papers/](docs/papers/) — architecture, security, ABI/WASM and
  benchmark reports
- [CHANGELOG.md](CHANGELOG.md) — release history

## Questions and ideas

Use GitHub Discussions when enabled (Q&A, ideas, show and tell) or open a
feature request issue using the template. Include your use case, platform,
TLS backend and a minimal configuration.

## Bug reports

Open a bug report with:

- Arremon version (`./arremon --version`), commit/tag, OS/architecture and TLS
  backend;
- exact command line or config (redact secrets/private keys);
- expected vs actual behavior;
- minimal reproduction and relevant log excerpts.

## Security issues

Do **not** open a public issue. Follow [SECURITY.md](SECURITY.md).

## Examples and lab apps

Examples under `examples/` are self-contained local labs; some are
intentionally vulnerable or synthetic. They are not production deployments.
For example-specific issues, include the example path and `scripts/probe.sh`
output.

## Commercial support

No commercial support is offered by the project. Community support is
best-effort; do not share credentials, private keys or customer data in
issues or discussions.

## Support policy and release lifecycle

- **Supported release line:** the latest minor release line (currently the
  `0.8.x` Arremon series) is the supported line; older minor lines are not
  maintained. See [`CHANGELOG.md`](CHANGELOG.md) and the latest GitHub release.
- **Security fixes:** confirmed vulnerabilities in the supported line are
  fixed in a patch release as maintainer capacity allows, and publicly
  disclosed after a fix is available (see [`SECURITY.md`](SECURITY.md)).
  Critical fixes may be backported to the newest patch release at the
  maintainer's discretion.
- **No SLA/LTS:** no response-time SLA, guaranteed backport window or formal
  LTS program is currently offered. Operators needing extended support should
  pin a tested release, track advisories, and be prepared to upgrade or
  backport patches themselves under Apache-2.0.
- **Compatibility:** the core CLI/config aims for backward compatibility within
  a minor line; native module ABI rules are documented in
  [`docs/ABI.md`](docs/ABI.md). Breaking changes are called out in the
  changelog.
- **Release signing:** release checksums are keyless-signed with cosign and
  build provenance is attached; a second human release signer/reviewer is
  desired for 1.0 (tracked in [`ROADMAP.md`](ROADMAP.md)).
