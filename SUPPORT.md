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
- [docs/launch/faq-answer-bank.md](docs/launch/faq-answer-bank.md) — common
  questions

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
