# Community and Maintainer Templates

Copy-paste templates for GitHub Discussions, issues, pull requests and launch
comment replies. Adapt tone to the thread; never claim facts not in the repo.
Do not ask users to paste real secrets, API keys, PII or production prompts.

## GitHub Discussions: launch/announcement post

Title: `Arremon 0.8.1 released (formerly Minnow)`

```markdown
Arremon 0.8.1 is out. This release renames the project from Minnow to Arremon
and adds the `llm_guard` module plus a runnable LLM/MCP guardrail example.

Highlights:
- Rename: binary `arremon`, default config `arremon.conf`, install paths,
  packages, module libraries and examples use Arremon naming. Upgrading from
  Minnow? Rename your config and update service/module paths (see release
  notes).
- `llm_guard`: native C module targeting selected OWASP LLM01/LLM02 risks and
  MCP method/tool/header policy, with enforce/observe modes, JSON-preserving
  response redaction, audit JSONL and Prometheus metrics. It is a heuristic
  rule layer, not an ML classifier, complete OWASP LLM Top 10 suite or MCP
  authorization server.
- `examples/llm-guard/`: deterministic local lab (mock OpenAI-compatible +
  MCP backend, no real model calls or shell execution), 18-case matrix,
  dashboard and automated probe.
- Release build: 13 self-contained example bundles, 4 binary variants,
  packages, SHA256SUMS and a combined SBOM with checksum (24 assets total).

Links:
- Release notes: https://github.com/Sean-Khorasani/Arremon/blob/main/press/release-notes-0.8.1.md
- LLM/MCP example: https://github.com/Sean-Khorasani/Arremon/tree/main/examples/llm-guard
- Testing: https://github.com/Sean-Khorasani/Arremon/blob/main/docs/TESTING.md
- Benchmarks methodology: https://github.com/Sean-Khorasani/Arremon/blob/main/docs/BENCHMARKS.md

Feedback and questions welcome in this thread. For bugs, please open an issue
with version, TLS backend, config snippet and reproduction steps (no secrets).
```

## GitHub Discussions: feedback / "show and tell" prompt

```markdown
Have you tried Arremon 0.8.1? This thread is for deployment notes, module
ideas and honest feedback.

Helpful details to include:
- Arremon version and TLS backend (mbedTLS / OpenSSL version)
- Workload or use case (static site, reverse proxy, FastCGI, API gateway,
  HTTP/3, module, llm_guard, etc.)
- What worked and what did not
- Config snippet and logs with secrets removed

Please don't post real API keys, prompts, PII or customer data. For the
guardrail module, synthetic examples are enough to reproduce rule issues.
```

## Issue: bug report form

````markdown
### Summary

[One-sentence description]

### Environment

- Arremon version (`./arremon --version`):
- TLS backend and build flags (`./arremon --tls-features`):
- OS/kernel and architecture:
- Installation method (source / release bundle / deb / rpm / container):

### Configuration

```nginx
# Minimal config with secrets, tokens, keys and private paths removed
```

### Steps to reproduce

1.
2.
3.

### Expected behavior

[What you expected]

### Actual behavior

[What happened; include status codes and relevant log lines with secrets removed]

### Additional context

[Does it reproduce on both TLS backends if relevant? Any relevant probe or
test? Do not include production secrets or private keys.]
````

## Maintainer responses

### Need more information

```markdown
Thanks for the report. I can't reproduce this yet. Could you share:

- Arremon version and `./arremon --tls-features` output
- Exact config (with secrets removed) and minimal steps
- Whether it happens with the release bundle or a source build
- Relevant log lines / status codes

Please don't paste real keys, tokens, prompts or personal data.
```

### Cannot reproduce / closing as stale

```markdown
I can't reproduce this with the information provided, so I'm closing this for
now. If you can share the version/backend, a minimal config and repro steps,
please comment and I'll take another look.
```

### Fixed

```markdown
This should be fixed by [commit/PR]. It will be included in the next release.
Please test with a build from `main` if you can and let me know if you still
see the issue. Thanks for the report.
```

### Duplicate

```markdown
Thanks — this looks like a duplicate of #<number>. I'll track progress there
and close this one. Feel free to add any extra details to the existing issue.
```

### Out of scope / not supported

```markdown
Thanks for the suggestion. This is outside the documented scope right now:
<docs link>. I'm keeping the issue open/closed as a feature request for
discussion, but I can't promise a timeline or implementation.
```

### Security report received publicly

```markdown
Thanks for flagging this. Please don't post exploit details, tokens, private
keys or customer data in public. Please use GitHub private vulnerability
reporting (see SECURITY.md in the repository) and I'll follow up there.
```

## Feature request / module proposal

```markdown
### Problem

[What are you trying to do, and what blocks you today?]

### Proposed solution

[API/config sketch, module vs core, etc.]

### Alternatives considered

[Other approaches or existing modules]

### Scope and constraints

- Would this be a native C module, WASM filter, sidecar or core change?
- Does it need a new ABI version or manifest/signature changes?
- Can it fail closed and respect `max_header`/`max_body`/streaming limits?
- Security/trust implications (native modules run with worker privileges)?

### Additional context

[Links to docs, prior art, test cases]
```

Maintainer response for feature requests:

```markdown
Thanks for writing this up. A few questions before deciding scope:

- Is this best as a native module (trusted code), a WASM filter, or an
  external sidecar?
- What failure mode do you expect when policy/config is invalid (fail closed)?
- How would we test it in `test/` and `docs/TESTING.md`?

I can't promise a timeline, but this is useful for prioritizing.
```

## `llm_guard` rule tuning / false positive report

```markdown
### Mode and setup

- Mode: enforce / observe
- Arremon version and TLS backend:
- Module config (`protect_path`, `allow_path`, `preset`, custom `rule`, etc.):

### Request/response shape

[Path and whether the body is buffered JSON, non-JSON or streaming SSE]

### Synthetic example that triggers it

[Use a made-up prompt or synthetic secret; never paste real credentials, PII
or production prompts. For false positives, include the rule ID from
`X-LLM-Guard-Rule` or the audit log and a benign phrase that matched.]

### Expected vs actual

[What should happen? Should it be observe-only, a new rule, or a tweak to the
preset?]
```

Maintainer response:

```markdown
Thanks — this is useful. `llm_guard` is a heuristic rule engine, so false
positives/negatives are expected and tuning is expected. I'd suggest running
in observe mode first and adding/overriding rules for your domain. If it's a
preset rule issue, please include the rule ID (`X-LLM-Guard-Rule` or audit
log) and a synthetic example. Never share real secrets or customer data.
```

## Pull request guidance and responses

PR review checklist (comment on contributions):

```markdown
Thanks for the PR! Before merging, please make sure:

- [ ] `make` and `make modules` succeed
- [ ] Relevant tests pass (`make test`; see `docs/TESTING.md`)
- [ ] New behavior/config is documented (`docs/CONFIG.md`, `docs/MODULES.md`,
      `docs/OPERATIONS.md`, etc. as appropriate)
- [ ] No secrets, private keys or generated/ignored artifacts added
- [ ] Native module changes respect ABI/manifest/security rules
      (`docs/ABI.md`, `docs/MODULES.md`)
```

PR merge/thanks:

```markdown
Thanks for the contribution — merged. I appreciate the tests and docs updates.
```

PR decline / needs work:

```markdown
Thanks for working on this. I don't think this fits the current scope/direction
because [specific reason with docs link]. I'm closing it for now; if you want to
propose an alternative approach, an issue/discussion first would be helpful.
```

## Launch-thread reply snippets

```markdown
Thanks for taking a look. [Direct factual answer]. Details are in [doc link].
Happy to clarify anything else.
```

```markdown
That's a fair criticism. The current behavior is [fact]; it's a limitation of
[design/scope]. I've noted it as a doc/issue improvement. If you have a
specific repro, please open an issue with version/backend details.
```

```markdown
The benchmark methodology and caveats are in docs/BENCHMARKS.md: these are
project measurements on loopback with closed-loop load generators, not
independent validation. Please benchmark your own workload before drawing
conclusions.
```

```markdown
On SoftHSM: it is a PKCS#11 crypto simulator (software), not hardware, and is
used in examples for local testing. Arremon's OpenSSL PKCS#11 path targets
market HSMs exposing a PKCS#11 shared library, such as Thales/SafeNet Luna,
Bull/Eviden and Utimaco.
```
