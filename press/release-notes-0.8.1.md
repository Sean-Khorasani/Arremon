# Arremon 0.8.1 Release Notes

Released 2026-12-30. Version 0.8.1 is built from git commit `91e3daf`.

## Highlights

### Renamed from Minnow to Arremon

The project is now named **Arremon**. The binary, default configuration
(`arremon.conf`), install paths (`/etc/arremon`, `/usr/lib/arremon/modules`,
`/usr/include/arremon`), package names, environment-facing documentation and
examples use the new name. The repository moved to
<https://github.com/Sean-Khorasani/Arremon>.

Upgrade notes for deployments coming from Minnow builds:

- Rename configuration files from `minnow.conf` to `arremon.conf` and update
  service unit `ExecStart`, config paths, module directories and scripts that
  refer to `minnow`.
- Module shared libraries and manifests use the `libarremon_mod_*` naming.
- Some internal C identifiers keep the `MF_` prefix, and the default admin
  socket path remains `/tmp/mfws-admin-<uid>.sock` for compatibility; check your
  configured `admin_listen` path explicitly. See
  [`docs/MIGRATION-MINNOW.md`](../docs/MIGRATION-MINNOW.md) for the full rename
  map and notes on rebuilt native modules and updated metric prefixes.

### `llm_guard`: LLM/MCP guardrail module

New native module `llm_guard` (`modules/llm_guard/module.c`, module
`org.arremon.llm_guard`) for reverse-proxying OpenAI-compatible chat APIs and
MCP Streamable HTTP JSON-RPC endpoints. It requires only libc/regex and
implements:

- **OWASP LLM01 (Prompt Injection):** 8 preset rules covering instruction
  override, role hijack/jailbreak personas, system-prompt extraction, prompt
  delimiters/role spoofing, safety-filter bypass, data exfiltration/tool
  abuse, hidden/bidirectional Unicode controls and base64-obfuscated
  injection.
- **OWASP LLM02 (Sensitive Information Disclosure):** 11 preset rules covering
  PEM private keys, `sk-` API keys, AWS access key IDs, GitHub/GitLab/Slack
  tokens, Google API keys, JWTs, credential assignments, email addresses,
  US SSN-like IDs, payment-card-like numbers and credentials in URLs/connection
  strings.
- **MCP policy:** method and tool deny/allow policy (`MCP-001`–`MCP-003`) and
  `Mcp-Method`/`Mcp-Name` header/body validation (`MCP-004`, including MCP
  base64 header values).
- **Modes:** enforce (block requests, redact/block responses) and observe
  (audit only; traffic unmodified), with request- and response-phase actions.
- **JSON-aware handling:** scans decoded JSON string values, normalizes
  whitespace and strips invisible Unicode for a second view, redacts response
  secrets span-by-span while preserving valid JSON, and replaces blocking
  LLM01 strings as a whole.
- **Observability:** `X-LLM-Guard-*` evidence headers, JSONL audit events that
  never include matched text or secrets, and Prometheus counters.

### LLM/MCP guardrail example

New runnable example at [`examples/llm-guard/`](../examples/llm-guard/README.md):
enforce (`:8100`), observe (`:8101`) and direct (`:8102`) listeners in front of
a deterministic Python-stdlib mock OpenAI-compatible backend and MCP endpoint
(`:9220`). It includes an 18-case matrix with 54 expectation checks, a browser
dashboard, manual chat/MCP playgrounds, audit logs, metrics, backend call
counters and an automated end-to-end probe:

```sh
make && make modules
sh examples/llm-guard/scripts/start.sh
sh examples/llm-guard/scripts/probe.sh
```

The lab is synthetic and deterministic: it never calls a real model or
executes real shell commands.

### Release bundles and artifacts

The 0.8.1 GitHub release carries 24 assets:

- 4 stripped Linux x86_64 binary variants: static mbedTLS 3.6.5, dynamic
  OpenSSL 3.0.13, dynamic OpenSSL 4.1.1, and dynamic OpenSSL 4.1.1 with zlib;
- 13 self-contained example bundles: `static-site`, `core-only`,
  `modular-static`, `embedded-waf`, `llm-guard`, `third-party-waf`,
  `pkcs11-hsm`, `tls-pq-demo`, `dict-delta-demo`, `zero-downtime-reload`,
  `web-app`, `api-gateway` and `reverse-proxy`;
- full and minimal `.deb` and `.rpm` packages (when packaging tools are
  available);
- `SHA256SUMS` covering archives and packages;
- `arremon-0.8.1-SBOM.json` and `arremon-0.8.1-SBOM.json.sha256` — combined
  CycloneDX SBOM for the release assets and its checksum sidecar.

Each bundle contains a preconfigured `arremon.conf`, bundled `arremon` binary
and start/stop scripts. See
[`docs/TESTING.md`](../docs/TESTING.md#release-verification) for release
verification details.

## Carried from 0.8

- Native module ABI v1.14 with crypto-provider key generation, public-key
  export, key-creation host APIs and administrative crypto commands.
- PKCS#11 module support for multi-token/slot key URIs, ECDSA P-256/384/521,
  RSA-2048/3072/4096 and ML-DSA-44/65/87; HSM-held TLS keys with external-key
  handshake offload on OpenSSL builds.
- ACME module support for multiple HTTP-01 jobs, HSM/provider CSR signing and
  valid-authorization reuse.
- Embedded `waf` module plus `modsecurity` and `coraza` bridges; examples for
  embedded WAF, third-party WAF, PKCS#11/HSM, TLS post-quantum demo, RFC 9842
  dictionary transport and zero-downtime reload.

## Fixes and docs

- Updated documentation, examples, CI, packaging scripts and tests for the
  Arremon rename.
- Added `llm_guard` documentation to [`docs/MODULES.md`](../docs/MODULES.md)
  and the example verification notes to [`docs/TESTING.md`](../docs/TESTING.md).

## Known limitations and honest notes

- `llm_guard` is a heuristic rule engine, not an ML classifier or a complete
  OWASP LLM Top 10 implementation. It does not replace model safety,
  authorization, least-privilege tools or output validation. MCP policy is not
  an OAuth/authorization server, and the example is not a multi-provider AI
  gateway router.
- Streaming response scanning is best-effort per chunk (regex rules,
  same-length masking or abort); full JSON-aware inspection and redaction apply
  to buffered, non-streaming responses.
- SoftHSM used in the PKCS#11/WAF examples is a PKCS#11 crypto simulator
  (software), not hardware. Arremon's OpenSSL PKCS#11 path targets market HSMs
  exposing a PKCS#11 shared library, such as Thales/SafeNet Luna, Bull/Eviden
  and Utimaco.
- The mbedTLS build does not provide ML-DSA, OCSP stapling, QUIC/HTTP3, ECH or
  server certificate compression; see the TLS backend matrix in
  [`README.md`](../README.md).
- No third-party security audit, commercial support, awards or user metrics
  are claimed.

## Links

- Release announcement: [`docs/launch/release-announcement-0.8.1.md`](../docs/launch/release-announcement-0.8.1.md)
- Changelog: [`CHANGELOG.md`](../CHANGELOG.md)
- Testing: [`docs/TESTING.md`](../docs/TESTING.md)
- Benchmarks: [`docs/BENCHMARKS.md`](../docs/BENCHMARKS.md)
- Full documentation index: [`README.md`](../README.md#documentation)
