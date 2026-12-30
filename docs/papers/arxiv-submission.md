# arXiv Submission Draft — Arremon

> **Status: NOT SUBMITTED.** This file is a preparation checklist and metadata draft only. No arXiv identifier has been assigned, and none should be cited or implied until the owner submits through an arXiv account and receives a real identifier.

## Suggested Title

**Arremon: A Compact Event-Driven Web Server and Reverse Proxy with a Stable Native Module ABI and Sandboxed WebAssembly Filters**

## Authors and Affiliations (Placeholders — Fill by Owner)

- `[AUTHOR 1 FULL NAME — FILL BY OWNER]`, `[AFFILIATION — FILL BY OWNER]`, `[EMAIL — FILL BY OWNER]`, ORCID: `[ORCID OR "none" — FILL BY OWNER]`
- `[AUTHOR 2 FULL NAME — FILL BY OWNER]`, `[AFFILIATION — FILL BY OWNER]`, `[EMAIL — FILL BY OWNER]`, ORCID: `[ORCID OR "none" — FILL BY OWNER]`

Add or remove author entries as appropriate. Do not submit placeholder text. Confirm the final author order, spelling, affiliations and contact emails with every listed author before submission.

## Abstract (Draft)

Arremon is a compact, event-driven web server and reverse proxy written in C11 for Linux. It combines bounded HTTP/1.1, HTTP/2 and HTTP/3/QUIC processing, TLS 1.2/1.3, static file delivery, reverse proxy and FastCGI offload, WebSocket and SSE streaming, an API gateway, runtime control, zero-downtime configuration reloads and an optional module system in a single native binary without an application runtime dependency. The core remains small and predictable: optional capabilities such as WAF inspection, LLM/MCP guardrails, ACME issuance, OpenID Connect, LDAP, secret providers, third-party WAF bridges and WebAssembly filters are loaded as modules. Native modules compile against a versioned, append-only C ABI, while untrusted request logic can run in a capability-restricted WebAssembly host or an external authorization sidecar. An all-worker staged transaction coordinates configuration and module generations without dropping active connections, and a shared-memory control block supports cross-worker limits, metrics, rate limiting and module state. External TLS keys can be held in PKCS#11 tokens, with handshake offload on OpenSSL builds. The paper describes the architecture, trust boundaries, extension interfaces, operational model and verification methodology at version 0.8.1, and summarises the evaluation data documented in the project's benchmark report without introducing new measurements.

## Suggested Categories

| Field | Suggestion | Notes |
|---|---|---|
| Primary | `cs.NW` (Networking and Internet Architecture) | Core contribution: web server, proxy, HTTP/2, HTTP/3/QUIC, TLS |
| Cross-list | `cs.CR` (Cryptography and Security) | Security architecture, PKCS#11/HSM, module/WASM trust model |
| Cross-list | `cs.PL` (Programming Languages) | Stable C ABI, provider interfaces, WebAssembly component host |
| Optional cross-list | `cs.SE` (Software Engineering) | Testing, release verification and artifact methodology |

Use no more than the arXiv form permits; the owner should confirm category availability and cross-listing rules at submission time.

## Comments Field (Draft)

> Technical report / system description for Arremon 0.8.1 (22 examples, optional native modules and WebAssembly filters). Source code, documentation and artifact appendix: https://github.com/Sean-Khorasani/Arremon (Apache-2.0). Companion files: whitepaper, security whitepaper, ABI/WASM paper and artifact appendix.

Update the exact page count, figure/table count and companion-file description after PDF generation. Do not include a fabricated arXiv identifier or claiming acceptance at any venue.

## License and Artifact Note

- **Paper licence:** the owner must choose an arXiv licence during submission. A common choice for open technical reports is CC BY 4.0; the repository's source code remains under Apache-2.0 (see [`LICENSE`](../../LICENSE)). State any licence choice explicitly in the submission metadata; this draft does not select one on the owner's behalf.
- **Artifact:** the artifact is the Arremon 0.8.1 source tree at <https://github.com/Sean-Khorasani/Arremon>, with build/test instructions in [`artifact-appendix.md`](artifact-appendix.md). The code is Apache-2.0; vendored mbedTLS is also Apache-2.0. Some optional modules/examples depend on separately licensed system libraries or tools (for example OpenSSL, PCRE2, ModSecurity, Coraza, Rust/wasmtime tooling, or a PKCS#11 provider) that are not relicensed by this repository.
- **Naming note:** Arremon 0.8.1 is the first release under the Arremon name; earlier releases used the name Minnow. Keep this distinction consistent in the abstract, metadata and any accompanying DOI/artifact statement.
- **Companion papers:** this directory also contains [`whitepaper.md`](whitepaper.md), [`security-whitepaper.md`](security-whitepaper.md), [`abi-wasm-paper.md`](abi-wasm-paper.md) and [`artifact-appendix.md`](artifact-appendix.md). They may be submitted separately or combined; ensure metadata and claims remain consistent if they are revised independently.

## Pre-Submission Checklist (Owner Action Required)

1. **Account and authority:** the owner must submit through their own arXiv account and accept arXiv's terms. This draft cannot submit on the owner's behalf. Check whether endorsement is required for the selected categories.
2. **Fill placeholders:** replace every `[FILL BY OWNER]` field in the title block/author list; remove unused author entries; verify affiliations, emails and ORCIDs.
3. **Choose licence:** select the arXiv licence explicitly and record the choice. Confirm it is compatible with any prior distribution of the paper.
4. **Finalise metadata:** title, abstract (plain text, no Markdown), categories, cross-lists, comments, DOI/journal reference if any, and keywords. Do not add a fabricated arXiv ID, DOI or venue.
5. **Generate and check PDF:** convert the Markdown with the owner's preferred pandoc/Chrome toolchain; check fonts, tables, code blocks, page breaks, hyperlinks and metadata. Verify the abstract length and special-character handling in arXiv's form.
6. **Verify technical accuracy:** re-check version numbers, ABI revision (`MF_ABI_MAJOR 1`, `MF_ABI_MINOR 14`), feature statements, security claims and every quoted benchmark figure against [`docs/BENCHMARKS.md`](../BENCHMARKS.md). Do not present documented figures as new measurements without re-running the harness.
7. **Verify links:** ensure all relative links in the submitted source resolve in the repository and that external URLs (repository, RFCs, security advisory page) are correct. Replace relative links with stable public URLs in the PDF if readers will not have the repository tree.
8. **Check sensitive content:** confirm no secrets, private keys, PINs, internal hostnames, personal emails beyond the intended author contacts, or placeholder text remain. Review example references to SoftHSM (a PKCS#11 crypto simulator, not hardware) and market HSM names for accuracy.
9. **State artifact status:** confirm the repository tag/commit corresponds to version 0.8.1 and that [`artifact-appendix.md`](artifact-appendix.md) commands still work on a clean checkout.
10. **Submit and record:** after submission, record the real arXiv identifier, submission date, version history and licence. Update the repository and papers only with the actual identifier.

## Owner Sign-Off Notes

- Chosen title: `[FILL BY OWNER]`
- Final author list confirmed: `[ ]`
- Licence selected: `[FILL BY OWNER]`
- Categories confirmed: `[FILL BY OWNER]`
- PDF generated and checked: `[ ]`
- Actual submission date / arXiv ID: `[FILL ONLY AFTER SUBMISSION]`
