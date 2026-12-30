---
title: "Arremon Security Architecture and Threat Model"
subtitle: "Security Whitepaper — Arremon 0.8.1"
date: "December 2026"
---

# Arremon Security Architecture and Threat Model

**Security Whitepaper — Arremon 0.8.1**  
Project: Arremon · Repository: <https://github.com/Sean-Khorasani/Arremon> · Policy: [`SECURITY.md`](../../SECURITY.md)

## Abstract

This paper describes the security architecture, trust boundaries and verification practices of Arremon 0.8.1, a Linux C11 web server and reverse proxy built on bounded parsing, fail-closed configuration, master/worker isolation, explicit native-module trust, a capability-restricted WebAssembly host and PKCS#11 external-key TLS. It covers request smuggling, gateway controls, module integrity, sandbox limits, key custody, supply chain, audit/observability and testing using documented controls; not an independent audit or formal verification.

## 1. Assets and Trust Boundaries

Critical assets include TLS private keys/certificates; API keys, HMAC secrets, admin tokens and module secrets (HSM PINs, LDAP passwords, Vault tokens); configuration, module binaries and manifests; request/response data; logs and metrics; and availability. Filesystem permissions on configuration, trust keys, module directories, key material and the admin socket are therefore security-critical.

| Boundary | Trusted side | Less-trusted side | Controls |
|---|---|---|---|
| Network edge | Arremon listeners | Clients and malformed HTTP | Bounded parsing, framing checks, limits, timeouts, TLS validation |
| Master/worker | Master supervision | Worker handling and modules | Master never loads module code; workers fork and drop privileges/chroot; crash isolation |
| Native module | Core and operator modules | Third-party shared libraries | Manifest hash, optional Ed25519 signature, content-addressed copy, `RTLD_NOW \| RTLD_LOCAL` |
| WASM guest | Host and operator | Guest filter logic | Deny-by-default capabilities, fuel/memory/time limits, empty WASI context |
| Key custody | Token/HSM | Server process and disk | PKCS#11 provider operations; private key never exported to worker or files |
| Admin plane | Local operator/CLI | Other local users or remote attackers | Mode-0600 Unix socket, optional `admin_token` (constant-time), privilege drop |
| Supply chain | Maintainer/release builder | Downloads and dependencies | Checksums, signed manifests, SBOM, OSV scan, CI |

The model assumes the kernel, root account and filesystem permissions are uncompromised. Native modules are trusted worker-privileged code; WebAssembly and `extproc` serve less-trusted logic. Arremon does not defend against a local attacker controlling the worker account, a compromised TLS library/kernel, or volumetric exhaustion beyond configured limits.

## 2. Bounded Parsing and Request-Smuggling Defences

Parsing is incremental and bounded by `max_header` (default 16 KiB), `max_body`, protocol header-list limits and timeouts (`header_timeout`, `body_timeout`, `keepalive_timeout`, `send_timeout`). Before routing or modules, the core validates HTTP/1.1 request lines/headers, chunked encoding and trailers, duplicate or ambiguous framing, HTTP/2 frame/header rules and HTTP/3/QUIC state. Documented behaviour includes HTTP 400 and connection close for TE+CL conflicts, duplicate `Transfer-Encoding`, comma-separated TE lists and forbidden trailers, and 501 for non-chunked transfer codings. Regression cases such as `te-cl-smuggling-400-and-close`, `duplicate-transfer-encoding-400`, `transfer-encoding-list-400` and `chunked-forbidden-trailer-400` appear in [`test/upload_cache_probe.py`](../../test/upload_cache_probe.py) and the main suite. Malformed, duplicate or conflicting backend framing returns 502 rather than being relayed.

## 3. Gateway, Authentication and Guardrails

The API gateway provides API-key authentication (up to 16 keys, environment expansion), token-bucket limits per IP/API-key/client and optional route limits, HMAC-SHA256 signing with a skew window and bounded shared replay cache, and header/body transforms. Bounded route rate-limit buckets fail open on exhaustion, while the replay cache has finite FIFO capacity across the skew window; these are availability trade-offs rather than absolute guarantees. Secrets are omitted from `--dump-config` and not logged.

Optional modules provide Basic auth, OIDC/JWT bearer validation and browser Authorization Code + PKCE login with encrypted cookies and server-side one-time state, LDAP/Active Directory checks, forward-auth (`extproc`) and shared rate limiting. Treat these as trusted native policy modules. The `llm_guard` module implements heuristic OWASP LLM01/LLM02 guardrails and MCP policy: it scans decoded/normalised JSON, checks hidden Unicode and base64 prompts, and masks spans while preserving valid JSON. It is not an ML classifier or complete LLM security suite; heuristic bypasses are outside its enforcement guarantee unless a stated invariant such as valid JSON after redaction breaks. WAF modules (`waf`, optional `modsecurity`/`coraza` bridges) augment rather than replace patched backends and least privilege.

## 4. Native Module Trust and Manifest Verification

Native modules load only after `fork()` in workers; the master coordinates reloads without executing module code. Libraries are found via `module_dir`/defaults and verified against a sibling `.manifest` with `name=` and `sha256=`, optionally `sig=ed25519:<base64>` and `key_id=`. Signatures cover `name=<name>\nsha256=<sha256 hex>\n` and are created by [`scripts/sign_module_manifest.sh`](../../scripts/sign_module_manifest.sh). Trust keys come from `module_trust_dir`, `$MF_MODULE_TRUST_DIR` and `/etc/arremon/trusted-keys.d`. Invalid signatures are always rejected; `require_signed_modules 1` rejects unsigned hash-only manifests, and `allow_unsigned_modules 1` is a development-only override. Verified libraries are copied to a content-addressed path before `dlopen` with `RTLD_NOW | RTLD_LOCAL`, so replacing the source cannot alter a loaded generation. A crash affects one worker, which the master restarts.

Native modules still run with worker privileges and can bypass core controls if malicious or memory-unsafe. Use signed manifests, root-owned module directories, minimal module sets, privilege drop/chroot and separate secrets; put untrusted logic in WebAssembly or a sidecar. Module blocks are opaque to the parser and omitted from `--dump-config`, but the configuration file must be protected. `arremon -t` validates before deployment, and reload failures keep the previous generation active.

## 5. WebAssembly Sandbox and Capability Controls

The optional `wasm` module hosts guests via a dependency-free WebAssembly 1.0 MVP-subset interpreter, a WASI 0.3 Component Model backend (optional wasmtime 49 helper), or a Proxy-Wasm ABI v0.2.x adapter. Capabilities are deny-by-default: `request_headers`, `request_body`, `respond`, `response_headers`, `response_body`, `kv`, `log`, `time`, `metrics` and `async` must be explicitly allowed; denied calls return failure values rather than trapping. Guests are bounded by fuel, memory pages (default 32 pages / 2 MiB), artifact size, component timeout, per-site instance pools and checked host-call pointers. WASI contexts grant no filesystem preopens, environment, arguments or network by default. Traps, out-of-bounds accesses, fuel exhaustion and timeouts become HTTP 500 or stream denial with a warning; poisoned pool slots are discarded. The interpreter rejects floats, tables/`call_indirect`, bulk memory, SIMD, threads and non-function imports; Proxy-Wasm Envoy-only features are fail-closed stubs.

Caveats: the `wasm` module is native and needs a trusted, preferably signed install; `.cwasm` AOT artifacts are native code and not independently sandbox-verifiable, so only trusted cache paths should be used; granted capabilities can expose headers or KV data; and resource bugs can still cause denial of service within budgets. The interpreter is a strict subset; richer guests need the wasmtime helper.

## 6. TLS, PKI, PKCS#11 and Key Custody

TLS material fails closed: invalid certificates, keys, CRLs, client-CA bundles or OCSP responses prevent activation or reject connections. Controls include TLS 1.2/1.3 policy, SNI, ALPN, mTLS with CRL, OCSP stapling (OpenSSL), resumption, certificate compression, ECH and ML-KEM/ML-DSA by backend capability. ACME supports HTTP-01 only (not DNS-01/TLS-ALPN-01), with challenge serving, certificate mtime watching, zero-downtime reloads and an optional renewal hook.

The `pkcs11` module is a generic crypto provider over PKCS#11 tokens. Key URIs select token/slot and object (`token=`, `slot=`, `slot_id=`, `id=`, `label=`, `object=`); operations include RSA/ECDSA signing, random, key generation, public-key export and ML-DSA where supported. On OpenSSL builds, TLS listeners using `tls_key pkcs11:...` sign handshakes through the provider so private keys never leave the token; failures abort the handshake rather than falling back to software keys. With offload, provider callbacks can run on worker threads, must synchronise shared state, and are protected by generation pinning; external-key QUIC handshakes remain synchronous. Protect configuration, `pin_file` and PINs, and use dedicated tokens.

The bundled lab uses SoftHSM, a PKCS#11 crypto simulator, not hardware; it stores software keys on the host filesystem for development/CI only. Production should use market HSMs exposing PKCS#11 shared libraries, such as SafeNet/Gemalto Luna, Bull/Eviden and Utimaco devices (among others). Even with an HSM, workers handle plaintext traffic and authorised signatures; an HSM protects key confidentiality/non-exportability, not a fully compromised host.

## 7. Supply Chain, Packaging and SBOM

The repository vendors mbedTLS 3.6.5 (Apache-2.0) and can build against system/custom OpenSSL; modules have individual dependencies (PCRE2, OpenSSL, or runtime `dlopen` of ModSecurity/Coraza/Brotli/Zstd/LDAP). [`scripts/build_releases.sh`](../../scripts/build_releases.sh) builds four stripped binary variants, thirteen example bundles, zips, full/minimal `.deb`/`.rpm` packages where tools exist, and `SHA256SUMS`; [`scripts/generate_sbom.sh`](../../scripts/generate_sbom.sh) writes a CycloneDX-style JSON SBOM with binary/library/module hashes and optional key metadata. Manifests can be Ed25519-signed with OpenSSL 3+. The QA runner calls [`test/dependency_scan.py`](../../test/dependency_scan.py), querying OSV for vendored mbedTLS, OpenSSL and pinned Python requirements (offline mode skips the lookup). CI runs mbedTLS/OpenSSL builds, tests, static analysis, ASan/UBSan, fuzzing and a wasmtime job. The project does not document reproducible-build attestation, a transparency log or independent audit. `SHA256SUMS` protects integrity only when obtained over a trusted channel; verify hashes/signatures out of band, pin module trust keys and rebuild from source when required. Third-party library patching remains the deployer's responsibility.

## 8. Audit, Logging, Metrics and Testing

Access logs support `common` and JSON with escaping against header injection; file writes use a bounded asynchronous queue. Modules append JSONL audit records via `audit_event`. WAF and `llm_guard` events record rule/category/scope/action and omit matched secret/PII text; the LLM example probe verifies audit files contain no synthetic secrets or private-key material. Shared `metric_*` series appear as `arremon_module_*` on `metrics_path`; health endpoints reflect pause/drain. Logs, audits and metrics remain sensitive and must be access-controlled; audit files are not tamper-proof against a privileged local attacker.

Verification includes the main integration suite (framing/smuggling, limits, TLS/mTLS/CRL/OCSP, gateway, admin control, privilege drop/chroot), module probes (ABI, manifests, reload transactions, async timeouts, PKCS#11/SoftHSM, external-key TLS, offload, kTLS, WASM, ACME), ASan/UBSan fuzz-lite, libFuzzer/AFL++, Hypothesis property tests, Clang Static Analyzer (zero warnings), Valgrind and ThreadSanitizer checks. `make test-hardening`, `test/asan_probe.sh`, `test/static_analysis.sh`, `test/run_qa.sh` and GitHub Actions coordinate them; missing tools report skips. CI fuzzing is short, and no formal proof or third-party penetration test is claimed.

## 9. Vulnerability Reporting and Limitations

[`SECURITY.md`](../../SECURITY.md) lists supported versions (0.8.x), in-scope components (core, first-party modules, public ABI, packaging, safe-default examples) and out-of-scope items (upstream dependency bugs, intentionally vulnerable labs, volumetric DoS, heuristic `llm_guard` bypasses without an enforcement break). Suspected vulnerabilities should **not** be filed as public issues. Use GitHub private vulnerability reporting at <https://github.com/Sean-Khorasani/Arremon/security/advisories/new>; if unavailable, open a minimal public issue requesting a private channel without exploit details. Reports should include version/commit, TLS backend, platform, build flags and redacted configuration, a minimal reproduction, impact and affected component.

Residual risks: Arremon is pre-1.0; native modules and the kernel/TLS stack are trusted; bounded rate-limit/replay tables fail open on exhaustion; streaming responses are not fully buffered; HTTP/3 and post-quantum features depend on the OpenSSL build (mbedTLS lacks ML-DSA, OCSP stapling, QUIC/HTTP/3, ECH and certificate compression); external-key QUIC handshakes are synchronous; HSM custody depends on token configuration and PIN handling. Intentionally vulnerable example apps and the SoftHSM simulator are local labs only and must never be exposed to untrusted networks. Hardening should include TLS everywhere, `require_signed_modules 1`, minimal capabilities/modules, worker privilege drop/chroot, protected config/keys, authenticated admin access, tested key backups and monitoring. Independent review and longer fuzzing remain future work.

## References

- [`SECURITY.md`](../../SECURITY.md); [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md), [`docs/OPERATIONS.md`](../OPERATIONS.md), [`docs/CONFIG.md`](../CONFIG.md), [`docs/MODULES.md`](../MODULES.md), [`docs/ABI.md`](../ABI.md), [`docs/WASM.md`](../WASM.md), [`docs/TESTING.md`](../TESTING.md)
- [`examples/llm-guard/README.md`](../../examples/llm-guard/README.md), [`examples/pkcs11-hsm/README.md`](../../examples/pkcs11-hsm/README.md); RFC 9112/9113/9114/9000/8446/8555; OASIS PKCS#11; OWASP LLM Top 10
