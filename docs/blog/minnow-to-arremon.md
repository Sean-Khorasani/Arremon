---
title: "From Minnow to Arremon: what changed in the rename"
date: 2026-12-27
summary: Arremon 0.8.1 renames the project, binary, configuration, headers, modules, and packages formerly called Minnow—here is what moves and what stays compatible.
tags: [arremon, rename, migration, release]
---

Arremon 0.8.1 is the first release published under the Arremon name. The project was previously called Minnow; the rename is intentionally broad on user-facing surfaces and conservative in places where compatibility matters. This post explains what changed, what did not, and what operators need to update.

## What was renamed

The rename covers the deliverable surfaces, not just the project title:

- the executable is `arremon` and the default configuration file is `arremon.conf`;
- public module headers live under `include/arremon/`;
- module shared libraries are named `libarremon_mod_<name>.so` (with sibling `.manifest` files), and installed modules go under `/usr/lib/arremon/modules` on packaged installs;
- the systemd unit, packages, documentation, examples, tests, and release bundles use the Arremon name;
- the GitHub repository moved to <https://github.com/Sean-Khorasani/Arremon>; GitHub redirects the old repository URLs, and v0.8.1 is the first release published under the new name.

If you manage deployments with scripts, config paths, unit names, or package names, update those references. The examples and scripts in this repository already use the new paths; example scripts honor `ARREMON_BIN` (and several honor `ARREMON_MODULE_DIR`), while some lower-level module search and runtime settings still read the `MF_`-prefixed variables described below.

## What stayed compatible

The rename is not a protocol or configuration syntax break. The server architecture, configuration language, reload transaction semantics, and major module ABI remain the same. The current ABI is still major version 1, minor version 14 (`MF_ABI_MAJOR 1`, `MF_ABI_MINOR 14`), with the entry point `mf_module_entry_v1` and public headers in `include/arremon/` (`abi.h`, `module.h`, `host.h`, `http.h`, `config.h`, `crypto.h`, `protocol.h`, `observability.h`). Minor revisions remain append-only.

Some identifiers retain their historical `mf_` or `MF_` prefixes in 0.8.1. Public ABI types and functions still use `mf_` (for example `mf_host_api`, `mf_module_desc`, `mf_status`, `MF_FLOW_PAUSE`). Environment variables such as `MF_MODULE_DIR`, `MF_MODULE_TRUST_DIR`, `MFWS_ADMIN`, and `MF_ADMIN_TOKEN` still read their existing names, and the default admin socket remains `/tmp/mfws-admin-<uid>.sock`. The configuration directive names and module block syntax are unchanged. The changelog points to `docs/MIGRATION-MINNOW.md` for migration notes; if that file is not present in your checkout, the rename summary in [`CHANGELOG.md`](../../CHANGELOG.md) and the references below are authoritative for what shipped in 0.8.1.

## Updating native modules

The big practical change is for out-of-tree native modules. Rebuild them against the current public headers in `include/arremon/` using the documented contract:

```sh
cc -O2 -fPIC -fvisibility=hidden -Iinclude -shared \
   -Wl,-z,now -Wl,-z,relro -o libarremon_mod_foo.so foo.c
printf 'name=foo\nsha256=%s\n' \
   "$(sha256sum libarremon_mod_foo.so | cut -d' ' -f1)" \
   > libarremon_mod_foo.so.manifest
```

Manifest contents still use `name=` and `sha256=` (and optional `sig=ed25519:...` / `key_id=`). Update `module_dir` paths and any script that copies `libarremon_mod_*.so` files to the new `libarremon_mod_<name>.so` naming. If you sign manifests, the signature covers the canonical payload `name=<name>\nsha256=<sha256 hex>\n`; re-sign after rebuilding. Trust stores move to whatever directory you configure with `module_trust_dir` (the default is `/etc/arremon/trusted-keys.d`), and the prebuilt first-party modules installed by packages or release bundles are already rebuilt and named for Arremon.

Old and new libraries do not mix in one process directory: the loader resolves `libarremon_mod_<name>.so`, `<name>.so`, `lib<name>.so`, or `<name>/<name>.so` within the configured search path. Remove stale Minnow-era libraries and manifests from deployment directories so the loader cannot pick an unintended file. This matters most with `allow_unsigned_modules 0` (the default), where a mismatched or missing manifest fails configuration compile.

## Deployment checklist

- Install the `arremon` binary and `arremon.conf`; update unit files, package pins, logrotate entries, and monitoring paths.
- Move certificates, roots, and module directories if your tooling hard-coded `minnow` paths, then run `arremon -t /etc/arremon/arremon.conf` before restarting.
- Update any references to `libminnow_mod_*` / `minnow.conf` in scripts, containers, and build pipelines.
- Keep using `MF_MODULE_DIR`, `MF_MODULE_TRUST_DIR`, `MFWS_ADMIN`, and `MF_ADMIN_TOKEN` where configured; renaming those variables is not required in 0.8.1.
- Check example start scripts and release bundles; they use `arremon` paths and are safe to re-run after updating your `ARREMON_BIN`.

## Also new in 0.8.1

The rename release is not only cosmetic. 0.8.1 adds the native `llm_guard` module for OWASP LLM01/LLM02 checks and MCP policy, ships the `examples/llm-guard/` lab, and updates the module ABI surface from 0.8 (v1.14 adds crypto-provider key generation, public-key export, key-creation host APIs, and admin `crypto keygen`/`public-key`/`sign-hex`/`verify-hex`). See the [LLM/MCP guardrail post](llm-mcp-guardrail.md) for that module, [`docs/ABI.md`](../ABI.md) for the ABI contract, [`docs/MODULES.md`](../MODULES.md) for module configuration and the catalog, and [`examples/README.md`](../../examples/README.md) for the renamed examples.
