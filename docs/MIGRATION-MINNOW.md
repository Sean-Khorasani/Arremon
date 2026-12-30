# Migrating from Minnow to Arremon

The project formerly named Minnow was renamed to Arremon. Version 0.8.1 is
the first release published under the Arremon name and carries the 0.8 feature
set (WAF, PKCS#11/HSM, ACME, WebAssembly and protocol work) with the renamed
binary, paths, packages and documentation. The canonical repository is
<https://github.com/Sean-Khorasani/Arremon>.

GitHub redirects old repository URLs after a rename, but update Git remotes,
submodules, CI checkout URLs, package metadata and documentation links
explicitly. Redirects are a convenience and can stop working if the old
repository name is reused:

```sh
git remote set-url origin https://github.com/Sean-Khorasani/Arremon.git
```

Configuration syntax, module names and most runtime interfaces were not
redesigned; the main work is updating names, paths, build scripts, monitoring
queries and compiled native modules. See [CONFIG.md](CONFIG.md) and
[MODULES.md](MODULES.md) for the current reference.

## Rename map

| Item | Before (Minnow) | After (Arremon) |
|---|---|---|
| Binary | `minnow` | `arremon` |
| Default config | `minnow.conf` | `arremon.conf` |
| Installed config | `/etc/minnow/minnow.conf` | `/etc/arremon/arremon.conf` |
| Public headers | `include/minnow/*.h` | `include/arremon/*.h` |
| Header includes/guards | `<minnow/abi.h>`, `MINNOW_*` | `<arremon/abi.h>`, `ARREMON_*` |
| Module libraries | `libminnow_mod_<name>.so` | `libarremon_mod_<name>.so` |
| Module install dir | `/usr/lib/minnow/modules` | `/usr/lib/arremon/modules` |
| Header install dir | `/usr/include/minnow` | `/usr/include/arremon` |
| Documentation dir | `/usr/share/doc/minnow` | `/usr/share/doc/arremon` |
| Systemd unit | `scripts/minnow.service` | `scripts/arremon.service` |
| Man page | `man/minnow.8` | `man/arremon.8` |
| Packages | `minnow`, `minnow-minimal` | `arremon`, `arremon-minimal` |
| Prometheus metrics | `minnow_*`, `minnow_module_*` | `arremon_*`, `arremon_module_*` |
| Build/script variables | `MINNOW_VARIANT`, `MINNOW_BIN`, `MINNOW_MODULES_DIR`, `MINNOW_WASMTIME_LIB`, `MINNOW_THIRD_PARTY_LIBDIR` | `ARREMON_VARIANT`, `ARREMON_BIN`, `ARREMON_MODULES_DIR`, `ARREMON_WASMTIME_LIB`, `ARREMON_THIRD_PARTY_LIBDIR` |

The default configuration, manual page and packaging artifacts are listed in
the [README](../README.md). The repository systemd unit is
[`scripts/arremon.service`](../scripts/arremon.service); if you copied the old
unit, update `Description`, `ExecStart` and `/etc/arremon/arremon.conf`.
HSM-backed TLS uses PKCS#11 external keys on OpenSSL builds; Arremon works
with HSMs exposing PKCS#11 shared libraries (SafeNet/Gemalto Luna,
Bull/Eviden, Utimaco, etc.).

## What did not change

- Core configuration syntax, directive names, `server { ... }` structure and
  `module <name> { ... }` blocks are unchanged. Rename the file and update
  absolute paths inside it.
- The native module ABI remains the v1 `mf_*` symbol family; module names and
  the manifest `name=` value are unchanged. However, public header paths and
  include guards changed, so native modules must be rebuilt and re-manifested.
- Runtime environment variables with the `MF_`/`MFWS_` prefix were retained:
  `MF_MODULE_DIR`, `MF_MODULE_TRUST_DIR`, `MF_ADMIN_TOKEN`, `MFWS_ADMIN` and
  the `MF_ACME_*` helpers. The default admin socket path also remains
  `/tmp/mfws-admin-<uid>.sock`.
- TLS backends, protocol capabilities and scope limits are the same as the
  0.8 feature set; review the release notes in [CHANGELOG.md](../CHANGELOG.md)
  and the current [README](../README.md) for capabilities and constraints.

## Version 0.8.1

Version 0.8.1 bumps the version string and release tooling after the rename.
Release artifacts use `arremon-0.8.1-*` names for binary archives, example
bundles and packages:

- `arremon` (full package) installs `/usr/bin/arremon`,
  `/etc/arremon/arremon.conf`, the manual page, modules, manifests and public
  headers.
- `arremon-minimal` installs the core binary, default configuration and manual
  page.
- The repository release build produces Linux x86_64 variants (mbedTLS static,
  OpenSSL 3.x, OpenSSL 4.x and OpenSSL 4.x with zlib) and self-contained
  example bundles; see the [README](../README.md) for the current catalog and
  [docs/TESTING.md](TESTING.md) for release verification.

Version output, logs and packaging now say `arremon`; check log parsers that
match the old name.

## Migration checklist

1. **Back up** the old binary, `/etc/minnow/minnow.conf`, systemd unit, native
   modules/manifests and any scripts. Record `minnow --version` and keep a
   rollback path.
2. **Build or install Arremon 0.8.1.** Build the core with `make` (or the
   OpenSSL backend with `make TLS_BACKEND=openssl`) and optional modules with
   `make modules`, or install the `arremon`/`arremon-minimal` package.
3. **Move the configuration** to `/etc/arremon/arremon.conf` (or another
   explicit path) and update absolute paths: `root`, TLS certificate/key/CRL
   files, `module_dir` (`/usr/lib/arremon/modules` by default),
   `module_trust_dir` (`/etc/arremon/trusted-keys.d`), module rules files,
   admin socket and log paths, and any `include` files.
4. **Update service supervision.** Stop the old service, install a unit based
   on [scripts/arremon.service](../scripts/arremon.service), run
   `systemctl daemon-reload`, and start `arremon`. Verify with
   `systemctl status` and the admin socket (`arremon --admin <socket> ping`).
5. **Rebuild native modules.** Change includes from `<minnow/...>` to
   `<arremon/...>`, account for renamed `MINNOW_*` header guards, build against
   `include/arremon/`, install `libarremon_mod_<name>.so`, and regenerate the
   sibling `.manifest` with `make modules` (or `scripts/sign_module_manifest.sh`
   if you sign manifests). Update `module_dir`/`MF_MODULE_DIR` accordingly.
6. **Update scripts and CI.** Replace `minnow`/`minnow.conf` references,
   rename `MINNOW_*` build variables, and update example helper variables such
   as `ARREMON_BIN`. Keep `MF_*`/`MFWS_*` environment names unchanged.
7. **Update monitoring and alerts.** Rename Prometheus queries, dashboards and
   alerts from `minnow_*`/`minnow_module_*` to `arremon_*`/`arremon_module_*`
   (for example `minnow_up` to `arremon_up` and
   `minnow_module_waf_blocked_total` to
   `arremon_module_waf_blocked_total`).
8. **Validate before cutover.** Run
   `arremon -t /etc/arremon/arremon.conf` (with modules installed), inspect
   `arremon --dump-config`, start on a test port, exercise static, proxy,
   FastCGI, TLS and module routes, then test `arremon reload`. Configuration
   and module errors fail closed; do not deploy a config that fails validation.
9. **Update documentation links** and Git URLs, then remove old packages,
   modules and sockets only after the new service is verified.

A direct in-place binary swap should be treated as a restart: stop the old
process, start `arremon`, and avoid mixing old `libminnow_mod_*.so` files with
the new binary. The examples under [`examples/`](../examples/README.md) have
been updated to Arremon names and are a good source of working configurations.
