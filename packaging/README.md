# Arremon Packaging Recipes

This directory contains packaging recipes for channels beyond the release
archives, Debian/RPM packages and Docker images built by
[`scripts/build_releases.sh`](../scripts/build_releases.sh) and
[`scripts/docker_smoke.sh`](../scripts/docker_smoke.sh).

| Directory | Channel | Status |
|---|---|---|
| `homebrew/` | Homebrew tap/formula (Linux) | Recipe provided; validate in a Linuxbrew environment |
| `aur/` | Arch User Repository (`PKGBUILD` + `.SRCINFO`) | Recipe provided; validate with `makepkg` before submitting |
| `alpine/` | Alpine Linux `APKBUILD` | Experimental; musl/Alpine build not validated in CI |
| `nix/` + root `flake.nix` | Nix flake/package | Recipe provided; validate with `nix build` |
| `snap/` | Snapcraft | Experimental manifest; not published |
| `flatpak/` | Flatpak manifest | Experimental manifest; not published |

All recipes target Arremon **0.8.1** and the GitHub tag archive
`https://github.com/Sean-Khorasani/Arremon/archive/refs/tags/v0.8.1.tar.gz`
`sha256: c18b37e98c99c0e4c840b054b3788cb0c4454230aaa7fa3d36e61118ca075a17`,
`sha512: 69e76b90007eca51ac55cb003ad72227f5d8181d24939639fcddc1b34bd68877e06cafe768cc5bfc2743964436751589495b1cb395e7be1b9b48ae9fc8f1d3cb`.

## Build/install from source

```sh
make -j"$(nproc)"
make -j"$(nproc)" modules        # optional modules (needs libssl-dev, libpcre2-dev on Debian)
sudo make install PREFIX=/usr/local
```

`make install` places the binary in `$(PREFIX)/bin/arremon`, config in
`$(PREFIX)/etc/arremon/arremon.conf`, modules in
`$(PREFIX)/lib/arremon/modules/`, public headers in
`$(PREFIX)/include/arremon/` and documentation in `$(PREFIX)/share/doc/arremon/`.

## Local apt/yum repositories

- `scripts/build_apt_repo.sh` builds a flat `dists/stable/main/binary-amd64`
  apt repository from `release/linux-x86_64/packages/*.deb` using
  `dpkg-scanpackages` and `gzip`; set `APT_SIGN_KEY` to sign `Release`.
- `scripts/build_rpm_repo.sh` builds a yum/dnf repository with
  `createrepo_c` from `release/linux-x86_64/packages/*.rpm`; set
  `RPM_SIGN_KEY` to sign packages before metadata generation.

Generated repository output is not committed. See
[`docs/DOCKER.md`](../docs/DOCKER.md) for containers, and the root
`CHANGELOG.md` / release notes for verified release artifacts.

## Verification

```sh
sh scripts/verify_release.sh release
```

Before publishing any third-party recipe (AUR, Homebrew, Alpine, Nix, Snap,
Flatpak, distro repos), build and install it in a clean environment and check
`arremon --version`, `arremon -t arremon.conf`, the man page and (if modules
are packaged) `MF_MODULE_DIR` lookup.
