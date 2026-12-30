#!/bin/sh
# Build a yum/dnf repository from release .rpm packages using createrepo_c.
# Usage: sh scripts/build_rpm_repo.sh [rpm-dir] [output-dir]
# Env: RPM_SIGN_KEY=<gpg key id> to sign packages first (uses rpmsign, optional)
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PKG_DIR=${1:-$ROOT/release/linux-x86_64/packages}
OUT=${2:-$ROOT/release/repo/rpm}
command -v createrepo_c >/dev/null 2>&1 || { echo "createrepo_c not found (install createrepo_c)" >&2; exit 2; }
[ -d "$PKG_DIR" ] || { echo "packages dir not found: $PKG_DIR" >&2; exit 1; }
rm -rf "$OUT"; mkdir -p "$OUT"
cp "$PKG_DIR"/*.rpm "$OUT"/
if [ -n "${RPM_SIGN_KEY:-}" ]; then
    command -v rpmsign >/dev/null 2>&1 || { echo "RPM_SIGN_KEY set but rpmsign missing" >&2; exit 2; }
    for f in "$OUT"/*.rpm; do
        rpmsign --addsign --define "_gpg_name $RPM_SIGN_KEY" "$f"
    done
fi
createrepo_c "$OUT"
if [ -n "${RPM_SIGN_KEY:-}" ]; then gpgcheck=1; else gpgcheck=0; fi
echo "rpm repo built: $OUT"
printf '[arremon]\nname=Arremon\nbaseurl=file://%s\nenabled=1\ngpgcheck=%s\n' "$OUT" "$gpgcheck"
