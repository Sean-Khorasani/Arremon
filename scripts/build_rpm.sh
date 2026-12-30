#!/bin/bash
# Build an .rpm package for Arremon (requires rpmbuild).
# Usage: bash scripts/build_rpm.sh [TLS_BACKEND] [VERSION]
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TLS=${1:-mbedtls}
VER=${2:-$(sed -n 's/^#define MF_VERSION "\([^"]*\)".*/\1/p' "$ROOT/src/common.h" | head -n1)}
[ -n "$VER" ] || { echo "cannot determine version from src/common.h" >&2; exit 1; }
if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "rpmbuild not installed; skipping (.rpm build unavailable)" >&2
    exit 2
fi
TOPDIR=/tmp/arremon-rpmbuild
MOD_DIR="${ARREMON_MODULES_DIR:-$ROOT/build/modules}"
VARIANT="${ARREMON_VARIANT:-full}"
if [ "$VARIANT" = "minimal" ]; then PKG_NAME=arremon-minimal; else PKG_NAME=arremon; fi
rm -rf "$TOPDIR"; mkdir -p "$TOPDIR"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
cd "$ROOT"
make TLS_BACKEND="$TLS" -j"$(nproc)"
mkdir -p "$TOPDIR/SOURCES/arremon-$VER/man"
cp arremon arremon.conf "$TOPDIR/SOURCES/arremon-$VER/"
cp man/arremon.8 "$TOPDIR/SOURCES/arremon-$VER/man/"
if [ "$VARIANT" != "minimal" ] && [ -d "$MOD_DIR" ] && ls "$MOD_DIR"/*.so >/dev/null 2>&1; then
    mkdir -p "$TOPDIR/SOURCES/arremon-$VER/modules" "$TOPDIR/SOURCES/arremon-$VER/include/arremon"
    cp "$MOD_DIR"/*.so "$MOD_DIR"/*.manifest "$TOPDIR/SOURCES/arremon-$VER/modules/"
    cp include/arremon/*.h "$TOPDIR/SOURCES/arremon-$VER/include/arremon/"
fi
cat > "$TOPDIR/SPECS/arremon.spec" <<SPEC
Name: $PKG_NAME
Version: $VER
Release: 1%{?dist}
Summary: Fast compact web server for modern protocols
License: Apache-2.0

%description
Arremon is an event-driven web server supporting HTTP/1.1, HTTP/2,
HTTP/3 over QUIC, TLS, reverse proxy, FastCGI, WebSocket, and more.

%install
mkdir -p %{buildroot}/usr/bin %{buildroot}/etc/arremon %{buildroot}/usr/share/man/man8
install -m 755 $TOPDIR/SOURCES/arremon-$VER/arremon %{buildroot}/usr/bin/arremon
install -m 644 $TOPDIR/SOURCES/arremon-$VER/arremon.conf %{buildroot}/etc/arremon/arremon.conf
install -m 644 $TOPDIR/SOURCES/arremon-$VER/man/arremon.8 %{buildroot}/usr/share/man/man8/arremon.8
if [ -d $TOPDIR/SOURCES/arremon-$VER/modules ]; then
  mkdir -p %{buildroot}/usr/lib/arremon/modules %{buildroot}/usr/include/arremon
  install -m 755 $TOPDIR/SOURCES/arremon-$VER/modules/*.so %{buildroot}/usr/lib/arremon/modules/
  install -m 644 $TOPDIR/SOURCES/arremon-$VER/modules/*.manifest %{buildroot}/usr/lib/arremon/modules/
  install -m 644 $TOPDIR/SOURCES/arremon-$VER/include/arremon/*.h %{buildroot}/usr/include/arremon/
fi

%files
/usr/bin/arremon
%config(noreplace) /etc/arremon/arremon.conf
/usr/share/man/man8/arremon.8*
%{?with_modules:/usr/lib/arremon/modules}
%{?with_modules:/usr/include/arremon}
SPEC
PLATFORM="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
OUT="${RELEASE_DIR:-$ROOT/release}/$PLATFORM/packages"
mkdir -p "$OUT"
RPM_DEFS=()
if [ "$VARIANT" != "minimal" ]; then RPM_DEFS+=(--define "with_modules 1"); fi
rpmbuild --define "_topdir $TOPDIR" "${RPM_DEFS[@]}" -bb "$TOPDIR/SPECS/arremon.spec"
cp "$TOPDIR"/RPMS/*/*.rpm "$OUT/" 2>/dev/null || true
echo "rpm build done: $(ls -1 "$OUT"/*.rpm 2>/dev/null | tail -1)"
