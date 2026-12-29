#!/bin/bash
# Build an .rpm package for Minnow (requires rpmbuild).
# Usage: bash scripts/build_rpm.sh [TLS_BACKEND] [VERSION]
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TLS=${1:-mbedtls}
VER=${2:-$(sed -n 's/^#define MF_VERSION "\([^"]*\)".*/\1/p' "$ROOT/src/common.h" | head -n1)}
[ -n "$VER" ] || VER=0.8
if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "rpmbuild not installed; skipping (.rpm build unavailable)" >&2
    exit 2
fi
TOPDIR=/tmp/minnow-rpmbuild
MOD_DIR="${MINNOW_MODULES_DIR:-$ROOT/build/modules}"
VARIANT="${MINNOW_VARIANT:-full}"
if [ "$VARIANT" = "minimal" ]; then PKG_NAME=minnow-minimal; else PKG_NAME=minnow; fi
rm -rf "$TOPDIR"; mkdir -p "$TOPDIR"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
cd "$ROOT"
make TLS_BACKEND="$TLS" -j"$(nproc)"
mkdir -p "$TOPDIR/SOURCES/minnow-$VER/man"
cp minnow minnow.conf "$TOPDIR/SOURCES/minnow-$VER/"
cp man/minnow.8 "$TOPDIR/SOURCES/minnow-$VER/man/"
if [ "$VARIANT" != "minimal" ] && [ -d "$MOD_DIR" ] && ls "$MOD_DIR"/*.so >/dev/null 2>&1; then
    mkdir -p "$TOPDIR/SOURCES/minnow-$VER/modules" "$TOPDIR/SOURCES/minnow-$VER/include/minnow"
    cp "$MOD_DIR"/*.so "$MOD_DIR"/*.manifest "$TOPDIR/SOURCES/minnow-$VER/modules/"
    cp include/minnow/*.h "$TOPDIR/SOURCES/minnow-$VER/include/minnow/"
fi
cat > "$TOPDIR/SPECS/minnow.spec" <<SPEC
Name: $PKG_NAME
Version: $VER
Release: 1%{?dist}
Summary: Fast compact web server for modern protocols
License: Apache-2.0

%description
Minnow is an event-driven web server supporting HTTP/1.1, HTTP/2,
HTTP/3 over QUIC, TLS, reverse proxy, FastCGI, WebSocket, and more.

%install
mkdir -p %{buildroot}/usr/bin %{buildroot}/etc/minnow %{buildroot}/usr/share/man/man8
install -m 755 $TOPDIR/SOURCES/minnow-$VER/minnow %{buildroot}/usr/bin/minnow
install -m 644 $TOPDIR/SOURCES/minnow-$VER/minnow.conf %{buildroot}/etc/minnow/minnow.conf
install -m 644 $TOPDIR/SOURCES/minnow-$VER/man/minnow.8 %{buildroot}/usr/share/man/man8/minnow.8
if [ -d $TOPDIR/SOURCES/minnow-$VER/modules ]; then
  mkdir -p %{buildroot}/usr/lib/minnow/modules %{buildroot}/usr/include/minnow
  install -m 755 $TOPDIR/SOURCES/minnow-$VER/modules/*.so %{buildroot}/usr/lib/minnow/modules/
  install -m 644 $TOPDIR/SOURCES/minnow-$VER/modules/*.manifest %{buildroot}/usr/lib/minnow/modules/
  install -m 644 $TOPDIR/SOURCES/minnow-$VER/include/minnow/*.h %{buildroot}/usr/include/minnow/
fi

%files
/usr/bin/minnow
%config(noreplace) /etc/minnow/minnow.conf
/usr/share/man/man8/minnow.8*
%{?with_modules:/usr/lib/minnow/modules}
%{?with_modules:/usr/include/minnow}
SPEC
PLATFORM="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
OUT="${RELEASE_DIR:-$ROOT/release}/$PLATFORM/packages"
mkdir -p "$OUT"
RPM_DEFS=()
if [ "$VARIANT" != "minimal" ]; then RPM_DEFS+=(--define "with_modules 1"); fi
rpmbuild --define "_topdir $TOPDIR" "${RPM_DEFS[@]}" -bb "$TOPDIR/SPECS/minnow.spec"
cp "$TOPDIR"/RPMS/*/*.rpm "$OUT/" 2>/dev/null || true
echo "rpm build done: $(ls -1 "$OUT"/*.rpm 2>/dev/null | tail -1)"
