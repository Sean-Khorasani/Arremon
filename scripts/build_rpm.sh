#!/bin/bash
# Build an .rpm package for Minnow (requires rpmbuild).
# Usage: bash scripts/build_rpm.sh [TLS_BACKEND] [VERSION]
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TLS=${1:-mbedtls}
VER=${2:-0.5}
if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "rpmbuild not installed; skipping (.rpm build unavailable)" >&2
    exit 2
fi
TOPDIR=/tmp/minnow-rpmbuild
rm -rf "$TOPDIR"; mkdir -p "$TOPDIR"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
cd "$ROOT"
make TLS_BACKEND="$TLS" -j"$(nproc)"
mkdir -p "$TOPDIR/SOURCES/minnow-$VER/man"
cp minnow minnow.conf "$TOPDIR/SOURCES/minnow-$VER/"
cp man/minnow.8 "$TOPDIR/SOURCES/minnow-$VER/man/"
cat > "$TOPDIR/SPECS/minnow.spec" <<SPEC
Name: minnow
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

%files
/usr/bin/minnow
%config(noreplace) /etc/minnow/minnow.conf
/usr/share/man/man8/minnow.8*
SPEC
PLATFORM="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
OUT="$ROOT/release/$PLATFORM/packages"
mkdir -p "$OUT"
rpmbuild --define "_topdir $TOPDIR" -bb "$TOPDIR/SPECS/minnow.spec"
cp "$TOPDIR"/RPMS/*/*.rpm "$OUT/" 2>/dev/null || true
echo "rpm build done: $(ls -1 "$OUT"/*.rpm 2>/dev/null | tail -1)"
