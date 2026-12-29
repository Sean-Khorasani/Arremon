#!/bin/bash
# Build a .deb package for Minnow.
# Usage: bash scripts/build_deb.sh [TLS_BACKEND] [VERSION]
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TLS=${1:-mbedtls}
VER=${2:-$(sed -n 's/^#define MF_VERSION "\([^"]*\)".*/\1/p' "$ROOT/src/common.h" | head -n1)}
[ -n "$VER" ] || VER=0.8
ARCH=$(dpkg --print-architecture 2>/dev/null || echo amd64)
PLATFORM="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
OUT="${RELEASE_DIR:-$ROOT/release}/$PLATFORM/packages"
MOD_DIR="${MINNOW_MODULES_DIR:-$ROOT/build/modules}"
VARIANT="${MINNOW_VARIANT:-full}"
if [ "$VARIANT" = "minimal" ]; then PKG_NAME=minnow-minimal; else PKG_NAME=minnow; fi
PKG=${PKG_NAME}_${VER}_${ARCH}
STAGE=/tmp/${PKG}
rm -rf "$STAGE"
mkdir -p "$STAGE/DEBIAN" "$STAGE/usr/bin" "$STAGE/etc/minnow" "$STAGE/usr/share/man/man8"
cd "$ROOT"
make TLS_BACKEND="$TLS" -j"$(nproc)"
install -m 755 minnow "$STAGE/usr/bin/minnow"
install -m 644 minnow.conf "$STAGE/etc/minnow/minnow.conf"
if [ -f man/minnow.8 ]; then install -m 644 man/minnow.8 "$STAGE/usr/share/man/man8/minnow.8"; fi
if [ "$VARIANT" != "minimal" ] && [ -d "$MOD_DIR" ] && ls "$MOD_DIR"/*.so >/dev/null 2>&1; then
    mkdir -p "$STAGE/usr/lib/minnow/modules" "$STAGE/usr/include/minnow"
    cp "$MOD_DIR"/*.so "$MOD_DIR"/*.manifest "$STAGE/usr/lib/minnow/modules/"
    cp include/minnow/*.h "$STAGE/usr/include/minnow/"
fi
echo "/etc/minnow/minnow.conf" > "$STAGE/DEBIAN/conffiles"
cat > "$STAGE/DEBIAN/control" <<CTRL
Package: $PKG_NAME
Version: $VER
Section: web
Priority: optional
Architecture: $ARCH
Maintainer: Minnow <minnow@example.com>
Description: Fast compact web server for modern protocols
 Minnow is an event-driven web server supporting HTTP/1.1, HTTP/2,
 HTTP/3 over QUIC, TLS, reverse proxy, FastCGI, WebSocket, and more.
CTRL
mkdir -p "$OUT"
dpkg-deb --build "$STAGE" "$OUT/${PKG}.deb"
echo "built: $OUT/${PKG}.deb"
