#!/bin/bash
# Build a .deb package for Arremon.
# Usage: bash scripts/build_deb.sh [TLS_BACKEND] [VERSION]
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TLS=${1:-mbedtls}
VER=${2:-$(sed -n 's/^#define MF_VERSION "\([^"]*\)".*/\1/p' "$ROOT/src/common.h" | head -n1)}
[ -n "$VER" ] || { echo "cannot determine version from src/common.h" >&2; exit 1; }
ARCH=$(dpkg --print-architecture 2>/dev/null || echo amd64)
PLATFORM="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
OUT="${RELEASE_DIR:-$ROOT/release}/$PLATFORM/packages"
MOD_DIR="${ARREMON_MODULES_DIR:-$ROOT/build/modules}"
VARIANT="${ARREMON_VARIANT:-full}"
if [ "$VARIANT" = "minimal" ]; then PKG_NAME=arremon-minimal; else PKG_NAME=arremon; fi
PKG=${PKG_NAME}_${VER}_${ARCH}
STAGE=/tmp/${PKG}
rm -rf "$STAGE"
mkdir -p "$STAGE/DEBIAN" "$STAGE/usr/bin" "$STAGE/etc/arremon" "$STAGE/usr/share/man/man8"
cd "$ROOT"
make TLS_BACKEND="$TLS" -j"$(nproc)"
install -m 755 arremon "$STAGE/usr/bin/arremon"
install -m 644 arremon.conf "$STAGE/etc/arremon/arremon.conf"
if [ -f man/arremon.8 ]; then install -m 644 man/arremon.8 "$STAGE/usr/share/man/man8/arremon.8"; fi
if [ "$VARIANT" != "minimal" ] && [ -d "$MOD_DIR" ] && ls "$MOD_DIR"/*.so >/dev/null 2>&1; then
    mkdir -p "$STAGE/usr/lib/arremon/modules" "$STAGE/usr/include/arremon"
    cp "$MOD_DIR"/*.so "$MOD_DIR"/*.manifest "$STAGE/usr/lib/arremon/modules/"
    cp include/arremon/*.h "$STAGE/usr/include/arremon/"
fi
echo "/etc/arremon/arremon.conf" > "$STAGE/DEBIAN/conffiles"
cat > "$STAGE/DEBIAN/control" <<CTRL
Package: $PKG_NAME
Version: $VER
Section: web
Priority: optional
Architecture: $ARCH
Maintainer: Arremon <arremon@example.com>
Description: Fast compact web server for modern protocols
 Arremon is an event-driven web server supporting HTTP/1.1, HTTP/2,
 HTTP/3 over QUIC, TLS, reverse proxy, FastCGI, WebSocket, and more.
CTRL
mkdir -p "$OUT"
dpkg-deb --build "$STAGE" "$OUT/${PKG}.deb"
echo "built: $OUT/${PKG}.deb"
