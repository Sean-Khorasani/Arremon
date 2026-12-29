#!/bin/sh
# Build Minnow with the OpenSSL backend (needed for HSM-held external TLS
# keys) and all first-party modules into runtime/bin/minnow.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
mkdir -p "$(dirname "$MINNOW_BIN")" "$RUNTIME/logs"
if [ "${SKIP_BUILD:-0}" = "1" ] && [ -x "$MINNOW_BIN" ]; then exit 0; fi
if [ ! -f "$MINNOW_ROOT/Makefile" ] && [ -x "$MINNOW_BIN" ]; then exit 0; fi
jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
if [ -n "${MINNOW_OPENSSL_PREFIX:-}" ] && [ -f "$MINNOW_OPENSSL_PREFIX/include/openssl/opensslv.h" ]; then
    set -- TLS_BACKEND=openssl OPENSSL_PREFIX="$MINNOW_OPENSSL_PREFIX" TARGET="$MINNOW_BIN"
else
    set -- TLS_BACKEND=openssl TARGET="$MINNOW_BIN"
fi
echo "building Minnow (OpenSSL backend + HSM external TLS support) -> $MINNOW_BIN"
make -C "$MINNOW_ROOT" -j"$jobs" "$@" >"$RUNTIME/logs/build-minnow.log" 2>&1 || {
    tail -40 "$RUNTIME/logs/build-minnow.log" >&2; exit 1;
}
make -C "$MINNOW_ROOT" -j"$jobs" modules >"$RUNTIME/logs/build-modules.log" 2>&1 || {
    tail -40 "$RUNTIME/logs/build-modules.log" >&2; exit 1;
}
"$MINNOW_BIN" --version
