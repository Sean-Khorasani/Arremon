#!/bin/sh
# Build Arremon with the OpenSSL backend (needed for HSM-held external TLS
# keys) and all first-party modules into runtime/bin/arremon.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
mkdir -p "$(dirname "$ARREMON_BIN")" "$RUNTIME/logs"
if [ "${SKIP_BUILD:-0}" = "1" ] && [ -x "$ARREMON_BIN" ]; then exit 0; fi
if [ ! -f "$ARREMON_ROOT/Makefile" ] && [ -x "$ARREMON_BIN" ]; then exit 0; fi
jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
if [ -n "${ARREMON_OPENSSL_PREFIX:-}" ] && [ -f "$ARREMON_OPENSSL_PREFIX/include/openssl/opensslv.h" ]; then
    set -- TLS_BACKEND=openssl OPENSSL_PREFIX="$ARREMON_OPENSSL_PREFIX" TARGET="$ARREMON_BIN"
else
    set -- TLS_BACKEND=openssl TARGET="$ARREMON_BIN"
fi
echo "building Arremon (OpenSSL backend + HSM external TLS support) -> $ARREMON_BIN"
make -C "$ARREMON_ROOT" -j"$jobs" "$@" >"$RUNTIME/logs/build-arremon.log" 2>&1 || {
    tail -40 "$RUNTIME/logs/build-arremon.log" >&2; exit 1;
}
make -C "$ARREMON_ROOT" -j"$jobs" modules >"$RUNTIME/logs/build-modules.log" 2>&1 || {
    tail -40 "$RUNTIME/logs/build-modules.log" >&2; exit 1;
}
"$ARREMON_BIN" --version
