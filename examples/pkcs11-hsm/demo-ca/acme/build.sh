#!/bin/sh
# Build the local Pebble ACME demo CA from the vendored third-party/pebble.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/../../scripts/env.sh"
PEBBLE_BIN="$RUNTIME/bin/pebble"
mkdir -p "$RUNTIME/bin" "$RUNTIME/logs"
if [ -x "$PEBBLE_BIN" ] && [ "${REBUILD_ACME_CA:-0}" != "1" ]; then
    echo "Pebble ACME CA already built: $PEBBLE_BIN"
    exit 0
fi
if ! command -v go >/dev/null 2>&1; then
    echo "demo-ca/acme: Go toolchain not found; Pebble ACME CA cannot be built" >&2
    exit 1
fi
src="$ARREMON_ROOT/third-party/pebble"
[ -d "$src" ] || { echo "missing vendored Pebble source: $src" >&2; exit 1; }
ver="${ACME_PEBBLE_VERSION:-go1.27.0}"
if GOTOOLCHAIN="$ver" go version >/dev/null 2>&1; then
    echo "building Pebble ACME demo CA with $ver..."
    (cd "$src" && GOTOOLCHAIN="$ver" go build -o "$PEBBLE_BIN" ./cmd/pebble) \
        >"$RUNTIME/logs/build-pebble.log" 2>&1 || {
        tail -30 "$RUNTIME/logs/build-pebble.log" >&2; exit 1;
    }
else
    # Fallback: reuse a previously built ML-DSA-capable Pebble if present.
    if [ -x "$ARREMON_ROOT/local/pebble-mldsa" ]; then
        cp "$ARREMON_ROOT/local/pebble-mldsa" "$PEBBLE_BIN"
        echo "using cached $ARREMON_ROOT/local/pebble-mldsa"
    else
        echo "demo-ca/acme: GOTOOLCHAIN=$ver unavailable and no local/pebble-mldsa" >&2
        exit 1
    fi
fi
chmod +x "$PEBBLE_BIN"
echo "Pebble ACME demo CA ready: $PEBBLE_BIN"
