#!/bin/sh
# Stop the core-only Minnow example gracefully.
set -u
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
ADMIN=/tmp/minnow-core-only-admin.sock
BIN="${MINNOW_BIN:-$ROOT/minnow}"
if [ -S "$ADMIN" ] && [ -x "$BIN" ]; then
    "$BIN" --admin "$ADMIN" quit >/dev/null 2>&1 || true
fi
i=0
while [ "$i" -lt 30 ]; do
    if ! fuser 8099/tcp >/dev/null 2>&1; then break; fi
    i=$((i + 1)); sleep 0.1
done
fuser -k 8099/tcp >/dev/null 2>&1 || true
rm -f "$ADMIN"
