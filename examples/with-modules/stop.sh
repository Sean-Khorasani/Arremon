#!/bin/sh
# Stop the with-modules Arremon example gracefully.
set -u
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
ADMIN=/tmp/arremon-with-modules-admin.sock
BIN="${ARREMON_BIN:-$ROOT/arremon}"
if [ -S "$ADMIN" ] && [ -x "$BIN" ]; then
    "$BIN" --admin "$ADMIN" quit >/dev/null 2>&1 || true
fi
i=0
while [ "$i" -lt 30 ]; do
    if ! fuser 8097/tcp >/dev/null 2>&1; then break; fi
    i=$((i + 1)); sleep 0.1
done
fuser -k 8097/tcp >/dev/null 2>&1 || true
rm -f "$ADMIN"
