#!/bin/sh
# Stop the proxy-pool-cache Minnow example and its two backends.
set -u
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
ADMIN=/tmp/minnow-proxy-pool-cache-admin.sock
BIN="${MINNOW_BIN:-$ROOT/minnow}"
if [ -S "$ADMIN" ] && [ -x "$BIN" ]; then
    "$BIN" --admin "$ADMIN" quit >/dev/null 2>&1 || true
fi
i=0
while [ "$i" -lt 30 ]; do
    if ! fuser 8093/tcp >/dev/null 2>&1; then break; fi
    i=$((i + 1)); sleep 0.1
done
fuser -k 8093/tcp 9111/tcp 9112/tcp >/dev/null 2>&1 || true
rm -f "$ADMIN"
