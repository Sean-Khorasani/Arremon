#!/bin/sh
# Start the core-only Minnow example on http://127.0.0.1:8099/.
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
LOGDIR=/tmp/minnow
LOG="$LOGDIR/core-only.log"
ADMIN=/tmp/minnow-core-only-admin.sock
mkdir -p "$LOGDIR"

BIN="${MINNOW_BIN:-$ROOT/minnow}"
if [ ! -x "$BIN" ]; then
    echo "building core Minnow binary..."
    make -C "$ROOT" >/dev/null
    BIN="$ROOT/minnow"
fi

fuser -k 8099/tcp 2>/dev/null || true
rm -f "$ADMIN"
sleep 0.3

setsid nohup "$BIN" "$HERE/minnow.conf" >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
    if curl -fsS --max-time 1 http://127.0.0.1:8099/healthz >/dev/null 2>&1; then
        echo "core-only Minnow up: http://127.0.0.1:8099/"
        echo "  try: curl -i http://127.0.0.1:8099/"
        echo "       curl -i http://127.0.0.1:8099/healthz"
        echo "       curl -s http://127.0.0.1:8099/metrics | head"
        echo "       $BIN --admin $ADMIN status 0"
        echo "  stop: sh $HERE/stop.sh"
        exit 0
    fi
    i=$((i + 1))
    sleep 0.25
done
echo "core-only Minnow failed to start (see $LOG)" >&2
tail -20 "$LOG" >&2 || true
exit 1
