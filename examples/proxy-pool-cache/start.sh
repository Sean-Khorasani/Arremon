#!/bin/sh
# Start two backends + Arremon proxy pool/disk-cache demo on :8093.
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
LOGDIR=/tmp/arremon
LOG="$LOGDIR/proxy-pool-cache.log"
ADMIN=/tmp/arremon-proxy-pool-cache-admin.sock
CACHE=/tmp/arremon-proxy-pool-cache
mkdir -p "$LOGDIR"

BIN="${ARREMON_BIN:-$ROOT/arremon}"
if [ ! -x "$BIN" ]; then
    echo "building core Arremon binary..."
    make -C "$ROOT" >/dev/null
    BIN="$ROOT/arremon"
fi
missing=0
for m in lb_policy cache_disk cache_policy; do
    [ -f "$ROOT/build/modules/libarremon_mod_$m.so" ] || missing=1
done
if [ "$missing" = 1 ]; then
    echo "building first-party modules..."
    make -C "$ROOT" modules >/dev/null
fi
export MF_MODULE_DIR="$ROOT/build/modules"

fuser -k 8093/tcp 9111/tcp 9112/tcp 2>/dev/null || true
rm -f "$ADMIN"
rm -rf "$CACHE"
mkdir -p "$CACHE"
sleep 0.3

setsid nohup python3 "$HERE/backend.py" A 9111 >"$LOGDIR/proxy-pool-cache-a.log" 2>&1 </dev/null &
setsid nohup python3 "$HERE/backend.py" B 9112 >"$LOGDIR/proxy-pool-cache-b.log" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
    if curl -fsS --max-time 1 http://127.0.0.1:9111/healthz >/dev/null 2>&1 && \
       curl -fsS --max-time 1 http://127.0.0.1:9112/healthz >/dev/null 2>&1; then
        break
    fi
    i=$((i + 1)); sleep 0.25
done
if [ "$i" -ge 40 ]; then
    echo "proxy backends failed to start (see $LOGDIR/proxy-pool-cache-*.log)" >&2
    sh "$HERE/stop.sh" >/dev/null 2>&1 || true
    exit 1
fi

setsid nohup "$BIN" "$HERE/arremon.conf" >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
    if curl -fsS --max-time 1 http://127.0.0.1:8093/healthz >/dev/null 2>&1; then
        echo "proxy-pool-cache up: http://127.0.0.1:8093/"
        echo "  cached GET:      curl -s http://127.0.0.1:8093/api/hello   # twice -> same cached body"
        echo "  least_conn:      for i in 1 2; do curl -s 'http://127.0.0.1:8093/api/slow?slow=1&n='$i & done; wait"
        echo "  cache flush:     $BIN --admin $ADMIN cache flush"
        echo "  modules:         $BIN --admin $ADMIN module list"
        echo "  disk cache dir:  $CACHE/disk-cache"
        echo "  stop:            sh $HERE/stop.sh"
        exit 0
    fi
    i=$((i + 1)); sleep 0.25
done
echo "proxy-pool-cache Arremon failed to start (see $LOG)" >&2
tail -25 "$LOG" >&2 || true
sh "$HERE/stop.sh" >/dev/null 2>&1 || true
exit 1
