#!/bin/sh
# Start the "Arremon + a few modules" static example on :8097.
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
LOGDIR=/tmp/arremon
LOG="$LOGDIR/with-modules.log"
ADMIN=/tmp/arremon-with-modules-admin.sock
mkdir -p "$LOGDIR"

BIN="${ARREMON_BIN:-$ROOT/arremon}"
if [ ! -x "$BIN" ]; then
    echo "building core Arremon binary..."
    make -C "$ROOT" >/dev/null
    BIN="$ROOT/arremon"
fi
missing=0
for m in auth_basic waf ratelimit_shared; do
    [ -f "$ROOT/build/modules/libarremon_mod_$m.so" ] || missing=1
done
if [ "$missing" = 1 ]; then
    echo "building first-party modules..."
    make -C "$ROOT" modules >/dev/null
fi
export MF_MODULE_DIR="$ROOT/build/modules"

fuser -k 8097/tcp 2>/dev/null || true
rm -f "$ADMIN"
sleep 0.3

setsid nohup "$BIN" "$HERE/arremon.conf" >"$LOG" 2>&1 </dev/null &

i=0
while [ "$i" -lt 40 ]; do
    if curl -fsS --max-time 1 http://127.0.0.1:8097/healthz >/dev/null 2>&1; then
        echo "with-modules Arremon up: http://127.0.0.1:8097/"
        echo "  public page:    curl -s http://127.0.0.1:8097/public/"
        echo "  protected page: curl -i http://127.0.0.1:8097/            (expect 401)"
        echo "                  curl -i -u alice:secret http://127.0.0.1:8097/"
        echo "  WAF block:      curl -i -u alice:secret http://127.0.0.1:8097/blocked  (403)"
        echo "  rate limit:     for i in \$(seq 1 12); do curl -s -o /dev/null -w '%{http_code} ' -u alice:secret http://127.0.0.1:8097/; done"
        echo "  admin:          $BIN --admin $ADMIN module list"
        echo "  stop:           sh $HERE/stop.sh"
        exit 0
    fi
    i=$((i + 1))
    sleep 0.25
done
echo "with-modules Arremon failed to start (see $LOG)" >&2
tail -25 "$LOG" >&2 || true
exit 1
