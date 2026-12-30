#!/bin/sh
# Start the embedded WAF lab (backend + direct + active + passive listeners).
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
sh "$HERE/render-conf.sh"
mkdir -p "$SOCKET_DIR" "$RUNTIME/run" "$RUNTIME/logs" "$RUNTIME/lab-data"
[ -x "$ARREMON_BIN" ] || { echo "missing Arremon binary: $ARREMON_BIN (run make && make modules)" >&2; exit 1; }
[ -f "$ARREMON_MODULE_DIR/libarremon_mod_waf.so" ] || { echo "missing waf module in $ARREMON_MODULE_DIR (run make modules)" >&2; exit 1; }

wait_http() {
    url=$1; pid=$2; tries=${3:-100}; i=0
    while [ "$i" -lt "$tries" ]; do
        if curl -fsS --max-time 1 --noproxy '*' "$url" >/dev/null 2>&1; then return 0; fi
        if ! kill -0 "$pid" 2>/dev/null; then return 1; fi
        i=$((i + 1)); sleep 0.1
    done
    return 1
}

# Start Python backend
if ! curl -fsS --max-time 1 --noproxy '*' "http://127.0.0.1:$APP_BACKEND_PORT/healthz" >/dev/null 2>&1; then
    rm -f "$RUNTIME/run/backend.pid"
    LAB_DATA_DIR="$RUNTIME/lab-data" LAB_ENDPOINTS_FILE="$RUNTIME/conf/endpoints.json" \
    LAB_PAGE_TITLE="Arremon Embedded WAF Lab" LAB_HEADING="Embedded Arremon WAF Lab" \
    LAB_LEAD="A deliberately vulnerable app protected by Arremon's in-tree <strong>waf</strong> module in active (blocking) and passive (detect/alert) modes." \
    setsid nohup python3 "$EX_ROOT/app/app.py" "$APP_BACKEND_PORT" \
        >"$RUNTIME/logs/backend.log" 2>&1 </dev/null &
    pid=$!; echo "$pid" > "$RUNTIME/run/backend.pid"
    if ! wait_http "http://127.0.0.1:$APP_BACKEND_PORT/healthz" "$pid" 80; then
        echo "backend failed to start (see $RUNTIME/logs/backend.log)" >&2
        tail -20 "$RUNTIME/logs/backend.log" >&2 || true
        exit 1
    fi
    echo "backend up: http://127.0.0.1:$APP_BACKEND_PORT/"
fi

start_one() {
    name=$1; conf=$RUNTIME/conf/$name.conf; port=$2; sock=$3; pidfile=$RUNTIME/run/$name.pid
    if [ -f "$pidfile" ]; then
        old=$(cat "$pidfile" 2>/dev/null || true)
        if [ -n "$old" ] && kill -0 "$old" 2>/dev/null; then echo "$name already running (pid $old)"; return 0; fi
        rm -f "$pidfile"
    fi
    rm -f "$sock"
    setsid nohup "$ARREMON_BIN" "$conf" >"$RUNTIME/logs/$name-stdout.log" 2>&1 </dev/null &
    pid=$!; echo "$pid" > "$pidfile"
    if ! wait_http "http://127.0.0.1:$port/__arremon_health" "$pid" 120; then
        echo "$name failed to start (see $RUNTIME/logs/$name-stdout.log)" >&2
        tail -20 "$RUNTIME/logs/$name-stdout.log" >&2 || true
        kill "$pid" 2>/dev/null || true; rm -f "$pidfile"; return 1
    fi
    echo "$name up: http://localhost:$port/ (pid $pid, admin $sock)"
}
start_one active "$WAF_ACTIVE_PORT" "$ACTIVE_ADMIN"
start_one passive "$WAF_PASSIVE_PORT" "$PASSIVE_ADMIN"
start_one direct "$APP_DIRECT_PORT" "$DIRECT_ADMIN"
echo
echo "Embedded Arremon WAF lab:"
echo "  Direct app (no WAF)       : http://localhost:$APP_DIRECT_PORT/"
echo "  Embedded WAF active (block): http://localhost:$WAF_ACTIVE_PORT/"
echo "  Embedded WAF passive       : http://localhost:$WAF_PASSIVE_PORT/"
echo "  Logs / audit JSONL         : $RUNTIME/logs/"
echo "  Stop                       : sh $EX_ROOT/scripts/stop-all.sh"
