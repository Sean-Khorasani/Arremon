#!/bin/sh
# Start the mock LLM/MCP backend and guardrail listeners.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
sh "$HERE/render-conf.sh"
mkdir -p "$SOCKET_DIR" "$RUNTIME/run" "$RUNTIME/logs" "$RUNTIME/lab-data"
[ -x "$ARREMON_BIN" ] || { echo "missing Arremon binary: $ARREMON_BIN (run make)" >&2; exit 1; }
[ -f "$ARREMON_MODULE_DIR/libarremon_mod_llm_guard.so" ] || { echo "missing llm_guard module in $ARREMON_MODULE_DIR (run make modules)" >&2; exit 1; }

wait_http() {
    url=$1; pid=$2; tries=${3:-100}; i=0
    while [ "$i" -lt "$tries" ]; do
        if curl -fsS --max-time 1 --noproxy '*' "$url" >/dev/null 2>&1; then return 0; fi
        if ! kill -0 "$pid" 2>/dev/null; then return 1; fi
        i=$((i + 1)); sleep 0.1
    done
    return 1
}

# Start deterministic mock OpenAI-compatible + MCP backend.
if ! curl -fsS --max-time 1 --noproxy '*' "http://127.0.0.1:$APP_BACKEND_PORT/healthz" >/dev/null 2>&1; then
    rm -f "$RUNTIME/run/backend.pid"
    APP_BIND="$APP_BIND" APP_BACKEND_PORT="$APP_BACKEND_PORT" \
    LAB_ENDPOINTS_FILE="$LAB_ENDPOINTS_FILE" LAB_RUNTIME_DIR="$RUNTIME" \
    setsid nohup python3 "$EX_ROOT/app/app.py" "$APP_BACKEND_PORT" \
        >"$RUNTIME/logs/backend.log" 2>&1 </dev/null &
    pid=$!
    echo "$pid" > "$RUNTIME/run/backend.pid"
    if ! wait_http "http://127.0.0.1:$APP_BACKEND_PORT/healthz" "$pid" 80; then
        echo "backend failed to start (see $RUNTIME/logs/backend.log)" >&2
        tail -20 "$RUNTIME/logs/backend.log" >&2 || true
        exit 1
    fi
    echo "mock backend up: http://127.0.0.1:$APP_BACKEND_PORT/"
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
    pid=$!
    echo "$pid" > "$pidfile"
    if ! wait_http "http://127.0.0.1:$port/__arremon_health" "$pid" 120; then
        echo "$name failed to start (see $RUNTIME/logs/$name-stdout.log)" >&2
        tail -20 "$RUNTIME/logs/$name-stdout.log" >&2 || true
        kill "$pid" 2>/dev/null || true
        rm -f "$pidfile"
        return 1
    fi
    echo "$name up: http://localhost:$port/ (pid $pid, admin $sock)"
}
start_one enforce "$GUARD_ENFORCE_PORT" "$ENFORCE_ADMIN"
start_one observe "$GUARD_OBSERVE_PORT" "$OBSERVE_ADMIN"
start_one direct "$GUARD_DIRECT_PORT" "$DIRECT_ADMIN"
echo
echo "Arremon LLM/MCP Guardrail Lab:"
echo "  Direct (no guard)        : http://localhost:$GUARD_DIRECT_PORT/"
echo "  Guard enforce (block/redact): http://localhost:$GUARD_ENFORCE_PORT/"
echo "  Guard observe (audit only)  : http://localhost:$GUARD_OBSERVE_PORT/"
echo "  Mock backend             : http://127.0.0.1:$APP_BACKEND_PORT/"
echo "  Logs / audit JSONL       : $RUNTIME/logs/"
echo "  Stop                     : sh $EX_ROOT/scripts/stop-all.sh"
