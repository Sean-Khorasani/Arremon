#!/bin/sh
# Start the vulnerable app backend and Arremon HSM TLS listeners.
# Usage: start.sh [all|backend|app|modsec-active|modsec-detect|coraza-active|coraza-detect]
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
[ $# -eq 0 ] && set -- all
mkdir -p "$SOCKET_DIR" 2>/dev/null || true
mkdir -p "$RUNTIME/run" "$RUNTIME/logs" "$RUNTIME/tmp" "$APP_DATA_DIR" "$(dirname "$DEMO_CA_CERT")"
[ -x "$ARREMON_BIN" ] || sh "$HERE/build-arremon.sh"
[ -f "$RUNTIME/conf/app-direct.conf" ] || sh "$HERE/render-conf.sh" >/dev/null

wait_url() {
    url=$1; pid=$2; name=$3; tries=${4:-120}
    i=0
    while [ "$i" -lt "$tries" ]; do
        if curl -fsS --max-time 1 --noproxy '*' --cacert "$DEMO_CA_CERT" "$url" >/dev/null 2>&1; then
            return 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then return 1; fi
        i=$((i + 1)); sleep 0.1
    done
    return 1
}

start_backend() {
    if curl -fsS --max-time 1 --noproxy '*' "http://127.0.0.1:$APP_BACKEND_PORT/healthz" >/dev/null 2>&1; then
        echo "backend already running on 127.0.0.1:$APP_BACKEND_PORT"
        return 0
    fi
    rm -f "$RUNTIME/run/backend.pid"
    LAB_DATA_DIR="$APP_DATA_DIR" LAB_CA_FILE="$DEMO_CA_CERT" \
    LAB_ENDPOINTS_FILE="$RUNTIME/conf/endpoints.json" \
    setsid nohup python3 "$EX_ROOT/app/app.py" "$APP_BACKEND_PORT" \
        >"$RUNTIME/logs/backend.log" 2>&1 </dev/null &
    pid=$!; echo "$pid" > "$RUNTIME/run/backend.pid"
    i=0
    while [ "$i" -lt 80 ]; do
        if curl -fsS --max-time 1 --noproxy '*' "http://127.0.0.1:$APP_BACKEND_PORT/healthz" >/dev/null 2>&1; then
            echo "backend up: http://127.0.0.1:$APP_BACKEND_PORT/"
            return 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then break; fi
        i=$((i + 1)); sleep 0.1
    done
    echo "backend failed to start (see $RUNTIME/logs/backend.log)" >&2
    tail -30 "$RUNTIME/logs/backend.log" >&2 || true
    exit 1
}

start_listener() {
    name=$1; conf=$RUNTIME/conf/$name.conf; pidfile=$RUNTIME/run/$name.pid
    port=$2; sock=$3; log=$RUNTIME/logs/$name-stdout.log
    if [ -f "$pidfile" ]; then
        old=$(cat "$pidfile" 2>/dev/null || true)
        if [ -n "$old" ] && kill -0 "$old" 2>/dev/null; then
            echo "$name already running (pid $old)"; return 0
        fi
        rm -f "$pidfile"
    fi
    rm -f "$sock"
    setsid nohup "$ARREMON_BIN" "$conf" >"$log" 2>&1 </dev/null &
    pid=$!; echo "$pid" > "$pidfile"
    if ! wait_url "https://localhost:$port/__arremon_health" "$pid" "$name" 120; then
        echo "$name failed to start (see $log)" >&2
        tail -30 "$log" >&2 || true
        kill "$pid" 2>/dev/null || true
        rm -f "$pidfile"
        return 1
    fi
    echo "$name up: https://localhost:$port/ (pid $pid, admin $sock)"
}

starts=""
for arg in "$@"; do
    case "$arg" in
        all) starts="backend app modsec-active modsec-detect coraza-active coraza-detect" ;;
        backend|app|modsec-active|modsec-detect|coraza-active|coraza-detect) starts="$starts $arg" ;;
        *) echo "usage: $0 [all|backend|app|modsec-active|modsec-detect|coraza-active|coraza-detect]" >&2; exit 2 ;;
    esac
done
case " $starts " in *" backend "*|*" app "*|*" modsec-"*|*" coraza-"*) start_backend ;; esac
for s in $starts; do
    case "$s" in
        backend) ;;
        app) start_listener app-direct "$APP_DIRECT_TLS_PORT" "$APP_DIRECT_ADMIN" ;;
        modsec-active) start_listener modsec-active "$MODSEC_ACTIVE_TLS_PORT" "$MODSEC_ACTIVE_ADMIN" ;;
        modsec-detect) start_listener modsec-detect "$MODSEC_DETECT_TLS_PORT" "$MODSEC_DETECT_ADMIN" ;;
        coraza-active) start_listener coraza-active "$CORAZA_ACTIVE_TLS_PORT" "$CORAZA_ACTIVE_ADMIN" ;;
        coraza-detect) start_listener coraza-detect "$CORAZA_DETECT_TLS_PORT" "$CORAZA_DETECT_ADMIN" ;;
    esac
done

echo
echo "WAF Lab endpoints (use curl --cacert $DEMO_CA_CERT or import the demo CA in your browser):"
echo "  Direct app (HSM TLS)    : https://localhost:$APP_DIRECT_TLS_PORT/"
echo "  ModSecurity active      : https://localhost:$MODSEC_ACTIVE_TLS_PORT/"
echo "  Coraza active           : https://localhost:$CORAZA_ACTIVE_TLS_PORT/"
echo "  ModSecurity detect-only : https://localhost:$MODSEC_DETECT_TLS_PORT/"
echo "  Coraza detect-only      : https://localhost:$CORAZA_DETECT_TLS_PORT/"
echo "  Backend (lab only)      : http://127.0.0.1:$APP_BACKEND_PORT/"
echo "  Logs/audit JSONL        : $RUNTIME/logs/"
echo "  Stop                    : sh $EX_ROOT/scripts/stop-all.sh"
