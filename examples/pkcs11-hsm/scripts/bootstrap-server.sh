#!/bin/sh
# Start/stop the short-lived admin-only Arremon instance used for PKCS#11
# keygen and CSR signing through the live module (bootstrap.conf).
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
action=${1:-start}
pidfile="$RUNTIME/run/bootstrap.pid"
mkdir -p "$SOCKET_DIR" 2>/dev/null || true; mkdir -p "$RUNTIME/run" "$RUNTIME/logs" "$RUNTIME/conf"
start() {
    [ -x "$ARREMON_BIN" ] || sh "$HERE/build-arremon.sh"
    if [ -f "$pidfile" ]; then
        old=$(cat "$pidfile" 2>/dev/null || true)
        if [ -n "$old" ] && kill -0 "$old" 2>/dev/null; then
            echo "bootstrap Arremon already running (pid $old)"
            return 0
        fi
        rm -f "$pidfile"
    fi
    rm -f "$BOOTSTRAP_ADMIN"
    setsid nohup "$ARREMON_BIN" "$RUNTIME/conf/bootstrap.conf" \
        >"$RUNTIME/logs/bootstrap.log" 2>&1 </dev/null &
    pid=$!
    echo "$pid" > "$pidfile"
    i=0
    while [ "$i" -lt 100 ]; do
        if [ -S "$BOOTSTRAP_ADMIN" ]; then
            echo "bootstrap Arremon up (pid $pid admin $BOOTSTRAP_ADMIN)"
            return 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then break; fi
        i=$((i + 1)); sleep 0.1
    done
    echo "bootstrap Arremon failed to start (see $RUNTIME/logs/bootstrap.log)" >&2
    tail -20 "$RUNTIME/logs/bootstrap.log" >&2 || true
    kill "$pid" 2>/dev/null || true
    rm -f "$pidfile"
    exit 1
}
stop() {
    if [ -S "$BOOTSTRAP_ADMIN" ] && [ -x "$ARREMON_BIN" ]; then
        "$ARREMON_BIN" --admin "$BOOTSTRAP_ADMIN" quit >/dev/null 2>&1 || true
    fi
    if [ -f "$pidfile" ]; then
        pid=$(cat "$pidfile" 2>/dev/null || true)
        if [ -n "$pid" ]; then
            i=0
            while [ "$i" -lt 40 ] && kill -0 "$pid" 2>/dev/null; do
                i=$((i + 1)); sleep 0.1
            done
            kill -9 "$pid" 2>/dev/null || true
        fi
        rm -f "$pidfile"
    fi
    rm -f "$BOOTSTRAP_ADMIN"
}
case "$action" in
    start) start ;;
    stop) stop ;;
    *) echo "usage: $0 start|stop" >&2; exit 2 ;;
esac
