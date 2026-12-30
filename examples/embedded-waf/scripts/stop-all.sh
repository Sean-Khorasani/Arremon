#!/bin/sh
# Stop backend and all embedded WAF listeners.
set -u
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
if [ -x "$ARREMON_BIN" ]; then
    for sock in "$ACTIVE_ADMIN" "$PASSIVE_ADMIN" "$DIRECT_ADMIN"; do
        [ -S "$sock" ] && "$ARREMON_BIN" --admin "$sock" quit >/dev/null 2>&1 || true
    done
fi
for name in active passive direct backend; do
    pidfile="$RUNTIME/run/$name.pid"
    [ -f "$pidfile" ] || continue
    pid=$(cat "$pidfile" 2>/dev/null || true)
    if [ -n "$pid" ]; then
        i=0
        while [ "$i" -lt 40 ] && kill -0 "$pid" 2>/dev/null; do i=$((i + 1)); sleep 0.1; done
        kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$pidfile"
done
for port in "$APP_BACKEND_PORT" "$WAF_ACTIVE_PORT" "$WAF_PASSIVE_PORT" "$APP_DIRECT_PORT"; do
    fuser -k "$port/tcp" >/dev/null 2>&1 || true
done
rm -f "$ACTIVE_ADMIN" "$PASSIVE_ADMIN" "$DIRECT_ADMIN" 2>/dev/null || true
