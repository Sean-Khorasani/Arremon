#!/bin/sh
# Stop the LLM/MCP guardrail lab processes and free its ports.
set -u
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
if [ -x "$ARREMON_BIN" ]; then
    for sock in "$ENFORCE_ADMIN" "$OBSERVE_ADMIN" "$DIRECT_ADMIN"; do
        [ -S "$sock" ] && "$ARREMON_BIN" --admin "$sock" quit >/dev/null 2>&1 || true
    done
fi
for name in enforce observe direct backend; do
    pidfile="$RUNTIME/run/$name.pid"
    [ -f "$pidfile" ] || continue
    pid=$(cat "$pidfile" 2>/dev/null || true)
    [ -n "$pid" ] || { rm -f "$pidfile"; continue; }
    i=0
    while [ "$i" -lt 40 ] && kill -0 "$pid" 2>/dev/null; do
        i=$((i + 1)); sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then kill "$pid" 2>/dev/null || true; sleep 0.1; fi
    if kill -0 "$pid" 2>/dev/null; then kill -9 "$pid" 2>/dev/null || true; fi
    rm -f "$pidfile"
done
for port in "$APP_BACKEND_PORT" "$GUARD_ENFORCE_PORT" "$GUARD_OBSERVE_PORT" "$GUARD_DIRECT_PORT"; do
    fuser -k "$port/tcp" >/dev/null 2>&1 || true
done
rm -f "$ENFORCE_ADMIN" "$OBSERVE_ADMIN" "$DIRECT_ADMIN" 2>/dev/null || true
