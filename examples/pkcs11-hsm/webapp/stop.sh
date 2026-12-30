#!/bin/sh
# Stop the vulnerable webapp backend + Arremon TLS instance (and demo ACME CA).
set -u
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/../scripts/env.sh"
if [ -S "$WEBAPP_ADMIN" ] && [ -x "$ARREMON_BIN" ]; then
    "$ARREMON_BIN" --admin "$WEBAPP_ADMIN" quit >/dev/null 2>&1 || true
fi
if [ -f "$RUNTIME/run/webapp.pid" ]; then
    pid=$(cat "$RUNTIME/run/webapp.pid" 2>/dev/null || true)
    if [ -n "$pid" ]; then
        i=0
        while [ "$i" -lt 50 ] && kill -0 "$pid" 2>/dev/null; do i=$((i + 1)); sleep 0.1; done
        kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$RUNTIME/run/webapp.pid"
fi
if [ -f "$RUNTIME/run/webapp-backend.pid" ]; then
    pid=$(cat "$RUNTIME/run/webapp-backend.pid" 2>/dev/null || true)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        i=0
        while [ "$i" -lt 20 ] && kill -0 "$pid" 2>/dev/null; do i=$((i + 1)); sleep 0.1; done
        kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$RUNTIME/run/webapp-backend.pid"
fi
pkill -f "examples/pkcs11-hsm/webapp/app.py" 2>/dev/null || true
fuser -k "$WEBAPP_BACKEND_PORT/tcp" >/dev/null 2>&1 || true
fuser -k "$WEB_TLS_PORT_MANUAL_EC/tcp" "$WEB_TLS_PORT_ACME_EC/tcp" \
       "$WEB_TLS_PORT_MANUAL_MLDSA/tcp" "$WEB_TLS_PORT_ACME_MLDSA/tcp" \
       "$WEBAPP_HTTP_PORT/tcp" "$ACME_CHALLENGE_PORT/tcp" >/dev/null 2>&1 || true
rm -f "$WEBAPP_ADMIN"
sh "$EX_ROOT/demo-ca/acme/stop.sh" >/dev/null 2>&1 || true
