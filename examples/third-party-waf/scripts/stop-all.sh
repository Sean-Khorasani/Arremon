#!/bin/sh
# Stop all WAF lab processes (Arremon listeners, bootstrap, backend).
set -u
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
sh "$HERE/bootstrap-server.sh" stop >/dev/null 2>&1 || true
if [ -x "$ARREMON_BIN" ]; then
    for sock in "$APP_DIRECT_ADMIN" "$MODSEC_ACTIVE_ADMIN" "$MODSEC_DETECT_ADMIN" \
                "$CORAZA_ACTIVE_ADMIN" "$CORAZA_DETECT_ADMIN"; do
        [ -S "$sock" ] && "$ARREMON_BIN" --admin "$sock" quit >/dev/null 2>&1 || true
    done
fi
for name in app-direct modsec-active modsec-detect coraza-active coraza-detect backend; do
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
for port in "$APP_BACKEND_PORT" "$APP_DIRECT_TLS_PORT" "$MODSEC_ACTIVE_TLS_PORT" \
            "$MODSEC_DETECT_TLS_PORT" "$CORAZA_ACTIVE_TLS_PORT" "$CORAZA_DETECT_TLS_PORT"; do
    fuser -k "$port/tcp" >/dev/null 2>&1 || true
done
rm -f "$APP_DIRECT_ADMIN" "$MODSEC_ACTIVE_ADMIN" "$MODSEC_DETECT_ADMIN" \
      "$CORAZA_ACTIVE_ADMIN" "$CORAZA_DETECT_ADMIN" "$BOOTSTRAP_ADMIN" 2>/dev/null || true
