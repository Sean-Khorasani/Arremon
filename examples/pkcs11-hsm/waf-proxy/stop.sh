#!/bin/sh
# Stop the active and/or passive WAF reverse proxy instances.
set -u
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/../scripts/env.sh"
which=${1:-all}
stop_one() {
    mode=$1
    if [ "$mode" = "active" ]; then
        sock="$WAF_ACTIVE_ADMIN"; pidfile="$RUNTIME/run/waf-active.pid"
        ports="$WAF_ACTIVE_TLS_PORT $WAF_MLDSA_TLS_PORT"
    else
        sock="$WAF_PASSIVE_ADMIN"; pidfile="$RUNTIME/run/waf-passive.pid"
        ports="$WAF_PASSIVE_TLS_PORT"
    fi
    if [ -S "$sock" ] && [ -x "$ARREMON_BIN" ]; then
        "$ARREMON_BIN" --admin "$sock" quit >/dev/null 2>&1 || true
    fi
    if [ -f "$pidfile" ]; then
        pid=$(cat "$pidfile" 2>/dev/null || true)
        if [ -n "$pid" ]; then
            i=0
            while [ "$i" -lt 50 ] && kill -0 "$pid" 2>/dev/null; do i=$((i + 1)); sleep 0.1; done
            kill -9 "$pid" 2>/dev/null || true
        fi
        rm -f "$pidfile"
    fi
    for port in $ports; do fuser -k "$port/tcp" >/dev/null 2>&1 || true; done
    rm -f "$sock"
}
case "$which" in
    active) stop_one active ;;
    passive) stop_one passive ;;
    all) stop_one active; stop_one passive ;;
    *) echo "usage: $0 [active|passive|all]" >&2; exit 2 ;;
esac
