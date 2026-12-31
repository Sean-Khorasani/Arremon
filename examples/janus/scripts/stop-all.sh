#!/bin/sh
# Stop the Janus replicas, Arremon front door, and (unless KEEP_POSTGRES=1)
# the disposable PostgreSQL container started by setup.sh.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"

KEEP_DB="${KEEP_POSTGRES:-0}"
REMOVE_DB=0
for arg in "$@"; do
    case "$arg" in
        --keep-db|--keep-postgres) KEEP_DB=1 ;;
        --remove-db) REMOVE_DB=1 ;;
        -h|--help)
            echo "Usage: sh examples/janus/scripts/stop-all.sh [--remove-db] [--keep-db]"
            echo "  (default)    stop Arremon/Janus and stop (keep) the demo PostgreSQL container"
            echo "  --remove-db  also delete the demo PostgreSQL container and its data"
            echo "  --keep-db    leave the demo PostgreSQL container running"
            exit 0 ;;
        *) echo "stop-all.sh: unknown argument: $arg" >&2; exit 2 ;;
    esac
done

stop_pidfile() {
    pidfile=$1
    [ -f "$pidfile" ] || return 0
    pid=$(cat "$pidfile" 2>/dev/null || true)
    rm -f "$pidfile"
    [ -n "$pid" ] || return 0
    kill "$pid" 2>/dev/null || true
    i=0
    while [ "$i" -lt 50 ] && kill -0 "$pid" 2>/dev/null; do i=$((i + 1)); sleep 0.1; done
    kill -9 "$pid" 2>/dev/null || true
}

if [ -S "$ADMIN_SOCK" ] && [ -x "$ARREMON_RUN_BIN" ]; then
    "$ARREMON_RUN_BIN" --admin "$ADMIN_SOCK" quit >/dev/null 2>&1 || true
    sleep 0.2
fi
stop_pidfile "$RUN/arremon.pid"
stop_pidfile "$RUN/janus-1.pid"
stop_pidfile "$RUN/janus-2.pid"
stop_pidfile "$RUN/agent.pid"
rm -f "$ADMIN_SOCK" "$SOCK_DIR/hsm-bootstrap.sock" 2>/dev/null || true

if [ "$KEEP_DB" != "1" ] && command -v docker >/dev/null 2>&1 && \
   docker inspect "$PG_CONTAINER" >/dev/null 2>&1 && \
   grep -q "@127.0.0.1:${PG_PORT}/janus" "$DB_URL_FILE" 2>/dev/null; then
    if [ "$REMOVE_DB" = "1" ]; then
        docker rm -f "$PG_CONTAINER" >/dev/null 2>&1 || true
    else
        docker stop "$PG_CONTAINER" >/dev/null 2>&1 || true
    fi
fi
echo "Janus + Arremon example stopped (logs kept in $LOGS)"
