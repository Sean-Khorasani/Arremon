#!/bin/sh
# Stop the local Pebble ACME demo CA.
set -u
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/../../scripts/env.sh"
if [ -f "$ACME_CA_PIDFILE" ]; then
    pid=$(cat "$ACME_CA_PIDFILE" 2>/dev/null || true)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        i=0
        while [ "$i" -lt 30 ] && kill -0 "$pid" 2>/dev/null; do
            i=$((i + 1)); sleep 0.1
        done
        kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$ACME_CA_PIDFILE"
fi
