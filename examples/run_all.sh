#!/bin/sh
# Start all example front doors (see examples/README.md). Best-effort.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT/examples" || exit 2
for d in */; do
    [ -f "$d/start.sh" ] && (cd "$d" && sh start.sh &) 2>/dev/null
done
echo "started example front doors"
