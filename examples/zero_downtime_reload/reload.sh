#!/bin/sh
# Reload a config into the running demo (default: arremon-reloaded.conf).
set -e
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
SOCK=/tmp/arremon-reload-admin.sock
CONF=${1:-"$HERE/arremon-reloaded.conf"}
MFWS_ADMIN="$SOCK" "$ROOT/arremon" reload "$CONF"
