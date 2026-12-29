#!/bin/sh
# Shared environment for the embedded Minnow WAF example and release bundle.
_self="${BASH_SOURCE:-$0}"
_d=$(CDPATH= cd -- "$(dirname -- "$_self")" 2>/dev/null && pwd) || _d="$(pwd)"
EX_ROOT=""
while [ -n "$_d" ] && [ "$_d" != "/" ]; do
    if [ -f "$_d/config.env" ] && [ -d "$_d/scripts" ]; then EX_ROOT="$_d"; break; fi
    _d=$(dirname "$_d")
done
[ -n "$EX_ROOT" ] || { echo "env.sh: cannot locate examples/embedded-waf/config.env" >&2; exit 1; }
if [ -x "$EX_ROOT/minnow" ] && [ -d "$EX_ROOT/modules" ]; then
    # Release bundle layout
    MINNOW_ROOT="$EX_ROOT"
    MINNOW_BIN="${MINNOW_BIN:-$EX_ROOT/minnow}"
    MINNOW_MODULE_DIR="${MINNOW_MODULE_DIR:-$EX_ROOT/modules}"
else
    MINNOW_ROOT=$(CDPATH= cd -- "$EX_ROOT/../.." && pwd)
    MINNOW_BIN="${MINNOW_BIN:-$MINNOW_ROOT/minnow}"
    MINNOW_MODULE_DIR="${MINNOW_MODULE_DIR:-$MINNOW_ROOT/build/modules}"
fi
RUNTIME="${EMBWAF_RUNTIME:-$EX_ROOT/runtime}"
export EX_ROOT MINNOW_ROOT MINNOW_BIN MINNOW_MODULE_DIR RUNTIME
set -a
. "$EX_ROOT/config.env"
set +a
APP_STATIC_DIR="$EX_ROOT/app/static"
RULES_FILE="$EX_ROOT/waf-proxy/rules.conf"
APP_BACKEND="$APP_BIND:$APP_BACKEND_PORT"
WAF_WORKERS="${WAF_WORKERS:-1}"
SOCKET_DIR="${SOCKET_DIR:-/tmp/minnow-embwaf}"
ACTIVE_ADMIN="${ACTIVE_ADMIN:-$SOCKET_DIR/active.sock}"
PASSIVE_ADMIN="${PASSIVE_ADMIN:-$SOCKET_DIR/passive.sock}"
DIRECT_ADMIN="${DIRECT_ADMIN:-$SOCKET_DIR/direct.sock}"
MF_MODULE_DIR="$MINNOW_MODULE_DIR"
export APP_STATIC_DIR RULES_FILE APP_BACKEND SOCKET_DIR ACTIVE_ADMIN PASSIVE_ADMIN \
       DIRECT_ADMIN MF_MODULE_DIR APP_BACKEND_PORT
