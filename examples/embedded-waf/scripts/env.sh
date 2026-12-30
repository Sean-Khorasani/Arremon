#!/bin/sh
# Shared environment for the embedded Arremon WAF example and release bundle.
_self="${BASH_SOURCE:-$0}"
_d=$(CDPATH= cd -- "$(dirname -- "$_self")" 2>/dev/null && pwd) || _d="$(pwd)"
EX_ROOT=""
while [ -n "$_d" ] && [ "$_d" != "/" ]; do
    if [ -f "$_d/config.env" ] && [ -d "$_d/scripts" ]; then EX_ROOT="$_d"; break; fi
    _d=$(dirname "$_d")
done
[ -n "$EX_ROOT" ] || { echo "env.sh: cannot locate examples/embedded-waf/config.env" >&2; exit 1; }
if [ -x "$EX_ROOT/arremon" ] && [ -d "$EX_ROOT/modules" ]; then
    # Release bundle layout
    ARREMON_ROOT="$EX_ROOT"
    ARREMON_BIN="${ARREMON_BIN:-$EX_ROOT/arremon}"
    ARREMON_MODULE_DIR="${ARREMON_MODULE_DIR:-$EX_ROOT/modules}"
else
    ARREMON_ROOT=$(CDPATH= cd -- "$EX_ROOT/../.." && pwd)
    ARREMON_BIN="${ARREMON_BIN:-$ARREMON_ROOT/arremon}"
    ARREMON_MODULE_DIR="${ARREMON_MODULE_DIR:-$ARREMON_ROOT/build/modules}"
fi
RUNTIME="${EMBWAF_RUNTIME:-$EX_ROOT/runtime}"
export EX_ROOT ARREMON_ROOT ARREMON_BIN ARREMON_MODULE_DIR RUNTIME
set -a
. "$EX_ROOT/config.env"
set +a
APP_STATIC_DIR="$EX_ROOT/app/static"
RULES_FILE="$EX_ROOT/waf-proxy/rules.conf"
APP_BACKEND="$APP_BIND:$APP_BACKEND_PORT"
WAF_WORKERS="${WAF_WORKERS:-1}"
SOCKET_DIR="${SOCKET_DIR:-/tmp/arremon-embwaf}"
ACTIVE_ADMIN="${ACTIVE_ADMIN:-$SOCKET_DIR/active.sock}"
PASSIVE_ADMIN="${PASSIVE_ADMIN:-$SOCKET_DIR/passive.sock}"
DIRECT_ADMIN="${DIRECT_ADMIN:-$SOCKET_DIR/direct.sock}"
MF_MODULE_DIR="$ARREMON_MODULE_DIR"
export APP_STATIC_DIR RULES_FILE APP_BACKEND SOCKET_DIR ACTIVE_ADMIN PASSIVE_ADMIN \
       DIRECT_ADMIN MF_MODULE_DIR APP_BACKEND_PORT
