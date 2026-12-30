#!/bin/sh
# Shared environment for the LLM/MCP guardrail example and release bundle.
_self="${BASH_SOURCE:-$0}"
_d=$(CDPATH= cd -- "$(dirname -- "$_self")" 2>/dev/null && pwd) || _d="$(pwd)"
EX_ROOT=""
while [ -n "$_d" ] && [ "$_d" != "/" ]; do
    if [ -f "$_d/config.env" ] && [ -d "$_d/scripts" ]; then EX_ROOT="$_d"; break; fi
    _d=$(dirname "$_d")
done
[ -n "$EX_ROOT" ] || { echo "env.sh: cannot locate examples/llm-guard/config.env" >&2; exit 1; }
if [ -x "$EX_ROOT/arremon" ] && [ -d "$EX_ROOT/modules" ]; then
    ARREMON_ROOT="$EX_ROOT"
    ARREMON_BIN="${ARREMON_BIN:-$EX_ROOT/arremon}"
    ARREMON_MODULE_DIR="${ARREMON_MODULE_DIR:-$EX_ROOT/modules}"
else
    ARREMON_ROOT=$(CDPATH= cd -- "$EX_ROOT/../.." && pwd)
    ARREMON_BIN="${ARREMON_BIN:-$ARREMON_ROOT/arremon}"
    ARREMON_MODULE_DIR="${ARREMON_MODULE_DIR:-$ARREMON_ROOT/build/modules}"
fi
RUNTIME="${LLM_GUARD_RUNTIME:-$EX_ROOT/runtime}"
export PYTHONDONTWRITEBYTECODE=1
export EX_ROOT ARREMON_ROOT ARREMON_BIN ARREMON_MODULE_DIR RUNTIME
set -a
. "$EX_ROOT/config.env"
set +a
SOCKET_DIR="${SOCKET_DIR:-/tmp/arremon-llm-guard}"
ENFORCE_ADMIN="${ENFORCE_ADMIN:-$SOCKET_DIR/enforce.sock}"
OBSERVE_ADMIN="${OBSERVE_ADMIN:-$SOCKET_DIR/observe.sock}"
DIRECT_ADMIN="${DIRECT_ADMIN:-$SOCKET_DIR/direct.sock}"
APP_STATIC_DIR="$EX_ROOT/app/static"
APP_BACKEND="$APP_BIND:$APP_BACKEND_PORT"
LAB_ENDPOINTS_FILE="$RUNTIME/conf/endpoints.json"
MF_MODULE_DIR="$ARREMON_MODULE_DIR"
export SOCKET_DIR ENFORCE_ADMIN OBSERVE_ADMIN DIRECT_ADMIN APP_STATIC_DIR \
       APP_BACKEND LAB_ENDPOINTS_FILE MF_MODULE_DIR APP_BACKEND_PORT
