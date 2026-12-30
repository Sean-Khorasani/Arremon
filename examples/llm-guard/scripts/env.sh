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
if [ -x "$EX_ROOT/minnow" ] && [ -d "$EX_ROOT/modules" ]; then
    MINNOW_ROOT="$EX_ROOT"
    MINNOW_BIN="${MINNOW_BIN:-$EX_ROOT/minnow}"
    MINNOW_MODULE_DIR="${MINNOW_MODULE_DIR:-$EX_ROOT/modules}"
else
    MINNOW_ROOT=$(CDPATH= cd -- "$EX_ROOT/../.." && pwd)
    MINNOW_BIN="${MINNOW_BIN:-$MINNOW_ROOT/minnow}"
    MINNOW_MODULE_DIR="${MINNOW_MODULE_DIR:-$MINNOW_ROOT/build/modules}"
fi
RUNTIME="${LLM_GUARD_RUNTIME:-$EX_ROOT/runtime}"
export PYTHONDONTWRITEBYTECODE=1
export EX_ROOT MINNOW_ROOT MINNOW_BIN MINNOW_MODULE_DIR RUNTIME
set -a
. "$EX_ROOT/config.env"
set +a
SOCKET_DIR="${SOCKET_DIR:-/tmp/minnow-llm-guard}"
ENFORCE_ADMIN="${ENFORCE_ADMIN:-$SOCKET_DIR/enforce.sock}"
OBSERVE_ADMIN="${OBSERVE_ADMIN:-$SOCKET_DIR/observe.sock}"
DIRECT_ADMIN="${DIRECT_ADMIN:-$SOCKET_DIR/direct.sock}"
APP_STATIC_DIR="$EX_ROOT/app/static"
APP_BACKEND="$APP_BIND:$APP_BACKEND_PORT"
LAB_ENDPOINTS_FILE="$RUNTIME/conf/endpoints.json"
MF_MODULE_DIR="$MINNOW_MODULE_DIR"
export SOCKET_DIR ENFORCE_ADMIN OBSERVE_ADMIN DIRECT_ADMIN APP_STATIC_DIR \
       APP_BACKEND LAB_ENDPOINTS_FILE MF_MODULE_DIR APP_BACKEND_PORT
