#!/bin/sh
# Shared environment for the third-party WAF example scripts.
# Usage: . scripts/env.sh
_self="${BASH_SOURCE:-$0}"
_d=$(CDPATH= cd -- "$(dirname -- "$_self")" 2>/dev/null && pwd) || _d="$(pwd)"
EX_ROOT=""
while [ -n "$_d" ] && [ "$_d" != "/" ]; do
    if [ -f "$_d/config.env" ] && [ -d "$_d/scripts" ]; then EX_ROOT="$_d"; break; fi
    _d=$(dirname "$_d")
done
if [ -z "$EX_ROOT" ]; then
    echo "env.sh: cannot locate examples/third-party-waf/config.env" >&2
    return 1 2>/dev/null || exit 1
fi
BUNDLE=0
if [ -d "$EX_ROOT/hsm/runtime/lib/softhsm" ] && [ -d "$EX_ROOT/modules" ] && \
   [ -d "$EX_ROOT/lib" ] && [ -f "$EX_ROOT/runtime/bin/minnow" ]; then
    BUNDLE=1
    MINNOW_ROOT="$EX_ROOT"
    RUNTIME="${TPWAF_RUNTIME:-$EX_ROOT/runtime}"
    export HSM_SHARED_DIR="$EX_ROOT/hsm"
    export WAF_PREFIX="$EX_ROOT"
    export WAF_MODSECURITY_LIB="$EX_ROOT/lib/libmodsecurity.so.3"
    export WAF_CORAZA_LIB="$EX_ROOT/lib/libcoraza.so"
    export WAF_BUILD_CACHE="$EX_ROOT"
    export BUILD_WAF_LIBS=never
    export MINNOW_MODULE_DIR="$EX_ROOT/modules"
    export MINNOW_BIN="$RUNTIME/bin/minnow"
    export PKCS11_TOOL="$EX_ROOT/tools/pkcs11-tool"
    export DEMO_OPENSSL="${DEMO_OPENSSL:-$EX_ROOT/tools/openssl/openssl}"
else
    MINNOW_ROOT=$(CDPATH= cd -- "$EX_ROOT/../.." && pwd)
    RUNTIME="${TPWAF_RUNTIME:-$EX_ROOT/runtime}"
fi
export EX_ROOT MINNOW_ROOT RUNTIME BUNDLE
set -a
. "$EX_ROOT/config.env"
set +a

HSM_SHARED_DIR="${HSM_SHARED_DIR:-$EX_ROOT/../pkcs11-hsm/hsm}"
HSM_DIR="$HSM_SHARED_DIR"
HSM_RUNTIME_DIR="$HSM_SHARED_DIR/runtime"
HSM_LIB="$HSM_RUNTIME_DIR/lib/softhsm/libsofthsm2.so"
HSM_UTIL="$HSM_RUNTIME_DIR/bin/softhsm2-util"
HSM_OPENSSL_LIB="$HSM_RUNTIME_DIR/lib"
HSM_TOKENS_SOURCE="$HSM_SHARED_DIR/linux-tokens"
HSM_TOKENS_DIR="$RUNTIME/tokens"
SOFTHSM2_CONF="$RUNTIME/softhsm2.conf"
if [ "${BUNDLE:-0}" = "1" ]; then
    mkdir -p "$RUNTIME/tokens" "$RUNTIME/logs"
    cat > "$SOFTHSM2_CONF" <<CONF
directories.tokendir = $RUNTIME/tokens
objectstore.backend = file
log.level = ERROR
slots.removable = false
CONF
fi
DEMO_CA_DIR="${DEMO_CA_DIR:-$RUNTIME/demo-ca}"
DEMO_CA_KEY="${DEMO_CA_KEY:-$DEMO_CA_DIR/demo-ca.key}"
DEMO_CA_CERT="${DEMO_CA_CERT:-$DEMO_CA_DIR/demo-ca.crt}"
WAF_CONF_DIR="${WAF_CONF_DIR:-$RUNTIME/waf}"
WAF_RULES_DIR="${WAF_RULES_DIR:-$RUNTIME/waf/rules}"
CRS_DIR="${CRS_DIR:-$EX_ROOT/waf/rules/coreruleset}"
APP_DATA_DIR="${APP_DATA_DIR:-$RUNTIME/lab-data}"
APP_STATIC_DIR="${APP_STATIC_DIR:-$EX_ROOT/app/static}"
SOCKET_DIR="${SOCKET_DIR:-/tmp/minnow-tpwaf}"
WAF_ENDPOINT_BASE="${WAF_ENDPOINT_BASE:-https://localhost}"

export HSM_SHARED_DIR HSM_DIR HSM_RUNTIME_DIR HSM_LIB HSM_UTIL HSM_OPENSSL_LIB \
       HSM_TOKENS_SOURCE HSM_TOKENS_DIR SOFTHSM2_CONF DEMO_CA_DIR DEMO_CA_KEY \
       DEMO_CA_CERT WAF_CONF_DIR WAF_RULES_DIR CRS_DIR APP_DATA_DIR APP_STATIC_DIR \
       SOCKET_DIR WAF_ENDPOINT_BASE

LD_LIBRARY_PATH="$HSM_OPENSSL_LIB:$WAF_PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
if [ -d "$EX_ROOT/lib/ossl-modules" ]; then
    OPENSSL_MODULES="${OPENSSL_MODULES:-$EX_ROOT/lib/ossl-modules}"
fi
OPENSSL_CONF="${OPENSSL_CONF:-/dev/null}"
export LD_LIBRARY_PATH OPENSSL_CONF OPENSSL_MODULES PKCS11_TOOL
