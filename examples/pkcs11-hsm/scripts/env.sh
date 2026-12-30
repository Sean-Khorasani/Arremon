#!/bin/sh
# Shared environment for the PKCS#11/SoftHSM example scripts.
# Source this file from a shell:  . ./examples/pkcs11-hsm/scripts/env.sh
# Resolve the example root from BASH_SOURCE when available, else by walking up
# from the path of the script that sourced us ($0 in POSIX sh).
_self="${BASH_SOURCE:-$0}"
_d=$(CDPATH= cd -- "$(dirname -- "$_self")" 2>/dev/null && pwd) || _d="$(pwd)"
EX_ROOT=""
while [ -n "$_d" ] && [ "$_d" != "/" ]; do
    if [ -f "$_d/config.env" ] && [ -d "$_d/scripts" ]; then
        EX_ROOT="$_d"; break
    fi
    _d=$(dirname "$_d")
done
if [ -z "$EX_ROOT" ]; then
    echo "env.sh: cannot locate examples/pkcs11-hsm/config.env" >&2
    return 1 2>/dev/null || exit 1
fi
RUNTIME="${PKCS11_HSM_RUNTIME:-$EX_ROOT/runtime}"
BUNDLE=0
if [ -d "$EX_ROOT/hsm/runtime/lib/softhsm" ] && [ -d "$EX_ROOT/modules" ] && \
   [ -d "$EX_ROOT/lib" ] && [ -f "$RUNTIME/bin/arremon" ]; then
    BUNDLE=1
    ARREMON_ROOT="$EX_ROOT"
    export ARREMON_MODULE_DIR="$EX_ROOT/modules"
    export ARREMON_BIN="$RUNTIME/bin/arremon"
    export PKCS11_TOOL="$EX_ROOT/tools/pkcs11-tool"
else
    ARREMON_ROOT=$(CDPATH= cd -- "$EX_ROOT/../.." && pwd)
fi
export EX_ROOT RUNTIME BUNDLE
set -a
. "$EX_ROOT/config.env"
set +a
HSM_DIR="$EX_ROOT/hsm"
HSM_LIB="$HSM_DIR/runtime/lib/softhsm/libsofthsm2.so"
HSM_UTIL="$HSM_DIR/runtime/bin/softhsm2-util"
HSM_KEYCONV="$HSM_DIR/runtime/bin/softhsm2-keyconv"
HSM_OPENSSL_LIB="$HSM_DIR/runtime/lib"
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
HSM_TOKENS_DIR="$RUNTIME/tokens"
ARREMON_MODULE_DIR="${ARREMON_MODULE_DIR:-$ARREMON_ROOT/build/modules}"
DEMO_CA_DIR="${DEMO_CA_DIR:-$RUNTIME/demo-ca}"
DEMO_CA_KEY="${DEMO_CA_KEY:-$DEMO_CA_DIR/demo-ca.key}"
DEMO_CA_CERT="${DEMO_CA_CERT:-$DEMO_CA_DIR/demo-ca.crt}"
DEMO_CA_ROOT="${DEMO_CA_CERT}"
ACME_CA_RUNTIME="${ACME_CA_RUNTIME:-$RUNTIME/acme-ca}"
ACME_CA_PIDFILE="${ACME_CA_PIDFILE:-$RUNTIME/acme-ca/pebble.pid}"
ACME_CA_LOG="${ACME_CA_LOG:-$RUNTIME/logs/acme-ca.log}"
WAF_RULES_FILE="${WAF_RULES_FILE:-$EX_ROOT/waf-proxy/rules.conf}"
SOCKET_DIR="${SOCKET_DIR:-/tmp/arremon-hsm}"
WAF_ACTIVE_ADMIN="${WAF_ACTIVE_ADMIN:-$SOCKET_DIR/waf-active.sock}"
WAF_PASSIVE_ADMIN="${WAF_PASSIVE_ADMIN:-$SOCKET_DIR/waf-passive.sock}"
WEBAPP_ADMIN="${WEBAPP_ADMIN:-$SOCKET_DIR/webapp.sock}"
BOOTSTRAP_ADMIN="${BOOTSTRAP_ADMIN:-$SOCKET_DIR/bootstrap.sock}"
ACME_BOOTSTRAP_ADMIN="${ACME_BOOTSTRAP_ADMIN:-$SOCKET_DIR/acme-bootstrap.sock}"
ARREMON_BIN="${ARREMON_BIN:-$RUNTIME/bin/arremon}"
ARREMON_OPENSSL_PREFIX="${ARREMON_OPENSSL_PREFIX:-$HOME/.local/openssl-4.1.1}"

# OpenSSL >= 3.5 CLI is required to parse/sign ML-DSA CSRs in the demo CA.
if [ -z "${DEMO_OPENSSL:-}" ]; then
    if [ -x "$EX_ROOT/tools/openssl/openssl" ]; then
        DEMO_OPENSSL="$EX_ROOT/tools/openssl/openssl"
    else
        for cand in "$HOME/.local/bin/openssl" "$HOME/.local/openssl-4.1.1/bin/openssl" \
                    /usr/local/bin/openssl "$(command -v openssl 2>/dev/null || true)"; do
            [ -n "$cand" ] && [ -x "$cand" ] || continue
            if LD_LIBRARY_PATH="$HOME/.local/openssl-4.1.1/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
                "$cand" list -public-key-algorithms 2>/dev/null | grep -q 'ML-DSA-44'; then
                DEMO_OPENSSL="$cand"
                break
            fi
        done
    fi
fi
export ARREMON_ROOT HSM_DIR HSM_LIB HSM_UTIL HSM_KEYCONV HSM_OPENSSL_LIB \
       SOFTHSM2_CONF HSM_TOKENS_DIR ARREMON_MODULE_DIR DEMO_CA_DIR DEMO_CA_KEY \
       DEMO_CA_CERT DEMO_CA_ROOT ACME_CA_RUNTIME ACME_CA_PIDFILE ACME_CA_LOG \
       WAF_RULES_FILE SOCKET_DIR WAF_ACTIVE_ADMIN WAF_PASSIVE_ADMIN WEBAPP_ADMIN \
       BOOTSTRAP_ADMIN ACME_BOOTSTRAP_ADMIN ARREMON_BIN ARREMON_OPENSSL_PREFIX \
       DEMO_OPENSSL PKCS11_TOOL
if [ "$BUNDLE" = "1" ]; then
    LD_LIBRARY_PATH="$EX_ROOT/lib:$HSM_OPENSSL_LIB${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
else
    LD_LIBRARY_PATH="$HSM_OPENSSL_LIB${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
if [ -d "$EX_ROOT/lib/ossl-modules" ]; then
    OPENSSL_MODULES="${OPENSSL_MODULES:-$EX_ROOT/lib/ossl-modules}"
    export OPENSSL_MODULES
fi
OPENSSL_CONF="${OPENSSL_CONF:-/dev/null}"
export LD_LIBRARY_PATH OPENSSL_CONF
