#!/bin/sh
# Shared environment for the Janus + Arremon example scripts.
# Usage: . "$(dirname "$0")/env.sh"
_self="${BASH_SOURCE:-$0}"
_d=$(CDPATH= cd -- "$(dirname -- "$_self")" 2>/dev/null && pwd) || _d="$(pwd)"
EX_ROOT=""
while [ -n "$_d" ] && [ "$_d" != "/" ]; do
    if [ -f "$_d/config.env" ] && [ -d "$_d/scripts" ] && [ -f "$_d/configs/arremon.conf.in" ]; then
        EX_ROOT="$_d"
        break
    fi
    _d=$(dirname "$_d")
done
if [ -z "$EX_ROOT" ]; then
    echo "env.sh: cannot locate examples/janus/config.env" >&2
    return 1 2>/dev/null || exit 1
fi
ARREMON_ROOT=$(CDPATH= cd -- "$EX_ROOT/../.." && pwd)

# Load defaults without overriding variables already exported by the caller.
set -a
. "$EX_ROOT/config.env"
set +a

RUNTIME="${JANUS_EXAMPLE_RUNTIME:-$EX_ROOT/runtime}"

# Persisted TLS mode (setup.sh --hsm writes "pkcs11"; --pem writes "pem").
if [ -z "${ARREMON_TLS_MODE:-}" ] && [ -f "$RUNTIME/tls-mode" ]; then
    ARREMON_TLS_MODE=$(cat "$RUNTIME/tls-mode" 2>/dev/null || true)
fi
ARREMON_TLS_MODE="${ARREMON_TLS_MODE:-pem}"

# Locate the Janus CryptoBOM repository if the caller did not set JANUS_REPO.
if [ -z "${JANUS_REPO:-}" ]; then
    for cand in "$ARREMON_ROOT/../Janus_CryptoBOM" "$ARREMON_ROOT/../janus" \
                "$ARREMON_ROOT/../janus-cryptobom" "$HOME/Janus_CryptoBOM"; do
        if [ -f "$cand/server/go.mod" ] || [ -f "$cand/server/janus-server" ]; then
            JANUS_REPO=$(CDPATH= cd -- "$cand" && pwd)
            break
        fi
    done
fi

SECRETS="$RUNTIME/secrets"
LOGS="$RUNTIME/logs"
RUN="$RUNTIME/run"
CONF_DIR="$RUNTIME/conf"
TLS_DIR="$RUNTIME/tls"
UI_DIR="$RUNTIME/ui"
HSM_DIR="$RUNTIME/hsm"
# Unix-domain admin sockets live under /tmp: some workspaces (e.g. WSL drvfs on
# /mnt/d) reject AF_UNIX bind() with EOPNOTSUPP.
SOCK_DIR="${JANUS_EXAMPLE_SOCK_DIR:-/tmp/arremon-janus}"
ADMIN_SOCK="${ARREMON_ADMIN_SOCK:-$SOCK_DIR/arremon-admin.sock}"
ARREMON_CONF="${ARREMON_CONF:-$CONF_DIR/arremon.conf}"

ARREMON_BIN="${ARREMON_BIN:-$ARREMON_ROOT/arremon}"
if [ "$ARREMON_TLS_MODE" = "pkcs11" ]; then
    ARREMON_RUN_BIN="${ARREMON_HSM_BIN:-$RUNTIME/bin/arremon-openssl}"
else
    ARREMON_RUN_BIN="$ARREMON_BIN"
fi
JANUS_SERVER_BIN="${JANUS_SERVER_BIN:-$RUNTIME/bin/janus-server}"
ARREMON_MODULE_DIR="${ARREMON_MODULE_DIR:-$ARREMON_ROOT/build/modules}"
TLS_CERT="${TLS_CERT:-$TLS_DIR/server.crt}"
TLS_KEY="${TLS_KEY:-$TLS_DIR/server.key}"
# Agent gRPC edge mTLS PKI (always file-based, independent of the dashboard
# listener's PKCS#11 mode).
AGENT_CA_CERT="${AGENT_CA_CERT:-$TLS_DIR/agent-ca.crt}"
AGENT_CA_KEY="${AGENT_CA_KEY:-$TLS_DIR/agent-ca.key}"
AGENT_EDGE_CERT="${AGENT_EDGE_CERT:-$TLS_DIR/agent-edge.crt}"
AGENT_EDGE_KEY="${AGENT_EDGE_KEY:-$TLS_DIR/agent-edge.key}"
AGENT_CLIENT_CERT="${AGENT_CLIENT_CERT:-$TLS_DIR/agent-client.crt}"
AGENT_CLIENT_KEY="${AGENT_CLIENT_KEY:-$TLS_DIR/agent-client.key}"
if [ "$ARREMON_TLS_MODE" = "pkcs11" ]; then
    TLS_CERT="$TLS_DIR/hsm-server.crt"
    TLS_KEY_URI="${TLS_KEY_URI:-$(cat "$HSM_DIR/tls-key.uri" 2>/dev/null || true)}"
fi

COMMAND_SIGNING_KEY_FILE="$SECRETS/command-signing.key"
JWT_SECRET_FILE="$SECRETS/jwt.key"
ADMIN_PASSWORD_FILE="$SECRETS/admin.password"
DB_PASSWORD_FILE="$SECRETS/db.password"
AGENT_KEY_MASTER_FILE="$SECRETS/agent-key-master.key"
DB_URL_FILE="$RUNTIME/database.url"
AGENT_CONFIG="$RUNTIME/janus-agent.toml"
AGENT_SCAN_ROOT="${AGENT_SCAN_ROOT:-$RUNTIME/scan}"
AGENT_BIN="${AGENT_BIN:-$RUNTIME/bin/janus-agent}"

export EX_ROOT ARREMON_ROOT JANUS_REPO RUNTIME SECRETS LOGS RUN CONF_DIR TLS_DIR \
       UI_DIR HSM_DIR SOCK_DIR ADMIN_SOCK ARREMON_CONF ARREMON_BIN ARREMON_RUN_BIN \
       JANUS_SERVER_BIN ARREMON_MODULE_DIR TLS_CERT TLS_KEY TLS_KEY_URI \
       AGENT_CA_CERT AGENT_CA_KEY AGENT_EDGE_CERT AGENT_EDGE_KEY \
       AGENT_CLIENT_CERT AGENT_CLIENT_KEY ARREMON_GRPC_PORT \
       COMMAND_SIGNING_KEY_FILE JWT_SECRET_FILE ADMIN_PASSWORD_FILE \
       DB_PASSWORD_FILE AGENT_KEY_MASTER_FILE DB_URL_FILE AGENT_CONFIG AGENT_SCAN_ROOT AGENT_BIN \
       JANUS_BIND JANUS_PUBLIC_HOST JANUS_HTTP_PORT_1 JANUS_HTTP_PORT_2 \
       JANUS_GRPC_PORT_1 JANUS_GRPC_PORT_2 ARREMON_HTTPS_PORT PG_PORT \
       PG_CONTAINER ARREMON_TLS_MODE ARREMON_WORKERS \
       JANUS_API_RATE_LIMIT_PER_MIN JANUS_TRUSTED_PROXIES ARREMON_OPENSSL_PREFIX SOFTHSM2_LIB \
       SOFTHSM2_UTIL PKCS11_TOOL
