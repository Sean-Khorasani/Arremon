#!/bin/sh
# Render runtime configs from config.env + live SoftHSM slot table.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
mkdir -p "$SOCKET_DIR" 2>/dev/null || true
mkdir -p "$RUNTIME/conf" "$RUNTIME/certs" "$RUNTIME/logs" "$RUNTIME/run" "$RUNTIME/tmp" \
         "$WAF_CONF_DIR" "$WAF_RULES_DIR" "$APP_DATA_DIR"
python3 "$HERE/pkcs11_slots.py" > "$RUNTIME/slots.tsv"
python3 "$HERE/render-conf.py"
