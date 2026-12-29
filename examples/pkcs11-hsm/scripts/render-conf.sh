#!/bin/sh
# Render runtime/*.conf and runtime/conf/pkcs11.env from config.env + live slots.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
mkdir -p "$SOCKET_DIR" 2>/dev/null || true; mkdir -p "$RUNTIME/conf" "$RUNTIME/certs" "$RUNTIME/logs" "$RUNTIME/admin" "$RUNTIME/acme-webroot"
if [ ! -f "$SOFTHSM2_CONF" ] && [ -d "$RUNTIME/tokens" ]; then
    cat > "$SOFTHSM2_CONF" <<CONF
directories.tokendir = $RUNTIME/tokens
objectstore.backend = file
log.level = ERROR
slots.removable = false
CONF
fi
python3 "$HERE/pkcs11_slots.py" > "$RUNTIME/slots.tsv"
python3 "$HERE/render-conf.py"
