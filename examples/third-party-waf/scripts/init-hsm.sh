#!/bin/sh
# Initialize (or reset) the example's SoftHSM token store using the copied
# Janus CryptoBOM SoftHSM 2.7.0 runtime, and create five example tokens.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"

[ -x "$HSM_UTIL" ] || { echo "missing SoftHSM utility: $HSM_UTIL" >&2; exit 1; }
[ -f "$HSM_LIB" ] || { echo "missing SoftHSM module: $HSM_LIB" >&2; exit 1; }

mkdir -p "$SOCKET_DIR" 2>/dev/null || true
mkdir -p "$RUNTIME" "$RUNTIME/conf" "$RUNTIME/certs" "$RUNTIME/csr" "$RUNTIME/logs" \
         "$RUNTIME/tmp" "$RUNTIME/bin" "$APP_DATA_DIR" "$WAF_CONF_DIR" "$WAF_RULES_DIR" \
         "$RUNTIME/run" "$DEMO_CA_DIR"

reset=0
if [ "${RESET_TOKENS:-1}" = "1" ] || [ ! -f "$RUNTIME/tokens/.initialized" ]; then
    reset=1
fi
if [ "$reset" = "1" ]; then
    rm -rf "$RUNTIME/tokens" "$WAF_CONF_DIR" "$WAF_RULES_DIR"
    rm -f "$RUNTIME"/certs/* "$RUNTIME"/csr/* "$RUNTIME"/logs/* \
          "$RUNTIME"/conf/*.env "$RUNTIME"/conf/*.conf 2>/dev/null || true
    rm -rf "$APP_DATA_DIR" "$RUNTIME"/lab-data
    mkdir -p "$RUNTIME/tokens" "$RUNTIME/certs" "$RUNTIME/csr" "$RUNTIME/logs" \
             "$RUNTIME/tmp" "$RUNTIME/bin" "$APP_DATA_DIR" "$WAF_CONF_DIR" \
             "$WAF_RULES_DIR" "$RUNTIME/run" "$DEMO_CA_DIR"
    if [ -d "$HSM_TOKENS_SOURCE" ]; then
        cp -a "$HSM_TOKENS_SOURCE/." "$RUNTIME/tokens/"
    fi
    cat > "$SOFTHSM2_CONF" <<CONF
directories.tokendir = $RUNTIME/tokens
objectstore.backend = file
log.level = ERROR
slots.removable = false
CONF
    tokens="$APP_DIRECT_TOKEN $MODSEC_ACTIVE_TOKEN $MODSEC_DETECT_TOKEN \
$CORAZA_ACTIVE_TOKEN $CORAZA_DETECT_TOKEN"
    for tok in $tokens; do
        if ! "$HSM_UTIL" --show-slots 2>/dev/null | grep -q "Label: *$tok"; then
            "$HSM_UTIL" --init-token --free --label "$tok" \
                --pin "$HSM_PIN" --so-pin "$HSM_SO_PIN" >/dev/null
        fi
    done
    touch "$RUNTIME/tokens/.initialized"
fi
echo "SoftHSM tokens ready under $RUNTIME/tokens"
printf '%-6s %-14s %s\n' "INDEX" "SLOT_ID" "TOKEN_LABEL"
python3 "$HERE/pkcs11_slots.py"
