#!/bin/sh
# Initialize (or reset) the copied Janus SoftHSM runtime with the example tokens.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"

mkdir -p "$SOCKET_DIR" 2>/dev/null || true; mkdir -p "$RUNTIME" "$RUNTIME/tokens" "$RUNTIME/conf" "$RUNTIME/certs" \
         "$RUNTIME/logs" "$RUNTIME/admin" "$RUNTIME/csr" "$ACME_WEBROOT" \
         "$DEMO_CA_DIR" "$ACME_CA_RUNTIME"

[ -x "$HSM_UTIL" ] || { echo "missing copied SoftHSM utility: $HSM_UTIL" >&2; exit 1; }
[ -f "$HSM_LIB" ] || { echo "missing copied SoftHSM module: $HSM_LIB" >&2; exit 1; }

if [ "${RESET_TOKENS:-1}" = "1" ] || [ ! -f "$RUNTIME/tokens/.initialized" ]; then
    rm -rf "$RUNTIME/tokens"
    rm -f "$RUNTIME"/certs/* "$RUNTIME"/csr/* "$RUNTIME"/logs/* "$RUNTIME"/admin/*.sock 2>/dev/null || true
    rm -rf "$RUNTIME/acme-webroot"
    mkdir -p "$RUNTIME/tokens" "$RUNTIME/certs" "$RUNTIME/csr" "$RUNTIME/logs" "$RUNTIME/acme-webroot"
    # Start from the Janus CryptoBOM HSM token store copied into hsm/linux-tokens.
    if [ -d "$HSM_DIR/linux-tokens" ]; then
        cp -a "$HSM_DIR/linux-tokens/." "$RUNTIME/tokens/"
    fi
    cat > "$SOFTHSM2_CONF" <<CONF
directories.tokendir = $RUNTIME/tokens
objectstore.backend = file
log.level = ERROR
slots.removable = false
CONF
    tokens="$WEB_MANUAL_EC_TOKEN $WEB_ACME_EC_TOKEN $WEB_MANUAL_MLDSA_TOKEN \
$WEB_ACME_MLDSA_TOKEN $WAF_ACTIVE_EC_TOKEN $WAF_PASSIVE_EC_TOKEN $WAF_MLDSA_TOKEN"
    for tok in $tokens; do
        if ! "$HSM_UTIL" --show-slots 2>/dev/null | grep -q "Label: *$tok"; then
            "$HSM_UTIL" --init-token --free --label "$tok" \
                --pin "$HSM_PIN" --so-pin "$HSM_SO_PIN" >/dev/null
        fi
    done
    touch "$RUNTIME/tokens/.initialized"
fi
echo "SoftHSM tokens ready under $RUNTIME/tokens"
"$HERE/hsm-info.sh"
