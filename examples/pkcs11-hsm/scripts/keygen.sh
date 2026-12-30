#!/bin/sh
# Generate ECDSA and ML-DSA key pairs on distinct SoftHSM slots using Arremon's
# PKCS#11 provider (admin crypto keygen). Idempotent: existing keys are kept.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
[ -x "$ARREMON_BIN" ] || sh "$HERE/build-arremon.sh"
sh "$HERE/render-conf.sh" >/dev/null
. "$RUNTIME/conf/pkcs11.env"
sh "$HERE/bootstrap-server.sh" start

identities="WEB_MANUAL_EC WEB_ACME_EC WEB_MANUAL_MLDSA WEB_ACME_MLDSA WAF_ACTIVE_EC WAF_PASSIVE_EC WAF_MLDSA"
for p in $identities; do
    eval "token=\${${p}_TOKEN}"
    eval "kid=\${${p}_ID}"
    eval "label=\${${p}_LABEL}"
    eval "alg=\${${p}_ALG}"
    eval "uri=\${${p}_URI}"
    eval "slot=\${${p}_SLOT_INDEX}"
    if "$ARREMON_BIN" --admin "$BOOTSTRAP_ADMIN" crypto public-key pkcs11 "$uri" >/dev/null 2>&1; then
        echo "key exists: $p token=$token slot=$slot id=$kid alg=$alg"
        continue
    fi
    keygen_uri="$uri;label=$label"
    out=$("$ARREMON_BIN" --admin "$BOOTSTRAP_ADMIN" crypto keygen pkcs11 "$keygen_uri" "$alg" 2>&1)
    case "$out" in
        OK*) echo "generated: $p token=$token slot=$slot id=$kid alg=$alg ($out)" ;;
        *) echo "keygen failed for $p: $out" >&2; sh "$HERE/bootstrap-server.sh" stop; exit 1 ;;
    esac
    # Verify the public key object is readable through the provider API.
    "$ARREMON_BIN" --admin "$BOOTSTRAP_ADMIN" crypto public-key pkcs11 "$uri" >/dev/null
done
sh "$HERE/bootstrap-server.sh" stop
