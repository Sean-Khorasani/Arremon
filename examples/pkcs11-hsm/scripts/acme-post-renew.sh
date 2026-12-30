#!/bin/sh
# Import the ACME-issued certificates into the HSM as X.509 objects with the
# same CKA_IDs as their private keys. Safe to run after initial issuance or
# renewal; also used as Arremon's acme_renew_hook.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
mkdir -p "$RUNTIME/logs"
log="$RUNTIME/logs/acme-import.log"
for p in WEB_ACME_EC WEB_ACME_MLDSA; do
    eval "token=\${${p}_TOKEN}"
    eval "kid=\${${p}_ID}"
    eval "label=\${${p}_LABEL}"
    eval "cert=\${${p}_CERT}"
    if [ -s "$cert" ]; then
        sh "$HERE/import-cert.sh" "$token" "$kid" "$cert" "${label}-cert" >>"$log" 2>&1 || {
            echo "acme-post-renew: import failed for $p (see $log)" >&2; exit 1;
        }
    fi
done
echo "acme certificates imported into HSM" >>"$log"
