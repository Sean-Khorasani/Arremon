#!/bin/sh
# Manual certificate workflow for all HSM TLS identities:
#   Arremon PKCS#11 key -> HSM-signed CSR (make-csr.py) -> demo CA signs ->
#   leaf cert imported into the same SoftHSM token as X.509 with same CKA_ID.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
[ -x "$ARREMON_BIN" ] || sh "$HERE/build-arremon.sh"
sh "$HERE/render-conf.sh" >/dev/null
. "$RUNTIME/conf/pkcs11.env"
sh "$HERE/init-ca.sh" >/dev/null
sh "$HERE/bootstrap-server.sh" start
identities="APP_DIRECT MODSEC_ACTIVE MODSEC_DETECT CORAZA_ACTIVE CORAZA_DETECT"
for p in $identities; do
    eval "token=\${${p}_TOKEN}"; eval "kid=\${${p}_ID}"
    eval "label=\${${p}_LABEL}"; eval "alg=\${${p}_ALG}"
    eval "uri=\${${p}_URI}"; eval "cert=\${${p}_CERT}"
    eval "domain=\${${p}_DOMAIN}"
    name=$(printf '%s' "$p" | tr '[:upper:]_' '[:lower:]-')
    csr_der="$RUNTIME/csr/$name.csr.der"
    csr_pem="$RUNTIME/csr/$name.csr.pem"
    mkdir -p "$RUNTIME/csr" "$(dirname "$cert")"
    python3 "$HERE/make-csr.py" --admin "$BOOTSTRAP_ADMIN" --uri "$uri" \
        --alg "$alg" --cn "$domain" --dns "$domain" --dns localhost \
        --ip 127.0.0.1 --out-der "$csr_der" --out-pem "$csr_pem"
    sh "$HERE/sign-csr.sh" "$csr_pem" "$cert" "$domain" \
        "DNS:$domain,DNS:localhost,IP:127.0.0.1"
    sh "$HERE/import-cert.sh" "$token" "$kid" "$cert" "${label}-cert"
    echo "manual issued: $p token=$token id=$kid cert=$cert"
done
sh "$HERE/bootstrap-server.sh" stop
