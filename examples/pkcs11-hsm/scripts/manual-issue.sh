#!/bin/sh
# Manual certificate workflow:
#   Arremon PKCS#11 key -> CSR script (admin provider sign) -> demo CA signs ->
#   leaf certificate imported back into the same SoftHSM slot as an X.509
#   object with the same CKA_ID, and exported PEM for Arremon tls_cert.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
[ -x "$ARREMON_BIN" ] || sh "$HERE/build-arremon.sh"
sh "$HERE/render-conf.sh" >/dev/null
. "$RUNTIME/conf/pkcs11.env"
sh "$EX_ROOT/demo-ca/init-ca.sh" >/dev/null
sh "$HERE/bootstrap-server.sh" start

identities="WEB_MANUAL_EC WEB_MANUAL_MLDSA WAF_ACTIVE_EC WAF_PASSIVE_EC WAF_MLDSA"
for p in $identities; do
    eval "token=\${${p}_TOKEN}"
    eval "kid=\${${p}_ID}"
    eval "label=\${${p}_LABEL}"
    eval "alg=\${${p}_ALG}"
    eval "uri=\${${p}_URI}"
    eval "cert=\${${p}_CERT}"
    eval "domain=\${${p}_DOMAIN}"
    name=$(printf '%s' "$p" | tr '[:upper:]_' '[:lower:]-')
    csr_der="$RUNTIME/csr/$name.csr.der"
    csr_pem="$RUNTIME/csr/$name.csr.pem"
    mkdir -p "$RUNTIME/csr" "$(dirname "$cert")"
    python3 "$HERE/make-csr.py" --admin "$BOOTSTRAP_ADMIN" --uri "$uri" \
        --alg "$alg" --cn "$domain" --dns "$domain" --dns localhost \
        --ip 127.0.0.1 --out-der "$csr_der" --out-pem "$csr_pem"
    sh "$EX_ROOT/demo-ca/sign-csr.sh" "$csr_pem" "$cert" "$domain" \
        "DNS:$domain,DNS:localhost,IP:127.0.0.1"
    sh "$HERE/import-cert.sh" "$token" "$kid" "$cert" "${label}-cert"
    echo "manual issued: $p token=$token id=$kid cert=$cert"
done
sh "$HERE/bootstrap-server.sh" stop
