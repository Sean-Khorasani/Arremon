#!/bin/sh
# Sign a CSR (ECDSA or ML-DSA) with the local demo CA.
# Usage: sign-csr.sh <csr.pem|csr.der> <out-cert.pem> <cn> <SAN list>
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/../scripts/env.sh"
csr=$1; out=$2; cn=$3; sans=$4
if [ ! -s "$DEMO_CA_CERT" ] || [ ! -s "$DEMO_CA_KEY" ]; then
    sh "$HERE/init-ca.sh"
fi
mkdir -p "$(dirname "$out")"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/arremon-hsm-sign-XXXXXX")
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/ext.cnf" <<CNF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = $sans
CNF
case "$csr" in
    *.der) inform=DER ;;
    *)     inform=PEM ;;
esac
"$DEMO_OPENSSL" x509 -req -inform "$inform" -in "$csr" \
    -CA "$DEMO_CA_CERT" -CAkey "$DEMO_CA_KEY" \
    -CAserial "$DEMO_CA_DIR/demo-ca.srl" -CAcreateserial \
    -days 365 -sha384 -extfile "$tmp/ext.cnf" -out "$out" >/dev/null
chmod 644 "$out"
"$DEMO_OPENSSL" verify -CAfile "$DEMO_CA_CERT" "$out" >/dev/null
"$DEMO_OPENSSL" x509 -in "$out" -noout -subject -issuer -serial
