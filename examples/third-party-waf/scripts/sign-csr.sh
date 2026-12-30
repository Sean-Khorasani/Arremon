#!/bin/sh
# Sign an ECDSA CSR with the local demo CA.
# Usage: sign-csr.sh <csr.pem> <out-cert.pem> <cn> <SAN list>
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
csr=$1; out=$2; cn=$3; sans=$4
[ -s "$DEMO_CA_CERT" ] && [ -s "$DEMO_CA_KEY" ] || sh "$HERE/init-ca.sh" >/dev/null
mkdir -p "$(dirname "$out")"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/arremon-tpwaf-sign-XXXXXX")
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/ext.cnf" <<CNF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = $sans
CNF
"$DEMO_OPENSSL" x509 -req -in "$csr" \
    -CA "$DEMO_CA_CERT" -CAkey "$DEMO_CA_KEY" \
    -CAserial "$DEMO_CA_DIR/demo-ca.srl" -CAcreateserial \
    -days 365 -sha256 -extfile "$tmp/ext.cnf" -out "$out" >/dev/null
chmod 644 "$out"
"$DEMO_OPENSSL" verify -CAfile "$DEMO_CA_CERT" "$out" >/dev/null
"$DEMO_OPENSSL" x509 -in "$out" -noout -subject -issuer -serial
