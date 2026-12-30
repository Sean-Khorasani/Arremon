#!/bin/sh
# Create the local demo root CA used for the manual CSR -> certificate flow.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/../scripts/env.sh"
mkdir -p "$DEMO_CA_DIR"
if [ -s "$DEMO_CA_CERT" ] && [ -s "$DEMO_CA_KEY" ] && [ "${RESET_CA:-0}" != "1" ]; then
    echo "demo CA already exists: $DEMO_CA_CERT"
    exit 0
fi
[ -n "${DEMO_OPENSSL:-}" ] && [ -x "$DEMO_OPENSSL" ] || {
    echo "demo-ca: OpenSSL >= 3.5 CLI with ML-DSA support not found (set DEMO_OPENSSL)" >&2
    exit 1
}
rm -f "$DEMO_CA_CERT" "$DEMO_CA_KEY" "$DEMO_CA_DIR/demo-ca.srl"
umask 077
"$DEMO_OPENSSL" ecparam -name secp384r1 -genkey -noout -out "$DEMO_CA_KEY"
cat > "$DEMO_CA_DIR/openssl.cnf" <<CNF
[req]
distinguished_name = dn
prompt = no
x509_extensions = v3_ca
[dn]
CN = Arremon HSM Demo Root CA
O = Arremon PKCS11 HSM Example
[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
CNF
"$DEMO_OPENSSL" req -x509 -new -key "$DEMO_CA_KEY" -sha384 -days 3650 \
    -config "$DEMO_CA_DIR/openssl.cnf" -extensions v3_ca -out "$DEMO_CA_CERT"
chmod 644 "$DEMO_CA_CERT"
echo "created demo CA: $DEMO_CA_CERT"
"$DEMO_OPENSSL" x509 -in "$DEMO_CA_CERT" -noout -subject -issuer -fingerprint -sha256
