#!/bin/sh
# Create a local demo root CA for the manual CSR -> cert -> HSM X.509 flow.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
mkdir -p "$DEMO_CA_DIR"
if [ -s "$DEMO_CA_CERT" ] && [ -s "$DEMO_CA_KEY" ] && [ "${RESET_CA:-0}" != "1" ]; then
    echo "demo CA already exists: $DEMO_CA_CERT"
    exit 0
fi
rm -f "$DEMO_CA_CERT" "$DEMO_CA_KEY" "$DEMO_CA_DIR/demo-ca.srl"
umask 077
"$DEMO_OPENSSL" ecparam -name secp384r1 -genkey -noout -out "$DEMO_CA_KEY"
cat > "$DEMO_CA_DIR/openssl.cnf" <<CNF
[req]
distinguished_name = dn
prompt = no
x509_extensions = v3_ca
[dn]
CN = Arremon Third-Party WAF Demo Root CA
O = Arremon WAF Example
[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
CNF
"$DEMO_OPENSSL" req -x509 -new -key "$DEMO_CA_KEY" -sha384 -days 3650 \
    -config "$DEMO_CA_DIR/openssl.cnf" -extensions v3_ca -out "$DEMO_CA_CERT" >/dev/null
chmod 644 "$DEMO_CA_CERT"
echo "created demo CA: $DEMO_CA_CERT"
"$DEMO_OPENSSL" x509 -in "$DEMO_CA_CERT" -noout -subject -fingerprint -sha256
