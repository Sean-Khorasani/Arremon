#!/bin/sh
# Import a PEM/DER X.509 cert into a SoftHSM token as CKO_CERTIFICATE with the
# same CKA_ID as its private/public key pair.
# Usage: import-cert.sh <token> <id-hex> <cert.pem|der> [label] [pin]
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
PKCS11_TOOL="${PKCS11_TOOL:-pkcs11-tool}"
token=$1; id=$2; cert=$3; label=${4:-cert-$id}; pin=${5:-$HSM_PIN}
[ -f "$cert" ] || { echo "missing certificate $cert" >&2; exit 1; }
tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/arremon-tpwaf-cert-XXXXXX")
trap 'rm -rf "$tmpdir"' EXIT
der="$tmpdir/cert.der"
if grep -q 'BEGIN CERTIFICATE' "$cert" 2>/dev/null; then
    "$DEMO_OPENSSL" x509 -in "$cert" -outform DER -out "$der" >/dev/null 2>&1
else
    cp "$cert" "$der"
fi
"$PKCS11_TOOL" --module "$HSM_LIB" --token-label "$token" --login --pin "$pin" \
    --delete-object --type cert --id "$id" >/dev/null 2>&1 || true
out=$("$PKCS11_TOOL" --module "$HSM_LIB" --token-label "$token" --login --pin "$pin" \
    --write-object "$der" --type cert --id "$id" --label "$label" 2>&1) || {
    echo "$out" >&2; exit 1;
}
list=$("$PKCS11_TOOL" --module "$HSM_LIB" --token-label "$token" --login --pin "$pin" -O 2>/dev/null)
printf '%s\n' "$list" | grep -q "Certificate Object" || {
    echo "import-cert: no certificate object visible on token $token" >&2; exit 1;
}
echo "imported X.509 cert into token $token id=$id label=$label ($(basename "$cert"))"
