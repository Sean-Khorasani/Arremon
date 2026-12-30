#!/bin/sh
# Sign a module .manifest with an Ed25519 private key (OpenSSL 3+).
#
# Usage: scripts/sign_module_manifest.sh <module.so> <key_id> <private-key.pem>
#
# The signature covers the canonical payload:
#   name=<module name>\nsha256=<binary sha256 hex>\n
# and is stored in the sibling .manifest as:
#   sig=ed25519:<base64>\nkey_id=<key_id>\n
# Arremon verifies it against trust keys in module_trust_dir,
# $MF_MODULE_TRUST_DIR or /etc/arremon/trusted-keys.d.
set -eu

if [ "$#" -ne 3 ]; then
    echo "usage: $0 <module.so> <key_id> <ed25519-private-key.pem>" >&2
    exit 2
fi

SO="$1"
KEY_ID="$2"
KEY="$3"
M="$SO.manifest"
[ -f "$M" ] || { echo "sign_module_manifest: missing $M" >&2; exit 1; }
[ -f "$KEY" ] || { echo "sign_module_manifest: missing key $KEY" >&2; exit 1; }

NAME=$(sed -n 's/^name=//p' "$M" | head -n 1)
SHA=$(sed -n 's/^sha256=//p' "$M" | head -n 1)
if [ -z "$NAME" ] || [ -z "$SHA" ]; then
    echo "sign_module_manifest: $M lacks name= or sha256=" >&2
    exit 1
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/mf-sign.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
printf 'name=%s\nsha256=%s\n' "$NAME" "$SHA" > "$TMP/payload"
openssl pkeyutl -sign -inkey "$KEY" -rawin -in "$TMP/payload" -out "$TMP/sig" >/dev/null 2>&1 || {
    echo "sign_module_manifest: openssl Ed25519 signing failed (OpenSSL >= 3 required)" >&2
    exit 1
}
SIG=$(base64 -w0 "$TMP/sig" 2>/dev/null || base64 "$TMP/sig" | tr -d '\n')
{
    printf 'name=%s\nsha256=%s\n' "$NAME" "$SHA"
    printf 'sig=ed25519:%s\n' "$SIG"
    printf 'key_id=%s\n' "$KEY_ID"
} > "$TMP/manifest"
mv "$TMP/manifest" "$M"
echo "signed $M (key_id=$KEY_ID)"
