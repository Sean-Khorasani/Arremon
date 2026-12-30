#!/bin/sh
# One-time setup for the PKCS#11/SoftHSM examples:
#   copy/reset tokens -> build Arremon (OpenSSL backend) + modules -> render
#   configs -> create demo CA -> generate HSM keys -> manual CSR/CA/X.509 ->
#   ACME bootstrap issuance/X.509.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
mkdir -p "$RUNTIME/logs"
sh "$HERE/init-hsm.sh"
sh "$HERE/build-arremon.sh"
sh "$HERE/render-conf.sh"
sh "$EX_ROOT/demo-ca/init-ca.sh"
sh "$HERE/keygen.sh"
sh "$HERE/manual-issue.sh"
if [ "${SKIP_ACME:-0}" != "1" ]; then
    sh "$HERE/acme-bootstrap.sh"
fi
echo
echo "Setup complete. Start the examples with:"
echo "  sh $EX_ROOT/webapp/start.sh      # vulnerable app behind 4 HSM TLS listeners (:8443-:8446)"
echo "  sh $EX_ROOT/waf-proxy/start.sh   # active WAF :9443/:9445 + passive WAF :9444"
echo "Or run the end-to-end probe: sh $EX_ROOT/scripts/probe.sh"
