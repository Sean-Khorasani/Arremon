#!/bin/sh
# One-time setup for the third-party WAF lab:
#   SoftHSM tokens -> build/find ModSecurity+Coraza libs -> Arremon OpenSSL build
#   -> render configs -> demo CA -> HSM keys -> HSM-signed CSR/cert/import.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
mkdir -p "$RUNTIME/logs"
sh "$HERE/init-hsm.sh"
sh "$HERE/build-third-party-waf.sh"
sh "$HERE/build-arremon.sh"
sh "$HERE/render-conf.sh"
sh "$HERE/init-ca.sh"
sh "$HERE/keygen.sh"
sh "$HERE/manual-issue.sh"
echo
echo "Setup complete. Start the lab with:"
echo "  sh $EX_ROOT/scripts/start.sh        # backend + direct + 4 WAF TLS listeners"
echo "  sh $EX_ROOT/scripts/stop-all.sh     # stop everything"
echo "Or run the automatic end-to-end probe: sh $EX_ROOT/scripts/probe.sh"
