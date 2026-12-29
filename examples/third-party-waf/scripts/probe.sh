#!/bin/sh
# End-to-end verification for the ModSecurity + Coraza third-party WAF lab.
# Resets/runs setup (unless PROBE_SKIP_SETUP=1), starts all 5 HSM TLS
# listeners + app, runs the vulnerability matrix and audits, then stops all.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
exec python3 "$HERE/probe.py"
