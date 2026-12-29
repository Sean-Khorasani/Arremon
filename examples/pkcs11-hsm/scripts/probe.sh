#!/bin/sh
# End-to-end verification of the PKCS#11/SoftHSM webapp + WAF examples.
# Default: resets tokens, re-runs setup, starts both examples, exercises all
# manual/ACME/ML-DSA/WAF/SOC paths, then stops everything.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
export ACME_RENEW_INTERVAL="${PROBE_ACME_RENEW_INTERVAL:-10}"
. "$HERE/env.sh"
exec python3 "$HERE/probe.py"
