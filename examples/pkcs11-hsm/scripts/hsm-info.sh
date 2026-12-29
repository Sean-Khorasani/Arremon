#!/bin/sh
# Show initialized SoftHSM slots (index, slot id, token label).
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
printf '%-6s %-14s %s\n' "INDEX" "SLOT_ID" "TOKEN_LABEL"
python3 "$HERE/pkcs11_slots.py"
