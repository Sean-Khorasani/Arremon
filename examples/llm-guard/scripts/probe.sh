#!/bin/sh
# End-to-end verification for the Arremon LLM/MCP guardrail lab.
# Restarts the mock backend and all three listeners, checks configs, UI, the
# 18-case matrix, audit JSONL, metrics and clean shutdown, then exits nonzero
# on any failed expectation.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
exec python3 "$HERE/probe.py"
