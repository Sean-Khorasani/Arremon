#!/bin/sh
# Foreground supervisor for the containerized LLM/MCP guardrail lab.
set -eu
LAB=/opt/arremon/examples/llm-guard
sh "$LAB/scripts/start.sh"
cleanup() {
    sh "$LAB/scripts/stop-all.sh" >/dev/null 2>&1 || true
    exit 0
}
trap cleanup INT TERM
while :; do
    sleep 3600 &
    wait $! || true
done
