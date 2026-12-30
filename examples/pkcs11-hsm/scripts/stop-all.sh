#!/bin/sh
# Stop WAF proxies, webapp, demo ACME CA and any helper Arremon processes.
set -u
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
sh "$EX_ROOT/waf-proxy/stop.sh" all >/dev/null 2>&1 || true
sh "$EX_ROOT/webapp/stop.sh" >/dev/null 2>&1 || true
sh "$HERE/bootstrap-server.sh" stop >/dev/null 2>&1 || true
sh "$EX_ROOT/demo-ca/acme/stop.sh" >/dev/null 2>&1 || true
