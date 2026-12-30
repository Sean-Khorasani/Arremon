#!/bin/sh
# Render runtime configs and test-console endpoint metadata.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
mkdir -p "$RUNTIME/conf" "$RUNTIME/logs" "$RUNTIME/lab-data" "$SOCKET_DIR"
python3 - "$EX_ROOT" "$RUNTIME" "$RULES_FILE" <<'PY'
import json, os, sys
from pathlib import Path
ex_root, runtime, rules_file = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
vals = dict(os.environ)
rules = "\n".join("    " + ln if ln.strip() else ln for ln in rules_file.read_text().splitlines())
repl = {
    "WAF_WORKERS": vals.get("WAF_WORKERS", "1"),
    "ACTIVE_ADMIN": vals["ACTIVE_ADMIN"],
    "PASSIVE_ADMIN": vals["PASSIVE_ADMIN"],
    "DIRECT_ADMIN": vals["DIRECT_ADMIN"],
    "RUNTIME": str(runtime),
    "APP_STATIC_DIR": vals["APP_STATIC_DIR"],
    "APP_BIND": vals.get("APP_BIND", "127.0.0.1"),
    "APP_BACKEND": vals["APP_BACKEND"],
    "WAF_ACTIVE_PORT": vals["WAF_ACTIVE_PORT"],
    "WAF_PASSIVE_PORT": vals["WAF_PASSIVE_PORT"],
    "APP_DIRECT_PORT": vals["APP_DIRECT_PORT"],
    "RULES": rules,
}
for src, dst in (("active.conf.in", "active.conf"), ("passive.conf.in", "passive.conf"), ("direct.conf.in", "direct.conf")):
    tpl = (ex_root / "waf-proxy" / src).read_text()
    for k, v in repl.items():
        tpl = tpl.replace("${" + k + "}", str(v))
    if "${" in tpl:
        sys.exit(f"unresolved placeholder in {src}")
    (runtime / "conf" / dst).write_text(tpl)
endpoints = {
    "direct": {"label": "Direct (no WAF)", "port": int(vals["APP_DIRECT_PORT"]), "scheme": "http", "kind": "direct"},
    "waf_active": {"label": "Arremon embedded WAF · active (block)", "port": int(vals["WAF_ACTIVE_PORT"]), "scheme": "http", "kind": "active"},
    "waf_passive": {"label": "Arremon embedded WAF · passive (detect)", "port": int(vals["WAF_PASSIVE_PORT"]), "scheme": "http", "kind": "detect"},
}
(runtime / "conf" / "endpoints.json").write_text(json.dumps(endpoints, indent=2) + "\n")
PY
