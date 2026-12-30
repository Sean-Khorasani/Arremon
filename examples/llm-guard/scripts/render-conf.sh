#!/bin/sh
# Render runtime Arremon configs and endpoint metadata for the lab.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"
mkdir -p "$RUNTIME/conf" "$RUNTIME/logs" "$RUNTIME/lab-data" "$RUNTIME/run" "$SOCKET_DIR"
python3 - "$EX_ROOT" "$RUNTIME" <<'PY'
import json, os, sys
from pathlib import Path
ex_root, runtime = Path(sys.argv[1]), Path(sys.argv[2])
vals = dict(os.environ)
repl = {
    "GUARD_WORKERS": vals.get("GUARD_WORKERS", "1"),
    "ENFORCE_ADMIN": vals["ENFORCE_ADMIN"],
    "OBSERVE_ADMIN": vals["OBSERVE_ADMIN"],
    "DIRECT_ADMIN": vals["DIRECT_ADMIN"],
    "RUNTIME": str(runtime),
    "APP_BIND": vals.get("APP_BIND", "127.0.0.1"),
    "APP_BACKEND": vals["APP_BACKEND"],
    "GUARD_ENFORCE_PORT": vals["GUARD_ENFORCE_PORT"],
    "GUARD_OBSERVE_PORT": vals["GUARD_OBSERVE_PORT"],
    "GUARD_DIRECT_PORT": vals["GUARD_DIRECT_PORT"],
}
for src, dst in (("enforce.conf.in", "enforce.conf"),
                 ("observe.conf.in", "observe.conf"),
                 ("direct.conf.in", "direct.conf")):
    tpl = (ex_root / "guard" / src).read_text()
    for k, v in repl.items():
        tpl = tpl.replace("${" + k + "}", str(v))
    if "${" in tpl:
        sys.exit(f"unresolved placeholder in {src}")
    (runtime / "conf" / dst).write_text(tpl)
endpoints = {
    "direct": {
        "label": "Direct (no guard)",
        "port": int(vals["GUARD_DIRECT_PORT"]),
        "scheme": "http",
        "kind": "direct",
    },
    "guard_enforce": {
        "label": "LLM Guard · enforce",
        "port": int(vals["GUARD_ENFORCE_PORT"]),
        "scheme": "http",
        "kind": "enforce",
    },
    "guard_observe": {
        "label": "LLM Guard · observe",
        "port": int(vals["GUARD_OBSERVE_PORT"]),
        "scheme": "http",
        "kind": "observe",
    },
}
(runtime / "conf" / "endpoints.json").write_text(json.dumps(endpoints, indent=2) + "\n")
PY
