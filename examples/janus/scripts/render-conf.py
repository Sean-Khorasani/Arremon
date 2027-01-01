#!/usr/bin/env python3
"""Render runtime Arremon + Janus agent configs from examples/janus templates."""
import os
import stat
import sys
from pathlib import Path

env = os.environ
ex_root = Path(env["EX_ROOT"])
runtime = Path(env["RUNTIME"])
conf_dir = Path(env["CONF_DIR"])
tls_mode = env.get("ARREMON_TLS_MODE", "pem")
ui_dir = Path(env["UI_DIR"])
cert = Path(env["TLS_CERT"])

if not (ui_dir / "index.html").is_file():
    sys.exit(f"missing UI bundle at {ui_dir}/index.html -- run scripts/setup.sh")

common = {
    "ARREMON_WORKERS": env.get("ARREMON_WORKERS", "2"),
    "ADMIN_SOCK": env["ADMIN_SOCK"],
    "LOG_DIR": env["LOGS"],
    "JANUS_BIND": env["JANUS_BIND"],
    "ARREMON_HTTPS_PORT": env["ARREMON_HTTPS_PORT"],
    "JANUS_HTTP_PORT_1": env["JANUS_HTTP_PORT_1"],
    "JANUS_HTTP_PORT_2": env["JANUS_HTTP_PORT_2"],
    "JANUS_GRPC_PORT_1": env["JANUS_GRPC_PORT_1"],
    "JANUS_GRPC_PORT_2": env["JANUS_GRPC_PORT_2"],
    "ARREMON_GRPC_PORT": env.get("ARREMON_GRPC_PORT", "28444"),
    "AGENT_EDGE_CERT": env.get("AGENT_EDGE_CERT", str(runtime / "tls" / "agent-edge.crt")),
    "AGENT_EDGE_KEY": env.get("AGENT_EDGE_KEY", str(runtime / "tls" / "agent-edge.key")),
    "AGENT_CA_CERT": env.get("AGENT_CA_CERT", str(runtime / "tls" / "agent-ca.crt")),
    "UI_DIR": str(ui_dir),
    "TLS_CERT": str(cert),
    "ARREMON_MODULE_DIR": env["ARREMON_MODULE_DIR"],
}

if tls_mode == "pkcs11":
    hsm = runtime / "hsm"
    def read_text(name):
        p = hsm / name
        if not p.is_file() or not p.read_text().strip():
            sys.exit(f"missing PKCS#11 setup file {p}; run scripts/setup.sh --hsm")
        return p.read_text().strip()
    common.update({
        "TLS_KEY": read_text("tls-key.uri"),
        "HSM_LIBRARY": read_text("library"),
        "HSM_TOKEN": read_text("token"),
        "HSM_PIN_FILE": str(Path(env["SECRETS"]) / "hsm.pin"),
    })
    template = ex_root / "configs" / "arremon-hsm.conf.in"
else:
    common["TLS_KEY"] = env["TLS_KEY"]
    template = ex_root / "configs" / "arremon.conf.in"

def render(template_path, values, out_path, mode=0o644):
    text = template_path.read_text()
    for key, value in values.items():
        text = text.replace(f"@{key}@", str(value))
    if "@" in text:
        # Catch leftover placeholders early (e.g. typo or missing env var).
        import re
        leftovers = sorted(set(re.findall(r"@[A-Z0-9_]+@", text)))
        if leftovers:
            sys.exit(f"unresolved placeholders in {template_path}: {leftovers}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text)
    os.chmod(out_path, mode)

conf_dir.mkdir(parents=True, exist_ok=True)
arremon_out = Path(env["ARREMON_CONF"])
render(template, common, arremon_out, 0o600)

signing_key_file = Path(env["COMMAND_SIGNING_KEY_FILE"])
if not signing_key_file.is_file():
    sys.exit(f"missing signing key {signing_key_file}; run scripts/setup.sh")
signing_key = signing_key_file.read_text().strip()
scan_root = Path(env["AGENT_SCAN_ROOT"])
scan_root.mkdir(parents=True, exist_ok=True)
agent_values = {
    "JANUS_PUBLIC_HOST": env.get("JANUS_PUBLIC_HOST", "127.0.0.1"),
    "JANUS_GRPC_PORT_1": env.get("JANUS_GRPC_PORT_1", "29443"),
    "JANUS_HTTP_PORT_1": env.get("JANUS_HTTP_PORT_1", "28081"),
    "ARREMON_GRPC_PORT": env.get("ARREMON_GRPC_PORT", "28444"),
    "AGENT_CA_CERT": env.get("AGENT_CA_CERT", str(runtime / "tls" / "agent-ca.crt")),
    "AGENT_CLIENT_CERT": env.get("AGENT_CLIENT_CERT", str(runtime / "tls" / "agent-client.crt")),
    "AGENT_CLIENT_KEY": env.get("AGENT_CLIENT_KEY", str(runtime / "tls" / "agent-client.key")),
    "RUNTIME": str(runtime),
    "COMMAND_SIGNING_KEY": signing_key,
    "COMMAND_SIGNING_KEY_FILE": str(signing_key_file.resolve()),
    "AGENT_SCAN_ROOT": str(scan_root),
}
agent_out = Path(env["AGENT_CONFIG"])
render(ex_root / "configs" / "janus-agent.toml.in", agent_values, agent_out, 0o600)
windows_agent_out = runtime / "janus-agent.windows.toml"
render(ex_root / "configs" / "janus-agent.windows.toml.in", agent_values, windows_agent_out, 0o600)

state = {
    "tls_mode": tls_mode,
    "bind": env["JANUS_BIND"],
    "public_host": env.get("JANUS_PUBLIC_HOST", "127.0.0.1"),
    "https_port": int(env["ARREMON_HTTPS_PORT"]),
    "arremon_grpc_port": int(env.get("ARREMON_GRPC_PORT", "28444")),
    "agent_ca_cert": env.get("AGENT_CA_CERT", str(runtime / "tls" / "agent-ca.crt")),
    "agent_client_cert": env.get("AGENT_CLIENT_CERT", str(runtime / "tls" / "agent-client.crt")),
    "agent_client_key": env.get("AGENT_CLIENT_KEY", str(runtime / "tls" / "agent-client.key")),
    "janus_http_ports": [int(env["JANUS_HTTP_PORT_1"]), int(env["JANUS_HTTP_PORT_2"])],
    "janus_grpc_ports": [int(env["JANUS_GRPC_PORT_1"]), int(env["JANUS_GRPC_PORT_2"])],
    "tls_cert": str(cert),
    "ca_cert": str(runtime / "tls" / ("hsm-ca.crt" if tls_mode == "pkcs11" else "server.crt")),
    "ui_dir": str(ui_dir),
    "admin_password_file": env["ADMIN_PASSWORD_FILE"],
    "arremon_conf": str(arremon_out),
    "runtime": str(runtime),
    "janus_repo": env["JANUS_REPO"],
    "agent_config": str(agent_out),
    "windows_agent_config": str(windows_agent_out),
}
state_path = runtime / "state.json"
state_path.write_text(__import__("json").dumps(state, indent=2) + "\n")
print(f"rendered {arremon_out} ({tls_mode} TLS) and {agent_out}")
