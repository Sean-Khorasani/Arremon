#!/usr/bin/env python3
"""End-to-end probe for examples/third-party-waf (driven by scripts/probe.sh)."""
import http.client
import json
import os
import re
import ssl
import subprocess
import sys
import time
from pathlib import Path

EX = Path(os.environ["EX_ROOT"])
RT = Path(os.environ["RUNTIME"])
MINNOW = os.environ["MINNOW_BIN"]
HSM_LIB = os.environ["HSM_LIB"]
HSM_PIN = os.environ["HSM_PIN"]
SOFTHSM2_CONF = os.environ["SOFTHSM2_CONF"]
CA = os.environ["DEMO_CA_CERT"]
OPENSSL = os.environ.get("DEMO_OPENSSL", "openssl")
APP_DIRECT_ADMIN = os.environ["APP_DIRECT_ADMIN"]
MODSEC_ACTIVE_ADMIN = os.environ["MODSEC_ACTIVE_ADMIN"]
CORAZA_ACTIVE_ADMIN = os.environ["CORAZA_ACTIVE_ADMIN"]
MODSEC_DETECT_ADMIN = os.environ["MODSEC_DETECT_ADMIN"]
CORAZA_DETECT_ADMIN = os.environ["CORAZA_DETECT_ADMIN"]
MODSEC_LIB = os.environ["WAF_MODSECURITY_LIB"]
CORAZA_LIB = os.environ["WAF_CORAZA_LIB"]

sys.path.insert(0, str(EX / "app"))
from lab_cases import CASES, BENIGN_CHECKS, render_case_for_request  # noqa: E402

PKCS11_TOOL = os.environ.get("PKCS11_TOOL", "pkcs11-tool")

PASS = 0
FAIL = 0
IDENTITIES = [
    "APP_DIRECT", "MODSEC_ACTIVE", "MODSEC_DETECT", "CORAZA_ACTIVE", "CORAZA_DETECT",
]
LISTENERS = [
    ("direct", "APP_DIRECT_TLS_PORT", "APP_DIRECT"),
    ("modsec_active", "MODSEC_ACTIVE_TLS_PORT", "MODSEC_ACTIVE"),
    ("modsec_detect", "MODSEC_DETECT_TLS_PORT", "MODSEC_DETECT"),
    ("coraza_active", "CORAZA_ACTIVE_TLS_PORT", "CORAZA_ACTIVE"),
    ("coraza_detect", "CORAZA_DETECT_TLS_PORT", "CORAZA_DETECT"),
]
EXPECTED_RULES = {
    "sqli_search": {"942100", "942190"},
    "sqli_login_bypass": {"942100"},
    "xss_reflected": {"941100", "941110", "941160", "941390"},
    "xss_stored": {"941100", "941110", "941160", "941390"},
    "lfi_traversal": {"930110"},
    "cmdi_ping": {"932235"},
    "ssrf_fetch": {"934110", "900102"},
    "xxe_xml": {"200002"},
    "ssti_render": {"933160", "900101"},
    "jndi_log4shell": {"932130", "933135", "944150", "900101"},
    "php_webshell_upload": {"933110"},
    "crlf_redirect": {"921120", "921160", "900103"},
    "dlp_response_secret": {"900100"},
    "scanner_ua": {"900104", "913100"},
    "json_sqli": {"942100", "942190"},
}


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"WAF-PASS {name}", flush=True)
    else:
        FAIL += 1
        print(f"WAF-FAIL {name}" + (f" :: {str(detail)[:400]}" if detail else ""), flush=True)


def run(cmd, timeout=180, env=None, input_text=None):
    e = os.environ.copy()
    if env:
        e.update(env)
    return subprocess.run(cmd, timeout=timeout, env=e, input=input_text,
                          capture_output=True, text=True)


def runsh(script, timeout=300, env=None):
    e = os.environ.copy()
    if env:
        e.update(env)
    parts = script.split()
    return subprocess.run(["sh", str(EX / parts[0])] + parts[1:], timeout=timeout,
                          env=e, cwd=str(EX), capture_output=True, text=True)


def load_shell_env(path):
    import shlex
    vals = {}
    for line in Path(path).read_text().splitlines():
        m = re.match(r"^([A-Za-z0-9_]+)=(.*)$", line)
        if not m:
            continue
        try:
            vals[m.group(1)] = shlex.split(m.group(2))[0]
        except Exception:
            vals[m.group(1)] = m.group(2).strip("'\"")
    return vals


def admin(sock, line, timeout=30):
    cp = run([MINNOW, "--admin", sock] + line.split(), timeout=timeout)
    return (cp.stdout or "") + (cp.stderr or "")


def cert_der(path):
    return subprocess.run(
        [OPENSSL, "x509", "-in", str(path), "-outform", "DER"],
        capture_output=True, check=True).stdout


def cert_pub_der_hex(path):
    pem = subprocess.run([OPENSSL, "x509", "-in", str(path), "-pubkey", "-noout"],
                         capture_output=True, check=True).stdout
    der = subprocess.run([OPENSSL, "pkey", "-pubin", "-outform", "DER"],
                         input=pem, capture_output=True, check=True).stdout
    return der.hex()


def pkcs11_objects(token):
    cp = run([PKCS11_TOOL, "--module", HSM_LIB, "--token-label", token,
              "--login", "--pin", HSM_PIN, "-O"], timeout=30)
    return (cp.stdout or "") + (cp.stderr or "")


def https_request(port, method, path, headers=None, body=None, timeout=10):
    ctx = ssl.create_default_context(cafile=CA)
    conn = http.client.HTTPSConnection("localhost", port, timeout=timeout, context=ctx)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse()
        data = r.read()
        cert = conn.sock.getpeercert(binary_form=True) if conn.sock else b""
        return {
            "status": r.status, "body": data, "text": data.decode("utf-8", "replace"),
            "headers": {k.lower(): v for k, v in r.getheaders()}, "cert": cert,
        }
    finally:
        conn.close()


def marker_ok(case, res):
    exp = case.get("direct_expect", {})
    if "body_contains" in exp:
        return exp["body_contains"] in res["text"]
    if "header_contains" in exp:
        k, needle = exp["header_contains"]
        return needle.lower() in res["headers"].get(k.lower(), "").lower()
    return False


def read_new_events(path, offsets):
    p = Path(path)
    if not p.exists():
        return []
    size = p.stat().st_size
    off = offsets.get(path, 0)
    if size < off:
        off = 0
    if size == off:
        return []
    with p.open("rb") as f:
        f.seek(off)
        data = f.read()
    offsets[path] = size
    evs = []
    for line in data.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            evs.append(json.loads(line))
        except Exception:
            pass
    return evs


def event_rule_ids(events, engine):
    ids = set()
    for e in events:
        d = e.get("detail", "")
        if engine == "modsec":
            if e.get("event") == "modsecurity_match":
                m = re.search(r"\bid=(\d+)", d)
                if m:
                    ids.add(m.group(1))
            elif e.get("event") == "modsecurity":
                m = re.search(r"\brule_id=(\d+)", d)
                if m and m.group(1) != "0":
                    ids.add(m.group(1))
        else:
            if e.get("event") in ("coraza_match", "coraza"):
                m = re.search(r"\b(?:rule_id|id)=(\d+)", d)
                if m and m.group(1) != "0":
                    ids.add(m.group(1))
    return ids


def main():
    if os.environ.get("PROBE_SKIP_SETUP") != "1":
        runsh("scripts/stop-all.sh", timeout=60)
        cp = runsh("scripts/setup.sh", timeout=360, env={"RESET_TOKENS": "1"})
        check("setup.sh completes (SoftHSM tokens, ModSecurity/Coraza libs, HSM certs)", cp.returncode == 0,
              (cp.stdout + cp.stderr)[-600:])
        if cp.returncode != 0:
            return 1
    runsh("scripts/stop-all.sh", timeout=60)
    cp = runsh("scripts/start.sh", timeout=180)
    check("start.sh starts backend + 5 HSM TLS listeners", cp.returncode == 0,
          (cp.stdout + cp.stderr)[-600:])
    if cp.returncode != 0:
        runsh("scripts/stop-all.sh", timeout=60)
        return 1

    p11 = load_shell_env(RT / "conf" / "pkcs11.env")
    audit = {
        "modsec_active": str(RT / "logs" / "modsec-active-audit.jsonl"),
        "modsec_detect": str(RT / "logs" / "modsec-detect-audit.jsonl"),
        "coraza_active": str(RT / "logs" / "coraza-active-audit.jsonl"),
        "coraza_detect": str(RT / "logs" / "coraza-detect-audit.jsonl"),
    }
    access = {
        "modsec_active": str(RT / "logs" / "modsec-active-access.jsonl"),
        "modsec_detect": str(RT / "logs" / "modsec-detect-access.jsonl"),
        "coraza_active": str(RT / "logs" / "coraza-active-access.jsonl"),
        "coraza_detect": str(RT / "logs" / "coraza-detect-access.jsonl"),
    }
    offsets = {p: (Path(p).stat().st_size if Path(p).exists() else 0) for p in list(audit.values()) + list(access.values())}

    # ---------------- HSM / certificates / config --------------------------
    check("ModSecurity + Coraza native libraries built/available",
          Path(MODSEC_LIB).is_file() and Path(CORAZA_LIB).is_file(), (MODSEC_LIB, CORAZA_LIB))
    slots_out = run([os.environ["HSM_UTIL"], "--show-slots"], timeout=30).stdout
    tokens_seen = set(re.findall(r"Label:\s*(\S+)", slots_out))
    required_tokens = {p11[f"{pre}_TOKEN"] for pre in IDENTITIES} | {"JanusTestToken"}
    check("bundled SoftHSM store has base token + 5 WAF/app tokens on separate slots",
          required_tokens <= tokens_seen, sorted(tokens_seen))
    check("all 5 key identities use distinct SoftHSM slots",
          len({p11[f"{pre}_SLOT_ID"] for pre in IDENTITIES}) == len(IDENTITIES),
          {pre: p11[f"{pre}_SLOT_ID"] for pre in IDENTITIES})
    for pre in IDENTITIES:
        tok, kid, cert = p11[f"{pre}_TOKEN"], p11[f"{pre}_ID"], Path(p11[f"{pre}_CERT"])
        out = pkcs11_objects(tok)
        id_re = re.compile(r"ID:\s*" + re.escape(kid) + r"\b", re.I)
        check(f"HSM token {tok} contains key pair + X.509 cert with CKA_ID {kid}",
              "Private Key Object;" in out and "Public Key Object;" in out and
              "Certificate Object; type = X.509 cert" in out and id_re.search(out) is not None,
              out[-400:])
        cpv = run([OPENSSL, "verify", "-CAfile", CA, str(cert)])
        check(f"{pre} cert verifies against demo CA", cert.is_file() and cpv.returncode == 0,
              (cpv.stdout + cpv.stderr)[-200:])
        san = run([OPENSSL, "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"]).stdout
        check(f"{pre} cert has localhost + 127.0.0.1 SAN", "DNS:localhost" in san and "IP Address:127.0.0.1" in san, san[:160])
        pub = admin(APP_DIRECT_ADMIN, f"crypto public-key pkcs11 {p11[f'{pre}_URI']}")
        hsm_pub = pub[3:].strip().lower() if pub.startswith("OK ") else ""
        check(f"{pre} HSM public key matches X.509 cert public key",
              hsm_pub != "" and hsm_pub == cert_pub_der_hex(cert), pub[:120])
    cert_files = sorted(p.name for p in (RT / "certs").iterdir() if p.is_file())
    check("no private key files on disk under runtime/certs (only certificates)",
          all(n.endswith(".crt") for n in cert_files) and len(cert_files) == 5, cert_files)
    key_lines = []
    for name in ("app-direct", "modsec-active", "modsec-detect", "coraza-active", "coraza-detect"):
        for ln in (RT / "conf" / f"{name}.conf").read_text().splitlines():
            st = ln.strip()
            if st.startswith("tls_key "):
                key_lines.append(st)
    check("all 5 Minnow listeners reference HSM external keys (tls_key pkcs11:...)",
          len(key_lines) == 5 and all(" pkcs11:" in ln for ln in key_lines), key_lines)

    # ---------------- TLS listeners + served certs -------------------------
    for key, port_var, pre in LISTENERS:
        port = int(os.environ[port_var])
        try:
            res = https_request(port, "GET", "/healthz")
            check(f"{key} HSM TLS listener serves /healthz 200 with CA-verified cert",
                  res["status"] == 200 and b"third-party-waf-lab" in res["body"],
                  (res["status"], res["text"][:120]))
            expected_der = cert_der(p11[f"{pre}_CERT"])
            check(f"{key} serves the expected demo-CA certificate (cert matches HSM cert file)",
                  res["cert"] == expected_der, (len(res["cert"]), len(expected_der)))
        except Exception as e:
            check(f"{key} TLS connection", False, repr(e))

    # ---------------- vulnerability matrix ----------------------------------
    ep = json.loads((RT / "conf" / "endpoints.json").read_text())
    ports = {k: int(v["port"]) for k, v in ep.items()}
    for case in CASES:
        cid = case["id"]
        method, path, headers, body = render_case_for_request(case)
        # direct endpoint: vulnerable behaviour exposed
        res = https_request(ports["direct"], method, path, headers, body)
        check(f"{cid}: direct app is vulnerable ({case['category']})",
              marker_ok(case, res) and res["status"] not in (403, 400) and "Blocked by " not in res["text"],
              (res["status"], res["text"][:160]))
        # detect-only endpoints: allow vulnerable request, log matched rules
        for engine, key in (("modsec", "modsec_detect"), ("coraza", "coraza_detect")):
            res = https_request(ports[key], method, path, headers, body)
            events = read_new_events(audit[key], offsets)
            ids = event_rule_ids(events, engine)
            expected = EXPECTED_RULES.get(cid, set())
            ok_allow = marker_ok(case, res) and "Blocked by " not in res["text"]
            ok_log = bool(ids & expected) if expected else bool(ids)
            check(f"{cid}: {engine} detect-only allows but logs alert (rules {sorted(ids & expected) or sorted(ids)})",
                  ok_allow and ok_log, (res["status"], res["text"][:100], sorted(ids), sorted(expected)))
        # active endpoints: block and audit
        for engine, key in (("modsec", "modsec_active"), ("coraza", "coraza_active")):
            res = https_request(ports[key], method, path, headers, body)
            events = read_new_events(audit[key], offsets)
            ids = event_rule_ids(events, engine)
            blocked_body = f"Blocked by {'ModSecurity' if engine == 'modsec' else 'Coraza'}\n"
            blocked = res["text"].startswith(blocked_body.strip()) and res["status"] in (400, 403)
            has_event = any(e.get("event") in (("modsecurity", "modsecurity_match") if engine == "modsec" else ("coraza", "coraza_match")) for e in events)
            has_block = any(e.get("event") == ("modsecurity" if engine == "modsec" else "coraza") and "blocked=1" in e.get("detail", "") for e in events)
            # a blocked response should not leak the vulnerable payload marker
            no_leak = not marker_ok(case, res)
            check(f"{cid}: {engine} active blocks exploit + audits event (rules {sorted(ids)[:6]})",
                  blocked and no_leak and has_event and has_block,
                  (res["status"], res["text"][:120], has_event, has_block, sorted(ids)))
            if engine == "coraza":
                check(f"{cid}: Coraza block response carries X-WAF-Engine/X-WAF-Rule headers",
                      res["headers"].get("x-waf-engine") == "Coraza" and res["headers"].get("x-waf-rule", "").isdigit(),
                      res["headers"])

    # ---------------- benign app usage through every listener --------------
    for b in BENIGN_CHECKS:
        body = b.get("body")
        if isinstance(body, str):
            body = body.encode()
        headers = dict(b.get("headers") or {})
        bad = []
        last = {}
        for key, _, _ in LISTENERS:
            res = https_request(ports[key], b["method"], b["path"], headers, body)
            last[key] = (res["status"], res["text"][:60])
            if res["status"] != 200 or b["expect"] not in res["text"] or "Blocked by " in res["text"]:
                bad.append((key, res["status"], res["text"][:80]))
        check(f"benign app flow '{b['name']}' works through all 5 listeners", not bad, bad or last)

    # ---------------- UI + built-in test console API -----------------------
    for key in ("direct", "modsec_active"):
        res = https_request(ports[key], "GET", "/")
        check(f"UI dashboard loads through {key} (HTML + static assets allowed)",
              res["status"] == 200 and "Third-Party WAF Lab" in res["text"] and "/static/app.js" in res["text"],
              (res["status"], res["text"][:120]))
        css = https_request(ports[key], "GET", "/static/app.css")
        js = https_request(ports[key], "GET", "/static/app.js")
        check(f"UI assets /static/app.css + app.js served through {key}",
              css["status"] == 200 and js["status"] == 200 and "--bg" in css["text"] and "run-all" in js["text"],
              (css["status"], js["status"]))
    res = https_request(ports["direct"], "GET", "/lab/cases")
    try:
        cases_json = json.loads(res["text"])
    except Exception:
        cases_json = {}
    check("/lab/cases returns all 15 attack cases + endpoints",
          res["status"] == 200 and len(cases_json.get("cases", [])) == len(CASES) and
          len(cases_json.get("endpoints", {})) == 5, (res["status"], res["text"][:150]))
    t0 = time.time()
    res = https_request(ports["modsec_active"], "GET", "/lab/run?case=sqli_search", timeout=30)
    try:
        run_json = json.loads(res["text"])
        rr = run_json["results"]["sqli_search"]
    except Exception:
        rr = {}
    elapsed = time.time() - t0
    check("/lab/run?case=sqli_search through active WAF returns console matrix",
          res["status"] == 200 and rr.get("direct", {}).get("marker_seen") and
          rr.get("modsec_active", {}).get("blocked") and rr.get("coraza_active", {}).get("blocked") and
          rr.get("modsec_detect", {}).get("marker_seen") and rr.get("coraza_detect", {}).get("marker_seen") and
          not rr.get("modsec_detect", {}).get("blocked"),
          (res["status"], repr(res["text"][:200]), round(elapsed, 2)))
    res = https_request(ports["coraza_active"], "GET", "/lab/run", timeout=60)
    try:
        all_run = json.loads(res["text"])
        matrix = all_run.get("results", {})
        matrix_ok = len(matrix) == len(CASES) and all(
            matrix[c]["direct"].get("marker_seen") and
            matrix[c]["modsec_active"].get("blocked") and
            matrix[c]["coraza_active"].get("blocked") and
            matrix[c]["modsec_detect"].get("marker_seen") and
            matrix[c]["coraza_detect"].get("marker_seen")
            for c in matrix)
    except Exception:
        matrix_ok = False
    check("/lab/run full browser-style matrix through Coraza active (75 probes)",
          res["status"] == 200 and matrix_ok, (res["status"], res["text"][:160]))

    # ---------------- logs, SOC summary, metrics ---------------------------
    log_checks = {
        "modsec_active": ("modsecurity", ["modsecurity", "modsecurity_match"]),
        "modsec_detect": ("modsecurity", ["modsecurity_match"]),
        "coraza_active": ("coraza", ["coraza", "coraza_match"]),
        "coraza_detect": ("coraza", ["coraza_match"]),
    }
    for key, (mod, evnames) in log_checks.items():
        p = Path(audit[key])
        lines = []
        if p.exists():
            for ln in p.read_text(errors="replace").splitlines():
                try:
                    lines.append(json.loads(ln))
                except Exception:
                    pass
        ok_schema = bool(lines) and all(
            all(k in e for k in ("ts", "module", "event", "detail")) and e.get("module") == mod
            for e in lines)
        evset = {e.get("event") for e in lines}
        check(f"{key}: JSONL audit log schema + {mod} events ({sorted(evset)})",
              ok_schema and all(ev in evset for ev in evnames), evset)
        if key.endswith("active"):
            blocks = [e for e in lines if e.get("event") == mod and "blocked=1" in e.get("detail", "")]
            check(f"{key}: audit log contains blocked interventions with rule IDs",
                  len(blocks) > 0 and any(re.search(r"rule_id=[1-9]\d*", e.get("detail", "")) for e in blocks),
                  [e.get("detail", "")[:120] for e in blocks[:2]])
    cp = run(["python3", str(EX / "scripts" / "soc-summary.py")] + [audit[k] for k in audit])
    check("soc-summary.py aggregates ModSecurity + Coraza SOC events/rules",
          cp.returncode == 0 and "SOC WAF summary" in cp.stdout and
          "modsecurity" in cp.stdout and "coraza" in cp.stdout and "942100" in cp.stdout,
          cp.stdout[:400] + cp.stderr[:200])
    for key, names in (
        ("modsec_active", ["minnow_module_modsecurity_requests_total",
                           "minnow_module_modsecurity_matches_total",
                           "minnow_module_modsecurity_blocked_total"]),
        ("coraza_active", ["minnow_module_coraza_requests_total",
                           "minnow_module_coraza_matches_total",
                           "minnow_module_coraza_blocked_total"]),
    ):
        res = https_request(ports[key], "GET", "/__minnow_metrics")
        txt = res["text"]
        ok = res["status"] == 200 and all(n in txt for n in names)
        ok_blocked = any(n.endswith("blocked_total") and re.search(re.escape(n) + r"\{[^}]*\}\s+[1-9]", txt) for n in names)
        check(f"{key}: Prometheus metrics expose requests/matches/blocked (>0)",
              ok and ok_blocked, [ln for ln in txt.splitlines() if "waf" in ln or "coraza" in ln or "modsecurity" in ln][:8])

    # access logs written
    for key in access:
        p = Path(access[key])
        check(f"{key}: JSON access log written", p.exists() and p.stat().st_size > 0, str(p))

    if os.environ.get("PROBE_KEEP") != "1":
        runsh("scripts/stop-all.sh", timeout=60)
    print(f"WAF probe: {PASS} passed, {FAIL} failed", flush=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        import traceback
        traceback.print_exc()
        try:
            runsh("scripts/stop-all.sh", timeout=30)
        except Exception:
            pass
        sys.exit(1)
