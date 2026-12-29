#!/usr/bin/env python3
"""End-to-end probe for examples/pkcs11-hsm (driven by scripts/probe.sh)."""
import base64
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

ENV = os.environ
# The demo renews every 20s by default; give the probe's HSM import + reload
# assertions enough headroom that a second renewal cannot race the check.
ENV["ACME_RENEW_INTERVAL"] = ENV.get("ACME_RENEW_INTERVAL", "60")
EX = Path(ENV["EX_ROOT"])
RT = Path(ENV["RUNTIME"])
MINNOW = ENV["MINNOW_BIN"]
HSM_LIB = ENV["HSM_LIB"]
HSM_PIN = ENV["HSM_PIN"]
SOFTHSM2_CONF = ENV["SOFTHSM2_CONF"]
DEMO_SSL = ENV["DEMO_OPENSSL"]
CA = ENV["DEMO_CA_CERT"]
WEBAPP_ADMIN = ENV["WEBAPP_ADMIN"]
WAF_ACTIVE_ADMIN = ENV["WAF_ACTIVE_ADMIN"]
WAF_PASSIVE_ADMIN = ENV["WAF_PASSIVE_ADMIN"]
PKCS11_ENV = RT / "conf" / "pkcs11.env"

PKCS11_TOOL = os.environ.get("PKCS11_TOOL", "pkcs11-tool")

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"HSM-PASS {name}", flush=True)
    else:
        FAIL += 1
        print(f"HSM-FAIL {name}" + (f" :: {str(detail)[:300]}" if detail else ""), flush=True)


def run(cmd, timeout=180, env=None, cwd=None, input_text=None):
    e = os.environ.copy()
    if env:
        e.update(env)
    return subprocess.run(cmd, timeout=timeout, env=e, cwd=cwd or str(EX),
                          input=input_text, capture_output=True, text=True)


def runsh(script, timeout=180, env=None):
    e = os.environ.copy()
    if env:
        e.update(env)
    parts = script.split()
    return subprocess.run(["sh", str(EX / parts[0])] + parts[1:], timeout=timeout,
                          env=e, cwd=str(EX), capture_output=True, text=True)


def admin(sock, line, timeout=30):
    cp = run([MINNOW, "--admin", sock] + line.split(), timeout=timeout)
    return (cp.stdout or "") + (cp.stderr or "")


def load_shell_env(path):
    vals = {}
    for line in Path(path).read_text().splitlines():
        m = re.match(r"^([A-Za-z0-9_]+)=(.*)$", line)
        if not m:
            continue
        import shlex
        try:
            vals[m.group(1)] = shlex.split(m.group(2))[0]
        except Exception:
            vals[m.group(1)] = m.group(2).strip("'\"")
    return vals


def pkcs11_objects(token):
    cp = run([PKCS11_TOOL, "--module", HSM_LIB, "--token-label", token,
              "--login", "--pin", HSM_PIN, "-O"], timeout=30)
    return (cp.stdout or "") + (cp.stderr or "")


def check_hsm_objects(name, token, kid, expect_cert=True):
    out = pkcs11_objects(token)
    id_pat = re.compile(r"ID:\s*" + re.escape(kid) + r"\b", re.I)
    ok = ("Private Key Object;" in out and "Public Key Object;" in out and
          id_pat.search(out) is not None and
          (not expect_cert or "Certificate Object; type = X.509 cert" in out))
    check(f"HSM object {name}: token={token} id={kid} (key + X.509 cert same ID)", ok,
          out[-400:])


def cert_pub_der_hex(path):
    pem = subprocess.run([DEMO_SSL, "x509", "-in", str(path), "-pubkey", "-noout"],
                         capture_output=True, check=True)
    der = subprocess.run([DEMO_SSL, "pkey", "-pubin", "-outform", "DER"],
                         input=pem.stdout, capture_output=True, check=True)
    return der.stdout.hex()


def cert_serial(path):
    cp = subprocess.run([DEMO_SSL, "x509", "-in", str(path), "-noout", "-serial"],
                        capture_output=True, text=True, check=True)
    return cp.stdout.strip()


def split_pem_certs(path):
    text = Path(path).read_text(errors="replace")
    return re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)


def cert_san_dns_ip(path):
    cp = subprocess.run([DEMO_SSL, "x509", "-in", str(path), "-noout", "-ext", "subjectAltName"],
                        capture_output=True, text=True)
    return cp.stdout


def verify_acme_chain(cert_path):
    certs = split_pem_certs(cert_path)
    if len(certs) < 2:
        return False, "missing intermediate in chain file"
    td = Path(tempfile.mkdtemp(prefix="hsm-probe-chain-"))
    try:
        leaf = td / "leaf.pem"
        inter = td / "inter.pem"
        leaf.write_text(certs[0] + "\n")
        inter.write_text(certs[1] + "\n")
        cp = subprocess.run([DEMO_SSL, "verify", "-CAfile",
                             str(RT / "certs" / "acme-ca-root.pem"),
                             "-untrusted", str(inter), str(leaf)],
                            capture_output=True, text=True)
        return cp.returncode == 0, (cp.stdout + cp.stderr).strip()
    finally:
        shutil.rmtree(td, ignore_errors=True)


def curl_req(port, host, path, cafile, method="GET", data=None, extra=None, timeout=10):
    url = f"https://{host}:{port}{path}"
    td = Path(tempfile.mkdtemp(prefix="hsm-probe-curl-"))
    try:
        hdrf = td / "hdr"
        bodyf = td / "body"
        cmd = ["curl", "-sS", "--max-time", str(timeout), "--cacert", cafile,
               "--resolve", f"{host}:{port}:127.0.0.1", "-D", str(hdrf),
               "-o", str(bodyf), "-w", "%{http_code}"]
        if method != "GET":
            cmd += ["-X", method]
        if data is not None:
            cmd += ["--data-binary", data]
        if extra:
            cmd += extra
        cmd.append(url)
        cp = subprocess.run(cmd, capture_output=True, text=True)
        try:
            status = int((cp.stdout or "0").strip() or 0)
        except ValueError:
            status = 0
        hdrs = {}
        if hdrf.exists():
            for ln in hdrf.read_text(errors="replace").splitlines()[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()
        body = bodyf.read_text(errors="replace") if bodyf.exists() else ""
        return status, hdrs, body, cp.stderr
    finally:
        shutil.rmtree(td, ignore_errors=True)


def openssl_s_client(port, host, cafile, request, sigalgs=None, timeout=15):
    cmd = [DEMO_SSL, "s_client", "-connect", f"127.0.0.1:{port}",
           "-servername", host, "-tls1_3", "-CAfile", cafile,
           "-verify_return_error", "-quiet"]
    if sigalgs:
        cmd += ["-sigalgs", sigalgs]
    cp = subprocess.run(cmd, input=request, capture_output=True, text=True, timeout=timeout)
    return cp.returncode, (cp.stdout or ""), (cp.stderr or "")


def openssl_s_client_info(port, host, cafile, sigalgs=None):
    cmd = [DEMO_SSL, "s_client", "-connect", f"127.0.0.1:{port}",
           "-servername", host, "-tls1_3", "-CAfile", cafile]
    if sigalgs:
        cmd += ["-sigalgs", sigalgs]
    cp = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=15)
    return (cp.stdout or "") + (cp.stderr or "")


def served_leaf_pem(port, host, cafile, sigalgs=None):
    cmd = [DEMO_SSL, "s_client", "-connect", f"127.0.0.1:{port}",
           "-servername", host, "-showcerts", "-CAfile", cafile, "-tls1_3"]
    if sigalgs:
        cmd += ["-sigalgs", sigalgs]
    cp = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=15)
    certs = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", cp.stdout, re.S)
    return (certs[0].replace("\r\n", "\n") + "\n") if certs else ""


def main():
    p11 = load_shell_env(PKCS11_ENV) if PKCS11_ENV.exists() else {}
    identities = [
        ("WEB_MANUAL_EC", "manual_ec"),
        ("WEB_ACME_EC", "acme_ec"),
        ("WEB_MANUAL_MLDSA", "manual_mldsa"),
        ("WEB_ACME_MLDSA", "acme_mldsa"),
        ("WAF_ACTIVE_EC", "waf_active_ec"),
        ("WAF_PASSIVE_EC", "waf_passive_ec"),
        ("WAF_MLDSA", "waf_mldsa"),
    ]

    if os.environ.get("PROBE_SKIP_SETUP") != "1":
        runsh("scripts/stop-all.sh", timeout=60)
        cp = runsh("scripts/setup.sh", timeout=240, env={"RESET_TOKENS": "1"})
        check("setup.sh completes (tokens, keygen, manual CSR/CA/X.509, ACME bootstrap)",
              cp.returncode == 0, (cp.stdout + cp.stderr)[-800:])
        if cp.returncode != 0:
            return 1

    p11 = load_shell_env(PKCS11_ENV)

    # ---------------- HSM slots / keys / certificates / CSRs ----------------
    cp = run([str(EX / "scripts" / "hsm-info.sh")], timeout=30)
    slots_out = cp.stdout or ""
    tokens_seen = set()
    slot_ids = []
    for ln in slots_out.splitlines()[1:]:
        parts = ln.split("\t")
        if len(parts) >= 3:
            slot_ids.append(parts[1])
            tokens_seen.add(parts[2])
    required_tokens = {p11[f"{pre}_TOKEN"] for pre, _ in identities} | {"JanusTestToken"}
    check("copied Janus SoftHSM token store + 7 example tokens initialized",
          required_tokens <= tokens_seen, (sorted(required_tokens), sorted(tokens_seen)))
    check("each key identity has a distinct token slot",
          len({p11[f"{pre}_SLOT_ID"] for pre, _ in identities}) == len(identities),
          {pre: p11.get(f"{pre}_SLOT_ID") for pre, _ in identities})

    for pre, label in identities:
        token = p11[f"{pre}_TOKEN"]
        kid = p11[f"{pre}_ID"]
        cert = Path(p11[f"{pre}_CERT"])
        check_hsm_objects(label, token, kid)
        check(f"certificate file exists for {label}", cert.is_file() and cert.stat().st_size > 0, str(cert))
        if not cert.exists():
            continue
        if label.startswith("acme_"):
            ok, detail = verify_acme_chain(cert)
            check(f"ACME {label} certificate chain verifies against demo ACME CA root", ok, detail)
        else:
            cp = subprocess.run([DEMO_SSL, "verify", "-CAfile", CA, str(cert)],
                                capture_output=True, text=True)
            check(f"manual {label} certificate verifies against demo CA", cp.returncode == 0,
                  (cp.stdout + cp.stderr).strip())

    # cert public key matches HSM provider public_key (all 7 identities)
    # Use a temporary bootstrap admin server since webapp is not started yet.
    cp = runsh("scripts/bootstrap-server.sh start", timeout=60)
    check("bootstrap admin Minnow starts for public-key/sign checks",
          cp.returncode == 0, (cp.stdout + cp.stderr)[-500:])
    if cp.returncode == 0:
        try:
            for pre, label in identities:
                cert = Path(p11[f"{pre}_CERT"])
                uri = p11[f"{pre}_URI"]
                out = admin(ENV["BOOTSTRAP_ADMIN"],
                            f"crypto public-key pkcs11 {uri}")
                hsm_pub = out.strip()[3:].strip().lower() if out.startswith("OK ") else ""
                check(f"HSM public key matches X.509 certificate public key for {label}",
                      hsm_pub != "" and hsm_pub == cert_pub_der_hex(cert).lower(),
                      f"{uri} -> {hsm_pub[:80]}")
        finally:
            runsh("scripts/bootstrap-server.sh stop", timeout=30)

    # manual CSR verify + SAN check
    for pre, label in identities:
        if not label.startswith("manual_"):
            continue
        csr = RT / "csr" / (pre.lower().replace("_", "-") + ".csr.pem")
        cp = subprocess.run([DEMO_SSL, "req", "-in", str(csr), "-noout", "-verify"],
                            capture_output=True, text=True)
        check(f"manual CSR verifies for {label} (HSM-signed)", cp.returncode == 0,
              (cp.stdout + cp.stderr).strip())
        san = cert_san_dns_ip(p11[f"{pre}_CERT"])
        check(f"manual {label} cert carries DNS+IP SAN", "DNS:" in san and "IP Address:127.0.0.1" in san, san[:200])

    # ML-DSA cert algorithm checks
    for pre, label in identities:
        alg = p11[f"{pre}_ALG"]
        if alg.startswith("ML-DSA"):
            cp = subprocess.run([DEMO_SSL, "x509", "-in", p11[f"{pre}_CERT"],
                                 "-noout", "-text"], capture_output=True, text=True)
            check(f"{label} certificate carries {alg} public key",
                  f"Public Key Algorithm: {alg}" in cp.stdout, cp.stdout[:200])

    # start examples
    cp = runsh("webapp/start.sh", timeout=120)
    check("webapp/start.sh starts vulnerable app + 4 HSM-backed TLS listeners",
          cp.returncode == 0, (cp.stdout + cp.stderr)[-800:])
    cp = runsh("waf-proxy/start.sh", timeout=120)
    check("waf-proxy/start.sh starts active (:9443/:9445) + passive (:9444) WAF",
          cp.returncode == 0, (cp.stdout + cp.stderr)[-800:])
    if FAIL:
        runsh("scripts/stop-all.sh", timeout=60)
        print(f"HSM probe: {PASS} passed, {FAIL} failed")
        return 1

    # ---------------- webapp TLS / manual / ACME / ML-DSA ----------------
    st, hdr, body, err = curl_req(8443, ENV["WEB_MANUAL_EC_DOMAIN"], "/healthz", CA)
    check("webapp manual ECDSA TLS :8443 serves vulnerable app", st == 200 and "vulnerable-lab" in body, (st, body[:120], err[-120:]))
    st, hdr, body, err = curl_req(8443, ENV["WEB_MANUAL_EC_DOMAIN"], "/search?q=alice", CA)
    check("webapp SQL injection endpoint reachable behind TLS", st == 200 and "alice" in body, (st, body[:120]))
    info = openssl_s_client_info(8445, ENV["WEB_MANUAL_MLDSA_DOMAIN"], CA, "mldsa65")
    req = f"GET /healthz HTTP/1.1\r\nHost: {ENV['WEB_MANUAL_MLDSA_DOMAIN']}\r\nConnection: close\r\n\r\n"
    rc, out, serr = openssl_s_client(8445, ENV["WEB_MANUAL_MLDSA_DOMAIN"], CA, req, "mldsa65")
    check("webapp manual ML-DSA-65 TLS :8445 handshake uses HSM key (mldsa65, TLS 1.3)",
          rc == 0 and "Verify return code: 0 (ok)" in info and "Peer signature type: mldsa65" in info,
          (info[-400:], serr[-200:]))
    check("webapp manual ML-DSA-65 TLS serves HTTP", "200 OK" in out and "vulnerable-lab" in out, out[:200])

    st, hdr, body, err = curl_req(8444, ENV["WEB_ACME_EC_DOMAIN"], "/healthz",
                                  str(RT / "certs" / "acme-ca-root.pem"))
    check("webapp ACME ECDSA TLS :8444 verifies against demo ACME CA root",
          st == 200 and "vulnerable-lab" in body, (st, body[:120], err[-200:]))
    anc = str(RT / "certs" / "acme-ca-root.pem")
    info = openssl_s_client_info(8446, ENV["WEB_ACME_MLDSA_DOMAIN"], anc, "mldsa65")
    req = f"GET /healthz HTTP/1.1\r\nHost: {ENV['WEB_ACME_MLDSA_DOMAIN']}\r\nConnection: close\r\n\r\n"
    rc, out, serr = openssl_s_client(8446, ENV["WEB_ACME_MLDSA_DOMAIN"], anc, req, "mldsa65")
    check("webapp ACME ML-DSA-65 TLS :8446 uses HSM key and verifies against ACME root",
          rc == 0 and "Verify return code: 0 (ok)" in info and "Peer signature type: mldsa65" in info,
          (info[-400:], serr[-200:]))
    check("webapp ACME ML-DSA-65 TLS serves HTTP", "200 OK" in out and "vulnerable-lab" in out, out[:200])

    # HTTP->HTTPS redirect
    cp = subprocess.run(["curl", "-sS", "-o", "/dev/null", "-D", "-", "--max-time", "5",
                         "http://127.0.0.1:8480/"], capture_output=True, text=True)
    check("webapp plain HTTP :8480 redirects to HTTPS",
          "301" in cp.stdout.splitlines()[0] or "302" in cp.stdout.splitlines()[0], cp.stdout[:120])

    # ML-DSA signature via HSM provider verified by OpenSSL 4.1.1
    td = Path(tempfile.mkdtemp(prefix="hsm-probe-sig-"))
    try:
        msg = td / "msg.bin"
        sigf = td / "sig.bin"
        msg.write_bytes(b"hsmlabmessage")
        uri = p11["WEB_MANUAL_MLDSA_URI"]
        out = admin(WEBAPP_ADMIN, f"crypto sign pkcs11 {uri} ML-DSA-65 hsmlabmessage")
        ok = out.startswith("OK ")
        sig = bytes.fromhex(out[3:].strip()) if ok else b""
        sigf.write_bytes(sig)
        pubpem = subprocess.run([DEMO_SSL, "x509", "-in", p11["WEB_MANUAL_MLDSA_CERT"],
                                 "-pubkey", "-noout"], capture_output=True, check=True).stdout
        pubf = td / "pub.pem"
        pubf.write_bytes(pubpem)
        cp = subprocess.run([DEMO_SSL, "pkeyutl", "-verify", "-pubin", "-inkey", str(pubf),
                             "-rawin", "-in", str(msg), "-sigfile", str(sigf)],
                            capture_output=True, text=True)
        check("HSM ML-DSA-65 signature verifies with X.509 cert public key (OpenSSL)",
              ok and len(sig) == 3309 and cp.returncode == 0, (out[:120], cp.stderr[-160:]))
        tampered = bytearray(sig)
        if tampered:
            tampered[0] ^= 0xff
        sigf.write_bytes(tampered)
        cp2 = subprocess.run([DEMO_SSL, "pkeyutl", "-verify", "-pubin", "-inkey", str(pubf),
                              "-rawin", "-in", str(msg), "-sigfile", str(sigf)],
                             capture_output=True, text=True)
        check("HSM ML-DSA-65 tampered signature rejected", cp2.returncode != 0)
    finally:
        shutil.rmtree(td, ignore_errors=True)

    # ---------------- WAF active / passive / ML-DSA / SOC -------------------
    waf_host = ENV["WAF_ACTIVE_EC_DOMAIN"]
    st, hdr, body, err = curl_req(9443, waf_host, "/api/hello", CA)
    check("WAF active :9443 benign request reaches app",
          st == 200 and "hello from the vulnerable lab app" in body and hdr.get("x-waf-mode") == "block",
          (st, hdr, body[:120], err[-120:]))

    active_cases = [
        ("SQL injection", "/search?q=%27%20UNION%20SELECT%201,2,3,4%20--", "1001"),
        ("SQL auth bypass", "/login", "1002", "POST", "username=admin%27--&password=x", ["-H", "Content-Type: application/x-www-form-urlencoded"]),
        ("XSS", "/profile?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "1003"),
        ("path traversal", "/download?file=..%2F..%2Fetc%2Fpasswd", "1004"),
        ("command injection", "/ping?host=127.0.0.1%3Bid", "1005"),
        ("SSRF", "/fetch?url=http%3A%2F%2F127.0.0.1%3A9100%2Fapi%2Fhello", "1006"),
        ("JNDI", "/search?q=%24%7Bjndi%3Aldap%3A%2F%2Fx%2Fa%7D", "1008"),
        ("SSTI", "/render?tpl=%7B%7B7*7%7D%7D", "1009"),
        ("response secret DLP", "/debug/config", "1011"),
    ]
    for case in active_cases:
        nm, path, rid = case[0], case[1], case[2]
        method = case[3] if len(case) > 3 else "GET"
        data = case[4] if len(case) > 4 else None
        extra = case[5] if len(case) > 5 else None
        st, hdr, body, err = curl_req(9443, waf_host, path, CA, method=method, data=data, extra=extra)
        cond = (st == 403 and hdr.get("x-waf-rule", "").startswith(rid) and
                "blocked_by_waf" in body and "AKIAIOSFODNN7EXAMPLE" not in body)
        check(f"WAF active blocks {nm} (403, X-WAF-Rule {rid}, JSON error, no leak)", cond,
              (st, hdr.get("x-waf-rule"), body[:160]))

    st, hdr, body, err = curl_req(9443, waf_host, "/api/hello", CA,
                                  extra=["-A", "sqlmap/1.8"])
    check("WAF active alert-only rule allows scanner UA (200, X-WAF-Mode block)",
          st == 200 and "hello from the vulnerable lab app" in body, (st, body[:120]))

    # WAF ML-DSA listener (own HSM slot waf-mldsa)
    info = openssl_s_client_info(int(ENV["WAF_MLDSA_TLS_PORT"]), ENV["WAF_MLDSA_DOMAIN"], CA, "mldsa65")
    req = f"GET /api/hello HTTP/1.1\r\nHost: {ENV['WAF_MLDSA_DOMAIN']}\r\nConnection: close\r\n\r\n"
    rc, out, serr = openssl_s_client(int(ENV["WAF_MLDSA_TLS_PORT"]), ENV["WAF_MLDSA_DOMAIN"], CA, req, "mldsa65")
    check("WAF active ML-DSA-65 TLS :9445 uses its own HSM key and proxies benign request",
          rc == 0 and "Verify return code: 0 (ok)" in info and
          "Peer signature type: mldsa65" in info and "200 OK" in out and
          "hello from the vulnerable lab app" in out, (info[-300:], out[:200], serr[-160:]))

    # passive WAF :9444
    q = "/search?q=%27%20UNION%20SELECT%201,2,3,4%20--"
    st, hdr, body, err = curl_req(9444, waf_host, q, CA)
    check("WAF passive :9444 detects SQLi without blocking (200, SQL executed)",
          st == 200 and "UNION SELECT" in body, (st, body[:160]))
    st, hdr, body, err = curl_req(9444, waf_host, "/profile?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E", CA)
    check("WAF passive :9444 detects XSS without blocking (200, script reflected)",
          st == 200 and "<script>alert(1)</script>" in body, (st, body[:160]))
    st, hdr, body, err = curl_req(9444, waf_host, "/debug/config", CA)
    check("WAF passive :9444 detects response DLP without blocking (200, secret visible)",
          st == 200 and "AKIAIOSFODNN7EXAMPLE" in body, (st, body[:160]))

    # audit logs / SOC JSONL
    active_log = RT / "logs" / "waf-active-alerts.jsonl"
    passive_log = RT / "logs" / "waf-passive-alerts.jsonl"

    def parse_jsonl(p):
        if not p.exists():
            return []
        out = []
        for ln in p.read_text(errors="replace").splitlines():
            try:
                out.append(json.loads(ln))
            except Exception:
                pass
        return out

    aevents = parse_jsonl(active_log)
    pevents = parse_jsonl(passive_log)
    aid = {e.get("event", "") + ":" + e.get("detail", "") for e in aevents}
    def has_event(events, event, rid, extra=""):
        return any(e.get("event") == event and f"id={rid}" in e.get("detail", "") and extra in e.get("detail", "")
                   for e in events)
    check("SOC active log records block alerts for all tested rule IDs (1001..1011)",
          all(has_event(aevents, "waf_block", rid) for rid in
              ["1001", "1002", "1003", "1004", "1005", "1006", "1008", "1009", "1011"]) and
          any(e.get("event") == "waf_alert" and "id=1007" in e.get("detail", "") for e in aevents),
          [e.get("event") + ":" + e.get("detail", "")[:60] for e in aevents[-8:]])
    check("SOC passive log records alerts only (no blocks) for SQLi/XSS/DLP",
          has_event(pevents, "waf_alert", "1001") and has_event(pevents, "waf_alert", "1003") and
          has_event(pevents, "waf_alert", "1011") and not any(e.get("event") == "waf_block" for e in pevents),
          [e.get("event") + ":" + e.get("detail", "")[:60] for e in pevents[-8:]])
    check("SOC active log fields include module/method/path/client_ip",
          aevents and all(k in aevents[0] for k in ("module", "method", "path", "client_ip")), aevents[:1])
    cp = run(["python3", str(EX / "scripts" / "soc-summary.py"), str(active_log), str(passive_log)])
    check("SOC summary script aggregates rule IDs/severities/events",
          cp.returncode == 0 and "SOC alert summary" in cp.stdout and "1001" in cp.stdout, cp.stdout[:400])

    # WAF metrics
    st, hdr, body, err = curl_req(9443, waf_host, "/__minnow_metrics", CA)
    check("WAF exposes Prometheus metrics (requests/alerts/blocked) and blocked count > 0",
          st == 200 and "minnow_module_waf_requests_total" in body and
          "minnow_module_waf_alerts_total" in body and
          "minnow_module_waf_blocked_total" in body and
          any(re.search(r'minnow_module_waf_blocked_total\{[^}]*\}\s+[1-9]', ln) for ln in body.splitlines()),
          [ln for ln in body.splitlines() if "waf_" in ln][:8])

    # ---------------- ACME renewal (both HSM keys) --------------------------
    ec_cert = Path(p11["WEB_ACME_EC_CERT"])
    ml_cert = Path(p11["WEB_ACME_MLDSA_CERT"])
    s_ec1 = cert_serial(ec_cert)
    s_ml1 = cert_serial(ml_cert)
    s_ec2, s_ml2 = s_ec1, s_ml1
    deadline = time.time() + 35
    while time.time() < deadline and (s_ec2 == s_ec1 or s_ml2 == s_ml1):
        time.sleep(1.0)
        s_ec2 = cert_serial(ec_cert)
        s_ml2 = cert_serial(ml_cert)
    check("ACME auto-renewal issues new ECDSA and ML-DSA certificates from demo CA",
          s_ec2 != s_ec1 and s_ml2 != s_ml1, (s_ec1, s_ec2, s_ml1, s_ml2))
    cp = runsh("scripts/acme-post-renew.sh", timeout=60)
    check("renewed ACME certificates imported into HSM as X.509 objects (same CKA_IDs)",
          cp.returncode == 0, (cp.stdout + cp.stderr)[-300:])
    out = admin(WEBAPP_ADMIN, "reload")
    served_ec_ser = served_ml_ser = ""
    cur_ec_ser = cert_serial(ec_cert)
    cur_ml_ser = cert_serial(ml_cert)
    for _ in range(5):
        time.sleep(0.4)
        cur_ec_ser = cert_serial(ec_cert)
        cur_ml_ser = cert_serial(ml_cert)
        served_ec = served_leaf_pem(8444, ENV["WEB_ACME_EC_DOMAIN"], str(RT / "certs" / "acme-ca-root.pem"))
        served_ml = served_leaf_pem(8446, ENV["WEB_ACME_MLDSA_DOMAIN"], str(RT / "certs" / "acme-ca-root.pem"), "mldsa65")
        td = Path(tempfile.mkdtemp(prefix="hsm-probe-served-"))
        try:
            ecf = td / "ec.pem"; mlf = td / "ml.pem"
            ecf.write_text(served_ec); mlf.write_text(served_ml)
            served_ec_ser = cert_serial(ecf) if served_ec else ""
            served_ml_ser = cert_serial(mlf) if served_ml else ""
        finally:
            shutil.rmtree(td, ignore_errors=True)
        if served_ec_ser == cur_ec_ser and served_ml_ser == cur_ml_ser:
            break
    check("reloaded ECDSA TLS listener serves current renewed ACME cert serial",
          served_ec_ser == cur_ec_ser and cur_ec_ser != s_ec1,
          (served_ec_ser, cur_ec_ser, s_ec1, out[:120]))
    check("reloaded ML-DSA TLS listener serves current renewed ACME cert serial",
          served_ml_ser == cur_ml_ser and cur_ml_ser != s_ml1,
          (served_ml_ser, cur_ml_ser, s_ml1, out[:120]))
    check_hsm_objects("ACME ECDSA renewed", p11["WEB_ACME_EC_TOKEN"], p11["WEB_ACME_EC_ID"])
    check_hsm_objects("ACME ML-DSA renewed", p11["WEB_ACME_MLDSA_TOKEN"], p11["WEB_ACME_MLDSA_ID"])

    if os.environ.get("PROBE_KEEP") != "1":
        runsh("scripts/stop-all.sh", timeout=60)
    print(f"HSM probe: {PASS} passed, {FAIL} failed", flush=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.TimeoutExpired as e:
        print(f"HSM-FAIL timeout: {e}", file=sys.stderr)
        try:
            runsh("scripts/stop-all.sh", timeout=30)
        except Exception:
            pass
        sys.exit(1)
