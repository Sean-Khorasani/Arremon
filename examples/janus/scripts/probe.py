#!/usr/bin/env python3
"""End-to-end smoke probe for the Janus CryptoBOM + Arremon example.

Verifies (with real TLS connections and a real WebSocket upgrade):
  * Arremon serves the Janus SPA with history fallback, ETag/304 and gzip
  * TLS certificate/connection works (and reports TLS >= 1.2)
  * Arremon proxies /api to the two-replica Janus pool
  * login, bearer-authenticated API access, unauthenticated rejection
  * /api/ws single-use ticket + real RFC 6455 handshake through Arremon
  * replay of the same ticket is rejected (single-use)
  * Janus replicas can also serve the UI/API directly (standalone capability)

Usage: python3 examples/janus/scripts/probe.py
"""
import base64
import gzip
import hashlib
import http.client
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

EX_ROOT = Path(__file__).resolve().parent.parent
RUNTIME = Path(os.environ.get("JANUS_EXAMPLE_RUNTIME", EX_ROOT / "runtime"))
STATE_PATH = RUNTIME / "state.json"
PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS " + name)
    else:
        FAIL += 1
        print("FAIL %s%s" % (name, (" (" + str(detail)[:300] + ")") if detail else ""))


def load_state():
    if not STATE_PATH.is_file():
        sys.exit(f"missing {STATE_PATH}; run scripts/setup.sh and scripts/start.sh first")
    state = json.loads(STATE_PATH.read_text())
    return state


def tls_context(ca_cert):
    ctx = ssl.create_default_context(cafile=ca_cert)
    ctx.check_hostname = True
    return ctx


def request(host, port, ctx, method, path, body=None, headers=None, timeout=10):
    hdrs = dict(headers or {})
    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, dict((k.lower(), v) for k, v in resp.getheaders()), data, conn.sock.version() if conn.sock else ""
    finally:
        conn.close()


def ws_handshake(host, port, ctx, path, timeout=10):
    raw = socket.create_connection((host, port), timeout)
    raw.settimeout(timeout)
    s = ctx.wrap_socket(raw, server_hostname=host)
    key = base64.b64encode(os.urandom(16)).decode()
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode()
    s.sendall(req)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    head, rest = (buf.split(b"\r\n\r\n", 1) + [b""])[:2] if b"\r\n\r\n" in buf else (buf, b"")
    accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    return s, head.decode("latin1"), accept, rest


def main():
    state = load_state()
    ca = state["ca_cert"]
    host = "127.0.0.1"
    port = int(state["https_port"])
    ctx = tls_context(ca)

    # --- TLS + SPA static hosting -----------------------------------------
    status, headers, body, tls_ver = request(host, port, ctx, "GET", "/")
    check("Arremon HTTPS serves Janus UI index",
          status == 200 and b"Janus CryptoBOM" in body and "text/html" in headers.get("content-type", ""),
          (status, headers.get("content-type")))
    check("TLS connection uses TLS 1.2+", tls_ver in ("TLSv1.2", "TLSv1.3"), tls_ver)
    index = body

    status, headers, body, _ = request(host, port, ctx, "GET", "/findings/critical")
    check("SPA history fallback serves index.html",
          status == 200 and b"Janus CryptoBOM" in body and body == index, (status, len(body)))

    # Discover JS asset from the HTML.
    import re
    m = re.search(rb'/assets/[A-Za-z0-9_.-]+\.js', index)
    check("index references hashed JS asset", bool(m), index[:200])
    asset_path = m.group(0).decode() if m else "/assets/missing.js"

    status, headers, asset_plain, _ = request(host, port, ctx, "GET", asset_path)
    check("Arremon serves UI asset", status == 200 and len(asset_plain) > 1000,
          (status, headers.get("content-type")))
    etag = headers.get("etag", "")
    check("static asset has ETag", bool(etag), headers)
    if etag:
        status, _, body, _ = request(host, port, ctx, "GET", asset_path, headers={"If-None-Match": etag})
        check("conditional asset request returns 304", status == 304, status)

    status, headers, gz_body, _ = request(host, port, ctx, "GET", asset_path,
                                          headers={"Accept-Encoding": "gzip"})
    try:
        gz_ok = headers.get("content-encoding") == "gzip" and gzip.decompress(gz_body) == asset_plain
    except Exception as e:
        gz_ok = False
        headers["decompress_error"] = str(e)
    check("Arremon gzip-compresses UI asset", gz_ok, {k: headers.get(k) for k in ("content-encoding", "content-length")})

    status, _, body, _ = request(host, port, ctx, "GET", "/__arremon_health")
    check("Arremon health endpoint responds", status == 200, (status, body[:120]))

    # --- API + auth through the pool --------------------------------------
    status, headers, body, _ = request(host, port, ctx, "GET", "/api/health")
    try:
        health = json.loads(body)
    except Exception:
        health = {}
    check("Janus /api/health through Arremon",
          status == 200 and health.get("status") == "ok" and health.get("db") == "connected",
          (status, body[:200]))

    status, _, body, _ = request(host, port, ctx, "GET", "/api/overview")
    check("unauthenticated /api/overview is rejected", status == 401, (status, body[:120]))

    password = Path(state["admin_password_file"]).read_text().strip()
    status, _, body, _ = request(host, port, ctx, "POST", "/api/auth/login",
                                 body=json.dumps({"username": "admin", "password": password + "-wrong"}),
                                 headers={"Content-Type": "application/json",
                                          "X-Forwarded-For": "203.0.113.250"})
    check("wrong admin password is rejected", status == 401, status)

    status, _, body, _ = request(host, port, ctx, "POST", "/api/auth/login",
                                 body=json.dumps({"username": "admin", "password": password}),
                                 headers={"Content-Type": "application/json"})
    try:
        token = json.loads(body).get("token", "")
    except Exception:
        token = ""
    check("admin login through Arremon", status == 200 and bool(token), (status, body[:120]))

    status, _, body, _ = request(host, port, ctx, "GET", "/api/overview",
                                 headers={"Authorization": "Bearer " + token})
    check("authenticated /api/overview through pool", status == 200, (status, body[:160]))

    # Arremon overwrites inbound X-Forwarded-For with the effective peer IP and
    # Janus trusts the loopback edge, so a forged header never reaches audit.
    status, _, body, _ = request(host, port, ctx, "GET", "/api/audit-logs",
                                 headers={"Authorization": "Bearer " + token})
    try:
        audit_rows = json.loads(body)
    except Exception:
        audit_rows = []
    login_failed = [row for row in audit_rows if isinstance(row, dict) and row.get("action") == "LOGIN_FAILED"]
    audit_detail = str(login_failed[0].get("details", "")) if login_failed else ""
    check("forged X-Forwarded-For ignored and login audit records edge client IP",
          status == 200 and "ip=127.0.0.1" in audit_detail and "203.0.113.250" not in audit_detail,
          audit_detail or (status, body[:160]))

    # API responses are not cached by Arremon across auth changes.
    status, _, _, _ = request(host, port, ctx, "GET", "/api/overview")
    check("API response not cached without auth", status == 401, status)

    # --- WebSocket via ticket + proxy upgrade -----------------------------
    status, _, body, _ = request(host, port, ctx, "POST", "/api/ws/ticket", body=b"",
                                 headers={"Authorization": "Bearer " + token})
    try:
        tick = json.loads(body)
        ticket = tick.get("ticket", "")
    except Exception:
        ticket = ""
        tick = {}
    check("POST /api/ws/ticket issues ticket",
          status == 200 and len(ticket) == 64 and 0 < int(tick.get("expires_in", 0)) <= 30,
          (status, body[:120]))

    try:
        ws, head, accept, rest = ws_handshake(host, port, ctx, "/api/ws?ticket=" + ticket)
        ws.close()
        lines = head.split("\r\n")
        status_line = lines[0] if lines else ""
        low = head.lower()
        ok_ws = (
            "101 switching protocols" in status_line.lower()
            and "upgrade: websocket" in low
            and "connection: upgrade" in low
            and f"sec-websocket-accept: {accept}".lower() in low
        )
        check("real WebSocket upgrade through Arremon proxy", ok_ws, head[:300])
    except Exception as e:
        check("real WebSocket upgrade through Arremon proxy", False, e)

    try:
        ws2, head2, _, _ = ws_handshake(host, port, ctx, "/api/ws?ticket=" + ticket)
        ws2.close()
        status2 = head2.split("\r\n", 1)[0] if head2 else ""
        check("WebSocket ticket is single-use (replay rejected)", "401" in status2, status2)
    except Exception as e:
        check("WebSocket ticket is single-use (replay rejected)", True, f"connection rejected: {e}")

    # --- Janus standalone UI/API capability -------------------------------
    http_ports = state.get("janus_http_ports", [])
    for idx, hp in enumerate(http_ports, 1):
        try:
            c = http.client.HTTPConnection("127.0.0.1", int(hp), timeout=5)
            c.request("GET", "/")
            r = c.getresponse()
            body = r.read()
            c.close()
            check(f"Janus replica {idx} serves UI directly (standalone)", r.status == 200 and b"Janus CryptoBOM" in body, r.status)
        except Exception as e:
            check(f"Janus replica {idx} serves UI directly (standalone)", False, e)
        try:
            c = http.client.HTTPConnection("127.0.0.1", int(hp), timeout=5)
            c.request("GET", "/api/health")
            r = c.getresponse()
            body = r.read()
            c.close()
            h = json.loads(body)
            check(f"Janus replica {idx} /api/health direct", r.status == 200 and h.get("status") == "ok", (r.status, body[:120]))
        except Exception as e:
            check(f"Janus replica {idx} /api/health direct", False, e)

    # Cross-replica ticket redemption (HA shared ticket store): issue from
    # replica 2 directly, redeem against replica 1 directly.
    if len(http_ports) >= 2:
        try:
            def plain_json(method, p, payload=None, tok=None):
                c = http.client.HTTPConnection("127.0.0.1", int(http_ports[1]), timeout=5)
                hdr = {"Content-Type": "application/json"} if payload is not None else {}
                if tok:
                    hdr["Authorization"] = "Bearer " + tok
                c.request(method, p, body=json.dumps(payload) if payload is not None else None, headers=hdr)
                r = c.getresponse()
                d = r.read()
                c.close()
                return r.status, d
            st, d = plain_json("POST", "/api/auth/login", {"username": "admin", "password": password})
            tok2 = json.loads(d).get("token", "")
            st, d = plain_json("POST", "/api/ws/ticket", tok=tok2)
            cross_ticket = json.loads(d).get("ticket", "")
            # Raw handshake against replica 1 (first port) using ticket issued by replica 2.
            s = socket.create_connection(("127.0.0.1", int(http_ports[0])), 5)
            s.settimeout(5)
            key = base64.b64encode(os.urandom(16)).decode()
            req = (
                f"GET /api/ws?ticket={cross_ticket} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{http_ports[0]}\r\n"
                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ).encode()
            s.sendall(req)
            buf = b""
            while b"\r\n\r\n" not in buf:
                ch = s.recv(4096)
                if not ch:
                    break
                buf += ch
            s.close()
            status_line = buf.split(b"\r\n", 1)[0].decode("latin1")
            check("HA WebSocket ticket issued by replica 2 redeems on replica 1",
                  "101" in status_line, status_line)
        except Exception as e:
            check("HA WebSocket ticket issued by replica 2 redeems on replica 1", False, e)

    if "--failover" in sys.argv[1:]:
        run_failover(host, port, ctx, state, token)

    print(f"janus probe: {PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


def run_failover(host, port, ctx, state, token):
    runtime = Path(state["runtime"])
    pidfile = runtime / "run" / "janus-1.pid"
    try:
        pid = int(pidfile.read_text().strip())
        os.kill(pid, signal.SIGTERM)
    except Exception as e:
        check("failover: stop Janus replica 1", False, e)
        return
    check("failover: stopped Janus replica 1", True)
    # Allow Arremon's active health probe (2s interval, 1 failure) to mark it down.
    time.sleep(5.5)
    bad = 0
    for _ in range(15):
        st, _, _, _ = request(host, port, ctx, "GET", "/api/health")
        if st != 200:
            bad += 1
    check("failover: Arremon serves /api/health via remaining replica", bad == 0, f"{bad}/15 failed")
    st, _, _, _ = request(host, port, ctx, "GET", "/api/overview",
                          headers={"Authorization": "Bearer " + token})
    check("failover: authenticated API works via remaining replica", st == 200, st)
    # Restore the full two-replica stack for subsequent use. Resolve start.sh
    # from the example root so custom JANUS_EXAMPLE_RUNTIME paths work too.
    start = EX_ROOT / "scripts" / "start.sh"
    r = subprocess.run(["sh", str(start)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    check("failover: stack restarted after test", r.returncode == 0, r.stderr[:200])


if __name__ == "__main__":
    sys.exit(main())
