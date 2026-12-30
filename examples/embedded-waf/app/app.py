#!/usr/bin/env python3
"""Intentionally vulnerable web app + built-in WAF test console.

WARNING: This lab app deliberately contains SQLi, reflected/stored XSS, path
traversal, command injection, SSRF, XXE, SSTI/eval, upload/webshell, CRLF
header injection and response data leakage. Bind it to localhost only.
The Arremon reverse proxy in front routes it through ModSecurity and Coraza.
"""
import base64
import concurrent.futures
import html
import http.client
import json
import os
import re
import socket
import sqlite3
import ssl
import subprocess
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab_cases import (  # noqa: E402
    CASES, CASES_BY_ID, BENIGN_CHECKS, LAB_SECRET_MARKER, render_case_for_request,
)

APP_ROOT = Path(__file__).resolve().parent
EXAMPLE_ROOT = APP_ROOT.parent
BIND = os.environ.get("APP_BIND", "127.0.0.1")
PORT = int(os.environ.get("APP_PORT", sys.argv[1] if len(sys.argv) > 1 else "9200"))
DATA_DIR = Path(os.environ.get("LAB_DATA_DIR", str(EXAMPLE_ROOT / "runtime" / "lab-data")))
DB_PATH = DATA_DIR / "lab.sqlite3"
SECRET_FILE = DATA_DIR / "lab-secret.txt"
UPLOAD_DIR = DATA_DIR / "uploads"
STATIC_DIR = APP_ROOT / "static"
CA_FILE = os.environ.get("LAB_CA_FILE", str(EXAMPLE_ROOT / "runtime" / "demo-ca" / "demo-ca.crt"))
ENDPOINTS_FILE = Path(os.environ.get("LAB_ENDPOINTS_FILE", str(EXAMPLE_ROOT / "runtime" / "conf" / "endpoints.json")))

ENTITY_RE = re.compile(r'<!ENTITY\s+([A-Za-z_][\w.-]*)\s+SYSTEM\s+["\']([^"\']+)["\']\s*>', re.I)
DOCTYPES_RE = re.compile(r'<!DOCTYPE[^\[>]*(\[[^\]]*\])?\s*>', re.S | re.I)


def endpoints():
    if os.environ.get("LAB_ENDPOINTS_JSON"):
        try:
            return json.loads(os.environ["LAB_ENDPOINTS_JSON"])
        except Exception:
            pass
    try:
        return json.loads(ENDPOINTS_FILE.read_text())
    except Exception:
        return {}


def init_storage():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    SECRET_FILE.write_text(
        "LAB_SECRET_FILE_7f3a\nOnly reachable because /download allows path traversal.\n"
        "This file also seeds the intentional response data-leak lab.\n")
    con = sqlite3.connect(DB_PATH)
    con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT, note TEXT);
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY, author TEXT, text TEXT);
        CREATE TABLE IF NOT EXISTS items (
            id INTEGER PRIMARY KEY, name TEXT);
    """)
    if not con.execute("SELECT 1 FROM users WHERE username='admin'").fetchone():
        con.execute("INSERT INTO users(username,password,role,note) VALUES(?,?,?,?)",
                    ("admin", "s3cr3t-admin", "admin", "FLAG{admin_note_lab}"))
        con.execute("INSERT INTO users(username,password,role,note) VALUES(?,?,?,?)",
                    ("alice", "wonderland", "user", "alice lab account"))
        con.execute("INSERT INTO users(username,password,role,note) VALUES(?,?,?,?)",
                    ("bob", "builder", "user", "bob lab account"))
    if not con.execute("SELECT 1 FROM comments LIMIT 1").fetchone():
        con.execute("INSERT INTO comments(author,text) VALUES(?,?)",
                    ("alice", "Welcome to the WAF lab guestbook!"))
        con.execute("INSERT INTO comments(author,text) VALUES(?,?)",
                    ("bob", "Try the WAF test console linked from the home page."))
    if not con.execute("SELECT 1 FROM items LIMIT 1").fetchone():
        con.execute("INSERT INTO items(name) VALUES(?)", ("widget",))
        con.execute("INSERT INTO items(name) VALUES(?)", ("gadget",))
    con.commit()
    con.close()


def parse_xml_vulnerable(raw):
    text = raw.decode("utf-8", "replace")
    entities = {}
    for m in ENTITY_RE.finditer(text):
        name, uri = m.group(1), m.group(2)
        try:
            if uri.startswith("file://"):
                p = uri[7:]
                entities[name] = Path(p).read_bytes().decode("utf-8", "replace")
            elif uri.startswith(("http://", "https://")):
                with urllib.request.urlopen(uri, timeout=1.5) as r:
                    entities[name] = r.read(8192).decode("utf-8", "replace")
        except Exception as e:
            entities[name] = f"[entity {name} error: {e}]"
    for name, val in entities.items():
        text = re.sub(r"&" + re.escape(name) + r";", lambda _m, v=val: v, text)
    text = DOCTYPES_RE.sub("", text)
    root = ET.fromstring(text)
    out = ET.tostring(root, encoding="unicode")
    if root.text and root.text.strip():
        out += "\n" + root.text
    return out


def parse_multipart(body, content_type):
    m = re.search(r'boundary="?([^";]+)"?', content_type or "")
    if not m:
        return None, body
    boundary = ("--" + m.group(1)).encode()
    for part in body.split(boundary)[1:]:
        if part.startswith(b"--"):
            break
        if b"\r\n\r\n" not in part:
            continue
        head, data = part.split(b"\r\n\r\n", 1)
        if data.endswith(b"\r\n"):
            data = data[:-2]
        hm = re.search(rb'filename="([^"]*)"', head)
        if hm:
            return hm.group(1).decode("utf-8", "replace"), data
    return None, body


def page(title, body):
    return (f'<!doctype html><html><head><meta charset="utf-8"><title>{html.escape(title)}</title>'
            f'<link rel="stylesheet" href="/static/app.css"></head><body>'
            f'<nav><a href="/">← WAF Lab home</a></nav><main><h1>{html.escape(title)}</h1>{body}</main></body></html>')


def fetch_url(url, timeout=6):
    ctx = ssl.create_default_context(cafile=CA_FILE)
    method, path, headers, body = url
    ep = endpoints()
    port = ep["port"] if ep else 0
    conn = http.client.HTTPSConnection("localhost", port, timeout=timeout, context=ctx)
    try:
        conn.request(method, path, body=body, headers=headers)
        r = conn.getresponse()
        raw = r.read(65536)
        text = raw.decode("utf-8", "replace")
        hdrs = {k.lower(): v for k, v in r.getheaders()}
        return r.status, text, hdrs
    finally:
        conn.close()


def probe_endpoint(port, method, path, headers, body, scheme="https"):
    if scheme == "http":
        conn = http.client.HTTPConnection("localhost", port, timeout=10)
    else:
        ctx = ssl.create_default_context(cafile=CA_FILE)
        conn = http.client.HTTPSConnection("localhost", port, timeout=10, context=ctx)
    try:
        conn.request(method, path, body=body, headers=headers)
        r = conn.getresponse()
        raw = r.read(131072)
        text = raw.decode("utf-8", "replace")
        hdrs = {k.lower(): v for k, v in r.getheaders()}
        return {"status": r.status, "body": text, "headers": hdrs}
    except Exception as e:
        return {"status": 0, "body": "", "headers": {}, "error": f"{type(e).__name__}: {e}"}
    finally:
        conn.close()


def evaluate_case(case, ep_key, ep_port, ep_scheme="https"):
    method, path, headers, body = render_case_for_request(case)
    res = probe_endpoint(ep_port, method, path, headers, body, ep_scheme)
    body_text = res.get("body", "")
    headers = res.get("headers", {})
    expect = case.get("direct_expect", {})
    marker = False
    if "body_contains" in expect:
        marker = expect["body_contains"] in body_text
    if "header_contains" in expect:
        k, needle = expect["header_contains"]
        marker = needle.lower() in headers.get(k.lower(), "").lower()
    blocked = ("Blocked by " in body_text) or ("blocked_by_waf" in body_text)
    return {
        "status": res.get("status", 0),
        "blocked": blocked,
        "error": res.get("error"),
        "marker_seen": marker,
        "body_snippet": body_text[:240],
        "headers": {k: v for k, v in headers.items()
                    if k in ("content-type", "x-waf-engine", "x-waf-rule",
                             "x-waf-mode", "location", "set-cookie")},
    }


def run_cases(selected_id=None):
    ep = endpoints()
    if not ep:
        return {"error": "endpoints metadata missing (run scripts/setup.sh)"}
    cases = [CASES_BY_ID[selected_id]] if selected_id else CASES
    jobs = []
    for c in cases:
        for key, meta in ep.items():
            jobs.append((c["id"], key, meta["port"], c, meta.get("scheme", "https")))
    results = {c["id"]: {} for c in cases}
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        fut = {pool.submit(evaluate_case, c, key, port, scheme): (cid, key)
               for cid, key, port, c, scheme in jobs}
        for f in concurrent.futures.as_completed(fut):
            cid, key = fut[f]
            try:
                results[cid][key] = f.result()
            except Exception as e:
                results[cid][key] = {"status": 0, "blocked": False, "error": str(e),
                                     "marker_seen": False, "body_snippet": "", "headers": {}}
    return {"cases": cases, "results": results, "endpoints": ep}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ThirdPartyWafLab/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def send_bytes(self, status, body, ctype="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def json(self, status, obj, headers=None):
        self.send_bytes(status, json.dumps(obj) + "\n", "application/json", headers)

    def read_body(self):
        n = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(min(n, 2 * 1024 * 1024))

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        path = u.path

        if path == "/healthz":
            self.json(200, {"status": "ok", "service": "third-party-waf-lab"})
            return
        if path == "/api/hello":
            self.json(200, {"message": "hello from the third-party WAF lab"})
            return
        if path == "/":
            idx = (STATIC_DIR / "index.html").read_text()
            links = []
            for key, meta in endpoints().items():
                scheme = meta.get("scheme", "https")
                links.append(f'<a class="ep-link" href="{scheme}://localhost:{meta["port"]}/" target="_blank" rel="noopener">{html.escape(meta["label"])} ↗</a>')
            page_title = os.environ.get("LAB_PAGE_TITLE", "WAF Lab · ModSecurity vs OWASP Coraza behind Arremon + HSM")
            heading = os.environ.get("LAB_HEADING", "Third-Party WAF Lab")
            lead = os.environ.get("LAB_LEAD",
                "A deliberately vulnerable app protected by two independent open-source WAF engines — "
                "<strong>ModSecurity 3</strong> (C++) and <strong>OWASP Coraza</strong> (Go) — each in active "
                "(blocking) and detect-only (alerting) modes, with HTTPS keys held in SoftHSM tokens.")
            idx = (idx.replace("__PAGE_TITLE__", html.escape(page_title))
                      .replace("__LAB_HEADING__", html.escape(heading))
                      .replace("__LAB_LEAD__", lead)
                      .replace("__WAF_LINKS__", " ".join(links)))
            self.send_bytes(200, idx)
            return
        if path.startswith("/static/"):
            rel = path[len("/static/"):]
            if "/" in rel or rel in ("", ".", ".."):
                self.send_bytes(404, "not found\n", "text/plain")
                return
            f = STATIC_DIR / rel
            if not f.is_file():
                self.send_bytes(404, "not found\n", "text/plain")
                return
            ctype = {"css": "text/css; charset=utf-8", "js": "application/javascript; charset=utf-8",
                     "html": "text/html; charset=utf-8"}.get(f.suffix.lstrip("."), "application/octet-stream")
            self.send_bytes(200, f.read_bytes(), ctype)
            return
        if path == "/lab/cases":
            serial = []
            for c in CASES:
                item = dict(c)
                serial.append(item)
            self.json(200, {"cases": serial, "benign": BENIGN_CHECKS,
                            "endpoints": endpoints()})
            return
        if path == "/lab/run":
            selected = q.get("case", [None])[0]
            if selected and selected not in CASES_BY_ID:
                self.json(404, {"error": "unknown case"})
                return
            try:
                self.json(200, run_cases(selected))
            except Exception as e:
                self.json(500, {"error": f"{type(e).__name__}: {e}"})
            return
        if path == "/search":
            term = q.get("q", [""])[0]
            sql = "SELECT id, username, role, note FROM users WHERE username LIKE '%%%s%%'" % term
            try:
                con = sqlite3.connect(DB_PATH)
                rows = con.execute(sql).fetchall()
                con.close()
                out = (f"<p>SQL: <code>{html.escape(sql)}</code></p><pre>{html.escape(repr(rows))}</pre>")
                self.send_bytes(200, page("Search results", out))
            except Exception as e:
                out = f"<p>SQL: <code>{html.escape(sql)}</code></p><pre>SQL error: {html.escape(str(e))}</pre>"
                self.send_bytes(500, page("Search error", out))
            return
        if path == "/profile":
            name = q.get("name", ["guest"])[0]
            self.send_bytes(200, page("Profile", f"<p>Hello, {name}!</p>"))
            return
        if path == "/comments":
            con = sqlite3.connect(DB_PATH)
            rows = con.execute("SELECT author, text FROM comments ORDER BY id DESC").fetchall()
            con.close()
            items = "".join(f"<li><b>{a}</b>: {t}</li>" for a, t in rows)
            self.send_bytes(200, page("Guestbook", f"<ul>{items}</ul>"))
            return
        if path == "/download":
            fname = q.get("file", ["files/welcome.txt"])[0]
            p = Path(fname) if os.path.isabs(fname) else (APP_ROOT / fname)
            try:
                data = p.read_bytes()[:262144]
                self.send_bytes(200, data, "application/octet-stream")
            except Exception as e:
                self.send_bytes(404, f"download failed: {e}\n", "text/plain")
            return
        if path == "/ping":
            host = q.get("host", ["localhost"])[0]
            try:
                r = subprocess.run("echo PING " + host, shell=True, capture_output=True, timeout=3)
                out = (r.stdout + r.stderr).decode("utf-8", "replace")
                self.send_bytes(200, page("Ping", f"<pre>{html.escape(out)}</pre>"))
            except Exception as e:
                self.send_bytes(500, f"ping error: {e}\n", "text/plain")
            return
        if path == "/fetch":
            url = q.get("url", [""])[0]
            try:
                with urllib.request.urlopen(url, timeout=2) as r:
                    data = r.read(65536)
                try:
                    text = data.decode("utf-8", "replace")
                except Exception:
                    text = repr(data)
                self.send_bytes(200, page("URL preview", f"<pre>{html.escape(text)}</pre>"))
            except Exception as e:
                self.send_bytes(500, f"fetch failed: {e}\n", "text/plain")
            return
        if path == "/render":
            tpl = q.get("tpl", ["6*7"])[0]
            try:
                val = eval(tpl, {"__builtins__": __builtins__, "user": "guest"})
                self.send_bytes(200, page("Template preview", f"<pre>{html.escape(str(val))}</pre>"))
            except Exception as e:
                self.send_bytes(500, f"template error: {e}\n", "text/plain")
            return
        if path == "/redirect":
            nxt = q.get("next", ["/"])[0]
            self.send_response(302)
            self.send_header("Location", nxt)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/debug/config":
            self.json(200, {
                "service": "third-party-waf-lab",
                "aws_access_key": "AKIAIOSFODNN7EXAMPLE",
                "db_password": "SuperSecretLabPassword!",
                "jwt_secret": "lab-jwt-secret-do-not-use",
                "note": "Traceback (most recent call last): leaked debug details",
            }, headers={"X-Lab-Debug": "intentional"})
            return
        if path == "/api/items":
            con = sqlite3.connect(DB_PATH)
            rows = con.execute("SELECT id, name FROM items ORDER BY id").fetchall()
            con.close()
            self.json(200, {"items": [{"id": r[0], "name": r[1]} for r in rows]})
            return
        if path == "/lab/benign":
            self.json(200, {"benign": BENIGN_CHECKS})
            return
        if path == "/lab/secret-direct-only":
            self.json(200, {"marker": LAB_SECRET_MARKER})
            return
        self.send_bytes(404, "not found\n", "text/plain")

    def do_POST(self):
        u = urllib.parse.urlsplit(self.path)
        path = u.path
        raw = self.read_body()
        if path == "/login":
            ct = self.headers.get("Content-Type", "")
            if "application/json" in ct:
                try:
                    data = json.loads(raw.decode())
                    user, pw = str(data.get("username", "")), str(data.get("password", ""))
                except Exception:
                    user = pw = ""
            else:
                form = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
                user = form.get("username", [""])[0]
                pw = form.get("password", [""])[0]
            sql = "SELECT id, username, role FROM users WHERE username='%s' AND password='%s'" % (user, pw)
            try:
                con = sqlite3.connect(DB_PATH)
                row = con.execute(sql).fetchone()
                con.close()
                if row:
                    tok = base64.b64encode(("%s:%s" % (row[0], row[2])).encode()).decode()
                    self.json(200, {"ok": True, "role": row[2], "token": tok})
                else:
                    self.json(401, {"ok": False, "error": "invalid credentials"})
            except Exception as e:
                self.json(500, {"ok": False, "error": "SQL error: %s" % e})
            return
        if path == "/comments":
            form = urllib.parse.parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
            author = form.get("author", ["guest"])[0]
            text = form.get("text", [""])[0]
            con = sqlite3.connect(DB_PATH)
            con.execute("INSERT INTO comments(author,text) VALUES(?,?)", (author, text))
            con.commit()
            rows = con.execute("SELECT author, text FROM comments ORDER BY id DESC").fetchall()
            con.close()
            items = "".join(f"<li><b>{a}</b>: {t}</li>" for a, t in rows)
            self.send_bytes(200, page("Guestbook", f"<ul>{items}</ul>"))
            return
        if path == "/xml":
            ct = self.headers.get("Content-Type", "")
            if "application/x-www-form-urlencoded" in ct:
                form = urllib.parse.parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
                raw = form.get("body", [""])[0].encode()
            try:
                out = parse_xml_vulnerable(raw)
                self.send_bytes(200, page("XML import", f"<pre>{html.escape(out)}</pre>"))
            except Exception as e:
                self.send_bytes(500, f"xml error: {e}\n", "text/plain")
            return
        if path == "/upload":
            ct = self.headers.get("Content-Type", "")
            if "multipart/form-data" in ct:
                fname, data = parse_multipart(raw, ct)
            else:
                fname = self.headers.get("X-Filename", "upload.bin")
                data = raw
            fname = fname or "upload.bin"
            safe_name = os.path.basename(fname) or "upload.bin"
            try:
                (UPLOAD_DIR / safe_name).write_bytes(data)
                preview = data[:2000].decode("utf-8", "replace")
                out = (f"<p>Uploaded <code>{html.escape(safe_name)}</code> "
                       f"({len(data)} bytes) to {html.escape(str(UPLOAD_DIR))}</p>"
                       f"<pre>{html.escape(preview)}</pre>")
                self.send_bytes(200, page("Upload result", out))
            except Exception as e:
                self.send_bytes(500, f"upload error: {e}\n", "text/plain")
            return
        if path == "/api/items":
            try:
                data = json.loads(raw.decode("utf-8", "replace"))
                name = str(data.get("name", ""))
            except Exception:
                name = ""
            sql = "SELECT id, name FROM items WHERE name = '%s'" % name
            try:
                con = sqlite3.connect(DB_PATH)
                rows = con.execute(sql).fetchall()
                con.close()
                self.json(200, {"items": [{"id": r[0], "name": r[1]} for r in rows]})
            except Exception as e:
                self.json(500, {"error": f"SQL error: {e}"})
            return
        self.send_bytes(404, "not found\n", "text/plain")


def main():
    init_storage()
    srv = ThreadingHTTPServer((BIND, PORT), Handler)
    srv.daemon_threads = True
    print("third-party WAF lab app listening on http://%s:%d" % (BIND, PORT), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
