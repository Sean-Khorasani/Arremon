#!/usr/bin/env python3
"""Deliberately vulnerable web app for the Arremon PKCS#11 + WAF lab.

WARNING: this application intentionally contains SQL injection, reflected XSS,
path traversal, command injection, SSRF, auth bypass and unsafe template
evaluation sinks so the WAF reverse proxy has realistic traffic to inspect.
Bind it to localhost only and never expose it. The WAF lab blocks/alert on the
attempts; run it with the Arremon WAF proxy in front.
"""
import base64
import html
import json
import os
import sqlite3
import subprocess
import sys
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIND = os.environ.get("WEBAPP_BIND", "127.0.0.1")
PORT = int(os.environ.get("WEBAPP_BACKEND_PORT", sys.argv[1] if len(sys.argv) > 1 else "9100"))
DB_PATH = os.environ.get("WEBAPP_DB", "/tmp/arremon-hsm-webapp.sqlite3")


def init_db():
    con = sqlite3.connect(DB_PATH)
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT, password TEXT,
            role TEXT, note TEXT
        );
        INSERT INTO users(username,password,role,note)
          SELECT 'admin','s3cr3t-admin','admin','FLAG{lab_admin_note}'
          WHERE NOT EXISTS (SELECT 1 FROM users WHERE username='admin');
        INSERT INTO users(username,password,role,note)
          SELECT 'alice','wonderland','user','lab account for alice'
          WHERE NOT EXISTS (SELECT 1 FROM users WHERE username='alice');
        """
    )
    con.commit()
    con.close()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "VulnLab/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def send_body(self, status, body, ctype="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Vulnerable-Lab", "intentional")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, status, obj, extra=None):
        self.send_body(status, json.dumps(obj) + "\n", "application/json", extra)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        path = u.path

        if path == "/healthz":
            self.send_json(200, {"status": "ok", "service": "vulnerable-lab"})
            return
        if path == "/api/hello":
            self.send_json(200, {"message": "hello from the vulnerable lab app"})
            return
        if path == "/":
            self.send_body(
                200,
                """<!doctype html><html><head><meta charset="utf-8">
<title>Vulnerable HSM Lab</title>
<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;line-height:1.5;background:#0d1117;color:#e6edf3}code{color:#79c0ff}a{color:#58a6ff}li{margin:.3rem 0}</style>
</head><body>
<h1>Vulnerable Lab Web App</h1>
<p>This backend is intentionally vulnerable and runs behind Arremon TLS + PKCS#11
and the Arremon WAF reverse proxy. <strong>Never expose it directly.</strong></p>
<ul>
<li><a href="/search?q=alice">/search?q=alice</a> — SQL injection in SQLite query</li>
<li><a href="/profile?name=guest">/profile?name=guest</a> — reflected XSS</li>
<li><a href="/download?file=../etc/hostname">/download?file=../etc/hostname</a> — path traversal / LFI</li>
<li><a href="/ping?host=127.0.0.1">/ping?host=127.0.0.1</a> — command injection</li>
<li><a href="/fetch?url=http://127.0.0.1:%d/api/hello">/fetch?url=http://127.0.0.1:%d/api/hello</a> — SSRF</li>
<li><a href="/render?tpl=hello">/render?tpl=hello</a> — unsafe template evaluation</li>
<li><a href="/debug/config">/debug/config</a> — verbose secret/stack-trace leak</li>
</ul>
<p>POST /login supports SQL-injection auth bypass. Try the WAF on the
<a href="https://waf.hsm.test:9443/">active WAF proxy</a> (port 9443) or passive
sensor (port 9444).</p>
</body></html>""" % (PORT, PORT),
            )
            return
        if path == "/search":
            term = q.get("q", [""])[0]
            # Intentional SQL injection: string interpolation into SQLite.
            sql = "SELECT id, username, role, note FROM users WHERE username LIKE '%%%s%%'" % term
            try:
                con = sqlite3.connect(DB_PATH)
                rows = con.execute(sql).fetchall()
                con.close()
                # Also expose the raw SQL in the page (verbose errors are intentional).
                body = "<h1>Search: %s</h1><p>SQL: <code>%s</code></p><pre>%s</pre>" % (
                    html.escape(term), html.escape(sql), html.escape(repr(rows)))
                self.send_body(200, body)
            except Exception as e:
                self.send_body(500, "<h1>SQL error</h1><pre>Traceback (most recent call last):\n%s</pre>" % html.escape(str(e)))
            return
        if path == "/profile":
            name = q.get("name", ["guest"])[0]
            # Intentional reflected XSS: no HTML escaping.
            self.send_body(200, "<h1>Profile</h1><p>Hello, %s!</p>" % name)
            return
        if path == "/download":
            fname = q.get("file", ["README.txt"])[0]
            # Intentional path traversal / arbitrary file read.
            try:
                with open(fname, "rb") as f:
                    data = f.read(65536)
                self.send_body(200, data, "application/octet-stream")
            except Exception as e:
                self.send_body(404, "download failed: %s" % e, "text/plain")
            return
        if path == "/ping":
            host = q.get("host", ["127.0.0.1"])[0]
            # Intentional OS command injection.
            try:
                r = subprocess.run("/bin/sh -c 'ping -c 1 -W 1 " + host + "'",
                                   shell=True, capture_output=True, timeout=3)
                out = (r.stdout + r.stderr).decode(errors="replace")
                self.send_body(200, "<h1>Ping</h1><pre>%s</pre>" % html.escape(out))
            except Exception as e:
                self.send_body(500, "ping error: %s" % e, "text/plain")
            return
        if path == "/fetch":
            url = q.get("url", [""])[0]
            # Intentional SSRF / local file read.
            try:
                with urllib.request.urlopen(url, timeout=1.5) as r:
                    data = r.read(65536)
                self.send_body(200, data, "text/plain")
            except Exception as e:
                self.send_body(500, "fetch failed: %s" % e, "text/plain")
            return
        if path == "/render":
            tpl = q.get("tpl", ["hello {{ user }}"])[0]
            # Intentional SSTI-like unsafe evaluation (demo only).
            try:
                out = eval(tpl, {"__builtins__": __builtins__, "user": "guest"})
                self.send_body(200, "<h1>Render</h1><pre>%s</pre>" % html.escape(str(out)))
            except Exception as e:
                self.send_body(500, "template error: %s" % e, "text/plain")
            return
        if path == "/debug/config":
            # Intentional sensitive data / stack-trace leak for WAF response rules.
            self.send_json(200, {
                "service": "vulnerable-lab",
                "aws_access_key": "AKIAIOSFODNN7EXAMPLE",
                "db_password": "SuperSecretLabPassword!",
                "jwt_secret": "lab-jwt-secret-do-not-use",
                "note": "Traceback (most recent call last): leaked debug details",
            })
            return
        self.send_body(404, "not found\n", "text/plain")

    def do_POST(self):
        u = urllib.parse.urlsplit(self.path)
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(min(length, 1 << 20)).decode(errors="replace")
        if u.path == "/login":
            ct = self.headers.get("Content-Type", "")
            if "application/json" in ct:
                try:
                    data = json.loads(body)
                    user = str(data.get("username", ""))
                    pw = str(data.get("password", ""))
                except Exception:
                    user = pw = ""
            else:
                form = urllib.parse.parse_qs(body)
                user = form.get("username", [""])[0]
                pw = form.get("password", [""])[0]
            # Intentional SQL injection auth bypass.
            sql = "SELECT id, role FROM users WHERE username='%s' AND password='%s'" % (user, pw)
            try:
                con = sqlite3.connect(DB_PATH)
                row = con.execute(sql).fetchone()
                con.close()
                if row:
                    token = base64.b64encode(("%s:%s" % (row[0], row[1])).encode()).decode()
                    self.send_json(200, {"ok": True, "role": row[1], "token": token})
                else:
                    self.send_json(401, {"ok": False, "error": "invalid credentials"})
            except Exception as e:
                self.send_json(500, {"ok": False, "error": "SQL error: %s" % e})
            return
        self.send_json(404, {"error": "not found"})


def main():
    init_db()
    srv = ThreadingHTTPServer((BIND, PORT), Handler)
    srv.daemon_threads = True
    print("vulnerable lab app listening on http://%s:%d" % (BIND, PORT), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
