#!/usr/bin/env python3
"""Tiny backend for examples/proxy-pool-cache (no third-party packages).

Responds to every path with JSON including the instance name and a per-instance
request counter. Requests whose query contains slow=1 sleep 0.25s so two
concurrent requests are distributed by least_conn.
"""
import http.server
import json
import sys
import threading
import time
import urllib.parse

NAME = sys.argv[1] if len(sys.argv) > 1 else "A"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 9111
LOCK = threading.Lock()
STATE = {"count": 0}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _handle(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query)
        if "slow" in q:
            time.sleep(0.25)
        if u.path == "/healthz":
            body = b'{"ok":true}\n'
        else:
            with LOCK:
                STATE["count"] += 1
                n = STATE["count"]
            body = (json.dumps({
                "instance": NAME, "count": n, "method": self.command,
                "path": u.path, "query": u.query,
            }, sort_keys=True) + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("X-Backend", NAME)
        self.end_headers()
        self.wfile.write(body)

    do_GET = _handle
    do_POST = _handle


http.server.ThreadingHTTPServer.allow_reuse_address = True
server = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
server.serve_forever()
