#!/usr/bin/env python3
"""Trusted reverse-proxy client IP probe for Arremon.

Usage: python3 test/trusted_proxy_probe.py <arremon_binary>

Covers trusted_proxies CIDR matching, X-Forwarded-For right-most-untrusted-hop
selection, X-Real-IP and Forwarded extraction, spoofed headers from untrusted
peers, upstream header overwrite (no attacker chain propagation) and per-real-IP
rate limiting.
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

PASS = 0
FAIL = 0


def check(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('PASS', name)
    else:
        FAIL += 1
        print('FAIL', name, detail)


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({k.lower(): v for k, v in self.headers.items()}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def raw_request(port, path='/', headers=None):
    s = socket.create_connection(('127.0.0.1', port), timeout=5)
    lines = ['GET %s HTTP/1.1' % path, 'Host: localhost', 'Connection: close']
    for k, v in (headers or []):
        lines.append('%s: %s' % (k, v))
    s.sendall(('\r\n'.join(lines) + '\r\n\r\n').encode())
    data = b''
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    s.close()
    head, _, body = data.partition(b'\r\n\r\n')
    status = int(head.split(b' ')[1]) if head else 0
    return status, body


def wait_port(port, proc):
    for _ in range(80):
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=0.2)
            s.close()
            return True
        except OSError:
            if proc.poll() is not None:
                return False
            time.sleep(0.05)
    return False


def main():
    if len(sys.argv) < 2 or not os.path.isfile(sys.argv[1]):
        print('usage: trusted_proxy_probe.py <arremon>')
        return 2
    ws = os.path.abspath(sys.argv[1])
    echo_port = free_port()
    echo = HTTPServer(('127.0.0.1', echo_port), Echo)
    threading.Thread(target=echo.serve_forever, daemon=True).start()

    ports = [free_port() for _ in range(5)]
    tmp = tempfile.mkdtemp(prefix='arremon-trusted-proxy-')
    root = os.path.join(tmp, 'root')
    os.makedirs(root)
    open(os.path.join(root, 'index.html'), 'w').write('ok\n')
    conf = os.path.join(tmp, 'proxy.conf')
    with open(conf, 'w') as f:
        f.write('''workers 1
admin_listen none
server {
    listen 127.0.0.1:%d
    root %s
    trusted_proxies 127.0.0.1/32 10.0.0.0/8
    real_ip_header x-forwarded-for
    proxy /echo 127.0.0.1:%d
}
server {
    listen 127.0.0.1:%d
    root %s
    trusted_proxies 10.0.0.0/8
    proxy /echo 127.0.0.1:%d
}
server {
    listen 127.0.0.1:%d
    root %s
    trusted_proxies 127.0.0.1/32 10.0.0.0/8
    real_ip_header forwarded
    proxy /echo 127.0.0.1:%d
}
server {
    listen 127.0.0.1:%d
    root %s
    trusted_proxies 127.0.0.1/32
    real_ip_header x-real-ip
    proxy /echo 127.0.0.1:%d
}
server {
    listen 127.0.0.1:%d
    root %s
    rate_limit 2 60 ip
    trusted_proxies 127.0.0.1/32
    proxy /echo 127.0.0.1:%d
}
''' % (ports[0], root, echo_port, ports[1], root, echo_port,
       ports[2], root, echo_port, ports[3], root, echo_port,
       ports[4], root, echo_port))
    log = open(os.path.join(tmp, 'server.log'), 'wb')
    proc = subprocess.Popen([ws, conf], stdout=log, stderr=log, start_new_session=True)
    try:
        ready = all(wait_port(p, proc) for p in ports)
        check('trusted-proxy-server-starts', ready,
              open(os.path.join(tmp, 'server.log')).read()[-300:])
        if not ready:
            return 1

        # Trusted peer: right-most untrusted hop wins from X-Forwarded-For.
        st, body = raw_request(ports[0], '/echo', [
            ('X-Forwarded-For', '1.2.3.4, 198.51.100.9'),
            ('X-Real-IP', '9.9.9.9'),
        ])
        h = json.loads(body or b'{}')
        check('xff-rightmost-untrusted', st == 200 and
              h.get('x-forwarded-for') == '198.51.100.9' and
              h.get('x-real-ip') == '198.51.100.9', str(h))

        # Trusted proxy chain: trusted hops to the right are skipped.
        st, body = raw_request(ports[0], '/echo', [
            ('X-Forwarded-For', '203.0.113.7, 10.10.0.5')])
        h = json.loads(body or b'{}')
        check('xff-skips-trusted-hops', st == 200 and
              h.get('x-forwarded-for') == '203.0.113.7' and
              h.get('x-real-ip') == '203.0.113.7', str(h))

        # Malformed header fails closed to the socket peer, stripping spoofed chain.
        st, body = raw_request(ports[0], '/echo', [
            ('X-Forwarded-For', 'not-an-ip, 198.51.100.9')])
        h = json.loads(body or b'{}')
        check('xff-malformed-fails-closed', st == 200 and
              h.get('x-forwarded-for') == '127.0.0.1' and
              h.get('x-real-ip') == '127.0.0.1', str(h))

        # Untrusted direct peer: forged XFF/X-Real-IP/Forwarded are ignored and stripped.
        st, body = raw_request(ports[1], '/echo', [
            ('X-Forwarded-For', '198.51.100.77'),
            ('X-Real-IP', '198.51.100.78'),
            ('Forwarded', 'for=198.51.100.79'),
        ])
        h = json.loads(body or b'{}')
        check('untrusted-peer-spoof-ignored', st == 200 and
              h.get('x-forwarded-for') == '127.0.0.1' and
              h.get('x-real-ip') == '127.0.0.1', str(h))

        # Forwarded header parsing (RFC 7239), last untrusted hop.
        st, body = raw_request(ports[2], '/echo', [
            ('Forwarded', 'for=192.0.2.55;proto=http, for=10.1.2.3;proto=https'),
            ('X-Forwarded-For', '9.9.9.9'),
        ])
        h = json.loads(body or b'{}')
        check('forwarded-header-parse', st == 200 and
              h.get('x-forwarded-for') == '192.0.2.55' and
              h.get('x-real-ip') == '192.0.2.55', str(h))

        # X-Real-IP mode.
        st, body = raw_request(ports[3], '/echo', [
            ('X-Real-IP', '198.51.100.23'), ('X-Forwarded-For', '9.9.9.8')])
        h = json.loads(body or b'{}')
        check('x-real-ip-mode', st == 200 and
              h.get('x-forwarded-for') == '198.51.100.23' and
              h.get('x-real-ip') == '198.51.100.23', str(h))

        # Gateway IP rate limiter uses the real client IP, not the proxy socket.
        statuses = []
        for _ in range(2):
            st, _ = raw_request(ports[4], '/echo', [('X-Forwarded-For', '198.51.100.40')])
            statuses.append(st)
        st, body = raw_request(ports[4], '/echo', [('X-Forwarded-For', '198.51.100.40')])
        statuses.append(st)
        other, _ = raw_request(ports[4], '/echo', [('X-Forwarded-For', '198.51.100.41')])
        check('rate-limit-uses-real-ip', statuses[:2] == [200, 200] and
              statuses[2] == 429 and other == 200,
              'statuses=%s other=%s body=%r' % (statuses, other, body[:80]))
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        echo.shutdown()
    print('trusted proxy probe: %d passed, %d failed' % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == '__main__':
    sys.exit(main())