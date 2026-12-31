#!/usr/bin/env python3
"""End-to-end probes for HTTP Upgrade / WebSocket pass-through on proxy routes.

Starts raw TCP/TLS upstreams that speak the RFC 6455 101 handshake (plain
byte echo after the handshake) and one Arremon instance per scenario:
  * plain proxy pool (round-robin), forwarded headers, 101 + immediate bytes,
    binary echo and normal buffered responses on the same route
  * rejected upgrade (upstream 401) and malformed 101 (missing Upgrade) -> 502
  * HTTPS front-end terminating TLS with an upgrade tunnel
  * https:// upstream TLS with an upgrade tunnel

Usage: python3 test/ws_upgrade_probe.py [path/to/arremon]
Prints "PASS <name>" lines; exits non-zero on failure.
"""
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WS = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, 'arremon')
TMP = tempfile.mkdtemp(prefix='arremon-wsup-')
PASS = 0
FAIL = 0
PROCS = []
SERVERS = []


def check(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('PASS ' + name)
    else:
        FAIL += 1
        print('FAIL %s%s' % (name, (' (' + str(detail)[:300] + ')') if detail else ''))


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def cleanup():
    for p in PROCS:
        try:
            p.terminate()
        except Exception:
            pass
    for p in PROCS:
        try:
            p.wait(timeout=3)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass
    for s in SERVERS:
        try:
            s.close()
        except Exception:
            pass
    shutil.rmtree(TMP, ignore_errors=True)


def recv_until(sock, marker, limit=65536):
    buf = b''
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        if len(buf) > limit:
            break
    return buf


def recv_exact(sock, n, initial=b''):
    buf = initial
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            break
        buf += chunk
    return buf


class UpgradeBackend:
    """Raw TCP/TLS HTTP server that accepts an Upgrade and then echoes bytes."""

    def __init__(self, name, certfile=None, keyfile=None):
        self.name = name
        self.certfile = certfile
        self.keyfile = keyfile
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.ctx = None
        if certfile:
            self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ctx.load_cert_chain(certfile, keyfile)
        self.stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        try:
            if self.ctx:
                c = self.ctx.wrap_socket(c, server_side=True)
            c.settimeout(10)
            data = b''
            while b'\r\n\r\n' not in data:
                chunk = c.recv(4096)
                if not chunk:
                    return
                data += chunk
            head, rest = data.split(b'\r\n\r\n', 1)
            lines = head.decode('latin1').split('\r\n')
            reqline = lines[0]
            path = reqline.split(' ')[1] if len(reqline.split(' ')) > 1 else '/'
            hdrs = {}
            for line in lines[1:]:
                if ':' in line:
                    k, v = line.split(':', 1)
                    hdrs[k.strip().lower()] = v.strip()
            if path.startswith('/reject'):
                body = b'{"error":"login required"}'
                c.sendall(b'HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n'
                          b'Content-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body)
                return
            if path.startswith('/plain'):
                body = ('normal:' + path).encode()
                c.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n'
                          b'Content-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body)
                return
            if not (hdrs.get('upgrade', '').lower() == 'websocket' and
                    'upgrade' in hdrs.get('connection', '').lower()):
                body = b'not an upgrade'
                c.sendall(b'HTTP/1.1 400 Bad Request\r\nContent-Length: '
                          + str(len(body)).encode() + b'\r\n\r\n' + body)
                return
            if path.startswith('/bad'):
                # Deliberately malformed 101: no Upgrade header.
                c.sendall(b'HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n')
                c.close()
                return
            resp = (
                'HTTP/1.1 101 Switching Protocols\r\n'
                'Upgrade: websocket\r\n'
                'Connection: Upgrade\r\n'
                'Sec-WebSocket-Accept: dummy\r\n'
                'X-Backend: %s\r\n'
                'X-Seen-Test: %s\r\n'
                'X-Seen-XFF: %s\r\n\r\n' % (
                    self.name,
                    hdrs.get('x-test', ''),
                    hdrs.get('x-forwarded-for', ''),
                )
            ).encode('latin1')
            # Immediate bytes after the 101 head exercise pending-backend data.
            c.sendall(resp + ('WELCOME:%s' % self.name).encode())
            if rest:
                c.sendall(rest)
            while True:
                chunk = c.recv(65536)
                if not chunk:
                    break
                c.sendall(chunk)
        except Exception:
            pass
        finally:
            try:
                c.close()
            except Exception:
                pass

    def close(self):
        self.stop = True
        try:
            self.sock.close()
        except Exception:
            pass


def start_arremon(conf_text, port, tls=False, cafile=None):
    conf = os.path.join(TMP, 'arremon-%d.conf' % port)
    with open(conf, 'w', encoding='utf-8') as f:
        f.write(conf_text)
    log = open(os.path.join(TMP, 'arremon-%d.log' % port), 'wb')
    p = subprocess.Popen([WS, conf], stdout=log, stderr=subprocess.STDOUT)
    PROCS.append(p)
    end = time.time() + 6
    while time.time() < end:
        if p.poll() is not None:
            raise RuntimeError('arremon exited early, see %s' % conf)
        try:
            s = socket.create_connection(('127.0.0.1', port), 0.2)
            if tls:
                ctx = ssl.create_default_context(cafile=cafile)
                ctx.check_hostname = False
                s = ctx.wrap_socket(s, server_hostname='127.0.0.1')
            s.close()
            return p
        except Exception:
            time.sleep(0.05)
    raise RuntimeError('arremon did not listen on %d' % port)


def ws_connect(port, path='/up/ws', use_tls=False, cafile=None, tls_hostname=None):
    s = socket.create_connection(('127.0.0.1', port), 5)
    if use_tls:
        ctx = ssl.create_default_context(cafile=cafile)
        ctx.check_hostname = False
        s = ctx.wrap_socket(s, server_hostname=tls_hostname or '127.0.0.1')
    s.settimeout(8)
    req = (
        'GET %s HTTP/1.1\r\n'
        'Host: localhost\r\n'
        'Upgrade: websocket\r\n'
        'Connection: Upgrade\r\n'
        'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n'
        'Sec-WebSocket-Version: 13\r\n'
        'X-Test: yes\r\n\r\n' % path
    ).encode('latin1')
    s.sendall(req)
    data = recv_until(s, b'\r\n\r\n')
    if b'\r\n\r\n' not in data:
        raise RuntimeError('no response head: %r' % data[:200])
    head, rest = data.split(b'\r\n\r\n', 1)
    return s, head.decode('latin1'), rest


def verify_tunnel(sock, rest, backend_name, payload_size=65536):
    greeting = ('WELCOME:%s' % backend_name).encode()
    if len(rest) < len(greeting):
        rest += recv_exact(sock, len(greeting) - len(rest))
    if not rest.startswith(greeting):
        raise AssertionError('greeting mismatch: %r' % rest[:64])
    rest = rest[len(greeting):]
    payload = bytes((i % 251 for i in range(payload_size)))
    sock.sendall(payload)
    got = recv_exact(sock, len(payload), rest)
    if got != payload:
        raise AssertionError('echo mismatch (%d vs %d bytes)' % (len(got), len(payload)))
    second = b'\x00second-message\xff'
    sock.sendall(second)
    got2 = recv_exact(sock, len(second))
    if got2 != second:
        raise AssertionError('second echo mismatch: %r' % got2)


def scenario_plain_pool_and_errors():
    b1 = UpgradeBackend('one')
    b2 = UpgradeBackend('two')
    SERVERS.extend([b1.sock, b2.sock])
    port = free_port()
    conf = """
workers 1
admin_listen none
proxy_tls_verify 0
server {
    listen 127.0.0.1:%d
    proxy /up 127.0.0.1:%d
    proxy /up 127.0.0.1:%d
    proxy /reject 127.0.0.1:%d
    proxy /bad 127.0.0.1:%d
    proxy /plain 127.0.0.1:%d
}
""" % (port, b1.port, b2.port, b1.port, b1.port, b1.port)
    start_arremon(conf, port)

    seen = []
    for i in range(4):
        s, head, rest = ws_connect(port, '/up/ws?i=%d' % i)
        try:
            ok = ('HTTP/1.1 101 Switching Protocols' in head and
                  'Upgrade: websocket' in head and
                  'Connection: Upgrade' in head and
                  'Sec-WebSocket-Accept: dummy' in head and
                  'X-Seen-Test: yes' in head and
                  'X-Seen-XFF:' in head)
            backend = None
            for line in head.split('\r\n'):
                if line.lower().startswith('x-backend:'):
                    backend = line.split(':', 1)[1].strip()
            if not ok or backend not in ('one', 'two'):
                raise AssertionError('bad 101 head: %r' % head)
            seen.append(backend)
            verify_tunnel(s, rest, backend)
        finally:
            s.close()
    check('proxy upgrade 101/tunnel/echo/forwarded headers', True)
    check('proxy upgrade pool round-robins across backends',
          sorted(set(seen)) == ['one', 'two'], seen)

    s = socket.create_connection(('127.0.0.1', port), 5)
    s.settimeout(5)
    s.sendall(b'GET /plain/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
    data = b''
    while True:
        c = s.recv(4096)
        if not c:
            break
        data += c
    s.close()
    check('proxy route still serves normal buffered response',
          b'200 OK' in data and b'normal:/plain/status' in data, data[:200])

    s, head, rest = ws_connect(port, '/reject/ws')
    s.close()
    check('upstream non-101 response passed through (401)', '401' in head, head)

    s, head, rest = ws_connect(port, '/bad/ws')
    s.close()
    check('malformed 101 (missing Upgrade) rejected with 502', '502' in head, head)

    b1.close()
    b2.close()


def make_selfsigned(name):
    cert = os.path.join(TMP, name + '.crt')
    key = os.path.join(TMP, name + '.key')
    openssl = '/usr/bin/openssl' if os.access('/usr/bin/openssl', os.X_OK) else 'openssl'
    subprocess.run([
        openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', key, '-out', cert, '-days', '2',
        '-subj', '/CN=localhost',
        '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cert, key


def scenario_tls_front_and_tls_upstream():
    front_cert, front_key = make_selfsigned('front')
    up_cert, up_key = make_selfsigned('upstream')
    b = UpgradeBackend('tls-up', certfile=up_cert, keyfile=up_key)
    b_plain = UpgradeBackend('plain-behind-tls')
    SERVERS.extend([b.sock, b_plain.sock])

    port = free_port()
    conf = """
workers 1
admin_listen none
proxy_tls_verify 0
server {
    tls_listen 127.0.0.1:%d
    tls_cert %s
    tls_key %s
    tls_alpn http/1.1
    proxy /up 127.0.0.1:%d
    proxy /wss https://127.0.0.1:%d
}
""" % (port, front_cert, front_key, b_plain.port, b.port)
    start_arremon(conf, port, tls=True, cafile=front_cert)

    try:
        s, head, rest = ws_connect(port, '/up/ws', use_tls=True, cafile=front_cert)
        try:
            if '101 Switching Protocols' not in head or 'Upgrade: websocket' not in head:
                raise AssertionError(head)
            verify_tunnel(s, rest, 'plain-behind-tls')
        finally:
            s.close()
        check('upgrade tunnel over TLS client connection', True)
    except Exception as e:
        check('upgrade tunnel over TLS client connection', False, e)

    try:
        s, head, rest = ws_connect(port, '/wss/ws', use_tls=True, cafile=front_cert)
        try:
            if '101 Switching Protocols' not in head or 'Upgrade: websocket' not in head:
                raise AssertionError(head)
            verify_tunnel(s, rest, 'tls-up')
        finally:
            s.close()
        check('upgrade tunnel to https:// TLS upstream', True)
    except Exception as e:
        check('upgrade tunnel to https:// TLS upstream', False, e)

    b.close()
    b_plain.close()


def main():
    if not os.path.exists(WS):
        print('missing arremon binary: %s' % WS)
        return 2
    try:
        scenario_plain_pool_and_errors()
        scenario_tls_front_and_tls_upstream()
    finally:
        cleanup()
    print('ws_upgrade_probe: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
