#!/usr/bin/env python3
"""Integration probe for Arremon's hot-pluggable module system.

Usage: python3 test/module_probe.py ./arremon

Covers: loader/ABI/manifest rejection, request/response hooks on HTTP and
TLS reverse-proxy (WAF MITM), config hot reload, auth_basic, OIDC/JWT,
forward-auth extproc, PKCS#11 crypto provider (SoftHSM2), OTel exporter,
Brotli/Zstd codec modules, and ACME HTTP-01 module issuance when Pebble is
available.
"""
import base64
import hashlib
import http.client
import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WS = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, 'arremon')
MOD_DIR = os.path.join(ROOT, 'build', 'modules')
TMP = tempfile.mkdtemp(prefix='arremon-modprobe-')
PASS = FAIL = SKIP = 0
PROCS = []
SERVERS = []
SOCK_SEQ = [0]


def check(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('MOD-PASS ' + name)
    else:
        FAIL += 1
        print('MOD-FAIL %s%s' % (name, (' (' + str(detail)[:240] + ')') if detail else ''))


def skip(name, why):
    global SKIP
    SKIP += 1
    print('MOD-SKIP %s (%s)' % (name, why))


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(('127.0.0.1', port), 0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.03)
    return False


def admin_cmd(sock, line):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(60)
    s.connect(sock)
    s.sendall(line.encode() + b'\n')
    try:
        s.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    out = b''
    while True:
        try:
            b = s.recv(65536)
        except socket.timeout:
            break
        if not b:
            break
        out += b
    s.close()
    return out.decode(errors='replace').strip()


class Server:
    def __init__(self, conf_text, env_extra=None, name='srv', wait=True, expect_fail=False):
        SOCK_SEQ[0] += 1
        self.sock = '/tmp/mf-modprobe-%d-%d.sock' % (os.getpid(), SOCK_SEQ[0])
        self.conf = os.path.join(TMP, '%s-%d.conf' % (name, SOCK_SEQ[0]))
        self.log = os.path.join(TMP, '%s-%d.log' % (name, SOCK_SEQ[0]))
        conf_text = conf_text.replace('@ADMIN@', self.sock)
        with open(self.conf, 'w') as f:
            f.write(conf_text)
        env = dict(os.environ)
        if env_extra:
            env.update(env_extra)
        self.lf = open(self.log, 'w')
        self.p = subprocess.Popen([WS, self.conf], stdout=self.lf, stderr=subprocess.STDOUT, env=env)
        self.port = None
        if wait:
            for _ in range(120):
                if self.p.poll() is not None:
                    break
                if os.path.exists(self.sock) or b'listening' in open(self.log, 'rb').read():
                    break
                time.sleep(0.03)
            if self.p.poll() is not None and not expect_fail:
                pass
        PROCS.append(self)

    def stop(self):
        if self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        self.lf.flush()
        self.lf.close()

    def output(self):
        try:
            self.lf.flush()
            return open(self.log, errors='replace').read()
        except OSError:
            return ''


def start_http_backend(port, handler_fn, tls_cert=None, tls_key=None):
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def _handle(self):
            te = self.headers.get('Transfer-Encoding', '')
            if 'chunked' in te.lower():
                body = b''
                while True:
                    line = self.rfile.readline()
                    if not line:
                        break
                    sz = int(line.split(b';')[0].strip() or b'0', 16)
                    if sz == 0:
                        while True:
                            l = self.rfile.readline()
                            if l in (b'\r\n', b'\n', b''):
                                break
                        break
                    body += self.rfile.read(sz)
                    self.rfile.read(2)
            else:
                n = int(self.headers.get('Content-Length', '0') or '0')
                body = self.rfile.read(n) if n else b''
            status, headers, out = handler_fn(self.command, self.path, dict(self.headers), body)
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            if 'Content-Length' not in headers:
                self.send_header('Content-Length', str(len(out)))
            self.end_headers()
            if self.command != 'HEAD':
                try:
                    self.wfile.write(out)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        def do_GET(self):
            self._handle()

        def do_POST(self):
            self._handle()

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(('127.0.0.1', port), H)
    if tls_cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls_cert, tls_key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    SERVERS.append(srv)
    return srv


def request(port, path='/', method='GET', headers=None, body=None, tls=False, timeout=4):
    headers = headers or {}
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection('127.0.0.1', port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers)
        r = conn.getresponse()
        data = r.read()
        hdrs = {k.lower(): v for k, v in r.getheaders()}
        return r.status, hdrs, data
    finally:
        conn.close()


def raw_http(port, path, method='GET', headers=None, body=None, timeout=5):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse()
        data = r.read()
        return r.status, r.getheaders(), data
    finally:
        conn.close()


def header_values(hdrs, name):
    return [v for k, v in hdrs if k.lower() == name.lower()]


def cookie_pairs(set_cookies):
    out = []
    for sc in set_cookies:
        first = sc.split(';', 1)[0]
        if '=' in first:
            k, v = first.split('=', 1)
            out.append((k.strip(), v.strip(), sc))
    return out


def echo_handler(method, path, headers, body):
    if 'secret' in path:
        return 200, {'Content-Type': 'text/plain'}, b'contains secret-token here'
    if 'plain' in path:
        return 200, {'Content-Type': 'text/plain'}, b'hello world from backend'
    if method == 'POST':
        return 200, {'Content-Type': 'text/plain'}, b'echo:' + body
    out = ('user=%s;email=%s;injected=%s;user2=%s' % (
        headers.get('X-Auth-User', '-'), headers.get('X-Auth-Email', '-'),
        headers.get('X-Mod-Injected', headers.get('X-Waf-Injected', '-')),
        headers.get('X-User', '-'))).encode()
    return 200, {'Content-Type': 'text/plain'}, out


class ProtoMock:
    """SCGI / uWSGI / AJP mock upstream server for module tests."""

    AJP_METHODS = {1: 'OPTIONS', 2: 'GET', 3: 'HEAD', 4: 'POST', 5: 'PUT',
                   6: 'DELETE', 7: 'TRACE'}
    AJP_REQ_CODES = {
        0xA001: 'accept', 0xA002: 'accept-charset', 0xA003: 'accept-encoding',
        0xA004: 'accept-language', 0xA005: 'authorization',
        0xA006: 'connection', 0xA007: 'content-type',
        0xA008: 'content-length', 0xA009: 'cookie', 0xA00A: 'cookie2',
        0xA00B: 'host', 0xA00C: 'pragma', 0xA00D: 'referer',
        0xA00E: 'user-agent',
    }

    def __init__(self, mode):
        self.mode = mode
        self.records = []
        self.errors = []
        self.stop_flag = False
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_flag:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except Exception:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _read_exact(self, f, n):
        data = b''
        while len(data) < n:
            chunk = f.read(n - len(data))
            if not chunk:
                raise EOFError('short read')
            data += chunk
        return data

    @staticmethod
    def _ajp_str(data, pos):
        ln = int.from_bytes(data[pos:pos + 2], 'big')
        pos += 2
        if ln == 0xFFFF:
            return '', pos
        val = data[pos:pos + ln]
        if pos + ln + 1 > len(data):
            raise ValueError('ajp string out of bounds')
        return val.decode('utf-8', 'replace'), pos + ln + 1

    @staticmethod
    def _ajp_enc_str(data):
        return len(data).to_bytes(2, 'big') + data + b'\x00'

    def _handle(self, conn):
        conn.settimeout(3.0)
        f = conn.makefile('rb')
        try:
            if self.mode == 'scgi':
                self._handle_scgi(conn, f)
            elif self.mode == 'uwsgi':
                self._handle_uwsgi(conn, f)
            else:
                self._handle_ajp(conn, f)
        except Exception as e:
            self.errors.append(repr(e))
        finally:
            try:
                f.close()
            except Exception:
                pass
            try:
                conn.close()
            except Exception:
                pass

    def _handle_scgi(self, conn, f):
        digits = b''
        while True:
            c = f.read(1)
            if not c:
                raise EOFError('scgi eof')
            if c == b':':
                break
            if not c.isdigit() or len(digits) > 10:
                raise ValueError('bad netstring length')
            digits += c
        ln = int(digits)
        block = self._read_exact(f, ln)
        if self._read_exact(f, 1) != b',':
            raise ValueError('missing netstring comma')
        parts = block.split(b'\x00')[:-1]
        env = {}
        for i in range(0, len(parts), 2):
            env[parts[i].decode()] = parts[i + 1].decode('utf-8', 'replace')
        cl = int(env.get('CONTENT_LENGTH', '0'))
        body = self._read_exact(f, cl) if cl else b''
        self.records.append({'env': env, 'body': body})
        rbody = ('scgi:%s:%s:%s:x=%s:body=%s' % (
            env.get('REQUEST_METHOD'), env.get('PATH_INFO'),
            env.get('QUERY_STRING'), env.get('HTTP_X_TEST'),
            body.decode())).encode()
        conn.sendall(b'Status: 200 OK\r\nContent-Type: text/plain\r\n'
                     b'X-Upstream: scgi\r\n\r\n' + rbody)

    def _handle_uwsgi(self, conn, f):
        hdr = self._read_exact(f, 4)
        if hdr[0] != 0 or hdr[3] != 0:
            raise ValueError('bad uwsgi packet header')
        plen = (hdr[1] << 8) | hdr[2]
        data = self._read_exact(f, plen)
        env = {}
        pos = 0
        while pos + 2 <= plen:
            kl = data[pos] | (data[pos + 1] << 8)
            pos += 2
            k = data[pos:pos + kl].decode()
            pos += kl
            vl = data[pos] | (data[pos + 1] << 8)
            pos += 2
            v = data[pos:pos + vl].decode('utf-8', 'replace')
            pos += vl
            env[k] = v
        cl = int(env.get('CONTENT_LENGTH', '0'))
        body = self._read_exact(f, cl) if cl else b''
        self.records.append({'env': env, 'body': body})
        rbody = ('uwsgi:%s:%s:%s:x=%s:body=%s' % (
            env.get('REQUEST_METHOD'), env.get('PATH_INFO'),
            env.get('QUERY_STRING'), env.get('HTTP_X_TEST'),
            body.decode())).encode()
        conn.sendall(b'Status: 201 Created\r\nContent-Type: text/plain\r\n'
                     b'X-Upstream: uwsgi\r\n\r\n' + rbody)

    def _read_ajp_frame(self, f):
        hdr = self._read_exact(f, 4)
        if hdr[0:2] != b'\x12\x34':
            raise ValueError('bad ajp magic')
        plen = int.from_bytes(hdr[2:4], 'big')
        return self._read_exact(f, plen)

    def _handle_ajp(self, conn, f):
        payload = self._read_ajp_frame(f)
        if not payload or payload[0] != 2:
            raise ValueError('not ajp forward request')
        method_code = payload[1]
        pos = 2
        protocol, pos = self._ajp_str(payload, pos)
        req_uri, pos = self._ajp_str(payload, pos)
        remote_addr, pos = self._ajp_str(payload, pos)
        remote_host, pos = self._ajp_str(payload, pos)
        server_name, pos = self._ajp_str(payload, pos)
        server_port = int.from_bytes(payload[pos:pos + 2], 'big')
        pos += 2
        is_ssl = payload[pos]
        pos += 1
        nh = int.from_bytes(payload[pos:pos + 2], 'big')
        pos += 2
        headers = {}
        for _ in range(nh):
            code = int.from_bytes(payload[pos:pos + 2], 'big')
            pos += 2
            if code & 0xFF00 == 0xA000:
                name = self.AJP_REQ_CODES.get(code, 'code%04x' % code)
            else:
                name = payload[pos:pos + code].decode('utf-8', 'replace')
                pos += code + 1
            val, pos = self._ajp_str(payload, pos)
            headers[name.lower()] = val
        attrs = {}
        while pos < len(payload):
            code = payload[pos]
            pos += 1
            if code == 0xFF:
                break
            if code in (0x05, 0x03, 0x04):
                val, pos = self._ajp_str(payload, pos)
                attrs[code] = val
            elif code == 0x0A:
                k, pos = self._ajp_str(payload, pos)
                v, pos = self._ajp_str(payload, pos)
                attrs[k] = v
            else:
                break
        cl = int(headers.get('content-length', '0'))
        body = b''
        while len(body) < cl:
            frame = self._read_ajp_frame(f)
            body += frame
        body = body[:cl]
        rec = {'method': self.AJP_METHODS.get(method_code, str(method_code)),
               'protocol': protocol, 'uri': req_uri,
               'remote_addr': remote_addr, 'remote_host': remote_host,
               'server_name': server_name, 'server_port': server_port,
               'ssl': is_ssl, 'headers': headers, 'attrs': attrs,
               'body': body}
        self.records.append(rec)
        rbody = ('ajp:%s:%s:query=%s:x=%s:body=%s' % (
            rec['method'], req_uri, attrs.get(0x05, headers.get('x-test', '')),
            headers.get('x-test'), body.decode())).encode()
        send_headers = (b'\x04' + (201).to_bytes(2, 'big') +
                        self._ajp_enc_str(b'Created') +
                        (2).to_bytes(2, 'big') +
                        (0xA001).to_bytes(2, 'big') +
                        self._ajp_enc_str(b'text/plain') +
                        len(b'X-Upstream').to_bytes(2, 'big') +
                        b'X-Upstream\x00' +
                        self._ajp_enc_str(b'ajp'))
        body_chunk = b'\x03' + len(rbody).to_bytes(2, 'big') + rbody
        end_resp = b'\x05\x00'
        def frame(p):
            return b'AB' + len(p).to_bytes(2, 'big') + p
        conn.sendall(frame(send_headers))
        time.sleep(0.01)
        conn.sendall(frame(body_chunk) + frame(end_resp))

    def stop(self):
        self.stop_flag = True
        try:
            self.sock.close()
        except Exception:
            pass
        try:
            self.thread.join(timeout=1)
        except Exception:
            pass


class MockIdP:
    """Minimal OIDC Provider mock (authorize, token, JWKS)."""

    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.pem = self.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())
        pub = self.key.public_key().public_numbers()

        def b64u(i):
            n = (i.bit_length() + 7) // 8
            return base64.urlsafe_b64encode(i.to_bytes(n, 'big')).decode().rstrip('=')

        self.jwks = {'keys': [{'kty': 'RSA', 'kid': 'k1', 'use': 'sig',
                               'alg': 'RS256', 'n': b64u(pub.n),
                               'e': b64u(pub.e)}]}
        self.codes = {}
        self.authorize_requests = []
        self.token_requests = []
        self.pkce_ok = True
        self.bad_nonce = False
        self.issuer = ''
        self.client_id = 'arremon-web'
        self.redirect_uri = ''
        self.client_secret = 's3cret-client'
        self.lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *args):
                pass

            def _json(self, code, obj):
                b = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(b)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                u = urllib.parse.urlsplit(self.path)
                q = urllib.parse.parse_qs(u.query)
                if u.path == '/jwks':
                    self._json(200, outer.jwks)
                    return
                if u.path == '/authorize':
                    rec = {k: (v[0] if v else '') for k, v in q.items()}
                    with outer.lock:
                        outer.authorize_requests.append(rec)
                    if rec.get('response_type') != 'code' or \
                            rec.get('client_id') != outer.client_id or \
                            rec.get('redirect_uri') != outer.redirect_uri or \
                            rec.get('code_challenge_method') != 'S256' or \
                            not rec.get('code_challenge') or \
                            not rec.get('state') or not rec.get('nonce'):
                        self._json(400, {'error': 'invalid_request'})
                        return
                    code = 'code-' + base64.urlsafe_b64encode(
                        os.urandom(12)).decode().rstrip('=')
                    with outer.lock:
                        outer.codes[code] = dict(rec)
                    loc = outer.redirect_uri + '?' + urllib.parse.urlencode({
                        'code': code, 'state': rec['state']})
                    self.send_response(302)
                    self.send_header('Location', loc)
                    self.send_header('Content-Length', '0')
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    return
                self._json(404, {'error': 'not_found'})

            def do_POST(self):
                u = urllib.parse.urlsplit(self.path)
                if u.path != '/token':
                    self._json(404, {'error': 'not_found'})
                    return
                try:
                    ln = int(self.headers.get('Content-Length', '0'))
                except ValueError:
                    ln = 0
                raw = self.rfile.read(ln).decode()
                form = urllib.parse.parse_qs(raw, keep_blank_values=True)
                f = {k: (v[0] if v else '') for k, v in form.items()}
                with outer.lock:
                    outer.token_requests.append(f)
                if f.get('grant_type') != 'authorization_code' or \
                        f.get('client_id') != outer.client_id or \
                        f.get('client_secret') != outer.client_secret:
                    self._json(400, {'error': 'invalid_client'})
                    return
                with outer.lock:
                    rec = outer.codes.pop(f.get('code', ''), None)
                if not rec or rec.get('redirect_uri') != f.get('redirect_uri'):
                    self._json(400, {'error': 'invalid_grant'})
                    return
                verifier = f.get('code_verifier', '')
                chal = base64.urlsafe_b64encode(
                    hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
                if not verifier or chal != rec.get('code_challenge'):
                    outer.pkce_ok = False
                    self._json(400, {'error': 'invalid_grant_pkce'})
                    return
                import jwt
                now = int(time.time())
                claims = {
                    'iss': outer.issuer, 'aud': outer.client_id,
                    'sub': 'alice', 'email': 'alice@example.test',
                    'name': 'Alice Example', 'role': 'admin',
                    'iat': now, 'exp': now + 600,
                    'nonce': 'wrong-nonce' if outer.bad_nonce else rec['nonce'],
                }
                tok = jwt.encode(claims, outer.pem, algorithm='RS256',
                                 headers={'kid': 'k1'})
                self._json(200, {'access_token': 'access-token',
                                 'token_type': 'Bearer', 'expires_in': 600,
                                 'id_token': tok})

        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.port = self.httpd.server_address[1]
        self.issuer = 'http://127.0.0.1:%d' % self.port
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()

    def stop(self):
        try:
            self.httpd.shutdown()
            self.httpd.server_close()
        except Exception:
            pass
        try:
            self.thread.join(timeout=1)
        except Exception:
            pass


class VaultMock:
    """Minimal Vault KV HTTP mock for secret_vault tests."""

    def __init__(self, token='tok-123'):
        self.token = token
        self.requests = []
        self.lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *args):
                pass

            def _json(self, code, obj):
                b = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(b)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                tok = self.headers.get('X-Vault-Token', '')
                with outer.lock:
                    outer.requests.append((self.path, tok))
                if tok != outer.token:
                    self._json(403, {'errors': ['permission denied']})
                    return
                if self.path == '/v1/secret/data/app/db':
                    self._json(200, {'data': {'data': {
                        'password': 'vault-secret-42',
                        'user': 'dbuser'}}})
                    return
                if self.path == '/v1/secret/data/old':
                    self._json(200, {'data': {'api_key': 'v1-key'}})
                    return
                self._json(404, {'errors': ['not found']})

        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()

    def stop(self):
        try:
            self.httpd.shutdown()
            self.httpd.server_close()
        except Exception:
            pass
        try:
            self.thread.join(timeout=1)
        except Exception:
            pass


class RespStore:
    """Minimal RESP/Redis mock for session_redis module tests."""

    def __init__(self, ssl_ctx=None, password=None, slow_key_delay=0.0):
        self.data = {}
        self.lock = threading.Lock()
        self.commands = []
        self.password = password
        self.slow_key_delay = slow_key_delay
        self.stop_flag = False
        raw = socket.socket()
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw.bind(('127.0.0.1', 0))
        raw.listen(32)
        self.port = raw.getsockname()[1]
        if ssl_ctx is not None:
            self.sock = ssl_ctx.wrap_socket(raw, server_side=True)
        else:
            self.sock = raw
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        self.sock.settimeout(0.2)
        while not self.stop_flag:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except Exception:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        conn.settimeout(2.0)
        f = conn.makefile('rb')
        authed = self.password is None
        try:
            while not self.stop_flag:
                line = f.readline()
                if not line:
                    break
                if not line.startswith(b'*'):
                    break
                try:
                    n = int(line[1:].strip())
                except ValueError:
                    break
                args = []
                ok = True
                for _ in range(n):
                    ll = f.readline()
                    if not ll.startswith(b'$'):
                        ok = False
                        break
                    try:
                        ln = int(ll[1:].strip())
                    except ValueError:
                        ok = False
                        break
                    val = f.read(ln)
                    f.read(2)
                    if len(val) != ln:
                        ok = False
                        break
                    args.append(val)
                if not ok or not args:
                    break
                with self.lock:
                    self.commands.append(args)
                op = args[0].upper()
                if op == b'AUTH':
                    given = args[-1]
                    if (self.password is None or
                            given == self.password):
                        authed = True
                        conn.sendall(b'+OK\r\n')
                    else:
                        conn.sendall(b'-ERR invalid password\r\n')
                    continue
                if not authed:
                    conn.sendall(b'-NOAUTH Authentication required\r\n')
                    continue
                slow = (b'slow' in args[1] if len(args) > 1 else False)
                if slow and self.slow_key_delay:
                    time.sleep(self.slow_key_delay)
                conn.sendall(self._cmd(args))
        except Exception:
            pass
        try:
            f.close()
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass

    def _cmd(self, args):
        now = time.time()
        op = args[0].upper()
        with self.lock:
            for k in list(self.data):
                if self.data[k][1] and self.data[k][1] <= now:
                    del self.data[k]
            if op == b'PING':
                return b'+PONG\r\n'
            if op == b'SET' and len(args) >= 3:
                ttl = 0
                i = 3
                while i + 1 < len(args):
                    if args[i].upper() in (b'EX', b'PX'):
                        try:
                            ttl = int(args[i + 1])
                        except ValueError:
                            ttl = 0
                        if args[i].upper() == b'PX':
                            ttl = ttl / 1000.0
                        break
                    i += 1
                self.data[args[1]] = (args[2], now + ttl if ttl else 0)
                return b'+OK\r\n'
            if op == b'GET' and len(args) >= 2:
                item = self.data.get(args[1])
                if not item:
                    return b'$-1\r\n'
                val = item[0]
                return b'$' + str(len(val)).encode() + b'\r\n' + val + b'\r\n'
            if op == b'DEL' and len(args) >= 2:
                n = 1 if self.data.pop(args[1], None) else 0
                return b':' + str(n).encode() + b'\r\n'
        return b'-ERR unsupported\r\n'

    def stop(self):
        self.stop_flag = True
        try:
            self.sock.close()
        except Exception:
            pass
        try:
            self.thread.join(timeout=1)
        except Exception:
            pass


def base_conf(extra_global='', server_extra='', port=None, tls=False, tls_cert='', tls_key=''):
    p = port or free_port()
    listen = ('tls_listen 127.0.0.1:%d' % p) if tls else ('listen 127.0.0.1:%d' % p)
    tls_lines = ''
    if tls:
        tls_lines = '    tls_cert %s\n    tls_key %s\n    server_name localhost\n' % (tls_cert, tls_key)
    return p, '''workers 1
admin_listen @ADMIN@
module_dir %s
%s
server {
    %s
%s    root %s/static
%s
}
''' % (MOD_DIR, extra_global, listen, tls_lines, ROOT, server_extra)


def make_self_signed():
    d = os.path.join(TMP, 'tls')
    os.makedirs(d, exist_ok=True)
    cert = os.path.join(d, 'cert.pem')
    key = os.path.join(d, 'key.pem')
    ossl = '/usr/bin/openssl' if os.path.exists('/usr/bin/openssl') else shutil.which('openssl')
    subprocess.run([ossl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', key, '-out', cert, '-days', '2', '-subj', '/CN=localhost',
                    '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'],
                   check=True, capture_output=True)
    return cert, key


def test_headers_and_reload():
    bp = free_port()
    start_http_backend(bp, echo_handler)
    mod = '''module test_headers {
    request_header X-Mod-Injected yes
    response_header X-Mod-Resp active
    replace world arremon
    deny_path /denied
    upstream_deny_path /api/upstream-denied
}
'''
    conf_extra = '    proxy /api 127.0.0.1:%d\n' % bp
    p, conf = base_conf(extra_global=mod, server_extra=conf_extra)
    srv = Server(conf, name='headers')
    if not wait_port(p):
        check('headers: server started', False, srv.output()[-300:])
        return
    st, h, b = request(p, '/api/plain')
    check('headers: module proxy header/body response',
          st == 200 and h.get('x-mod-resp') == 'active' and b == b'hello arremon from backend',
          (st, h, b))
    st, h, b = request(p, '/api/echo')
    check('headers: request header injected upstream', st == 200 and b'injected=yes' in b, (st, b))
    st, h, b = request(p, '/denied')
    check('headers: deny_path blocks request', st == 403 and b == b'module denied\n', (st, b))
    st, h, b = request(p, '/api/upstream-denied')
    check('headers: upstream phase hook denies proxy route',
          st == 403 and b == b'upstream denied\n', (st, b))
    # hot reload: change config to a different response header and deny path
    mod2 = mod.replace('X-Mod-Resp active', 'X-Mod-Resp reloaded').replace('deny_path /denied', 'deny_path /blocked2')
    p2, conf2 = base_conf(extra_global=mod2, server_extra=conf_extra, port=p)
    with open(srv.conf, 'w') as f:
        f.write(conf2.replace('@ADMIN@', srv.sock))
    r = admin_cmd(srv.sock, 'reload ' + srv.conf)
    time.sleep(0.4)
    st, h, b = request(p, '/api/plain')
    check('headers: hot reload applied new module config',
          st == 200 and h.get('x-mod-resp') == 'reloaded' and b == b'hello arremon from backend',
          (r, st, h, b))
    st, h, b = request(p, '/denied')
    check('headers: hot reload removed old deny rule', st != 403, (st, b))
    # module list admin command
    lst = admin_cmd(srv.sock, 'module list')
    check('headers: admin module list shows module', 'test_headers' in lst and 'filter headers' in lst, lst)
    srv.stop()


def test_geoip_module():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_geoip.so')):
        skip('geoip module', 'libarremon_mod_geoip.so not built')
        return
    bp = free_port()

    def echo_json(method, path, headers, body):
        hdrs = {k.lower(): v for k, v in headers.items()}
        out = json.dumps({'headers': hdrs}).encode()
        return 200, {'Content-Type': 'application/json',
                     'Content-Length': str(len(out))}, out

    start_http_backend(bp, echo_json)
    d = os.path.join(TMP, 'geoip')
    os.makedirs(d, exist_ok=True)
    gf = os.path.join(d, 'geo.txt')
    with open(gf, 'w') as f:
        f.write('# test geo policy\n127.0.0.0/8 LOOPBACK\n127.0.0.1/32 EXACT\n::1/128 V6\n')
    mod = ('module geoip {\n'
           '    geo_file %s\n'
           '    deny_label BLOCKED\n'
           '    header_name X-Geo-Label\n'
           '}\n' % gf)
    p, conf = base_conf(extra_global=mod,
                        server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srv = Server(conf, name='geoipok')
    if wait_port(p):
        st, h, b = request(p, '/api/echo')
        try:
            hdrs = json.loads(b.decode()).get('headers', {})
        except Exception:
            hdrs = {}
        check('geoip: longest-prefix CIDR match sets request label header',
              st == 200 and hdrs.get('x-geo-label') == 'EXACT', (st, hdrs, b[:120]))
        with open(gf, 'w') as f:
            f.write('127.0.0.0/8 LOOPBACK\n127.0.0.1/32 UPDATED\n')
        r = admin_cmd(srv.sock, 'reload ' + srv.conf)
        time.sleep(0.25)
        st, h, b = request(p, '/api/echo')
        try:
            hdrs = json.loads(b.decode()).get('headers', {})
        except Exception:
            hdrs = {}
        check('geoip: hot reload picks up edited CIDR policy file',
              r.startswith('OK') and st == 200 and hdrs.get('x-geo-label') == 'UPDATED',
              (r, st, hdrs))
    else:
        check('geoip: server started', False, srv.output()[-300:])
    srv.stop()
    mod_deny = ('module geoip {\n'
                '    cidr 127.0.0.0/8 BLOCKED\n'
                '    deny_label BLOCKED\n'
                '}\n')
    pd, confd = base_conf(extra_global=mod_deny,
                          server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srvd = Server(confd, name='geoipdeny')
    if wait_port(pd):
        st, h, b = request(pd, '/api/echo')
        check('geoip: deny_label returns 403 geo denied',
              st == 403 and b == b'geo denied\n', (st, b))
    else:
        check('geoip: deny server started', False, srvd.output()[-300:])
    srvd.stop()
    mod_def = ('module geoip {\n'
               '    cidr 10.0.0.0/8 INTERNAL\n'
               '    default_label EXTERNAL\n'
               '    deny_default 1\n'
               '}\n')
    pe, confe = base_conf(extra_global=mod_def,
                          server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srve = Server(confe, name='geoipdefault')
    if wait_port(pe):
        st, h, b = request(pe, '/api/echo')
        check('geoip: deny_default rejects unmatched clients',
              st == 403 and b == b'geo denied\n', (st, b))
    else:
        check('geoip: default deny server started', False, srve.output()[-300:])
    srve.stop()
    bad = 'module geoip {\n    cidr 127.0.0.0/33 BAD\n}\n'
    pb, confb = base_conf(extra_global=bad)
    srvb = Server(confb, name='geoipbad', wait=True, expect_fail=True)
    for _ in range(100):
        if srvb.p.poll() is not None:
            break
        time.sleep(0.03)
    if srvb.p.poll() is None:
        srvb.stop()
    out = srvb.output()
    check('geoip: invalid CIDR rejected at config compile',
          srvb.p.returncode not in (None, 0) and 'geoip' in out,
          (srvb.p.returncode, out[-250:]))


def test_lb_policy_module():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_lb_policy.so')):
        skip('lb_policy module', 'libarremon_mod_lb_policy.so not built')
        return
    bp0, bp1 = free_port(), free_port()

    def backend(name):
        def handler(method, path, headers, body):
            if 'slow' in path:
                time.sleep(0.25)
            return 200, {'Content-Type': 'text/plain'}, name
        return handler

    start_http_backend(bp0, backend(b'b0'))
    start_http_backend(bp1, backend(b'b1'))
    proxy_lines = ('    proxy /api 127.0.0.1:%d\n'
                   '    proxy /api 127.0.0.1:%d\n' % (bp0, bp1))
    mod = 'module lb_policy {\n}\n'
    p, conf = base_conf(extra_global=mod + 'lb_policy least_conn\n',
                        server_extra=proxy_lines)
    srv = Server(conf, name='lbleast')
    if not wait_port(p):
        check('lb_policy: least_conn server started', False, srv.output()[-300:])
        return
    seq = [request(p, '/api/x')[2] for _ in range(3)]
    check('lb_policy: least_conn selects the idle candidate deterministically',
          seq == [b'b0', b'b0', b'b0'], seq)
    conc = []
    ths = [threading.Thread(target=lambda: conc.append(
        request(p, '/api/slow')[2])) for _ in range(2)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    check('lb_policy: least_conn distributes concurrent requests by active count',
          sorted(conc) == [b'b0', b'b1'], conc)
    lj = admin_cmd(srv.sock, 'module list --json')
    try:
        lm = {m.get('name'): m for m in json.loads(lj)}
    except Exception:
        lm = {}
    check('lb_policy: module list exposes registered policies',
          'least_conn' in lm.get('lb_policy', {}).get('lb_policies', []) and
          'hash' in lm.get('lb_policy', {}).get('lb_policies', []),
          lj[:400])
    srv.stop()
    p2, conf2 = base_conf(extra_global=mod + 'lb_policy hash\n',
                          server_extra=proxy_lines)
    srv2 = Server(conf2, name='lbhash')
    if wait_port(p2):
        vals = [request(p2, '/api/same')[2] for _ in range(5)]
        check('lb_policy: hash policy keeps a client/path sticky',
              len(vals) == 5 and len(set(vals)) == 1 and vals[0] in (b'b0', b'b1'),
              vals)
    else:
        check('lb_policy: hash server started', False, srv2.output()[-300:])
    srv2.stop()
    p3, conf3 = base_conf(extra_global=mod + 'lb_policy no_such_policy\n',
                          server_extra=proxy_lines)
    srv3 = Server(conf3, name='lbbad', wait=True, expect_fail=True)
    for _ in range(100):
        if srv3.p.poll() is not None:
            break
        time.sleep(0.03)
    if srv3.p.poll() is None:
        srv3.stop()
    out = srv3.output()
    check('lb_policy: unknown policy rejected at config compile',
          srv3.p.returncode not in (None, 0) and
          'unknown load-balancing policy' in out,
          (srv3.p.returncode, out[-250:]))

def test_cache_store_module():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_cache_disk.so')):
        skip('cache_disk module', 'libarremon_mod_cache_disk.so not built')
        return
    cache_dir = os.path.join(TMP, 'cache-disk-store')
    bp = free_port()
    hits = {'n': 0}

    def handler(method, path, headers, body):
        hits['n'] += 1
        return 200, {'Content-Type': 'text/plain'}, ('hit%d' % hits['n']).encode()

    start_http_backend(bp, handler)
    mod = ('module cache_disk {\n'
           '    dir %s\n'
           '    max_bytes 256K\n'
           '    max_entry 64K\n'
           '}\n'
           'cache_store disk\n' % cache_dir)

    def mkconf(port):
        return base_conf(extra_global=mod,
                         server_extra=('    proxy_cache 30\n'
                                       '    proxy_cache_max 32768\n'
                                       '    proxy /api 127.0.0.1:%d\n' % bp),
                         port=port)

    p, conf = mkconf(free_port())
    srv = Server(conf, name='cachestore')
    if not wait_port(p):
        check('cache_store: disk server started', False, srv.output()[-300:])
        return
    r1 = request(p, '/api/item')[2]
    r2 = request(p, '/api/item')[2]
    check('cache_store: disk store serves repeated GET from cache',
          r1 == b'hit1' and r2 == b'hit1', (r1, r2))
    files = []
    for _ in range(100):
        files = [f for f in os.listdir(cache_dir) if f.endswith('.mfc')]
        if files:
            break
        time.sleep(0.02)
    check('cache_store: disk store persists entries asynchronously',
          len(files) >= 1, files)
    lj = admin_cmd(srv.sock, 'module list --json')
    try:
        lm = {m.get('name'): m for m in json.loads(lj)}
    except Exception:
        lm = {}
    check('cache_store: module list exposes registered cache stores',
          'disk' in lm.get('cache_disk', {}).get('cache_stores', []),
          lj[:400])
    srv.stop()

    p2, conf2 = mkconf(free_port())
    srv2 = Server(conf2, name='cachestore2')
    if wait_port(p2):
        r3 = request(p2, '/api/item')[2]
        check('cache_store: persisted disk entry reloads across restart',
              r3 == b'hit1' and hits['n'] == 1, (r3, hits['n']))
        fl = admin_cmd(srv2.sock, 'cache flush')
        r4 = request(p2, '/api/item')[2]
        check('cache_store: admin cache flush purges disk store',
              'OK' in fl and r4 == b'hit2' and hits['n'] == 2,
              (fl, r4, hits['n']))
    else:
        check('cache_store: restarted disk server started', False,
              srv2.output()[-300:])
    srv2.stop()

    p3, conf3 = base_conf(extra_global='cache_store nope\n',
                          server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srv3 = Server(conf3, name='cachebad', wait=True, expect_fail=True)
    for _ in range(100):
        if srv3.p.poll() is not None:
            break
        time.sleep(0.03)
    out = srv3.output()
    if srv3.p.poll() is None:
        srv3.stop()
    check('cache_store: unknown store rejected at config compile',
          srv3.p.returncode not in (None, 0) and 'unknown cache store' in out,
          (srv3.p.returncode, out[-250:]))


def test_cache_policy_module():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_cache_policy.so')):
        skip('cache_policy module', 'libarremon_mod_cache_policy.so not built')
        return
    bp = free_port()
    counter = {'n': 0}

    def handler(method, path, headers, body):
        counter['n'] += 1
        hdrs = {'Content-Type': 'text/plain'}
        if '/nocache' in path:
            hdrs['Cache-Control'] = 'no-store'
        elif '/private' in path:
            hdrs['Cache-Control'] = 'private, max-age=60'
        elif '/cookie' in path:
            hdrs['Set-Cookie'] = 'sid=1; Path=/'
        elif '/vary' in path:
            hdrs['Vary'] = '*'
        elif '/short' in path:
            hdrs['Cache-Control'] = 'max-age=1'
        return 200, hdrs, ('%s-%d' % (path.rsplit('/', 1)[-1],
                                      counter['n'])).encode()

    start_http_backend(bp, handler)
    mod = 'module cache_policy {\n}\ncache_policy respect_headers\n'
    p, conf = base_conf(extra_global=mod,
                        server_extra=('    proxy_cache 30\n'
                                      '    proxy_cache_max 32768\n'
                                      '    proxy /api 127.0.0.1:%d\n' % bp))
    srv = Server(conf, name='cachepol')
    if not wait_port(p):
        check('cache_policy: server started', False, srv.output()[-300:])
        return

    def twice(path):
        a = request(p, path)[2]
        b = request(p, path)[2]
        return a, b

    a, b = twice('/api/ok')
    check('cache_policy: respect_headers caches ordinary 200 response',
          a == b, (a, b))
    a, b = twice('/api/nocache')
    check('cache_policy: respect_headers honors Cache-Control no-store',
          a != b, (a, b))
    a, b = twice('/api/private')
    check('cache_policy: respect_headers honors Cache-Control private',
          a != b, (a, b))
    a, b = twice('/api/cookie')
    check('cache_policy: respect_headers refuses Set-Cookie responses',
          a != b, (a, b))
    a, b = twice('/api/vary')
    check('cache_policy: respect_headers refuses Vary: *',
          a != b, (a, b))
    a, b = twice('/api/short')
    time.sleep(1.15)
    c = request(p, '/api/short')[2]
    check('cache_policy: respect_headers caps TTL with max-age and expires',
          a == b and c != b, (a, b, c))
    lj = admin_cmd(srv.sock, 'module list --json')
    try:
        lm = {m.get('name'): m for m in json.loads(lj)}
    except Exception:
        lm = {}
    check('cache_policy: module list exposes registered policies',
          'respect_headers' in lm.get('cache_policy', {}).get('cache_policies', [])
          and 'no_set_cookie' in lm.get('cache_policy', {}).get('cache_policies', []),
          lj[:400])
    srv.stop()

    mod2 = 'module cache_policy {\n}\ncache_policy no_set_cookie\n'
    p2, conf2 = base_conf(extra_global=mod2,
                          server_extra=('    proxy_cache 30\n'
                                        '    proxy_cache_max 32768\n'
                                        '    proxy /api 127.0.0.1:%d\n' % bp))
    srv2 = Server(conf2, name='cachepol2')
    if wait_port(p2):
        a = request(p2, '/api/nocache')[2]
        b = request(p2, '/api/nocache')[2]
        check('cache_policy: no_set_cookie ignores Cache-Control no-store',
              a == b, (a, b))
        c = request(p2, '/api/cookie')[2]
        d = request(p2, '/api/cookie')[2]
        check('cache_policy: no_set_cookie refuses Set-Cookie responses',
              c != d, (c, d))
    else:
        check('cache_policy: no_set_cookie server started', False,
              srv2.output()[-300:])
    srv2.stop()

    p3, conf3 = base_conf(extra_global='cache_policy nope\n',
                          server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srv3 = Server(conf3, name='cachepolbad', wait=True, expect_fail=True)
    for _ in range(100):
        if srv3.p.poll() is not None:
            break
        time.sleep(0.03)
    out = srv3.output()
    if srv3.p.poll() is None:
        srv3.stop()
    check('cache_policy: unknown policy rejected at config compile',
          srv3.p.returncode not in (None, 0) and 'unknown cache policy' in out,
          (srv3.p.returncode, out[-250:]))


def test_log_http_module():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_log_http.so')):
        skip('log_http module', 'libarremon_mod_log_http.so not built')
        return
    bp = free_port()
    start_http_backend(bp, echo_handler)
    events = []

    class Hook(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_POST(self):
            n = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(n)
            events.append(({k.lower(): v for k, v in self.headers.items()}, body))
            self.send_response(204)
            self.send_header('Content-Length', '0')
            self.end_headers()

        def log_message(self, *args):
            pass

    hp = free_port()
    hs = http.server.ThreadingHTTPServer(('127.0.0.1', hp), Hook)
    threading.Thread(target=hs.serve_forever, daemon=True).start()
    SERVERS.append(hs)
    mod = ('module log_http {\n'
           '    endpoint http://127.0.0.1:%d/hook\n'
           '    timeout_ms 1000\n'
           '    queue_size 64\n'
           '    header "X-Log-Token: abc123"\n'
           '}\n' % hp)
    p, conf = base_conf(extra_global=mod,
                        server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srv = Server(conf, name='loghttp')
    if wait_port(p):
        st, h, b = request(p, '/api/echo?log=1')
        end = time.time() + 2.0
        while not events and time.time() < end:
            time.sleep(0.02)
        check('log_http: LOG event forwarded asynchronously with custom header',
              st == 200 and len(events) >= 1 and
              events[0][0].get('x-log-token') == 'abc123', (st, len(events)))
        try:
            ev = json.loads(events[0][1].decode())
        except Exception:
            ev = {}
        check('log_http: JSON event includes method/path/client/status/bytes/latency',
              ev.get('module') == 'log_http' and ev.get('method') == 'GET' and
              ev.get('path') == '/api/echo' and ev.get('client') == '127.0.0.1' and
              ev.get('status') == 200 and isinstance(ev.get('bytes'), int) and
              isinstance(ev.get('latency_us'), int), (ev, events[0][1][:200]))
    else:
        check('log_http: server started', False, srv.output()[-300:])
    srv.stop()
    bad = 'module log_http {\n    timeout_ms 1000\n}\n'
    pb, confb = base_conf(extra_global=bad)
    srvb = Server(confb, name='loghttpbad', wait=True, expect_fail=True)
    for _ in range(100):
        if srvb.p.poll() is not None:
            break
        time.sleep(0.03)
    if srvb.p.poll() is None:
        srvb.stop()
    out = srvb.output()
    check('log_http: missing endpoint rejected at config compile',
          srvb.p.returncode not in (None, 0) and 'log_http' in out,
          (srvb.p.returncode, out[-250:]))


def test_admin_module_verbs():
    bp = free_port()
    start_http_backend(bp, echo_handler)
    mod = """module test_headers {
    request_header X-Mod-Injected yes
}
"""
    p, conf = base_conf(extra_global=mod,
                        server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    conf = conf.replace('workers 1', 'workers 2')
    srv = Server(conf, name='adminverbs')
    if not wait_port(p):
        check('admin verbs: server started', False, srv.output()[-300:])
        return
    out = admin_cmd(srv.sock, 'module list --json')
    try:
        arr = json.loads(out)
    except Exception:
        arr = []
    mods = {m.get('name'): m for m in arr if isinstance(m, dict)}
    th = mods.get('test_headers', {})
    check('admin verbs: module list --json returns structured metadata',
          out.lstrip().startswith('[') and th.get('id') == 'org.arremon.test.headers' and
          th.get('filters') and th['filters'][0].get('name') == 'headers',
          out[:300])
    info = admin_cmd(srv.sock, 'module info test_headers')
    check('admin verbs: module info reports id/version/path/phases/sites',
          'module test_headers' in info and 'id=org.arremon.test.headers' in info and
          'phases=request' in info and 'active_sites=0' in info and
          'path=' in info, info[:400])
    bad = admin_cmd(srv.sock, 'module info no_such_module')
    check('admin verbs: module info unknown name returns ERR',
          bad.startswith('ERR'), bad[:200])
    so = os.path.join(MOD_DIR, 'libarremon_mod_test_headers.so')
    v = admin_cmd(srv.sock, 'module validate ' + so)
    check('admin verbs: module validate verifies manifest/signature/ABI and loads metadata',
          v.startswith('OK module test_headers') and 'filters=1' in v and
          'filter headers' in v, v[:400])
    vb = admin_cmd(srv.sock, 'module validate ' + os.path.join(TMP, 'missing.so'))
    check('admin verbs: module validate missing file returns ERR',
          vb.startswith('ERR'), vb[:200])
    ul = admin_cmd(srv.sock, 'module unload test_headers')
    check('admin verbs: module unload refuses a configured module',
          ul.startswith('ERR') and 'config' in ul, ul[:200])
    ld_conf = admin_cmd(srv.sock, 'module load ' + so)
    check('admin verbs: module load refuses a module already referenced by config',
          ld_conf.startswith('ERR') and 'config' in ld_conf, ld_conf[:200])
    # Actual admin load of an unreferenced module from a copy outside module_dir.
    odir = os.path.join(TMP, 'overlay-kv')
    os.makedirs(odir, exist_ok=True)
    ksrc = os.path.join(MOD_DIR, 'libarremon_mod_test_kv.so')
    kdst = os.path.join(odir, 'libarremon_mod_test_kv.so')
    shutil.copyfile(ksrc, kdst)
    shutil.copyfile(ksrc + '.manifest', kdst + '.manifest')
    ld = admin_cmd(srv.sock, 'module load ' + kdst)
    lj = admin_cmd(srv.sock, 'module list --json')
    try:
        lm = {m.get('name'): m for m in json.loads(lj)}
    except Exception:
        lm = {}
    kv = lm.get('test_kv', {})
    check('admin verbs: module load activates unreferenced module in all workers',
          ld.startswith('OK module test_kv loaded') and
          kv.get('configured') is False and kv.get('id') == 'org.arremon.test.kv',
          (ld, kv))
    kinfo = admin_cmd(srv.sock, 'module info test_kv')
    check('admin verbs: loaded module info shows unconfigured status and overlay path',
          'configured=0' in kinfo and odir in kinfo, kinfo[:400])
    r = admin_cmd(srv.sock, 'reload ' + srv.conf)
    time.sleep(0.25)
    lj2 = admin_cmd(srv.sock, 'module list --json')
    try:
        lm2 = {m.get('name'): m for m in json.loads(lj2)}
    except Exception:
        lm2 = {}
    check('admin verbs: admin-loaded module survives config reload',
          r.startswith('OK') and lm2.get('test_kv', {}).get('configured') is False,
          (r, lj2[:300]))
    # Kill all workers; restarted workers must reload the committed overlay
    # from SHM during startup (worker-kill/restart path).
    badf = os.path.join(odir, 'broken.so')
    with open(badf, 'wb') as f:
        f.write(b'not a shared object with a valid manifest')
    badld = admin_cmd(srv.sock, 'module load ' + badf)
    check('admin verbs: invalid module load aborts cleanly and keeps registry',
          badld.startswith('ERR') and
          'test_kv' in admin_cmd(srv.sock, 'module list'), badld[:200])
    try:
        kids = subprocess.check_output(['pgrep', '-P', str(srv.p.pid)]).decode().split()
        oldkids = set(kids)
        for kp in kids:
            try: os.kill(int(kp), 9)
            except OSError: pass
        restarted = False
        for _ in range(120):
            time.sleep(0.04)
            try:
                nk = subprocess.check_output(['pgrep', '-P', str(srv.p.pid)]).decode().split()
            except subprocess.CalledProcessError:
                nk = []
            if len(nk) >= 2 and not (set(nk) & oldkids):
                restarted = True
                break
        time.sleep(0.25)
        after = admin_cmd(srv.sock, 'module list --json') if restarted else ''
        try:
            akv = {m.get('name'): m for m in json.loads(after)}
        except Exception:
            akv = {}
        check('admin verbs: restarted workers recover committed admin overlay from SHM',
              restarted and akv.get('test_kv', {}).get('configured') is False,
              (restarted, after[:300]))
    except Exception as e:
        check('admin verbs: restarted workers recover committed admin overlay from SHM',
              False, repr(e))
    # Config block now references test_kv by name; build_modset must resolve it
    # through the admin overlay path even though it is outside module_dir.
    kvmod = mod + """module test_kv {
    op incr
}
"""
    conf_kv = base_conf(extra_global=kvmod, port=p,
                        server_extra='    proxy /api 127.0.0.1:%d\n' % bp)[1]
    conf_kv = conf_kv.replace('workers 1', 'workers 2')
    with open(srv.conf, 'w') as f:
        f.write(conf_kv.replace('@ADMIN@', srv.sock))
    r2 = admin_cmd(srv.sock, 'reload ' + srv.conf)
    time.sleep(0.35)
    lj3 = admin_cmd(srv.sock, 'module list --json')
    try:
        lm3 = {m.get('name'): m for m in json.loads(lj3)}
    except Exception:
        lm3 = {}
    check('admin verbs: config reload uses admin-loaded module by name',
          r2.startswith('OK') and lm3.get('test_kv', {}).get('configured') is True and
          (lm3.get('test_kv', {}).get('filters') or [{}])[0].get('sites', 0) >= 1,
          (r2, lj3[:400]))
    ul2 = admin_cmd(srv.sock, 'module unload test_kv')
    check('admin verbs: configured overlay module cannot be unloaded',
          ul2.startswith('ERR') and 'config' in ul2, ul2[:200])
    # Remove the block and reload: overlay entry becomes unconfigured again,
    # then module unload removes it.
    conf_back = base_conf(extra_global=mod, port=p,
                          server_extra='    proxy /api 127.0.0.1:%d\n' % bp)[1]
    conf_back = conf_back.replace('workers 1', 'workers 2')
    with open(srv.conf, 'w') as f:
        f.write(conf_back.replace('@ADMIN@', srv.sock))
    r3 = admin_cmd(srv.sock, 'reload ' + srv.conf)
    time.sleep(0.3)
    ul3 = admin_cmd(srv.sock, 'module unload test_kv')
    lj4 = admin_cmd(srv.sock, 'module list --json')
    try:
        names4 = [m.get('name') for m in json.loads(lj4)]
    except Exception:
        names4 = []
    check('admin verbs: module unload removes unreferenced admin-loaded module',
          r3.startswith('OK') and ul3.startswith('OK module test_kv unloaded') and
          'test_kv' not in names4 and 'test_headers' in names4,
          (r3, ul3, names4))
    r = admin_cmd(srv.sock, 'module reload ' + srv.conf)
    time.sleep(0.25)
    st, h, b = request(p, '/api/echo')
    check('admin verbs: module reload aliases atomic config/module reload',
          r.startswith('OK') and st == 200, (r, st, b[:120]))
    rr = admin_cmd(srv.sock, 'module reload test_headers ' + so)
    time.sleep(0.25)
    st2, h2, b2 = request(p, '/api/echo')
    check('admin verbs: module reload <name> <path> hot-reloads a configured module',
          rr.startswith('OK module test_headers reloaded') and st2 == 200,
          (rr, st2, b2[:120]))
    badr = admin_cmd(srv.sock, 'module reload test_headers ' + kdst)
    check('admin verbs: module reload rejects mismatched module binary name',
          badr.startswith('ERR') and 'does not match' in badr, badr[:200])
    srv.stop()

def test_session_store_module():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_session_redis.so')) or \
            not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_test_session.so')):
        skip('session store modules', 'session_redis/test_session modules not built')
        return
    store = RespStore(password=b's3cret', slow_key_delay=0.4)
    srv = None
    try:
        mod = ('module session_redis {\n'
               '    host 127.0.0.1\n'
               '    port %d\n'
               '    timeout_ms 1500\n'
               '    prefix test:sess:\n'
               '    password s3cret\n'
               '}\n'
               'module test_session {\n'
               '    path /session\n'
               '}\n'
               'session_store redis\n' % store.port)
        p, conf = base_conf(extra_global=mod)
        srv = Server(conf, name='sess')
        if not wait_port(p):
            check('session_store: server started', False, srv.output()[-300:])
            return

        def sess(op, key, value=None, ttl=None):
            h = {'X-Session-Op': op, 'X-Session-Key': key}
            if value is not None:
                h['X-Session-Value'] = value
            if ttl is not None:
                h['X-Session-Ttl'] = str(ttl)
            return request(p, '/session', headers=h)

        st, _h, b = sess('set', 's1', 'hello', 30)
        with store.lock:
            stored = store.data.get(b'test:sess:s1')
            auth_seen = any(c and c[0].upper() == b'AUTH' for c in store.commands)
        check('session_redis: set stores prefixed key/value with AUTH',
              st == 200 and b == b'OK\n' and stored is not None and
              stored[0] == b'hello' and auth_seen, (st, b, stored, auth_seen))
        st, _h, b = sess('get', 's1')
        check('session_redis: get returns stored value', st == 200 and
              b == b'FOUND:hello', (st, b))
        st, _h, b = sess('get', 'missing')
        check('session_redis: get missing key reports MISS', st == 200 and
              b == b'MISS\n', (st, b))
        st, _h, b = sess('del', 's1')
        with store.lock:
            gone = b'test:sess:s1' not in store.data
        st2, _h, b2 = sess('get', 's1')
        check('session_redis: del removes key and returns MISS on get',
              st == 200 and b == b'OK\n' and gone and st2 == 200 and
              b2 == b'MISS\n', (st, b, gone, st2, b2))
        sess('set', 'ttl1', 'temp', 1)
        st, _h, b = sess('get', 'ttl1')
        time.sleep(1.15)
        st2, _h, b2 = sess('get', 'ttl1')
        check('session_redis: set TTL expires key',
              st == 200 and b == b'FOUND:temp' and st2 == 200 and
              b2 == b'MISS\n', (st, b, st2, b2))
        # Async offload: a slow Redis GET must not block another request.
        sess('set', 'slowkey', 'slowval', 30)
        sess('set', 'fastkey', 'fastval', 30)
        slow_res = []
        t = threading.Thread(target=lambda: slow_res.append(
            sess('get', 'slowkey')))
        t.start()
        time.sleep(0.05)
        t0 = time.time()
        st, _h, b = sess('get', 'fastkey')
        fast_dt = time.time() - t0
        t.join(timeout=3)
        check('session_redis: slow store does not block event loop',
              st == 200 and b == b'FOUND:fastval' and fast_dt < 0.25 and
              slow_res and slow_res[0][2] == b'FOUND:slowval',
              (st, b, round(fast_dt, 3), slow_res))
        lj = admin_cmd(srv.sock, 'module list --json')
        try:
            lm = {m.get('name'): m for m in json.loads(lj)}
        except Exception:
            lm = {}
        check('session_redis: module list exposes registered session store',
              'redis' in lm.get('session_redis', {}).get('session_stores', []),
              lj[:400])
        srv.stop()
        srv = None

        # Error path: stop Redis and confirm 502 + server remains healthy.
        store.stop()
        p2, conf2 = base_conf(extra_global=mod, port=free_port())
        srv = Server(conf2, name='sesserr')
        if wait_port(p2):
            st, _h, b = request(p2, '/session', headers={
                'X-Session-Op': 'get', 'X-Session-Key': 'errkey'})
            check('session_redis: connection failure returns 502 cleanly',
                  st == 502 and b in (b'ERR\n', b'ERR immediate\n'), (st, b))
        else:
            check('session_redis: error-path server started', False,
                  srv.output()[-300:])
        srv.stop()
        srv = None
        # TLS option with a self-signed Python Redis mock.
        cert, key = make_self_signed()
        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.load_cert_chain(cert, key)
        tls_store = RespStore(ssl_ctx=tls_ctx)
        try:
            tmod = ('module session_redis {\n'
                    '    host 127.0.0.1\n'
                    '    port %d\n'
                    '    timeout_ms 1500\n'
                    '    prefix tls:\n'
                    '    tls 1\n'
                    '    tls_verify 1\n'
                    '    tls_ca %s\n'
                    '}\n'
                    'module test_session {\n'
                    '    path /session\n'
                    '}\n'
                    'session_store redis\n' % (tls_store.port, cert))
            p3, conf3 = base_conf(extra_global=tmod)
            srv = Server(conf3, name='sess-tls')
            if wait_port(p3):
                st, _h, b = request(p3, '/session', headers={
                    'X-Session-Op': 'set', 'X-Session-Key': 't1',
                    'X-Session-Value': 'tlsval', 'X-Session-Ttl': '30'})
                st2, _h, b2 = request(p3, '/session', headers={
                    'X-Session-Op': 'get', 'X-Session-Key': 't1'})
                check('session_redis: TLS mode stores and fetches session',
                      st == 200 and b == b'OK\n' and st2 == 200 and
                      b2 == b'FOUND:tlsval', (st, b, st2, b2))
            else:
                check('session_redis: TLS server started', False,
                      srv.output()[-300:])
            srv.stop()
            srv = None
        finally:
            tls_store.stop()
        # Unknown session store rejected at config validation.
        p4, conf4 = base_conf(extra_global='session_store nope\n',
                              server_extra='', port=free_port())
        srv = Server(conf4, name='sessbad', wait=True, expect_fail=True)
        for _ in range(100):
            if srv.p.poll() is not None:
                break
            time.sleep(0.03)
        out = srv.output()
        rc = srv.p.poll()
        if rc is None:
            srv.stop()
            srv = None
        check('session_store: unknown store rejected at config compile',
              rc not in (None, 0) and 'unknown session store' in out,
              (rc, out[-250:]))
    finally:
        if srv is not None:
            try:
                srv.stop()
            except Exception:
                pass
        store.stop()

def test_upstream_protocols():
    needed = ['libarremon_mod_scgi.so', 'libarremon_mod_uwsgi.so',
              'libarremon_mod_ajp.so']
    if any(not os.path.exists(os.path.join(MOD_DIR, n)) for n in needed):
        skip('upstream protocol modules', 'scgi/uwsgi/ajp modules not built')
        return
    mocks = {m: ProtoMock(m) for m in ('scgi', 'uwsgi', 'ajp')}
    srv = None
    try:
        mod = ('module scgi {\n}\n'
               'module uwsgi {\n}\n'
               'module ajp {\n}\n')
        routes = ('    upstream scgi /scgi 127.0.0.1:%d\n'
                  '    upstream uwsgi /uwsgi 127.0.0.1:%d\n'
                  '    upstream ajp /ajp 127.0.0.1:%d\n' %
                  (mocks['scgi'].port, mocks['uwsgi'].port,
                   mocks['ajp'].port))
        p, conf = base_conf(extra_global=mod, server_extra=routes)
        srv = Server(conf, name='upstream')
        if not wait_port(p):
            check('upstream protocol: server started', False,
                  srv.output()[-300:])
            return
        for proto in ('scgi', 'uwsgi', 'ajp'):
            st, h, b = request(p, '/%s/hello?a=1' % proto,
                               headers={'X-Test': 'get-%s' % proto})
            check('upstream %s: GET forwards method/path/query/header' % proto,
                  st == (201 if proto == 'uwsgi' or proto == 'ajp' else 200) and
                  h.get('x-upstream') == proto and
                  b'%s:GET' % proto.encode() in b and
                  b'/hello' in b and
                  ('query=a=1' in b.decode() if proto == 'ajp' else True) and
                  b'get-%s' % proto.encode() in b, (st, h, b))
            st, h, b = request(p, '/%s/post?q=2' % proto, method='POST',
                               body=('body-%s' % proto).encode(),
                               headers={'X-Test': 'post-%s' % proto,
                                        'Content-Type': 'text/plain'})
            check('upstream %s: POST forwards body and content headers' % proto,
                  st in (200, 201) and h.get('x-upstream') == proto and
                  b'%s:POST' % proto.encode() in b and
                  ('body-%s' % proto).encode() in b and
                  b'post-%s' % proto.encode() in b, (st, h, b))
        # Validate wire details recorded by the mocks.
        scgi_rec = mocks['scgi'].records[0]
        check('upstream scgi: env carries SCGI=1, CONTENT_TYPE and HTTP_*',
              scgi_rec['env'].get('SCGI') == '1' and
              scgi_rec['env'].get('REQUEST_METHOD') == 'GET' and
              scgi_rec['env'].get('HTTP_X_TEST') == 'get-scgi' and
              mocks['scgi'].records[1]['body'] == b'body-scgi' and
              mocks['scgi'].records[1]['env'].get('CONTENT_TYPE') == 'text/plain',
              mocks['scgi'].records[:2])
        uw_rec = mocks['uwsgi'].records[0]
        check('upstream uwsgi: packet vars include PATH_INFO/QUERY_STRING',
              uw_rec['env'].get('PATH_INFO') == '/uwsgi/hello' and
              uw_rec['env'].get('QUERY_STRING') == 'a=1' and
              uw_rec['env'].get('HTTP_X_TEST') == 'get-uwsgi' and
              mocks['uwsgi'].records[1]['body'] == b'body-uwsgi',
              mocks['uwsgi'].records[:2])
        ajp_rec = mocks['ajp'].records[0]
        check('upstream ajp: forward request carries method/uri/query/headers',
              ajp_rec['method'] == 'GET' and
              ajp_rec['protocol'] == 'HTTP/1.1' and
              ajp_rec['uri'] == '/ajp/hello?a=1' and
              ajp_rec['attrs'].get(0x05) == 'a=1' and
              ajp_rec['headers'].get('x-test') == 'get-ajp' and
              mocks['ajp'].records[1]['body'] == b'body-ajp' and
              mocks['ajp'].records[1]['headers'].get('content-length') == '8',
              (ajp_rec, mocks['ajp'].records[1]))
        lj = admin_cmd(srv.sock, 'module list --json')
        try:
            lm = {m.get('name'): m for m in json.loads(lj)}
        except Exception:
            lm = {}
        protocols = set()
        for name in ('scgi', 'uwsgi', 'ajp'):
            protocols.update(lm.get(name, {}).get('upstream_protocols', []))
        check('upstream protocol: module list exposes registered protocols',
              protocols == {'scgi', 'uwsgi', 'ajp'}, (protocols, lj[:400]))
        check('upstream protocol: mock servers saw no parse errors',
              all(not m.errors for m in mocks.values()),
              {k: v.errors for k, v in mocks.items()})
        srv.stop()
        srv = None

        p2, conf2 = base_conf(
            extra_global='module scgi {\n}\n',
            server_extra='    upstream nope /x 127.0.0.1:%d\n' %
                         mocks['scgi'].port)
        srv = Server(conf2, name='upbad', wait=True, expect_fail=True)
        for _ in range(100):
            if srv.p.poll() is not None:
                break
            time.sleep(0.03)
        out = srv.output()
        rc = srv.p.poll()
        if rc is None:
            srv.stop()
            srv = None
        check('upstream protocol: unknown protocol rejected at config compile',
              rc not in (None, 0) and 'unknown upstream protocol' in out,
              (rc, out[-250:]))
    finally:
        if srv is not None:
            try:
                srv.stop()
            except Exception:
                pass
        for m in mocks.values():
            m.stop()

def test_secret_provider_module():
    need = ['libarremon_mod_secret_vault.so', 'libarremon_mod_test_secret.so']
    if any(not os.path.exists(os.path.join(MOD_DIR, n)) for n in need):
        skip('secret provider modules', 'secret_vault/test_secret modules not built')
        return
    vault = VaultMock()
    srv = None
    try:
        secfile = os.path.join(TMP, 'secret-file.txt')
        with open(secfile, 'w') as f:
            f.write('filesecret-7\n')
        mod = ('module secret_vault {\n'
               '    address http://127.0.0.1:%d\n'
               '    token tok-123\n'
               '    prefix secret/data/\n'
               '    timeout_ms 1500\n'
               '}\n'
               'module test_secret {\n'
               '}\n' % vault.port)
        p, conf = base_conf(extra_global=mod)
        srv = Server(conf, name='secret', env_extra={
            'MF_TEST_ENV_SECRET': 'env-secret-9'})
        if not wait_port(p):
            check('secret provider: server started', False,
                  srv.output()[-400:])
            return

        def sec(ref):
            return request(p, '/secret', headers={'X-Secret-Ref': ref})

        st, _h, b = sec('file:' + secfile)
        check('secret file: resolves file and trims trailing newline',
              st == 200 and b == b'filesecret-7', (st, b))
        st, _h, b = sec('env:MF_TEST_ENV_SECRET')
        check('secret env: resolves environment variable',
              st == 200 and b == b'env-secret-9', (st, b))
        st, _h, b = sec('vault:app/db#password')
        with vault.lock:
            vr = list(vault.requests)
        check('secret vault: resolves KV v2 field with token header',
              st == 200 and b == b'vault-secret-42' and
              vr and vr[-1] == ('/v1/secret/data/app/db', 'tok-123'),
              (st, b, vr))
        st, _h, b = sec('vault:app/db#user')
        check('secret vault: selects requested field',
              st == 200 and b == b'dbuser', (st, b))
        st, _h, b = sec('vault:missing#password')
        check('secret vault: missing path returns error',
              st == 404 and b == b'ERR\n', (st, b))
        st, _h, b = sec('file:/nonexistent/secret-path')
        check('secret file: missing file returns error',
              st == 404 and b == b'ERR\n', (st, b))
        st, _h, b = sec('bogus:something')
        check('secret provider: unknown scheme returns error',
              st == 404 and b == b'ERR\n', (st, b))
        lj = admin_cmd(srv.sock, 'module list --json')
        try:
            lm = {m.get('name'): m for m in json.loads(lj)}
        except Exception:
            lm = {}
        check('secret provider: module list exposes vault provider',
              'vault' in lm.get('secret_vault', {}).get('secret_providers', []),
              lj[:400])
        srv.stop()
        srv = None
        p2, c2 = base_conf(extra_global=(
            'module secret_vault {\n'
            '    address http://127.0.0.1:%d\n'
            '}\n' % vault.port))
        srv = Server(c2, name='secretbad', wait=True, expect_fail=True)
        for _ in range(100):
            if srv.p.poll() is not None:
                break
            time.sleep(0.03)
        out = srv.output()
        rc = srv.p.poll()
        if rc is None:
            srv.stop()
            srv = None
        check('secret vault: missing token rejected at config compile',
              rc not in (None, 0) and 'secret_vault' in out,
              (rc, out[-300:]))
    finally:
        if srv is not None:
            try:
                srv.stop()
            except Exception:
                pass
        vault.stop()


def test_ratelimit_shared_module():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_ratelimit_shared.so')):
        skip('ratelimit_shared module', 'libarremon_mod_ratelimit_shared.so not built')
        return
    bp = free_port()
    start_http_backend(bp, echo_handler)
    srv = None
    try:
        mod = ('module ratelimit_shared {\n'
               '    limit 2\n'
               '    window 2\n'
               '    scope ip\n'
               '    allow_path /allowed\n'
               '    allow_path /metrics\n'
               '}\n')
        p, conf = base_conf(
            extra_global=mod,
            server_extra=('    metrics_path /metrics\n'
                          '    proxy /api 127.0.0.1:%d\n'
                          '    proxy /allowed 127.0.0.1:%d\n' % (bp, bp)))
        srv = Server(conf, name='ratelimit')
        if not wait_port(p):
            check('ratelimit_shared: server started', False,
                  srv.output()[-400:])
            return
        r1 = request(p, '/api/a')
        r2 = request(p, '/api/b')
        r3 = request(p, '/api/c')
        retry = int(r3[1].get('retry-after', '1'))
        check('ratelimit_shared: enforces limit across requests',
              r1[0] == 200 and r2[0] == 200 and r3[0] == 429 and
              r3[2] == b'Too Many Requests\n' and retry >= 1,
              (r1[0], r2[0], r3[0], r3[1], r3[2]))
        ra = request(p, '/allowed/x')
        check('ratelimit_shared: allow_path bypasses limiter',
              ra[0] == 200, (ra[0], ra[2]))
        stm, _hm, mb = request(p, '/metrics')
        txt = mb.decode('utf-8', 'replace')
        check('ratelimit_shared: metrics exposed',
              stm == 200 and
              'arremon_module_ratelimit_requests_total' in txt and
              'arremon_module_ratelimit_blocked_total' in txt,
              txt[-400:])
        time.sleep(float(retry) + 0.25)
        ra2 = request(p, '/api/reset')
        check('ratelimit_shared: window reset allows new requests',
              ra2[0] == 200, (ra2[0], ra2[2]))
        srv.stop()
        srv = None

        mod_detect = ('module ratelimit_shared {\n'
                      '    limit 1\n'
                      '    window 60\n'
                      '    action detect\n'
                      '}\n')
        p2, c2 = base_conf(extra_global=mod_detect,
                           server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
        srv = Server(c2, name='ratelimit-detect')
        if wait_port(p2):
            a = request(p2, '/api/1')[0]
            b = request(p2, '/api/2')[0]
            c = request(p2, '/api/3')[0]
            check('ratelimit_shared: detect mode logs but allows',
                  a == 200 and b == 200 and c == 200, (a, b, c))
        else:
            check('ratelimit_shared: detect server started', False,
                  srv.output()[-300:])
        srv.stop()
        srv = None

        p3, c3 = base_conf(
            extra_global=('module ratelimit_shared {\n'
                          '    limit 3\n'
                          '    window 60\n'
                          '    scope global\n'
                          '}\n'),
            server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
        c3 = c3.replace('workers 1\n', 'workers 2\n', 1)
        srv = Server(c3, name='ratelimit-mw')
        if wait_port(p3):
            sts = [request(p3, '/api/%d' % i)[0] for i in range(6)]
            check('ratelimit_shared: limit is shared across workers',
                  sts.count(200) == 3 and sts.count(429) == 3, sts)
        else:
            check('ratelimit_shared: multi-worker server started', False,
                  srv.output()[-300:])
        srv.stop()
        srv = None

        p4, c4 = base_conf(extra_global='module ratelimit_shared {\n}\n')
        srv = Server(c4, name='ratelimit-bad', wait=True, expect_fail=True)
        for _ in range(100):
            if srv.p.poll() is not None:
                break
            time.sleep(0.03)
        out = srv.output()
        rc = srv.p.poll()
        if rc is None:
            srv.stop()
            srv = None
        check('ratelimit_shared: missing limit/window rejected at compile',
              rc not in (None, 0) and 'ratelimit_shared' in out,
              (rc, out[-300:]))
    finally:
        if srv is not None:
            try:
                srv.stop()
            except Exception:
                pass


def test_wt_proxy_module():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_wt_proxy.so')):
        skip('wt_proxy module', 'libarremon_mod_wt_proxy.so not built')
        return
    # Basic UDP echo endpoint used for config validation; real stream/datagram
    # forwarding is verified by test/http3_probe.py over HTTP/3 WebTransport.
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(('127.0.0.1', 0))
    port = u.getsockname()[1]
    u.close()
    srv = None
    try:
        mod = ('module wt_proxy {\n'
               '    udp_upstream 127.0.0.1:%d\n'
               '    timeout_ms 100\n'
               '}\n' % port)
        p, conf = base_conf(extra_global=mod)
        srv = Server(conf, name='wtproxy')
        if not wait_port(p):
            check('wt_proxy: server started', False, srv.output()[-300:])
            return
        lj = admin_cmd(srv.sock, 'module list --json')
        try:
            lm = {m.get('name'): m for m in json.loads(lj)}
        except Exception:
            lm = {}
        check('wt_proxy: registers a WebTransport handler',
              lm.get('wt_proxy', {}).get('wt') is True,
              lj[:400])
        srv.stop()
        srv = None
        p2, c2 = base_conf(extra_global='module wt_proxy {\n}\n')
        srv = Server(c2, name='wtproxy-bad', wait=True, expect_fail=True)
        for _ in range(100):
            if srv.p.poll() is not None:
                break
            time.sleep(0.03)
        out = srv.output()
        rc = srv.p.poll()
        if rc is None:
            srv.stop()
            srv = None
        check('wt_proxy: missing udp_upstream rejected at compile',
              rc not in (None, 0) and 'wt_proxy' in out,
              (rc, out[-300:]))
    finally:
        if srv is not None:
            try:
                srv.stop()
            except Exception:
                pass


def test_waf_and_mitm():
    bp = free_port()
    start_http_backend(bp, echo_handler)
    cert, key = make_self_signed()
    bpp = free_port()
    start_http_backend(bpp, echo_handler, tls_cert=cert, tls_key=key)
    waf_global = '''module waf {
    mode block
    preset off
    block_body "union select"
    block_response_body "secret-token"
    replace_response "hello world" "hello WAF"
    add_response_header X-WAF active
    add_request_header X-Waf-Injected waf-ok
}
'''
    p, conf = base_conf(extra_global=waf_global,
                        server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srv = Server(conf, name='waf')
    if not wait_port(p):
        check('waf: server started', False, srv.output()[-300:])
        return
    st, h, b = request(p, '/api/plain')
    check('waf: response rewrite + response header',
          st == 200 and h.get('x-waf') == 'active' and b == b'hello WAF from backend',
          (st, h, b))
    st, h, b = request(p, '/api/echo')
    check('waf: injected request header reaches upstream',
          st == 200 and b'injected=waf-ok' in b, (st, b))
    st, h, b = request(p, '/api/secret')
    check('waf: blocks response by body signature', st == 403 and b == b'Blocked by Arremon WAF\n', (st, b))
    st, h, b = request(p, '/api/q?x=1%20union%20select%20pw')
    check('waf: blocks percent-encoded query SQLi', st == 403, (st, b))
    st, h, b = request(p, '/api/echo', method='POST', body=b'id=1 union select pw from users')
    check('waf: blocks request body SQLi', st == 403, (st, b))
    st, h, b = request(p, '/api/echo', method='POST', body=b'hello=world')
    check('waf: allows benign POST', st == 200 and b.startswith(b'echo:hello=world'), (st, b))
    # detection mode via per-site override
    p2, conf2 = base_conf(extra_global=waf_global,
                          server_extra='    proxy /api 127.0.0.1:%d\n    module waf {\n        mode detect\n    }\n' % bp)
    srv2 = Server(conf2, name='wafdetect')
    if wait_port(p2):
        st, h, b = request(p2, '/api/q?x=1%20union%20select%20pw')
        check('waf: detection mode allows but logs alert',
              st == 200 and 'waf ALERT' in srv2.output(), (st, srv2.output()[-200:]))
        srv2.stop()
    else:
        check('waf: detection server started', False)
    # TLS-terminating reverse proxy with HTTPS upstream (MITM inspection/rewrite)
    mitm_global = '''proxy_tls_verify 0
module waf {
    mode block
    preset off
    block_response_body "secret-token"
    replace_response "hello world" "TLS-MITM"
}
'''
    pt, conf3 = base_conf(extra_global=mitm_global,
                          server_extra='    proxy /api https://127.0.0.1:%d\n' % bpp,
                          tls=True, tls_cert=cert, tls_key=key)
    srv3 = Server(conf3, name='wafmitm')
    if wait_port(pt):
        st, h, b = request(pt, '/api/plain', tls=True)
        check('waf: HTTPS client -> Arremon TLS -> HTTPS upstream rewrite',
              st == 200 and b == b'TLS-MITM from backend', (st, b))
        st, h, b = request(pt, '/api/secret', tls=True)
        check('waf: HTTPS MITM blocks upstream body', st == 403 and b == b'Blocked by Arremon WAF\n', (st, b))
        srv3.stop()
    else:
        check('waf: MITM server started', False, srv3.output()[-300:])
    srv.stop()


def test_waf_rules_soc():
    bp = free_port()
    start_http_backend(bp, echo_handler)
    audit = os.path.join(TMP, 'waf-rules-audit.jsonl')
    rules = (
        '    rule 2001 critical block regex "(union[[:space:]]+select)" "SQLi test"\n'
        '    rule 2002 medium alert regex "(scannerprobe)" "scanner alert"\n'
        '    rule 2003 high block response_regex "(secret-token)" "response secret"\n'
    )
    active_mod = ('audit_log %s\nmodule waf {\n'
                  '    mode block\n    preset off\n'
                  '    deny_status 403\n'
                  '    deny_content_type "application/json"\n'
                  '    deny_body "{\\"error\\":\\"blocked_by_waf\\"}"\n'
                  '    deny_header X-WAF-Engine Test-WAF/1\n'
                  '    add_response_header X-WAF-Policy lab\n'
                  '%s}\n') % (audit, rules)
    p, conf = base_conf(extra_global=active_mod,
                        server_extra='    proxy /api 127.0.0.1:%d\n    metrics_path /__arremon_metrics\n' % bp)
    srv = Server(conf, name='wafrules')
    if not wait_port(p):
        check('waf rules: server started', False, srv.output()[-300:])
        return
    st, h, b = request(p, '/api/plain')
    check('waf rules: benign response carries add_response_header',
          st == 200 and h.get('x-waf-policy') == 'lab', (st, h, b))
    st, h, b = request(p, '/api/q?x=1%20union%20select%20pw')
    check('waf rules: structured rule blocks with JSON body and headers',
          st == 403 and h.get('content-type', '').startswith('application/json') and
          b == b'{"error":"blocked_by_waf"}' and h.get('x-waf-rule') == '2001' and
          h.get('x-waf-severity') == 'critical' and h.get('x-waf-action') == 'blocked' and
          h.get('x-waf-mode') == 'active' and h.get('x-waf-engine') == 'Test-WAF/1',
          (st, h, b))
    st, h, b = request(p, '/api/echo', method='POST',
                       headers={'Content-Type': 'application/x-www-form-urlencoded'},
                       body=b'q=%27%20union%20select%201')
    check('waf rules: URL-decoded POST body is inspected and blocked',
          st == 403 and h.get('x-waf-rule') == '2001', (st, h, b))
    st, h, b = request(p, '/api/echo?x=scannerprobe')
    check('waf rules: alert-only rule allows request in active mode',
          st == 200, (st, h, b[:80]))
    st, h, b = request(p, '/api/secret')
    check('waf rules: response_regex blocks with deny body and rule headers',
          st == 403 and b == b'{"error":"blocked_by_waf"}' and
          h.get('x-waf-rule') == '2003' and h.get('x-waf-severity') == 'high' and
          h.get('x-waf-mode') == 'active', (st, h, b))
    st, h, b = request(p, '/__arremon_metrics')
    body_text = b.decode(errors='replace')
    check('waf rules: Prometheus metrics expose request/alert/blocked counters',
          st == 200 and 'arremon_module_waf_requests_total' in body_text and
          'arremon_module_waf_alerts_total' in body_text and
          'arremon_module_waf_blocked_total' in body_text and
          any('arremon_module_waf_blocked_total' in ln and ln.rsplit(None, 1)[-1] not in ('0', '0.0')
              for ln in body_text.splitlines()),
          body_text[:300])
    try:
        lines = [json.loads(x) for x in open(audit) if x.strip()]
    except Exception as e:
        lines = []
        check('waf rules: audit JSONL parses', False, repr(e))
    def has(ev, needle):
        return any(x.get('event') == ev and needle in x.get('detail', '') and
                   x.get('module') == 'waf' and 'method' in x and 'path' in x and
                   'client_ip' in x for x in lines)
    check('waf rules: audit JSONL records block + response block + alert events',
          has('waf_block', 'id=2001') and has('waf_blocked_response', 'rule=2001') and
          has('waf_block', 'id=2003') and has('waf_alert', 'id=2002') and
          not has('waf_block', 'id=2002'),
          [x.get('event', '') + ':' + x.get('detail', '')[:48] for x in lines[-6:]])
    srv.stop()
    active_events = len(lines)
    # Passive mode: same structured rules allow traffic and only alert.
    p2, conf2 = base_conf(
        extra_global=('audit_log %s\nmodule waf {\n    mode detect\n    preset off\n%s}\n' % (audit, rules)),
        server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srv2 = Server(conf2, name='wafrulesdetect')
    if wait_port(p2):
        st, h, b = request(p2, '/api/q?x=1%20union%20select%20pw')
        check('waf rules: passive/detect mode allows SQLi without blocking',
              st == 200, (st, h, b[:80]))
        st, h, b = request(p2, '/api/secret')
        check('waf rules: passive mode allows response with secret body',
              st == 200 and b'secret-token' in b, (st, b[:80]))
        time.sleep(0.1)
        try:
            lines2 = [json.loads(x) for x in open(audit) if x.strip()]
        except Exception:
            lines2 = []
        new_lines = lines2[active_events:]
        check('waf rules: passive mode audits alerts without block events',
              any(x.get('event') == 'waf_alert' and 'id=2001' in x.get('detail', '')
                  for x in new_lines) and
              any(x.get('event') == 'waf_alert' and 'id=2003' in x.get('detail', '')
                  for x in new_lines) and
              not any(x.get('event') == 'waf_block' for x in new_lines),
              [x.get('event', '') + ':' + x.get('detail', '')[:40] for x in new_lines[-4:]])
        srv2.stop()
    else:
        check('waf rules: passive server started', False, srv2.output()[-300:])


def test_auth_basic():
    bp = free_port()
    start_http_backend(bp, echo_handler)
    mod = '''module auth_basic {
    realm "Test Realm"
    user alice secret
    user_sha256 bob %s
    allow_path /health
}
''' % hashlib.sha256(b'bobpass').hexdigest()
    p, conf = base_conf(extra_global=mod,
                        server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srv = Server(conf, name='basic')
    if not wait_port(p):
        check('basic: server started', False, srv.output()[-300:])
        return
    st, h, b = request(p, '/api/echo')
    check('basic: missing credentials 401 + WWW-Authenticate',
          st == 401 and 'Basic realm="Test Realm"' in h.get('www-authenticate', ''), (st, h))
    tok = base64.b64encode(b'alice:secret').decode()
    st, h, b = request(p, '/api/echo', headers={'Authorization': 'Basic ' + tok})
    check('basic: valid plaintext user sets identity header', st == 200 and b'user=alice' in b, (st, b))
    lst = admin_cmd(srv.sock, 'module list')
    check('basic: auth filter registered in AUTHN phase',
          'filter basic phases=8' in lst, lst)
    tok = base64.b64encode(b'bob:bobpass').decode()
    st, h, b = request(p, '/api/echo', headers={'Authorization': 'Basic ' + tok})
    check('basic: valid sha256 user', st == 200 and b'user=bob' in b, (st, b))
    tok = base64.b64encode(b'alice:nope').decode()
    st, h, b = request(p, '/api/echo', headers={'Authorization': 'Basic ' + tok})
    check('basic: wrong password 401', st == 401, (st, b))
    srv.stop()


def test_oidc():
    try:
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        import jwt
    except Exception as e:
        skip('oidc', 'python cryptography/PyJWT missing: %s' % e)
        return
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_numbers()
    def b64u(i):
        n = (i.bit_length() + 7) // 8
        return base64.urlsafe_b64encode(i.to_bytes(n, 'big')).decode().rstrip('=')
    jwks = {'keys': [{'kty': 'RSA', 'kid': 'k1', 'use': 'sig', 'alg': 'RS256',
                      'n': b64u(pub.n), 'e': b64u(pub.e)}]}
    jwks_path = os.path.join(TMP, 'jwks.json')
    open(jwks_path, 'w').write(json.dumps(jwks))
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    now = int(time.time())
    tok = jwt.encode({'iss': 'https://issuer.test', 'aud': 'arremon-api', 'sub': 'alice',
                      'email': 'alice@example.test', 'role': 'admin',
                      'exp': now + 3600}, pem, algorithm='RS256', headers={'kid': 'k1'})
    bad_aud = jwt.encode({'iss': 'https://issuer.test', 'aud': 'other', 'sub': 'alice',
                          'email': 'a@b', 'role': 'admin', 'exp': now + 3600},
                         pem, algorithm='RS256', headers={'kid': 'k1'})
    expired = jwt.encode({'iss': 'https://issuer.test', 'aud': 'arremon-api', 'sub': 'alice',
                          'email': 'a@b', 'role': 'admin', 'exp': now - 3600},
                         pem, algorithm='RS256', headers={'kid': 'k1'})
    wrong_claim = jwt.encode({'iss': 'https://issuer.test', 'aud': 'arremon-api', 'sub': 'alice',
                              'email': 'a@b', 'role': 'user', 'exp': now + 3600},
                             pem, algorithm='RS256', headers={'kid': 'k1'})
    bp = free_port()
    start_http_backend(bp, echo_handler)
    mod = '''module oidc {
    issuer https://issuer.test
    audience arremon-api
    jwks_file %s
    required_claim role admin
    user_claim sub
    header_map email X-Auth-Email
    allow_path /health
}
''' % jwks_path
    p, conf = base_conf(extra_global=mod,
                        server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srv = Server(conf, name='oidc')
    if not wait_port(p):
        check('oidc: server started', False, srv.output()[-300:])
        return
    st, h, b = request(p, '/api/echo', headers={'Authorization': 'Bearer ' + tok})
    check('oidc: valid JWT maps claims to headers', st == 200 and b'user=alice' in b and b'email=alice@example.test' in b, (st, b))
    st, h, b = request(p, '/api/echo')
    check('oidc: missing token 401', st == 401 and 'Bearer' in h.get('www-authenticate', ''), (st, h))
    for name, t in [('bad audience', bad_aud), ('expired', expired), ('missing required claim', wrong_claim)]:
        st, h, b = request(p, '/api/echo', headers={'Authorization': 'Bearer ' + t})
        check('oidc: rejects ' + name, st == 401, (st, b))
    srv.stop()

def test_oidc_browser_flow():
    try:
        from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: F401
        import jwt  # noqa: F401
    except Exception as e:
        skip('oidc browser', 'python cryptography/PyJWT missing: %s' % e)
        return
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_session_redis.so')):
        skip('oidc browser', 'session_redis module not built')
        return
    idp = MockIdP()
    store = RespStore()
    srv = None
    try:
        jwks_path = os.path.join(TMP, 'browser-jwks.json')
        with open(jwks_path, 'w') as f:
            json.dump(idp.jwks, f)
        bp = free_port()
        start_http_backend(bp, echo_handler)
        p = free_port()
        idp.redirect_uri = 'http://127.0.0.1:%d/oauth2/callback' % p
        mod = '''module session_redis {
    host 127.0.0.1
    port %d
    timeout_ms 1500
    prefix test:sess:
}
module oidc {
    issuer %s
    audience arremon-web
    jwks_file %s
    authorize_url %s/authorize
    token_url %s/token
    client_id arremon-web
    client_secret s3cret-client
    redirect_uri %s
    cookie_secret 0123456789abcdef0123456789abcdef
    user_claim sub
    header_map email X-Auth-Email
    required_claim role admin
    allow_path /health
}
session_store redis
''' % (store.port, idp.issuer, jwks_path, idp.issuer, idp.issuer,
       idp.redirect_uri)
        p, conf = base_conf(extra_global=mod,
                            server_extra='    proxy /api 127.0.0.1:%d\n' % bp,
                            port=p)
        srv = Server(conf, name='oidc-browser')
        if not wait_port(p):
            check('oidc browser: server started', False, srv.output()[-400:])
            return

        st, hdrs, _b = raw_http(p, '/api/echo')
        locs = header_values(hdrs, 'Location')
        cookies = cookie_pairs(header_values(hdrs, 'Set-Cookie'))
        loc = locs[0] if locs else ''
        state_cookie = next(((k, v) for k, v, _raw in cookies
                             if k == 'arremon_oidc_state'), None)
        aq = urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query)
        check('oidc browser: unauthenticated request redirects to IdP with PKCE',
              st == 302 and loc.startswith(idp.issuer + '/authorize') and
              aq.get('response_type') == ['code'] and
              aq.get('client_id') == ['arremon-web'] and
              aq.get('redirect_uri') == [idp.redirect_uri] and
              aq.get('code_challenge_method') == ['S256'] and
              bool(aq.get('code_challenge')) and bool(aq.get('state')) and
              bool(aq.get('nonce')) and state_cookie is not None,
              (st, hdrs, loc))
        state = aq['state'][0]
        nonce = aq['nonce'][0]
        challenge = aq['code_challenge'][0]

        ast, ahdrs, _ab = raw_http(idp.port, urllib.parse.urlsplit(loc).path +
                                   '?' + urllib.parse.urlsplit(loc).query)
        aloc = (header_values(ahdrs, 'Location') or [''])[0]
        cq = urllib.parse.parse_qs(urllib.parse.urlsplit(aloc).query)
        code = (cq.get('code') or [''])[0]
        check('oidc browser: mock IdP issues code bound to PKCE challenge',
              ast == 302 and aloc.startswith(idp.redirect_uri) and
              cq.get('state') == [state] and bool(code) and
              idp.authorize_requests and
              idp.authorize_requests[-1].get('nonce') == nonce and
              idp.authorize_requests[-1].get('code_challenge') == challenge,
              (ast, ahdrs, idp.authorize_requests))

        cbp = '/oauth2/callback?' + urllib.parse.urlencode(
            {'code': code, 'state': state})
        cst, chdrs, _cb = raw_http(
            p, cbp, headers={'Cookie': '%s=%s' % state_cookie})
        clocs = header_values(chdrs, 'Location')
        ccookies = cookie_pairs(header_values(chdrs, 'Set-Cookie'))
        sess = next(((k, v) for k, v, _raw in ccookies
                     if k == 'arremon_session' and v), None)
        with store.lock:
            skey = next((k for k in store.data
                         if k.startswith(b'test:sess:oidc:sess:')), None)
            state_gone = b'test:sess:oidc:state:' + state.encode() not in store.data
            stored = store.data.get(skey, (b'',))[0] if skey else b''
        check('oidc browser: callback exchanges code and creates session',
              cst == 302 and clocs == ['/api/echo'] and sess is not None and
              skey is not None and b'alice@example.test' in stored and
              state_gone and idp.pkce_ok and idp.token_requests and
              idp.token_requests[-1].get('code_verifier'),
              (cst, chdrs, stored, idp.token_requests[-1:]))
        session_cookie = sess

        st, _hdrs, b = request(p, '/api/echo', headers={
            'Cookie': '%s=%s' % session_cookie})
        check('oidc browser: session cookie maps claims to upstream headers',
              st == 200 and b'user=alice' in b and
              b'email=alice@example.test' in b, (st, b))

        rst, rhdrs, _rb = raw_http(
            p, cbp, headers={'Cookie': '%s=%s' % state_cookie})
        check('oidc browser: callback state replay rejected',
              rst == 400 and not any(k == 'arremon_session' and v
                                     for k, v, _r in cookie_pairs(
                                         header_values(rhdrs, 'Set-Cookie'))),
              (rst, rhdrs))

        tst, thdrs, _tb = raw_http(
            p, '/api/echo', headers={'Cookie': 'arremon_session=AAAA'})
        tloc = (header_values(thdrs, 'Location') or [''])[0]
        check('oidc browser: tampered session cookie triggers fresh login',
              tst == 302 and tloc.startswith(idp.issuer + '/authorize'),
              (tst, thdrs, tloc))

        tq = urllib.parse.parse_qs(urllib.parse.urlsplit(tloc).query)
        tstate = (tq.get('state') or [''])[0]
        tcb = '/oauth2/callback?' + urllib.parse.urlencode(
            {'code': 'bogus', 'state': tstate})
        xst, xhdrs, _xb = raw_http(
            p, tcb, headers={'Cookie': 'arremon_oidc_state=AAAA'})
        check('oidc browser: tampered state cookie rejected',
              xst == 400, (xst, xhdrs))

        lst, lhdrs, _lb = raw_http(
            p, '/oauth2/logout',
            headers={'Cookie': '%s=%s' % session_cookie})
        lloc = (header_values(lhdrs, 'Location') or [''])[0]
        lcookies = cookie_pairs(header_values(lhdrs, 'Set-Cookie'))
        with store.lock:
            any_sess = any(k.startswith(b'test:sess:oidc:sess:')
                           for k in store.data)
        check('oidc browser: logout removes session and clears cookie',
              lst == 302 and lloc == '/' and any_sess is False and
              any(k == 'arremon_session' and v == '' for k, v, _r in lcookies),
              (lst, lhdrs, any_sess))
        ast2, ah2, _ab2 = raw_http(
            p, '/api/echo', headers={'Cookie': '%s=%s' % session_cookie})
        aloc2 = (header_values(ah2, 'Location') or [''])[0]
        check('oidc browser: logged-out session cookie no longer authenticates',
              ast2 == 302 and aloc2.startswith(idp.issuer + '/authorize'),
              (ast2, ah2))

        idp.bad_nonce = True
        st, hdrs, _b = raw_http(p, '/api/echo')
        loc = (header_values(hdrs, 'Location') or [''])[0]
        sc = next(((k, v) for k, v, _r in cookie_pairs(
            header_values(hdrs, 'Set-Cookie')) if k == 'arremon_oidc_state'), None)
        aq = urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query)
        ast, ahdrs, _ab = raw_http(
            idp.port, urllib.parse.urlsplit(loc).path + '?' +
            urllib.parse.urlsplit(loc).query)
        aloc = (header_values(ahdrs, 'Location') or [''])[0]
        cq = urllib.parse.parse_qs(urllib.parse.urlsplit(aloc).query)
        cbp2 = '/oauth2/callback?' + urllib.parse.urlencode({
            'code': (cq.get('code') or [''])[0],
            'state': (aq.get('state') or [''])[0]})
        hdrsc = {'Cookie': '%s=%s' % sc} if sc else {}
        bst, bhdrs, _bb = raw_http(p, cbp2, headers=hdrsc)
        check('oidc browser: ID token nonce mismatch rejected (401)',
              bst == 401, (bst, bhdrs))
        idp.bad_nonce = False
        srv.stop()
        srv = None
    finally:
        if srv is not None:
            try:
                srv.stop()
            except Exception:
                pass
        store.stop()
        idp.stop()


def test_modsecurity_module():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_modsecurity.so')):
        skip('modsecurity module', 'libarremon_mod_modsecurity.so not built')
        return
    cc = shutil.which('cc') or shutil.which('gcc')
    fixture = os.path.join(ROOT, 'test', 'fixtures', 'mock_modsecurity.c')
    if not cc or not os.path.exists(fixture):
        skip('modsecurity module', 'C compiler or mock libmodsecurity fixture missing')
        return
    mocklib = os.path.join(TMP, 'libmodsecurity3.so.3')
    subprocess.run([cc, '-O2', '-fPIC', '-shared', '-o', mocklib, fixture],
                   check=True, capture_output=True)
    rules = os.path.join(TMP, 'modsecurity_rules.conf')
    with open(rules, 'w') as f:
        f.write('SecRuleEngine On\n'
                'SecRule REQUEST_URI "@contains attack" '
                '"id:1001,deny,status:403"\n'
                'SecRule REQUEST_BODY "@contains reqbodybad" '
                '"id:1002,deny,status:403"\n'
                'SecRule RESPONSE_BODY "@contains leaksecret" '
                '"id:1003,deny,status:403"\n')
    bp = free_port()

    def backend(method, path, headers, body):
        if b'leak' in path.encode():
            return 200, {'Content-Type': 'text/plain'}, b'response leaksecret data'
        if method == 'POST':
            return 200, {'Content-Type': 'text/plain'}, b'echo:' + body
        return 200, {'Content-Type': 'text/plain'}, b'clean response'

    start_http_backend(bp, backend)
    srv = None
    try:
        mod_block = ('module modsecurity {\n'
                     '    library %s\n'
                     '    rules_file %s\n'
                     '    mode block\n'
                     '    allow_path /allowed\n'
                     '}\n' % (mocklib, rules))
        p, conf = base_conf(
            extra_global=mod_block,
            server_extra=('    metrics_path /metrics\n'
                          '    proxy /api 127.0.0.1:%d\n' % bp))
        srv = Server(conf, name='modsec-block')
        if not wait_port(p):
            check('modsecurity: block server started', False,
                  srv.output()[-400:])
            return
        st, _h, b = request(p, '/api/ok')
        check('modsecurity: clean request allowed', st == 200 and
              b == b'clean response', (st, b))
        st, _h, b = request(p, '/api/attack')
        check('modsecurity: URI rule blocks with 403',
              st == 403 and b == b'Blocked by ModSecurity\n', (st, b))
        st, _h, b = request(p, '/api/echo', method='POST',
                            body=b'reqbodybad')
        check('modsecurity: request body rule blocks with 403',
              st == 403 and b == b'Blocked by ModSecurity\n', (st, b))
        st, _h, b = request(p, '/api/leak')
        check('modsecurity: response body rule blocks with 403',
              st == 403 and b == b'Blocked by ModSecurity\n', (st, b))
        st, _h, b = request(p, '/allowed/attack')
        check('modsecurity: allow_path bypasses inspection', st != 403,
              (st, b))
        st, _h, mb = request(p, '/metrics')
        txt = mb.decode('utf-8', 'replace')
        vals = {}
        for line in txt.splitlines():
            for metric in ('modsecurity_requests_total',
                           'modsecurity_interventions_total',
                           'modsecurity_blocked_total'):
                full = 'arremon_module_' + metric
                if line.startswith(full):
                    try:
                        vals[metric] = float(line.rsplit(' ', 1)[1])
                    except Exception:
                        pass
        check('modsecurity: request/intervention/block metrics registered',
              st == 200 and vals.get('modsecurity_requests_total', 0) >= 5 and
              vals.get('modsecurity_interventions_total', 0) == 3 and
              vals.get('modsecurity_blocked_total', 0) == 3, vals)
        lj = admin_cmd(srv.sock, 'module list --json')
        try:
            lm = {m.get('name'): m for m in json.loads(lj)}
        except Exception:
            lm = {}
        check('modsecurity: module list reports active filter',
              any(f.get('name') == 'modsecurity'
                  for f in lm.get('modsecurity', {}).get('filters', [])),
              lj[:400])
        srv.stop()
        srv = None

        mod_detect = ('module modsecurity {\n'
                      '    library %s\n'
                      '    rules_file %s\n'
                      '    mode detect\n'
                      '}\n' % (mocklib, rules))
        p2, conf2 = base_conf(
            extra_global=mod_detect,
            server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
        srv = Server(conf2, name='modsec-detect')
        if wait_port(p2):
            st1, _h1, b1 = request(p2, '/api/attack')
            st2, _h2, b2 = request(p2, '/api/leak')
            st3, _h3, b3 = request(p2, '/api/echo', method='POST',
                                   body=b'reqbodybad')
            check('modsecurity: detect mode logs but does not block',
                  st1 == 200 and st2 == 200 and b'leaksecret' in b2 and
                  st3 == 200 and b3 == b'echo:reqbodybad',
                  (st1, b1, st2, b2, st3, b3))
        else:
            check('modsecurity: detect server started', False,
                  srv.output()[-300:])
        srv.stop()
        srv = None

        conf_bad = ('module modsecurity {\n'
                    '    library /nonexistent/libmodsecurity3.so\n'
                    '    rules_file %s\n'
                    '}\n' % rules)
        p3, c3 = base_conf(extra_global=conf_bad)
        srv = Server(c3, name='modsec-badlib', wait=True, expect_fail=True)
        for _ in range(100):
            if srv.p.poll() is not None:
                break
            time.sleep(0.03)
        out = srv.output()
        rc = srv.p.poll()
        if rc is None:
            srv.stop()
            srv = None
        check('modsecurity: missing library fails config compile cleanly',
              rc not in (None, 0) and 'modsecurity' in out and
              'cannot load library' in out, (rc, out[-300:]))
        conf_bad_rules = ('module modsecurity {\n'
                          '    library %s\n'
                          '    rules_file /nonexistent/modsec-rules.conf\n'
                          '}\n' % mocklib)
        p4, c4 = base_conf(extra_global=conf_bad_rules)
        srv = Server(c4, name='modsec-badrules', wait=True, expect_fail=True)
        for _ in range(100):
            if srv.p.poll() is not None:
                break
            time.sleep(0.03)
        out = srv.output()
        rc = srv.p.poll()
        if rc is None:
            srv.stop()
            srv = None
        check('modsecurity: missing rules file fails config compile cleanly',
              rc not in (None, 0) and 'rules' in out,
              (rc, out[-300:]))
    finally:
        if srv is not None:
            try:
                srv.stop()
            except Exception:
                pass


def test_coraza_module():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_coraza.so')):
        skip('coraza module', 'libarremon_mod_coraza.so not built')
        return
    lib = os.environ.get('ARREMON_TEST_CORAZA_LIB') or os.path.join(
        ROOT, 'local', 'third-party-waf', 'prefix', 'lib', 'libcoraza.so')
    if not os.path.exists(lib):
        skip('coraza module', 'libcoraza.so not built (run examples/third-party-waf build script)')
        return
    rules = os.path.join(TMP, 'coraza_rules.conf')
    with open(rules, 'w') as f:
        f.write('SecRuleEngine On\n'
                'SecRequestBodyAccess On\n'
                'SecResponseBodyAccess On\n'
                'SecResponseBodyMimeType text/plain text/html application/json\n'
                'SecRule REQUEST_URI "@contains attack" '
                '"id:1001,phase:1,log,deny,status:403,msg:\'uri attack\'"\n'
                'SecRule ARGS:q "@contains sqli" '
                '"id:1002,phase:2,log,deny,status:403,msg:\'query sqli\'"\n'
                'SecRule REQUEST_BODY "@contains reqbodybad" '
                '"id:1003,phase:2,log,deny,status:403,msg:\'body attack\'"\n'
                'SecRule RESPONSE_BODY "@contains leaksecret" '
                '"id:1004,phase:4,log,deny,status:403,msg:\'response leak\'"\n')
    rules_detect = rules + '.detect'
    with open(rules_detect, 'w') as f:
        f.write(open(rules).read().replace('SecRuleEngine On', 'SecRuleEngine DetectionOnly'))
    bp = free_port()

    def backend(method, path, headers, body):
        if b'leak' in path.encode():
            return 200, {'Content-Type': 'text/plain'}, b'response leaksecret data'
        if method == 'POST':
            return 200, {'Content-Type': 'text/plain'}, b'echo:' + body
        return 200, {'Content-Type': 'text/plain'}, b'clean response'

    start_http_backend(bp, backend)
    audit = os.path.join(TMP, 'coraza-audit.jsonl')
    srv = None
    try:
        mod_block = ('audit_log %s\nmodule coraza {\n'
                     '    library %s\n'
                     '    rules_file %s\n'
                     '    mode block\n'
                     '    allow_path /allowed\n'
                     '}\n' % (audit, lib, rules))
        p, conf = base_conf(
            extra_global=mod_block,
            server_extra=('    metrics_path /metrics\n'
                          '    proxy /api 127.0.0.1:%d\n' % bp))
        srv = Server(conf, name='coraza-block')
        if not wait_port(p):
            check('coraza: block server started', False, srv.output()[-400:])
            return
        st, _h, b = request(p, '/api/ok')
        check('coraza: clean request allowed', st == 200 and b == b'clean response', (st, b))
        st, h, b = request(p, '/api/attack')
        check('coraza: URI rule blocks with 403 + engine/rule headers',
              st == 403 and b == b'Blocked by Coraza\n' and
              h.get('x-waf-engine') == 'Coraza' and h.get('x-waf-rule') == '1001',
              (st, h, b))
        st, h, b = request(p, '/api/q?q=sqli')
        check('coraza: query ARGS rule blocks with 403',
              st == 403 and h.get('x-waf-rule') == '1002', (st, h, b))
        st, h, b = request(p, '/api/echo', method='POST', body=b'reqbodybad',
                           headers={'Content-Type': 'application/x-www-form-urlencoded'})
        check('coraza: request body rule blocks with 403',
              st == 403 and b == b'Blocked by Coraza\n' and h.get('x-waf-rule') == '1003',
              (st, h, b))
        st, h, b = request(p, '/api/leak')
        check('coraza: response body rule blocks with 403',
              st == 403 and b == b'Blocked by Coraza\n' and h.get('x-waf-rule') == '1004',
              (st, h, b))
        st, _h, b = request(p, '/allowed/attack')
        check('coraza: allow_path bypasses inspection', st != 403, (st, b))
        st, _h, mb = request(p, '/metrics')
        txt = mb.decode('utf-8', 'replace')
        vals = {}
        for line in txt.splitlines():
            for metric in ('coraza_requests_total', 'coraza_matches_total',
                           'coraza_blocked_total'):
                full = 'arremon_module_' + metric
                if line.startswith(full):
                    try:
                        vals[metric] = float(line.rsplit(' ', 1)[1])
                    except Exception:
                        pass
        check('coraza: request/match/block metrics registered',
              st == 200 and vals.get('coraza_requests_total', 0) >= 5 and
              vals.get('coraza_matches_total', 0) >= 4 and
              vals.get('coraza_blocked_total', 0) >= 4, vals)
        try:
            lines = [json.loads(x) for x in open(audit) if x.strip()]
        except Exception:
            lines = []
        check('coraza: JSONL audit records matches + blocked intervention with rule id',
              any(e.get('event') == 'coraza_match' and 'id=1002' in e.get('detail', '')
                  for e in lines) and
              any(e.get('event') == 'coraza_match' and 'id=1004' in e.get('detail', '')
                  for e in lines) and
              any(e.get('event') == 'coraza' and 'blocked=1' in e.get('detail', '') and
                  'rule_id=1002' in e.get('detail', '') for e in lines),
              [e.get('event', '') + ':' + e.get('detail', '')[:50] for e in lines[-6:]])
        lj = admin_cmd(srv.sock, 'module list --json')
        try:
            lm = {m.get('name'): m for m in json.loads(lj)}
        except Exception:
            lm = {}
        check('coraza: module list reports active filter',
              any(f.get('name') == 'coraza'
                  for f in lm.get('coraza', {}).get('filters', [])), lj[:400])
        srv.stop()
        srv = None

        audit2 = os.path.join(TMP, 'coraza-detect-audit.jsonl')
        mod_detect = ('audit_log %s\nmodule coraza {\n'
                      '    library %s\n'
                      '    rules_file %s\n'
                      '    mode detect\n'
                      '}\n' % (audit2, lib, rules_detect))
        p2, conf2 = base_conf(
            extra_global=mod_detect,
            server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
        srv = Server(conf2, name='coraza-detect')
        if wait_port(p2):
            st1, _h1, b1 = request(p2, '/api/attack')
            st2, _h2, b2 = request(p2, '/api/leak')
            check('coraza: detect mode logs but does not block',
                  st1 == 200 and st2 == 200 and b'leaksecret' in b2, (st1, b1, st2, b2))
            time.sleep(0.05)
            try:
                lines2 = [json.loads(x) for x in open(audit2) if x.strip()]
            except Exception:
                lines2 = []
            check('coraza: detect mode audit captures matched rules without block event',
                  any(e.get('event') == 'coraza_match' and 'id=1001' in e.get('detail', '')
                      for e in lines2) and
                  any(e.get('event') == 'coraza_match' and 'id=1004' in e.get('detail', '')
                      for e in lines2) and
                  not any(e.get('event') == 'coraza' and 'blocked=1' in e.get('detail', '')
                          for e in lines2),
                  [e.get('event', '') for e in lines2[-4:]])
        else:
            check('coraza: detect server started', False, srv.output()[-300:])
        srv.stop()
        srv = None

        conf_bad = ('module coraza {\n'
                    '    library /nonexistent/libcoraza.so\n'
                    '    rules_file %s\n'
                    '}\n' % rules)
        p3, c3 = base_conf(extra_global=conf_bad)
        srv = Server(c3, name='coraza-badlib', wait=True, expect_fail=True)
        for _ in range(100):
            if srv.p.poll() is not None:
                break
            time.sleep(0.03)
        out = srv.output()
        rc = srv.p.poll()
        if rc is None:
            srv.stop()
            srv = None
        check('coraza: missing library fails config compile cleanly',
              rc not in (None, 0) and 'coraza' in out and 'cannot load library' in out,
              (rc, out[-300:]))
    finally:
        if srv is not None:
            try:
                srv.stop()
            except Exception:
                pass


def test_extproc():
    bp = free_port()
    start_http_backend(bp, echo_handler)

    def auth_handler(method, path, headers, body):
        auth = headers.get('Authorization', '')
        uri = headers.get('X-Original-URI', '')
        if auth == 'Bearer slow':
            time.sleep(0.35)
            return 200, {'X-User': 'slowpoke'}, b'ok'
        if auth == 'Bearer good':
            return 200, {'X-User': 'alice'}, b'ok'
        if auth == 'Bearer forbid':
            return 403, {'Content-Type': 'text/plain', 'WWW-Authenticate': 'Bearer error="forbidden"'}, b'denied by sidecar'
        return 401, {'Content-Type': 'text/plain', 'WWW-Authenticate': 'Bearer realm="auth"'}, b'login required'
    ap = free_port()
    start_http_backend(ap, auth_handler)
    mod = '''module extproc {
    url http://127.0.0.1:%d/auth
    timeout_ms 2000
    fail_open 0
    copy_header Authorization X-User
    allow_path /health
}
''' % ap
    p, conf = base_conf(extra_global=mod,
                        server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srv = Server(conf, name='extproc')
    if not wait_port(p):
        check('extproc: server started', False, srv.output()[-300:])
        return
    st, h, b = request(p, '/api/echo', headers={'Authorization': 'Bearer good'})
    check('extproc: allow copies auth response header upstream',
          st == 200 and b'user2=alice' in b, (st, b))
    st, h, b = request(p, '/api/echo', headers={'Authorization': 'Bearer forbid'})
    check('extproc: deny forwards status/header/body',
          st == 403 and h.get('www-authenticate') == 'Bearer error="forbidden"' and b == b'denied by sidecar',
          (st, h, b))
    st, h, b = request(p, '/api/echo')
    check('extproc: 401 challenge returned', st == 401 and 'Bearer' in h.get('www-authenticate', ''), (st, h))
    # Slow auth sidecar must not block the worker event loop.
    slow_res = {}
    def slow_auth_req():
        t0 = time.time()
        st0, h0, b0 = request(p, '/api/echo', headers={'Authorization': 'Bearer slow'})
        slow_res['v'] = (st0, b0, time.time() - t0)
    th = threading.Thread(target=slow_auth_req)
    th.start()
    time.sleep(0.06)
    t1 = time.time()
    stf, hf, bf = request(p, '/health')
    fast_elapsed = time.time() - t1
    th.join()
    check('extproc: slow auth sidecar does not block event loop',
          stf in (200, 404) and fast_elapsed < 0.15 and
          slow_res.get('v', (0, b'', 0))[0] == 200 and
          b'slowpoke' in slow_res.get('v', (0, b'', 0))[1] and
          slow_res.get('v', (0, b'', 0))[2] >= 0.3,
          (stf, fast_elapsed, slow_res))
    # fail-closed when auth backend is down
    deadp = free_port()
    mod2 = mod.replace('127.0.0.1:%d/auth' % ap, '127.0.0.1:%d/auth' % deadp)
    p2, conf2 = base_conf(extra_global=mod2,
                          server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srv2 = Server(conf2, name='extprocdead')
    if wait_port(p2):
        st, h, b = request(p2, '/api/echo', headers={'Authorization': 'Bearer good'})
        check('extproc: fail_closed on unavailable auth service', st == 502, (st, b))
        srv2.stop()
    else:
        check('extproc: fail-closed server started', False)
    srv.stop()


def test_pkcs11():
    softhsm = shutil.which('softhsm2-util')
    tool = shutil.which('pkcs11-tool')
    lib = '/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so'
    if not (softhsm and tool and os.path.exists(lib)):
        skip('pkcs11', 'SoftHSM2/pkcs11-tool not available')
        return
    hsm_dir = os.path.join(TMP, 'hsm')
    tok_dir = os.path.join(hsm_dir, 'tokens')
    os.makedirs(tok_dir, exist_ok=True)
    conf_path = os.path.join(hsm_dir, 'softhsm2.conf')
    open(conf_path, 'w').write('directories.tokendir = %s\nobjectstore.backend = file\nlog.level = ERROR\n' % tok_dir)
    env = dict(os.environ)
    env['SOFTHSM2_CONF'] = conf_path
    r = subprocess.run([softhsm, '--init-token', '--slot', '0', '--label', 'arremon',
                        '--pin', '1234', '--so-pin', '1234'], env=env, capture_output=True, text=True)
    if r.returncode != 0:
        skip('pkcs11', 'token init failed: ' + r.stderr[:100])
        return
    r = subprocess.run([tool, '--module', lib, '--token-label', 'arremon', '--login',
                        '--pin', '1234', '--keypairgen', '--key-type', 'rsa:2048',
                        '--id', '01', '--label', 'web-key'], env=env, capture_output=True, text=True)
    if r.returncode != 0:
        skip('pkcs11', 'keygen failed: ' + r.stderr[:100])
        return
    mod = '''module pkcs11 {
    library %s
    token arremon
    pin 1234
}
''' % lib
    p, conf = base_conf(extra_global=mod)
    srv = Server(conf, env_extra={'SOFTHSM2_CONF': conf_path}, name='pkcs11')
    if not wait_port(p):
        check('pkcs11: server started', False, srv.output()[-300:])
        return
    out = admin_cmd(srv.sock, 'crypto sign pkcs11 pkcs11:object=web-key RS256 hello-arremon')
    sig = out[3:].strip() if out.startswith('OK ') else ''
    check('pkcs11: SoftHSM RSA signature via crypto provider', len(sig) == 512, out[:120])
    if sig:
        v = admin_cmd(srv.sock, 'crypto verify pkcs11 pkcs11:object=web-key RS256 hello-arremon ' + sig)
        check('pkcs11: SoftHSM verify accepts signature', v.startswith('OK verified'), v[:120])
        v = admin_cmd(srv.sock, 'crypto verify pkcs11 pkcs11:object=web-key RS256 hello-other ' + sig)
        check('pkcs11: verify rejects tampered data', v.startswith('ERR'), v[:120])
    lst = admin_cmd(srv.sock, 'module list')
    check('pkcs11: module list shows crypto provider', 'pkcs11' in lst and 'crypto pkcs11' in lst, lst)
    kg = admin_cmd(srv.sock, 'crypto keygen pkcs11 pkcs11:token=arremon;id=05;label=gen-ec EC-P256')
    check('pkcs11: keygen creates EC-P256 key pair by token/id URI', kg.startswith('OK '), kg[:120])
    pk = admin_cmd(srv.sock, 'crypto public-key pkcs11 pkcs11:token=arremon;id=05')
    pkhex = pk[3:].strip() if pk.startswith('OK ') else ''
    check('pkcs11: public-key exports DER SPKI for generated EC key',
          len(pkhex) == 182 and pkhex.startswith('3059301306072a8648ce3d020106082a8648ce3d030107'), pk[:120])
    esig = admin_cmd(srv.sock, 'crypto sign pkcs11 pkcs11:token=arremon;id=05 ES256 hello-arremon')
    esighex = esig[3:].strip() if esig.startswith('OK ') else ''
    check('pkcs11: ES256 sign with generated HSM key', len(esighex) == 128, esig[:120])
    if esighex:
        ev = admin_cmd(srv.sock, 'crypto verify pkcs11 pkcs11:token=arremon;id=05 ES256 hello-arremon ' + esighex)
        check('pkcs11: ES256 verify accepts generated-key signature', ev.startswith('OK verified'), ev[:120])
        ev2 = admin_cmd(srv.sock, 'crypto verify pkcs11 pkcs11:token=arremon;id=05 ES256 hello-other ' + esighex)
        check('pkcs11: ES256 verify rejects tampered data', ev2.startswith('ERR'), ev2[:120])
    srv.stop()
    # TLS external key (PKCS#11 EC private key) on OpenSSL builds.
    feats = subprocess.run([WS, '--tls-features'], capture_output=True, text=True).stdout
    if 'backend=OpenSSL' not in feats:
        skip('pkcs11: TLS external EC key handshake', 'requires an OpenSSL build of Arremon')
        return
    tlsdir = os.path.join(TMP, 'hsm-tls')
    os.makedirs(tlsdir, exist_ok=True)
    ec_key = os.path.join(tlsdir, 'ec.key')
    ec_crt = os.path.join(tlsdir, 'ec.crt')
    ec_der = os.path.join(tlsdir, 'ec.der')
    ossl = '/usr/bin/openssl' if os.path.exists('/usr/bin/openssl') else shutil.which('openssl')
    r1 = subprocess.run([ossl, 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', ec_key],
                        capture_output=True, text=True)
    r2 = subprocess.run([ossl, 'req', '-x509', '-new', '-key', ec_key, '-out', ec_crt, '-days', '2',
                         '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'],
                        capture_output=True, text=True)
    r3 = subprocess.run([ossl, 'pkcs8', '-topk8', '-nocrypt', '-in', ec_key, '-outform', 'DER', '-out', ec_der],
                        capture_output=True, text=True)
    r4 = subprocess.run([tool, '--module', lib, '--token-label', 'arremon', '--login', '--pin', '1234',
                         '--write-object', ec_der, '--type', 'privkey', '--id', '02', '--label', 'ec-tls'],
                        env=env, capture_output=True, text=True)
    if r1.returncode or r2.returncode or r3.returncode or r4.returncode:
        check('pkcs11: import EC key for TLS offload', False,
              (r1.stderr + r2.stderr + r3.stderr + r4.stderr)[:200])
        return
    tp = free_port()
    tconf = 'workers 1\n'
    tconf += 'admin_listen @ADMIN@\n'
    tconf += 'module_dir %s\n' % MOD_DIR
    tconf += 'module pkcs11 {\n    library %s\n    token arremon\n    pin 1234\n}\n' % lib
    tconf += 'server {\n'
    tconf += '    tls_listen 127.0.0.1:%d\n' % tp
    tconf += '    server_name localhost\n'
    tconf += '    tls_cert %s\n' % ec_crt
    tconf += '    tls_key pkcs11:object=ec-tls\n'
    tconf += '    root %s/static\n' % ROOT
    tconf += '}\n'
    tsrv = Server(tconf, env_extra={'SOFTHSM2_CONF': conf_path}, name='pkcs11tls')
    ok = False
    for _ in range(40):
        try:
            st, h, b = request(tp, '/', tls=True, timeout=1)
            ok = (st == 200 and (b'Arremon' in b or b'<!DOCTYPE html>' in b))
            if ok:
                break
        except Exception:
            time.sleep(0.05)
    check('pkcs11: TLS handshake signs with EC key held in SoftHSM (no key file)',
          ok, tsrv.output()[-300:])
    tsrv.stop()
    # RSA external TLS key (TLS 1.2 PKCS#1/PSS and TLS 1.3 PSS handshakes).
    rsa_key = os.path.join(tlsdir, 'rsa.key')
    rsa_crt = os.path.join(tlsdir, 'rsa.crt')
    rsa_der = os.path.join(tlsdir, 'rsa.der')
    r1 = subprocess.run([ossl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                         '-keyout', rsa_key, '-out', rsa_crt, '-days', '2',
                         '-subj', '/CN=localhost',
                         '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'],
                        capture_output=True, text=True)
    r2 = subprocess.run([ossl, 'pkcs8', '-topk8', '-nocrypt', '-in', rsa_key,
                         '-outform', 'DER', '-out', rsa_der],
                        capture_output=True, text=True)
    r3 = subprocess.run([tool, '--module', lib, '--token-label', 'arremon', '--login',
                         '--pin', '1234', '--write-object', rsa_der, '--type', 'privkey',
                         '--id', '04', '--label', 'rsa-tls'],
                        env=env, capture_output=True, text=True)
    if r1.returncode or r2.returncode or r3.returncode:
        check('pkcs11: import RSA key for TLS offload', False,
              (r1.stderr + r2.stderr + r3.stderr)[:200])
        return
    trp = free_port()
    trconf = 'workers 1\nadmin_listen @ADMIN@\nmodule_dir %s\n' % MOD_DIR
    trconf += 'module pkcs11 {\n    library %s\n    token arremon\n    pin 1234\n}\n' % lib
    trconf += 'server {\n    tls_listen 127.0.0.1:%d\n' % trp
    trconf += '    server_name localhost\n    tls_cert %s\n' % rsa_crt
    trconf += '    tls_key pkcs11:object=rsa-tls\n    root %s/static\n}\n' % ROOT
    trsrv = Server(trconf, env_extra={'SOFTHSM2_CONF': conf_path}, name='pkcs11tlsrsa')
    if not wait_port(trp):
        check('pkcs11: RSA TLS server started', False, trsrv.output()[-300:])
        trsrv.stop()
        return
    def rsa_tls_get(ver):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ver
        ctx.maximum_version = ver
        c = http.client.HTTPSConnection('127.0.0.1', trp, timeout=4, context=ctx)
        try:
            c.request('GET', '/')
            r = c.getresponse()
            b = r.read()
            return r.status, b
        finally:
            c.close()
    try:
        st12, b12 = rsa_tls_get(ssl.TLSVersion.TLSv1_2)
        st13, b13 = rsa_tls_get(ssl.TLSVersion.TLSv1_3)
        check('pkcs11: TLS 1.2+1.3 handshake signs with RSA key in SoftHSM',
              st12 == 200 and st13 == 200 and b'<!DOCTYPE html>' in b12 and
              b'<!DOCTYPE html>' in b13, (st12, st13, trsrv.output()[-200:]))
    except Exception as e:
        check('pkcs11: TLS 1.2+1.3 handshake signs with RSA key in SoftHSM',
              False, repr(e))
    trsrv.stop()


def test_tls_offload_ktls():
    feats = subprocess.run([WS, '--tls-features'], capture_output=True,
                           text=True).stdout
    ossl = '/usr/bin/openssl' if os.path.exists('/usr/bin/openssl') else shutil.which('openssl')
    cert, key = make_self_signed()

    def tls_get(port, path='/', version=None, timeout=4.0, keep=None):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        if version is not None:
            ctx.minimum_version = version
            ctx.maximum_version = version
        if keep is not None:
            c = http.client.HTTPSConnection('127.0.0.1', port, timeout=timeout, context=ctx)
            try:
                c.request('GET', path)
                r = c.getresponse(); b = r.read()
                return r.status, b, c
            except Exception:
                c.close()
                raise
        c = http.client.HTTPSConnection('127.0.0.1', port, timeout=timeout, context=ctx)
        try:
            c.request('GET', path)
            r = c.getresponse()
            return r.status, r.read()
        finally:
            c.close()

    # --- kTLS option: real kernel TLS when OpenSSL advertises it, otherwise
    # clean userspace-TLS fallback on the same config. ---
    kd = os.path.join(TMP, 'ktls')
    os.makedirs(os.path.join(kd, 'root'), exist_ok=True)
    big = os.urandom(1024 * 1024 + 123)
    open(os.path.join(kd, 'root', 'big.bin'), 'wb').write(big)
    open(os.path.join(kd, 'root', 'index.html'), 'wb').write(b'<html>ktls-ok</html>\n')
    kp = free_port()
    kconf = '''workers 1
admin_listen @ADMIN@
tls_ktls 1
server {
    tls_listen 127.0.0.1:%d
    server_name localhost
    tls_cert %s
    tls_key %s
    root %s
}\n''' % (kp, cert, key, os.path.join(kd, 'root'))
    ksrv = Server(kconf, name='ktls')
    try:
        if not wait_port(kp):
            check('ktls: server started', False, ksrv.output()[-300:])
        else:
            st, body = tls_get(kp, '/big.bin', timeout=10)
            sha_ok = hashlib.sha256(body).hexdigest() == hashlib.sha256(big).hexdigest()
            st2, body2 = tls_get(kp, '/')
            check('ktls: tls_ktls 1 serves small + large static files with intact bytes',
                  st == 200 and sha_ok and st2 == 200 and b'ktls-ok' in body2,
                  (st, len(body), st2, body2[:60], ksrv.output()[-200:]))
            # keep-alive over the kTLS/direct socket BIO path
            try:
                st3, b3, conn = tls_get(kp, '/', keep=True)
                conn.request('GET', '/')
                r4 = conn.getresponse(); b4 = r4.read(); conn.close()
                check('ktls: keep-alive requests work after TLS setup',
                      st3 == 200 and r4.status == 200 and b'ktls-ok' in b3 and b'ktls-ok' in b4,
                      (st3, r4.status, b3[:30], b4[:30]))
            except Exception as e:
                check('ktls: keep-alive requests work after TLS setup', False, repr(e))
            check('ktls: --tls-features reports ktls capability',
                  ('ktls=1' in feats) or ('ktls=0' in feats), feats.strip())
            if 'ktls=1' in feats and os.path.exists('/proc/net/tls_stat'):
                def tls_tx():
                    for line in open('/proc/net/tls_stat'):
                        if line.startswith('TlsTxSw'):
                            return int(line.split()[1])
                    return 0
                before = tls_tx()
                st5, _ = tls_get(kp, '/big.bin', timeout=10)
                after = tls_tx()
                check('ktls: kernel TLS TX offload active on supported build/kernel',
                      st5 == 200 and after > before, (before, after, st5))
            else:
                check('ktls: unsupported build/kernel falls back cleanly to userspace TLS',
                      st == 200 and st2 == 200, feats.strip())
    finally:
        ksrv.stop()

    # --- External-key handshake offload: a slow generic crypto provider must
    # not block other connections on the same worker. ---
    if 'offload=1' not in feats or 'backend=OpenSSL' not in feats:
        skip('tls offload: external-key handshake offload', 'requires an OpenSSL build')
        return
    if not ossl or not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_test_crypto.so')):
        skip('tls offload: external-key handshake offload', 'openssl/test_crypto module unavailable')
        return
    od = os.path.join(TMP, 'tlsoffload')
    os.makedirs(od, exist_ok=True)
    ec_key = os.path.join(od, 'ec.key')
    ec_crt = os.path.join(od, 'ec.crt')
    r = subprocess.run([ossl, 'req', '-x509', '-newkey', 'ec',
                        '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
                        '-keyout', ec_key, '-out', ec_crt, '-days', '2',
                        '-subj', '/CN=localhost',
                        '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'],
                       capture_output=True, text=True)
    if r.returncode:
        skip('tls offload: external-key handshake offload', 'openssl EC keygen failed')
        return
    plain_p = free_port()
    tls_p = free_port()
    oconf = '''workers 1
admin_listen @ADMIN@
module_dir %s
tls_handshake_offload auto
offload_threads 2
module test_crypto {
    key_file %s
    delay_ms 250
}
server {
    listen 127.0.0.1:%d
    tls_listen 127.0.0.1:%d
    server_name localhost
    tls_cert %s
    tls_key provider:testcrypto:key1
    root %s/static
    header_timeout 5
}\n''' % (MOD_DIR, ec_key, plain_p, tls_p, ec_crt, ROOT)
    osrv = Server(oconf, name='tlsoffload')
    try:
        if not wait_port(plain_p):
            check('tls offload: server started', False, osrv.output()[-300:])
            return
        slow = {}

        def slow_tls():
            t0 = time.time()
            try:
                st, b = tls_get(tls_p, '/', timeout=5)
                slow['v'] = (st, b, time.time() - t0)
            except Exception as e:
                slow['v'] = ('ERR', repr(e), time.time() - t0)

        th = threading.Thread(target=slow_tls)
        th.start()
        time.sleep(0.05)
        t1 = time.time()
        stf, hf, bf = request(plain_p, '/')
        fast_elapsed = time.time() - t1
        th.join()
        sv = slow.get('v', (0, b'', 0))
        check('tls offload: slow HSM sign does not block event loop',
              stf == 200 and fast_elapsed < 0.12 and sv[0] == 200 and
              (b'Arremon' in sv[1] or b'<!DOCTYPE html>' in sv[1]) and sv[2] >= 0.20,
              (stf, round(fast_elapsed, 3), sv[0], round(sv[2], 3), sv[1][:40]))
        # TLS 1.2 and 1.3 external-key handshakes both complete through the
        # memory-BIO offload + queue-BIO handoff path.
        try:
            s12, b12 = tls_get(tls_p, '/', version=ssl.TLSVersion.TLSv1_2, timeout=5)
            s13, b13 = tls_get(tls_p, '/', version=ssl.TLSVersion.TLSv1_3, timeout=5)
            check('tls offload: external-key TLS 1.2 and TLS 1.3 handshakes succeed',
                  s12 == 200 and s13 == 200 and len(b12) > 100 and len(b13) > 100,
                  (s12, s13, len(b12), len(b13)))
        except Exception as e:
            check('tls offload: external-key TLS 1.2 and TLS 1.3 handshakes succeed',
                  False, repr(e))
        # Keep-alive after switching from memory BIOs to the record BIO.
        try:
            st3, b3, conn = tls_get(tls_p, '/', keep=True, timeout=5)
            conn.request('GET', '/')
            r4 = conn.getresponse(); b4 = r4.read(); conn.close()
            check('tls offload: keep-alive works after offloaded handshake',
                  st3 == 200 and r4.status == 200 and len(b3) > 100 and len(b4) > 100,
                  (st3, r4.status))
        except Exception as e:
            check('tls offload: keep-alive works after offloaded handshake', False, repr(e))
    finally:
        osrv.stop()

    # --- Handshake timeout: when the provider stalls past header_timeout,
    # the event loop closes the TLS connection yet keeps serving other traffic
    # while the offload worker is still blocked; late completion is discarded. ---
    p2 = free_port()
    tp2 = free_port()
    tconf = '''workers 1
admin_listen @ADMIN@
module_dir %s
tls_handshake_offload auto
offload_threads 2
module test_crypto {
    key_file %s
    delay_ms 1500
}
server {
    listen 127.0.0.1:%d
    tls_listen 127.0.0.1:%d
    server_name localhost
    tls_cert %s
    tls_key provider:testcrypto:key1
    root %s/static
    header_timeout 1
}\n''' % (MOD_DIR, ec_key, p2, tp2, ec_crt, ROOT)
    tsrv = Server(tconf, name='tlsoffloadtimeout')
    try:
        if not wait_port(p2):
            check('tls offload: timeout server started', False, tsrv.output()[-300:])
        else:
            res = {}
            def timed_tls():
                t0 = time.time()
                try:
                    st, b = tls_get(tp2, '/', timeout=4)
                    res['v'] = ('ok', st, time.time() - t0)
                except Exception as e:
                    res['v'] = ('err', type(e).__name__, time.time() - t0)
            th = threading.Thread(target=timed_tls)
            th.start()
            time.sleep(0.08)
            t1 = time.time()
            stf, hf, bf = request(p2, '/')
            fast_elapsed = time.time() - t1
            th.join()
            rv = res.get('v', ('none', 0, 0))
            time.sleep(0.05)
            st_after, h_after, b_after = request(p2, '/')
            check('tls offload: handshake timeout closes stalled TLS but loop stays responsive',
                  stf == 200 and fast_elapsed < 0.12 and rv[0] == 'err' and
                  rv[2] < 2.2 and st_after == 200 and tsrv.p.poll() is None,
                  (stf, round(fast_elapsed, 3), rv, st_after, tsrv.p.poll()))
    finally:
        tsrv.stop()
        time.sleep(1.1)  # let the stalled fixture job finish/discard cleanup

    # --- Explicit off (inline) mode still works as a fallback, and config
    # dump preserves the new directives. ---
    p3 = free_port()
    tp3 = free_port()
    fconf = '''workers 1
admin_listen @ADMIN@
module_dir %s
tls_handshake_offload 0
offload_threads 1
tls_ktls 0
module test_crypto {
    key_file %s
    delay_ms 40
}
server {
    listen 127.0.0.1:%d
    tls_listen 127.0.0.1:%d
    server_name localhost
    tls_cert %s
    tls_key provider:testcrypto:key1
    root %s/static
}\n''' % (MOD_DIR, ec_key, p3, tp3, ec_crt, ROOT)
    fsrv = Server(fconf, name='tlsoffloadsync')
    try:
        if not wait_port(p3):
            check('tls offload: inline fallback server started', False, fsrv.output()[-300:])
        else:
            st, b = tls_get(tp3, '/', timeout=4)
            check('tls offload: mode 0 falls back to inline external-key handshake',
                  st == 200 and len(b) > 100, (st, len(b)))
    finally:
        fsrv.stop()
    dump = subprocess.run([WS, '-T', fsrv.conf], capture_output=True, text=True)
    check('tls offload: dump-config preserves offload/ktls directives',
          dump.returncode == 0 and 'tls_handshake_offload 0' in dump.stdout and
          'offload_threads 1' in dump.stdout and 'tls_ktls 0' in dump.stdout,
          (dump.returncode, dump.stdout[:200], dump.stderr[:120]))


def test_http2_module_client():
    try:
        import h2  # noqa: F401
        import h2_module_server
    except ImportError:
        skip('http2 module client', 'python h2 package not installed')
        return
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_test_http_client.so')):
        check('http2 client: fixture module built', False)
        return
    import re
    BIG = bytes(((i * 31 + 7) & 0xff) for i in range(524288 + 123))
    big_sha = hashlib.sha256(BIG).hexdigest()
    h2srv = h2_module_server.Server(port=0)
    started = []

    def jd(port, path, method='GET', body=None, headers=None, timeout=8):
        st, h, b = request(port, path, method=method, body=body,
                           headers=headers or {}, timeout=timeout)
        try:
            d = json.loads(b.decode())
        except Exception:
            d = {'ok': 0, 'raw': b[:200].decode('latin1')}
        return st, d

    def start_fix(name, url, extra=''):
        mod = 'module test_http_client {\n    url %s\n    prefix /client\n%s}\n' \
              % (url, extra)
        p, conf = base_conf(extra_global=mod)
        srv = Server(conf, name=name)
        started.append(srv)
        if not wait_port(p):
            check('http2 client: %s fixture started' % name, False,
                  srv.output()[-300:])
            return None
        return p

    try:
        # ---------------- h2c: pooling, HPACK, upload/download flow control,
        # GOAWAY retirement, stale pooled connection retry and RST handling ----
        u = 'h2c://127.0.0.1:%d' % h2srv.port
        p = start_fix('h2cclient', u, '    timeout_ms 6000\n')
        if p is None:
            return

        def cid_sid(text):
            m = re.search(r'conn=(\d+) sid=(\d+)', text)
            return (int(m.group(1)), int(m.group(2))) if m else (-1, -1)

        st, d = jd(p, '/client/echo', headers={'X-Test-Header': 'h2c-one'})
        txt1 = bytes.fromhex(d.get('body_hex', '')).decode('latin1') if d.get('ok') else ''
        cid1, sid1 = cid_sid(txt1)
        check('http2 client: h2c GET echo response and request header encoding',
              st == 200 and d.get('ok') == 1 and d.get('status') == 200 and
              d.get('error') == '' and 'x-h2-server: yes' in d.get('headers', '') and
              'method=GET path=/echo body= hdr=h2c-one' in txt1 and
              cid1 == 1 and sid1 == 1,
              (st, d.get('error'), txt1, d.get('headers', '')[:160]))
        st, d = jd(p, '/client/echo', headers={'X-Test-Header': 'h2c-two'})
        txt2 = bytes.fromhex(d.get('body_hex', '')).decode('latin1') if d.get('ok') else ''
        cid2, sid2 = cid_sid(txt2)
        check('http2 client: pooled connection reused with next odd stream id',
              st == 200 and d.get('ok') == 1 and cid2 == cid1 and sid2 == 3 and
              'hdr=h2c-two' in txt2,
              (cid1, sid1, cid2, sid2, d.get('error'), txt2))

        up = bytes(((i * 17 + 3) & 0xff) for i in range(300000))
        st, d = jd(p, '/client/upload', method='POST', body=up,
                   headers={'X-Test-Header': 'bigup'}, timeout=15)
        up_txt = bytes.fromhex(d.get('body_hex', '')).decode('latin1') if d.get('ok') else ''
        check('http2 client: 300 KiB streamed POST respects flow control',
              st == 200 and d.get('ok') == 1 and
              ('len=300000 sha=%s hdr=bigup' % hashlib.sha256(up).hexdigest()) in up_txt,
              (st, d.get('error'), up_txt[:160]))

        st, d = jd(p, '/client/big', timeout=15)
        check('http2 client: 512 KiB response flow control / WINDOW_UPDATE + hash',
              st == 200 and d.get('ok') == 1 and d.get('body_len') == len(BIG) and
              d.get('sha256') == big_sha,
              (st, d.get('error'), d.get('body_len'), d.get('sha256'), big_sha))

        st, d = jd(p, '/client/shrink')
        shrink_txt = bytes.fromhex(d.get('body_hex', '')).decode('latin1') if d.get('ok') else ''
        st2, d2 = jd(p, '/client/echo', headers={'X-Test-Header': 'after-shrink'})
        shrink2 = bytes.fromhex(d2.get('body_hex', '')).decode('latin1') if d2.get('ok') else ''
        st3, d3 = jd(p, '/client/grow')
        st4, d4 = jd(p, '/client/echo', headers={'X-Test-Header': 'after-grow'})
        grow2 = bytes.fromhex(d4.get('body_hex', '')).decode('latin1') if d4.get('ok') else ''
        check('http2 client: SETTINGS HEADER_TABLE_SIZE shrink/grow emits dynamic table updates',
              st == 200 and d.get('ok') == 1 and 'table-change /shrink' in shrink_txt and
              st2 == 200 and d2.get('ok') == 1 and 'hdr=after-shrink' in shrink2 and
              st3 == 200 and d3.get('ok') == 1 and
              st4 == 200 and d4.get('ok') == 1 and 'hdr=after-grow' in grow2,
              (st, d.get('error'), shrink_txt[:80], st2, d2.get('error'),
               st3, d3.get('error'), st4, d4.get('error'), grow2[:80]))

        st, d = jd(p, '/client/goaway')
        gw = bytes.fromhex(d.get('body_hex', '')).decode('latin1') if d.get('ok') else ''
        st2, d2 = jd(p, '/client/echo', headers={'X-Test-Header': 'after-goaway'})
        txt_g = bytes.fromhex(d2.get('body_hex', '')).decode('latin1') if d2.get('ok') else ''
        cidg, sidg = cid_sid(txt_g)
        check('http2 client: GOAWAY response completes and next call opens a new connection',
              st == 200 and d.get('ok') == 1 and 'goaway-response' in gw and
              st2 == 200 and d2.get('ok') == 1 and cidg > cid1 and sidg == 1 and
              'hdr=after-goaway' in txt_g and h2srv.conns >= 2,
              (st, d.get('error'), gw, st2, d2.get('error'), cidg, sidg, h2srv.conns))

        st, d = jd(p, '/client/close')
        time.sleep(0.15)
        st2, d2 = jd(p, '/client/echo', headers={'X-Test-Header': 'after-close'})
        txt_c = bytes.fromhex(d2.get('body_hex', '')).decode('latin1') if d2.get('ok') else ''
        check('http2 client: stale pooled connection failure retries on a fresh connection',
              st == 200 and d.get('ok') == 1 and st2 == 200 and d2.get('ok') == 1 and
              'hdr=after-close' in txt_c,
              (st, d.get('error'), st2, d2.get('error'), txt_c[:120]))

        st, d = jd(p, '/client/reset')
        st2, d2 = jd(p, '/client/echo', headers={'X-Test-Header': 'after-reset'})
        txt_r = bytes.fromhex(d2.get('body_hex', '')).decode('latin1') if d2.get('ok') else ''
        check('http2 client: RST_STREAM returns an error and connection recovers',
              st == 200 and d.get('ok') == 0 and 'reset' in d.get('error', '').lower() and
              st2 == 200 and d2.get('ok') == 1 and 'hdr=after-reset' in txt_r,
              (st, d.get('error'), st2, d2.get('error'), txt_r[:120]))

        # http:// URL upgraded via MF_HTTP_FLAG_HTTP2 must use h2c prior knowledge.
        pf = start_fix('h2flag', 'http://127.0.0.1:%d' % h2srv.port,
                       '    http2 1\n    timeout_ms 5000\n')
        if pf is not None:
            st, d = jd(pf, '/client/echo', headers={'X-Test-Header': 'flag'})
            txt_f = bytes.fromhex(d.get('body_hex', '')).decode('latin1') if d.get('ok') else ''
            check('http2 client: MF_HTTP_FLAG_HTTP2 upgrades http:// to h2c',
                  st == 200 and d.get('ok') == 1 and d.get('status') == 200 and
                  'hdr=flag' in txt_f, (st, d.get('error'), txt_f[:120]))

        # ---------------- streaming callbacks + trailers ----
        ps = start_fix('h2streamclient', u,
                       '    timeout_ms 6000\n    streaming 1\n')
        if ps is not None:
            st, d = jd(ps, '/client/stream')
            stream_body = bytes.fromhex(d.get('stream_hex', ''))
            check('http2 client: streaming on_body callbacks and trailers',
                  st == 200 and d.get('ok') == 1 and d.get('status') == 200 and
                  d.get('body_len') == 0 and d.get('stream_chunks') == 3 and
                  stream_body == b'stream-part-one;stream-part-two;stream-part-three' and
                  'x-h2-trailer: stream-done' in d.get('trailers', '') and
                  d.get('headers_count') == 2 and
                  d.get('events', '').startswith('SH') and
                  'B' in d.get('events', '') and d.get('events', '').endswith('T'),
                  (st, d.get('error'), d.get('events'), d.get('stream_chunks'),
                   stream_body, d.get('trailers'), d.get('headers_count')))
            st, d = jd(ps, '/client/big', timeout=15)
            check('http2 client: streamed 512 KiB body hash and chunked flow control',
                  st == 200 and d.get('ok') == 1 and d.get('stream_chunks', 0) >= 2 and
                  d.get('stream_bytes') == len(BIG) and d.get('sha256') == big_sha and
                  bytes.fromhex(d.get('stream_hex', '')) == BIG[:4096],
                  (st, d.get('error'), d.get('stream_chunks'), d.get('stream_bytes'),
                   d.get('sha256'), big_sha))

        # ---------------- cancellation, callback abort and timeout ----
        pc = start_fix('h2cancel', u,
                       '    timeout_ms 5000\n    streaming 1\n    cancel_ms 120\n')
        if pc is not None:
            t0 = time.time()
            st, d = jd(pc, '/client/hang', timeout=6)
            el = time.time() - t0
            ok_cancel = (st == 200 and d.get('ok') == 0 and
                         'cancelled' in d.get('error', '') and
                         d.get('cancel_triggered') == 1 and 0.08 <= el < 2.0 and
                         d.get('events', '').startswith('SH'))
            check('http2 client: cancel_flag aborts an in-flight response promptly',
                  ok_cancel, (st, d.get('error'), d.get('cancel_triggered'),
                              round(el, 3), d.get('events')))
        pf2 = start_fix('h2failcb', u,
                        '    timeout_ms 5000\n    streaming 1\n    fail_after_bytes 8\n')
        if pf2 is not None:
            st, d = jd(pf2, '/client/stream')
            check('http2 client: on_body non-zero return aborts and resets stream',
                  st == 200 and d.get('ok') == 0 and
                  'callback' in d.get('error', '') and d.get('fail_hit') == 1 and
                  d.get('events', '').startswith('SHB'),
                  (st, d.get('error'), d.get('fail_hit'), d.get('events')))
        pt = start_fix('h2timeout', u, '    timeout_ms 180\n')
        if pt is not None:
            t0 = time.time()
            st, d = jd(pt, '/client/hang', timeout=6)
            el = time.time() - t0
            st_ok, h_ok, b_ok = request(pt, '/', timeout=3)
            check('http2 client: timeout_ms fails a stalled response and server stays healthy',
                  st == 200 and d.get('ok') == 0 and
                  'timeout' in d.get('error', '') and el < 1.5 and
                  st_ok == 200,
                  (st, d.get('error'), round(el, 3), st_ok))

        # ---------------- TLS ALPN h2 with CA verification and pooling ----
        ossl = '/usr/bin/openssl' if os.path.exists('/usr/bin/openssl') else shutil.which('openssl')
        if not ossl:
            skip('http2 client: TLS ALPN h2', 'openssl CLI missing')
            return
        td = os.path.join(TMP, 'h2client-tls')
        os.makedirs(td, exist_ok=True)
        ca_key = os.path.join(td, 'ca.key'); ca_crt = os.path.join(td, 'ca.crt')
        sv_key = os.path.join(td, 'srv.key'); sv_csr = os.path.join(td, 'srv.csr')
        sv_crt = os.path.join(td, 'srv.crt'); ext = os.path.join(td, 'ext.cnf')
        open(ext, 'w').write('subjectAltName=DNS:localhost,IP:127.0.0.1\n')
        r1 = subprocess.run([ossl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                             '-keyout', ca_key, '-out', ca_crt, '-days', '2',
                             '-subj', '/CN=ArremonH2TestCA'], capture_output=True)
        r2 = subprocess.run([ossl, 'req', '-newkey', 'rsa:2048', '-nodes',
                             '-keyout', sv_key, '-out', sv_csr, '-subj', '/CN=localhost'],
                            capture_output=True)
        r3 = subprocess.run([ossl, 'x509', '-req', '-in', sv_csr, '-CA', ca_crt,
                             '-CAkey', ca_key, '-CAcreateserial', '-out', sv_crt,
                             '-days', '2', '-extfile', ext], capture_output=True)
        if r1.returncode or r2.returncode or r3.returncode:
            skip('http2 client: TLS ALPN h2', 'openssl test cert generation failed')
            return
        tls_srv = h2_module_server.Server(port=0, tls=True, cert=sv_crt, key=sv_key)
        try:
            turl = 'h2://127.0.0.1:%d' % tls_srv.port
            ptls = start_fix('h2tlsclient', turl,
                             '    timeout_ms 5000\n    ca_file %s\n' % ca_crt)
            if ptls is not None:
                st, d = jd(ptls, '/client/echo', headers={'X-Test-Header': 'tls-one'})
                txt = bytes.fromhex(d.get('body_hex', '')).decode('latin1') if d.get('ok') else ''
                cid, sid = cid_sid(txt)
                st2, d2 = jd(ptls, '/client/echo', headers={'X-Test-Header': 'tls-two'})
                txt2 = bytes.fromhex(d2.get('body_hex', '')).decode('latin1') if d2.get('ok') else ''
                cid2, sid2 = cid_sid(txt2)
                check('http2 client: TLS ALPN h2 handshake, CA verify and connection reuse',
                      st == 200 and d.get('ok') == 1 and d.get('status') == 200 and
                      'hdr=tls-one' in txt and cid == 1 and sid == 1 and
                      st2 == 200 and d2.get('ok') == 1 and cid2 == 1 and sid2 == 3 and
                      'hdr=tls-two' in txt2,
                      (st, d.get('error'), txt, cid, sid, st2, d2.get('error'),
                       cid2, sid2))
                # Untrusted TLS server must fail cleanly with the system store.
                pno = start_fix('h2tlsnoca', turl, '    timeout_ms 3000\n')
                if pno is not None:
                    st3, d3 = jd(pno, '/client/echo', timeout=5)
                    check('http2 client: untrusted TLS server is rejected when no CA is configured',
                          st3 == 200 and d3.get('ok') == 0 and
                          ('TLS' in d3.get('error', '') or 'tls' in d3.get('error', '')),
                          (st3, d3.get('error')))
        finally:
            tls_srv.close()
    finally:
        for s in started:
            s.stop()
        h2srv.close()


def test_observability_apis():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_test_obs.so')):
        check('observability: fixture module built', False)
        return
    import urllib.parse
    bp = free_port()

    def echo_headers(method, path, headers, body):
        h = {k.lower(): v for k, v in headers.items()}
        out = json.dumps({'path': path, 'headers': h}).encode()
        return 200, {'Content-Type': 'application/json'}, out
    start_http_backend(bp, echo_headers)
    p = free_port()
    audit_path = os.path.join(TMP, 'obs-audit.jsonl')
    conf_text = '''workers 2
admin_listen @ADMIN@
module_dir %s
module_shm_size 128k
audit_log %s
module test_obs {
}
server {
    listen 127.0.0.1:%d
    root %s/static
    metrics_path /metrics
    proxy /obs/inject 127.0.0.1:%d
}
''' % (MOD_DIR, audit_path, p, ROOT, bp)
    srv = Server(conf_text, name='obs')
    if not wait_port(p):
        check('observability: server started', False, srv.output()[-300:])
        return

    def kv(body):
        d = {}
        for line in body.decode('utf-8', 'replace').splitlines():
            if '=' in line:
                k, v = line.split('=', 1)
                d[k] = v
        return d

    def get(path, headers=None):
        st, h, b = request(p, path, headers=headers or {}, timeout=6)
        return st, b

    # --- SHM arena allocation, free/reuse, exhaustion and cross-worker state ---
    st, b = get('/obs/state')
    d = kv(b)
    check('observability: shared arena is mapped and shared state allocates',
          st == 200 and d.get('shm_size') == '131072' and
          int(d.get('shm_used', '0')) >= 64 and d.get('requests') == '1' and
          d.get('last', '').startswith('pid='), (st, d))
    st, b = get('/obs/alloctest')
    d = kv(b)
    check('observability: SHM alloc/free/reuse/coalesce and exhaustion handling',
          st == 200 and d.get('pattern_ok') == '1' and d.get('free_ok') == '1' and
          d.get('reused') == '1' and d.get('oversize_null') == '1' and
          d.get('off1') == d.get('off3') and d.get('off1', '-1') != '-1' and
          d.get('used_after') == d.get('used0'),
          (st, d))

    N = 40
    bar = threading.Barrier(N)
    results = []
    lock = threading.Lock()

    def state_worker():
        try:
            bar.wait(timeout=5)
            st0, _h0, b0 = request(p, '/obs/state', timeout=8)
            with lock:
                results.append((st0, kv(b0)))
        except Exception as e:
            with lock:
                results.append((0, {'error': repr(e)}))

    ths = [threading.Thread(target=state_worker) for _ in range(N)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    pids = set()
    max_req = 0
    bad = 0
    for st0, d in results:
        if st0 != 200 or 'shm_error' in d or 'requests' not in d:
            bad += 1
            continue
        pids.add(d.get('last', ''))
        max_req = max(max_req, int(d.get('requests', '0')))
    # If the scheduler initially drove accepts on one worker, do another small
    # batch and require both workers to have touched the shared counter.
    if len(pids) < 2:
        for _ in range(2):
            extra = []
            for _ in range(16):
                st0, b0 = get('/obs/state')
                extra.append(kv(b0))
            for d in extra:
                if 'requests' in d:
                    pids.add(d.get('last', ''))
                    max_req = max(max_req, int(d.get('requests', '0')))
                    N += 1
                else:
                    bad += 1
            if len(pids) >= 2:
                break
    check('observability: SHM counter/spinlock updates aggregate across workers',
          bad == 0 and max_req == N + 1 and len(pids) == 2,
          (bad, max_req, N + 1, pids))

    # --- metrics registry: shared aggregation + Prometheus endpoint ---
    M = 6
    bar = threading.Barrier(M)
    mres = []
    def metric_worker():
        try:
            bar.wait(timeout=5)
            st0, _h0, b0 = request(p, '/obs/metrics', timeout=6)
            mres.append((st0, kv(b0)))
        except Exception as e:
            mres.append((0, {'error': repr(e)}))
    ths = [threading.Thread(target=metric_worker) for _ in range(M)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    st, mb = get('/metrics')
    txt = mb.decode('utf-8', 'replace')
    ok_metric_ids = all(st0 == 200 and 'ids' in d for st0, d in mres)
    check('observability: module metrics aggregate across workers on /metrics',
          ok_metric_ids and st == 200 and
          ('arremon_module_obs_requests_total{module="test_obs",kind="request"} %d' % M) in txt and
          'arremon_module_obs_last_value{module="test_obs"} 7.5' in txt and
          'arremon_module_obs_latency_seconds_count{module="test_obs",op="hook"} %d' % M in txt and
          ('arremon_module_obs_latency_seconds_bucket{module="test_obs",op="hook",le="0.025"} %d' % M) in txt and
          'arremon_module_obs_latency_seconds_bucket{module="test_obs",op="hook",le="+Inf"} %d' % M in txt,
          (mres, st, '\n'.join(l for l in txt.splitlines() if 'arremon_module' in l)[:800]))

    # --- trace context parsing/generation, spans and upstream injection ---
    trace = 'aa' * 16
    parent = 'bb' * 8
    tp = '00-%s-%s-01' % (trace, parent)
    st, b = get('/obs/trace', headers={'traceparent': tp,
                                       'tracestate': 'vendor=abc,other=1'})
    d = kv(b)
    check('observability: incoming traceparent/tracestate extracted and child span recorded',
          st == 200 and d.get('okc') == '1' and d.get('oks') == '1' and
          d.get('oke') == '1' and d.get('okg') == '1' and
          d.get('trace_id') == trace and d.get('parent_id') == parent and
          d.get('flags') == '1' and d.get('tracestate') == 'vendor=abc,other=1' and
          len(d.get('span_id', '')) == 16 and
          d.get('traceparent', '').startswith('00-%s-%s-' % (trace, d.get('span_id'))) and
          d.get('span_count') == '1' and d.get('span_name') == 'fixture.child' and
          len(d.get('span_id2', '')) == 16 and
          d.get('span_parent') == d.get('span_id') and d.get('span_ms_ok') == '1',
          (st, d))
    st, b = get('/obs/trace')
    d = kv(b)
    tids = d.get('trace_id', '')
    sids = d.get('span_id', '')
    ok_hex = (len(tids) == 32 and len(sids) == 16 and
              all(c in '0123456789abcdef' for c in tids + sids) and
              any(c != '0' for c in tids) and any(c != '0' for c in sids))
    check('observability: missing traceparent generates valid W3C trace/span ids',
          st == 200 and d.get('okc') == '1' and d.get('parent_id') == '' and
          d.get('flags') == '1' and ok_hex and
          d.get('traceparent') == '00-%s-%s-01' % (tids, sids),
          (st, d))
    st, b = get('/obs/inject/x', headers={'traceparent': tp,
                                          'tracestate': 'vendor=abc'})
    try:
        back = json.loads(b.decode())
        bh = back.get('headers', {})
    except Exception:
        bh = {}
    btp = bh.get('traceparent', '')
    check('observability: trace_inject_upstream propagates trace/span and tracestate to proxy upstream',
          st == 200 and btp.startswith('00-%s-' % trace) and len(btp) == 55 and
          btp.endswith('-01') and btp.split('-')[2] != parent and
          bh.get('tracestate') == 'vendor=abc',
          (st, bh))

    # --- audit JSONL ---
    st1, b1 = get('/obs/audit')
    st2, b2 = get('/obs/audit')
    ok_audit = False
    audit_detail = ''
    try:
        lines = [l for l in open(audit_path).read().splitlines() if l.strip()]
        audit_detail = lines[-1] if lines else ''
        recs = [json.loads(l) for l in lines]
        ok_audit = (len(recs) >= 2 and all(
            r.get('module') == 'test_obs' and r.get('event') == 'obs_event' and
            r.get('detail') == 'hello-audit' and r.get('client_ip') == '127.0.0.1' and
            r.get('method') == 'GET' and r.get('path') == '/obs/audit' and
            r.get('ts', '').endswith('Z') for r in recs[-2:]))
    except Exception as e:
        audit_detail = repr(e)
    check('observability: audit_event appends JSON lines with request metadata',
          st1 == 200 and b1 == b'audited=1\n' and st2 == 200 and b2 == b'audited=1\n' and
          ok_audit, (st1, b1, st2, b2, audit_detail))

    # --- SHM state and metrics survive config/module hot reload ---
    before = max_req
    rep = admin_cmd(srv.sock, 'reload ' + srv.conf)
    time.sleep(0.35)
    st, b = get('/obs/state')
    after = int(kv(b).get('requests', '0'))
    stm, mb2 = get('/metrics')
    mtxt = mb2.decode('utf-8', 'replace')
    check('observability: SHM arena state and metric counters persist across hot reload',
          rep.startswith('OK') and st == 200 and after == before + 1 and
          ('arremon_module_obs_requests_total{module="test_obs",kind="request"} %d' % M) in mtxt,
          (rep, after, before + 1, stm))
    srv.stop()


def test_otel():
    posts = []
    trace_posts = []
    lock = threading.Lock()

    def collector(method, path, headers, body):
        text = body.decode(errors='replace')
        with lock:
            if path.rstrip('/').endswith('/v1/traces'):
                trace_posts.append(text)
            else:
                posts.append(text)
        return 200, {'Content-Type': 'application/json'}, b'{}'
    cp = free_port()
    start_http_backend(cp, collector)
    mod = '''module test_obs {
}
module otel {
    endpoint http://127.0.0.1:%d/v1/metrics
    service_name arremon-modprobe
    interval_ms 150
    timeout_ms 1000
}
''' % cp
    p, conf = base_conf(extra_global=mod)
    srv = Server(conf, name='otel')
    if not wait_port(p):
        check('otel: server started', False, srv.output()[-300:])
        return
    for _ in range(3):
        request(p, '/')
    trace = 'bb' * 16
    parent = 'cc' * 8
    st, _, _ = request(p, '/obs/trace',
                       headers={'traceparent': '00-%s-%s-01' % (trace, parent)})
    time.sleep(0.8)
    check('otel: collector received OTLP JSON metric export',
          len(posts) > 0 and 'resourceMetrics' in posts[-1] and 'arremon-modprobe' in posts[-1] and 'arremon_requests_total' in posts[-1],
          (len(posts), posts[-1][:120] if posts else ''))
    spans = []
    parsed_ok = bool(trace_posts)
    for raw in trace_posts:
        try:
            doc = json.loads(raw)
            for rs in doc.get('resourceSpans', []):
                for ss in rs.get('scopeSpans', []):
                    spans.extend(ss.get('spans', []))
        except Exception:
            parsed_ok = False
    check('otel: collector received OTLP JSON trace export',
          parsed_ok and len(spans) >= 2 and
          any('arremon-modprobe' in raw for raw in trace_posts),
          (len(trace_posts), len(spans)))
    server_span = next((s for s in spans
                        if s.get('name') == 'HTTP GET /obs/trace'), {})
    child = next((s for s in spans
                  if s.get('name') == 'fixture.child' and
                  s.get('traceId') == trace), {})
    attrs = {a.get('key'): a.get('value', {}).get('stringValue',
             a.get('value', {}).get('intValue'))
             for a in server_span.get('attributes', [])}
    check('otel: server span carries trace context, parent, status and attributes',
          st == 200 and
          server_span.get('traceId') == trace and
          server_span.get('parentSpanId') == parent and
          len(server_span.get('spanId', '')) == 16 and
          server_span.get('kind') == 2 and
          server_span.get('status', {}).get('code') == 1 and
          attrs.get('http.request.method') == 'GET' and
          attrs.get('url.path') == '/obs/trace' and
          str(attrs.get('http.response.status_code')) == '200' and
          int(server_span.get('startTimeUnixNano', '0')) > 0 and
          int(server_span.get('endTimeUnixNano', '0')) >=
          int(server_span.get('startTimeUnixNano', '0')),
          (st, server_span))
    check('otel: module child span exported with server span parent',
          child.get('traceId') == trace and
          child.get('parentSpanId') == server_span.get('spanId') and
          len(child.get('spanId', '')) == 16 and
          child.get('kind') == 1 and
          child.get('status', {}).get('code') == 1 and
          int(child.get('endTimeUnixNano', '0')) >=
          int(child.get('startTimeUnixNano', '0')),
          child)
    srv.stop()


def test_codecs():
    mod = '''module codec_brotli {
}
module codec_zstd {
}
'''
    p, conf = base_conf(extra_global=mod, server_extra='    gzip 1\n    gzip_min_size 64\n    precompressed 0\n')
    srv = Server(conf, name='codecs')
    if not wait_port(p):
        check('codecs: server started', False, srv.output()[-300:])
        return
    st, h, b = request(p, '/index.html', headers={'Accept-Encoding': 'br'})
    check('codecs: dynamic Brotli module', st == 200 and h.get('content-encoding') == 'br' and len(b) > 0, (st, h, len(b)))
    st2, h2, b2 = request(p, '/index.html', headers={'Accept-Encoding': 'zstd'})
    check('codecs: dynamic Zstd module', st2 == 200 and h2.get('content-encoding') == 'zstd' and len(b2) > 0, (st2, h2, len(b2)))
    srv.stop()


def test_security_manifest():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_test_headers.so')):
        check('security: module built', False)
        return
    d = os.path.join(TMP, 'unsigned')
    os.makedirs(d, exist_ok=True)
    src = os.path.join(MOD_DIR, 'libarremon_mod_test_headers.so')
    dst = os.path.join(d, 'libarremon_mod_test_headers.so')
    shutil.copyfile(src, dst)
    conf = '''workers 1
module_dir %s
module test_headers {
}
server {
    listen 127.0.0.1:%d
    root %s/static
}
''' % (d, free_port(), ROOT)
    cp = os.path.join(TMP, 'unsigned.conf')
    open(cp, 'w').write(conf)
    r = subprocess.run([WS, '-t', cp], capture_output=True, text=True)
    check('security: unsigned module without manifest rejected',
          r.returncode != 0 and 'manifest' in (r.stderr + r.stdout), (r.returncode, r.stderr[:150]))
    conf2 = 'allow_unsigned_modules 1\n' + conf
    open(cp, 'w').write(conf2)
    r2 = subprocess.run([WS, '-t', cp], capture_output=True, text=True)
    check('security: allow_unsigned_modules override works', r2.returncode == 0,
          (r2.returncode, r2.stderr[:150]))


def test_signed_manifests():
    ossl = '/usr/bin/openssl' if os.path.exists('/usr/bin/openssl') else shutil.which('openssl')
    src = os.path.join(MOD_DIR, 'libarremon_mod_test_headers.so')
    srcm = src + '.manifest'
    if not (ossl and os.path.exists(src) and os.path.exists(srcm)):
        skip('signature: Ed25519 manifest', 'openssl or test module missing')
        return
    d = os.path.join(TMP, 'signed')
    mods = os.path.join(d, 'mods')
    trust = os.path.join(d, 'trust')
    os.makedirs(mods, exist_ok=True)
    os.makedirs(trust, exist_ok=True)
    so = os.path.join(mods, 'libarremon_mod_test_headers.so')
    shutil.copy(src, so)
    shutil.copy(srcm, so + '.manifest')
    key = os.path.join(d, 'signing.pem')
    pub = os.path.join(trust, 'testkey.pub')
    r1 = subprocess.run([ossl, 'genpkey', '-algorithm', 'ED25519', '-out', key],
                        capture_output=True, text=True)
    r2 = subprocess.run([ossl, 'pkey', '-in', key, '-pubout', '-out', pub],
                        capture_output=True, text=True)
    r3 = subprocess.run(['sh', os.path.join(ROOT, 'scripts', 'sign_module_manifest.sh'),
                         so, 'testkey', key], capture_output=True, text=True)
    if r1.returncode or r2.returncode or r3.returncode:
        check('signature: generate key and sign manifest', False,
              (r1.stderr + r2.stderr + r3.stderr)[:200])
        return
    conf = '''workers 1
module_dir %s
module_trust_dir %s
require_signed_modules 1
module test_headers {
    response_header X-Mod-Resp signed
}
server {
    listen 127.0.0.1:%d
    root %s/static
}
''' % (mods, trust, free_port(), ROOT)
    cp = os.path.join(d, 'signed.conf')
    open(cp, 'w').write(conf)
    r = subprocess.run([WS, '-t', cp], capture_output=True, text=True)
    check('signature: Ed25519-signed manifest accepted', r.returncode == 0,
          (r.returncode, r.stderr[:160]))
    good = open(so + '.manifest').read()
    # Tampered signature must fail.
    open(so + '.manifest', 'w').write(good.replace('sig=ed25519:', 'sig=ed25519:AAAA', 1))
    r = subprocess.run([WS, '-t', cp], capture_output=True, text=True)
    check('signature: tampered signature rejected', r.returncode != 0 and 'signature' in (r.stderr + r.stdout).lower(),
          (r.returncode, r.stderr[:160]))
    # Wrong trust key must fail.
    os.remove(pub)
    other = os.path.join(d, 'other.pem')
    subprocess.run([ossl, 'genpkey', '-algorithm', 'ED25519', '-out', other],
                   capture_output=True)
    subprocess.run([ossl, 'pkey', '-in', other, '-pubout', '-out', pub],
                   capture_output=True)
    open(so + '.manifest', 'w').write(good)
    r = subprocess.run([WS, '-t', cp], capture_output=True, text=True)
    check('signature: untrusted signing key rejected', r.returncode != 0 and 'signature' in (r.stderr + r.stdout).lower(),
          (r.returncode, r.stderr[:160]))
    # Unsigned manifest rejected when signatures are required, overridable.
    open(so + '.manifest', 'w').write('name=test_headers\nsha256=%s\n' %
                                      hashlib.sha256(open(so, 'rb').read()).hexdigest())
    r = subprocess.run([WS, '-t', cp], capture_output=True, text=True)
    check('signature: require_signed_modules rejects unsigned',
          r.returncode != 0 and 'unsigned' in (r.stderr + r.stdout), (r.returncode, r.stderr[:160]))
    open(cp, 'w').write('allow_unsigned_modules 1\n' + conf)
    r = subprocess.run([WS, '-t', cp], capture_output=True, text=True)
    check('signature: allow_unsigned_modules overrides requirement',
          r.returncode == 0, (r.returncode, r.stderr[:160]))


def test_cross_worker_reload():
    bp = free_port()
    start_http_backend(bp, echo_handler)
    def conf_text(header_val, mod_extra='', port=None):
        p, c = base_conf(extra_global='''module test_headers {
    response_header X-Mod-Resp %s
%s}
''' % (header_val, mod_extra),
                        server_extra='    proxy /api 127.0.0.1:%d\n' % bp,
                        port=port)
        return p, c.replace('workers 1', 'workers 2', 1)
    p, conf = conf_text('v1')
    srv = Server(conf, name='txreload')
    if not wait_port(p):
        check('txreload: server started', False, srv.output()[-300:])
        return
    time.sleep(0.25)
    hdrs = []
    for _ in range(8):
        st, h, b = request(p, '/api/echo')
        hdrs.append(h.get('x-mod-resp'))
    check('txreload: initial module config on all workers',
          all(x == 'v1' for x in hdrs), hdrs)
    open(srv.conf, 'w').write(conf_text('v2', port=p)[1].replace('@ADMIN@', srv.sock))
    rep = admin_cmd(srv.sock, 'reload ' + srv.conf)
    hdrs = []
    for _ in range(12):
        st, h, b = request(p, '/api/echo')
        hdrs.append(h.get('x-mod-resp'))
    check('txreload: two-phase commit updates all workers before OK',
          rep.startswith('OK') and all(x == 'v2' for x in hdrs), (rep, hdrs))
    # A module compile/load failure in the stage phase aborts everywhere and
    # leaves the previous config live on all workers.
    open(srv.conf, 'w').write(conf_text('v3', '    bogus_directive x\n', port=p)[1].replace('@ADMIN@', srv.sock))
    rep = admin_cmd(srv.sock, 'reload ' + srv.conf)
    hdrs = []
    for _ in range(12):
        st, h, b = request(p, '/api/echo')
        hdrs.append(h.get('x-mod-resp'))
    check('txreload: stage failure aborts with no partial reload',
          rep.startswith('ERR') and 'bogus_directive' in rep and all(x == 'v2' for x in hdrs),
          (rep, hdrs))
    srv.stop()


def test_acme():
    pebble_dir = os.path.join(ROOT, 'third-party', 'pebble')
    pebble = os.path.join(ROOT, 'local', 'pebble-classical')
    if not (os.path.exists(pebble) and os.path.isdir(pebble_dir)):
        skip('acme', 'Pebble test ACME server not available')
        return
    if not wait_port(14000, 0.1) and False:
        pass
    domain = 'acme.test'
    try:
        hosts = open('/etc/hosts').read()
    except OSError:
        hosts = ''
    if 'acme.test' not in hosts:
        skip('acme', 'acme.test host alias not configured in /etc/hosts')
        return
    work = os.path.join(TMP, 'acme')
    webroot = os.path.join(work, 'www')
    os.makedirs(webroot, exist_ok=True)
    cert = os.path.join(work, 'cert.pem')
    key = os.path.join(work, 'key.pem')
    acct = os.path.join(work, 'account.pem')
    peb = subprocess.Popen([pebble, '-config', 'test/config/pebble-config.json'],
                           cwd=pebble_dir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    PROCS.append(peb)
    if not wait_port(14000, 10):
        skip('acme', 'Pebble did not start')
        return
    mod = '''module acme {
    directory https://127.0.0.1:14000/dir
    domain %s
    webroot %s
    cert %s
    key %s
    account_key %s
    insecure 1
    delay_ms 400
}
''' % (domain, webroot, cert, key, acct)
    p, conf = base_conf(extra_global=mod)
    # Pebble validates HTTP-01 against port 5002
    conf = conf.replace('listen 127.0.0.1:%d' % p, 'listen 127.0.0.1:5002')
    srv = Server(conf, name='acme')
    if not wait_port(5002, 5):
        check('acme: server started on 5002', False, srv.output()[-300:])
        return
    ok = False
    for _ in range(300):
        if os.path.exists(cert) and os.path.getsize(cert) > 0 and os.path.exists(key) and os.path.getsize(key) > 0:
            ok = True
            break
        time.sleep(0.1)
    check('acme: module HTTP-01 background issuance wrote cert/key', ok,
          srv.output()[-300:])
    if ok:
        pem = open(cert).read()
        check('acme: issued chain contains certificate(s)', pem.count('BEGIN CERTIFICATE') >= 2)
    srv.stop()



class MockLdapServer:
    """Minimal BER/LDAPv3 mock supporting simple bind and subtree search."""
    def __init__(self, handler):
        import socketserver
        outer = self

        class H(socketserver.BaseRequestHandler):
            def handle(self):
                conn = self.request
                while True:
                    msg = outer.read_msg(conn)
                    if msg is None:
                        return
                    mid, tag, content = msg
                    if tag == 0x60:
                        body = outer.parse_bind(content)
                        ok = handler('bind', body[0], body[1])
                        resp = outer.tlv(0x61, bytes([0x0a, 1, 0 if ok else 49]) + b'\x04\x00\x04\x00')
                        conn.sendall(outer.tlv(0x30, outer.integer(mid) + resp))
                    elif tag == 0x63:
                        user = 'alice' if b'alice' in content else ('bob' if b'bob' in content else '')
                        entry_op = handler('search', user)
                        if entry_op:
                            conn.sendall(outer.tlv(0x30, outer.integer(mid) + entry_op))
                        conn.sendall(outer.tlv(0x30, outer.integer(mid) + outer.tlv(0x65, bytes([0x0a, 1, 0]) + b'\x04\x00\x04\x00')))
                    elif tag == 0x42:
                        return
        self.srv = socketserver.ThreadingTCPServer(('127.0.0.1', 0), H)
        self.srv.daemon_threads = True
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    @staticmethod
    def blen(n):
        if n < 128:
            return bytes([n])
        b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
        return bytes([0x80 | len(b)]) + b

    @staticmethod
    def tlv(tag, content):
        return bytes([tag]) + MockLdapServer.blen(len(content)) + content

    @staticmethod
    def integer(n):
        if n == 0:
            return b'\x02\x01\x00'
        b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
        return b'\x02' + MockLdapServer.blen(len(b)) + b

    @staticmethod
    def parse_tlv(buf, pos=0):
        tag = buf[pos]; pos += 1
        l = buf[pos]; pos += 1
        if l & 0x80:
            n = l & 0x7f
            l = int.from_bytes(buf[pos:pos+n], 'big'); pos += n
        return tag, buf[pos:pos+l], pos + l

    @staticmethod
    def recv_exact(conn, n):
        out = b''
        while len(out) < n:
            b = conn.recv(n - len(out))
            if not b:
                return None
            out += b
        return out

    def read_msg(self, conn):
        h = self.recv_exact(conn, 2)
        if not h:
            return None
        tag, l = h[0], h[1]
        if l & 0x80:
            n = l & 0x7f
            lb = self.recv_exact(conn, n)
            if lb is None:
                return None
            l = int.from_bytes(lb, 'big')
        body = self.recv_exact(conn, l)
        if body is None:
            return None
        t, c, _ = self.parse_tlv(body, 0)
        mid = int.from_bytes(c, 'big')
        otag, oc, _ = self.parse_tlv(body, 2 + len(c))
        return mid, otag, oc

    def parse_bind(self, content):
        tag, v, p = self.parse_tlv(content, 0)
        tag, name, p = self.parse_tlv(content, p)
        atag, pw, p = self.parse_tlv(content, p)
        return name.decode(errors='replace'), pw.decode(errors='replace')

    def entry(self, dn, attrs):
        parts = []
        for k, vals in attrs.items():
            vals_enc = b''.join(self.tlv(0x04, v.encode()) for v in vals)
            parts.append(self.tlv(0x30, self.tlv(0x04, k.encode()) + self.tlv(0x31, vals_enc)))
        return self.tlv(0x64, self.tlv(0x04, dn.encode()) + self.tlv(0x30, b''.join(parts)))


def test_ldap():
    def handler(kind, a, b=None):
        if kind == 'bind':
            return (a == 'cn=admin,dc=example,dc=test' and b == 'secret') or \
                   (a == 'uid=alice,dc=example,dc=test' and b == 'alicepass') or \
                   (a == 'uid=bob,dc=example,dc=test' and b == 'bobpass')
        if kind == 'search':
            if a == 'alice':
                return ldap_srv.entry('uid=alice,dc=example,dc=test', {
                    'uid': ['alice'], 'mail': ['alice@example.test'],
                    'memberOf': ['cn=admins,dc=example,dc=test']})
            if a == 'bob':
                return ldap_srv.entry('uid=bob,dc=example,dc=test', {
                    'uid': ['bob'], 'mail': ['bob@example.test'],
                    'memberOf': ['cn=users,dc=example,dc=test']})
            return b''
        return False
    ldap_srv = MockLdapServer(handler)
    bp = free_port()
    start_http_backend(bp, echo_handler)
    mod = 'module auth_ldap {\n'
    mod += '    uri ldap://127.0.0.1:%d\n' % ldap_srv.port
    mod += '    base dc=example,dc=test\n'
    mod += '    bind_dn cn=admin,dc=example,dc=test\n'
    mod += '    bind_password secret\n'
    mod += '    search_filter "(uid=%s)"\n'
    mod += '    required_group cn=admins,dc=example,dc=test\n'
    mod += '    header_map mail X-Auth-Email\n'
    mod += '    allow_path /health\n'
    mod += '}\n'
    p, conf = base_conf(extra_global=mod,
                        server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srv = Server(conf, name='ldap')
    if not wait_port(p):
        check('ldap: server started', False, srv.output()[-300:])
        return
    tok = base64.b64encode(b'alice:alicepass').decode()
    st, h, b = request(p, '/api/echo', headers={'Authorization': 'Basic ' + tok})
    check('ldap: valid bind + search + group succeeds with mapped headers',
          st == 200 and b'user=alice' in b and b'email=alice@example.test' in b, (st, b, srv.output()[-300:]))
    tok = base64.b64encode(b'alice:wrong').decode()
    st, h, b = request(p, '/api/echo', headers={'Authorization': 'Basic ' + tok})
    check('ldap: wrong password 401', st == 401, (st, b))
    tok = base64.b64encode(b'bob:bobpass').decode()
    st, h, b = request(p, '/api/echo', headers={'Authorization': 'Basic ' + tok})
    check('ldap: missing required group 401', st == 401, (st, b))
    srv.stop()



def test_regex():
    def path_handler(method, path, headers, body):
        out = ('path=' + path).encode()
        return 200, {'Content-Type': 'text/plain'}, out
    bp = free_port()
    start_http_backend(bp, path_handler)
    mod = 'module regex {\n'
    mod += '    rewrite "^/old/(.*)$" "/api/new/$1"\n'
    mod += '    deny "^/admin(.*)$"\n'
    mod += '}\n'
    p, conf = base_conf(extra_global=mod,
                        server_extra='    proxy /api 127.0.0.1:%d\n    proxy /old 127.0.0.1:%d\n' % (bp, bp))
    srv = Server(conf, name='regex')
    if not wait_port(p):
        check('regex: server started', False, srv.output()[-300:])
        return
    st, h, b = request(p, '/old/item?a=1&b=2')
    check('regex: rewrite path with capture + preserved query',
          st == 200 and b == b'path=/api/new/item?a=1&b=2', (st, b))
    st, h, b = request(p, '/admin/x')
    check('regex: deny rule blocks path', st == 403 and b == b'Forbidden\n', (st, b))
    srv.stop()


def h2_get(port, path, timeout=3.0):
    import h2.config
    import h2.connection
    import h2.events
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True, header_encoding='utf-8'))
    s = socket.create_connection(('127.0.0.1', port), timeout=timeout)
    conn.initiate_connection()
    conn.send_headers(1, [(':method', 'GET'), (':scheme', 'http'),
                          (':authority', '127.0.0.1'), (':path', path)], end_stream=True)
    s.sendall(conn.data_to_send())
    status = None
    headers = {}
    body = b''
    done = False
    end = time.time() + timeout
    while not done and time.time() < end:
        data = s.recv(65536)
        if not data:
            break
        for ev in conn.receive_data(data):
            if isinstance(ev, h2.events.ResponseReceived):
                for k, v in ev.headers:
                    headers[k] = v
                    if k == ':status':
                        status = int(v)
            elif isinstance(ev, h2.events.DataReceived):
                body += ev.data
                conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
            elif isinstance(ev, h2.events.StreamEnded):
                done = True
        out = conn.data_to_send()
        if out:
            s.sendall(out)
    s.close()
    return status, headers, body


def test_request_body_phase():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_test_request_body.so')):
        check('request_body: fixture module built', False)
        return
    try:
        import h2.config, h2.connection, h2.events
    except ImportError:
        skip('request_body: HTTP/2 request body filter', 'python h2 not installed')
        return
    bp = free_port()
    start_http_backend(bp, echo_handler)
    mod = '''module test_request_body {
    replace secret PUBLIC
    deny_chunk badword
}
'''
    p, conf = base_conf(extra_global=mod,
                        server_extra='    http2 1\n    http2_prior_knowledge 1\n'
                                     '    proxy /api 127.0.0.1:%d\n' % bp)
    srv = Server(conf, name='reqbody')
    if not wait_port(p):
        check('request_body: server started', False, srv.output()[-300:])
        return

    def h2_post(path, parts):
        c = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=True,
                                             header_encoding='utf-8'))
        s = socket.create_connection(('127.0.0.1', p), 3)
        s.settimeout(3)
        c.initiate_connection()
        s.sendall(c.data_to_send())
        time.sleep(0.05)
        try:
            c.receive_data(s.recv(4096))
        except Exception:
            pass
        body = b''.join(parts)
        c.send_headers(1, [
            (':method', 'POST'), (':scheme', 'http'),
            (':authority', '127.0.0.1'), (':path', path),
            ('content-type', 'text/plain'), ('content-length', str(len(body))),
        ], end_stream=False)
        s.sendall(c.data_to_send())
        for part in parts:
            c.send_data(1, part, end_stream=False)
            s.sendall(c.data_to_send())
            time.sleep(0.02)
        c.send_data(1, b'', end_stream=True)
        s.sendall(c.data_to_send())
        status = None
        data = b''
        end = time.time() + 3
        while time.time() < end:
            try:
                d = s.recv(4096)
            except socket.timeout:
                break
            if not d:
                break
            done = False
            for ev in c.receive_data(d):
                if isinstance(ev, h2.events.ResponseReceived):
                    for k, v in ev.headers:
                        if k == ':status':
                            status = int(v)
                elif isinstance(ev, h2.events.DataReceived):
                    data += ev.data
                    c.acknowledge_received_data(ev.flow_controlled_length,
                                                ev.stream_id)
                elif isinstance(ev, h2.events.StreamEnded):
                    done = True
            out = c.data_to_send()
            if out:
                s.sendall(out)
            if done:
                break
        s.close()
        return status, data

    try:
        st, body = h2_post('/api/echo', [b'secret one ', b'secret two'])
        check('request_body: HTTP/2 DATA frames filtered per chunk before buffering',
              st == 200 and body == b'echo:PUBLIC one PUBLIC two', (st, body))
        st2, body2 = h2_post('/api/echo', [b'has badword', b' inside'])
        check('request_body: HTTP/2 chunk deny answers 403',
              st2 == 403, (st2, body2))
    finally:
        srv.stop()


def test_tls_hello_phase():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_test_tls_hello.so')):
        check('tls_hello: fixture module built', False)
        return
    ossl = '/usr/bin/openssl' if os.path.exists('/usr/bin/openssl') else shutil.which('openssl')
    if not ossl:
        skip('tls_hello: TLS ClientHello phase', 'openssl CLI missing')
        return
    d = os.path.join(TMP, 'tlshello')
    os.makedirs(d, exist_ok=True)

    def cert_for(name):
        key = os.path.join(d, name + '.key')
        crt = os.path.join(d, name + '.crt')
        r = subprocess.run([ossl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                            '-keyout', key, '-out', crt, '-days', '2',
                            '-subj', '/CN=%s.test' % name,
                            '-addext', 'subjectAltName=DNS:%s.test' % name],
                           capture_output=True, text=True)
        return crt, key, r.returncode

    c1, k1, r1 = cert_for('alpha')
    c2, k2, r2 = cert_for('beta')
    if r1 or r2:
        check('tls_hello: test certificates generated', False, 'openssl failed')
        return
    port = free_port()
    conf = '''workers 1
admin_listen @ADMIN@
module_dir %s
module test_tls_hello {
    sni_map alias.test 1
    alpn_select h2
}
server {
    tls_listen 127.0.0.1:%d
    server_name alpha.test
    default_server
    http2 1
    tls_cert %s
    tls_key %s
    tls_alpn "http/1.1,h2"
    root %s/static
}
server {
    tls_listen 127.0.0.1:%d
    server_name beta.test
    http2 1
    tls_cert %s
    tls_key %s
    tls_alpn "http/1.1,h2"
    root %s/static
}
''' % (MOD_DIR, port, c1, k1, ROOT, port, c2, k2, ROOT)
    srv = Server(conf, name='tlshello')
    if not wait_port(port):
        check('tls_hello: server started', False, srv.output()[-300:])
        return
    def tls_probe(sni):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(['http/1.1', 'h2'])
        raw = socket.create_connection(('127.0.0.1', port), timeout=3)
        ss = ctx.wrap_socket(raw, server_hostname=sni)
        der = ss.getpeercert(binary_form=True)
        alpn = ss.selected_alpn_protocol()
        ss.close()
        r = subprocess.run([ossl, 'x509', '-inform', 'DER', '-noout', '-subject'],
                           input=der, capture_output=True)
        return r.stdout.decode(), alpn

    try:
        subj_a, alpn_a = tls_probe('alpha.test')
        subj_alias, alpn_alias = tls_probe('alias.test')
        check('tls_hello: SNI map selects alternate site certificate',
              'alpha.test' in subj_a and 'beta.test' in subj_alias,
              (subj_a, subj_alias))
        feats = subprocess.run([WS, '--tls-features'], capture_output=True,
                               text=True).stdout
        if 'backend=OpenSSL' in feats:
            check('tls_hello: ALPN override selects h2 on OpenSSL backend',
                  alpn_a == 'h2' and alpn_alias == 'h2', (alpn_a, alpn_alias))
        else:
            skip('tls_hello: ALPN override', 'requires an OpenSSL build of Arremon')
    finally:
        srv.stop()


def test_stream_phase():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_test_stream.so')):
        check('stream: fixture module built', False)
        return
    sse_port = free_port()
    ws_port = free_port()
    stop = threading.Event()
    ws_seen = []
    sse_ls = socket.socket()
    sse_ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sse_ls.bind(('127.0.0.1', sse_port))
    sse_ls.listen(8)
    sse_ls.settimeout(0.2)

    def sse_server():
        while not stop.is_set():
            try:
                c, _ = sse_ls.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                c.settimeout(2)
                data = b''
                while b'\r\n\r\n' not in data:
                    b = c.recv(4096)
                    if not b:
                        break
                    data += b
                c.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n'
                          b'Transfer-Encoding: chunked\r\n\r\n')
                for chunk in (b'data: hello stream\n\n', b'data: second stream\n\n'):
                    c.sendall(('%x\r\n' % len(chunk)).encode() + chunk + b'\r\n')
                    time.sleep(0.03)
                c.sendall(b'0\r\n\r\n')
                time.sleep(0.03)
            except Exception:
                pass
            finally:
                c.close()
    threading.Thread(target=sse_server, daemon=True).start()

    ws_ls = socket.socket()
    ws_ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ws_ls.bind(('127.0.0.1', ws_port))
    ws_ls.listen(8)
    ws_ls.settimeout(0.2)

    def ws_read_exact(c, n):
        b = b''
        while len(b) < n:
            x = c.recv(n - len(b))
            if not x:
                raise EOFError
            b += x
        return b

    def ws_server():
        while not stop.is_set():
            try:
                c, _ = ws_ls.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                c.settimeout(2)
                line = b''
                while b'\n' not in line:
                    x = c.recv(1)
                    if not x:
                        raise EOFError
                    line += x
                h = ws_read_exact(c, 2)
                masked = (h[1] & 0x80) != 0
                ln = h[1] & 0x7f
                if ln == 126:
                    ln = int.from_bytes(ws_read_exact(c, 2), 'big')
                elif ln == 127:
                    ln = int.from_bytes(ws_read_exact(c, 8), 'big')
                key = ws_read_exact(c, 4) if masked else None
                pay = bytearray(ws_read_exact(c, ln))
                if masked:
                    for i in range(len(pay)):
                        pay[i] ^= key[i % 4]
                ws_seen.append(bytes(pay))
                reply = b'hello back'
                c.sendall(bytes([0x81, len(reply)]) + reply)
                time.sleep(0.15)
            except Exception:
                pass
            finally:
                c.close()
    threading.Thread(target=ws_server, daemon=True).start()

    mod = '''module test_stream {
    body_replace stream STREAM
    frame_replace hello hi
}
'''
    p, conf = base_conf(extra_global=mod,
                        server_extra='    http2 1\n    http2_prior_knowledge 1\n'
                                     '    proxy /sse 127.0.0.1:%d\n'
                                     '    ws /ws 127.0.0.1:%d\n' % (sse_port, ws_port))
    srv = Server(conf, name='stream')
    try:
        if not wait_port(p):
            check('stream: server started', False, srv.output()[-300:])
            return
        st, h, b = request(p, '/sse')
        check('stream: HTTP/1 SSE body chunk rewritten',
              st == 200 and h.get('content-type', '').startswith('text/event-stream') and
              b.count(b'STREAM') == 2 and b'stream' not in b, (st, h, b))
        try:
            st2, h2, b2 = h2_get(p, '/sse')
            check('stream: HTTP/2 SSE body chunk rewritten',
                  st2 == 200 and b2.count(b'STREAM') == 2 and b'stream' not in b2,
                  (st2, h2, b2))
        except ImportError:
            skip('stream: HTTP/2 SSE body chunk rewritten', 'python h2 not installed')
        # WebSocket frame filtering both directions, with payload length change.
        s = socket.create_connection(('127.0.0.1', p), 3)
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall(('GET /ws HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n'
                   'Upgrade: websocket\r\nConnection: Upgrade\r\n'
                   'Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n'
                   % (p, key)).encode())
        hdr = b''
        while b'\r\n\r\n' not in hdr:
            x = s.recv(4096)
            if not x:
                break
            hdr += x
        hs_ok = hdr.startswith(b'HTTP/1.1 101 ')
        payload = b'hello client'
        mask = b'\x01\x02\x03\x04'
        masked = bytes(payload[i] ^ mask[i % 4] for i in range(len(payload)))
        s.sendall(bytes([0x81, 0x80 | len(payload)]) + mask + masked)
        rh = ws_read_exact(s, 2)
        rl = rh[1] & 0x7f
        if rl == 126:
            rl = int.from_bytes(ws_read_exact(s, 2), 'big')
        rp = ws_read_exact(s, rl)
        time.sleep(0.2)
        s.close()
        check('stream: WebSocket frame rewritten both directions',
              hs_ok and (rh[0] & 0x0f) == 1 and rp == b'hi back' and
              ws_seen and ws_seen[0] == b'hi client',
              (hs_ok, rh, rp, ws_seen))
        # HTTP/2 extended-CONNECT WebSocket frames use the same STREAM phase.
        try:
            import h2.config, h2.connection, h2.events
            h2c = h2.connection.H2Connection(
                config=h2.config.H2Configuration(client_side=True,
                                                 header_encoding='utf-8'))
            s2 = socket.create_connection(('127.0.0.1', p), 3)
            s2.settimeout(3)
            h2c.initiate_connection()
            s2.sendall(h2c.data_to_send())
            time.sleep(0.05)
            try:
                h2c.receive_data(s2.recv(4096))
            except Exception:
                pass
            h2c.send_headers(1, [
                (':method', 'CONNECT'), (':scheme', 'http'),
                (':path', '/ws'), (':authority', '127.0.0.1'),
                (':protocol', 'websocket'), ('sec-websocket-version', '13'),
            ], end_stream=False)
            s2.sendall(h2c.data_to_send())
            payload = b'hello client'
            mask = b'\x01\x02\x03\x04'
            masked = bytes(payload[i] ^ mask[i % 4] for i in range(len(payload)))
            h2c.send_data(1, bytes([0x81, 0x80 | len(payload)]) + mask + masked,
                          end_stream=False)
            s2.sendall(h2c.data_to_send())
            h2_status = None
            h2_body = b''
            end = time.time() + 2
            while time.time() < end:
                try:
                    d = s2.recv(4096)
                except socket.timeout:
                    break
                if not d:
                    break
                for ev in h2c.receive_data(d):
                    if isinstance(ev, h2.events.ResponseReceived):
                        for k, v in ev.headers:
                            if k == ':status':
                                h2_status = int(v)
                    elif isinstance(ev, h2.events.DataReceived):
                        h2_body += ev.data
                        h2c.acknowledge_received_data(
                            ev.flow_controlled_length, ev.stream_id)
                out = h2c.data_to_send()
                if out:
                    s2.sendall(out)
                if b'hi back' in h2_body:
                    break
            time.sleep(0.15)
            s2.close()
            check('stream: HTTP/2 extended-CONNECT WebSocket frame rewritten',
                  h2_status == 200 and b'hi back' in h2_body and
                  len(ws_seen) >= 2 and ws_seen[1] == b'hi client',
                  (h2_status, h2_body, ws_seen))
        except ImportError:
            skip('stream: HTTP/2 WebSocket frame filter', 'python h2 not installed')
    finally:
        stop.set()
        try:
            sse_ls.close()
        except OSError:
            pass
        try:
            ws_ls.close()
        except OSError:
            pass
        srv.stop()


def test_phases_and_kv():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_test_kv.so')):
        check('kv: fixture module built', False)
        return
    bp = free_port()
    def kv_handler(method, path, headers, body):
        val = headers.get('X-Kv-Value', '-')
        return 200, {'Content-Type': 'text/plain'}, val.encode()
    start_http_backend(bp, kv_handler)
    def mkconf(extra_mod='', port=None):
        p, c = base_conf(extra_global='''module test_kv {
%s}
''' % extra_mod,
                        server_extra='    proxy /api 127.0.0.1:%d\n' % bp,
                        port=port)
        return p, c.replace('workers 1', 'workers 2', 1)
    p, conf = mkconf()
    srv = Server(conf, name='kv')
    if not wait_port(p):
        check('kv: server started', False, srv.output()[-300:])
        return
    time.sleep(0.25)
    seen = []
    for _ in range(16):
        st, h, b = request(p, '/api/count')
        if st == 200:
            seen.append(b.decode())
    check('kv: shared increment is atomic across workers',
          len(seen) == 16 and sorted(int(x) for x in seen) == list(range(1, 17)),
          seen)
    # Counter/state persists across a config/module reload.
    open(srv.conf, 'w').write(mkconf('    key counter\n    op incr\n', port=p)[1].replace('@ADMIN@', srv.sock))
    rep = admin_cmd(srv.sock, 'reload ' + srv.conf)
    st, h, b = request(p, '/api/count')
    check('kv: value persists across module reload', rep.startswith('OK') and st == 200 and b == b'17',
          (rep, st, b))
    open(srv.conf, 'w').write(mkconf('    key greeting\n    op set\n    value hello-shm\n', port=p)[1].replace('@ADMIN@', srv.sock))
    rep = admin_cmd(srv.sock, 'reload ' + srv.conf)
    st, h, b = request(p, '/api/x')
    ok_set = (st == 200 and b == b'ok')
    open(srv.conf, 'w').write(mkconf('    key greeting\n    op get\n', port=p)[1].replace('@ADMIN@', srv.sock))
    rep2 = admin_cmd(srv.sock, 'reload ' + srv.conf)
    st2, h2, b2 = request(p, '/api/x')
    check('kv: set/get round trip via shared store',
          rep.startswith('OK') and ok_set and rep2.startswith('OK') and st2 == 200 and b2 == b'hello-shm',
          (rep, ok_set, rep2, st2, b2))
    open(srv.conf, 'w').write(mkconf('    key greeting\n    op delete\n', port=p)[1].replace('@ADMIN@', srv.sock))
    rep = admin_cmd(srv.sock, 'reload ' + srv.conf)
    st, h, b = request(p, '/api/x')
    ok_del = st == 200 and b == b'ok'
    open(srv.conf, 'w').write(mkconf('    key greeting\n    op get\n', port=p)[1].replace('@ADMIN@', srv.sock))
    rep2 = admin_cmd(srv.sock, 'reload ' + srv.conf)
    st2, h2, b2 = request(p, '/api/x')
    check('kv: delete removes key across workers',
          ok_del and st2 == 200 and b2 == b'missing', (ok_del, st2, b2))
    srv.stop()


def test_async_modules():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_test_async.so')):
        check('async: fixture module built', False)
        return
    bp = free_port()
    start_http_backend(bp, echo_handler)
    mod = '''module test_async {
    async_path /async
    delay_ms 150
    header_name X-Mod-Injected
    header_value async-ok
}
'''
    p, conf = base_conf(extra_global=mod,
                        server_extra='    http2 1\n    http2_prior_knowledge 1\n    proxy /async 127.0.0.1:%d\n' % bp)
    srv = Server(conf, name='asyncmod')
    if not wait_port(p):
        check('async: server started', False, srv.output()[-300:])
        return
    slow_res = {}
    def slow_req():
        t0 = time.time()
        st0, h0, b0 = request(p, '/async/echo', timeout=5)
        slow_res['v'] = (st0, b0, time.time() - t0)
    th = threading.Thread(target=slow_req)
    th.start()
    time.sleep(0.04)
    t1 = time.time()
    stf, hf, bf = request(p, '/')
    fast_elapsed = time.time() - t1
    th.join()
    slow_v = slow_res.get('v', (0, b'', 0))
    check('async: delayed hook does not block event loop',
          stf == 200 and fast_elapsed < 0.1 and slow_v[0] == 200 and
          b'injected=async-ok' in slow_v[1] and slow_v[2] >= 0.12,
          (stf, fast_elapsed, slow_v))
    try:
        import h2  # noqa: F401
        st2, h2, b2 = h2_get(p, '/async/echo')
        check('async: paused request resumes over HTTP/2',
              st2 == 200 and b'injected=async-ok' in b2, (st2, h2, b2))
    except ImportError:
        skip('async: HTTP/2 resume', 'python h2 not installed')
    srv.stop()
    # Deny after async completion.
    moddeny = '''module test_async {
    async_path /async
    delay_ms 80
    deny 1
}
'''
    pd, confd = base_conf(extra_global=moddeny)
    srv2 = Server(confd, name='asyncdeny')
    if wait_port(pd):
        st, h, b = request(pd, '/async')
        check('async: resume with deny delivers module response',
              st == 403 and b == b'async denied\n', (st, b))
        srv2.stop()
    else:
        check('async: deny server started', False, srv2.output()[-300:])
    # Module phase timeout answers 504 and request cleanup is safe.
    modslow = '''module test_async {
    async_path /async
    delay_ms 800
}
'''
    pt, conft = base_conf(extra_global='module_timeout 200\n' + modslow)
    srv3 = Server(conft, name='asynctimeout')
    if wait_port(pt):
        t0 = time.time()
        st, h, b = request(pt, '/async')
        el = time.time() - t0
        time.sleep(0.85)
        st2, h2, b2 = request(pt, '/')
        check('async: module_timeout answers 504 and server stays healthy',
              st == 504 and 0.1 <= el < 0.6 and st2 == 200, (st, el, st2, b))
        srv3.stop()
    else:
        check('async: timeout server started', False, srv3.output()[-300:])


def test_wasm_module():
    import wasm_asm
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_wasm.so')):
        skip('wasm module', 'libarremon_mod_wasm.so not built')
        return
    d = os.path.join(TMP, 'wasm')
    os.makedirs(d, exist_ok=True)
    req1 = os.path.join(d, 'req1.wasm')
    req_caps = os.path.join(d, 'req_caps.wasm')
    resp_path = os.path.join(d, 'resp.wasm')
    trap_path = os.path.join(d, 'trap.wasm')
    badimp = os.path.join(d, 'badimp.wasm')
    mem4 = os.path.join(d, 'mem4.wasm')
    malformed = os.path.join(d, 'malformed.wasm')
    open(req1, 'wb').write(wasm_asm.build_request_filter('v1'))
    open(req_caps, 'wb').write(wasm_asm.build_request_filter('cap', allow_selftest=False))
    open(resp_path, 'wb').write(wasm_asm.build_response_filter('r1'))
    open(trap_path, 'wb').write(wasm_asm.build_fuel_trap())
    open(badimp, 'wb').write(wasm_asm.build_unknown_import())
    open(mem4, 'wb').write(wasm_asm.build_memory_heavy(4))
    open(malformed, 'wb').write(b'\x00asm\x01\x00\x00\x00\x01\x7f')

    backend_hits = [0]

    def wasm_echo(method, path, headers, body):
        backend_hits[0] += 1
        hdrs = {k.lower(): v for k, v in headers.items()}
        out = json.dumps({
            'method': method, 'path': path,
            'body': body.decode('utf-8', 'replace'), 'headers': hdrs,
        }).encode()
        return 200, {'Content-Type': 'application/json',
                     'Content-Length': str(len(out))}, out

    bp = free_port()
    start_http_backend(bp, wasm_echo)
    mod = 'module wasm {\n' \
          '    wasm_path %s\n' \
          '    fuel 100000\n' \
          '    memory_pages 4\n' \
          '    allow request_headers request_body respond log time kv\n' \
          '}\n' % req1
    p, conf = base_conf(extra_global=mod,
                        server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srv = Server(conf, name='wasmreq')
    if not wait_port(p):
        check('wasm: request server started', False, srv.output()[-300:])
        return
    lst = admin_cmd(srv.sock, 'module list')
    check('wasm: module list shows wasm filter', 'wasm' in lst and 'filter wasm' in lst, lst)
    st, h, b = request(p, '/api/echo', method='POST',
                       headers={'X-Wasm-Greet': 'hello-wasm'},
                       body=b'wasm-payload')
    try:
        data = json.loads(b.decode())
    except Exception:
        data = {}
    hdrs = data.get('headers', {})
    check('wasm: request filter arithmetic/memory/i64 self-test passed', st == 200,
          (st, b[:200]))
    check('wasm: hostcall request header read/write reaches upstream',
          hdrs.get('x-wasm-added') == 'v1' and hdrs.get('x-wasm-seen') == 'hello-wasm',
          (hdrs, b[:200]))
    check('wasm: hostcall req_path and req_body read guest buffers',
          hdrs.get('x-wasm-path') == '/api/echo' and hdrs.get('x-wasm-body') == 'wasm-payload',
          hdrs)
    check('wasm: hostcall kv_set/kv_get works with kv capability',
          hdrs.get('x-wasm-kv-seen') == 'yes', hdrs)
    before = backend_hits[0]
    st, h, b = request(p, '/api/echo', headers={'X-Wasm-Deny': '1'})
    check('wasm: hostcall req_respond denies with guest status/body',
          st == 403 and b == b'blocked by wasm\n' and backend_hits[0] == before,
          (st, b))
    # Capability allowlist: response hook lacks caps -> hostcalls denied, no trap.
    resp_mod = 'module wasm {\n    wasm_path %s\n    allow request_headers\n}\n' % resp_path
    p2, conf2 = base_conf(extra_global=resp_mod,
                          server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srv2 = Server(conf2, name='wasmdenycap')
    if wait_port(p2):
        st, h, b = request(p2, '/api/echo')
        try:
            data = json.loads(b.decode())
        except Exception:
            data = {}
        check('wasm: capability allowlist denies response hostcalls cleanly',
              st == 200 and 'x-wasm-resp' not in h and
              not data.get('headers', {}).get('x-wasm-added'),
              (st, h, b[:120]))
    else:
        check('wasm: capability test server started', False, srv2.output()[-300:])
    srv2.stop()
    # Request phase capability restriction: body/KV hostcalls denied, headers ok.
    cap_mod = 'module wasm {\n    wasm_path %s\n    allow request_headers\n}\n' % req_caps
    p3, conf3 = base_conf(extra_global=cap_mod,
                          server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srv3 = Server(conf3, name='wasmreqcap')
    if wait_port(p3):
        st, h, b = request(p3, '/api/echo', method='POST',
                           headers={'X-Wasm-Greet': 'cap'},
                           body=b'hidden-body')
        try:
            data = json.loads(b.decode())
        except Exception:
            data = {}
        hdrs = data.get('headers', {})
        check('wasm: req_body/kv denied without capabilities, request headers still allowed',
              st == 200 and hdrs.get('x-wasm-seen') == 'cap' and
              'x-wasm-body' not in hdrs and 'x-wasm-kv-seen' not in hdrs,
              (st, hdrs, b[:120]))
    else:
        check('wasm: request capability test server started', False, srv3.output()[-300:])
    srv3.stop()
    srv.stop()
    # Response filter + hot reload of wasm binary + failed reload keeps old gen.
    resp_mod = 'module wasm {\n    wasm_path %s\n    allow response_headers response_body\n}\n' % resp_path
    p4, conf4 = base_conf(extra_global=resp_mod,
                          server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srv4 = Server(conf4, name='wasmresp')
    if not wait_port(p4):
        check('wasm: response server started', False, srv4.output()[-300:])
    else:
        st, h, b = request(p4, '/api/plain')
        check('wasm: response filter sets header and replaces body via hostcalls',
              st == 200 and h.get('x-wasm-resp') == 'r1' and
              h.get('x-wasm-had-body') == 'yes' and
              b == b'r1 response body\n', (st, h, b))
        open(resp_path, 'wb').write(wasm_asm.build_response_filter('r2'))
        r = admin_cmd(srv4.sock, 'reload ' + srv4.conf)
        time.sleep(0.4)
        st, h, b = request(p4, '/api/plain')
        check('wasm: hot reload picks up new wasm binary at same path',
              st == 200 and h.get('x-wasm-resp') == 'r2' and
              b == b'r2 response body\n', (r, st, h, b))
        bad_mod = 'module wasm {\n    wasm_path %s\n    allow response_headers response_body\n}\n' % malformed
        bad_txt = base_conf(extra_global=bad_mod, port=p4,
                            server_extra='    proxy /api 127.0.0.1:%d\n' % bp)[1]
        bad_file = os.path.join(TMP, 'wasm-bad.conf')
        open(bad_file, 'w').write(bad_txt.replace('@ADMIN@', srv4.sock))
        r = admin_cmd(srv4.sock, 'reload ' + bad_file)
        time.sleep(0.3)
        st, h, b = request(p4, '/api/plain')
        check('wasm: failed reload keeps old wasm generation active',
              st == 200 and h.get('x-wasm-resp') == 'r2' and
              b == b'r2 response body\n', (r, st, h, b))
    srv4.stop()
    # Fuel exhaustion traps are contained; worker stays alive and can reload.
    trap_mod = 'module wasm {\n    wasm_path %s\n    fuel 500\n}\n' % trap_path
    p5, conf5 = base_conf(extra_global=trap_mod)
    srv5 = Server(conf5, name='wasmtrap')
    if wait_port(p5):
        st, h, b = request(p5, '/')
        check('wasm: fuel exhausted trap becomes HTTP 500, not a crash',
              st == 500 and srv5.p.poll() is None, (st, b[:80], srv5.p.poll()))
        good_txt = base_conf(extra_global=mod, port=p5,
                             server_extra='    proxy /api 127.0.0.1:%d\n' % bp)[1]
        good_conf = os.path.join(TMP, 'wasm-trap-recover.conf')
        open(good_conf, 'w').write(good_txt.replace('@ADMIN@', srv5.sock))
        admin_cmd(srv5.sock, 'reload ' + good_conf)
        time.sleep(0.4)
        st, h, b = request(p5, '/api/echo')
        check('wasm: worker survives trap and reloads old-free filter generation',
              st == 200 and srv5.p.poll() is None, (st, b[:120], srv5.p.poll()))
    else:
        check('wasm: trap server started', False, srv5.output()[-300:])
    srv5.stop()
    # Config-time validation: invalid modules/imports/memory cap fail startup.
    for label, body, extra in [
        ('unknown import rejected at compile', 'wasm_path %s' % badimp, ''),
        ('memory minimum above cap rejected', 'wasm_path %s\n    memory_pages 2' % mem4, ''),
        ('malformed wasm rejected', 'wasm_path %s' % malformed, ''),
        ('missing wasm_path rejected', 'fuel 1000', ''),
        ('missing module file rejected', 'wasm_path %s/nope.wasm' % d, ''),
    ]:
        conf_txt = base_conf(extra_global='module wasm {\n    %s\n    %s\n}\n' % (body, extra))[1]
        srvx = Server(conf_txt, name='wasmbad', wait=True, expect_fail=True)
        time.sleep(0.15)
        if srvx.p.poll() is None:
            srvx.stop()
        out = srvx.output()
        check('wasm: ' + label,
              srvx.p.returncode not in (None, 0) and 'wasm' in out,
              (srvx.p.returncode, out[-200:]))


def test_wasmtime_backend():
    """Optional wasmtime/WASI 0.3 component + Proxy-Wasm backend tests."""
    helper = os.path.join(MOD_DIR, 'libarremon_wasmtime.so')
    comp = os.path.join(ROOT, 'build', 'wasm', 'rust-filter.wasm')
    comp_b = os.path.join(ROOT, 'build', 'wasm', 'rust-filter-b.wasm')
    proxy = os.path.join(ROOT, 'build', 'wasm', 'proxy-filter.wasm')
    if not os.path.exists(helper) or not os.path.exists(comp):
        skip('wasmtime component backend',
             'optional helper/fixtures not built (run make module-wasmtime)')
        return
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_wasm.so')):
        skip('wasmtime component backend', 'libarremon_mod_wasm.so not built')
        return
    try:
        import h2.config as h2config
        import h2.connection as h2conn
        import h2.events as h2events
        h2_ok = True
    except ImportError:
        h2_ok = False
    d = os.path.join(TMP, 'wasmtime')
    os.makedirs(d, exist_ok=True)
    cache = os.path.join(d, 'cache')

    backend_hits = [0]

    def echo(method, path, headers, body):
        backend_hits[0] += 1
        hdrs = {k.lower(): v for k, v in headers.items()}
        out = json.dumps({
            'method': method, 'path': path,
            'body': body.decode('utf-8', 'replace'), 'headers': hdrs,
        }).encode()
        return 200, {'Content-Type': 'application/json',
                     'Content-Length': str(len(out))}, out

    bp = free_port()
    start_http_backend(bp, echo)

    class SSEHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_GET(self):
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()
            for chunk in (b'data: hello ', b'data: world\n\n'):
                self.wfile.write(('%x\r\n' % len(chunk)).encode() + chunk + b'\r\n')
                self.wfile.flush()
                time.sleep(0.01)
            self.wfile.write(b'0\r\n\r\n')
            self.wfile.flush()

        def log_message(self, *args):
            pass

    sp = free_port()
    be = http.server.ThreadingHTTPServer(('127.0.0.1', sp), SSEHandler)
    threading.Thread(target=be.serve_forever, daemon=True).start()
    SERVERS.append(be)

    def h2_post(port, path, parts, timeout=4.0):
        c = h2conn.H2Connection(
            config=h2config.H2Configuration(client_side=True,
                                             header_encoding='utf-8'))
        sk = socket.create_connection(('127.0.0.1', port), timeout)
        sk.settimeout(timeout)
        c.initiate_connection()
        sk.sendall(c.data_to_send())
        time.sleep(0.03)
        try:
            c.receive_data(sk.recv(4096))
        except Exception:
            pass
        body = b''.join(parts)
        c.send_headers(1, [
            (':method', 'POST'), (':scheme', 'http'),
            (':authority', '127.0.0.1'), (':path', path),
            ('content-type', 'application/octet-stream'),
            ('content-length', str(len(body))),
        ], end_stream=False)
        sk.sendall(c.data_to_send())
        for part in parts:
            c.send_data(1, part, end_stream=False)
            sk.sendall(c.data_to_send())
            time.sleep(0.01)
        c.send_data(1, b'', end_stream=True)
        sk.sendall(c.data_to_send())
        status = None
        data = b''
        end = time.time() + timeout
        while time.time() < end:
            try:
                raw = sk.recv(65536)
            except OSError:
                break
            if not raw:
                break
            done = False
            for ev in c.receive_data(raw):
                if isinstance(ev, h2events.ResponseReceived):
                    for k, v in ev.headers:
                        if k == ':status':
                            status = int(v)
                elif isinstance(ev, h2events.DataReceived):
                    data += ev.data
                    c.acknowledge_received_data(ev.flow_controlled_length,
                                                ev.stream_id)
                elif isinstance(ev, h2events.StreamEnded):
                    done = True
            out = c.data_to_send()
            if out:
                sk.sendall(out)
            if done:
                break
        sk.close()
        return status, data

    base_allow = ('request_headers request_body respond response_headers '
                  'response_body kv log time metrics async')
    mod = ('module wasm {\n'
           '    wasm_path %s\n'
           '    backend auto\n'
           '    fuel 50000000\n'
           '    timeout_ms 1500\n'
           '    max_instances 4\n'
           '    cache_dir %s\n'
           '    allow %s\n'
           '}\n' % (comp, cache, base_allow))
    srv_extra = ('    http2 1\n'
                 '    http2_prior_knowledge 1\n'
                 '    proxy /api 127.0.0.1:%d\n'
                 '    proxy /sse 127.0.0.1:%d\n' % (bp, sp))
    p, conf = base_conf(extra_global=mod, server_extra=srv_extra)
    srv = Server(conf, name='wasmcomp')
    if not wait_port(p, timeout=15):
        check('wasmtime: component server started', False, srv.output()[-500:])
        srv.stop()
        return
    check('wasmtime: component server started', True)

    st, h, b = request(p, '/api/echo', method='POST',
                       headers={'X-Wasm-Greet': 'hello-component'},
                       body=b'component-payload')
    try:
        data = json.loads(b.decode())
    except Exception:
        data = {}
    hdrs = data.get('headers', {})
    check('wasmtime: component request hook and response header work',
          st == 200 and h.get('x-wasm-resp') == 'rust-component' and
          hdrs.get('x-wasm-component') == 'rust',
          (st, h, b[:200]))
    check('wasmtime: component header/path/body hostcalls reach upstream',
          hdrs.get('x-wasm-seen') == 'hello-component' and
          hdrs.get('x-wasm-path') == '/api/echo' and
          hdrs.get('x-wasm-body') == 'component-payload',
          hdrs)
    check('wasmtime: component KV/time/metric host calls work',
          hdrs.get('x-wasm-kv') == 'yes' and
          hdrs.get('x-wasm-time') == 'yes', hdrs)

    st, h, b = request(p, '/api/plain', headers={'X-Wasm-Upper-Resp': '1'})
    check('wasmtime: component buffered response body replacement works',
          st == 200 and h.get('x-wasm-body-upper') == 'yes' and
          b == b.upper() and b'"PATH": "/API/PLAIN"' in b, (st, h, b[:200]))

    before = backend_hits[0]
    st, h, b = request(p, '/api/echo', headers={'X-Wasm-Deny': '1'})
    check('wasmtime: component req_respond denies without reaching backend',
          st == 403 and b == b'blocked by component\n' and
          backend_hits[0] == before, (st, b, backend_hits[0] - before))

    log = srv.output()
    check('wasmtime: component log hostcall reaches worker log',
          'arremon rust component request filter' in log, log[-300:])

    # Async guest future (host wait-ms) runs off the event loop.
    slow = {}

    def slow_req():
        t0 = time.time()
        slow['res'] = request(p, '/api/echo',
                              headers={'X-Wasm-Async-Ms': '300',
                                       'X-Wasm-Greet': 'async'})
        slow['elapsed'] = time.time() - t0

    th = threading.Thread(target=slow_req)
    th.start()
    time.sleep(0.02)
    t0 = time.time()
    st2, h2, b2 = request(p, '/api/echo')
    fast = time.time() - t0
    th.join()
    st, h, b = slow['res']
    try:
        data = json.loads(b.decode())
    except Exception:
        data = {}
    check('wasmtime: async guest wait completes and sets header',
          st == 200 and slow['elapsed'] >= 0.25 and
          data.get('headers', {}).get('x-wasm-async') == 'waited-300',
          (st, slow.get('elapsed'), b[:200]))
    check('wasmtime: async guest does not block unrelated requests',
          st2 == 200 and fast < 0.20, (st2, fast))

    st, h, b = request(p, '/api/plain', headers={'X-Wasm-Trap': '1'})
    st2, h2, b2 = request(p, '/api/echo')
    check('wasmtime: guest trap becomes HTTP 500 and worker survives',
          st == 500 and st2 == 200 and srv.p.poll() is None,
          (st, st2, srv.p.poll()))

    if h2_ok:
        st, body = h2_post(p, '/api/echo', [b'hello ', b'component body'])
        try:
            data = json.loads(body.decode())
        except Exception:
            data = {}
        check('wasmtime: component streaming request-body chunk hook transforms H2 upload',
              st == 200 and data.get('body') == 'HELLO COMPONENT BODY',
              (st, body[:300]))
        st, body = h2_post(p, '/api/echo', [b'has ', b'DENY', b' body'])
        check('wasmtime: component streaming request-body chunk hook can deny',
              st == 403, (st, body[:120]))
    else:
        skip('wasmtime: H2 streaming guest body hooks', 'python h2 not installed')

    st, h, b = request(p, '/sse')
    check('wasmtime: component streaming response-body chunk hook transforms SSE',
          st == 200 and b'DATA: HELLO' in b and b'DATA: WORLD' in b,
          (st, b[:200]))

    import glob as _glob
    cached = _glob.glob(os.path.join(cache, '*.cwasm'))
    check('wasmtime: component .wasm compile writes .cwasm AOT cache',
          len(cached) == 1 and os.path.getsize(cached[0]) > 1000,
          cached)
    srv.stop()

    # Capability allowlist: only log allowed; all request/response host calls denied.
    mod_cap = ('module wasm {\n'
               '    wasm_path %s\n'
               '    fuel 50000000\n'
               '    timeout_ms 2000\n'
               '    allow log\n'
               '}\n' % comp)
    pc, confc = base_conf(extra_global=mod_cap,
                          server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srvc = Server(confc, name='wasmcompcap')
    if wait_port(pc, timeout=15):
        st, h, b = request(pc, '/api/echo', method='POST',
                           headers={'X-Wasm-Greet': 'cap'},
                           body=b'hidden')
        try:
            data = json.loads(b.decode())
        except Exception:
            data = {}
        hdrs = data.get('headers', {})
        check('wasmtime: component capability allowlist denies hostcalls cleanly',
              st == 200 and 'x-wasm-component' not in hdrs and
              'x-wasm-resp' not in h and 'x-wasm-body' not in hdrs,
              (st, hdrs, h))
        check('wasmtime: component allow log still permits logging',
              'arremon rust component request filter' in srvc.output(),
              srvc.output()[-300:])
    else:
        check('wasmtime: capability server started', False, srvc.output()[-400:])
    srvc.stop()

    # Guest wall timeout from timeout_ms becomes HTTP 500, worker survives.
    mod_to = ('module wasm {\n'
              '    wasm_path %s\n'
              '    fuel 50000000\n'
              '    timeout_ms 100\n'
              '    allow %s\n'
              '}\n' % (comp, base_allow))
    pt, conft = base_conf(extra_global=mod_to,
                          server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
    srvt = Server(conft, name='wasmcomptimeout')
    if wait_port(pt, timeout=15):
        t0 = time.time()
        st, h, b = request(pt, '/api/echo',
                           headers={'X-Wasm-Async-Ms': '800'})
        el = time.time() - t0
        st2, h2, b2 = request(pt, '/api/echo')
        check('wasmtime: guest timeout answers 500 quickly and server stays healthy',
              st == 500 and el < 0.8 and st2 == 200 and srvt.p.poll() is None,
              (st, el, st2, srvt.p.poll()))
    else:
        check('wasmtime: timeout server started', False, srvt.output()[-400:])
    srvt.stop()

    # Precompiled .cwasm direct load and corrupt artifact rejection.
    if cached:
        direct = os.path.join(d, 'direct.cwasm')
        shutil.copyfile(cached[0], direct)
        mod_c = ('module wasm {\n    wasm_path %s\n    fuel 50000000\n'
                 '    timeout_ms 2000\n    allow %s\n}\n' %
                 (direct, base_allow))
        pd, confd = base_conf(extra_global=mod_c,
                              server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
        srvd = Server(confd, name='wasmcompcwasm')
        if wait_port(pd, timeout=15):
            st, h, b = request(pd, '/api/echo',
                               headers={'X-Wasm-Greet': 'cwasm'})
            try:
                data = json.loads(b.decode())
            except Exception:
                data = {}
            check('wasmtime: precompiled .cwasm loads directly',
                  st == 200 and data.get('headers', {}).get('x-wasm-component') == 'rust',
                  (st, b[:200]))
        else:
            check('wasmtime: .cwasm server started', False, srvd.output()[-400:])
        srvd.stop()
        bad = os.path.join(d, 'bad.cwasm')
        with open(bad, 'wb') as f:
            f.write(b'not a valid precompiled component artifact')
        mod_bad = ('module wasm {\n    wasm_path %s\n    allow %s\n}\n' %
                   (bad, base_allow))
        pb, confb = base_conf(extra_global=mod_bad)
        srvb = Server(confb, name='wasmcompbad', wait=True, expect_fail=True)
        for _ in range(100):
            if srvb.p.poll() is not None:
                break
            time.sleep(0.03)
        if srvb.p.poll() is None:
            srvb.stop()
        out = srvb.output()
        check('wasmtime: corrupt .cwasm rejected at config compile',
              srvb.p.returncode not in (None, 0) and 'wasm' in out,
              (srvb.p.returncode, out[-300:]))

    # Component hot reload to a different component binary and rollback on failure.
    if os.path.exists(comp_b):
        mod_r = ('module wasm {\n    wasm_path %s\n    fuel 50000000\n'
                 '    timeout_ms 2000\n    allow %s\n}\n' %
                 (comp, base_allow))
        pr, confr = base_conf(extra_global=mod_r,
                              server_extra='    proxy /api 127.0.0.1:%d\n' % bp)
        srvr = Server(confr, name='wasmcompreload')
        if wait_port(pr, timeout=15):
            st, h, b = request(pr, '/api/echo')
            try:
                tag1 = json.loads(b.decode()).get('headers', {}).get('x-wasm-component')
            except Exception:
                tag1 = None
            confr2 = base_conf(extra_global=mod_r.replace(comp, comp_b),
                               port=pr,
                               server_extra='    proxy /api 127.0.0.1:%d\n' % bp)[1]
            with open(srvr.conf, 'w') as f:
                f.write(confr2.replace('@ADMIN@', srvr.sock))
            r = admin_cmd(srvr.sock, 'reload ' + srvr.conf)
            time.sleep(0.4)
            st, h, b = request(pr, '/api/echo')
            try:
                tag2 = json.loads(b.decode()).get('headers', {}).get('x-wasm-component')
            except Exception:
                tag2 = None
            check('wasmtime: component hot reload switches generation',
                  st == 200 and tag1 == 'rust' and tag2 == 'rust-b',
                  (r, tag1, tag2, b[:160]))
            if cached:
                badfile = os.path.join(d, 'bad-reload.cwasm')
                with open(badfile, 'wb') as f:
                    f.write(b'broken')
                bad_conf = base_conf(
                    extra_global=('module wasm {\n    wasm_path %s\n'
                                  '    allow %s\n}\n' % (badfile, base_allow)),
                    port=pr,
                    server_extra='    proxy /api 127.0.0.1:%d\n' % bp)[1]
                bad_path = os.path.join(TMP, 'wasm-comp-bad-reload.conf')
                with open(bad_path, 'w') as f:
                    f.write(bad_conf.replace('@ADMIN@', srvr.sock))
                admin_cmd(srvr.sock, 'reload ' + bad_path)
                time.sleep(0.3)
                st, h, b = request(pr, '/api/echo')
                try:
                    tag3 = json.loads(b.decode()).get('headers', {}).get('x-wasm-component')
                except Exception:
                    tag3 = None
                check('wasmtime: failed component reload keeps old generation',
                      st == 200 and tag3 == 'rust-b', (st, tag3, b[:160]))
        else:
            check('wasmtime: reload server started', False, srvr.output()[-400:])
        srvr.stop()
    else:
        skip('wasmtime: component hot reload generation switch',
             'variant-b fixture not built')

    # Proxy-Wasm compatibility adapter tests.
    if os.path.exists(proxy):
        mod_p = ('module wasm {\n'
                 '    wasm_path %s\n'
                 '    backend auto\n'
                 '    fuel 50000000\n'
                 '    timeout_ms 2000\n'
                 '    allow %s\n'
                 '}\n' % (proxy, base_allow))
        pp, confp = base_conf(extra_global=mod_p, server_extra=srv_extra)
        srvp = Server(confp, name='proxywasm')
        if wait_port(pp, timeout=15):
            st, h, b = request(pp, '/api/echo',
                               headers={'X-Proxy-Greet': 'proxy-hi'})
            try:
                data = json.loads(b.decode())
            except Exception:
                data = {}
            hdrs = data.get('headers', {})
            check('wasmtime: Proxy-Wasm adapter request/response headers and map get',
                  st == 200 and h.get('x-proxy-resp') == 'proxy-wasm' and
                  hdrs.get('x-proxy-wasm') == 'yes' and
                  hdrs.get('x-proxy-seen') == 'proxy-hi',
                  (st, h, hdrs))
            st, h, b = request(pp, '/api/echo',
                               headers={'X-Proxy-Deny': '1'})
            check('wasmtime: Proxy-Wasm send_local_response denies with 403',
                  st == 403 and b == b'blocked by proxy-wasm\n', (st, b))
            if h2_ok:
                st, body = h2_post(pp, '/api/echo', [b'hello ', b'proxy body'])
                try:
                    pdata = json.loads(body.decode()).get('body')
                except Exception:
                    pdata = None
                check('wasmtime: Proxy-Wasm streaming H2 request-body hook uppercases',
                      st == 200 and pdata == 'HELLO PROXY BODY', (st, body[:200]))
            st, h, b = request(pp, '/sse', headers={'X-Proxy-Upper': '1'})
            check('wasmtime: Proxy-Wasm streaming response-body hook uppercases SSE',
                  st == 200 and b'DATA: HELLO' in b and b'DATA: WORLD' in b,
                  (st, b[:200]))
            check('wasmtime: Proxy-Wasm proxy_log reaches worker log',
                  'proxy-wasm fixture request' in srvp.output(),
                  srvp.output()[-300:])
        else:
            check('wasmtime: Proxy-Wasm server started', False, srvp.output()[-500:])
        srvp.stop()
    else:
        skip('wasmtime: Proxy-Wasm adapter', 'proxy fixture not built')


def test_request_body_streaming():
    """H2 streamed request-body relay to proxy/FastCGI without core buffering."""
    try:
        import h2.config
        import h2.connection
        import h2.events
    except ImportError:
        skip('request_body_streaming: HTTP/2', 'python h2 not installed')
        return
    bp = free_port()
    fp = free_port()
    proxy_marker = os.path.join(TMP, 'h2-proxy-part1')
    fcgi_marker = os.path.join(TMP, 'h2-fcgi-part1')
    for mf in (proxy_marker, fcgi_marker):
        try:
            os.unlink(mf)
        except OSError:
            pass
    part1_event = threading.Event()

    class StreamHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_POST(self):
            te = self.headers.get('Transfer-Encoding', '')
            cl = self.headers.get('Content-Length')
            data = b''
            trailers = {}
            r = self.rfile
            if 'chunked' in te.lower() or cl is None:
                while True:
                    line = r.readline()
                    if not line:
                        break
                    sz = int(line.split(b';')[0].strip() or b'0', 16)
                    if sz == 0:
                        while True:
                            l = r.readline()
                            if l in (b'\r\n', b'\n', b''):
                                break
                            if b':' in l:
                                k, v = l.decode().split(':', 1)
                                trailers[k.strip().lower()] = v.strip()
                        break
                    part = r.read(sz)
                    r.read(2)
                    data += part
                    if b'PART1' in data:
                        part1_event.set()
            else:
                n = int(cl or '0')
                data = r.read(n) if n else b''
            out = json.dumps({
                'body': data.decode('latin1') if len(data) <= 4096 else '',
                'len': len(data),
                'sha': hashlib.sha256(data).hexdigest(),
                'trailers': trailers,
                'te': te,
            }, separators=(',', ':')).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    be = http.server.ThreadingHTTPServer(('127.0.0.1', bp), StreamHandler)
    threading.Thread(target=be.serve_forever, daemon=True).start()
    SERVERS.append(be)
    env = dict(os.environ)
    env['MF_FCGI_STREAM_MARKER'] = fcgi_marker
    fcgi = subprocess.Popen(['python3', os.path.join(ROOT, 'test', 'fcgi_responder.py'),
                             '127.0.0.1:%d' % fp],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            env=env)
    PROCS.append(fcgi)
    if not wait_port(fp):
        check('request_body_streaming: FastCGI fixture started', False)
        return
    p, conf = base_conf(
        server_extra='    http2 1\n    http2_prior_knowledge 1\n'
                     '    proxy /api 127.0.0.1:%d\n'
                     '    fastcgi /php 127.0.0.1:%d /index.php\n' % (bp, fp))
    srv = Server(conf, name='h2stream')
    if not wait_port(p):
        check('request_body_streaming: server started', False, srv.output()[-300:])
        return

    def h2_post(path, steps, content_length=None, trailers=None, timeout=5.0):
        c = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=True,
                                             header_encoding='utf-8'))
        s = socket.create_connection(('127.0.0.1', p), timeout)
        s.settimeout(timeout)
        c.initiate_connection()
        s.sendall(c.data_to_send())
        time.sleep(0.02)
        try:
            c.receive_data(s.recv(4096))
        except Exception:
            pass
        hdrs = [(':method', 'POST'), (':scheme', 'http'),
                (':authority', '127.0.0.1'), (':path', path),
                ('content-type', 'application/octet-stream')]
        if content_length is not None:
            hdrs.append(('content-length', str(content_length)))
        c.send_headers(1, hdrs, end_stream=False)
        s.sendall(c.data_to_send())
        state = {'status': None, 'data': b'', 'done': False}

        def drain(wait):
            s.settimeout(wait)
            try:
                d = s.recv(65536)
            except (socket.timeout, TimeoutError, OSError):
                return False
            finally:
                s.settimeout(timeout)
            if not d:
                return False
            for ev in c.receive_data(d):
                if isinstance(ev, h2.events.ResponseReceived):
                    for k, v in ev.headers:
                        if k == ':status':
                            state['status'] = int(v)
                elif isinstance(ev, h2.events.DataReceived):
                    state['data'] += ev.data
                    c.acknowledge_received_data(ev.flow_controlled_length,
                                                ev.stream_id)
                elif isinstance(ev, h2.events.StreamEnded):
                    state['done'] = True
            out = c.data_to_send()
            if out:
                s.sendall(out)
            return True

        def send_part(part):
            off = 0
            while off < len(part):
                n = min(len(part) - off, 8192)
                while True:
                    try:
                        c.send_data(1, part[off:off + n], end_stream=False)
                        break
                    except h2.exceptions.FlowControlError:
                        if not drain(0.5):
                            raise
                s.sendall(c.data_to_send())
                off += n
                if (off // 8192) % 4 == 0:
                    drain(0.001)

        for step in steps:
            part = step() if callable(step) else step
            if part:
                send_part(part)
        if trailers:
            c.send_headers(1, trailers, end_stream=True)
        else:
            c.send_data(1, b'', end_stream=True)
        s.sendall(c.data_to_send())
        end = time.time() + timeout
        while time.time() < end and not state['done']:
            drain(min(0.2, max(0.005, end - time.time())))
        s.close()
        return state['status'], state['data']

    try:
        # 1. Proxy without Content-Length + trailers: backend must observe
        # PART1 before the client sends PART2.
        part1_event.clear()
        seen = [False]

        def wait_proxy_part1():
            seen[0] = part1_event.wait(2.0)
            return b'PART2'

        st, body = h2_post('/api/sink?x=1', [b'PART1-', wait_proxy_part1],
                           trailers=[('x-h2-trailer', 'tval')])
        try:
            j = json.loads(body.decode('latin1'))
        except Exception:
            j = {}
        check('request_body_streaming: H2 proxy relays chunked body before END_STREAM',
              seen[0] and st == 200 and j.get('body') == 'PART1-PART2' and
              j.get('te', '').lower() == 'chunked', (seen[0], st, j, body[:120]))
        check('request_body_streaming: H2 proxy forwards request trailers on streamed upload',
              j.get('trailers', {}).get('x-h2-trailer') == 'tval', (st, j, body[:200]))

        # 2. Proxy with Content-Length still streams incrementally.
        part1_event.clear()
        seen[0] = False
        st, body = h2_post('/api/sink', [b'PART1-', wait_proxy_part1],
                           content_length=11)
        try:
            j = json.loads(body.decode('latin1'))
        except Exception:
            j = {}
        check('request_body_streaming: H2 proxy streams declared-length body early',
              seen[0] and st == 200 and j.get('len') == 11 and
              j.get('body') == 'PART1-PART2', (seen[0], st, j, body[:120]))

        # 3. Large upload crosses the H2 per-stream flow-control window many
        # times; deferred WINDOW_UPDATEs must keep data intact.
        big = bytes((i * 13 + 7) & 0xff for i in range(512 * 1024))
        st, body = h2_post('/api/sink',
                           [big[i:i + 16384] for i in range(0, len(big), 16384)],
                           content_length=len(big))
        try:
            j = json.loads(body.decode('latin1'))
        except Exception:
            j = {}
        check('request_body_streaming: H2 512 KiB upload survives flow control',
              st == 200 and j.get('len') == len(big) and
              j.get('sha') == hashlib.sha256(big).hexdigest(), (st, j, body[:120]))

        # 4. FastCGI with Content-Length streams STDIN incrementally.
        try:
            os.unlink(fcgi_marker)
        except OSError:
            pass
        seen[0] = False

        def wait_fcgi_part1():
            end = time.time() + 2.0
            while time.time() < end and not os.path.exists(fcgi_marker):
                time.sleep(0.01)
            seen[0] = os.path.exists(fcgi_marker)
            return b'PART2'

        st, body = h2_post('/php/upload', [b'PART1-', wait_fcgi_part1],
                           content_length=11)
        check('request_body_streaming: H2 FastCGI relays STDIN before END_STREAM',
              seen[0] and st == 200 and b'body_len=11' in body and
              b'body=PART1-PART2' in body, (seen[0], st, body[:200]))

        # 5. FastCGI without Content-Length falls back to buffering cleanly.
        st, body = h2_post('/php/upload', [b'PART1-PART2'])
        check('request_body_streaming: H2 FastCGI without Content-Length falls back',
              st == 200 and b'body_len=11' in body and b'body=PART1-PART2' in body,
              (st, body[:200]))
    finally:
        srv.stop()
        try:
            fcgi.terminate()
            fcgi.wait(timeout=2)
        except Exception:
            pass


def test_h2_modules():
    try:
        import h2  # noqa: F401
    except Exception:
        skip('h2 modules', 'python h2 not installed')
        return
    bp = free_port()
    start_http_backend(bp, echo_handler)
    mod = 'module waf {\n    mode block\n    preset off\n    replace_response "hello world" "hello H2-WAF"\n    add_response_header X-WAF-H2 yes\n}\n'
    p, conf = base_conf(extra_global=mod,
                        server_extra='    http2 1\n    http2_prior_knowledge 1\n    proxy /api 127.0.0.1:%d\n' % bp)
    srv = Server(conf, name='h2mod')
    if not wait_port(p):
        check('h2 modules: server started', False, srv.output()[-300:])
        return
    st, h, b = h2_get(p, '/api/plain')
    check('h2 modules: WAF response hook works over HTTP/2',
          st == 200 and h.get('x-waf-h2') == 'yes' and b == b'hello H2-WAF from backend',
          (st, h, b))
    srv.stop()


def main():
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_test_headers.so')):
        print('MOD-FAIL modules not built (run make modules)', file=sys.stderr)
        return 2
    tests = [test_headers_and_reload, test_admin_module_verbs, test_geoip_module, test_log_http_module, test_lb_policy_module, test_cache_store_module, test_cache_policy_module, test_session_store_module, test_upstream_protocols, test_waf_and_mitm, test_waf_rules_soc, test_auth_basic, test_oidc, test_oidc_browser_flow, test_modsecurity_module, test_coraza_module, test_secret_provider_module,
             test_ratelimit_shared_module, test_wt_proxy_module, test_extproc, test_ldap, test_regex, test_wasm_module, test_wasmtime_backend, test_request_body_streaming, test_h2_modules, test_async_modules, test_tls_hello_phase, test_request_body_phase, test_stream_phase, test_phases_and_kv, test_cross_worker_reload, test_signed_manifests, test_pkcs11, test_tls_offload_ktls, test_http2_module_client, test_observability_apis, test_otel, test_codecs, test_security_manifest,
             test_acme]
    try:
        for t in tests:
            try:
                t()
            except Exception as e:
                check(t.__name__ + ' exception', False, repr(e))
    finally:
        for s in SERVERS:
            try:
                s.shutdown()
                s.server_close()
            except Exception:
                pass
        for p in PROCS:
            try:
                if isinstance(p, Server):
                    p.stop()
                elif p.poll() is None:
                    p.terminate()
                    p.wait(timeout=2)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
    shutil.rmtree(TMP, ignore_errors=True)
    print('module probe: %d passed, %d failed, %d skipped' % (PASS, FAIL, SKIP))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
