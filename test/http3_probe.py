#!/usr/bin/env python3
"""HTTP/3 over QUIC interop probe for quic_listen (RFC 9114 + QPACK).

For backends advertising quic_tls=1 this starts a local server, compiles
test/h3_client.c against the OpenSSL 4.x QUIC client library and runs the
client suite over a real UDP/QUIC connection (static GET/HEAD/404/Range/304/
POST/large body/concurrent streams, server control SETTINGS and QPACK
unidirectional streams, Alt-Svc). Backends without QUIC TLS report
quic_tls=0 and this probe records a passing skip.

Usage: python3 test/http3_probe.py <arremon_binary>
Prints H3-PASS <name> / H3-FAIL <name> lines; exits 0 iff all pass.
"""
import glob
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

WS = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(HERE)
CERT = os.path.join(ROOT_DIR, 'test', 'tls', 'alpha.crt')
KEY = os.path.join(ROOT_DIR, 'test', 'tls', 'alpha.key')
CLIENT_SRC = os.path.join(HERE, 'h3_client.c')

TCP_PORT = 18180
UDP_PORT = 18181

TMP = tempfile.mkdtemp(prefix='arremon-http3-')
PASS = []
FAIL = []
PROCS = []

INDEX_BODY = 'hello-http3-body-0123456789\n'
LARGE_BODY = ''.join(chr(ord('A') + (i % 26)) for i in range(5000))


def check(name, cond, detail=''):
    if cond:
        PASS.append(name)
        print('H3-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('H3-FAIL ' + name + (' :: ' + detail[:240] if detail else ''),
              flush=True)


def stop_proc(p):
    if p in PROCS:
        PROCS.remove(p)
    try:
        os.killpg(p.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        p.wait(timeout=3)
    except Exception:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            p.wait(timeout=2)
        except Exception:
            pass
    try:
        p._lf.close()
    except Exception:
        pass


def start_server(conf_text):
    path = os.path.join(TMP, 'srv.conf')
    with open(path, 'w') as f:
        f.write(conf_text)
    lf = open(path + '.log', 'wb')
    p = subprocess.Popen([WS, path], stdout=lf, stderr=lf,
                         start_new_session=True)
    p._lf = lf
    p._path = path
    PROCS.append(p)
    for _ in range(80):
        if p.poll() is not None:
            break
        try:
            s = socket.create_connection(('127.0.0.1', TCP_PORT), timeout=0.2)
            s.close()
            return p
        except OSError:
            time.sleep(0.05)
    stop_proc(p)
    raise RuntimeError('server did not start: ' +
                       open(path + '.log', errors='replace').read()[:300])


def find_openssl_prefix():
    cands = []
    if os.environ.get('MF_OPENSSL_PREFIX'):
        cands.append(os.environ['MF_OPENSSL_PREFIX'])
    home = os.path.expanduser('~')
    cands += [
        os.path.join(home, '.local', 'openssl-4.1.1'),
        os.path.join(home, '.local', 'openssl-4.1.1-zlib'),
        '/usr/local/openssl-4.1.1',
    ]
    for pre in cands:
        if (os.path.isfile(os.path.join(pre, 'include', 'openssl', 'ssl.h')) and
                glob.glob(os.path.join(pre, 'lib', 'libssl.*'))):
            return pre
    return None


def start_backend(cmd, logname, env=None):
    lf = open(os.path.join(TMP, logname), 'wb')
    p = subprocess.Popen(cmd, stdout=lf, stderr=lf,
                         start_new_session=True, env=env)
    p._lf = lf
    p._path = os.path.join(TMP, logname)
    PROCS.append(p)
    return p


def wait_port(port, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


WS_ECHO_SRC = r"""
import socket, sys, threading
port = int(sys.argv[1])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', port))
s.listen(8)
def handle(c):
    try:
        pre = b''
        while b'\n' not in pre:
            d = c.recv(4096)
            if not d:
                return
            pre += d
        rest = pre.split(b'\n', 1)[1]
        if rest:
            c.sendall(rest)
        while True:
            d = c.recv(4096)
            if not d:
                break
            c.sendall(d)
    finally:
        c.close()
while True:
    c, _ = s.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
"""


STREAM_BACKEND_SRC = r"""
import http.server, json, os, sys
port = int(sys.argv[1]); marker = sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def do_POST(self):
        te = self.headers.get('Transfer-Encoding', '')
        cl = self.headers.get('Content-Length')
        data = b''; trailers = {}
        r = self.rfile
        if 'chunked' in te.lower() or cl is None:
            while True:
                line = r.readline()
                if not line: break
                sz = int(line.split(b';')[0].strip() or b'0', 16)
                if sz == 0:
                    while True:
                        l = r.readline()
                        if l in (b'\r\n', b'\n', b''): break
                        if b':' in l:
                            k, v = l.decode().split(':', 1)
                            trailers[k.strip().lower()] = v.strip()
                    break
                part = r.read(sz); r.read(2); data += part
                if b'PART1' in data and not os.path.exists(marker):
                    open(marker, 'w').write('1')
        else:
            n = int(cl); data = r.read(n) if n else b''
        out = json.dumps({'body': data.decode() if len(data) <= 4096 else '',
                          'len': len(data), 'sum': sum(data) % 1000003,
                          'trailers': trailers, 'te': te}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(out)))
        self.end_headers(); self.wfile.write(out)
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer(('127.0.0.1', port), H)
s.serve_forever()
"""

def main():
    features = subprocess.check_output([WS, '--tls-features'],
                                       text=True, timeout=10).strip()
    quic_tls = 'quic_tls=1' in features
    if not quic_tls:
        check('backend-without-quic-tls', True)
        print('http3 probe: %d passed, %d failed' %
              (len(PASS), len(FAIL)), flush=True)
        return 0
    check('early-data-feature', 'early_data=1' in features, features)

    prefix = find_openssl_prefix()
    check('openssl4-prefix-available', prefix is not None,
          'set MF_OPENSSL_PREFIX to an OpenSSL >= 4 install')
    if not prefix:
        print('http3 probe: %d passed, %d failed' % (len(PASS), len(FAIL)),
              flush=True)
        return 1
    client_bin = os.path.join(TMP, 'h3_client')
    cmd = [os.environ.get('CC', 'cc'), '-O2', '-Wall', '-Wextra',
           '-I' + os.path.join(prefix, 'include'),
           '-I' + os.path.join(ROOT_DIR, 'src'),
           CLIENT_SRC,
           os.path.join(ROOT_DIR, 'src', 'http3.c'),
           os.path.join(ROOT_DIR, 'src', 'qpack.c'),
           os.path.join(ROOT_DIR, 'src', 'hpack.c'),
           os.path.join(ROOT_DIR, 'src', 'util.c'),
           '-L' + os.path.join(prefix, 'lib'),
           '-Wl,-rpath,' + os.path.join(prefix, 'lib'),
           '-lssl', '-lcrypto', '-o', client_bin]
    comp = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    check('h3-client-compiles', comp.returncode == 0,
          (comp.stdout + comp.stderr)[:300])
    if comp.returncode != 0:
        print('http3 probe: %d passed, %d failed' % (len(PASS), len(FAIL)),
              flush=True)
        return 1

    def run_client_mode(args, env, label, timeout=45):
        try:
            cp = subprocess.run([client_bin] + args, capture_output=True,
                                text=True, timeout=timeout, env=env)
            out = (cp.stdout or '') + (cp.stderr or '')
            rc = cp.returncode
        except subprocess.TimeoutExpired as ex:
            out = ((ex.stdout or b'').decode(errors='replace')
                   if isinstance(ex.stdout, bytes) else (ex.stdout or ''))
            out += ((ex.stderr or b'').decode(errors='replace')
                    if isinstance(ex.stderr, bytes) else (ex.stderr or ''))
            rc = -1
        if os.environ.get('MF_H3_DEBUG'):
            print(out, file=sys.stderr)
        seen = 0
        for line in out.splitlines():
            if line.startswith('H3C-PASS '):
                check(label + ':' + line[len('H3C-PASS '):].strip(), True)
                seen += 1
            elif line.startswith('H3C-FAIL '):
                check(label + ':' + line[len('H3C-FAIL '):].strip(), False)
                seen += 1
        check(label + ':ran', seen > 0 and rc == 0,
              'rc=%d out=%s' % (rc, out[-500:]))
        return out, rc

    root = os.path.join(TMP, 'root')
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write(INDEX_BODY)
    with open(os.path.join(root, 'large.txt'), 'w') as f:
        f.write(LARGE_BODY)
    with open(os.path.join(root, 'large5m.bin'), 'wb') as f:
        f.write(bytes((i * 7 + 3) & 0xff for i in range(5 * 1024 * 1024)))
    with open(os.path.join(root, 'stream.bin'), 'wb') as f:
        f.write(bytes((i * 13 + 5) & 0xff for i in range(160 * 1024)))
    wt_proxy_cfg = ''
    udp_port = 0
    wt_module = os.path.join(ROOT_DIR, 'build', 'modules',
                             'libarremon_mod_wt_proxy.so')
    if os.path.exists(wt_module):
        usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        usock.bind(('127.0.0.1', 0))
        usock.settimeout(0.2)
        udp_port = usock.getsockname()[1]
        def _udp_echo():
            while True:
                try:
                    data, addr = usock.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    usock.sendto(data, addr)
                except OSError:
                    break
        threading.Thread(target=_udp_echo, daemon=True).start()
        wt_proxy_cfg = (
            'module_dir %s\n'
            'module wt_proxy {\n'
            '    udp_upstream 127.0.0.1:%d\n'
            '    timeout_ms 200\n'
            '}\n' % (os.path.join(ROOT_DIR, 'build', 'modules'), udp_port))
    conf = ('workers 1\n' + wt_proxy_cfg +
            'server {\n'
            '    listen 127.0.0.1:%d\n'
            '    root %s\n'
            '    tls_cert %s\n'
            '    tls_key %s\n'
            '    quic_listen 127.0.0.1:%d\n'
            '    quic_idle_timeout 10\n'
            '    tls_early_data 1\n'
            '    health_path /healthz\n'
            '    metrics_path /metrics\n'
            '    proxy /node 127.0.0.1:18190\n'
            '    fastcgi /php 127.0.0.1:18191 /index.php\n'
            '    ws /ws 127.0.0.1:18192\n'
            '    proxy /sink 127.0.0.1:18193\n'
            '    proxy /down 127.0.0.1:18199\n'
            '}\n' % (TCP_PORT, root, CERT, KEY, UDP_PORT))
    p = start_server(conf)
    ws_echo_script = os.path.join(TMP, 'ws_echo.py')
    with open(ws_echo_script, 'w') as f:
        f.write(WS_ECHO_SRC)
    proxy_marker = os.path.join(TMP, 'h3_proxy_part1')
    fcgi_marker = os.path.join(TMP, 'h3_fcgi_part1')
    stream_script = os.path.join(TMP, 'stream_backend.py')
    with open(stream_script, 'w') as f:
        f.write(STREAM_BACKEND_SRC)
    b_node = start_backend(['node', os.path.join(HERE, 'node_backend.js'),
                            '18190'], 'node_be.log')
    fcgi_env = dict(os.environ)
    fcgi_env['MF_FCGI_STREAM_MARKER'] = fcgi_marker
    b_fcgi = start_backend(['python3', os.path.join(HERE, 'fcgi_responder.py'),
                            '127.0.0.1:18191'], 'fcgi_be.log', env=fcgi_env)
    b_ws = start_backend(['python3', ws_echo_script, '18192'], 'ws_be.log')
    b_stream = start_backend(['python3', stream_script, '18193', proxy_marker],
                             'stream_be.log')
    try:
        if not (wait_port(18190) and wait_port(18191) and wait_port(18192) and
                wait_port(18193)):
            check('backends-started', False,
                  open(b_node._path, errors='replace').read()[:200] +
                  open(b_fcgi._path, errors='replace').read()[:200] +
                  open(b_ws._path, errors='replace').read()[:200] +
                  open(b_stream._path, errors='replace').read()[:200])
        else:
            check('backends-started', True)
        env = dict(os.environ)
        env['LD_LIBRARY_PATH'] = (os.path.join(prefix, 'lib') + ':' +
                                  env.get('LD_LIBRARY_PATH', ''))
        try:
            run = subprocess.run([client_bin, str(UDP_PORT)],
                                 capture_output=True, text=True, timeout=90,
                                 env=env)
            out = (run.stdout or '') + (run.stderr or '')
            rc = run.returncode
        except subprocess.TimeoutExpired as ex:
            out = ((ex.stdout or b'').decode(errors='replace')
                   if isinstance(ex.stdout, bytes) else (ex.stdout or ''))
            out += ((ex.stderr or b'').decode(errors='replace')
                    if isinstance(ex.stderr, bytes) else (ex.stderr or ''))
            rc = -1
        if os.environ.get('MF_H3_DEBUG'):
            print(out, file=sys.stderr)
        seen = 0
        for line in out.splitlines():
            if line.startswith('H3C-PASS '):
                check(line[len('H3C-PASS '):].strip(), True)
                seen += 1
            elif line.startswith('H3C-FAIL '):
                check(line[len('H3C-FAIL '):].strip(), False)
                seen += 1
        check('h3-client-suite-ran', seen > 0 and rc == 0,
              'rc=%d out=%s' % (rc, out[-600:]))
        for mf in (proxy_marker, fcgi_marker):
            try:
                os.unlink(mf)
            except OSError:
                pass
        try:
            up = subprocess.run([client_bin, str(UDP_PORT), 'upload',
                                 proxy_marker, fcgi_marker],
                                capture_output=True, text=True, timeout=30,
                                env=env)
            uout = (up.stdout or '') + (up.stderr or '')
            urc = up.returncode
        except subprocess.TimeoutExpired as ex:
            uout = ((ex.stdout or b'').decode(errors='replace')
                    if isinstance(ex.stdout, bytes) else (ex.stdout or ''))
            uout += ((ex.stderr or b'').decode(errors='replace')
                     if isinstance(ex.stderr, bytes) else (ex.stderr or ''))
            urc = -1
        if os.environ.get('MF_H3_DEBUG'):
            print(uout, file=sys.stderr)
        useen = 0
        for line in uout.splitlines():
            if line.startswith('H3C-PASS '):
                check(line[len('H3C-PASS '):].strip(), True)
                useen += 1
            elif line.startswith('H3C-FAIL '):
                check(line[len('H3C-FAIL '):].strip(), False)
                useen += 1
        check('h3-upload-suite-ran', useen >= 4 and urc == 0,
              'rc=%d out=%s' % (urc, uout[-600:]))
        check('server-alive-after-http3', p.poll() is None,
              'server exited %r log=%s' %
              (p.poll(), open(p._path + '.log', errors='replace').read()[:300]))
    finally:
        stop_proc(p)
        for bp in (b_node, b_fcgi, b_ws, b_stream):
            stop_proc(bp)

    # HTTP/3 async module pause/resume, timeout and disconnect cleanup.
    async_mod = os.path.join(ROOT_DIR, 'build', 'modules',
                             'libarremon_mod_test_async.so')
    if not (os.path.exists(async_mod) and
            os.path.exists(async_mod + '.manifest')):
        print('H3-SKIP async module tests (build/modules test_async missing)')
    else:
        env = dict(os.environ)
        env['LD_LIBRARY_PATH'] = (os.path.join(prefix, 'lib') + ':' +
                                  env.get('LD_LIBRARY_PATH', ''))
        b_async = start_backend(['node', os.path.join(HERE, 'node_backend.js'),
                                 '18190'], 'node_async.log')
        async_conf = ('workers 1\n'
                      'module_dir %s\n'
                      'module test_async {\n'
                      '    async_path /node\n'
                      '    delay_ms 150\n'
                      '    header_name X-Mod-Injected\n'
                      '    header_value async-ok\n'
                      '}\n'
                      'server {\n'
                      '    listen 127.0.0.1:%d\n'
                      '    root %s\n'
                      '    tls_cert %s\n'
                      '    tls_key %s\n'
                      '    quic_listen 127.0.0.1:%d\n'
                      '    quic_idle_timeout 10\n'
                      '    proxy /node 127.0.0.1:18190\n'
                      '}\n' % (os.path.join(ROOT_DIR, 'build', 'modules'),
                                TCP_PORT, root, CERT, KEY, UDP_PORT))
        wait_port(18190)
        p_async = start_server(async_conf)
        try:
            run_client_mode([str(UDP_PORT), 'async'], env, 'h3async', 30)
            run_client_mode([str(UDP_PORT), 'fetch', '/index.html', '200'],
                            env, 'h3async-after', 20)
            check('h3async:server-alive', p_async.poll() is None)
        finally:
            stop_proc(p_async)
            stop_proc(b_async)

        deny_conf = ('workers 1\n'
                     'module_dir %s\n'
                     'module test_async {\n'
                     '    async_path /async\n'
                     '    delay_ms 60\n'
                     '    deny 1\n'
                     '}\n'
                     'server {\n'
                     '    listen 127.0.0.1:%d\n'
                     '    root %s\n'
                     '    tls_cert %s\n'
                     '    tls_key %s\n'
                     '    quic_listen 127.0.0.1:%d\n'
                     '    quic_idle_timeout 10\n'
                     '}\n' % (os.path.join(ROOT_DIR, 'build', 'modules'),
                               TCP_PORT, root, CERT, KEY, UDP_PORT))
        p_deny = start_server(deny_conf)
        try:
            run_client_mode([str(UDP_PORT), 'fetch', '/async', '403',
                             'async denied'], env, 'h3deny', 20)
        finally:
            stop_proc(p_deny)

        timeout_conf = ('workers 1\n'
                        'module_timeout 200\n'
                        'module_dir %s\n'
                        'module test_async {\n'
                        '    async_path /async\n'
                        '    delay_ms 800\n'
                        '}\n'
                        'server {\n'
                        '    listen 127.0.0.1:%d\n'
                        '    root %s\n'
                        '    tls_cert %s\n'
                        '    tls_key %s\n'
                        '    quic_listen 127.0.0.1:%d\n'
                        '    quic_idle_timeout 10\n'
                        '}\n' % (os.path.join(ROOT_DIR, 'build', 'modules'),
                                  TCP_PORT, root, CERT, KEY, UDP_PORT))
        p_to = start_server(timeout_conf)
        try:
            run_client_mode([str(UDP_PORT), 'fetch', '/async', '504'],
                            env, 'h3timeout', 20)
            run_client_mode([str(UDP_PORT), 'fetch', '/index.html', '200'],
                            env, 'h3timeout-after', 20)
            check('h3timeout:server-alive', p_to.poll() is None)
        finally:
            stop_proc(p_to)

    # Graceful shutdown: GOAWAY advertises the last accepted request stream
    # (stream 0) on the control stream while the server drains on SIGTERM.
    conf2 = ('workers 1\n'
             'server {\n'
             '    listen 127.0.0.1:%d\n'
             '    root %s\n'
             '    tls_cert %s\n'
             '    tls_key %s\n'
             '    quic_listen 127.0.0.1:%d\n'
             '    quic_idle_timeout 10\n'
             '}\n' % (TCP_PORT, root, CERT, KEY, UDP_PORT))
    p2 = start_server(conf2)
    try:
        env = dict(os.environ)
        env['LD_LIBRARY_PATH'] = (os.path.join(prefix, 'lib') + ':' +
                                  env.get('LD_LIBRARY_PATH', ''))
        cp = subprocess.Popen([client_bin, str(UDP_PORT), 'goaway'],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, env=env)
        ready = False
        goaway_out = ''
        deadline = time.time() + 20
        try:
            while time.time() < deadline:
                line = cp.stdout.readline()
                if not line:
                    break
                goaway_out += line
                if line.strip() == 'H3C-READY':
                    ready = True
                    break
            if ready:
                p2.terminate()
                try:
                    rest, err = cp.communicate(timeout=15)
                except subprocess.TimeoutExpired:
                    cp.kill()
                    rest, err = cp.communicate(timeout=5)
                goaway_out += rest + err
            else:
                cp.kill()
                rest, err = cp.communicate(timeout=5)
                goaway_out += rest + err
            p2.wait(timeout=8)
        except Exception as ex:
            goaway_out += '\nprobe exception: %r' % (ex,)
            try:
                cp.kill()
            except Exception:
                pass
            try:
                p2.kill()
                p2.wait(timeout=3)
            except Exception:
                pass
        check('h3-goaway-graceful-shutdown',
              ready and 'H3C-PASS server-goaway-graceful' in goaway_out,
              'ready=%r out=%s' % (ready, goaway_out[-500:]))
    finally:
        stop_proc(p2)

    print('http3 probe: %d passed, %d failed' % (len(PASS), len(FAIL)),
          flush=True)
    if FAIL:
        print('failed checks: ' + ', '.join(FAIL), file=sys.stderr)
    return 0 if not FAIL else 1


if __name__ == '__main__':
    sys.exit(main())
