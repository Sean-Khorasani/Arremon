#!/usr/bin/env python3
"""Session-features probe for Arremon: the directives/features that had no
dedicated coverage (WAF deny_ip/deny_path, error_page, strict_host,
max_requests_per_conn, route_rate_limit, route_mirror, admin_token,
log_rotate_size/count, shutdown_grace) plus regression tests for the
config-hardening fixes (negative sizes, unset ${ENV} secrets, oversized
unix socket paths) and backend framing validation (malformed/duplicate/
conflicting Content-Length -> 502).

All listeners use ephemeral ports so parallel runs cannot collide.
Usage: python3 test/session_features_probe.py <arremon_binary>
"""
import http.server
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

WS = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else './arremon')
MODDIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'build', 'modules')
PASS = 0
FAIL = 0
PROCS = []
TMPDIR = None


def ok(name):
    global PASS
    PASS += 1
    print('SF-PASS ' + name, flush=True)


def bad(name, detail=''):
    global FAIL
    FAIL += 1
    print('SF-FAIL ' + name + ((' (' + detail + ')') if detail else ''),
          flush=True)


def check(name, cond, detail=''):
    if cond:
        ok(name)
    else:
        bad(name, detail)


def metric_value(text, name, labels=None):
    """Return the sample value for name{labels} in Prometheus text, or -1."""
    labels = labels or {}
    for line in text.splitlines():
        if not line.startswith(name + '{'):
            continue
        ok_labels = True
        for k, v in labels.items():
            if ('%s="%s"' % (k, v)) not in line:
                ok_labels = False
                break
        if not ok_labels:
            continue
        try:
            return int(float(line.rsplit(' ', 1)[1]))
        except Exception:
            return -1
    return -1


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(('127.0.0.1', port), 0.5)
            s.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def start(conf_text, env=None, name='inst'):
    """Write conf, launch arremon, return (proc, dict-of-named-ports filled
    by caller via conf parsing)."""
    path = os.path.join(TMPDIR, name + '.conf')
    with open(path, 'w') as f:
        f.write(conf_text)
    e = dict(os.environ)
    if env:
        e.update(env)
    p = subprocess.Popen([WS, path], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, env=e)
    PROCS.append(p)
    return p


def stop(proc, grace=6.0):
    if proc.poll() is not None:
        return proc.returncode
    proc.terminate()
    end = time.time() + grace
    while time.time() < end and proc.poll() is None:
        time.sleep(0.05)
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    return proc.returncode


def ports_of(conf_text):
    """Map every 'listen 127.0.0.1:P' occurrence to its port (dedup)."""
    out = []
    for m in re.finditer(r'listen\s+127\.0\.0\.1:(\d+)', conf_text):
        p = int(m.group(1))
        if p not in out:
            out.append(p)
    return out


class Resp:
    __slots__ = ('status', 'headers', 'body')

    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.body = body


def parse_response(data):
    head, _, body = data.partition(b'\r\n\r\n')
    lines = head.split(b'\r\n')
    status = 0
    m = re.match(rb'HTTP/1\.[01] (\d{3})', lines[0])
    if m:
        status = int(m.group(1))
    headers = {}
    for ln in lines[1:]:
        if b':' in ln:
            k, _, v = ln.partition(b':')
            headers[k.strip().lower().decode()] = v.strip().decode()
    return Resp(status, headers, body)


def http1(port, path, method='GET', headers=None, body=None,
          timeout=5.0, expect_eof=True):
    """One request over a fresh connection with Connection: close.
    Returns Resp or raises."""
    s = socket.create_connection(('127.0.0.1', port), timeout)
    s.settimeout(timeout)
    try:
        hs = dict(headers or {})
        if not any(k.lower() == 'host' for k in hs):
            hs['Host'] = '127.0.0.1'
        if not any(k.lower() == 'connection' for k in hs):
            hs['Connection'] = 'close'
        hdr = ''
        for k, v in hs.items():
            hdr += '%s: %s\r\n' % (k, v)
        req = ('%s %s HTTP/1.1\r\n%s\r\n' % (method, path, hdr)).encode()
        if body is not None:
            req += body if isinstance(body, bytes) else body.encode()
        s.sendall(req)
        chunks = []
        while True:
            try:
                b = s.recv(65536)
            except socket.timeout:
                break
            if not b:
                break
            chunks.append(b)
        data = b''.join(chunks)
        if not data:
            raise ConnectionError('empty response')
        return parse_response(data)
    finally:
        s.close()


def raw_conn(port, timeout=5.0):
    s = socket.create_connection(('127.0.0.1', port), timeout)
    s.settimeout(timeout)
    return s


def read_one_response(s):
    """Read exactly one response (headers + content-length/framed body)."""
    buf = b''
    while b'\r\n\r\n' not in buf:
        b = s.recv(65536)
        if not b:
            return None
        buf += b
    head, _, rest = buf.partition(b'\r\n\r\n')
    lines = head.split(b'\r\n')
    status = 0
    m = re.match(rb'HTTP/1\.[01] (\d{3})', lines[0])
    if m:
        status = int(m.group(1))
    headers = {}
    for ln in lines[1:]:
        if b':' in ln:
            k, _, v = ln.partition(b':')
            headers[k.strip().lower().decode()] = v.strip().decode()
    cl = int(headers.get('content-length', '0') or 0)
    body = rest
    while len(body) < cl:
        b = s.recv(65536)
        if not b:
            break
        body += b
    return Resp(status, headers, body[:cl])

# ---------------------------------------------------------------- scenarios

def scenario_waf_errors(tmp):
    """deny_path / deny_ip / error_page / max_requests_per_conn / strict_host."""
    root = os.path.join(tmp, 'waf')
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write('waf-root\n')
    with open(os.path.join(root, '404.html'), 'w') as f:
        f.write('CUSTOM-404-BODY\n')
    with open(os.path.join(root, 'alpha.txt'), 'w') as f:
        f.write('alpha-body\n')

    p_waf, p_dip, p_strict = free_port(), free_port(), free_port()
    conf = '''workers 1
admin_listen none

server {
    listen 127.0.0.1:%d
    root %s
    deny_path /admin
    deny_path /secret
    error_page 404 /404.html
    max_requests_per_conn 3
}

server {
    listen 127.0.0.1:%d
    root %s
    deny_ip 127.0.0.1
}

server {
    listen 127.0.0.1:%d
    root %s
    server_name alpha.test
    strict_host 1
}
''' % (p_waf, root, p_dip, root, p_strict, root)
    proc = start(conf, name='waf')
    if not all(wait_port(p) for p in (p_waf, p_dip, p_strict)):
        bad('waf/errors: server did not start',
            (proc.stdout.read().decode()[:200] if proc.stdout else ''))
        return

    # --- deny_path: exact + prefix semantics, allowed paths unaffected
    try:
        r = http1(p_waf, '/admin')
        check('waf deny_path exact prefix 403', r.status == 403,
              'got %d' % r.status)
        r = http1(p_waf, '/admin/sub/page')
        check('waf deny_path deeper prefix 403', r.status == 403,
              'got %d' % r.status)
        r = http1(p_waf, '/secretive')
        check('waf deny_path prefix-of-longer 403', r.status == 403,
              'got %d' % r.status)
        r = http1(p_waf, '/index.html')
        check('waf non-denied path 200', r.status == 200, 'got %d' % r.status)
        r = http1(p_waf, '/administrative')
        check('waf deny_path prefix matches longer name (documented behavior)',
              r.status == 403, 'got %d' % r.status)
    except Exception as e:
        bad('waf deny_path', repr(e))

    # --- error_page 404: custom body, status preserved
    try:
        r = http1(p_waf, '/definitely-missing')
        check('error_page 404 status preserved', r.status == 404,
              'got %d' % r.status)
        check('error_page 404 custom body served',
              b'CUSTOM-404-BODY' in r.body, 'body=%r' % r.body[:80])
    except Exception as e:
        bad('error_page', repr(e))

    # --- max_requests_per_conn: keep-alive recycled after the cap
    try:
        s = raw_conn(p_waf)
        statuses = []
        close_seen = False
        for i in range(6):
            s.sendall(('GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n'
                       'Connection: keep-alive\r\n\r\n').encode())
            r = read_one_response(s)
            if r is None:
                break
            statuses.append(r.status)
            if r.headers.get('connection', '').lower() == 'close':
                close_seen = True
                break
        s.close()
        check('max_requests_per_conn serves exactly the cap',
              statuses == [200] * 3, 'got %r' % statuses)
        check('max_requests_per_conn closes at the cap', close_seen)
        # new connection resets the budget
        r = http1(p_waf, '/index.html')
        check('max_requests_per_conn resets per connection',
              r.status == 200, 'got %d' % r.status)
    except Exception as e:
        bad('max_requests_per_conn', repr(e))

    # --- deny_ip: every request from the denied address is 403
    try:
        r = http1(p_dip, '/index.html')
        check('deny_ip 403 for listed address', r.status == 403,
              'got %d' % r.status)
        r = http1(p_dip, '/nonexistent')
        check('deny_ip precedes error routing (403 not 404)',
              r.status == 403, 'got %d' % r.status)
    except Exception as e:
        bad('deny_ip', repr(e))

    # --- strict_host: mismatched Host -> 421, matching Host -> 200
    try:
        r = http1(p_strict, '/index.html',
                  headers={'Host': 'alpha.test'})
        check('strict_host matching host 200', r.status == 200,
              'got %d' % r.status)
        r = http1(p_strict, '/index.html',
                  headers={'Host': 'evil.test'})
        check('strict_host mismatched host 421', r.status == 421,
              'got %d' % r.status)
        r = http1(p_strict, '/index.html',
                  headers={'Host': 'ALPHA.TEST'})
        check('strict_host case-insensitive match 200', r.status == 200,
              'got %d' % r.status)
    except Exception as e:
        bad('strict_host', repr(e))


class CountingBackend(threading.Thread):
    """Tiny HTTP backend that counts requests and replies 200 ok."""

    daemon = True

    def __init__(self, delay=0.0):
        super().__init__()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.count = 0
        self.delay = delay
        self._stop = False

    def run(self):
        while not self._stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,),
                             daemon=True).start()

    def _serve(self, c):
        try:
            c.settimeout(5)
            data = b''
            while b'\r\n\r\n' not in data:
                b = c.recv(65536)
                if not b:
                    break
                data += b
            if self.delay:
                time.sleep(self.delay)
            c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n'
                      b'Connection: close\r\n\r\nok')
            self.count += 1
        except Exception:
            pass
        finally:
            c.close()

    def stop(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


def scenario_ratelimit_mirror(tmp):
    """route_rate_limit 429 semantics + route_mirror delivery, failure
    isolation and bounded mirror threads under a blackholed target."""
    root = os.path.join(tmp, 'rlm')
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write('rlm-root\n')

    echo = CountingBackend()
    echo.start()
    p_main = free_port()
    p_blk = free_port()   # second block: mirror only to a blackholed address
    mirror_be = CountingBackend()
    mirror_be.start()
    blackhole = '10.255.255.1:9'  # typically unroutable -> SYN timeout
    conf = '''workers 1
admin_listen none

server {
    listen 127.0.0.1:%d
    root %s
    proxy /echo 127.0.0.1:%d
    proxy /rl 127.0.0.1:%d
    route_rate_limit /rl 5 60
    route_mirror /echo 127.0.0.1:%d
}

server {
    listen 127.0.0.1:%d
    root %s
    proxy /echo 127.0.0.1:%d
    route_mirror /echo %s
}
''' % (p_main, root, echo.port, echo.port, mirror_be.port,
       p_blk, root, echo.port, blackhole)
    proc = start(conf, name='rlm')
    if not (wait_port(p_main) and wait_port(p_blk)):
        bad('ratelimit/mirror: server did not start')
        return
    try:
        # --- route_rate_limit: fixed window, exactly `limit` pass then 429
        base = echo.count
        results = []
        for _ in range(8):
            results.append(http1(p_main, '/rl').status)
        check('route_rate_limit allows exactly the limit',
              results[:5] == [200] * 5, 'got %r' % results)
        check('route_rate_limit 429 after the limit',
              all(s == 429 for s in results[5:]), 'got %r' % results)
        # other routes unaffected while /rl is limited
        check('route_rate_limit isolates other routes',
              http1(p_main, '/echo').status == 200)

        # --- route_mirror: mirrored requests reach the mirror target
        time.sleep(0.5)  # let async mirror workers from earlier requests drain
        before_mirror = mirror_be.count
        codes = [http1(p_main, '/echo').status for _ in range(10)]
        time.sleep(0.3)  # mirror threads are async
        check('route_mirror primary unaffected', codes == [200] * 10,
              'got %r' % codes)
        check('route_mirror delivers to mirror target',
              mirror_be.count - before_mirror == 10,
              'mirror saw %d' % (mirror_be.count - before_mirror))

        # --- mirror failure isolation + bounded threads: blast a server
        # whose mirror targets are a dead port and a blackholed address.
        thfile = '/proc/%d/status' % proc.pid
        max_threads = 0
        stop_blast = threading.Event()

        def sampler():
            nonlocal max_threads
            while not stop_blast.is_set():
                try:
                    with open(thfile) as f:
                        for ln in f:
                            if ln.startswith('Threads:'):
                                max_threads = max(max_threads,
                                                  int(ln.split()[1]))
                                break
                except OSError:
                    return
                time.sleep(0.01)

        samp = threading.Thread(target=sampler, daemon=True)
        samp.start()
        codes = []
        t0 = time.time()
        for _ in range(300):
            try:
                codes.append(http1(p_blk, '/echo', timeout=3.0).status)
            except Exception:
                codes.append(0)
        elapsed = time.time() - t0
        stop_blast.set()
        samp.join(timeout=2)
        good = sum(1 for c in codes if c == 200)
        check('mirror blackhole: primary serves all requests',
              good == 300, '%d/300 ok in %.1fs' % (good, elapsed))
        check('mirror blackhole: threads bounded (cap 128)',
              max_threads < 220, 'max threads observed: %d' % max_threads)
    finally:
        echo.stop()
        mirror_be.stop()


def admin_cmd(sock, line, timeout=3.0):
    """Send one line to the unix admin socket and return the reply text."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(sock)
        s.sendall((line + '\n').encode())
        chunks = []
        while True:
            try:
                b = s.recv(8192)
            except socket.timeout:
                break
            if not b:
                break
            chunks.append(b)
        return b''.join(chunks).decode(errors='replace')
    finally:
        s.close()


def scenario_admin_token(tmp):
    """admin_token gates the control socket: missing/wrong -> ERR,
    correct -> command executes."""
    root = os.path.join(tmp, 'adm')
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write('adm\n')
    sock = os.path.join(tmp, 'admin.sock')
    port = free_port()
    conf = '''workers 1
admin_listen %s
admin_token probe-secret-tok

server {
    listen 127.0.0.1:%d
    root %s
}
''' % (sock, port, root)
    proc = start(conf, name='adm')
    started = wait_port(port)
    deadline = time.time() + 5
    while time.time() < deadline and not os.path.exists(sock):
        time.sleep(0.05)
    check('admin_token: server started with unix admin socket',
          started and os.path.exists(sock))
    if started and os.path.exists(sock):
        try:
            out = admin_cmd(sock, 'token wrong-tok stats')
            check('admin_token wrong token rejected',
                  'ERR auth failed' in out, 'got %r' % out[:80])
            out = admin_cmd(sock, 'stats')
            check('admin_token missing token rejected',
                  'ERR auth required' in out, 'got %r' % out[:80])
            out = admin_cmd(sock, 'ping')
            check('admin_token gates ping too',
                  'ERR auth required' in out, 'got %r' % out[:80])
            out = admin_cmd(sock, 'token probe-secret-tok stats')
            check('admin_token correct token accepted',
                  'workers=' in out and 'ERR' not in out,
                  'got %r' % out[:80])
            out = admin_cmd(sock, 'token probe-secret-tok   ping')
            check('admin_token extra spacing accepted',
                  'PONG' in out and 'ERR' not in out, 'got %r' % out[:80])
        except Exception as e:
            bad('admin_token exchange', repr(e))
    stop(proc)


def wait_file(path, timeout=4.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(path):
            return True
        time.sleep(0.05)
    return os.path.exists(path)


def scenario_log_rotation(tmp):
    """log_rotate_size/log_rotate_count: size-based rotation with .1..N
    generations, bounded file count, and rotation across worker processes."""
    root = os.path.join(tmp, 'rot')
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write('rotation-root\n')
    for workers in (1, 2):
        logdir = os.path.join(tmp, 'rotlogs%d' % workers)
        os.makedirs(logdir, exist_ok=True)
        logf = os.path.join(logdir, 'arremon.log')
        port = free_port()
        conf = '''workers %d
admin_listen none
log_file %s
log_rotate_size 2048
log_rotate_count 3
log_level info

server {
    listen 127.0.0.1:%d
    root %s
}
''' % (workers, logf, port, root)
        proc = start(conf, name='rot%d' % workers)
        if not wait_port(port):
            bad('log rotation w%d: server did not start' % workers)
            continue
        try:
            for _ in range(90):
                try:
                    http1(port, '/index.html')
                except Exception:
                    pass
            # Rotation happens in the async logger thread; wait for .1 and
            # give the remaining queued lines time to flush.
            got1 = wait_file(logf + '.1', 5.0)
            time.sleep(0.6)
            check('log rotation w%d: rotation created .1' % workers, got1)
            check('log rotation w%d: active log exists' % workers,
                  os.path.exists(logf))
            check('log rotation w%d: count capped (no .4)' % workers,
                  not os.path.exists(logf + '.4'))
            if workers == 1:
                # Single worker: three generations are reachable with enough
                # traffic (90 access lines well over 3 * 2KB).
                check('log rotation w1: multi-generation .2 created',
                      os.path.exists(logf + '.2'))
                check('log rotation w1: .1 non-empty',
                      os.path.exists(logf + '.1') and
                      os.path.getsize(logf + '.1') > 0)
                check('log rotation w1: rotation enforced size bound',
                      not os.path.exists(logf + '.1') or
                      os.path.getsize(logf + '.1') < 16384,
                      'size=%d' % (os.path.getsize(logf + '.1')
                                   if os.path.exists(logf + '.1') else -1))
                # After rotation, new lines must go to the newly created
                # active file (fd reopened, not appending to .1 forever).
                # One unique request cannot cross the 2 KiB threshold from
                # the current tail, so its log line must land in logf.
                try:
                    http1(port, '/UNIQUE_MARKER_947')
                except Exception:
                    pass
                token = 'UNIQUE_MARKER_947'
                deadline = time.time() + 3.0
                active_txt = ''
                while time.time() < deadline:
                    if os.path.exists(logf):
                        active_txt = open(logf, errors='replace').read()
                        if token in active_txt:
                            break
                    time.sleep(0.05)
                check('log rotation w1: new lines land in active log after rotate',
                      token in active_txt,
                      'active size=%d' % (os.path.getsize(logf)
                                          if os.path.exists(logf) else -1))
            else:
                # Multi-worker: all workers must follow the rotated file.
                # Give any in-flight writer a moment, then confirm the
                # active file stays bounded rather than growing unbounded on
                # a stale descriptor.
                sz1 = os.path.getsize(logf) if os.path.exists(logf) else 0
                for _ in range(60):
                    try:
                        http1(port, '/index.html')
                    except Exception:
                        pass
                time.sleep(0.5)
                sz2 = os.path.getsize(logf) if os.path.exists(logf) else 0
                check('log rotation w2: active log accepted post-rotation writes',
                      sz2 > 0, 'size=%d' % sz2)
                check('log rotation w2: generations bounded',
                      not os.path.exists(logf + '.4'))
        finally:
            stop(proc)


def scenario_shutdown_grace(tmp):
    """SIGTERM drains in-flight requests up to shutdown_grace; a short grace
    bounds shutdown instead of hanging on a slow backend."""
    root = os.path.join(tmp, 'gr')
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write('gr\n')
    slow_ok = CountingBackend(delay=1.2)
    slow_ok.start()
    slow_long = CountingBackend(delay=4.0)
    slow_long.start()
    try:
        # --- grace long enough: in-flight request completes ---
        p1 = free_port()
        conf = '''workers 1
admin_listen none
shutdown_grace 6

server {
    listen 127.0.0.1:%d
    root %s
    proxy /slow 127.0.0.1:%d
}
''' % (p1, root, slow_ok.port)
        proc = start(conf, name='grace_ok')
        if wait_port(p1):
            result = {}

            def do_req():
                try:
                    result['r'] = http1(p1, '/slow', timeout=6.0)
                except Exception as e:
                    result['err'] = e

            t = threading.Thread(target=do_req)
            t.start()
            time.sleep(0.3)  # request accepted and forwarded to slow backend
            proc.terminate()
            t.join(timeout=6.0)
            r = result.get('r')
            check('shutdown_grace drains in-flight request',
                  r is not None and r.status == 200 and r.body == b'ok',
                  'r=%r err=%r' % (r and r.status, result.get('err')))
            rc = stop(proc, grace=5.0)
            check('shutdown_grace exits cleanly after drain', rc == 0,
                  'rc=%r' % (rc,))
        else:
            bad('shutdown_grace drain: server did not start')

        # --- grace shorter than backend delay: shutdown is bounded ---
        p2 = free_port()
        conf = '''workers 1
admin_listen none
shutdown_grace 1

server {
    listen 127.0.0.1:%d
    root %s
    proxy /slow 127.0.0.1:%d
}
''' % (p2, root, slow_long.port)
        proc = start(conf, name='grace_short')
        if wait_port(p2):
            result = {}

            def do_req2():
                try:
                    result['r'] = http1(p2, '/slow', timeout=8.0)
                except Exception as e:
                    result['err'] = e

            t = threading.Thread(target=do_req2)
            t.start()
            time.sleep(0.3)
            t0 = time.time()
            proc.terminate()
            rc = stop(proc, grace=6.0)
            elapsed = time.time() - t0
            t.join(timeout=6.0)
            check('shutdown_grace caps shutdown with slow backend',
                  elapsed < 3.0 and rc is not None,
                  'elapsed=%.2fs rc=%r' % (elapsed, rc))
            r = result.get('r')
            check('shutdown_grace cuts request beyond grace',
                  r is None or r.status != 200,
                  'got status %r' % (r.status if r else None))
        else:
            bad('shutdown_grace short: server did not start')
    finally:
        slow_ok.stop()
        slow_long.stop()


def run_config(conf_text, tmp, name, env=None, unset=None):
    path = os.path.join(tmp, name + '.conf')
    with open(path, 'w') as f:
        f.write(conf_text)
    e = dict(os.environ)
    for k in (unset or []):
        e.pop(k, None)
    if env:
        e.update(env)
    r = subprocess.run([WS, '-t', path], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True, env=e, timeout=10)
    return r.returncode, r.stdout


def scenario_config_hardening(tmp):
    """Config validation regressions: negative sizes rejected, unset env
    secrets fail closed, ${VAR} expansion in server blocks works, oversized
    unix backend paths rejected, deny_ip validated/canonicalized."""
    root = os.path.join(tmp, 'cfg')
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write('cfg\n')
    port = free_port()

    def conf(extra='', global_extra=''):
        return ('workers 1\nadmin_listen none\n%s\n'
                'server {\n    listen 127.0.0.1:%d\n    root %s\n%s}\n'
                % (global_extra, port, root, extra))

    # --- negative sizes must not wrap to unlimited ---
    rc, out = run_config(conf('    cache_size -1\n'), tmp, 'neg_cache')
    check('config: negative cache_size rejected', rc != 0 and 'config error' in out,
          'rc=%d out=%r' % (rc, out[:80]))
    rc, out = run_config(conf('    cache_size -1k\n'), tmp, 'neg_cache_k')
    check('config: negative suffixed cache_size rejected', rc != 0,
          'rc=%d out=%r' % (rc, out[:80]))
    rc, out = run_config(conf(global_extra='log_rotate_size -5\n'), tmp, 'neg_rot')
    check('config: negative log_rotate_size rejected', rc != 0,
          'rc=%d out=%r' % (rc, out[:80]))

    # --- unset env expansion on secrets must fail closed ---
    rc, out = run_config(
        conf('    api_key k1 ${MF_SF_UNSET_SECRET}\n'), tmp, 'env_api_unset',
        unset=['MF_SF_UNSET_SECRET'])
    check('config: unset ${ENV} api_key secret rejected',
          rc != 0 and 'environment expansion' in out,
          'rc=%d out=%r' % (rc, out[:120]))
    rc, out = run_config(
        conf('    signing_key sk1 ${MF_SF_UNSET_SECRET}\n'), tmp,
        'env_sign_unset', unset=['MF_SF_UNSET_SECRET'])
    check('config: unset ${ENV} signing_key secret rejected',
          rc != 0 and 'environment expansion' in out,
          'rc=%d out=%r' % (rc, out[:120]))
    rc, out = run_config(
        conf('    api_key k1 $MF_SF_UNSET_SECRET\n'), tmp, 'env_api_unset2',
        unset=['MF_SF_UNSET_SECRET'])
    check('config: unset $ENV api_key secret rejected', rc != 0,
          'rc=%d out=%r' % (rc, out[:120]))

    # --- braced and unbraced env expansion work in server blocks ---
    rc, out = run_config(
        conf('    api_key k1 ${MF_SF_GOOD_SECRET}\n'), tmp, 'env_api_ok',
        env={'MF_SF_GOOD_SECRET': 'good-secret-value'})
    check('config: ${ENV} expansion works inside server block',
          rc == 0, 'rc=%d out=%r' % (rc, out[:120]))
    rc, out = run_config(
        conf('    signing_key sk1 $MF_SF_GOOD_SECRET\n'), tmp, 'env_sign_ok',
        env={'MF_SF_GOOD_SECRET': 'good-secret-value'})
    check('config: $ENV expansion works inside server block',
          rc == 0, 'rc=%d out=%r' % (rc, out[:120]))

    # --- unix socket path longer than sun_path rejected at config time ---
    long_path = 'unix:/tmp/' + 'a' * 120
    rc, out = run_config(conf('    proxy /x %s\n' % long_path), tmp, 'long_unix')
    check('config: oversized unix socket path rejected', rc != 0,
          'rc=%d out=%r' % (rc, out[:80]))

    # --- deny_ip validation + canonicalization ---
    rc, out = run_config(conf('    deny_ip not-an-ip\n'), tmp, 'bad_ip')
    check('config: invalid deny_ip rejected',
          rc != 0 and 'deny_ip' in out, 'rc=%d out=%r' % (rc, out[:100]))
    rc, out = run_config(conf('    deny_ip 999.1.2.3\n'), tmp, 'bad_ip4')
    check('config: out-of-range deny_ip rejected', rc != 0,
          'rc=%d out=%r' % (rc, out[:80]))
    rc, out = run_config(conf('    deny_ip ::1\n'), tmp, 'good_ip6')
    check('config: valid IPv6 deny_ip accepted', rc == 0,
          'rc=%d out=%r' % (rc, out[:80]))
    rc, out = run_config(conf('    deny_ip 127.0.0.1\n'), tmp, 'good_ip4')
    check('config: valid IPv4 deny_ip accepted', rc == 0,
          'rc=%d out=%r' % (rc, out[:80]))


class ScriptedBackend(threading.Thread):
    """Backend that answers each request with the next scripted raw response.
    Bare health-check connects (no request bytes) are ignored."""

    daemon = True

    def __init__(self, responses):
        super().__init__()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self.responses = list(responses)
        self.lock = threading.Lock()
        self._stop = False

    def run(self):
        while not self._stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,),
                             daemon=True).start()

    def _serve(self, c):
        try:
            c.settimeout(2)
            data = b''
            while b'\r\n\r\n' not in data:
                b = c.recv(65536)
                if not b:
                    break
                data += b
            if b'\r\n\r\n' in data:
                with self.lock:
                    resp = self.responses.pop(0) if self.responses else None
                if resp is not None:
                    c.sendall(resp)
        except Exception:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def stop(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


def scenario_proxy_framing(tmp):
    """Malformed/duplicate/conflicting backend framing must produce 502, not
    a truncated or desynchronized response."""
    root = os.path.join(tmp, 'pf')
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write('pf\n')
    responses = [
        # duplicate Content-Length
        b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n'
        b'Connection: close\r\n\r\nok',
        # non-numeric Content-Length
        b'HTTP/1.1 200 OK\r\nContent-Length: abc\r\n'
        b'Connection: close\r\n\r\nok',
        # Content-Length combined with Transfer-Encoding: chunked
        b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n'
        b'Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n'
        b'2\r\nok\r\n0\r\n\r\n',
        # valid control response
        b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n'
        b'Connection: close\r\n\r\nok',
    ]
    be = ScriptedBackend(responses)
    be.start()
    port = free_port()
    conf = '''workers 1
admin_listen none

server {
    listen 127.0.0.1:%d
    root %s
    proxy /bad 127.0.0.1:%d
}
''' % (port, root, be.port)
    proc = start(conf, name='pf')
    if not wait_port(port):
        bad('proxy framing: server did not start')
        be.stop()
        return
    try:
        names = ['duplicate Content-Length', 'malformed Content-Length',
                 'Content-Length + Transfer-Encoding']
        for i, nm in enumerate(names):
            try:
                r = http1(port, '/bad')
                check('proxy framing: %s -> 502' % nm, r.status == 502,
                      'got %d' % r.status)
            except Exception as e:
                bad('proxy framing: %s' % nm, repr(e))
        try:
            r = http1(port, '/bad')
            check('proxy framing: valid backend response still 200',
                  r.status == 200 and r.body == b'ok',
                  'status=%d body=%r' % (r.status, r.body[:40]))
        except Exception as e:
            bad('proxy framing: valid control', repr(e))
    finally:
        stop(proc)
        be.stop()


H2_PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'


def h2_enc_int(val, prefix_bits, high=0):
    m = (1 << prefix_bits) - 1
    if val < m:
        return bytes([high | val])
    out = bytearray([high | m])
    val -= m
    while val >= 128:
        out.append((val % 128) + 128)
        val //= 128
    out.append(val)
    return bytes(out)


def h2_lit_hdr(name_idx, value):
    vb = value.encode() if isinstance(value, str) else value
    return h2_enc_int(name_idx, 4) + h2_enc_int(len(vb), 7) + vb


def h2_req_block(path, authority='127.0.0.1'):
    return b'\x82\x86' + h2_lit_hdr(4, path) + h2_lit_hdr(1, authority)


def h2_frame(ftype, flags, sid, payload=b''):
    return (len(payload).to_bytes(3, 'big') + bytes([ftype, flags]) +
            struct.pack('>I', sid & 0x7fffffff) + payload)


class H2Conn:
    """Minimal h2c prior-knowledge client for framing-level checks."""

    def __init__(self, port):
        self.s = socket.create_connection(('127.0.0.1', port), timeout=5)
        self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buf = bytearray()
        self.frames = []
        self.data = {}
        self.ended = set()
        self.rst = {}
        self.promises = []
        self.s.sendall(H2_PREFACE + h2_frame(4, 0, 0, b''))

    def send_get(self, sid, path):
        self.s.sendall(h2_frame(1, 0x5, sid, h2_req_block(path)))

    def _drain(self):
        while len(self.buf) >= 9:
            ln = int.from_bytes(self.buf[:3], 'big')
            if len(self.buf) < 9 + ln:
                return
            typ, fl = self.buf[3], self.buf[4]
            sid = struct.unpack('>I', self.buf[5:9])[0] & 0x7fffffff
            pl = self.buf[9:9 + ln]
            del self.buf[:9 + ln]
            self.frames.append((typ, fl, sid, pl))
            if typ == 0 and sid:
                self.data[sid] = self.data.get(sid, b'') + pl
            elif typ == 5 and len(pl) >= 4:
                pid = struct.unpack('>I', pl[:4])[0] & 0x7fffffff
                self.promises.append((sid, pid))
            elif typ == 3 and len(pl) == 4:
                self.rst[sid] = struct.unpack('>I', pl)[0]
            if typ in (0, 1) and (fl & 0x1) and sid:
                self.ended.add(sid)

    def pump_until(self, cond, timeout=4.0):
        end = time.time() + timeout
        self.s.settimeout(0.1)
        while time.time() < end:
            self._drain()
            if cond(self):
                return True
            try:
                b = self.s.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            if not b:
                break
            self.buf += b
        self._drain()
        return cond(self)

    def pump_for(self, dur=0.3):
        end = time.time() + dur
        self.s.settimeout(0.05)
        while time.time() < end:
            try:
                b = self.s.recv(65536)
                if not b:
                    break
                self.buf += b
            except socket.timeout:
                pass
            except OSError:
                break
            self._drain()

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def scenario_h2_push(tmp):
    """HTTP/2 push: promised stream ids are even and monotonic, missing
    resources are never promised, pushed bodies are delivered, and the
    server never promises an id owned by the peer."""
    root = os.path.join(tmp, 'h2push')
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write('MAIN-INDEX-BODY\n')
    with open(os.path.join(root, 'push.css'), 'w') as f:
        f.write('PUSHED-CSS-BODY-42\n')
    port = free_port()
    conf = '''workers 1
admin_listen none

server {
    listen 127.0.0.1:%d
    root %s
    http2 1
    http2_prior_knowledge 1
    http2_push 1
    http2_push_resource /push.css
    http2_push_resource /missing.js
}
''' % (port, root)
    proc = start(conf, name='h2push')
    if not wait_port(port):
        bad('h2 push: server did not start')
        return
    try:
        c = H2Conn(port)
        c.send_get(1, '/index.html')
        ok1 = c.pump_until(lambda h: 1 in h.ended, 4.0)
        c.pump_for(0.3)
        check('h2 push: main response completed', ok1)
        check('h2 push: main body served',
              b'MAIN-INDEX-BODY' in c.data.get(1, b''))
        check('h2 push: only existing resource promised (missing skipped)',
              c.promises == [(1, 2)], 'promises=%r' % (c.promises,))
        check('h2 push: missing resource not reset',
              2 not in c.rst and 4 not in c.rst, 'rst=%r' % (c.rst,))
        if c.promises == [(1, 2)]:
            okp = c.pump_until(lambda h: 2 in h.ended, 3.0)
            check('h2 push: promised stream completes', okp)
            check('h2 push: promised body delivered',
                  b'PUSHED-CSS-BODY-42' in c.data.get(2, b''),
                  'data=%r' % c.data.get(2, b'')[:60])

        # Second request on peer stream 3: server's next push id must be 4
        # (even), never 5 which belongs to the peer's id space.
        c.send_get(3, '/index.html')
        ok3 = c.pump_until(lambda h: 3 in h.ended, 4.0)
        c.pump_for(0.3)
        check('h2 push: second request completed', ok3)
        check('h2 push: second promise uses next even id 4',
              c.promises == [(1, 2), (3, 4)], 'promises=%r' % (c.promises,))
        if (3, 4) in c.promises:
            okp2 = c.pump_until(lambda h: 4 in h.ended, 3.0)
            check('h2 push: second pushed stream completes', okp2)
            check('h2 push: second pushed body delivered',
                  b'PUSHED-CSS-BODY-42' in c.data.get(4, b''))
        check('h2 push: all promised stream ids even',
              all(pid % 2 == 0 for _, pid in c.promises),
              'promises=%r' % (c.promises,))
        c.close()
    finally:
        stop(proc)


def scenario_compat_features(tmp):
    """include globbing, add_header, CIDR deny_ip, dump-config round-trip and
    MF_ADMIN_TOKEN for the admin CLI."""
    root = os.path.join(tmp, 'compat')
    os.makedirs(os.path.join(root, 'snippets'), exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write('compat-root\n')
    with open(os.path.join(root, 'snippets', 'site.conf'), 'w') as f:
        f.write('add_header X-Compat-Test yes\n')
    p_ok = free_port()
    p_deny = free_port()
    main_conf = os.path.join(root, 'main.conf')
    with open(main_conf, 'w') as f:
        f.write('''workers 1
admin_listen none
server {
    listen 127.0.0.1:%d
    root %s
    include %s/snippets/*.conf
}
server {
    listen 127.0.0.1:%d
    root %s
    deny_ip 127.0.0.0/8
}
''' % (p_ok, root, root, p_deny, root))
    proc = start(open(main_conf).read(), name='compat')
    try:
        if not all(wait_port(p) for p in (p_ok, p_deny)):
            bad('compat: server did not start')
            return
        r = http1(p_ok, '/index.html')
        check('include: snippet add_header applied',
              r.status == 200 and r.headers.get('x-compat-test') == 'yes',
              'status=%s headers=%r' % (r.status, r.headers))
        r = http1(p_deny, '/index.html')
        check('deny_ip CIDR 127.0.0.0/8 blocks loopback', r.status == 403,
              'got %d' % r.status)
    finally:
        stop(proc)
    # dump-config must round-trip through -t.
    dump_path = os.path.join(tmp, 'dumped-compat.conf')
    with open(dump_path, 'w') as f:
        rc = subprocess.run([WS, '-T', main_conf], stdout=f,
                            stderr=subprocess.DEVNULL).returncode
    vrc = subprocess.run([WS, '-t', dump_path],
                         stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL).returncode
    check('dump-config output is a valid config', rc == 0 and vrc == 0,
          'dump_rc=%d validate_rc=%d' % (rc, vrc))
    # MF_ADMIN_TOKEN supplies the token without argv.
    sock = os.path.join(tmp, 'compat-admin.sock')
    p_adm = free_port()
    conf = '''workers 1
admin_listen %s
admin_token compat-tok
server {
    listen 127.0.0.1:%d
    root %s
}
''' % (sock, p_adm, root)
    proc = start(conf, name='compat-adm')
    try:
        if not wait_port(p_adm) or not wait_file(sock):
            bad('compat admin: server did not start')
            return
        env = dict(os.environ)
        env['MF_ADMIN_TOKEN'] = 'compat-tok'
        out = subprocess.run([WS, '--admin', sock, 'ping'], env=env,
                             capture_output=True, timeout=5)
        check('MF_ADMIN_TOKEN authenticates CLI commands',
              out.returncode == 0 and b'PONG' in out.stdout,
              'rc=%d out=%r' % (out.returncode, out.stdout[:60]))
    finally:
        stop(proc)


def scenario_config_language(tmp):
    """try_files, alias, rewrite, expires and return directives."""
    root = os.path.join(tmp, 'lang')
    os.makedirs(os.path.join(root, 'assets'), exist_ok=True)
    os.makedirs(os.path.join(root, 'new'), exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w') as f:
        f.write('lang-index\n')
    with open(os.path.join(root, 'fallback.html'), 'w') as f:
        f.write('lang-fallback\n')
    with open(os.path.join(root, 'assets', 'a.txt'), 'w') as f:
        f.write('lang-asset\n')
    with open(os.path.join(root, 'new', 'x.txt'), 'w') as f:
        f.write('lang-new\n')
    p_lang, p_ret, p_403 = free_port(), free_port(), free_port()
    conf = '''workers 1
admin_listen none
server {
    listen 127.0.0.1:%d
    root %s
    expires 1h
    alias /assets %s/assets
    try_files /fallback.html =404
    rewrite /old /new
}
server {
    listen 127.0.0.1:%d
    root %s
    return 302 https://example.com$request_uri
}
server {
    listen 127.0.0.1:%d
    root %s
    return 403 typed-body
}
''' % (p_lang, root, root, p_ret, root, p_403, root)
    proc = start(conf, name='lang')
    try:
        if not all(wait_port(p) for p in (p_lang, p_ret, p_403)):
            bad('config language: server did not start')
            return
        r = http1(p_lang, '/index.html')
        check('expires sets Cache-Control max-age',
              r.status == 200 and 'max-age=3600' in r.headers.get('cache-control', ''),
              'cc=%r' % r.headers.get('cache-control'))
        r = http1(p_lang, '/missing.txt')
        check('try_files fallback serves fallback file',
              r.status == 200 and r.body == b'lang-fallback\n',
              'status=%s body=%r' % (r.status, r.body[:30]))
        r = http1(p_lang, '/assets/a.txt')
        check('alias maps URL prefix to directory',
              r.status == 200 and r.body == b'lang-asset\n',
              'status=%s body=%r' % (r.status, r.body[:30]))
        r = http1(p_lang, '/old/x.txt')
        check('rewrite replaces path prefix',
              r.status == 200 and r.body == b'lang-new\n',
              'status=%s body=%r' % (r.status, r.body[:30]))
        r = http1(p_ret, '/a/b?q=1')
        check('return 302 expands $request_uri',
              r.status == 302 and r.headers.get('location') ==
              'https://example.com/a/b?q=1',
              'status=%s loc=%r' % (r.status, r.headers.get('location')))
        r = http1(p_403, '/x')
        check('return 403 sends custom body',
              r.status == 403 and r.body == b'typed-body',
              'status=%s body=%r' % (r.status, r.body[:30]))
    finally:
        stop(proc)
    # dump-config must accept the new directives too.
    dump_path = os.path.join(tmp, 'lang-dump.conf')
    with open(dump_path, 'w') as f:
        rc = subprocess.run([WS, '-T', os.path.join(TMPDIR, 'lang.conf')],
                            stdout=f, stderr=subprocess.DEVNULL).returncode
    vrc = subprocess.run([WS, '-t', dump_path],
                         stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL).returncode
    check('dump-config round-trips try_files/alias/rewrite/return',
          rc == 0 and vrc == 0, 'dump_rc=%d validate_rc=%d' % (rc, vrc))


def scenario_upstream_pool(tmp):
    """Repeated proxy prefix forms a round-robin upstream pool; the
    health_check_* globals round-trip through dump-config."""
    import urllib.request

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def do_GET(self):
            body = ('pool-' + self.server.tag).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a):
            pass

    servers = []
    for tag in ('a', 'b'):
        srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        srv.tag = tag
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
    pa, pb = servers[0].server_port, servers[1].server_port
    port = free_port()
    conf = '''workers 1
admin_listen none
health_check_interval 0
health_check_failures 3
health_check_cooldown 2
server {
    listen 127.0.0.1:%d
    root %s
    proxy /api 127.0.0.1:%d
    proxy /api 127.0.0.1:%d
}
''' % (port, tmp, pa, pb)
    proc = start(conf, name='pool')
    try:
        if not wait_port(port):
            bad('upstream pool: server did not start')
            return
        seen = []
        for _ in range(4):
            r = http1(port, '/api/x')
            seen.append(r.body.decode(errors='replace'))
        check('proxy pool round-robins across upstreams',
              seen.count('pool-a') == 2 and seen.count('pool-b') == 2,
              'seen=%r' % (seen,))
    finally:
        stop(proc)
        for srv in servers:
            srv.shutdown()
            srv.server_close()
    dump_path = os.path.join(tmp, 'pool-dump.conf')
    with open(dump_path, 'w') as f:
        rc = subprocess.run([WS, '-T', os.path.join(TMPDIR, 'pool.conf')],
                            stdout=f, stderr=subprocess.DEVNULL).returncode
    vrc = subprocess.run([WS, '-t', dump_path],
                         stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL).returncode
    check('dump-config round-trips proxy pool and health_check globals',
          rc == 0 and vrc == 0, 'dump_rc=%d validate_rc=%d' % (rc, vrc))

    # Up to 16 targets are supported and all receive round-robin traffic;
    # a 17th target is rejected at config validation.
    many = []
    for idx in range(16):
        srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        srv.tag = 'm%02d' % idx
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        many.append(srv)
    conf16 = ['workers 1', 'admin_listen none', 'health_check_interval 0',
              'server {', '    listen 127.0.0.1:%d' % free_port(),
              '    root %s' % tmp]
    for srv in many:
        conf16.append('    proxy /api 127.0.0.1:%d' % srv.server_port)
    conf16.append('}')
    port16 = int(conf16[4].split(':')[1])
    proc16 = start('\n'.join(conf16) + '\n', name='pool16')
    try:
        if not wait_port(port16):
            bad('proxy pool16: server did not start')
        else:
            bodies = []
            for _ in range(16):
                bodies.append(http1(port16, '/api/x').body.decode(errors='replace'))
            expected = set('pool-' + srv.tag for srv in many)
            check('proxy pool supports 16 upstream targets (round-robin covers all)',
                  set(bodies) == expected and len(bodies) == 16,
                  'bodies=%r' % (bodies,))
    finally:
        stop(proc16)
        for srv in many:
            srv.shutdown()
            srv.server_close()
    conf17 = os.path.join(tmp, 'pool17.conf')
    with open(conf17, 'w') as f:
        f.write('workers 1\nserver {\n    listen 127.0.0.1:%d\n    root %s\n' %
                (free_port(), tmp))
        for idx in range(17):
            f.write('    proxy /api 127.0.0.1:%d\n' % (20000 + idx))
        f.write('}\n')
    rr = subprocess.run([WS, '-t', conf17], capture_output=True, text=True)
    check('proxy pool rejects a 17th upstream with max 16 error',
          rr.returncode != 0 and 'max 16' in (rr.stderr + rr.stdout),
          'rc=%r out=%r' % (rr.returncode, (rr.stderr + rr.stdout)[:160]))


def scenario_weighted_pool(tmp):
    """Per-target proxy weights (weight=N) steer built-in round-robin."""
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def do_GET(self):
            body = ('w-' + self.server.tag).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a):
            pass

    servers = []
    for tag in ('a', 'b'):
        srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        srv.tag = tag
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
    pa, pb = servers[0].server_port, servers[1].server_port
    port = free_port()
    conf_path = os.path.join(tmp, 'weighted-pool.conf')
    conf = '''workers 1
admin_listen none
health_check_interval 0
server {
    listen 127.0.0.1:%d
    root %s
    proxy /api 127.0.0.1:%d weight=3
    proxy /api 127.0.0.1:%d weight=1
}
''' % (port, tmp, pa, pb)
    with open(conf_path, 'w') as f:
        f.write(conf)
    proc = start(conf, name='weighted-pool')
    try:
        if not wait_port(port):
            bad('weighted pool: server did not start')
        else:
            seen = [http1(port, '/api/x').body.decode(errors='replace')
                    for _ in range(8)]
            check('proxy pool weighted round-robin honors weight=3:1',
                  seen.count('w-a') == 6 and seen.count('w-b') == 2,
                  'seen=%r' % (seen,))
    finally:
        stop(proc)
        for srv in servers:
            srv.shutdown()
            srv.server_close()
    dump_path = os.path.join(tmp, 'weighted-dump.conf')
    with open(dump_path, 'w') as f:
        drc = subprocess.run([WS, '-T', conf_path], stdout=f,
                             stderr=subprocess.DEVNULL).returncode
    with open(dump_path) as f:
        dumped = f.read()
    vrc = subprocess.run([WS, '-t', dump_path],
                         stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL).returncode
    check('weighted pool: dump-config round-trips weight and validates',
          drc == 0 and vrc == 0 and
          'proxy /api 127.0.0.1:%d weight=3' % pa in dumped,
          'drc=%d vrc=%d' % (drc, vrc))
    invalid_results = []
    for bad_weight in ('0', '1001', 'abc', '3.5'):
        bad_conf = os.path.join(tmp, 'bad-weight-%s.conf' % bad_weight)
        with open(bad_conf, 'w') as f:
            f.write('workers 1\nserver {\n    listen 127.0.0.1:%d\n'
                    '    root %s\n    proxy /api 127.0.0.1:%d weight=%s\n'
                    '    proxy /api 127.0.0.1:%d\n}\n' %
                    (free_port(), tmp, pa, bad_weight, pb))
        invalid_results.append(subprocess.run(
            [WS, '-t', bad_conf], stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL).returncode)
    check('weighted pool: invalid weights rejected (0, >1000, non-numeric)',
          all(rc != 0 for rc in invalid_results),
          'rcs=%r' % (invalid_results,))


def scenario_tenant_labels(tmp):
    """Per-site tenant_label tags access logs and Prometheus site metrics."""
    log_path = os.path.join(tmp, 'tenant-labels.log')
    port1, port2 = free_port(), free_port()
    conf_path = os.path.join(tmp, 'tenant-labels.conf')
    conf = '''workers 1
admin_listen none
health_check_interval 0
log_file %s
log_level info
server {
    listen 127.0.0.1:%d
    root %s
    tenant_label finance
    log_format json
    metrics_path /metrics
}
server {
    listen 127.0.0.1:%d
    root %s
    tenant_label ops
    log_format common
}
''' % (log_path, port1, tmp, port2, tmp)
    with open(conf_path, 'w') as f:
        f.write(conf)
    proc = start(conf, name='tenant-labels')
    try:
        if not wait_port(port1) or not wait_port(port2):
            bad('tenant labels: server did not start')
            return
        r1 = http1(port1, '/tenant-finance')
        metrics1 = http1(port1, '/metrics')
        r2 = http1(port2, '/tenant-ops')
        check('tenant labels: requests complete on both sites',
              r1.status == 404 and r2.status == 404, '%s/%s' % (r1.status, r2.status))
        time.sleep(0.25)
        raw = open(log_path, encoding='utf-8', errors='replace').read()
        check('tenant labels: JSON and common access logs include tenant',
              '"tenant":"finance"' in raw and ' tenant=ops' in raw,
              raw[-400:])
        check('tenant labels: Prometheus site metrics include tenant label',
              b'tenant="finance"' in metrics1.body,
              'metrics sample=%r' % (metrics1.body[:300],))
    finally:
        stop(proc)
        if os.path.exists(log_path):
            os.remove(log_path)
    dump_path = os.path.join(tmp, 'tenant-dump.conf')
    with open(dump_path, 'w') as f:
        drc = subprocess.run([WS, '-T', conf_path], stdout=f,
                             stderr=subprocess.DEVNULL).returncode
    with open(dump_path) as f:
        dumped = f.read()
    vrc = subprocess.run([WS, '-t', dump_path],
                         stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL).returncode
    check('tenant labels: dump-config round-trips tenant_label',
          drc == 0 and vrc == 0 and 'tenant_label finance' in dumped and
          'tenant_label ops' in dumped, 'drc=%d vrc=%d' % (drc, vrc))
    invalid_results = []
    for bad_line in ('tenant_label', 'tenant_label bad label', 'tenant_label a/b',
                     'tenant_label a"b'):
        bad_conf = os.path.join(tmp, 'bad-tenant-label-%d.conf' % len(invalid_results))
        with open(bad_conf, 'w') as f:
            f.write('workers 1\nserver {\n    listen 127.0.0.1:%d\n'
                    '    root %s\n    %s\n}\n' %
                    (free_port(), tmp, bad_line))
        invalid_results.append(subprocess.run(
            [WS, '-t', bad_conf], stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL).returncode)
    check('tenant labels: invalid labels rejected',
          all(rc != 0 for rc in invalid_results),
          'rcs=%r' % (invalid_results,))


def scenario_proxy_health_http(tmp):
    """Optional HTTP health_check_path marks non-2xx/3xx backends down."""
    lock = threading.Lock()
    seen = {'healthy': [], 'broken': []}

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def do_GET(self):
            with lock:
                seen[self.server.tag].append(self.path)
            status = 200 if self.server.tag == 'healthy' else 500
            body = (self.server.tag + '-body').encode()
            self.send_response(status)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a):
            pass

    servers = []
    for tag in ('healthy', 'broken'):
        srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        srv.tag = tag
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
    pa, pb = servers[0].server_port, servers[1].server_port
    port = free_port()
    conf = '''workers 1
admin_listen none
health_check_interval 1
health_check_failures 1
health_check_cooldown 5
health_check_path /health
server {
    listen 127.0.0.1:%d
    root %s
    proxy /api 127.0.0.1:%d
    proxy /api 127.0.0.1:%d
}
''' % (port, tmp, pa, pb)
    proc = start(conf, name='healthhttp')
    try:
        if not wait_port(port):
            bad('http health probe: server did not start')
            return
        # First request creates the backends and starts the probe thread.
        http1(port, '/api/x')
        deadline = time.time() + 4
        while time.time() < deadline:
            with lock:
                if seen['healthy'] and seen['broken']:
                    break
            time.sleep(0.1)
        with lock:
            healthy_probes = [p for p in seen['healthy'] if p == '/health']
            broken_probes = [p for p in seen['broken'] if p == '/health']
        check('http health probe: both upstreams receive configured path',
              len(healthy_probes) >= 1 and len(broken_probes) >= 1,
              'seen=%r' % (seen,))
        # Give the failure marking a moment, then only the healthy backend
        # should receive traffic during the cooldown window.
        time.sleep(0.3)
        results = [http1(port, '/api/x') for _ in range(5)]
        check('http health probe: 500 upstream is ejected from the pool',
              all(r.status == 200 and r.body == b'healthy-body' for r in results),
              'results=%r' % ([(r.status, r.body[:20]) for r in results],))
        # dump-config round-trips health_check_path and validation rejects
        # relative probe paths.
        dump_path = os.path.join(tmp, 'healthhttp-dump.conf')
        with open(dump_path, 'w') as f:
            rc = subprocess.run([WS, '-T', os.path.join(TMPDIR, 'healthhttp.conf')],
                                stdout=f, stderr=subprocess.DEVNULL).returncode
        with open(dump_path) as f:
            dumped = f.read()
        vrc = subprocess.run([WS, '-t', dump_path],
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL).returncode
        check('http health probe: dump-config round-trips health_check_path',
              rc == 0 and vrc == 0 and 'health_check_path /health' in dumped,
              'rc=%d vrc=%d' % (rc, vrc))
        bad_conf = os.path.join(tmp, 'healthhttp-bad.conf')
        with open(bad_conf, 'w') as f:
            f.write('server {\n    listen 127.0.0.1:%d\n    root %s\n}\n'
                    'health_check_path relative\n' % (free_port(), tmp))
        rr = subprocess.run([WS, '-t', bad_conf], capture_output=True, text=True)
        check('http health probe: relative path is rejected',
              rr.returncode != 0,
              'rc=%r out=%r' % (rr.returncode, (rr.stderr + rr.stdout)[:160]))
    finally:
        stop(proc)
        for srv in servers:
            srv.shutdown()
            srv.server_close()


def scenario_proxy_retry(tmp):
    """Idempotent requests fail over to the next healthy pool upstream; POST does not."""
    class GoodHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def do_GET(self):
            body = b'retry-good'
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a):
            pass

    good = http.server.ThreadingHTTPServer(('127.0.0.1', 0), GoodHandler)
    threading.Thread(target=good.serve_forever, daemon=True).start()
    broken = []

    def make_broken():
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', 0))
        srv.listen(16)
        srv.settimeout(0.2)
        state = {'count': 0, 'stop': False}

        def loop():
            while not state['stop']:
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                state['count'] += 1
                conn.close()

        threading.Thread(target=loop, daemon=True).start()
        broken.append((srv, state))
        return srv.getsockname()[1], state

    bad_port, bad_state = make_broken()
    bad2_port, bad2_state = make_broken()
    port = free_port()
    conf = '''workers 1
admin_listen none
health_check_interval 0
health_check_failures 1
health_check_cooldown 5
server {
    listen 127.0.0.1:%d
    root %s
    proxy /api 127.0.0.1:%d
    proxy /api 127.0.0.1:%d
    metrics_path /metrics
}
''' % (port, tmp, bad_port, good.server_port)
    proc = start(conf, name='retry')
    try:
        if not wait_port(port):
            bad('proxy retry: server did not start')
            return
        results = []
        for _ in range(5):
            r = http1(port, '/api/x')
            results.append((r.status, r.body))
        check('proxy retry: dead upstream is skipped via idempotent retry',
              all(st == 200 and body == b'retry-good' for st, body in results),
              'results=%r' % (results,))
        check('proxy retry: broken upstream was actually attempted first',
              bad_state['count'] >= 1, 'bad_accepts=%r' % bad_state['count'])
        mt = http1(port, '/metrics').body.decode('latin1', 'replace')
        fails = metric_value(mt, 'arremon_proxy_upstream_failures_total',
                             {'site': '0'})
        retries = metric_value(mt, 'arremon_proxy_upstream_retries_total',
                               {'site': '0'})
        check('proxy retry: failure and retry counters exposed',
              fails >= 1 and retries >= 1,
              'failures=%r retries=%r' % (fails, retries))
    finally:
        stop(proc)
    # Non-idempotent POST is not retried onto a second dead upstream.
    port2 = free_port()
    conf2 = '''workers 1
admin_listen none
health_check_interval 0
server {
    listen 127.0.0.1:%d
    root %s
    proxy /api 127.0.0.1:%d
    proxy /api 127.0.0.1:%d
}
''' % (port2, tmp, bad_port, bad2_port)
    proc2 = start(conf2, name='retry-post')
    try:
        if wait_port(port2):
            bad2_before = bad2_state['count']
            r = http1(port2, '/api/x', method='POST', body=b'payload')
            check('proxy retry: POST is not retried to another upstream',
                  r.status == 502 and bad2_state['count'] == bad2_before,
                  'status=%s bad2=%r->%r' % (r.status, bad2_before, bad2_state['count']))
    finally:
        stop(proc2)
        good.shutdown()
        good.server_close()
        for srv, state in broken:
            state['stop'] = True
            try:
                srv.close()
            except OSError:
                pass


def scenario_proxy_passive_health(tmp):
    """Passive outlier ejection marks a 5xx upstream down after N failures."""
    state = {'healthy': False, 'hits': 0}
    lock = threading.Lock()

    class BadHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def do_GET(self):
            with lock:
                state['hits'] += 1
                bad = not state['healthy']
            body = b'bad-upstream' if bad else b'healthy-again'
            self.send_response(500 if bad else 200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a):
            pass

    class GoodHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def do_GET(self):
            body = b'good-200'
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a):
            pass

    bad_srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), BadHandler)
    good_srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), GoodHandler)
    threading.Thread(target=bad_srv.serve_forever, daemon=True).start()
    threading.Thread(target=good_srv.serve_forever, daemon=True).start()
    port = free_port()
    conf = '''workers 1
admin_listen none
health_check_interval 0
proxy_passive_failures 2
proxy_passive_cooldown 1
server {
    listen 127.0.0.1:%d
    root %s
    proxy /api 127.0.0.1:%d
    proxy /api 127.0.0.1:%d
    metrics_path /metrics
}
''' % (port, tmp, bad_srv.server_port, good_srv.server_port)
    proc = start(conf, name='passive-health')
    try:
        if not wait_port(port):
            bad('passive health: server did not start')
            return
        # Round-robin starts at the bad upstream: request 1 -> 500 (fail 1),
        # request 2 -> good 200, request 3 -> 500 (fail 2 -> eject), then all
        # subsequent requests skip the bad target during cooldown.
        codes = [http1(port, '/api/x').status for _ in range(5)]
        with lock:
            ejected_hits = state['hits']
        check('passive health: 5xx outlier ejected and skipped after threshold',
              codes == [500, 200, 500, 200, 200] and ejected_hits == 2,
              'codes=%r hits=%r' % (codes, ejected_hits))
        # After cooldown the target is retried and serves healthy traffic again.
        with lock:
            state['healthy'] = True
        time.sleep(1.2)
        after = [http1(port, '/api/x').status for _ in range(4)]
        with lock:
            recovered_hits = state['hits']
        check('passive health: cooldown expiry retries ejected upstream',
              all(code == 200 for code in after) and recovered_hits > ejected_hits,
              'codes=%r hits=%r->%r' % (after, ejected_hits, recovered_hits))
        mt = http1(port, '/metrics').body.decode('latin1', 'replace')
        u5 = metric_value(mt, 'arremon_proxy_upstream_5xx_total',
                          {'site': '0'})
        check('passive health: upstream 5xx responses counted in metrics',
              u5 == 2, 'upstream_5xx=%r' % u5)
    finally:
        stop(proc)
        bad_srv.shutdown(); bad_srv.server_close()
        good_srv.shutdown(); good_srv.server_close()
    dump_path = os.path.join(tmp, 'passive-dump.conf')
    with open(dump_path, 'w') as f:
        rc = subprocess.run([WS, '-T', os.path.join(TMPDIR, 'passive-health.conf')],
                            stdout=f, stderr=subprocess.DEVNULL).returncode
    with open(dump_path) as f:
        dumped = f.read()
    vrc = subprocess.run([WS, '-t', dump_path],
                         stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL).returncode
    check('passive health: dump-config round-trips passive directives',
          rc == 0 and vrc == 0 and
          'proxy_passive_failures 2' in dumped and
          'proxy_passive_cooldown 1' in dumped,
          'rc=%d vrc=%d dumped=%r' % (rc, vrc, dumped[:160]))


def scenario_route_limits_metrics(tmp):
    # Per-client route_rate_limit buckets with Retry-After, plus latency
    # histogram and per-route series on metrics_path.
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def do_GET(self):
            body = b'rl-backend'
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a):
            pass

    be = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=be.serve_forever, daemon=True).start()
    port = free_port()
    conf = '''workers 1
admin_listen none
server {
    listen 0.0.0.0:%d
    root %s
    metrics_path /metrics
    proxy /api 127.0.0.1:%d
    route_rate_limit /api 2 60
}
''' % (port, tmp, be.server_port)
    proc = start(conf, name='rlclient')

    def req_from(src_ip, path):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        s.bind((src_ip, 0))
        s.connect(('127.0.0.1', port))
        s.sendall(('GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n' % path).encode())
        data = b''
        while True:
            b = s.recv(65536)
            if not b:
                break
            data += b
        s.close()
        head, _, body = data.partition(b'\r\n\r\n')
        status = int(head.split(b' ')[1]) if head.startswith(b'HTTP/') else 0
        return status, head.decode('latin1'), body

    try:
        if not wait_port(port):
            bad('route limit metrics: server did not start')
            return
        s1, _, _ = req_from('127.0.0.1', '/api/a')
        s2, _, _ = req_from('127.0.0.1', '/api/b')
        s3, h3, b3 = req_from('127.0.0.1', '/api/c')
        check('route_rate_limit allows up to limit per client',
              s1 == 200 and s2 == 200, 'got %s,%s' % (s1, s2))
        check('route_rate_limit returns 429 with Retry-After',
              s3 == 429 and 'retry-after:' in h3.lower(),
              'status=%s head=%r' % (s3, h3[:120]))
        sb, _, _ = req_from('127.0.0.2', '/api/d')
        check('route_rate_limit tracks clients independently',
              sb == 200, 'other client got %s' % sb)
        _, _, mb = req_from('127.0.0.1', '/metrics')
        mt = mb.decode('latin1', 'replace')
        check('metrics expose request duration histogram',
              'arremon_request_duration_seconds_bucket{' in mt and
              'arremon_request_duration_seconds_count{' in mt and
              'arremon_request_duration_seconds_sum{' in mt)
        ok_route = False
        ok_rl = False
        for line in mt.splitlines():
            if line.startswith('arremon_route_requests_total{') and 'route="/api"' in line:
                try:
                    ok_route = int(line.rsplit(' ', 1)[1]) >= 3
                except ValueError:
                    pass
            if line.startswith('arremon_route_rate_limited_total{') and 'route="/api"' in line:
                try:
                    ok_rl = int(line.rsplit(' ', 1)[1]) == 1
                except ValueError:
                    pass
        check('metrics expose per-route request counter', ok_route)
        check('metrics expose per-route rate-limited counter', ok_rl)
    finally:
        stop(proc)
        be.shutdown()
        be.server_close()


def scenario_proxy_cache(tmp):
    """proxy_cache TTL caching and explicit purge through cache flush."""
    counter = {'n': 0}

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def do_GET(self):
            counter['n'] += 1
            body = ('cached-%d' % counter['n']).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a):
            pass

    be = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=be.serve_forever, daemon=True).start()
    port = free_port()
    sock = os.path.join('/tmp', 'mf-sf-pcache-%d.sock' % os.getpid())
    conf = '''workers 1
admin_listen %s
server {
    listen 127.0.0.1:%d
    root %s
    proxy /api 127.0.0.1:%d
    proxy_cache 30
    metrics_path /metrics
}
''' % (sock, port, tmp, be.server_port)
    proc = start(conf, name='pcache')
    try:
        if not wait_port(port) or not wait_file(sock):
            bad('proxy cache: server did not start')
            return
        r1 = http1(port, '/api/x')
        r2 = http1(port, '/api/x')
        check('proxy_cache serves repeated GET from cache',
              r1.status == 200 and r1.body == r2.body,
              'r1=%r r2=%r' % (r1.body[:20], r2.body[:20]))
        check('proxy_cache preserves X-Request-Id on hits',
              r2.headers.get('x-request-id') not in (None, '-', ''),
              'headers=%r' % (r2.headers,))
        mt = http1(port, '/metrics').body.decode('latin1', 'replace')
        hits = metric_value(mt, 'arremon_proxy_cache_requests_total',
                            {'site': '0', 'result': 'hit'})
        misses = metric_value(mt, 'arremon_proxy_cache_requests_total',
                              {'site': '0', 'result': 'miss'})
        check('proxy_cache exposes hit/miss Prometheus counters',
              hits == 1 and misses == 1, 'hits=%r misses=%r' % (hits, misses))
        out = admin_cmd(sock, 'cache flush')
        check('cache flush purges the proxy cache', 'OK' in out, 'got %r' % out)
        r3 = http1(port, '/api/x')
        check('proxy_cache refetches after purge', r3.body != r1.body,
              'r1=%r r3=%r' % (r1.body[:20], r3.body[:20]))
        mt2 = http1(port, '/metrics').body.decode('latin1', 'replace')
        hits2 = metric_value(mt2, 'arremon_proxy_cache_requests_total',
                             {'site': '0', 'result': 'hit'})
        misses2 = metric_value(mt2, 'arremon_proxy_cache_requests_total',
                               {'site': '0', 'result': 'miss'})
        check('proxy_cache counters track purge refetch as a second miss',
              hits2 == 1 and misses2 == 2,
              'hits=%r misses=%r' % (hits2, misses2))
    finally:
        stop(proc)
        try:
            os.unlink(sock)
        except OSError:
            pass
        be.shutdown()
        be.server_close()


def scenario_upstream_tls(tmp):
    """https:// proxy upstreams with CA verification and verify-off mode."""
    import ssl
    openssl = '/usr/bin/openssl' if os.path.exists('/usr/bin/openssl') else shutil.which('openssl')
    if not openssl:
        bad('upstream TLS: openssl CLI missing')
        return
    cert = os.path.join(tmp, 'up-cert.pem')
    key = os.path.join(tmp, 'up-key.pem')
    rc = subprocess.run([openssl, 'req', '-x509', '-newkey', 'rsa:2048',
                         '-keyout', key, '-out', cert, '-days', '1', '-nodes',
                         '-subj', '/CN=localhost',
                         '-addext', 'subjectAltName=DNS:localhost'],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if rc.returncode != 0:
        bad('upstream TLS: could not generate test certificate')
        return

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def do_GET(self):
            body = b'tls-upstream-ok'
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a):
            pass

    be = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    be.socket = ctx.wrap_socket(be.socket, server_side=True)
    threading.Thread(target=be.serve_forever, daemon=True).start()
    port = free_port()
    base = ('''workers 1
admin_listen none
%s
server {
    listen 127.0.0.1:%d
    root %s
    proxy /api https://localhost:%d
}
''', port)
    try:
        conf = (base[0] % ('proxy_tls_ca ' + cert, port, tmp, be.server_port))
        proc = start(conf, name='uptls')
        try:
            if not wait_port(port):
                bad('upstream TLS: server did not start')
                return
            r = http1(port, '/api/x')
            check('https proxy upstream verifies with proxy_tls_ca',
                  r.status == 200 and r.body == b'tls-upstream-ok',
                  'status=%s body=%r' % (r.status, r.body[:30]))
        finally:
            stop(proc)
        conf2 = (base[0] % ('', port, tmp, be.server_port))
        proc = start(conf2, name='uptls-noca')
        try:
            if wait_port(port):
                r = http1(port, '/api/x')
                check('https proxy upstream rejects untrusted certificate',
                      r.status == 502, 'status=%s' % r.status)
        finally:
            stop(proc)
        conf3 = (base[0] % ('proxy_tls_verify 0', port, tmp, be.server_port))
        proc = start(conf3, name='uptls-insecure')
        try:
            if wait_port(port):
                r = http1(port, '/api/x')
                check('https proxy upstream works with proxy_tls_verify 0',
                      r.status == 200 and r.body == b'tls-upstream-ok',
                      'status=%s body=%r' % (r.status, r.body[:30]))
        finally:
            stop(proc)
    finally:
        be.shutdown()
        be.server_close()


def scenario_streaming_upload(tmp):
    """HTTP/1 streaming request bodies to proxy routes: Content-Length and
    chunked uploads larger than the in-memory threshold are relayed as they
    arrive."""
    import socketserver

    class Backend(socketserver.BaseRequestHandler):
        def handle(self):
            data = b''
            while b'\r\n\r\n' not in data:
                b = self.request.recv(65536)
                if not b:
                    return
                data += b
            head, _, rest = data.partition(b'\r\n\r\n')
            hdrs = {}
            for ln in head.split(b'\r\n')[1:]:
                if b':' in ln:
                    k, v = ln.split(b':', 1)
                    hdrs[k.strip().lower()] = v.strip()
            n = 0
            if b'content-length' in hdrs:
                total = int(hdrs[b'content-length'])
                buf = rest
                while len(buf) < total:
                    b = self.request.recv(65536)
                    if not b:
                        break
                    buf += b
                n = total
            elif hdrs.get(b'transfer-encoding', b'').lower() == b'chunked':
                buf = rest
                while True:
                    while b'\r\n' not in buf:
                        buf += self.request.recv(65536)
                    line, _, buf = buf.partition(b'\r\n')
                    size = int(line.split(b';')[0], 16)
                    if size == 0:
                        while not buf.startswith(b'\r\n'):
                            buf += self.request.recv(65536)
                        break
                    while len(buf) < size + 2:
                        buf += self.request.recv(65536)
                    n += size
                    buf = buf[size + 2:]
            te = 'chunked' if b'transfer-encoding' in hdrs else 'cl'
            body = ('got=%d te=%s' % (n, te)).encode()
            self.request.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n'
                                 % len(body) + body)

    srv = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Backend)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = free_port()
    conf = '''workers 1
admin_listen none
server {
    listen 127.0.0.1:%d
    root %s
    max_body 4m
    proxy /up 127.0.0.1:%d
}
''' % (port, tmp, srv.server_address[1])
    proc = start(conf, name='streamup')

    def send_raw(req_bytes):
        s = socket.create_connection(('127.0.0.1', port), 10)
        s.settimeout(10)
        s.sendall(req_bytes)
        data = b''
        while True:
            b = s.recv(65536)
            if not b:
                break
            data += b
        s.close()
        head, _, body = data.partition(b'\r\n\r\n')
        return head.split(b'\r\n')[0], body

    try:
        if not wait_port(port):
            bad('streaming upload: server did not start')
            return
        payload = b'x' * (600 * 1024)  # larger than the 256 KiB upload buffer
        rep = (b'POST /up/x HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n'
               b'Connection: close\r\n\r\n' % len(payload)) + payload
        line, body = send_raw(rep)
        check('streaming upload: Content-Length body relayed',
              line == b'HTTP/1.1 200 OK' and body == b'got=614400 te=cl',
              'line=%r body=%r' % (line, body[:30]))
        # Chunked body split across many small writes to exercise the
        # incremental chunk scanner.
        chunked = b''
        for off in range(0, len(payload), 65536):
            part = payload[off:off + 65536]
            chunked += b'%x\r\n' % len(part) + part + b'\r\n'
        chunked += b'0\r\n\r\n'
        s = socket.create_connection(('127.0.0.1', port), 10)
        s.settimeout(10)
        s.sendall(b'POST /up/x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n'
                  b'Connection: close\r\n\r\n')
        for off in range(0, len(chunked), 4096):
            s.sendall(chunked[off:off + 4096])
        data = b''
        while True:
            b = s.recv(65536)
            if not b:
                break
            data += b
        s.close()
        head, _, body = data.partition(b'\r\n\r\n')
        check('streaming upload: chunked body relayed',
              head.split(b'\r\n')[0] == b'HTTP/1.1 200 OK' and
              body == b'got=614400 te=chunked',
              'head=%r body=%r' % (head[:40], body[:30]))
    finally:
        stop(proc)
        srv.shutdown()
        srv.server_close()


def scenario_dynamic_compression(tmp):
    """Dynamic Brotli/Zstd response compression when the optional codec
    libraries are present (dlopen), with identity fallback preserved."""
    root = os.path.join(tmp, 'dyn')
    os.makedirs(root, exist_ok=True)
    payload = (b'dynamic compression payload line\n' * 1200)
    with open(os.path.join(root, 'big.txt'), 'wb') as f:
        f.write(payload)
    port = free_port()
    conf = '''workers 1
admin_listen none
module_dir %s
module codec_brotli {
}
module codec_zstd {
}
server {
    listen 127.0.0.1:%d
    root %s
}
''' % (MODDIR, port, root)
    proc = start(conf, name='dyn')
    try:
        if not wait_port(port):
            bad('dynamic compression: server did not start')
            return
        r = http1(port, '/big.txt', headers={'Accept-Encoding': 'br'})
        ok = (r.status == 200 and r.headers.get('content-encoding') == 'br' and
              len(r.body) < len(payload))
        if ok:
            try:
                import ctypes
                lib = ctypes.CDLL('libbrotlidec.so.1')
                out = ctypes.create_string_buffer(len(payload) + 1024)
                osz = ctypes.c_size_t(len(out))
                rc = lib.BrotliDecoderDecompress(len(r.body), r.body,
                                                 ctypes.byref(osz), out)
                ok = (rc == 1 and osz.value == len(payload) and
                      out.raw[:osz.value] == payload)
            except OSError:
                pass  # decoder unavailable: header + size check only
        check('dynamic Brotli compression negotiated and decodes', ok,
              'status=%s ce=%r len=%d' % (r.status,
                                          r.headers.get('content-encoding'),
                                          len(r.body)))
        r = http1(port, '/big.txt', headers={'Accept-Encoding': 'zstd'})
        ok = (r.status == 200 and r.headers.get('content-encoding') == 'zstd' and
              len(r.body) < len(payload))
        if ok:
            zstd = shutil.which('zstd')
            if zstd:
                p = subprocess.run([zstd, '-d', '-c'], input=r.body,
                                   capture_output=True)
                ok = p.returncode == 0 and p.stdout == payload
        check('dynamic Zstd compression negotiated and decodes', ok,
              'status=%s ce=%r len=%d' % (r.status,
                                          r.headers.get('content-encoding'),
                                          len(r.body)))
        r = http1(port, '/big.txt', headers={'Accept-Encoding': 'identity'})
        check('identity response unchanged when compression is not accepted',
              r.status == 200 and r.body == payload and
              'content-encoding' not in r.headers)
    finally:
        stop(proc)


def scenario_h2c_upstream(tmp):
    """HTTP/2 (h2c prior-knowledge) proxy upstream, e.g. for gRPC backends."""
    try:
        import h2.connection
        import h2.config
        import h2.events
    except Exception:
        return  # optional python h2 module not installed: skip

    def serve(sock):
        while True:
            try:
                s, _ = sock.accept()
            except OSError:
                return
            def handle(s):
                try:
                    c = h2.connection.H2Connection(
                        config=h2.config.H2Configuration(
                            client_side=False, header_encoding='utf-8'))
                    c.initiate_connection()
                    s.sendall(c.data_to_send())
                    hdrs = {}
                    body = b''
                    while True:
                        data = s.recv(65536)
                        if not data:
                            break
                        ended = False
                        for ev in c.receive_data(data):
                            if isinstance(ev, h2.events.RequestReceived):
                                for k, v in ev.headers:
                                    hdrs[k] = v
                            elif isinstance(ev, h2.events.DataReceived):
                                body += ev.data
                                c.acknowledge_received_data(
                                    ev.flow_controlled_length, ev.stream_id)
                            elif isinstance(ev, h2.events.StreamEnded):
                                ended = True
                                resp = (b'h2-upstream:' +
                                        hdrs.get(':path', '').encode() + b':' +
                                        body)
                                c.send_headers(ev.stream_id, [
                                    (':status', '200'),
                                    ('content-type', 'text/plain'),
                                    ('x-h2-upstream', 'yes')])
                                c.send_data(ev.stream_id, resp, end_stream=True)
                        out = c.data_to_send()
                        if out:
                            s.sendall(out)
                        if ended:
                            break
                except Exception:
                    pass
                finally:
                    try:
                        s.close()
                    except OSError:
                        pass
            threading.Thread(target=handle, args=(s,), daemon=True).start()

    lst = socket.socket()
    lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lst.bind(('127.0.0.1', 0))
    lst.listen(16)
    bport = lst.getsockname()[1]
    threading.Thread(target=serve, args=(lst,), daemon=True).start()
    port = free_port()
    conf = '''workers 1
admin_listen none
server {
    listen 127.0.0.1:%d
    root %s
    proxy /grpc h2c://127.0.0.1:%d
}
''' % (port, tmp, bport)
    proc = start(conf, name='h2up')
    try:
        if not wait_port(port):
            bad('h2c upstream: server did not start')
            return
        r = http1(port, '/grpc/svc', method='POST', body=b'hello-h2',
                  headers={'Content-Length': '8'})
        check('h2c upstream: POST request proxied over HTTP/2',
              r.status == 200 and
              r.body == b'h2-upstream:/grpc/svc:hello-h2' and
              r.headers.get('x-h2-upstream') == 'yes',
              'status=%s body=%r' % (r.status, r.body[:40]))
        r = http1(port, '/grpc/stream?q=1')
        check('h2c upstream: GET path and query preserved',
              r.status == 200 and
              r.body == b'h2-upstream:/grpc/stream?q=1:',
              'status=%s body=%r' % (r.status, r.body[:40]))
    finally:
        stop(proc)
        try:
            lst.close()
        except OSError:
            pass
    # dump-config round-trip with the h2c scheme.
    dump_path = os.path.join(tmp, 'h2up-dump.conf')
    with open(dump_path, 'w') as f:
        rc = subprocess.run([WS, '-T', os.path.join(TMPDIR, 'h2up.conf')],
                            stdout=f, stderr=subprocess.DEVNULL).returncode
    vrc = subprocess.run([WS, '-t', dump_path],
                         stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL).returncode
    check('h2c upstream: dump-config round-trips h2c:// route',
          rc == 0 and vrc == 0, 'dump_rc=%d validate_rc=%d' % (rc, vrc))


def scenario_tls_metrics(tmp):
    """TLS handshake success/failure counters exposed on /metrics."""
    import ssl
    openssl = '/usr/bin/openssl' if os.path.exists('/usr/bin/openssl') else shutil.which('openssl')
    if not openssl:
        bad('tls metrics: openssl CLI missing')
        return
    cert = os.path.join(tmp, 'tls-metrics-cert.pem')
    key = os.path.join(tmp, 'tls-metrics-key.pem')
    rc = subprocess.run([openssl, 'req', '-x509', '-newkey', 'rsa:2048',
                         '-keyout', key, '-out', cert, '-days', '1', '-nodes',
                         '-subj', '/CN=localhost',
                         '-addext', 'subjectAltName=DNS:localhost'],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if rc.returncode != 0:
        bad('tls metrics: could not generate test certificate')
        return
    port = free_port()
    conf = '''workers 1
admin_listen none
server {
    tls_listen 127.0.0.1:%d
    tls_cert %s
    tls_key %s
    root %s
    metrics_path /metrics
    log_level silent
}
''' % (port, cert, key, tmp)
    proc = start(conf, name='tlsmetrics')
    try:
        if not wait_port(port):
            bad('tls metrics: server did not start')
            return

        def tls_get_metrics():
            ctx = ssl._create_unverified_context()
            s = socket.create_connection(('127.0.0.1', port), 5)
            ss = ctx.wrap_socket(s, server_hostname='localhost')
            try:
                ss.sendall(b'GET /metrics HTTP/1.1\r\nHost: localhost\r\n'
                           b'Connection: close\r\n\r\n')
                data = b''
                while True:
                    b = ss.recv(65536)
                    if not b:
                        break
                    data += b
                return data
            finally:
                ss.close()

        first = tls_get_metrics()
        text1 = first.split(b'\r\n\r\n', 1)[-1].decode('latin1', 'replace')
        check('tls metrics: successful handshake is counted',
              first.startswith(b'HTTP/1.1 200') and
              metric_value(text1, 'arremon_tls_handshakes_total',
                           {'site': '0'}) >= 1 and
              metric_value(text1, 'arremon_tls_handshake_failures_total',
                           {'site': '0'}) >= 0,
              first[:120])
        # Plaintext bytes on the TLS port must fail the handshake and count.
        s = socket.create_connection(('127.0.0.1', port), 5)
        s.sendall(b'GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n')
        time.sleep(0.2)
        s.close()
        second = tls_get_metrics()
        text2 = second.split(b'\r\n\r\n', 1)[-1].decode('latin1', 'replace')
        hs = metric_value(text2, 'arremon_tls_handshakes_total', {'site': '0'})
        hf = metric_value(text2, 'arremon_tls_handshake_failures_total', {'site': '0'})
        check('tls metrics: failed handshake is counted',
              second.startswith(b'HTTP/1.1 200') and hs >= 2 and hf >= 1,
              'handshakes=%r failures=%r' % (hs, hf))
    finally:
        stop(proc)


def main():
    global TMPDIR
    TMPDIR = tempfile.mkdtemp(prefix='mf-session-features-')
    scenarios = [
        scenario_waf_errors,
        scenario_ratelimit_mirror,
        scenario_admin_token,
        scenario_log_rotation,
        scenario_shutdown_grace,
        scenario_config_hardening,
        scenario_proxy_framing,
        scenario_h2_push,
        scenario_compat_features,
        scenario_config_language,
        scenario_upstream_pool,
        scenario_weighted_pool,
        scenario_tenant_labels,
        scenario_proxy_health_http,
        scenario_proxy_retry,
        scenario_proxy_passive_health,
        scenario_route_limits_metrics,
        scenario_proxy_cache,
        scenario_tls_metrics,
        scenario_upstream_tls,
        scenario_streaming_upload,
        scenario_dynamic_compression,
        scenario_h2c_upstream,
    ]
    try:
        for fn in scenarios:
            try:
                fn(TMPDIR)
            except Exception as e:
                bad(fn.__name__ + ' crashed', repr(e))
    finally:
        for p in PROCS:
            try:
                stop(p, grace=2.0)
            except Exception:
                pass
        shutil.rmtree(TMPDIR, ignore_errors=True)
    print('session features probe: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
