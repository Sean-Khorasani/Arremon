#!/usr/bin/env python3
"""Automatic OCSP stapling probe (tls_ocsp_staple auto, OpenSSL backend).

Generates a temporary CA + leaf certificate whose AIA extension points at a
local `openssl ocsp` responder, starts Arremon with `tls_ocsp_staple auto` and
checks that the fetched OCSP response is stapled (s_client -status reports
"successful" and "good"). Also verifies that startup fails closed when the
responder is unreachable.

The OpenSSL-backend Arremon is built on demand (make TLS_BACKEND=openssl) or
taken from ARREMON_OPENSSL_BIN. Prints OCSP-PASS/OCSP-FAIL lines; exits 0 on
success, 2 when skipped (no OpenSSL toolchain), 1 on failure.
"""
import datetime
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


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


def main():
    openssl = '/usr/bin/openssl' if os.path.exists('/usr/bin/openssl') else shutil.which('openssl')
    if not openssl:
        print('OCSP-SKIP openssl CLI missing')
        return 2
    env = dict(os.environ)
    env['OPENSSL_CONF'] = '/dev/null'

    ws = os.environ.get('ARREMON_OPENSSL_BIN', '')
    need_build = not ws or not os.path.exists(ws)
    if not ws:
        ws = os.path.join(tempfile.gettempdir(), 'arremon-ocsp-openssl')
        if not need_build:
            wt = os.path.getmtime(ws)
            for dp, _dn, fn in os.walk(os.path.join(ROOT, 'src')):
                for f in fn:
                    if f.endswith(('.c', '.h', '.S')) and \
                            os.path.getmtime(os.path.join(dp, f)) > wt:
                        need_build = True
                        break
                if need_build:
                    break
    if need_build:
        r = subprocess.run(['make', '-s', '-j%d' % (os.cpu_count() or 2),
                            'TLS_BACKEND=openssl', 'TARGET=' + ws],
                           cwd=ROOT, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        if r.returncode != 0 or not os.path.exists(ws):
            print('OCSP-SKIP could not build the OpenSSL backend')
            return 2

    tmp = tempfile.mkdtemp(prefix='arremon-ocsp-')
    procs = []
    passes = 0
    fails = 0

    def check(name, cond, detail=''):
        nonlocal passes, fails
        if cond:
            passes += 1
            print('OCSP-PASS ' + name)
        else:
            fails += 1
            print('OCSP-FAIL ' + name + ((' (' + detail + ')') if detail else ''))

    try:
        ocsp_port = free_port()
        tlsp = free_port()

        def run(args):
            return subprocess.run([openssl] + args, cwd=tmp, env=env,
                                  capture_output=True, text=True)

        run(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key',
             '-out', 'ca.crt', '-days', '2', '-subj', '/CN=Arremon OCSP CA'])
        run(['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'leaf.key',
             '-out', 'leaf.csr', '-subj', '/CN=localhost'])
        with open(os.path.join(tmp, 'ext.cnf'), 'w') as f:
            f.write('subjectAltName = DNS:localhost\n'
                    'authorityInfoAccess = OCSP;URI:http://127.0.0.1:%d\n' % ocsp_port)
        r = run(['x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key',
                 '-CAcreateserial', '-out', 'leaf.crt', '-days', '1', '-extfile', 'ext.cnf'])
        if r.returncode != 0:
            check('generate test certificate', False, r.stderr[:80])
            return 1
        with open(os.path.join(tmp, 'chain.pem'), 'wb') as out:
            for name in ('leaf.crt', 'ca.crt'):
                out.write(open(os.path.join(tmp, name), 'rb').read())
        serial = run(['x509', '-in', 'leaf.crt', '-noout', '-serial']).stdout.strip().split('=')[-1]
        enddate = run(['x509', '-in', 'leaf.crt', '-noout', '-enddate']).stdout.strip().split('=', 1)[-1]
        dt = datetime.datetime.strptime(enddate, '%b %d %H:%M:%S %Y %Z')
        with open(os.path.join(tmp, 'index.txt'), 'w') as f:
            f.write('V\t%s\t\t%s\tunknown\t/CN=localhost\n'
                    % (dt.strftime('%y%m%d%H%M%SZ'), serial.upper()))

        resp = subprocess.Popen(
            [openssl, 'ocsp', '-index', 'index.txt', '-rsigner', 'ca.crt',
             '-rkey', 'ca.key', '-CA', 'ca.crt', '-port', str(ocsp_port),
             '-nrequest', '50'], cwd=tmp, env=env, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        procs.append(resp)
        time.sleep(0.7)  # give the single-threaded responder time to bind
        check('local OCSP responder started', resp.poll() is None)
        if resp.poll() is not None:
            return 1

        conf = os.path.join(tmp, 'arremon.conf')
        with open(conf, 'w') as f:
            f.write('''workers 1
admin_listen none
tls_listen 127.0.0.1:%d
root %s
tls_cert %s
tls_key %s
tls_ocsp_staple auto
''' % (tlsp, os.path.join(tmp, 'www'), os.path.join(tmp, 'chain.pem'),
       os.path.join(tmp, 'leaf.key')))
        os.makedirs(os.path.join(tmp, 'www'), exist_ok=True)
        srv_log = os.path.join(tmp, 'srv.log')
        srv_out = open(srv_log, 'w')
        srv = subprocess.Popen([ws, conf], stdout=srv_out, stderr=srv_out)
        procs.append(srv)
        if not wait_port(tlsp):
            try:
                srv_out.flush()
                detail = open(srv_log).read()[-160:].replace('\n', ' ')
            except OSError:
                detail = ''
            check('arremon started with tls_ocsp_staple auto', False, detail)
            return 1
        q = subprocess.run([openssl, 's_client', '-connect', '127.0.0.1:%d' % tlsp,
                            '-servername', 'localhost', '-status'],
                           input='', capture_output=True, text=True, env=env,
                           timeout=10)
        out = q.stdout + q.stderr
        check('automatic OCSP fetch staples a successful response',
              'OCSP Response Status: successful' in out,
              out[:120].replace('\n', ' '))
        check('stapled OCSP reports a good certificate status',
              'Cert Status: good' in out)
        srv.terminate()
        try:
            srv.wait(timeout=3)
        except subprocess.TimeoutExpired:
            srv.kill()

        # Responder down: auto fetch must fail closed at startup.
        resp.terminate()
        try:
            resp.wait(timeout=3)
        except subprocess.TimeoutExpired:
            resp.kill()
        time.sleep(0.2)
        t = subprocess.run([ws, '-t', conf], capture_output=True, text=True,
                           timeout=20)
        check('tls_ocsp_staple auto fails closed when the responder is unreachable',
              t.returncode != 0)
    finally:
        for p in procs:
            try:
                if p.poll() is None:
                    p.terminate()
                    p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        shutil.rmtree(tmp, ignore_errors=True)
    print('ocsp probe: %d passed, %d failed' % (passes, fails))
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
