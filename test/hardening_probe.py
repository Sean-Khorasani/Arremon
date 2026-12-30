#!/usr/bin/env python3
"""Hardening smoke: valgrind module load/unload/reload leak sanity.

Runs a live arremon worker (master + fork workers) under valgrind, exercises
module load, config reload, module unload and requests, then checks every
valgrind log for memory errors, definite leaks and nonzero error summaries.

Usage: python3 test/hardening_probe.py ./arremon
"""
import glob
import http.client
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
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(port, proc, timeout=15.0):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            s = socket.create_connection(('127.0.0.1', port), 0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def admin_cmd(sock_path, line, timeout=15.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(sock_path)
    s.sendall(line.encode() + b'\n')
    try:
        s.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    data = b''
    while True:
        try:
            b = s.recv(65536)
        except socket.timeout:
            break
        if not b:
            break
        data += b
    s.close()
    return data.decode(errors='replace').strip()


def request(port, path='/'):
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
    try:
        c.request('GET', path)
        r = c.getresponse()
        body = r.read()
        return r.status, body
    finally:
        c.close()


def main():
    binary = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else
                             os.path.join(ROOT, 'arremon'))
    mod_dir = os.path.join(ROOT, 'build', 'modules')
    valgrind = shutil.which('valgrind')
    if not valgrind:
        print('HARD-SKIP valgrind not installed')
        return 0
    if not os.path.exists(os.path.join(mod_dir, 'libarremon_mod_test_headers.so')):
        print('HARD-FAIL modules not built (run make modules)', file=sys.stderr)
        return 1
    tmp = tempfile.mkdtemp(prefix='arremon-hardening-')
    www = os.path.join(tmp, 'www')
    os.makedirs(www)
    with open(os.path.join(www, 'index.html'), 'w') as f:
        f.write('hardening probe\n')
    wrapper = os.path.join(tmp, 'arremon-valgrind')
    with open(wrapper, 'w') as f:
        f.write('#!/bin/sh\n')
        f.write('exec %s --leak-check=full --show-leak-kinds=definite '
                '--errors-for-leak-kinds=definite --error-exitcode=99 '
                '--log-file=%s/vg.%%p %s "$@"\n' %
                (shutil.quote(valgrind) if hasattr(shutil, 'quote') else valgrind,
                 tmp, shutil.quote(binary) if hasattr(shutil, 'quote') else binary))
    os.chmod(wrapper, 0o755)
    port = free_port()
    sock = os.path.join(tmp, 'admin.sock')
    conf = os.path.join(tmp, 'arremon.conf')
    log = os.path.join(tmp, 'server.log')
    with open(conf, 'w') as f:
        f.write('''workers 1
admin_listen %s
module_dir %s
module test_headers {
    request_header X-Hard 1
}
server {
    listen 127.0.0.1:%d
    root %s
}
''' % (sock, mod_dir, port, www))
    lf = open(log, 'w')
    proc = subprocess.Popen([wrapper, conf], stdout=lf, stderr=subprocess.STDOUT,
                            start_new_session=True)
    passed = failed = 0

    def check(name, cond, detail=''):
        nonlocal passed, failed
        if cond:
            passed += 1
            print('HARD-PASS ' + name)
        else:
            failed += 1
            print('HARD-FAIL %s%s' % (name, (' (' + str(detail)[:200] + ')') if detail else ''))

    try:
        up = wait_port(port, proc, 20)
        check('valgrind server started', up, open(log).read()[-300:] if not up else '')
        if up:
            so = os.path.join(mod_dir, 'libarremon_mod_test_kv.so')
            r1 = admin_cmd(sock, 'module load ' + so)
            check('valgrind module load', r1.startswith('OK'), r1)
            st, _ = request(port)
            check('valgrind request after load', st == 200, st)
            r2 = admin_cmd(sock, 'reload ' + conf)
            check('valgrind config reload', r2.startswith('OK'), r2)
            r3 = admin_cmd(sock, 'module unload test_kv')
            check('valgrind module unload', r3.startswith('OK'), r3)
            r4 = admin_cmd(sock, 'reload ' + conf)
            check('valgrind second reload', r4.startswith('OK'), r4)
            st, _ = request(port)
            check('valgrind request after unload', st == 200, st)
        # Graceful stop lets every valgrind process print its summary.
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, 9)
                proc.wait()
        time.sleep(0.3)
    finally:
        lf.close()
        if os.path.exists(os.path.join(tmp, 'server.log')):
            pass
    logs = glob.glob(os.path.join(tmp, 'vg.*'))
    bad = []
    for path in logs:
        txt = open(path, errors='replace').read()
        if 'ERROR SUMMARY: 0 errors' not in txt:
            bad.append((os.path.basename(path), 'nonzero errors'))
            continue
        if 'definitely lost: 0 bytes' not in txt and 'definitely lost:' in txt:
            bad.append((os.path.basename(path), 'definite leak'))
        if 'Invalid read' in txt or 'Invalid write' in txt:
            bad.append((os.path.basename(path), 'invalid access'))
    check('valgrind logs clean for all processes', len(logs) >= 2 and not bad,
          (len(logs), bad, [open(p, errors='replace').read()[-200:] for p in logs[:2]]))
    print('hardening probe: %d passed, %d failed' % (passed, failed))
    shutil.rmtree(tmp, ignore_errors=True)
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
