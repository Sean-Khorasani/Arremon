#!/usr/bin/env python3
"""Core audit (hash-chained JSONL) probe for Arremon.

Starts Arremon with audit_log + core_audit 1 + admin_token, issues admin
commands over the control socket (including wrong/missing tokens and a
reload), then checks:
  * core admin_command records are written with result/command details
  * the admin token never appears in the audit log
  * seq/prev_hash/hash chain verifies via scripts/verify-audit-log.py
  * tampering with a record is detected with the right line number
  * audit_log / core_audit round-trip through dump-config + validation

Usage: python3 test/core_audit_probe.py <arremon_binary>
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WS = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else './arremon')
VERIFY = os.path.join(ROOT, 'scripts', 'verify-audit-log.py')
PASS = 0
FAIL = 0
PROCS = []


def check(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('AUDIT-PASS ' + name, flush=True)
    else:
        FAIL += 1
        print('AUDIT-FAIL ' + name + ((' (' + detail + ')') if detail else ''),
              flush=True)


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


def wait_sock(path, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if os.path.exists(path):
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(1.0)
                s.connect(path)
                s.close()
                return True
            except OSError:
                pass
        time.sleep(0.05)
    return False


def admin_cmd(path, line):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect(path)
    s.sendall((line + '\n').encode())
    buf = b''
    while True:
        try:
            d = s.recv(4096)
        except socket.timeout:
            break
        if not d:
            break
        buf += d
        if b'\n' in buf:
            break
    s.close()
    return buf.decode('utf-8', 'replace').strip()


def main():
    tmp = tempfile.mkdtemp(prefix='arremon-audit-')
    sock = os.path.join(tmp, 'a.sock')
    audit = os.path.join(tmp, 'audit.jsonl')
    port = free_port()
    token = 'audit-secret-token-value'
    conf = os.path.join(tmp, 'arremon.conf')
    conf_text = '''workers 1
admin_listen %s
admin_token %s
audit_log %s
core_audit 1
log_level error
server {
    listen 127.0.0.1:%d
    root %s
}
''' % (sock, token, audit, port, tmp)
    with open(conf, 'w') as f:
        f.write(conf_text)
    p = subprocess.Popen([WS, conf], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT)
    PROCS.append(p)
    try:
        if not wait_port(port):
            check('core audit: server did not start', False)
            return 1
        if not wait_sock(sock):
            check('core audit: admin socket did not appear', False)
            return 1

        # Config dump round-trips audit settings.
        dump = os.path.join(tmp, 'dump.conf')
        with open(dump, 'w') as f:
            rc = subprocess.run([WS, '-T', conf], stdout=f,
                                stderr=subprocess.DEVNULL).returncode
        with open(dump) as f:
            dumped = f.read()
        vrc = subprocess.run([WS, '-t', dump],
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL).returncode
        check('core audit: dump-config round-trips audit_log and core_audit',
              rc == 0 and vrc == 0 and 'core_audit 1' in dumped and
              'audit_log' in dumped, 'rc=%d vrc=%d' % (rc, vrc))

        # Missing / wrong token -> denied and audited without the secret.
        r1 = admin_cmd(sock, 'ping')
        r2 = admin_cmd(sock, 'token wrong-secret-value ping')
        r3 = admin_cmd(sock, 'token %s pause 0' % token)
        r4 = admin_cmd(sock, 'token %s resume 0' % token)
        r5 = admin_cmd(sock, 'token %s cache flush' % token)
        r6 = admin_cmd(sock, 'token %s module list' % token)
        r7 = admin_cmd(sock, 'token %s bogus-verb' % token)
        r8 = admin_cmd(sock, 'token %s reload %s' % (token, conf))
        check('core audit: admin token enforced',
              r1.startswith('ERR auth required') and
              r2.startswith('ERR auth failed') and
              r3.startswith('OK') and r4.startswith('OK') and
              r5.startswith('OK') and 'no modules loaded' in r6 and
              r7.startswith('ERR') and r8.startswith('OK config reloaded'),
              'replies=%r' % ([r1, r2, r3, r4, r5, r6, r7, r8],))

        # Give the admin thread a moment to append the final records.
        time.sleep(0.2)
        raw = open(audit, 'rb').read()
        lines = [ln for ln in raw.splitlines() if ln.strip()]
        check('core audit: core admin_command records appended',
              len(lines) >= 8, 'lines=%d' % len(lines))
        check('core audit: admin secret never persisted',
              token.encode() not in raw and
              b'wrong-secret-value' not in raw)
        events = []
        for ln in lines:
            try:
                events.append(json.loads(ln))
            except Exception:
                events.append({})
        check('core audit: records carry kind=core module=arremon event=admin_command',
              all(e.get('kind') == 'core' and e.get('module') == 'arremon'
                  and e.get('event') == 'admin_command' for e in events),
              repr([(e.get('kind'), e.get('module'), e.get('event'))
                    for e in events[:3]]))
        details = [e.get('detail', '') for e in events]
        check('core audit: ok and error results recorded',
              any(d.startswith('result=ok command=pause 0') for d in details) and
              any(d.startswith('result=ok command=reload ') for d in details) and
              any(d.startswith('result=error command=bogus-verb') for d in details) and
              any(d.startswith('result=error command=ping') for d in details),
              repr(details[:8]))

        vr = subprocess.run([sys.executable, VERIFY, audit],
                            capture_output=True, text=True)
        check('core audit: hash chain verifies',
              vr.returncode == 0 and 'AUDIT-LOG-OK' in vr.stdout,
              vr.stdout.strip() + vr.stderr.strip())

        # Tamper with the second record's detail -> verifier flags line 2.
        tampered = os.path.join(tmp, 'audit-tampered.jsonl')
        mod = list(lines)
        if len(mod) >= 2:
            original = mod[1]
            mod[1] = mod[1].replace(b'ping', b'pong', 1)
            if mod[1] == original:
                mod[1] = mod[1][:-2] + b'X}'
        with open(tampered, 'wb') as f:
            for ln in mod:
                f.write(ln + b'\n')
        vt = subprocess.run([sys.executable, VERIFY, tampered],
                            capture_output=True, text=True)
        check('core audit: tampering is detected at the modified record',
              vt.returncode != 0 and 'line 2' in vt.stdout,
              vt.stdout.strip())
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()
        try:
            if p.stdout is not None:
                p.stdout.close()
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)
    print('core audit probe: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
