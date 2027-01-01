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


def http_get(port, path, headers=None, timeout=5.0):
    s = socket.create_connection(('127.0.0.1', port), timeout)
    s.settimeout(timeout)
    req = 'GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n' % path
    for k, v in (headers or []):
        req += '%s: %s\r\n' % (k, v)
    req += '\r\n'
    s.sendall(req.encode())
    data = b''
    while True:
        try:
            d = s.recv(65536)
        except socket.timeout:
            break
        if not d:
            break
        data += d
    s.close()
    head, _, body = data.partition(b'\r\n\r\n')
    status = 0
    if head.startswith(b'HTTP/'):
        try:
            status = int(head.split(b' ')[1])
        except (IndexError, ValueError):
            status = 0
    return status, head.decode('latin1', 'replace'), body


def main():
    tmp = tempfile.mkdtemp(prefix='arremon-audit-')
    sock = os.path.join(tmp, 'a.sock')
    audit = os.path.join(tmp, 'audit.jsonl')
    port = free_port()
    token = 'audit-secret-token-value'
    named_token = 'named-admin-secret-value'
    viewer_token = 'readonly-admin-secret-value'
    conf = os.path.join(tmp, 'arremon.conf')
    tls_port = None
    openssl = ('/usr/bin/openssl' if os.path.exists('/usr/bin/openssl')
               else shutil.which('openssl'))
    tls_block = ''
    if openssl:
        cert = os.path.join(tmp, 'cert.pem')
        key = os.path.join(tmp, 'key.pem')
        grc = subprocess.run(
            [openssl, 'req', '-x509', '-newkey', 'rsa:2048',
             '-keyout', key, '-out', cert, '-days', '1', '-nodes',
             '-subj', '/CN=localhost',
             '-addext', 'subjectAltName=DNS:localhost'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if grc.returncode == 0:
            tls_port = free_port()
            tls_block = '''server {
    tls_listen 127.0.0.1:%d
    tls_cert %s
    tls_key %s
    root %s
    tenant_label audit-tenant
    metrics_path /metrics
    log_level error
}
''' % (tls_port, cert, key, tmp)
    conf_text = '''workers 1
admin_listen %s
admin_token %s
admin_user ops %s
admin_user viewer %s readonly
audit_log %s
core_audit 1
log_level error
server {
    listen 127.0.0.1:%d
    root %s
    tenant_label audit-tenant
    api_auth 1
    api_key auditkey audit-key-secret
    metrics_path /metrics
}
%s''' % (sock, token, named_token, viewer_token, audit, port, tmp, tls_block)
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
              'audit_log' in dumped and 'admin_user ops' in dumped and
              'admin_user viewer' in dumped and 'readonly' in dumped,
              'rc=%d vrc=%d' % (rc, vrc))
        bad_conf = os.path.join(tmp, 'bad-admin-user.conf')
        with open(bad_conf, 'w') as f:
            f.write('listen 127.0.0.1:%d\nroot %s\nadmin_user a x\n'
                    'admin_user a y\n' % (free_port(), tmp))
        brc = subprocess.run([WS, '-t', bad_conf],
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL).returncode
        bad_conf2 = os.path.join(tmp, 'bad-admin-user-block.conf')
        with open(bad_conf2, 'w') as f:
            f.write('listen 127.0.0.1:%d\nroot %s\nserver {\n'
                    '    listen 127.0.0.1:%d\n    root %s\n'
                    '    admin_user a x\n}\n' % (free_port(), tmp, free_port(), tmp))
        brc2 = subprocess.run([WS, '-t', bad_conf2],
                              stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode
        check('core audit: duplicate or block-scoped admin_user rejected',
              brc != 0 and brc2 != 0, 'rc=%d,%d' % (brc, brc2))
        bad_conf3 = os.path.join(tmp, 'bad-admin-role.conf')
        with open(bad_conf3, 'w') as f:
            f.write('listen 127.0.0.1:%d\nroot %s\nadmin_user a x superuser\n'
                    % (free_port(), tmp))
        brc3 = subprocess.run([WS, '-t', bad_conf3],
                              stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode
        check('core audit: unknown admin_user role rejected',
              brc3 != 0, 'rc=%d' % brc3)

        # Missing / wrong token -> denied and audited without the secret.
        r1 = admin_cmd(sock, 'ping')
        r2 = admin_cmd(sock, 'token wrong-secret-value ping')
        r3 = admin_cmd(sock, 'token %s pause 0' % token)
        r4 = admin_cmd(sock, 'token %s resume 0' % token)
        r5 = admin_cmd(sock, 'token %s cache flush' % token)
        r6 = admin_cmd(sock, 'token %s module list' % token)
        r7 = admin_cmd(sock, 'token %s bogus-verb' % token)
        r8 = admin_cmd(sock, 'token %s reload %s' % (token, conf))
        r9 = admin_cmd(sock, 'token %s pause 0' % named_token)
        r10 = admin_cmd(sock, 'token %s resume 0' % named_token)
        r11 = admin_cmd(sock, 'token wrong-named-secret resume 0')
        check('core audit: admin token enforced',
              r1.startswith('ERR auth required') and
              r2.startswith('ERR auth failed') and
              r3.startswith('OK') and r4.startswith('OK') and
              r5.startswith('OK') and 'no modules loaded' in r6 and
              r7.startswith('ERR') and r8.startswith('OK config reloaded') and
              r9.startswith('OK') and r10.startswith('OK') and
              r11.startswith('ERR auth failed'),
              'replies=%r' % ([r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11],))
        r12 = admin_cmd(sock, 'token %s list' % viewer_token)
        r13 = admin_cmd(sock, 'token %s module list' % viewer_token)
        r14 = admin_cmd(sock, 'token %s pause 0' % viewer_token)
        r15 = admin_cmd(sock, 'token %s reload %s' % (viewer_token, conf))
        r16 = admin_cmd(sock, 'token %s cache flush' % viewer_token)
        r17 = admin_cmd(sock, 'token %s module load /tmp/x.so' % viewer_token)
        r18 = admin_cmd(sock, 'token %s acme clear' % viewer_token)
        check('core audit: readonly admin restricted to inspection commands',
              r12.startswith('idx state') and 'no modules loaded' in r13 and
              all(r.startswith('ERR forbidden') for r in
                  (r14, r15, r16, r17, r18)),
              'replies=%r' % ([r12[:20], r13, r14, r15, r16, r17, r18],))

        # Give the admin thread a moment to append the final records.
        time.sleep(0.2)
        raw = open(audit, 'rb').read()
        lines = [ln for ln in raw.splitlines() if ln.strip()]
        check('core audit: core admin_command records appended',
              len(lines) >= 8, 'lines=%d' % len(lines))
        check('core audit: admin secret never persisted',
              token.encode() not in raw and
              named_token.encode() not in raw and
              viewer_token.encode() not in raw and
              b'wrong-secret-value' not in raw and
              b'wrong-named-secret' not in raw)
        events = []
        for ln in lines:
            try:
                events.append(json.loads(ln))
            except Exception:
                events.append({})
        admin_events = [e for e in events if e.get('event') == 'admin_command']
        check('core audit: records carry kind=core module=arremon',
              len(admin_events) >= 8 and
              all(e.get('kind') == 'core' and e.get('module') == 'arremon'
                  for e in events),
              repr([(e.get('kind'), e.get('module'), e.get('event'))
                    for e in events[:3]]))
        check('core audit: config_reload event recorded separately',
              any(e.get('event') == 'config_reload' and
                  e.get('detail') == 'result=ok' and
                  e.get('kind') == 'core' and e.get('module') == 'arremon'
                  for e in events),
              repr([(e.get('event'), e.get('detail')) for e in events[:12]]))
        details = [e.get('detail', '') for e in events]
        check('core audit: ok and error results recorded',
              any(d.startswith('result=ok command=pause 0') for d in details) and
              any(d.startswith('result=ok command=reload ') for d in details) and
              any(d.startswith('result=error command=bogus-verb') for d in details) and
              any(d.startswith('result=error command=ping') for d in details),
              repr(details[:8]))
        check('core audit: admin identities recorded without secrets',
              any(d.startswith('result=ok command=pause 0') and
                  d.endswith(' actor=legacy') for d in details) and
              any(d.startswith('result=ok command=pause 0') and
                  d.endswith(' actor=ops') for d in details) and
              any(d.startswith('result=error command=ping') and
                  d.endswith(' actor=unauthenticated') for d in details) and
              any(d.startswith('result=ok command=list') and
                  d.endswith(' actor=viewer') for d in details) and
              any(d.startswith('result=error command=pause 0') and
                  d.endswith(' actor=viewer') for d in details),
              repr(details[:16]))

        # Gateway auth failures: metrics count every request, core audit
        # records carry request context and rate-limit bursts with suppressed=.
        st1, _, b1 = http_get(port, '/')
        st2, _, b2 = http_get(port, '/', [('X-API-Key', 'wrong-secret-1')])
        time.sleep(1.1)
        st3, _, b3 = http_get(port, '/', [('X-API-Key', 'wrong-secret-2')])
        check('core audit: gateway auth failures return 401',
              st1 == 401 and b'missing_api_key' in b1 and
              st2 == 401 and b'invalid_api_key' in b2 and
              st3 == 401 and b'invalid_api_key' in b3,
              'statuses=%r' % ([st1, st2, st3],))
        stm, _, bm = http_get(port, '/metrics',
                              [('X-API-Key', 'audit-key-secret')])
        mt = bm.decode('latin1', 'replace')

        def metric_sum(name, needle):
            total = 0
            found = False
            for line in mt.splitlines():
                if line.startswith(name + '{') and needle in line:
                    try:
                        total += int(float(line.rsplit(' ', 1)[1]))
                        found = True
                    except ValueError:
                        pass
            return total if found else -1

        check('core audit: auth failure metrics distinguish reasons',
              stm == 200 and
              metric_sum('arremon_auth_failures_total',
                         'reason="missing_api_key"') == 1 and
              metric_sum('arremon_auth_failures_total',
                         'reason="invalid_api_key"') == 2,
              'status=%r metrics_tail=%r' % (stm, mt[-400:]))

        # TLS handshake failure core audit event.
        if tls_port:
            s = socket.create_connection(('127.0.0.1', tls_port), 5)
            s.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n')
            time.sleep(0.25)
            s.close()
        time.sleep(0.2)
        raw2 = open(audit, 'rb').read()
        lines2 = [ln for ln in raw2.splitlines() if ln.strip()]
        events2 = []
        for ln in lines2:
            try:
                events2.append(json.loads(ln))
            except Exception:
                events2.append({})
        auth_events = [e for e in events2 if e.get('event') == 'auth_failure']
        check('core audit: auth_failure records include request context and tenant',
              any(e.get('detail', '').startswith(
                  'kind=api_key reason=missing_api_key') and
                  e.get('detail', '').endswith(' tenant=audit-tenant') and
                  e.get('client_ip') == '127.0.0.1' and
                  e.get('method') == 'GET' and e.get('path') == '/'
                  for e in auth_events) and
              any(e.get('detail', '').startswith(
                  'kind=api_key reason=invalid_api_key') and
                  'suppressed=1' in e.get('detail', '') and
                  e.get('detail', '').endswith(' tenant=audit-tenant')
                  for e in auth_events),
              repr([(e.get('detail'), e.get('client_ip'), e.get('method'),
                     e.get('path')) for e in auth_events]))
        check('core audit: API key secrets never persisted',
              b'audit-key-secret' not in raw2 and
              b'wrong-secret-1' not in raw2 and
              b'wrong-secret-2' not in raw2)
        if tls_port:
            tls_events = [e for e in events2
                          if e.get('event') == 'tls_handshake_failure']
            check('core audit: tls_handshake_failure recorded with client IP and tenant',
                  len(tls_events) >= 1 and
                  any(e.get('client_ip') == '127.0.0.1' and
                      e.get('detail', '').endswith(' tenant=audit-tenant')
                      for e in tls_events),
                  repr([(e.get('detail'), e.get('client_ip'))
                        for e in tls_events[:3]]))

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
