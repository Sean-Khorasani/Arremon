#!/usr/bin/env python3
"""Built-in ACME client probe (arremon --acme-issue, OpenSSL build).

Starts the vendored Pebble test CA and a Arremon HTTP-01 challenge server,
then asks the built-in ACME client to issue a certificate for acme.test and
verifies the chain, SAN and key match. Exits 0 on success, 2 when skipped
(no Go / OpenSSL build), 1 on failure.
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import ssl

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port, timeout=15.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(('127.0.0.1', port), 0.5)
            s.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def ensure_built(ws, src_dir):
    if os.path.exists(ws):
        wt = os.path.getmtime(ws)
        for dp, _dn, fn in os.walk(src_dir):
            for f in fn:
                if f.endswith(('.c', '.h', '.S')) and \
                        os.path.getmtime(os.path.join(dp, f)) > wt:
                    return False
        return True
    return False


def main():
    openssl = '/usr/bin/openssl' if os.path.exists('/usr/bin/openssl') else shutil.which('openssl')
    go = shutil.which('go')
    if not openssl or not go:
        print('ACME-C-SKIP openssl CLI or go toolchain missing')
        return 2
    pebble_dir = os.path.join(ROOT, 'third-party', 'pebble')
    pebble = os.path.join(ROOT, 'local', 'pebble-classical')
    if not ensure_built(pebble, pebble_dir):
        r = subprocess.run(['go', 'build', '-o', pebble, './cmd/pebble'],
                           cwd=pebble_dir, capture_output=True)
        if r.returncode != 0:
            print('ACME-C-SKIP could not build Pebble')
            return 2
    ws = os.environ.get('ARREMON_OPENSSL_BIN', '')
    if not ws or not ensure_built(ws, os.path.join(ROOT, 'src')):
        ws = '/tmp/arremon-acme-ossl'
        if not ensure_built(ws, os.path.join(ROOT, 'src')):
            r = subprocess.run(['make', '-s', '-j%d' % (os.cpu_count() or 2),
                                'TLS_BACKEND=openssl', 'TARGET=' + ws],
                               cwd=ROOT, capture_output=True)
            if r.returncode != 0:
                print('ACME-C-SKIP could not build the OpenSSL backend')
                return 2

    tmp = tempfile.mkdtemp(prefix='arremon-acme-c-')
    procs = []
    passes = 0
    fails = 0

    def check(name, cond, detail=''):
        nonlocal passes, fails
        if cond:
            passes += 1
            print('ACME-C-PASS ' + name)
        else:
            fails += 1
            print('ACME-C-FAIL ' + name + ((' (' + detail + ')') if detail else ''))

    try:
        domain = 'acme.test'
        try:
            hosts = open('/etc/hosts').read()
        except OSError:
            hosts = ''
        if 'acme.test' not in hosts:
            # Try a non-interactive sudo hosts append; otherwise skip rather
            # than ordering an IP as a DNS identifier (rejected by Pebble).
            try:
                subprocess.run(['sudo', '-n', 'sh', '-c',
                                'echo "127.0.0.1 acme.test" >> /etc/hosts'],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=5)
                hosts = open('/etc/hosts').read()
            except Exception:
                pass
        if 'acme.test' not in hosts:
            print('ACME-C-SKIP acme.test not resolvable (add 127.0.0.1 acme.test to /etc/hosts)')
            return 2
        challenge = os.path.join(tmp, 'challenge')
        os.makedirs(challenge, exist_ok=True)
        cert = os.path.join(tmp, 'cert.pem')
        key = os.path.join(tmp, 'key.pem')
        acct = os.path.join(tmp, 'account.pem')

        peb = subprocess.Popen([pebble, '-config', 'test/config/pebble-config.json'],
                               cwd=pebble_dir, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        procs.append(peb)
        if not wait_port(14000, 15):
            check('Pebble ACME CA started', False)
            return 1
        conf = os.path.join(tmp, 'challenge.conf')
        with open(conf, 'w') as f:
            f.write('''workers 1
admin_listen none
listen 127.0.0.1:5002
root %s
acme_challenge_dir %s
''' % (tmp, challenge))
        srv = subprocess.Popen([ws, conf], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        procs.append(srv)
        if not wait_port(5002, 10):
            check('Arremon HTTP-01 challenge server started', False)
            return 1
        env = dict(os.environ)
        env['MF_ACME_INSECURE'] = '1'
        r = subprocess.run([ws, '--acme-issue', 'https://127.0.0.1:14000/dir',
                            domain, challenge, cert, key, acct],
                           capture_output=True, text=True, env=env, timeout=90)
        check('built-in ACME client issued a certificate (rc=0)',
              r.returncode == 0 and os.path.exists(cert) and os.path.exists(key),
              (r.stderr or '')[-160:].replace('\n', ' '))
        if os.path.exists(cert):
            pem = open(cert).read()
            check('certificate chain contains leaf + intermediate',
                  pem.count('BEGIN CERTIFICATE') >= 2)
            x = subprocess.run([openssl, 'x509', '-in', cert, '-noout', '-text'],
                               capture_output=True, text=True)
            check('certificate SAN matches the requested domain',
                  ('DNS:%s' % domain) in x.stdout)
            # Split leaf and intermediates, verify against the Pebble root.
            blocks = pem.split('-----END CERTIFICATE-----')
            leaf = blocks[0] + '-----END CERTIFICATE-----\n'
            chain = ''.join(b + '-----END CERTIFICATE-----\n' for b in blocks[1:] if 'BEGIN CERTIFICATE' in b)
            leaf_p = os.path.join(tmp, 'leaf.pem')
            chain_p = os.path.join(tmp, 'chain.pem')
            open(leaf_p, 'w').write(leaf)
            open(chain_p, 'w').write(chain)
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            root = urllib.request.urlopen('https://127.0.0.1:15000/roots/0',
                                          context=ctx, timeout=10).read()
            root_p = os.path.join(tmp, 'root.pem')
            open(root_p, 'wb').write(root)
            v = subprocess.run([openssl, 'verify', '-CAfile', root_p,
                                '-untrusted', chain_p, leaf_p],
                               capture_output=True, text=True)
            check('issued certificate verifies against the CA root', v.returncode == 0,
                  (v.stdout + v.stderr)[-120:].replace('\n', ' '))
            pk1 = subprocess.run([openssl, 'x509', '-in', cert, '-noout', '-pubkey'],
                                 capture_output=True, text=True).stdout
            pk2 = subprocess.run([openssl, 'pkey', '-in', key, '-pubout'],
                                 capture_output=True, text=True).stdout
            check('issued certificate matches the generated private key',
                  bool(pk1) and pk1 == pk2)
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
    print('acme-c probe: %d passed, %d failed' % (passes, fails))
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
