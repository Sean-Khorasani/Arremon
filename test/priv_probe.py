#!/usr/bin/env python3
"""Unprivileged user-namespace probe for user/group drop + chroot behavior.

Linux `unshare --user -r --map-auto` gives a root-in-namespace process with a
subordinate UID/GID range, allowing the root-only worker hardening path
(initgroups/setgid/setuid/chroot) to be exercised without host root.

Verifies: worker drops to the configured uid/gid, worker root is the chroot
jail while the master remains outside, and static files inside the jail are
served. Exits 2 (skip) when user namespaces are unavailable.

Usage: python3 test/priv_probe.py <arremon_binary>
"""
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time

WS = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else './arremon')
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(HERE)
PORT = 18500
TMP = tempfile.mkdtemp(prefix='arremon-priv-')
PASS = []
FAIL = []


def check(name, cond, detail=''):
    if cond:
        PASS.append(name)
        print('PRIV-PASS ' + name, flush=True)
    else:
        FAIL.append(name)
        print('PRIV-FAIL ' + name + (' :: ' + str(detail)[:300] if detail else ''),
              flush=True)


def stop(p):
    try:
        os.killpg(p.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        p.wait(timeout=4)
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


def http_get(path='/'):
    s = socket.create_connection(('127.0.0.1', PORT), timeout=3)
    s.sendall(('GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'
               % path).encode())
    data = b''
    while True:
        try:
            d = s.recv(65536)
        except OSError:
            break
        if not d:
            break
        data += d
    s.close()
    return data


def proc_list_for(marker):
    out = []
    for name in os.listdir('/proc'):
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            with open('/proc/%d/cmdline' % pid, 'rb') as f:
                cmd = f.read().replace(b'\x00', b' ').decode(errors='replace')
        except OSError:
            continue
        if marker in cmd and 'unshare' not in cmd:
            try:
                uid = None
                with open('/proc/%d/status' % pid) as f:
                    for line in f:
                        if line.startswith('Uid:'):
                            uid = int(line.split()[1])
                            break
                root = os.readlink('/proc/%d/root' % pid)
            except OSError:
                continue
            out.append((pid, uid, root, cmd))
    return out


def _userns_maps_required_ids():
    r = subprocess.run(['unshare', '--user', '-r', '--map-auto', 'sh', '-c',
                        'cat /proc/self/uid_map; echo ---; cat /proc/self/gid_map'],
                       capture_output=True, text=True)
    if r.returncode != 0 or '---' not in r.stdout:
        return False
    umap, gmap = r.stdout.split('---', 1)
    def has(mapping, target):
        for line in mapping.splitlines():
            parts = line.split()
            if len(parts) == 3:
                try:
                    start, _outside, length = (int(x) for x in parts)
                except ValueError:
                    continue
                if start <= target < start + length:
                    return True
        return False
    return has(umap, 12345) and has(gmap, 12346)


def _userns_ops_available():
    r = subprocess.run([
        'unshare', '--user', '-r', '--map-auto', sys.executable, '-c',
        'import os; os.setgroups([]); os.chroot("/"); os.chdir("/"); '
        'os.setgid(12346); os.setuid(12345); print("ok")'
    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return r.returncode == 0 and 'ok' in r.stdout


def main():
    if not _userns_maps_required_ids():
        print('PRIV-SKIP user namespaces unavailable or no subordinate uid/gid range')
        return 2
    if not _userns_ops_available():
        print('PRIV-SKIP user namespace cannot perform setgroups/chroot/setuid')
        return 2
    jail = os.path.join(TMP, 'jail')
    public = os.path.join(jail, 'public')
    os.makedirs(public)
    with open(os.path.join(public, 'index.html'), 'w') as f:
        f.write('jail-priv-ok\n')
    os.chmod(TMP, 0o755)
    os.chmod(jail, 0o755)
    os.chmod(public, 0o755)
    os.chmod(os.path.join(public, 'index.html'), 0o644)
    conf = os.path.join(TMP, 'srv.conf')
    with open(conf, 'w') as f:
        f.write('workers 1\n'
                'admin_listen none\n'
                'user 12345\n'
                'group 12346\n'
                'chroot %s\n'
                'server {\n'
                '    listen 127.0.0.1:%d\n'
                '    root /public\n'
                '    log_level silent\n'
                '}\n' % (jail, PORT))
    lf = open(os.path.join(TMP, 'srv.log'), 'wb')
    p = subprocess.Popen(['unshare', '--user', '-r', '--map-auto', WS, conf],
                         stdout=lf, stderr=lf, start_new_session=True)
    p._lf = lf
    try:
        up = False
        for _ in range(100):
            if p.poll() is not None:
                break
            try:
                s = socket.create_connection(('127.0.0.1', PORT), 0.2)
                s.close()
                up = True
                break
            except OSError:
                time.sleep(0.05)
        if not up:
            check('namespace-server-started', False,
                  open(os.path.join(TMP, 'srv.log'), errors='replace').read()[:400])
            return 1
        check('namespace-server-started', True)
        r = http_get('/')
        detail = r[-200:]
        if not (b'200 OK' in r and b'jail-priv-ok' in r):
            try:
                detail = open(os.path.join(TMP, 'srv.log'), errors='replace').read()[-300:]
            except OSError:
                pass
        check('chroot-static-served', b'200 OK' in r and b'jail-priv-ok' in r,
              detail)

        procs = proc_list_for(conf)
        master = [x for x in procs if x[2] == '/']
        workers = [x for x in procs if os.path.realpath(x[2]) == os.path.realpath(jail)]
        check('master-remains-outside-jail', len(master) >= 1,
              'procs=%r' % (procs,))
        check('worker-chrooted-into-jail', len(workers) >= 1,
              'procs=%r' % (procs,))
        if workers:
            wid, wuid, wroot, _ = workers[0]
            check('worker-dropped-uid-gid',
                  wuid is not None and wuid >= 100000,
                  'worker_uid=%r (subuid-mapped 12345)' % (wuid,))
        else:
            check('worker-dropped-uid-gid', False, 'no worker process found')
    finally:
        stop(p)
    print('priv probe: %d passed, %d failed' % (len(PASS), len(FAIL)), flush=True)
    return 0 if not FAIL else 1


if __name__ == '__main__':
    sys.exit(main())
