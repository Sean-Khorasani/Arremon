#!/usr/bin/env python3
"""Smoke tests for the standalone core-only/modular/proxy example projects.

Usage: python3 test/examples_probe.py [path-to-arremon]
Runs examples/core-only, examples/with-modules and examples/proxy-pool-cache
through their start.sh/stop.sh scripts and verifies documented behavior.
"""
import base64
import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(ROOT, 'arremon')
PASS = 0
FAIL = 0


def check(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('EX-PASS ' + name, flush=True)
    else:
        FAIL += 1
        print('EX-FAIL %s%s' % (name, (' :: ' + str(detail)[:240]) if detail else ''),
              flush=True)


def http_get(port, path, headers=None, timeout=4):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        conn.request('GET', path, headers=headers or {})
        r = conn.getresponse()
        body = r.read()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, body
    finally:
        conn.close()


def port_closed(port, timeout=3.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(('127.0.0.1', port), 0.1)
            s.close()
            time.sleep(0.05)
        except OSError:
            return True
    return False


def run_script(script):
    env = os.environ.copy()
    env['ARREMON_BIN'] = BIN
    cp = subprocess.run(['sh', os.path.join(ROOT, script)], cwd=ROOT,
                        env=env, capture_output=True, text=True, timeout=90)
    return cp.returncode, (cp.stdout or '') + (cp.stderr or '')


def test_core_only():
    rc, out = run_script('examples/core-only/start.sh')
    try:
        if rc != 0:
            check('core-only: start.sh', False, out[-300:])
            return
        st, h, b = http_get(8099, '/')
        check('core-only: static landing page', st == 200 and
              b'Arremon without modules' in b, (st, b[:80]))
        st, h, b = http_get(8099, '/healthz')
        check('core-only: built-in /healthz', st == 200 and b'"ok"' in b,
              (st, b))
        st, h, b = http_get(8099, '/metrics')
        check('core-only: built-in /metrics', st == 200 and
              b'arremon_up' in b, (st, b[:120]))
        st, _h, _b = http_get(8099, '/does-not-exist')
        check('core-only: missing path 404', st == 404, st)
    finally:
        run_script('examples/core-only/stop.sh')
    check('core-only: stop clears port 8099', port_closed(8099))


def test_with_modules():
    rc, out = run_script('examples/with-modules/start.sh')
    try:
        if rc != 0:
            check('with-modules: start.sh', False, out[-300:])
            return
        st, _h, b = http_get(8097, '/public/')
        check('with-modules: public allow_path serves without auth',
              st == 200 and b'Public page' in b, (st, b[:80]))
        st, h, _b = http_get(8097, '/')
        check('with-modules: auth_basic returns 401 challenge',
              st == 401 and 'basic' in h.get('www-authenticate', '').lower(),
              (st, h))
        auth = {'Authorization': 'Basic ' +
                base64.b64encode(b'alice:secret').decode()}
        st, _h, b = http_get(8097, '/', auth)
        check('with-modules: valid Basic auth serves protected page',
              st == 200 and b'Protected landing page' in b, (st, b[:80]))
        st, _h, _b = http_get(8097, '/', {
            'Authorization': 'Basic ' + base64.b64encode(b'alice:wrong').decode()})
        check('with-modules: wrong Basic password rejected', st == 401, st)
        st, _h, _b = http_get(8097, '/blocked', auth)
        check('with-modules: WAF block_regex returns 403', st == 403, st)
        statuses = [http_get(8097, '/?rl=%d' % i, auth)[0]
                    for i in range(14)]
        check('with-modules: shared rate limiter returns 429 over quota',
              429 in statuses and 200 in statuses, statuses)
    finally:
        run_script('examples/with-modules/stop.sh')
    check('with-modules: stop clears port 8097', port_closed(8097))


def test_proxy_pool_cache():
    rc, out = run_script('examples/proxy-pool-cache/start.sh')
    try:
        if rc != 0:
            check('proxy-pool-cache: start.sh', False, out[-300:])
            return
        st1, _h1, b1 = http_get(8093, '/api/hello')
        st2, _h2, b2 = http_get(8093, '/api/hello')
        try:
            j1 = json.loads(b1)
        except Exception:
            j1 = {}
        check('proxy-pool-cache: repeated GET served from disk cache',
              st1 == 200 and st2 == 200 and b1 == b2 and
              j1.get('count') == 1 and j1.get('instance') in ('A', 'B'),
              (st1, st2, b1, b2))
        cache_dir = '/tmp/arremon-proxy-pool-cache/disk-cache'
        files = []
        for _ in range(100):
            if os.path.isdir(cache_dir):
                files = [f for f in os.listdir(cache_dir)
                         if f.endswith('.mfc')]
            if files:
                break
            time.sleep(0.02)
        check('proxy-pool-cache: cache_disk persists response file',
              len(files) >= 1, files)
        results = []
        barrier = threading.Barrier(2)

        def slow(i):
            try:
                barrier.wait(timeout=3)
                st, _h, b = http_get(8093, '/api/slow?slow=1&n=%d' % i,
                                     timeout=5)
                results.append((st, json.loads(b)))
            except Exception as e:
                results.append((0, {'error': repr(e)}))

        ths = [threading.Thread(target=slow, args=(i,)) for i in (1, 2)]
        for t in ths:
            t.start()
        for t in ths:
            t.join(timeout=6)
        inst = sorted(r[1].get('instance', '?') for r in results
                      if r[0] == 200)
        check('proxy-pool-cache: least_conn spreads concurrent slow requests',
              inst == ['A', 'B'], results)
    finally:
        run_script('examples/proxy-pool-cache/stop.sh')
    check('proxy-pool-cache: stop clears front/backend ports',
          port_closed(8093) and port_closed(9111) and port_closed(9112))


def main():
    test_core_only()
    test_with_modules()
    test_proxy_pool_cache()
    print('examples probe: %d passed, %d failed' % (PASS, FAIL), flush=True)
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
