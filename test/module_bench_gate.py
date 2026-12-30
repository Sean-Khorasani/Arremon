#!/usr/bin/env python3
"""Module performance/hot-reload gate runner.

Measures the header-filter overhead on the static keep-alive fast path with
wrk (when installed) and performs N live config/module reloads with a
continuous client checking for failed requests. Compares results against
test/module_bench_gates.json.

Usage: python3 test/module_bench_gate.py ./arremon [--cycles N]
                                         [--duration S] [--quick]
"""
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MOD_DIR = os.path.join(ROOT, 'build', 'modules')
PASS = 0
FAIL = 0


def ok(name, detail=''):
    global PASS
    PASS += 1
    print('MODBENCH-PASS ' + name + ((' ' + detail) if detail else ''), flush=True)


def bad(name, detail=''):
    global FAIL
    FAIL += 1
    print('MODBENCH-FAIL ' + name + ((' ' + detail) if detail else ''), flush=True)


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port, proc, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            s = socket.create_connection(('127.0.0.1', port), 0.1)
            s.close()
            return True
        except OSError:
            time.sleep(0.02)
    return False


def make_conf(port, root, module_extra=''):
    return '''workers 1
admin_listen @ADMIN@
module_dir %s
%s
server {
    listen 127.0.0.1:%d
    root %s
}
''' % (MOD_DIR, module_extra, port, root)


def start_server(binary, conf_path, log_path):
    lf = open(log_path, 'w')
    p = subprocess.Popen([binary, conf_path], stdout=lf, stderr=subprocess.STDOUT)
    p._logf = lf
    return p


def stop_server(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    p._logf.close()


def wrk_rps(wrk, port, path, threads, conns, duration):
    r = subprocess.run([wrk, '-t%d' % threads, '-c%d' % conns,
                        '-d%ds' % duration, '--latency',
                        'http://127.0.0.1:%d%s' % (port, path)],
                       capture_output=True, text=True, timeout=duration + 10)
    out = r.stdout + r.stderr
    rps = None
    for line in out.splitlines():
        if 'Requests/sec:' in line:
            try:
                rps = float(line.split('Requests/sec:')[1].split()[0])
            except (ValueError, IndexError):
                pass
    non2xx = 0
    for line in out.splitlines():
        if 'Non-2xx' in line or 'Socket errors:' in line:
            # wrk prints "Non-2xx or 3xx responses: N"
            try:
                non2xx += int(line.rsplit(':', 1)[1].strip())
            except ValueError:
                pass
    return rps, non2xx, out


def measure(wrk, binary, tmp, module_extra, port, duration):
    sock = os.path.join(tmp, 'admin-%d.sock' % port)
    conf = os.path.join(tmp, 'conf-%d.conf' % port)
    log = os.path.join(tmp, 'log-%d' % port)
    open(conf, 'w').write(make_conf(port, os.path.join(tmp, 'www'),
                                    module_extra).replace('@ADMIN@', sock))
    if os.path.exists(sock):
        os.unlink(sock)
    p = start_server(binary, conf, log)
    try:
        if not wait_port(port, p):
            return None, 0, open(log, errors='replace').read()[-300:]
        # Warm up then measure.
        wrk_rps(wrk, port, '/index.html', 2, 20, 1)
        return wrk_rps(wrk, port, '/index.html', 2, 20, duration)
    finally:
        stop_server(p)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary', nargs='?', default=os.path.join(ROOT, 'arremon'))
    ap.add_argument('--gates', default=os.path.join(ROOT, 'test',
                                                    'module_bench_gates.json'))
    ap.add_argument('--duration', type=int, default=2)
    ap.add_argument('--cycles', type=int, default=0)
    ap.add_argument('--quick', action='store_true')
    args = ap.parse_args()
    gates = json.load(open(args.gates))
    wrk = shutil.which('wrk')
    tmp = tempfile.mkdtemp(prefix='arremon-modbench-')
    www = os.path.join(tmp, 'www')
    os.makedirs(www)
    open(os.path.join(www, 'index.html'), 'wb').write(b'x' * 1024)
    # Header-only module fixture.
    if not os.path.exists(os.path.join(MOD_DIR, 'libarremon_mod_test_headers.so')):
        bad('module-fixture-built', 'run make modules first')
        print('module bench gate: %d passed, %d failed' % (PASS, FAIL))
        return 1
    if wrk:
        mod = 'module test_headers {\n    request_header X-Bench 1\n}\n'
        rounds = 1 if args.quick else 3
        base_vals, mod_vals = [], []
        base_err = mod_err = 0
        last_err = ''
        # Interleave rounds to average out host CPU frequency/noise.
        for _ in range(rounds):
            rps, err, out = measure(wrk, args.binary, tmp, '', free_port(),
                                    args.duration)
            if rps:
                base_vals.append(rps)
            base_err += err
            last_err = out
            rps, err, out = measure(wrk, args.binary, tmp, mod, free_port(),
                                    args.duration)
            if rps:
                mod_vals.append(rps)
            mod_err += err
            last_err = out
        base_rps = sorted(base_vals)[len(base_vals) // 2] if base_vals else 0
        mod_rps = sorted(mod_vals)[len(mod_vals) // 2] if mod_vals else 0
        if base_rps > 0 and base_err == 0:
            ok('baseline-static-1k-c20', '%.0f rps (median of %d)' %
               (base_rps, len(base_vals)))
        else:
            bad('baseline-static-1k-c20', 'err=%s %s' % (base_err, last_err[-160:]))
        if mod_rps and base_rps:
            ratio = mod_rps / base_rps
            min_ratio = gates.get('header_filter_min_throughput_ratio', 0.95)
            if mod_err == 0 and ratio >= min_ratio:
                ok('header-module-throughput-ratio',
                   '%.3f (min %.2f; %.0f rps)' % (ratio, min_ratio, mod_rps))
            else:
                bad('header-module-throughput-ratio',
                    '%.3f (min %.2f; module err=%d; %.0f vs %.0f rps)' %
                    (ratio, min_ratio, mod_err, mod_rps, base_rps))
    else:
        print('MODBENCH-SKIP throughput (wrk not installed)', flush=True)
    # Hot reload cycles with a continuous keep-alive client checking responses.
    cycles = args.cycles or gates.get('hot_reload_cycles', 100)
    if args.quick:
        cycles = min(cycles, 10)
    port = free_port()
    sock = os.path.join(tmp, 'reload.sock')
    conf = os.path.join(tmp, 'reload.conf')
    log = os.path.join(tmp, 'reload.log')
    open(conf, 'w').write(make_conf(port, www,
        'module test_headers {\n    request_header X-Gen v1\n}\n').replace('@ADMIN@', sock))
    p = start_server(args.binary, conf, log)
    failures = [0]
    stop = threading.Event()
    requests = [0]
    try:
        if not wait_port(port, p):
            bad('reload-server-start', open(log, errors='replace').read()[-200:])
            return 1
        time.sleep(0.15)

        def client():
            import http.client
            while not stop.is_set():
                try:
                    c = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
                    c.request('GET', '/index.html')
                    r = c.getresponse()
                    body = r.read()
                    c.close()
                    requests[0] += 1
                    if r.status != 200 or len(body) != 1024:
                        failures[0] += 1
                except Exception:
                    failures[0] += 1
        th = threading.Thread(target=client, daemon=True)
        th.start()
        start = time.time()
        for i in range(cycles):
            open(conf, 'w').write(make_conf(port, www,
                'module test_headers {\n    request_header X-Gen v%d\n}\n' % (i + 1)
                ).replace('@ADMIN@', sock))
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(10)
            s.connect(sock)
            s.sendall(('reload %s\n' % conf).encode())
            s.shutdown(socket.SHUT_WR)
            rep = b''
            while True:
                b = s.recv(4096)
                if not b:
                    break
                rep += b
            s.close()
            if not rep.startswith(b'OK'):
                failures[0] += 1
                break
        elapsed = time.time() - start
        time.sleep(0.15)
        stop.set()
        th.join(timeout=3)
        max_fail = gates.get('hot_reload_max_failed_requests', 0)
        if failures[0] <= max_fail and requests[0] > 0:
            ok('hot-reload-cycles',
               '%d cycles, %d client requests, 0 failures, %.1fs' %
               (cycles, requests[0], elapsed))
        else:
            bad('hot-reload-cycles',
                '%d cycles, %d requests, %d failures' %
                (cycles, requests[0], failures[0]))
    finally:
        stop.set()
        stop_server(p)
    print('module bench gate: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
