#!/usr/bin/env python3
"""Rough local keep-alive benchmark for the Janus + Arremon example.

Compares Arremon HTTPS (TLS terminated by Arremon, static UI asset + proxied
/api/health) with Janus direct HTTP. Useful as a quick local sanity check, not
a rigorous benchmark (Python client threads are the bottleneck at high rates;
use wrk/h2load for capacity planning). No numbers are hardcoded.
"""
import http.client
import json
import ssl
import statistics
import threading
import time
from pathlib import Path

EX_ROOT = Path(__file__).resolve().parent.parent
RUNTIME = Path(__import__("os").environ.get("JANUS_EXAMPLE_RUNTIME", EX_ROOT / "runtime"))
STATE = json.loads((RUNTIME / "state.json").read_text())


def one_worker(kind, host, port, path, ctx, deadline, out, lock):
    count = 0
    lat = []
    conn = None
    while time.time() < deadline:
        t0 = time.perf_counter()
        try:
            if kind == "https":
                if conn is None:
                    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=5)
                conn.request("GET", path)
                r = conn.getresponse()
                r.read()
                assert r.status == 200, r.status
            else:
                if conn is None:
                    conn = http.client.HTTPConnection(host, port, timeout=5)
                conn.request("GET", path)
                r = conn.getresponse()
                r.read()
                assert r.status == 200, r.status
            count += 1
            lat.append((time.perf_counter() - t0) * 1000.0)
        except Exception:
            try:
                if conn:
                    conn.close()
            except Exception:
                pass
            conn = None
    try:
        if conn:
            conn.close()
    except Exception:
        pass
    with lock:
        out.append((count, lat))


def measure(kind, host, port, path, ctx=None, concurrency=16, seconds=2.5):
    deadline = time.time() + seconds
    out = []
    lock = threading.Lock()
    threads = [threading.Thread(target=one_worker, args=(kind, host, port, path, ctx, deadline, out, lock))
               for _ in range(concurrency)]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.perf_counter() - t0
    total = sum(c for c, _ in out)
    lats = [l for _, ls in out for l in ls]
    lats.sort()
    p50 = statistics.median(lats) if lats else 0
    p95 = lats[int(len(lats) * 0.95)] if lats else 0
    return total / elapsed, p50, p95


def main():
    ca = STATE["ca_cert"]
    https_port = int(STATE["https_port"])
    janus_port = int(STATE["janus_http_ports"][0])
    ctx = ssl.create_default_context(cafile=ca)
    # Find the hashed JS asset referenced by the index.
    c = http.client.HTTPSConnection("127.0.0.1", https_port, context=ctx, timeout=5)
    c.request("GET", "/")
    r = c.getresponse()
    html = r.read().decode("latin1")
    c.close()
    import re
    m = re.search(r'/assets/[A-Za-z0-9_.-]+\.js', html)
    asset = m.group(0) if m else "/"
    print(f"benchmarking for ~2.5s per target, concurrency=16 (asset={asset})")
    rows = [
        ("Arremon HTTPS /", "https", "127.0.0.1", https_port, "/", ctx),
        ("Janus direct HTTP /", "http", "127.0.0.1", janus_port, "/", None),
        ("Arremon HTTPS asset", "https", "127.0.0.1", https_port, asset, ctx),
        ("Janus direct HTTP asset", "http", "127.0.0.1", janus_port, asset, None),
        ("Arremon HTTPS /api/health", "https", "127.0.0.1", https_port, "/api/health", ctx),
        ("Janus direct HTTP /api/health", "http", "127.0.0.1", janus_port, "/api/health", None),
    ]
    for name, kind, host, port, path, cctx in rows:
        reqs, p50, p95 = measure(kind, host, port, path, cctx)
        print(f"{name:32s} {reqs:8.0f} req/s  p50={p50:6.2f} ms  p95={p95:6.2f} ms")
    print("note: local loopback microbenchmark; results vary by host/TLS backend/client.")


if __name__ == "__main__":
    main()
