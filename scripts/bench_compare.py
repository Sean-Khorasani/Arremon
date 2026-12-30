#!/usr/bin/env python3
"""Reproducible HTTP benchmark harness: Arremon vs installed comparators.

Measures static keep-alive (1 KiB at c1/c20/c100), connection churn, 64 KiB and
1 MiB files, dynamic gzip, TLS keep-alive and reverse proxy using wrk. Only
servers that are actually present and verified are measured; absent
comparators are recorded as unavailable and never synthesized.

Example:
  python3 scripts/bench_compare.py --arremon ./arremon --nginx "$(command -v nginx)" \
      --rounds 3 --duration 2 --output-dir docs/papers/data
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(port: int, timeout: float = 8.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def run_cmd(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def version_line(cmd: list[str]) -> str:
    try:
        r = run_cmd(cmd, timeout=5)
        out = (r.stdout or r.stderr or "").strip().splitlines()
        return out[0] if out else "unknown"
    except Exception:
        return "unknown"


def make_payloads(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    # Compressible, deterministic ASCII payloads.
    unit = "arremon benchmark static payload line 0123456789 abcdefghijklmnopqrstuvwxyz\n"
    def make(size: int) -> bytes:
        raw = (unit * (size // len(unit) + 1)).encode()
        return raw[:size]
    (root / "small.txt").write_bytes(make(1024))
    (root / "medium.bin").write_bytes(make(64 * 1024))
    (root / "large.bin").write_bytes(make(1024 * 1024))


def make_cert(tmp: Path) -> tuple[Path, Path]:
    cert, key = tmp / "cert.pem", tmp / "key.pem"
    env = dict(os.environ)
    for cand in ("/etc/ssl/openssl.cnf", "/usr/lib/ssl/openssl.cnf"):
        if Path(cand).is_file():
            env["OPENSSL_CONF"] = cand
            break
    r = run_cmd([
        "openssl", "req", "-x509", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", str(key), "-out", str(cert), "-days", "365",
        "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ], env=env)
    if r.returncode != 0:
        raise RuntimeError("openssl cert generation failed: " + (r.stderr or r.stdout))
    return cert, key


def start_backend(port: int, log_path: Path) -> subprocess.Popen:
    script = (
        "const http=require('http');"
        "const s=http.createServer((req,res)=>{"
        "const body='ok';"
        "res.writeHead(200,{'Content-Type':'text/plain','Content-Length':String(body.length)});"
        "res.end(body);});"
        f"s.listen({port},'127.0.0.1');"
    )
    log = open(log_path, "w")
    proc = subprocess.Popen(["node", "-e", script], stdout=log, stderr=subprocess.STDOUT)
    if not wait_port(port):
        proc.terminate()
        raise RuntimeError(f"node backend did not start on {port}")
    return proc


class Server:
    def __init__(self, name: str, binary: str, kind: str):
        self.name = name
        self.binary = binary
        self.kind = kind  # "arremon" or "nginx"
        self.proc: subprocess.Popen | None = None
        self.log = None
        self.http_port = 0
        self.tls_port = 0
        self.tmp: Path | None = None
        self.version = version_line([binary, "--version"] if kind == "nginx" else [binary, "--version"])

    def start(self, root: Path, backend_port: int, keep: Path | None = None) -> None:
        self.http_port = free_port()
        self.tls_port = free_port()
        self.tmp = Path(tempfile.mkdtemp(prefix=f"arremon-bench-{self.name}-"))
        cert, key = make_cert(self.tmp)
        if keep is not None:
            keep.mkdir(parents=True, exist_ok=True)
            # snapshot generated config for reproducibility
        if self.kind == "arremon":
            conf = self.tmp / "arremon.conf"
            conf.write_text(f"""workers 1
max_connections 4096
admin_listen {self.tmp}/admin.sock
log_level silent
server {{
    listen 127.0.0.1:{self.http_port}
    root {root}
    index small.txt
    gzip 1
    gzip_min_size 256
    proxy /proxy 127.0.0.1:{backend_port}
}}
server {{
    tls_listen 127.0.0.1:{self.tls_port}
    server_name localhost
    root {root}
    gzip 1
    gzip_min_size 256
    tls_cert {cert}
    tls_key {key}
    proxy /proxy 127.0.0.1:{backend_port}
}}
""")
            if keep is not None:
                (keep / "arremon.conf.txt").write_text(conf.read_text())
            self.log = open(self.tmp / "server.log", "w")
            self.proc = subprocess.Popen([self.binary, str(conf)], stdout=self.log, stderr=subprocess.STDOUT)
        else:
            for d in ("body", "proxy", "fastcgi", "uwsgi", "scgi"):
                (self.tmp / d).mkdir(exist_ok=True)
            conf = self.tmp / "nginx.conf"
            conf.write_text(f"""worker_processes 1;
pid {self.tmp}/nginx.pid;
error_log {self.tmp}/nginx-error.log crit;
events {{ worker_connections 4096; }}
http {{
    upstream arremon_backend {{
        server 127.0.0.1:{backend_port};
        keepalive 64;
    }}
    access_log off;
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 65;
    gzip on;
    gzip_min_length 256;
    gzip_types text/plain application/octet-stream;
    client_body_temp_path {self.tmp}/body;
    proxy_temp_path {self.tmp}/proxy;
    fastcgi_temp_path {self.tmp}/fastcgi;
    uwsgi_temp_path {self.tmp}/uwsgi;
    scgi_temp_path {self.tmp}/scgi;
    server {{
        listen 127.0.0.1:{self.http_port};
        root {root};
        index small.txt;
        location /proxy {{
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_pass http://arremon_backend;
        }}
    }}
    server {{
        listen 127.0.0.1:{self.tls_port} ssl;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        root {root};
        location /proxy {{
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_pass http://arremon_backend;
        }}
    }}
}}
""")
            if keep is not None:
                (keep / "nginx.conf.txt").write_text(conf.read_text())
            self.log = open(self.tmp / "server.log", "w")
            self.proc = subprocess.Popen([self.binary, "-c", str(conf), "-g", "daemon off;"],
                                         stdout=self.log, stderr=subprocess.STDOUT)
        if not wait_port(self.http_port, 10) or not wait_port(self.tls_port, 10):
            self.stop()
            log_text = ""
            if self.tmp and (self.tmp / "server.log").exists():
                log_text = (self.tmp / "server.log").read_text()[-1200:]
            raise RuntimeError(f"{self.name} failed to start on {self.http_port}/{self.tls_port}: {log_text}")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
        if self.log:
            try:
                self.log.close()
            except Exception:
                pass
        if self.tmp and self.tmp.exists():
            shutil.rmtree(self.tmp, ignore_errors=True)

    def verify(self) -> dict:
        checks = {}
        def curl(args: list[str]) -> tuple[int, str, str]:
            r = run_cmd(["curl", "-sS", "--noproxy", "*", "--max-time", "4"] + args, timeout=8)
            return r.returncode, r.stdout, r.stderr
        code, out, err = curl(["-D", "-", f"http://127.0.0.1:{self.http_port}/small.txt"])
        checks["static_1k_200"] = code == 0 and "200" in out.splitlines()[0] and "arremon benchmark" in out
        code, out, err = curl(["-H", "Accept-Encoding: gzip", "-D", "-", "-o", "/dev/null",
                               f"http://127.0.0.1:{self.http_port}/small.txt"])
        checks["gzip_encoding"] = code == 0 and "content-encoding: gzip" in out.lower()
        code, out, err = curl([f"http://127.0.0.1:{self.http_port}/proxy"])
        checks["proxy_ok"] = code == 0 and out.strip() == "ok"
        code, out, err = curl(["-k", f"https://localhost:{self.tls_port}/small.txt"])
        checks["tls_200"] = code == 0 and "arremon benchmark" in out
        return checks


SCENARIOS = [
    {"id": "static-1k-keepalive", "concurrency": 1, "path": "/small.txt", "title": "Static 1 KiB keep-alive c=1",
     "headers": [], "tls": False},
    {"id": "static-1k-keepalive", "concurrency": 20, "path": "/small.txt", "title": "Static 1 KiB keep-alive c=20",
     "headers": [], "tls": False},
    {"id": "static-1k-keepalive", "concurrency": 100, "path": "/small.txt", "title": "Static 1 KiB keep-alive c=100",
     "headers": [], "tls": False},
    {"id": "connection-churn", "concurrency": 20, "path": "/small.txt", "title": "Connection churn c=20",
     "headers": ["Connection: close"], "tls": False},
    {"id": "static-64k", "concurrency": 20, "path": "/medium.bin", "title": "Static 64 KiB keep-alive c=20",
     "headers": [], "tls": False},
    {"id": "static-1m", "concurrency": 8, "path": "/large.bin", "title": "Static 1 MiB keep-alive c=8",
     "headers": [], "tls": False},
    {"id": "gzip-1k", "concurrency": 20, "path": "/small.txt", "title": "Dynamic gzip 1 KiB c=20",
     "headers": ["Accept-Encoding: gzip"], "tls": False},
    {"id": "tls-keepalive", "concurrency": 20, "path": "/small.txt", "title": "TLS 1.3 keep-alive c=20",
     "headers": [], "tls": True},
    {"id": "reverse-proxy", "concurrency": 20, "path": "/proxy", "title": "Reverse proxy to HTTP backend c=20",
     "headers": [], "tls": False},
]


def wrk_args(server: Server, sc: dict, duration: int, threads: int) -> list[str]:
    port = server.tls_port if sc["tls"] else server.http_port
    scheme = "https" if sc["tls"] else "http"
    host = "localhost" if sc["tls"] else "127.0.0.1"
    url = f"{scheme}://{host}:{port}{sc['path']}"
    t = 1 if sc["concurrency"] == 1 else threads
    args = ["wrk", f"-t{t}", f"-c{sc['concurrency']}", f"-d{duration}s", "--latency"]
    for h in sc["headers"]:
        args += ["-H", h]
    args.append(url)
    return args


def parse_wrk(text: str) -> dict:
    rps = re.search(r"Requests/sec:\s+([\d.,]+)", text)
    transfer = re.search(r"Transfer/sec:\s+([\d.,]+)\s*(\w+)", text)
    p50 = re.search(r"50%\s+([\d.,]+)(us|ms|s)", text)
    p99 = re.search(r"99%\s+([\d.,]+)(us|ms|s)", text)
    errors = 0
    m = re.search(r"Socket errors:\s*(.*)", text)
    if m:
        for n in re.findall(r"(\d+)", m.group(1)):
            errors += int(n)
    m = re.search(r"Non-2xx or 3xx responses:\s*(\d+)", text)
    if m:
        errors += int(m.group(1))

    def to_ms(val: str, unit: str) -> float:
        v = float(val.replace(",", ""))
        if unit == "us":
            return v / 1000.0
        if unit == "s":
            return v * 1000.0
        return v

    def num(s: str | None) -> float:
        return float(s.replace(",", "")) if s else 0.0

    return {
        "requests_per_sec": num(rps.group(1) if rps else None),
        "transfer_per_sec": f"{transfer.group(1)} {transfer.group(2)}" if transfer else "",
        "p50_ms": round(to_ms(p50.group(1), p50.group(2)), 3) if p50 else None,
        "p99_ms": round(to_ms(p99.group(1), p99.group(2)), 3) if p99 else None,
        "errors": errors,
    }


def median(values: list[float]) -> float:
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return 0.0
    n = len(vals)
    return vals[n // 2] if n % 2 else (vals[n // 2 - 1] + vals[n // 2]) / 2.0


def signal_cleanup(procs: list[subprocess.Popen], servers: list[Server]) -> None:
    for s in servers:
        s.stop()
    for p in procs:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--arremon", default=str(ROOT / "arremon"))
    ap.add_argument("--nginx", default="")
    ap.add_argument("--caddy", default="")
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--duration", type=int, default=2, help="seconds per measured wrk round")
    ap.add_argument("--warmup", type=int, default=1, help="seconds warmup per scenario/server")
    ap.add_argument("--threads", type=int, default=4, help="wrk threads for concurrency > 1")
    ap.add_argument("--output-dir", default=str(ROOT / "docs" / "papers" / "data"))
    ap.add_argument("--scenarios", default="", help="comma-separated scenario ids (default: all)")
    ap.add_argument("--skip-warmup", action="store_true")
    args = ap.parse_args()

    wrk = shutil.which("wrk")
    if not wrk:
        print("bench: wrk not found in PATH", file=sys.stderr)
        return 2
    if not shutil.which("node"):
        print("bench: node not found in PATH (needed for reverse-proxy backend)", file=sys.stderr)
        return 2
    if not shutil.which("curl") or not shutil.which("openssl"):
        print("bench: curl and openssl are required", file=sys.stderr)
        return 2
    if not os.access(args.arremon, os.X_OK):
        print(f"bench: arremon binary not executable: {args.arremon}", file=sys.stderr)
        return 2

    comp: list[tuple[str, str, str]] = [("arremon", args.arremon, "arremon")]
    nginx_path = args.nginx or shutil.which("nginx") or ""
    if nginx_path and os.access(nginx_path, os.X_OK):
        comp.append(("nginx", nginx_path, "nginx"))
    caddy_path = args.caddy or shutil.which("caddy") or ""
    if caddy_path and os.access(caddy_path, os.X_OK):
        comp.append(("caddy", caddy_path, "caddy"))

    comparators = {}
    for name, path, _kind in [("arremon", args.arremon, "arremon")] + \
            [("nginx", nginx_path, "nginx"), ("caddy", caddy_path, "caddy")]:
        if path and os.access(path, os.X_OK):
            if name == "nginx":
                ver = version_line([path, "-v"])
            elif name == "caddy":
                ver = version_line([path, "version"])
            else:
                ver = version_line([path, "--version"])
            try:
                disp_path = "./" + str(Path(path).resolve().relative_to(ROOT))
            except ValueError:
                disp_path = path
            comparators[name] = {"available": True, "path": disp_path, "version": ver}
        else:
            comparators[name] = {"available": False, "path": "",
                                 "reason": "not installed / not provided on this host"}

    out_dir = Path(args.output_dir)
    if not out_dir.is_absolute():
        out_dir = ROOT / out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = out_dir / "raw"
    if raw_dir.exists():
        shutil.rmtree(raw_dir)
    raw_dir.mkdir(parents=True)

    selected = set(s.strip() for s in args.scenarios.split(",") if s.strip())
    scenarios = [s for s in SCENARIOS if not selected or s["id"] in selected]
    # Drop duplicate static-1k entries not matching explicit list selection (fine).
    if not scenarios:
        print("bench: no scenarios selected", file=sys.stderr)
        return 2

    cpu = platform.processor() or ""
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except Exception:
        pass
    uname = platform.uname()
    env_info = {
        "hostname": uname.node,
        "kernel": f"{uname.system} {uname.release} {uname.machine}",
        "cpu": cpu,
        "logical_cpus": os.cpu_count(),
        "memory": (run_cmd(["free", "-h"]).stdout.splitlines()[1].strip()
                   if shutil.which("free") else "unknown"),
        "loadavg_at_start": Path("/proc/loadavg").read_text().split()[:3] if Path("/proc/loadavg").exists() else [],
        "wrk": version_line(["wrk", "--version"]),
        "node": version_line(["node", "--version"]),
        "openssl": version_line(["openssl", "version"]),
        "nginx": version_line([nginx_path, "-v"]) if nginx_path else "absent",
        "caddy": version_line([caddy_path, "version"]) if caddy_path else "absent",
        "arremon": version_line([args.arremon, "--version"]),
    }

    tmp_root = Path(tempfile.mkdtemp(prefix="arremon-bench-root-"))
    payload_root = tmp_root / "www"
    make_payloads(payload_root)
    backend_port = free_port()
    backend = start_backend(backend_port, tmp_root / "backend.log")
    servers: list[Server] = []
    results: list[dict] = []
    verification: dict[str, dict] = {}

    try:
        for name, path, kind in comp:
            srv = Server(name, path, kind)
            srv.start(payload_root, backend_port, keep=out_dir / "config")
            servers.append(srv)
            verification[name] = srv.verify()
            failed = [k for k, v in verification[name].items() if not v]
            if failed:
                raise RuntimeError(f"{name} verification failed: {', '.join(failed)}")

        for sc in scenarios:
            label = f"{sc['id']}-c{sc['concurrency']}" if sc["id"] == "static-1k-keepalive" else sc["id"]
            for srv in servers:
                if sc["id"] == "static-1k-keepalive":
                    label = f"{sc['id']}-c{sc['concurrency']}"
                else:
                    label = sc["id"]
                if not args.skip_warmup and args.warmup > 0:
                    wargs = wrk_args(srv, sc, args.warmup, args.threads)
                    run_cmd([wrk] + wargs[1:], timeout=args.warmup + 30)
                rounds = []
                for r in range(1, args.rounds + 1):
                    wargs = wrk_args(srv, sc, args.duration, args.threads)
                    r_proc = run_cmd([wrk] + wargs[1:], timeout=args.duration + 30)
                    raw_text = (r_proc.stdout or "") + (r_proc.stderr or "")
                    raw_file = raw_dir / f"{srv.name}-{label}-r{r}.txt"
                    raw_file.write_text(raw_text)
                    parsed = parse_wrk(raw_text)
                    parsed["round"] = r
                    parsed["raw_file"] = raw_file.relative_to(out_dir).as_posix()
                    cmdline = " ".join([os.path.basename(wrk)] + wargs[1:])
                    parsed["command"] = cmdline
                    rounds.append(parsed)
                    print(f"{srv.name:8s} {label:28s} round {r}/{args.rounds}: "
                          f"{parsed['requests_per_sec']:,.1f} req/s p50={parsed['p50_ms']}ms "
                          f"p99={parsed['p99_ms']}ms errors={parsed['errors']}", flush=True)
                rps = median([x["requests_per_sec"] for x in rounds])
                results.append({
                    "server": srv.name,
                    "scenario": sc["id"],
                    "title": sc["title"],
                    "concurrency": sc["concurrency"],
                    "requests_per_sec": round(rps, 1),
                    "rps": round(rps, 1),
                    "latency_ms": {
                        "p50": median([x["p50_ms"] for x in rounds if x["p50_ms"] is not None]),
                        "p99": median([x["p99_ms"] for x in rounds if x["p99_ms"] is not None]),
                    },
                    "p50_ms": median([x["p50_ms"] for x in rounds if x["p50_ms"] is not None]),
                    "p99_ms": median([x["p99_ms"] for x in rounds if x["p99_ms"] is not None]),
                    "errors": max(x["errors"] for x in rounds),
                    "rounds": rounds,
                })
    finally:
        signal_cleanup([backend], servers)
        shutil.rmtree(tmp_root, ignore_errors=True)

    doc = {
        "schema": 1,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": env_info["cpu"],
        "environment": env_info,
        "tool": {"script": "scripts/bench_compare.py", "load_generator": "wrk",
                 "note": "Closed-loop load; loopback measurements; medians across rounds."},
        "config": {"rounds": args.rounds, "duration_s": args.duration,
                   "warmup_s": 0 if args.skip_warmup else args.warmup,
                   "wrk_threads": args.threads, "server_workers": 1,
                   "access_logging": "disabled (log_level silent / access_log off)"},
        "comparators": comparators,
        "absent_comparators": [n for n, v in comparators.items() if not v.get("available")],
        "scenarios": [dict(s) for s in scenarios],
        "verification": verification,
        "results": results,
    }
    (out_dir / "bench.json").write_text(json.dumps(doc, indent=2) + "\n")

    with open(out_dir / "bench.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["server", "scenario", "concurrency", "requests_per_sec", "p50_ms", "p99_ms",
                    "errors", "rounds", "duration_s"])
        for r in results:
            w.writerow([r["server"], r["scenario"], r["concurrency"], r["requests_per_sec"],
                        r["latency_ms"]["p50"], r["latency_ms"]["p99"], r["errors"],
                        args.rounds, args.duration])

    # Markdown summary
    md = [f"# Arremon benchmark comparison — {doc['generated_at']}", ""]
    md.append(f"Environment: {env_info['cpu']} ({env_info['logical_cpus']} logical CPUs), "
              f"{env_info['kernel']}, {env_info['wrk']}; rounds={args.rounds}, duration={args.duration}s, "
              f"warmup={0 if args.skip_warmup else args.warmup}s, workers=1, loopback, logging disabled.")
    md.append("")
    md.append("Servers:")
    for n, v in comparators.items():
        md.append(f"- **{n}**: " + (f"`{v['path']}` — {v['version']}" if v.get("available") else f"unavailable ({v['reason']})"))
    md.append("")
    md.append("| Scenario | Conc. | Server | Requests/sec (median) | p50 ms | p99 ms | Errors |")
    md.append("|---|---:|---|---:|---:|---:|---:|")
    for r in results:
        md.append(f"| {r['title']} | {r['concurrency']} | {r['server']} | {r['requests_per_sec']:,.1f} | "
                  f"{r['latency_ms']['p50']:.2f} | {r['latency_ms']['p99']:.2f} | {r['errors']} |")
    md.append("")
    md.append("Raw wrk outputs are in `raw/`; machine-readable results are in `bench.json` and `bench.csv`.")
    (out_dir / "bench.md").write_text("\n".join(md) + "\n")
    print(f"BENCH-PASS: wrote {out_dir}/bench.json, bench.csv, bench.md, raw/ ({len(results)} result rows)")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
