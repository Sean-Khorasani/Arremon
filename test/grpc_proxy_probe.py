#!/usr/bin/env python3
"""HTTP/2 upstream (h2c) streaming probe for Arremon.

Starts an instrumented HTTP/2 upstream (gRPC-style responses with trailers)
behind `proxy /grpc h2c://...` and verifies:
  * incremental server-streaming responses (first DATA arrives before the
    final chunk/trailers) with HTTP/2 trailers propagated to an HTTP/2 client
  * bidirectional streaming: incremental request DATA upload through Arremon
    with flow control for >64 KiB payloads, request trailers forwarded
    upstream, echoed response streamed back with trailers
  * buffered non-streaming h2c responses keep working
  * HTTP/1.1 clients receive the streamed response close-delimited

Usage: python3 test/grpc_proxy_probe.py <arremon_binary>
"""
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

WS = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else './arremon')
PASS = 0
FAIL = 0
PROCS = []


def ok(name):
    global PASS
    PASS += 1
    print('GRPC-PASS ' + name, flush=True)


def bad(name, detail=''):
    global FAIL
    FAIL += 1
    print('GRPC-FAIL ' + name + ((' (' + detail + ')') if detail else ''),
          flush=True)


def check(name, cond, detail=''):
    if cond:
        ok(name)
    else:
        bad(name, detail)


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


def start(conf_text, name='inst'):
    path = os.path.join(TMPDIR, name + '.conf')
    with open(path, 'w') as f:
        f.write(conf_text)
    if os.environ.get('GRPC_PROBE_DEBUG'):
        p = subprocess.Popen([WS, path])
    else:
        p = subprocess.Popen([WS, path], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT)
    PROCS.append(p)
    return p


def stop(proc, grace=6.0):
    if proc.poll() is not None:
        return proc.returncode
    proc.terminate()
    end = time.time() + grace
    while time.time() < end and proc.poll() is None:
        time.sleep(0.05)
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    if os.environ.get('GRPC_PROBE_DEBUG') and proc.stdout is not None:
        try:
            print(proc.stdout.read().decode('utf-8', 'replace'))
        except Exception:
            pass
    return proc.returncode


class UpstreamState:
    def __init__(self):
        self.lock = threading.Lock()
        self.requests = []
        self.stream_delay = 0.55

    def record(self, entry):
        with self.lock:
            self.requests.append(entry)

    def last(self):
        with self.lock:
            return self.requests[-1] if self.requests else None


def start_h2_upstream(state, tls_ctx=None):
    import h2.connection
    import h2.config
    import h2.events

    def handle(s):
        rec = {'headers': {}, 'data': bytearray(), 'data_times': [],
               'trailers': {}, 'started': time.monotonic()}
        try:
            c = h2.connection.H2Connection(
                config=h2.config.H2Configuration(
                    client_side=False, header_encoding='utf-8'))
            c.initiate_connection()
            s.sendall(c.data_to_send())
            responded = False
            echo_mode = False
            trailers_sent = False
            echo_pending = bytearray()
            echo_request_done = False

            def flush_echo():
                nonlocal trailers_sent
                while echo_pending:
                    window = c.local_flow_control_window(1)
                    if window <= 0:
                        break
                    n = min(len(echo_pending), window,
                            c.max_outbound_frame_size)
                    chunk = bytes(echo_pending[:n])
                    del echo_pending[:n]
                    c.send_data(1, chunk)
                if (echo_request_done and not echo_pending and not
                        trailers_sent and echo_mode):
                    c.send_headers(1, [
                        ('grpc-status', '0'),
                        ('x-trailer', 'echo'),
                    ], end_stream=True)
                    trailers_sent = True

            while True:
                if hasattr(s, 'pending') and s.pending():
                    readable = [s]
                else:
                    readable, _, _ = select.select([s], [], [], 0.05)
                if not readable:
                    if c.data_to_send():
                        s.sendall(c.data_to_send())
                    continue
                data = s.recv(65536)
                if not data:
                    break
                events = c.receive_data(data)
                for ev in events:
                    if isinstance(ev, h2.events.RequestReceived):
                        rec['headers'] = {k: v for k, v in ev.headers}
                        rec['started'] = time.monotonic()
                        path = rec['headers'].get(':path', '')
                        if path.startswith('/grpc/echo'):
                            echo_mode = True
                            c.send_headers(ev.stream_id, [
                                (':status', '200'),
                                ('content-type', 'application/grpc'),
                                ('x-upstream', 'h2c'),
                            ])
                            responded = True
                        elif path.startswith('/grpc/stream'):
                            # Headers + first chunk now, rest after a delay.
                            c.send_headers(ev.stream_id, [
                                (':status', '200'),
                                ('content-type', 'application/grpc'),
                                ('x-upstream', 'h2c'),
                            ])
                            c.send_data(ev.stream_id, b'first-')
                            responded = True
                            state.record(rec)
                            s.sendall(c.data_to_send())
                            time.sleep(state.stream_delay)
                            c.send_data(ev.stream_id, b'second')
                            c.send_headers(ev.stream_id, [
                                ('grpc-status', '0'),
                                ('grpc-message', 'ok'),
                                ('x-trailer', 'yes'),
                            ], end_stream=True)
                            trailers_sent = True
                            state.record(rec)
                        elif path.startswith('/grpc/plain'):
                            pass
                    elif isinstance(ev, h2.events.DataReceived):
                        rec['data'] += ev.data
                        rec['data_times'].append((time.monotonic(), len(ev.data)))
                        c.acknowledge_received_data(ev.flow_controlled_length,
                                                    ev.stream_id)
                        if echo_mode:
                            echo_pending.extend(ev.data)
                    elif isinstance(ev, h2.events.TrailersReceived):
                        rec['trailers'] = {k: v for k, v in ev.headers}
                        rec['end_time'] = time.monotonic()
                        if echo_mode:
                            echo_request_done = True
                    elif isinstance(ev, h2.events.StreamEnded):
                        rec['end_time'] = time.monotonic()
                        path = rec['headers'].get(':path', '')
                        if path.startswith('/grpc/echo'):
                            echo_request_done = True
                        elif path.startswith('/grpc/plain'):
                            body = b'hello-h2c'
                            c.send_headers(ev.stream_id, [
                                (':status', '200'),
                                ('content-type', 'text/plain'),
                                ('content-length', str(len(body))),
                            ])
                            c.send_data(ev.stream_id, body, end_stream=True)
                        elif path.startswith('/grpc/stream'):
                            # StreamEnded arrives before our delayed response
                            # finishes in theory; nothing to do.
                            pass
                        if path.startswith('/grpc/plain') and not responded:
                            responded = True
                        state.record(rec)
                if echo_mode:
                    flush_echo()
                out = c.data_to_send()
                if out:
                    s.sendall(out)
        except Exception as exc:
            if os.environ.get('GRPC_PROBE_DEBUG'):
                print('h2 backend error: %r' % (exc,), flush=True)
        finally:
            state.record(rec)
            try:
                s.close()
            except OSError:
                pass

    lst = socket.socket()
    lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lst.bind(('127.0.0.1', 0))
    lst.listen(16)
    bport = lst.getsockname()[1]

    def serve():
        while True:
            try:
                s, _ = lst.accept()
            except OSError:
                return
            if tls_ctx is not None:
                try:
                    s = tls_ctx.wrap_socket(s, server_side=True)
                except Exception as exc:
                    if os.environ.get('GRPC_PROBE_DEBUG'):
                        print('tls accept error: %r' % (exc,), flush=True)
                    try:
                        s.close()
                    except OSError:
                        pass
                    continue
            threading.Thread(target=handle, args=(s,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return lst, bport


def h2_request(port, headers, body_pieces=None, trailers=None,
               timeout=10.0):
    import h2.connection
    import h2.config
    import h2.events

    body_pieces = body_pieces or []
    s = socket.create_connection(('127.0.0.1', port), timeout)
    s.settimeout(0.02)
    c = h2.connection.H2Connection(
        config=h2.config.H2Configuration(
            client_side=True, header_encoding='utf-8'))
    c.initiate_connection()
    sid = 1
    has_body = bool(body_pieces) and any(len(b) for _, b in body_pieces)
    end_after_headers = not has_body and trailers is None
    c.send_headers(sid, headers, end_stream=end_after_headers)
    out = c.data_to_send()
    if out:
        s.sendall(out)

    start = time.monotonic()
    pieces = [[start + delay, bytes(data)] for delay, data in body_pieces]
    idx = 0
    need_trailers = trailers is not None
    trailers_sent = not need_trailers
    result = {
        'status': 0, 'headers': {}, 'body': bytearray(), 'chunks': [],
        'chunk_times': [], 'trailers': {}, 'ended_at': None,
    }
    ended = False
    stream_error = None
    while not ended:
        now = time.monotonic()
        sent_something = False
        while idx < len(pieces) and pieces[idx][0] <= now:
            data = pieces[idx][1]
            window = c.local_flow_control_window(sid)
            limit = min(window, c.max_outbound_frame_size)
            if limit <= 0:
                break
            take = data[:limit]
            rest = data[limit:]
            if rest:
                pieces[idx][1] = rest
            else:
                idx += 1
            is_last = (idx >= len(pieces)) and not need_trailers
            c.send_data(sid, take, end_stream=is_last)
            sent_something = True
        if idx >= len(pieces) and not trailers_sent:
            c.send_headers(sid, trailers, end_stream=True)
            trailers_sent = True
            sent_something = True
        if sent_something:
            out = c.data_to_send()
            if out:
                s.sendall(out)
        if time.monotonic() - start > timeout:
            raise TimeoutError(
                'h2 request timed out after %.1fs: status=%r headers=%r '
                'body=%d chunks=%d trailers=%r stream_error=%r pending=%d '
                'idx=%d/%d trailers_sent=%r' % (
                    time.monotonic() - start, result['status'],
                    result['headers'], len(result['body']),
                    len(result['chunks']), result['trailers'], stream_error,
                    len(c.data_to_send()) if hasattr(c, 'data_to_send') else -1,
                    idx, len(pieces), trailers_sent))
        try:
            data = s.recv(65536)
        except socket.timeout:
            continue
        if data == b'':
            break
        for ev in c.receive_data(data):
            if isinstance(ev, h2.events.ResponseReceived):
                result['headers'] = {k: v for k, v in ev.headers}
                result['status'] = int(result['headers'].get(':status', '0'))
            elif isinstance(ev, h2.events.DataReceived):
                result['body'] += ev.data
                result['chunks'].append(ev.data)
                result['chunk_times'].append(time.monotonic())
                c.acknowledge_received_data(ev.flow_controlled_length,
                                            ev.stream_id)
            elif isinstance(ev, h2.events.TrailersReceived):
                result['trailers'] = {k: v for k, v in ev.headers}
            elif isinstance(ev, h2.events.StreamEnded):
                result['ended_at'] = time.monotonic()
                ended = True
            elif isinstance(ev, h2.events.StreamReset):
                stream_error = ev.error_code
        out = c.data_to_send()
        if out:
            s.sendall(out)
        if ended:
            # Drain any trailing bytes (window updates) without blocking.
            try:
                s.settimeout(0.05)
                more = s.recv(65536)
                if more:
                    c.receive_data(more)
            except OSError:
                pass
            break
    try:
        s.close()
    except OSError:
        pass
    result['stream_error'] = stream_error
    return result


def h1_streaming_get(port, path):
    """Raw HTTP/1.1 request; returns (head, body, chunk_times)."""
    s = socket.create_connection(('127.0.0.1', port), 5)
    s.sendall(('GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'
               % path).encode())
    buf = b''
    times = []
    while True:
        data = s.recv(65536)
        if not data:
            break
        buf += data
        times.append((time.monotonic(), len(data)))
    s.close()
    head, _, body = buf.partition(b'\r\n\r\n')
    return head.decode('latin1'), body, times


def test_h2s_mtls():
    """h2s:// upstream: TLS with ALPN h2 + mTLS client certificate."""
    import ssl
    openssl = '/usr/bin/openssl' if os.path.exists('/usr/bin/openssl') else shutil.which('openssl')
    if not openssl:
        print('grpc probe: openssl CLI unavailable; skipping h2s/mTLS checks')
        return

    def mkcert(name, cn, san=None):
        cert = os.path.join(TMPDIR, name + '.crt')
        key = os.path.join(TMPDIR, name + '.key')
        cmd = [openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
               '-keyout', key, '-out', cert, '-days', '1',
               '-subj', '/CN=' + cn]
        if san:
            cmd += ['-addext', 'subjectAltName=' + san]
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        return (cert, key) if r.returncode == 0 else (None, None)

    server_cert, server_key = mkcert('tls-server', 'localhost',
                                     'DNS:localhost')
    client_cert, client_key = mkcert('tls-client', 'janus-agent')
    if not server_cert or not client_cert:
        bad('h2s/mTLS: could not generate test certificates')
        return

    state = UpstreamState()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(server_cert, server_key)
    ctx.load_verify_locations(client_cert)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.set_alpn_protocols(['h2'])
    lst, bport = start_h2_upstream(state, tls_ctx=ctx)
    globals_ok = ('proxy_tls_ca %s\nproxy_tls_client_cert %s\n'
                  'proxy_tls_client_key %s\n' % (server_cert, client_cert,
                                                 client_key))
    port = free_port()
    conf = '''workers 1
admin_listen none
%s
server {
    listen 127.0.0.1:%d
    http2 1
    http2_prior_knowledge 1
    root %s
    proxy /grpc h2s://localhost:%d
}
''' % (globals_ok, port, TMPDIR, bport)
    proc = start(conf, name='grpc-h2s')
    try:
        if not wait_port(port):
            bad('h2s/mTLS: server did not start')
        else:
            r = h2_request(
                port,
                [(':method', 'POST'), (':scheme', 'http'),
                 (':authority', 'localhost'), (':path', '/grpc/echo'),
                 ('content-type', 'application/grpc'), ('te', 'trailers')],
                body_pieces=[(0.0, b'mtls-echo-body')],
                trailers=[('x-client-trailer', 'yes')])
            check('h2s/mTLS: streaming gRPC works through TLS+mTLS upstream',
                  r['status'] == 200 and bytes(r['body']) == b'mtls-echo-body'
                  and r['trailers'].get('grpc-status') == '0',
                  'status=%s body=%r trailers=%r err=%r' % (
                      r['status'], bytes(r['body']), r['trailers'],
                      r['stream_error']))
            # Dump-config round-trip keeps the h2s:// scheme and mTLS material.
            dump_path = os.path.join(TMPDIR, 'h2s-dump.conf')
            with open(dump_path, 'w') as f:
                rc = subprocess.run([WS, '-T', os.path.join(TMPDIR,
                                                            'grpc-h2s.conf')],
                                    stdout=f,
                                    stderr=subprocess.DEVNULL).returncode
            with open(dump_path) as f:
                dumped = f.read()
            vrc = subprocess.run([WS, '-t', dump_path],
                                 stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL).returncode
            check('h2s/mTLS: dump-config round-trips h2s:// and client cert',
                  rc == 0 and vrc == 0 and 'h2s://localhost:%d' % bport in dumped
                  and 'proxy_tls_client_cert' in dumped
                  and 'proxy_tls_client_key' in dumped,
                  'rc=%d vrc=%d' % (rc, vrc))
    finally:
        stop(proc)
    # Negative: upstream requires a client cert; Arremon without one fails.
    port2 = free_port()
    conf_no_client = '''workers 1
admin_listen none
proxy_tls_ca %s
server {
    listen 127.0.0.1:%d
    http2 1
    http2_prior_knowledge 1
    root %s
    proxy /grpc h2s://localhost:%d
}
''' % (server_cert, port2, TMPDIR, bport)
    proc = start(conf_no_client, name='grpc-h2s-noclient')
    try:
        if wait_port(port2):
            r = h2_request(port2, [
                (':method', 'POST'), (':scheme', 'http'),
                (':authority', 'localhost'), (':path', '/grpc/plain'),
                ('content-type', 'application/grpc'),
            ])
            check('h2s/mTLS: upstream requiring a client cert rejects missing cert',
                  r['status'] >= 500 or r['stream_error'] is not None,
                  'status=%s err=%r' % (r['status'], r['stream_error']))
    finally:
        stop(proc)
        try:
            lst.close()
        except OSError:
            pass


def main():
    global TMPDIR
    TMPDIR = tempfile.mkdtemp(prefix='arremon-grpc-')
    try:
        import h2  # noqa: F401
    except Exception:
        print('grpc probe: python h2 module unavailable; skipping')
        return 0
    state = UpstreamState()
    lst, bport = start_h2_upstream(state)
    port = free_port()
    conf = '''workers 1
admin_listen none
server {
    listen 127.0.0.1:%d
    http2 1
    http2_prior_knowledge 1
    root %s
    proxy /grpc h2c://127.0.0.1:%d
}
''' % (port, TMPDIR, bport)
    proc = start(conf, name='grpc')
    try:
        if not wait_port(port):
            bad('grpc proxy: server did not start')
            return 1

        # 1. Incremental server-streaming response + trailers.
        r = h2_request(port, [
            (':method', 'POST'), (':scheme', 'http'),
            (':authority', 'localhost'), (':path', '/grpc/stream'),
            ('content-type', 'application/grpc'), ('te', 'trailers'),
        ])
        check('streaming: status 200 and grpc content-type',
              r['status'] == 200 and
              r['headers'].get('content-type', '').startswith(
                  'application/grpc'),
              'status=%s headers=%r' % (r['status'], r['headers']))
        check('streaming: both DATA chunks delivered',
              bytes(r['body']) == b'first-second' and len(r['chunks']) >= 2,
              'body=%r chunks=%r' % (bytes(r['body']),
                                     [len(c) for c in r['chunks']]))
        gap = 0
        if r['chunk_times'] and r['ended_at'] is not None:
            gap = r['ended_at'] - r['chunk_times'][0]
        check('streaming: first chunk arrives before final chunk (incremental)',
              gap >= 0.30, 'gap=%.3f ended=%r' % (gap, r['ended_at']))
        check('streaming: HTTP/2 trailers forwarded',
              r['trailers'].get('grpc-status') == '0' and
              r['trailers'].get('x-trailer') == 'yes',
              'trailers=%r' % (r['trailers'],))
        reqs = [x for x in state.requests
                if x['headers'].get(':path', '').startswith('/grpc/stream')]
        check('streaming: upstream received te: trailers header',
              bool(reqs) and reqs[0]['headers'].get('te') == 'trailers',
              repr(reqs[0]['headers'] if reqs else None))

        # 2. Bidirectional echo with large streamed upload + request trailers.
        piece1 = b'A' * 16384
        piece2 = b'B' * 200000
        r = h2_request(
            port,
            [(':method', 'POST'), (':scheme', 'http'),
             (':authority', 'localhost'), (':path', '/grpc/echo'),
             ('content-type', 'application/grpc'), ('te', 'trailers'),
             ('x-client', 'bidi')],
            body_pieces=[(0.0, piece1), (0.5, piece2)],
            trailers=[('x-client-trailer', 'yes')])
        check('bidi: status 200 and echo content-type',
              r['status'] == 200 and
              r['headers'].get('content-type', '').startswith(
                  'application/grpc'),
              'status=%s headers=%r' % (r['status'], r['headers']))
        check('bidi: full 216384-byte echo matches upload',
              bytes(r['body']) == piece1 + piece2,
              'len=%d stream_error=%r' % (len(r['body']),
                                          r['stream_error']))
        check('bidi: response trailers delivered',
              r['trailers'].get('grpc-status') == '0' and
              r['trailers'].get('x-trailer') == 'echo',
              'trailers=%r' % (r['trailers'],))
        reqs = [x for x in state.requests
                if x['headers'].get(':path', '').startswith('/grpc/echo')]
        echo_req = reqs[0] if reqs else None
        check('bidi: upstream received streamed body and trailers',
              echo_req is not None and
              bytes(echo_req['data']) == piece1 + piece2 and
              echo_req['trailers'].get('x-client-trailer') == 'yes' and
              echo_req['headers'].get('te') == 'trailers',
              'len=%d trailer=%r' % (
                  len(echo_req['data']) if echo_req else -1,
                  echo_req['trailers'] if echo_req else None))
        upload_gap = 0.0
        if echo_req and len(echo_req['data_times']) >= 2:
            upload_gap = (echo_req['data_times'][-1][0] -
                          echo_req['data_times'][0][0])
        check('bidi: request body streamed before END_STREAM (not buffered)',
              echo_req is not None and
              len(echo_req['data_times']) >= 2 and upload_gap >= 0.30,
              'data_events=%d gap=%.3f' % (
                  len(echo_req['data_times']) if echo_req else 0, upload_gap))

        # 3. Non-streaming h2c responses still work (over HTTP/2 and HTTP/1).
        r = h2_request(port, [
            (':method', 'GET'), (':scheme', 'http'),
            (':authority', 'localhost'), (':path', '/grpc/plain'),
        ])
        check('plain: buffered h2c response over HTTP/2',
              r['status'] == 200 and bytes(r['body']) == b'hello-h2c',
              'status=%s body=%r headers=%r' % (
                  r['status'], bytes(r['body']), r['headers']))
        head, body, _ = h1_streaming_get(port, '/grpc/plain')
        check('plain: buffered h2c response over HTTP/1.1 keeps framing',
              ' 200 ' in head and 'content-length: 9' in head.lower() and
              body == b'hello-h2c',
              'head=%r body=%r' % (head[:120], body[:60]))

        head, body, _ = h1_streaming_get(port, '/grpc/stream')
        check('http1: streamed h2c response reaches HTTP/1.1 client',
              ' 200 ' in head and body == b'first-second',
              'head=%r body=%r' % (head[:80], body[:60]))
    finally:
        stop(proc)
        try:
            lst.close()
        except OSError:
            pass
    test_h2s_mtls()
    shutil.rmtree(TMPDIR, ignore_errors=True)
    print('grpc proxy probe: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
