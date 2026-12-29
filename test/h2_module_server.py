import hashlib, socket, ssl, struct, sys, threading, time
import h2.config, h2.connection, h2.events, h2.exceptions, h2.settings

BIG = bytes(((i * 31 + 7) & 0xff) for i in range(524288 + 123))
STREAM_CHUNKS = [b'stream-part-one;', b'stream-part-two;', b'stream-part-three']

class Server:
    def __init__(self, port=0, tls=False, cert=None, key=None, ready=None):
        self.lock = threading.Lock()
        self.conns = 0
        self.requests = []
        self.resets = 0
        self.tls = tls
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', port))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self.ctx = None
        if tls:
            self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ctx.load_cert_chain(cert, key)
            self.ctx.set_alpn_protocols(['h2'])
        self.stop_ev = threading.Event()
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def close(self):
        self.stop_ev.set()
        try: self.sock.close()
        except OSError: pass

    def _accept_loop(self):
        while not self.stop_ev.is_set():
            try:
                c, _ = self.sock.accept()
            except OSError:
                break
            with self.lock:
                self.conns += 1
                cid = self.conns
            threading.Thread(target=self._serve, args=(c, cid), daemon=True).start()

    def _serve(self, raw, cid):
        c = raw
        try:
            if self.tls:
                raw.settimeout(5)
                c = self.ctx.wrap_socket(raw, server_side=True)
                if c.selected_alpn_protocol() != 'h2':
                    c.close(); return
            c.settimeout(None)
            conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False, header_encoding='utf-8'))
            conn.initiate_connection()
            c.sendall(conn.data_to_send())
            streams = {}
            pending = {}
            def send_data(sid, data, end=False):
                conn.send_data(sid, data, end_stream=end)
            def pump_big(sid, st):
                win = conn.local_flow_control_window(sid)
                while st['off'] < len(st['data']) and win > 0:
                    n = min(win, len(st['data']) - st['off'], 16384)
                    conn.send_data(sid, st['data'][st['off']:st['off']+n], end_stream=False)
                    st['off'] += n
                    win -= n
                if st['off'] >= len(st['data']) and not st.get('ended'):
                    conn.send_data(sid, b'', end_stream=True)
                    st['ended'] = True
                    streams.pop(sid, None)
            def finish_simple(sid, status, hdrs, body, trailers=None, split=1):
                conn.send_headers(sid, [(':status', str(status))] + list(hdrs), end_stream=False)
                if body:
                    if split > 1 and len(body) > 1:
                        step = max(1, len(body)//split)
                        for off in range(0, len(body), step):
                            part = body[off:off+step]
                            last = off + len(part) >= len(body)
                            conn.send_data(sid, part, end_stream=(last and not trailers))
                    else:
                        conn.send_data(sid, body, end_stream=not trailers)
                elif not trailers:
                    conn.send_data(sid, b'', end_stream=True)
                if trailers:
                    conn.send_headers(sid, list(trailers), end_stream=True)
                c.sendall(conn.data_to_send())
            def handle_request(sid, req):
                hdrs = dict((k.lower(), v) for k, v in req['headers'])
                path = req['path'].split('?', 1)[0]
                with self.lock:
                    self.requests.append({'conn': cid, 'sid': sid, 'method': req['method'],
                                          'path': req['path'], 'headers': hdrs,
                                          'body_len': len(req['body'])})
                if path == '/echo':
                    body = ('method=%s path=%s body=%s hdr=%s conn=%d sid=%d' % (
                        req['method'], req['path'], req['body'].decode('utf-8', 'replace'),
                        hdrs.get('x-test-header', '-'), cid, sid)).encode()
                    finish_simple(sid, 200, [('content-type', 'text/plain'),
                                             ('x-h2-server', 'yes'),
                                             ('x-conn-id', str(cid)),
                                             ('x-stream-id', str(sid))],
                                  body, trailers=[('x-h2-trailer', 'done')], split=2)
                elif path == '/upload':
                    body = ('len=%d sha=%s hdr=%s' % (
                        len(req['body']), hashlib.sha256(req['body']).hexdigest(),
                        hdrs.get('x-test-header', '-'))).encode()
                    finish_simple(sid, 200, [('content-type', 'text/plain'),
                                             ('x-h2-server', 'yes')], body)
                elif path == '/big':
                    conn.send_headers(sid, [(':status', '200'),
                                            ('content-type', 'application/octet-stream'),
                                            ('x-h2-server', 'yes')], end_stream=False)
                    streams[sid] = {'data': BIG, 'off': 0, 'ended': False, 'kind': 'big'}
                    pump_big(sid, streams[sid])
                    c.sendall(conn.data_to_send())
                elif path == '/stream':
                    conn.send_headers(sid, [(':status', '200'),
                                            ('content-type', 'text/plain'),
                                            ('x-h2-server', 'yes')], end_stream=False)
                    c.sendall(conn.data_to_send())
                    for i, part in enumerate(STREAM_CHUNKS):
                        time.sleep(0.05)
                        conn.send_data(sid, part, end_stream=False)
                        c.sendall(conn.data_to_send())
                    conn.send_headers(sid, [('x-h2-trailer', 'stream-done')], end_stream=True)
                    c.sendall(conn.data_to_send())
                elif path == '/close':
                    body = ('close-response sid=%d' % sid).encode()
                    finish_simple(sid, 200, [('content-type', 'text/plain'),
                                             ('x-h2-server', 'yes')], body)
                    time.sleep(0.05)
                    try: c.shutdown(socket.SHUT_RDWR)
                    except OSError: pass
                    try: c.close()
                    except OSError: pass
                    return
                elif path in ('/shrink', '/grow'):
                    body = ('table-change %s sid=%d' % (path, sid)).encode()
                    conn.send_headers(sid, [(':status', '200'),
                                            ('content-type', 'text/plain'),
                                            ('x-h2-server', 'yes')], end_stream=False)
                    conn.send_data(sid, body, end_stream=True)
                    conn.update_settings({h2.settings.SettingCodes.HEADER_TABLE_SIZE:
                                          0 if path == '/shrink' else 4096})
                    c.sendall(conn.data_to_send())
                elif path == '/goaway':
                    body = ('goaway-response sid=%d' % sid).encode()
                    finish_simple(sid, 200, [('content-type', 'text/plain'),
                                             ('x-h2-server', 'yes')], body)
                    conn.close_connection(error_code=0, last_stream_id=sid)
                    c.sendall(conn.data_to_send())
                    try: c.shutdown(socket.SHUT_WR)
                    except OSError: pass
                elif path == '/hang':
                    conn.send_headers(sid, [(':status', '200'),
                                            ('content-type', 'text/plain'),
                                            ('x-h2-server', 'yes')], end_stream=False)
                    c.sendall(conn.data_to_send())
                    # keep stream open until client cancels
                elif path == '/reset':
                    conn.reset_stream(sid, error_code=8)
                    c.sendall(conn.data_to_send())
                else:
                    finish_simple(sid, 404, [('content-type', 'text/plain')], b'not found')
            while True:
                data = c.recv(65536)
                if not data:
                    break
                try:
                    events = conn.receive_data(data)
                except Exception:
                    break
                out_needed = False
                for ev in events:
                    if isinstance(ev, h2.events.RequestReceived):
                        pending[ev.stream_id] = {'headers': list(ev.headers), 'body': b'', 'method': 'GET', 'path': '/'}
                        hmap = {k.lower(): v for k, v in ev.headers}
                        pending[ev.stream_id]['method'] = hmap.get(':method', 'GET')
                        pending[ev.stream_id]['path'] = hmap.get(':path', '/')
                    elif isinstance(ev, h2.events.DataReceived):
                        st = pending.get(ev.stream_id)
                        if st is not None:
                            st['body'] += ev.data
                        try:
                            conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                            out_needed = True
                        except Exception:
                            pass
                    elif isinstance(ev, h2.events.StreamEnded):
                        st = pending.pop(ev.stream_id, None)
                        if st is not None:
                            try:
                                handle_request(ev.stream_id, st)
                            except Exception:
                                pass
                            out_needed = False  # handler sent already
                    elif isinstance(ev, h2.events.WindowUpdated):
                        if ev.stream_id == 0:
                            for sid2, st in list(streams.items()):
                                if st.get('kind') == 'big':
                                    try:
                                        pump_big(sid2, st)
                                        out_needed = True
                                    except Exception:
                                        pass
                        else:
                            st = streams.get(ev.stream_id)
                            if st is not None and st.get('kind') == 'big':
                                try:
                                    pump_big(ev.stream_id, st)
                                    out_needed = True
                                except Exception:
                                    pass
                    elif isinstance(ev, h2.events.StreamReset):
                        with self.lock: self.resets += 1
                    elif isinstance(ev, h2.events.ConnectionTerminated):
                        try: c.close()
                        except OSError: pass
                        return
                out = conn.data_to_send()
                if out:
                    c.sendall(out)
        except Exception:
            pass
        finally:
            try: c.close()
            except OSError: pass

if __name__ == '__main__':
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    s = Server(port=port)
    print('PORT', s.port, flush=True)
    while True:
        time.sleep(1)
