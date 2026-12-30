"""Tiny WebAssembly binary encoder and fixtures for the optional wasm module.

This file intentionally depends only on the Python standard library: the
module tests assemble small WebAssembly MVP-subset filters in-process so no
wast2wasm/Rust toolchain is required.
"""

I32 = 0x7f
I64 = 0x7e


def uleb(n):
    out = bytearray()
    while True:
        b = n & 0x7f
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def sleb(n):
    out = bytearray()
    while True:
        b = n & 0x7f
        n >>= 7
        if (n == 0 and not (b & 0x40)) or (n == -1 and (b & 0x40)):
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def vec(items):
    return uleb(len(items)) + b''.join(items)


def name(s):
    b = s.encode() if isinstance(s, str) else s
    return uleb(len(b)) + b


def section(sid, payload):
    return bytes([sid]) + uleb(len(payload)) + payload


def functype(params, results):
    return b'\x60' + vec([bytes([p]) for p in params]) + vec(
        [bytes([r]) for r in results])


def i32(v):
    return b'\x41' + sleb(v)


def i64(v):
    return b'\x42' + sleb(v)


def local_get(i):
    return b'\x20' + uleb(i)


def local_set(i):
    return b'\x21' + uleb(i)


def local_tee(i):
    return b'\x22' + uleb(i)


def call(i):
    return b'\x10' + uleb(i)


def br(depth):
    return b'\x0c' + uleb(depth)


def br_if(depth):
    return b'\x0d' + uleb(depth)


def memarg(align, offset):
    return uleb(align) + uleb(offset)


class Module:
    def __init__(self):
        self.types = []
        self.imports = []
        self.funcs = []
        self.codes = []
        self.memory = None
        self.globals = []
        self.exports = []
        self.data = []
        self.next_func = 0

    def type(self, params=(), results=()):
        sig = functype(list(params), list(results))
        for idx, t in enumerate(self.types):
            if t == sig:
                return idx
        self.types.append(sig)
        return len(self.types) - 1

    def import_func(self, module, field, params, results):
        ti = self.type(params, results)
        idx = self.next_func
        self.next_func += 1
        self.imports.append((name(module) + name(field) + b'\x00' + uleb(ti)))
        return idx

    def func(self, export, params, results, locals_, body):
        ti = self.type(params, results)
        idx = self.next_func
        self.next_func += 1
        self.funcs.append(uleb(ti))
        if export:
            self.exports.append(name(export) + b'\x00' + uleb(idx))
        if not body.endswith(b'\x0b'):
            body += b'\x0b'
        code = uleb(len(locals_)) + b''.join(
            uleb(1) + bytes([t]) for t in locals_) + body
        self.codes.append(uleb(len(code)) + code)
        return idx

    def set_memory(self, minimum, maximum=None):
        if maximum is None:
            self.memory = b'\x00' + uleb(minimum)
        else:
            self.memory = b'\x01' + uleb(minimum) + uleb(maximum)

    def set_data(self, offset, payload):
        if isinstance(payload, str):
            payload = payload.encode()
        self.data.append((offset, payload))

    def build(self):
        out = bytearray(b'\x00asm\x01\x00\x00\x00')
        if self.types:
            out += section(1, vec(self.types))
        if self.imports:
            out += section(2, vec(self.imports))
        if self.funcs:
            out += section(3, vec(self.funcs))
        if self.memory is not None:
            out += section(5, vec([self.memory]))
        if self.globals:
            out += section(6, vec(self.globals))
        if self.exports:
            out += section(7, vec(self.exports))
        if self.codes:
            out += section(10, vec(self.codes))
        if self.data:
            segs = []
            for offset, payload in self.data:
                segs.append(uleb(0) + b'\x41' + sleb(offset) + b'\x0b' +
                            uleb(len(payload)) + payload)
            out += section(11, vec(segs))
        return bytes(out)


def build_request_filter(tag='v1', allow_selftest=True):
    """Request filter: deny header, greet->seen header, added header=tag,
    path echo, body echo, KV probe, and an arithmetic/memory/i64 self-test.

    Imports:
      req_header(name, nlen, out, cap) -> len|-1
      req_header_set(name, nlen, val, vlen) -> 0|-1
      req_path(out, cap) -> len|-1
      req_body(out, cap) -> len|-1
      req_respond(status, ctype, ctype_len, body, body_len) -> 0|-1
      log(level, msg, len) -> 0|-1
      mono_ms() -> i64
      kv_set(ns, nslen, key, keylen, val, vallen, ttl) -> 0|-1
      kv_get(ns, nslen, key, keylen, out, cap) -> len|-1
    """
    m = Module()
    req_header = m.import_func('arremon', 'req_header', [I32]*4, [I32])
    req_header_set = m.import_func('arremon', 'req_header_set', [I32]*4, [I32])
    req_path = m.import_func('arremon', 'req_path', [I32, I32], [I32])
    req_body = m.import_func('arremon', 'req_body', [I32, I32], [I32])
    req_respond = m.import_func('arremon', 'req_respond', [I32]*5, [I32])
    logf = m.import_func('arremon', 'log', [I32]*3, [I32])
    mono_ms = m.import_func('arremon', 'mono_ms', [], [I64])
    kv_set = m.import_func('arremon', 'kv_set', [I32]*7, [I32])
    kv_get = m.import_func('arremon', 'kv_get', [I32]*6, [I32])
    m.set_memory(1, 1)
    strings = {}
    off = 1024
    for s in [
        'X-Wasm-Deny', 'X-Wasm-Greet', 'X-Wasm-Seen', 'X-Wasm-Added',
        'X-Wasm-Path', 'X-Wasm-Body', 'X-Wasm-KV-Seen', 'yes', tag,
        'text/plain', 'blocked by wasm\n', 'selftest failed\n',
        'wasm: wasm filter request\n', 'wasmtest', 'seen',
    ]:
        if s not in strings:
            strings[s] = (off, len(s))
            m.set_data(off, s)
            off += len(s) + 1
    den, dlen = strings['X-Wasm-Deny']
    greet, glen = strings['X-Wasm-Greet']
    seen, slen = strings['X-Wasm-Seen']
    added, alen = strings['X-Wasm-Added']
    pathn, plen = strings['X-Wasm-Path']
    bodyn, blen = strings['X-Wasm-Body']
    kvn, kvlen = strings['X-Wasm-KV-Seen']
    yes, yeslen = strings['yes']
    tagp, tagl = strings[tag]
    ctype, ctlen = strings['text/plain']
    denyb, denylen = strings['blocked by wasm\n']
    failb, faillen = strings['selftest failed\n']
    logm, loglen = strings['wasm: wasm filter request\n']
    ns, nslen = strings['wasmtest']
    key, keylen = strings['seen']
    SCRATCH = 4096
    b = bytearray()
    if allow_selftest:
        # sum = 1 + ... + 10, compare with 55 through linear memory.
        b += i32(0) + local_set(0)
        b += i32(1) + local_set(1)
        b += b'\x02\x40'            # block
        b += b'\x03\x40'            # loop
        b += local_get(1) + i32(11) + b'\x4e'  # i32.ge_s
        b += br_if(1)
        b += local_get(0) + local_get(1) + b'\x6a' + local_set(0)  # sum += i
        b += local_get(1) + i32(1) + b'\x6a' + local_set(1)        # i += 1
        b += br(0)
        b += b'\x0b'                # end loop
        b += b'\x0b'                # end block
        b += i32(0) + local_get(0) + b'\x36' + memarg(2, 0)  # i32.store
        b += i32(0) + b'\x28' + memarg(2, 0) + i32(55) + b'\x47'  # i32.ne
        b += b'\x04\x40'            # if
        b += i32(500) + i32(ctype) + i32(ctlen) + i32(failb) + i32(faillen)
        b += call(req_respond) + b'\x1a'
        b += i32(2) + b'\x0f'       # return DENY
        b += b'\x0b'                # end if
        # i64 memory round-trip with mono_ms
        b += i32(0) + call(mono_ms) + b'\x37' + memarg(3, 16)  # i64.store
        b += i32(0) + b'\x29' + memarg(3, 16) + b'\x50'        # i64.load; i64.eqz
        b += b'\x04\x40'
        b += i32(500) + i32(ctype) + i32(ctlen) + i32(failb) + i32(faillen)
        b += call(req_respond) + b'\x1a'
        b += i32(2) + b'\x0f'
        b += b'\x0b'
        b += i32(2) + i32(logm) + i32(loglen) + call(logf) + b'\x1a'
    # Deny when X-Wasm-Deny exists.
    b += i32(den) + i32(dlen) + i32(SCRATCH) + i32(256) + call(req_header)
    b += local_set(2) + local_get(2) + i32(0) + b'\x4e'  # i32.ge_s
    b += b'\x04\x40'
    b += i32(403) + i32(ctype) + i32(ctlen) + i32(denyb) + i32(denylen)
    b += call(req_respond) + b'\x1a'
    b += i32(2) + b'\x0f'
    b += b'\x0b'
    # X-Wasm-Greet -> X-Wasm-Seen
    b += i32(greet) + i32(glen) + i32(SCRATCH) + i32(256) + call(req_header)
    b += local_set(2) + local_get(2) + i32(0) + b'\x4e'
    b += b'\x04\x40'
    b += i32(seen) + i32(slen) + i32(SCRATCH) + local_get(2) + call(req_header_set) + b'\x1a'
    b += b'\x0b'
    # Always add X-Wasm-Added: <tag>
    b += i32(added) + i32(alen) + i32(tagp) + i32(tagl) + call(req_header_set) + b'\x1a'
    # Echo request path into X-Wasm-Path and body into X-Wasm-Body.
    b += i32(SCRATCH) + i32(256) + call(req_path) + local_set(2)
    b += local_get(2) + i32(0) + b'\x4a'  # i32.gt_s
    b += b'\x04\x40'
    b += i32(pathn) + i32(plen) + i32(SCRATCH) + local_get(2) + call(req_header_set) + b'\x1a'
    b += b'\x0b'
    b += i32(SCRATCH + 512) + i32(256) + call(req_body) + local_set(2)
    b += local_get(2) + i32(0) + b'\x4a'
    b += b'\x04\x40'
    b += i32(bodyn) + i32(blen) + i32(SCRATCH + 512) + local_get(2) + call(req_header_set) + b'\x1a'
    b += b'\x0b'
    # KV set + get capability probe.
    b += i32(ns) + i32(nslen) + i32(key) + i32(keylen) + i32(tagp) + i32(tagl) + i32(0)
    b += call(kv_set) + b'\x1a'
    b += i32(ns) + i32(nslen) + i32(key) + i32(keylen) + i32(SCRATCH) + i32(64)
    b += call(kv_get) + local_set(2)
    b += local_get(2) + i32(0) + b'\x4a'
    b += b'\x04\x40'
    b += i32(kvn) + i32(kvlen) + i32(yes) + i32(yeslen) + call(req_header_set) + b'\x1a'
    b += b'\x0b'
    b += i32(1) + b'\x0b'
    m.func('on_request_headers', [], [I32], [I32, I32, I32], bytes(b))
    return m.build()


def build_response_filter(tag='r1'):
    """Response filter setting X-Wasm-Resp and replacing the response body."""
    m = Module()
    resp_status = m.import_func('arremon', 'resp_status', [], [I32])
    resp_header_set = m.import_func('arremon', 'resp_header_set', [I32]*4, [I32])
    resp_body = m.import_func('arremon', 'resp_body', [I32, I32], [I32])
    resp_body_set = m.import_func('arremon', 'resp_body_set', [I32, I32], [I32])
    m.set_memory(1, 1)
    strings = {}
    off = 1024
    for s in ['X-Wasm-Resp', 'X-Wasm-Had-Body', 'yes', tag,
              tag + ' response body\n']:
        if s not in strings:
            strings[s] = (off, len(s))
            m.set_data(off, s)
            off += len(s) + 1
    hn, hlen = strings['X-Wasm-Resp']
    hadn, hadlen = strings['X-Wasm-Had-Body']
    yes, yeslen = strings['yes']
    tagp, tagl = strings[tag]
    newb, newlen = strings[tag + ' response body\n']
    b = bytearray()
    b += i32(hn) + i32(hlen) + i32(tagp) + i32(tagl) + call(resp_header_set) + b'\x1a'
    b += call(resp_status) + b'\x1a'
    b += i32(4096) + i32(16384) + call(resp_body) + local_set(0)
    b += local_get(0) + i32(0) + b'\x4a'
    b += b'\x04\x40'
    b += i32(hadn) + i32(hadlen) + i32(yes) + i32(yeslen) + call(resp_header_set) + b'\x1a'
    b += b'\x0b'
    b += i32(newb) + i32(newlen) + call(resp_body_set) + b'\x1a'
    b += i32(1) + b'\x0b'
    m.func('on_response_headers', [], [I32], [I32], bytes(b))
    return m.build()


def build_fuel_trap():
    """Infinite loop module used to verify fuel exhaustion is a soft error."""
    m = Module()
    b = b'\x03\x40\x0c\x00\x0b'  # loop; br 0; end
    b += i32(0) + b'\x0b'
    m.func('on_request_headers', [], [I32], [], b)
    return m.build()


def build_unknown_import():
    m = Module()
    bad = m.import_func('env', 'not_a_arremon_call', [I32], [I32])
    m.func('on_request_headers', [], [I32], [], i32(0) + b'\x0b')
    return m.build()


def build_memory_heavy(pages=4):
    m = Module()
    m.set_memory(pages)
    m.func('on_request_headers', [], [I32], [], i32(0) + b'\x0b')
    return m.build()
