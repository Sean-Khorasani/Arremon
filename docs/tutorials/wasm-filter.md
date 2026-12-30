# WebAssembly Filters

## Goal

Run untrusted request/response logic inside Arremon’s optional `wasm` filter
host, using the Rust WASI 0.3 component template in `sdk/examples/rust-filter`.

## Prerequisites

- Built Arremon (`make`).
- Rust toolchain with `cargo` and `rustup`.
- WASI/Proxy-Wasm targets for the optional wasmtime helper:

  ```sh
  rustup target add wasm32-wasip2 wasm32-unknown-unknown
  ```

## 1. Build the module and helper

`make module-wasm` builds only the native WASM host module and needs no Cargo.
`make module-wasmtime` also builds `libarremon_wasmtime.so` plus Rust and
Proxy-Wasm fixtures:

```sh
make module-wasm
make module-wasmtime
```

Expected outputs:

- `build/modules/libarremon_mod_wasm.so` (+ `.manifest`)
- `build/modules/libarremon_wasmtime.so`
- `build/wasm/rust-filter.wasm` and `build/wasm/rust-filter-b.wasm`
- `build/wasm/proxy-filter.wasm`

You can also build the component directly from the SDK template:

```sh
cd sdk/examples/rust-filter
cargo build --release --target wasm32-wasip2
# target/wasm32-wasip2/release/arremon_rust_filter.wasm
```

The component implements `sdk/wit/arremon-filter.wit`
(`arremon:filter@1.0.0`). The `component` and `proxy_wasm` backends require the
optional helper; interpreter-only filters work without it.

## 2. Configure a filter

```nginx
# Save as wasm-demo.conf in the repository root
workers 1
admin_listen /tmp/arremon-wasm-admin.sock
module_dir build/modules

module wasm {
    wasm_path build/wasm/rust-filter.wasm
    backend component
    fuel 50000000
    memory_pages 64
    max_wasm_bytes 1048576
    timeout_ms 5000
    max_instances 4
    cache_dir /tmp/arremon-wasm-cache
    allow request_headers request_body response_headers response_body \
          respond kv log time metrics async
}

server {
    listen 127.0.0.1:8090
    root /tmp/arremon-wasm-site
    index index.html
}
```

Keeping the config in the repository root makes `build/modules` and
`build/wasm` resolve relative to it (or use absolute paths). `allow` is a
deny-by-default capability list; grant only what the guest needs. Guest code
has no filesystem, environment or network access by default.

## 3. Validate and run

```sh
mkdir -p /tmp/arremon-wasm-site /tmp/arremon-wasm-cache
printf '<h1>hello wasm</h1>\n' > /tmp/arremon-wasm-site/index.html

./arremon -t wasm-demo.conf
./arremon wasm-demo.conf &
```

If the helper or component is missing, `arremon -t` fails with an explicit
diagnostic instead of silently falling back. Interpreter-only configurations
continue to work without `libarremon_wasmtime.so`.

## 4. Verify filter behavior

The Rust example demonstrates header mutation, KV, async waits, synthetic
responses, response body replacement and trap containment:

```sh
# Adds X-Wasm-Rust: yes, X-Wasm-Component: rust,
# X-Wasm-Path, X-Wasm-Kv, X-Wasm-Time and response header X-Wasm-Resp
curl -i http://127.0.0.1:8090/

# Copies a request header into X-Wasm-Seen
curl -i -H 'x-wasm-greet: hello' http://127.0.0.1:8090/

# Synthetic 403 from the guest
curl -i -H 'x-wasm-deny: 1' http://127.0.0.1:8090/

# Upper-cases the buffered response body
curl -i -H 'x-wasm-upper-resp: 1' http://127.0.0.1:8090/

# Async wait on the offload pool (does not block the event loop)
curl -i -H 'x-wasm-async-ms: 50' http://127.0.0.1:8090/

# Guest panic is contained as a 500 filter error; worker stays alive
curl -i -H 'x-wasm-trap: 1' http://127.0.0.1:8090/
curl -i http://127.0.0.1:8090/
```

Expected headers include `X-Wasm-Resp: rust-component` on normal responses,
`X-Wasm-Async: waited-50` for the async request and HTTP `500` for the trap.
Check module logs and `/tmp/arremon-wasm-admin.sock` (`./arremon --admin
/tmp/arremon-wasm-admin.sock status 0`) if behavior differs.

## Notes and limits

- Backends: `auto` (default) detects component binaries, `.cwasm` files,
  Proxy-Wasm exports, or falls back to the dependency-free MVP interpreter.
  The interpreter supports i32/i64, structured control flow, direct calls and
  bounded memory, but rejects floats, tables/`call_indirect`, bulk memory,
  SIMD and threads.
- Limits: `fuel` bounds instructions per call, `memory_pages` caps linear
  memory (64 KiB pages, 1–64), `timeout_ms` bounds component hooks,
  `max_instances` caps the per-site/worker pool, and `max_wasm_bytes` caps
  input size.
- AOT cache: `cache_dir` stores compiled `<sha256>.cwasm` artifacts. Treat
  `.cwasm` files as trusted native code; do not accept them from untrusted
  uploaders.
- Component `on-request-headers` runs on the worker offload pool while the
  request is paused; mutations are replayed before resuming. Streaming body
  hooks only support equal-length in-place transforms for request/response
  chunks.
- After replacing the `.wasm`, use `arremon reload` (or admin module reload) to
  stage the new generation; failed reloads keep the previous one active.

## Related

- [WebAssembly host reference](../WASM.md)
- [SDK and WASI world](../../sdk/README.md)
- [Rust component template](../../sdk/examples/rust-filter/src/lib.rs)
- [WIT interface](../../sdk/wit/arremon-filter.wit)
- [Modules reference](../MODULES.md) (`wasm`)
