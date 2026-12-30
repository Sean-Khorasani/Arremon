# Arremon Module SDK

Native modules are C shared objects built only against `include/arremon/*.h`
(see [`docs/MODULES.md`](../docs/MODULES.md) and
[`docs/ABI.md`](../docs/ABI.md)). Sandboxed WebAssembly plugins are WASI 0.3
Component Model guests built against the WIT world in `sdk/wit/`; the host
contract is documented in [`docs/WASM.md`](../docs/WASM.md).

## WASM component world

`sdk/wit/arremon-filter.wit` defines `arremon:filter@1.0.0`:

* `interface api` exports async hooks: `on-request-headers`,
  `on-request-body-chunk`, `on-response-headers`, `on-response-body-chunk`
  and `on-response-end`.
* `interface host` imports capability-gated host functions: logging, shared
  KV, metrics, monotonic time, async `wait-ms`, request/response header and
  body access, path rewrite and `req-respond`.

Build a Rust component (tested in-tree):

```sh
rustup target add wasm32-wasip2
cd sdk/examples/rust-filter
cargo build --release --target wasm32-wasip2
# result: target/wasm32-wasip2/release/arremon_rust_filter.wasm
```

Then enable it in Arremon (with the optional backend built):

```sh
make module-wasm module-wasmtime
arremon -t path/to/arremon.conf
```

```nginx
module wasm {
    wasm_path /path/to/arremon_rust_filter.wasm
    backend auto
    fuel 50000000
    timeout_ms 5000
    cache_dir /var/cache/arremon/wasm
    allow request_headers request_body response_headers response_body \
          respond kv log time metrics async
}
```

The optional helper (`libarremon_wasmtime.so`) is built by
`make module-wasmtime` and loaded with `dlopen`; default core and
`make modules` builds remain dependency-free.

## JavaScript (optional toolchain)

See `sdk/examples/js-filter/` for a jco / ComponentizeJS outline. JavaScript
components use the same WIT world; any toolchain that emits a WASI 0.3
Component Model binary for `arremon-filter` works. JavaScript tooling is not
bundled in the repository or CI.

## Choosing an extension model

* **Native module** — trusted, fastest, full C ABI; suitable for
  protocol/crypto/auth integrations and first-party features.
* **WebAssembly component** — untrusted or tenant-supplied request logic with
  near-native AOT speed and capability-limited host imports; suitable for
  header/body policy, tenancy customization and feature flags.
* **Sidecar (`extproc`)** — any language or isolated process; suitable for
  external authorization/policy services or when a separate failure and
  runtime boundary is required.
