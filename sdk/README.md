# Minnow Module SDK

Native modules are C shared objects built only against `include/minnow/*.h`
(see `docs/MODULES.md` and `docs/ABI.md`). Sandboxed T2 plugins are WASI 0.3
Component Model guests built against the WIT world in `sdk/wit/`.

## WASM component world

`sdk/wit/minnow-filter.wit` defines `minnow:filter@1.0.0`:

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
# result: target/wasm32-wasip2/release/minnow_rust_filter.wasm
```

Then enable it in Minnow (with the optional backend built):

```sh
make module-wasm module-wasmtime
minnow -t path/to/minnow.conf
```

```nginx
module wasm {
    wasm_path /path/to/minnow_rust_filter.wasm
    backend auto
    fuel 50000000
    timeout_ms 5000
    cache_dir /var/cache/minnow/wasm
    allow request_headers request_body response_headers response_body \
          respond kv log time metrics async
}
```

The optional helper (`libminnow_wasmtime.so`) is built by
`make module-wasmtime` and loaded with `dlopen`; default core and
`make modules` builds remain dependency-free.

## JavaScript (optional toolchain)

See `sdk/examples/js-filter/` for a jco / ComponentizeJS outline. JavaScript
components use the same WIT world; any toolchain that emits a WASI 0.3
Component Model binary for `minnow-filter` works. JavaScript tooling is not
bundled in the repository or CI.

## Choosing a tier

* **T1 native module** — trusted, fastest, full C ABI; use for protocol/crypto/
  auth side effects and first-party features.
* **T2 WASM component** — untrusted/customer request logic, near-native AOT
  speed, capability-limited host imports; good for header/body policy, tenancy
  customisation and feature flags.
* **T3 sidecar (`extproc`)** — any language/isolated process; use for WAF
  engines, OPA, external auth or when a separate failure/runtime boundary is
  required.
