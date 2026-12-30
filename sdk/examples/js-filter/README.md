# JavaScript component example (optional toolchain)

This directory is a schematic template for building a
`arremon:filter@1.0.0` WASI 0.3 component with
[ComponentizeJS](https://github.com/bytecodealliance/ComponentizeJS) and
[jco](https://github.com/bytecodealliance/jco). The JS toolchains evolve
quickly and are not bundled in Arremon's CI; inspect the bindings jco generates
for your installed version and adjust `filter.js` exports/host imports
accordingly.

```sh
cd sdk/examples/js-filter
npm install
npm run build
# produces filter.wasm; verify with:
arremon -t path/to/config-with-wasm-module.conf
```

Use the same `module wasm { wasm_path ...; allow ... }` configuration as the
Rust example. See `sdk/wit/arremon-filter.wit` for the authoritative world and
`sdk/examples/rust-filter/` for a tested component implementation.
