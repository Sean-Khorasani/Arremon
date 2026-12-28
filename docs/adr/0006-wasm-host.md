# ADR 0006: WASM host tier is optional and not yet built

Status: Deferred.

The planned T2 tier is a separate optional native module hosting WebAssembly
components with capability allowlists, resource limits and AOT caching. It is
kept out of core so the default binary has no wasmtime dependency. This
implementation delivers T1 native modules and T3 HTTP sidecars; the WASM host
module and Proxy-Wasm adapter are tracked as remaining work in
`docs/MODULARITY_PLAN.md`.
