# ADR 0001: Module tiers and trust model

Status: Accepted (implemented v1 native tier; WASM/sidecar tiers partial).

Native T1 modules are signed/hash-manifested shared libraries loaded per
worker after fork through a stable C ABI. They are trusted code with worker
privileges; the master never loads module code. T3 sidecars are reached over
HTTP (`extproc`); T2 WASM components remain a planned optional host module.
Trusted first-party modules ship in the repository under `modules/`; untrusted
logic must not be loaded as native code.
