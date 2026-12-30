#!/bin/sh
# Build the optional wasmtime/WASI 0.3 component + Proxy-Wasm backend helper
# and the small Rust component/Proxy-Wasm test fixtures.
# Requires: rustup target add wasm32-wasip2 wasm32-unknown-unknown
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT_MOD="$ROOT/build/modules"
OUT_WASM="$ROOT/build/wasm"
TARGET_ROOT="${WASMTIME_CARGO_TARGET_DIR:-$ROOT/build/wasmtime-target}"

mkdir -p "$OUT_MOD" "$OUT_WASM" "$TARGET_ROOT"

if ! command -v cargo >/dev/null 2>&1; then
    echo "cargo is required to build the optional wasmtime backend" >&2
    exit 1
fi
if ! rustup target list --installed 2>/dev/null | grep -qx wasm32-wasip2; then
    echo "missing Rust target wasm32-wasip2 (run: rustup target add wasm32-wasip2)" >&2
    exit 1
fi
if ! rustup target list --installed 2>/dev/null | grep -qx wasm32-unknown-unknown; then
    echo "missing Rust target wasm32-unknown-unknown (run: rustup target add wasm32-unknown-unknown)" >&2
    exit 1
fi

echo "building optional wasmtime backend helper (libarremon_wasmtime.so)..."
(
    cd "$ROOT/modules/wasm/wasmtime"
    CARGO_TARGET_DIR="$TARGET_ROOT/helper" cargo build --release --locked
)
cp "$TARGET_ROOT/helper/release/libarremon_wasmtime.so" \
   "$OUT_MOD/libarremon_wasmtime.so"

echo "building Rust WASI 0.3 component fixtures..."
(
    cd "$ROOT/sdk/examples/rust-filter"
    CARGO_TARGET_DIR="$TARGET_ROOT/rust-filter" \
        cargo build --release --locked --target wasm32-wasip2
)
cp "$TARGET_ROOT/rust-filter/wasm32-wasip2/release/arremon_rust_filter.wasm" \
   "$OUT_WASM/rust-filter.wasm"
(
    cd "$ROOT/sdk/examples/rust-filter"
    CARGO_TARGET_DIR="$TARGET_ROOT/rust-filter-b" \
        cargo build --release --locked --features variant-b --target wasm32-wasip2
)
cp "$TARGET_ROOT/rust-filter-b/wasm32-wasip2/release/arremon_rust_filter.wasm" \
   "$OUT_WASM/rust-filter-b.wasm"

echo "building Proxy-Wasm fixture..."
(
    cd "$ROOT/test/fixtures/proxy-wasm-filter"
    CARGO_TARGET_DIR="$TARGET_ROOT/proxy-wasm" \
        cargo build --release --locked --target wasm32-unknown-unknown
)
cp "$TARGET_ROOT/proxy-wasm/wasm32-unknown-unknown/release/arremon_proxy_wasm_filter.wasm" \
   "$OUT_WASM/proxy-filter.wasm"

echo "optional wasmtime backend ready:"
echo "  $OUT_MOD/libarremon_wasmtime.so"
echo "  $OUT_WASM/rust-filter.wasm"
echo "  $OUT_WASM/rust-filter-b.wasm"
echo "  $OUT_WASM/proxy-filter.wasm"
