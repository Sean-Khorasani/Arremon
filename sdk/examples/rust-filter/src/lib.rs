//! Example Arremon WASI 0.3 / Component Model filter guest.
//!
//! Build with:
//!   rustup target add wasm32-wasip2
//!   cargo build --release --target wasm32-wasip2
//!
//! The resulting component implements `sdk/wit/arremon-filter.wit` and runs in
//! the optional `wasm` module's wasmtime backend. All host APIs are
//! capability-gated by the `allow` list in `module wasm { ... }`.

use crate::exports::arremon::filter::api::{ChunkDecision, Flow, Guest};
use crate::arremon::filter::host;

wit_bindgen::generate!({
    path: "../../wit",
    world: "arremon-filter",
    generate_all,
});

#[cfg(feature = "variant-b")]
const COMPONENT_TAG: &str = "rust-b";
#[cfg(not(feature = "variant-b"))]
const COMPONENT_TAG: &str = "rust";

fn ascii_upper(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = data.to_vec();
    let mut changed = false;
    for b in &mut out {
        if b.is_ascii_lowercase() {
            *b = b.to_ascii_uppercase();
            changed = true;
        }
    }
    if changed { Some(out) } else { None }
}

fn get_request_header(name: &str) -> Option<String> {
    host::req_header(name)
}

struct ComponentFilter;

impl Guest for ComponentFilter {
    async fn on_request_headers() -> Result<Flow, String> {
        let mut modified = false;
        host::log(host::LogLevel::Info, "arremon rust component request filter");
        let _ = host::metric_add("component_requests_total", 1.0);

        if get_request_header("x-wasm-trap").as_deref() == Some("1") {
            panic!("requested component trap");
        }

        if let Some(greet) = get_request_header("x-wasm-greet") {
            if host::req_header_set("X-Wasm-Seen", &greet) {
                modified = true;
            }
        }
        if host::req_header_set("X-Wasm-Rust", "yes") {
            modified = true;
        }
        if host::req_header_set("X-Wasm-Component", COMPONENT_TAG) {
            modified = true;
        }
        let path = host::req_path();
        if !path.is_empty() && host::req_header_set("X-Wasm-Path", &path) {
            modified = true;
        }
        let body = host::req_body();
        if !body.is_empty() {
            if let Ok(text) = core::str::from_utf8(&body) {
                if host::req_header_set("X-Wasm-Body", text) {
                    modified = true;
                }
            }
        }
        if host::kv_set("component", "seen", b"1", 60_000) {
            if let Some(v) = host::kv_get("component", "seen") {
                if v == b"1" && host::req_header_set("X-Wasm-Kv", "yes") {
                    modified = true;
                }
            }
        }
        let t = host::mono_ms();
        if t > 0 && host::req_header_set("X-Wasm-Time", "yes") {
            modified = true;
        }

        if let Some(ms) = get_request_header("x-wasm-async-ms") {
            if let Ok(ms) = ms.parse::<u32>() {
                host::wait_ms(ms.min(30000)).await;
                if host::req_header_set("X-Wasm-Async", &format!("waited-{ms}")) {
                    modified = true;
                }
            }
        }

        if get_request_header("x-wasm-deny").as_deref() == Some("1") {
            if host::req_respond(403, "text/plain; charset=utf-8", b"blocked by component\n") {
                return Ok(Flow::Deny);
            }
        }

        Ok(if modified { Flow::Modified } else { Flow::ContinueFlow })
    }

    async fn on_request_body_chunk(
        data: Vec<u8>,
        _end_of_stream: bool,
    ) -> Result<ChunkDecision, String> {
        if data.windows(4).any(|w| w == b"DENY") {
            return Ok(ChunkDecision {
                flow: Flow::Deny,
                data: None,
            });
        }
        match ascii_upper(&data) {
            Some(up) => Ok(ChunkDecision {
                flow: Flow::Modified,
                data: Some(up),
            }),
            None => Ok(ChunkDecision {
                flow: Flow::ContinueFlow,
                data: None,
            }),
        }
    }

    async fn on_response_headers() -> Result<Flow, String> {
        let mut modified = false;
        if host::resp_header_set("X-Wasm-Resp", "rust-component") {
            modified = true;
        }
        if get_request_header("x-wasm-upper-resp").as_deref() == Some("1") {
            let body = host::resp_body();
            if let Some(up) = ascii_upper(&body) {
                if host::resp_body_set(&up) {
                    modified = true;
                    let _ = host::resp_header_set("X-Wasm-Body-Upper", "yes");
                }
            }
        }
        Ok(if modified { Flow::Modified } else { Flow::ContinueFlow })
    }

    async fn on_response_body_chunk(
        data: Vec<u8>,
        _end_of_stream: bool,
    ) -> Result<ChunkDecision, String> {
        match ascii_upper(&data) {
            Some(up) => Ok(ChunkDecision {
                flow: Flow::Modified,
                data: Some(up),
            }),
            None => Ok(ChunkDecision {
                flow: Flow::ContinueFlow,
                data: None,
            }),
        }
    }

    async fn on_response_end(
        status: u16,
        bytes: u64,
        latency_us: u64,
    ) -> Result<Flow, String> {
        host::log(
            host::LogLevel::Debug,
            &format!("component response status={status} bytes={bytes} latency_us={latency_us}"),
        );
        let _ = host::metric_observe("component_latency_seconds", latency_us as f64 / 1_000_000.0);
        Ok(Flow::ContinueFlow)
    }
}

export!(ComponentFilter);
