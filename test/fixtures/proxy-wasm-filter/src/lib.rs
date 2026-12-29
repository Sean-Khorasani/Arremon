//! Minimal Proxy-Wasm (ABI 0.2.x) filter fixture for the adapter tests.
//! Built for wasm32-unknown-unknown with no_std and a tiny static allocator
//! exposed as `malloc` for host-to-guest buffer writes.
#![no_std]

use core::panic::PanicInfo;
use core::ptr::null_mut;
use core::slice;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

#[link(wasm_import_module = "env")]
extern "C" {
    fn proxy_log(level: u32, data: *const u8, size: usize) -> i32;
    fn proxy_get_header_map_value(
        map_type: i32,
        key_data: *const u8,
        key_size: usize,
        return_data: *mut *mut u8,
        return_size: *mut usize,
    ) -> i32;
    fn proxy_add_header_map_value(
        map_type: i32,
        key_data: *const u8,
        key_size: usize,
        value_data: *const u8,
        value_size: usize,
    ) -> i32;
    fn proxy_replace_header_map_value(
        map_type: i32,
        key_data: *const u8,
        key_size: usize,
        value_data: *const u8,
        value_size: usize,
    ) -> i32;
    fn proxy_send_local_response(
        status_code: u32,
        status_code_details_data: *const u8,
        status_code_details_size: usize,
        body_data: *const u8,
        body_size: usize,
        headers_data: *const u8,
        headers_size: usize,
        grpc_status: i32,
    ) -> i32;
    fn proxy_get_current_time_nanoseconds(return_time: *mut u64) -> i32;
    fn proxy_define_metric(
        metric_type: u32,
        name_data: *const u8,
        name_size: usize,
        return_id: *mut u32,
    ) -> i32;
    fn proxy_increment_metric(metric_id: u32, offset: i64) -> i32;
    fn proxy_get_buffer_bytes(
        buffer_type: i32,
        start: usize,
        max_size: usize,
        return_data: *mut *mut u8,
        return_size: *mut usize,
    ) -> i32;
    fn proxy_set_buffer_bytes(
        buffer_type: i32,
        start: usize,
        size: usize,
        data: *const u8,
        data_size: usize,
    ) -> i32;
    fn proxy_done() -> i32;
}

const MSG: &[u8] = b"proxy-wasm fixture request\0";
const LOG_MSG: &[u8] = b"proxy-wasm fixture log";
const BODY_BLOCK: &[u8] = b"blocked by proxy-wasm\n";
const KEY_DENY: &[u8] = b"x-proxy-deny";
const KEY_UPPER: &[u8] = b"x-proxy-upper";
const KEY_GREET: &[u8] = b"x-proxy-greet";
const KEY_SEEN: &[u8] = b"x-proxy-seen";
const ADD_KEY: &[u8] = b"x-proxy-wasm";
const ADD_VAL: &[u8] = b"yes";
const RESP_KEY: &[u8] = b"x-proxy-resp";
const RESP_VAL: &[u8] = b"proxy-wasm";
const METRIC_NAME: &[u8] = b"proxy_requests_total";

static mut ARENA: [u8; 16384] = [0; 16384];
static mut ARENA_POS: usize = 0;
static mut UPPER_RESP: bool = false;
static mut METRIC_ID: u32 = 0;

#[no_mangle]
pub extern "C" fn malloc(size: usize) -> *mut u8 {
    unsafe {
        let aligned = (size + 7) & !7;
        if ARENA_POS + aligned > ARENA.len() {
            return null_mut();
        }
        let p = ARENA.as_mut_ptr().add(ARENA_POS);
        ARENA_POS += aligned;
        p
    }
}

unsafe fn header_raw(key: &[u8]) -> Option<(*mut u8, usize)> {
    let mut data: *mut u8 = null_mut();
    let mut size: usize = 0;
    if proxy_get_header_map_value(0, key.as_ptr(), key.len(), &mut data, &mut size) == 0 {
        Some((data, size))
    } else {
        None
    }
}

unsafe fn header_is(key: &[u8], want: &[u8]) -> bool {
    match header_raw(key) {
        Some((p, n)) if !p.is_null() && n == want.len() => slice::from_raw_parts(p, n) == want,
        _ => false,
    }
}

unsafe fn upper_buffer(buffer_type: i32, size: usize) -> bool {
    if size == 0 || size > 1024 * 1024 {
        return false;
    }
    let mut data: *mut u8 = null_mut();
    let mut len: usize = 0;
    if proxy_get_buffer_bytes(buffer_type, 0, size, &mut data, &mut len) != 0
        || data.is_null()
        || len == 0
    {
        return false;
    }
    let buf = slice::from_raw_parts_mut(data, len);
    let mut changed = false;
    for b in buf.iter_mut() {
        if b.is_ascii_lowercase() {
            *b = b.to_ascii_uppercase();
            changed = true;
        }
    }
    if changed {
        proxy_set_buffer_bytes(buffer_type, 0, 0, data, len) == 0
    } else {
        false
    }
}

#[no_mangle]
pub extern "C" fn proxy_on_context_create(_context_id: u32, _parent_context_id: u32) {}

#[no_mangle]
pub extern "C" fn proxy_on_configure(_config_size: u32) -> u32 {
    1
}

#[no_mangle]
pub extern "C" fn proxy_on_vm_start(_context_id: u32, _config_size: u32) -> u32 {
    unsafe {
        let _ = proxy_log(2, LOG_MSG.as_ptr(), LOG_MSG.len());
        let mut id = 0u32;
        if proxy_define_metric(0, METRIC_NAME.as_ptr(), METRIC_NAME.len(), &mut id) == 0 {
            METRIC_ID = id;
        }
    }
    1
}

#[no_mangle]
pub extern "C" fn proxy_on_request_headers(_context_id: u32, _num_headers: u32) -> u32 {
    unsafe {
        let _ = proxy_log(2, MSG.as_ptr(), MSG.len() - 1);
        if METRIC_ID != 0 {
            let _ = proxy_increment_metric(METRIC_ID, 1);
        }
        let mut now = 0u64;
        let _ = proxy_get_current_time_nanoseconds(&mut now);

        if header_is(KEY_DENY, b"1") {
            let _ = proxy_send_local_response(
                403,
                core::ptr::null(),
                0,
                BODY_BLOCK.as_ptr(),
                BODY_BLOCK.len(),
                core::ptr::null(),
                0,
                -1,
            );
            return 5;
        }
        UPPER_RESP = header_is(KEY_UPPER, b"1");
        if let Some((p, n)) = header_raw(KEY_GREET) {
            if !p.is_null() {
                let _ = proxy_replace_header_map_value(0, KEY_SEEN.as_ptr(), KEY_SEEN.len(), p, n);
            }
        }
        let _ = proxy_add_header_map_value(
            0,
            ADD_KEY.as_ptr(),
            ADD_KEY.len(),
            ADD_VAL.as_ptr(),
            ADD_VAL.len(),
        );
    }
    0
}

#[no_mangle]
pub extern "C" fn proxy_on_request_body(
    _context_id: u32,
    body_size: u32,
    _end_of_stream: u32,
) -> u32 {
    unsafe {
        let _ = upper_buffer(0, body_size as usize);
    }
    0
}

#[no_mangle]
pub extern "C" fn proxy_on_response_headers(_context_id: u32, _num_headers: u32) -> u32 {
    unsafe {
        let _ = proxy_add_header_map_value(
            1,
            RESP_KEY.as_ptr(),
            RESP_KEY.len(),
            RESP_VAL.as_ptr(),
            RESP_VAL.len(),
        );
    }
    0
}

#[no_mangle]
pub extern "C" fn proxy_on_response_body(
    _context_id: u32,
    body_size: u32,
    _end_of_stream: u32,
) -> u32 {
    unsafe {
        if UPPER_RESP {
            let _ = upper_buffer(1, body_size as usize);
        }
    }
    0
}

#[no_mangle]
pub extern "C" fn proxy_on_log(_context_id: u32) {
    unsafe {
        let _ = proxy_done();
    }
}

#[no_mangle]
pub extern "C" fn proxy_on_delete(_context_id: u32) {}
