//! Proxy-Wasm (proxy-wasm ABI v0.2.x) compatibility adapter.
//!
//! Maps the common Proxy-Wasm HTTP filter exports/imports onto Arremon's
//! module host callbacks. Supported imports include logging, header map
//! get/add/replace/remove, local responses, streaming body buffer get/set,
//! clock, metrics, stream continuation stubs and done. Unsupported Envoy-only
//! hostcalls (outbound HTTP/gRPC, shared queues, properties) are linked as
//! fail-closed stubs so modules importing them still instantiate but receive
//! an error status if they invoke them.

use std::ffi::{c_char, CString};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use wasmtime::{
    Caller, Engine, Extern, Instance, Linker, Memory, Module, Store, StoreLimits,
    StoreLimitsBuilder, TypedFunc,
};

use crate::{
    HostHandle, MwHost, RuntimeInner, MW_CAP_KV, MW_CAP_LOG, MW_CAP_METRICS, MW_CAP_REQ_BODY,
    MW_CAP_REQ_HDR, MW_CAP_RESPOND, MW_CAP_RESP_BODY, MW_CAP_RESP_HDR, MW_CAP_TIME,
    MW_FLOW_CONTINUE, MW_FLOW_DENY, MW_FLOW_MODIFIED, MW_HOOK_REQ_BODY, MW_HOOK_REQ_HEADERS,
    MW_HOOK_RESP_BODY, MW_HOOK_RESP_END, MW_HOOK_RESP_HEADERS,
};

const STATUS_OK: i32 = 0;
const STATUS_NOT_FOUND: i32 = 1;
const STATUS_BAD_ARGUMENT: i32 = 2;
const STATUS_INTERNAL_FAILURE: i32 = 10;

pub struct ProxyState {
    host: HostHandle,
    caps: u32,
    limits: StoreLimits,
    metrics: Vec<(String, u32)>,
    responded: bool,
    ctx_active: bool,
}

struct ProxySlot {
    store: Store<ProxyState>,
    instance: Instance,
}

pub struct ProxyModule {
    pub module: Module,
    pub timeout_ms: u32,
    pub max_pages: u32,
    pub hooks: u32,
}

pub struct ProxyPool {
    rt: Arc<RuntimeInner>,
    module: Module,
    #[allow(dead_code)]
    timeout_ms: u32,
    max_pages: u32,
    fuel: u64,
    caps: u32,
    max_instances: usize,
    hooks: u32,
    state: Mutex<ProxyPoolState>,
}

struct ProxyPoolState {
    slots: Vec<ProxySlot>,
    created: usize,
}

macro_rules! imp {
    ($linker:expr, $name:expr, $closure:expr) => {
        $linker
            .func_wrap("env", $name, $closure)
            .map_err(|e| format!("proxy-wasm link {}: {e}", $name))?;
    };
}

fn get_memory(caller: &mut Caller<'_, ProxyState>) -> Option<Memory> {
    caller.get_export("memory").and_then(|e| e.into_memory())
}

fn read_mem(caller: &mut Caller<'_, ProxyState>, ptr: i32, len: i32) -> Option<Vec<u8>> {
    if ptr < 0 || len < 0 {
        return None;
    }
    let start = ptr as usize;
    let len = len as usize;
    let end = start.checked_add(len)?;
    let mem = get_memory(caller)?;
    let data = mem.data(&*caller);
    if end > data.len() {
        return None;
    }
    Some(data[start..end].to_vec())
}

fn write_mem(caller: &mut Caller<'_, ProxyState>, ptr: i32, bytes: &[u8]) -> bool {
    if ptr < 0 {
        return false;
    }
    let start = ptr as usize;
    let Some(end) = start.checked_add(bytes.len()) else {
        return false;
    };
    let Some(mem) = get_memory(caller) else {
        return false;
    };
    if end > mem.data_size(&*caller) {
        return false;
    }
    let data = mem.data_mut(&mut *caller);
    data[start..end].copy_from_slice(bytes);
    true
}

fn write_u32(caller: &mut Caller<'_, ProxyState>, ptr: i32, value: u32) -> bool {
    write_mem(caller, ptr, &value.to_le_bytes())
}

fn write_u64(caller: &mut Caller<'_, ProxyState>, ptr: i32, value: u64) -> bool {
    write_mem(caller, ptr, &value.to_le_bytes())
}

fn guest_alloc(caller: &mut Caller<'_, ProxyState>, size: usize) -> Option<i32> {
    if size == 0 {
        return Some(0);
    }
    if size > 1024 * 1024 {
        return None;
    }
    for name in ["malloc", "proxy_on_memory_allocate"] {
        if let Some(func) = caller.get_export(name).and_then(|e| e.into_func()) {
            if let Ok(typed) = func.typed::<i32, i32>(&*caller) {
                if let Ok(ptr) = typed.call(&mut *caller, size as i32) {
                    if ptr >= 0 {
                        return Some(ptr);
                    }
                }
            }
        }
    }
    None
}

fn write_guest_result(
    caller: &mut Caller<'_, ProxyState>,
    data_slot: i32,
    size_slot: i32,
    bytes: &[u8],
) -> bool {
    if bytes.is_empty() {
        return write_u32(caller, data_slot, 0) && write_u32(caller, size_slot, 0);
    }
    let Some(ptr) = guest_alloc(caller, bytes.len()) else {
        return false;
    };
    if !write_mem(caller, ptr, bytes) {
        return false;
    }
    write_u32(caller, data_slot, ptr as u32) && write_u32(caller, size_slot, bytes.len() as u32)
}

fn host_caps_and_user(caller: &Caller<'_, ProxyState>) -> (u32, HostHandle) {
    let d = caller.data();
    (d.caps, d.host)
}

fn header_get(
    caller: &mut Caller<'_, ProxyState>,
    map_type: i32,
    key: &[u8],
) -> Result<Option<Vec<u8>>, i32> {
    let (caps, hh) = host_caps_and_user(caller);
    let host = hh.get().ok_or(STATUS_INTERNAL_FAILURE)?;
    let ckey = CString::new(key).map_err(|_| STATUS_BAD_ARGUMENT)?;
    let mut buf = vec![0u8; 65536];
    let mut len = 0usize;
    let rc = match map_type {
        0 => {
            if caps & MW_CAP_REQ_HDR == 0 {
                return Ok(None);
            }
            let cb = host.req_header_get.ok_or(STATUS_INTERNAL_FAILURE)?;
            unsafe {
                cb(
                    host.user,
                    ckey.as_ptr(),
                    buf.as_mut_ptr() as *mut c_char,
                    buf.len(),
                    &mut len,
                )
            }
        }
        1 => {
            if caps & MW_CAP_RESP_HDR == 0 {
                return Ok(None);
            }
            let cb = host.resp_header_get.ok_or(STATUS_INTERNAL_FAILURE)?;
            unsafe {
                cb(
                    host.user,
                    ckey.as_ptr(),
                    buf.as_mut_ptr() as *mut c_char,
                    buf.len(),
                    &mut len,
                )
            }
        }
        _ => return Ok(None),
    };
    if rc == 1 && len <= buf.len() {
        buf.truncate(len);
        Ok(Some(buf))
    } else if rc == 0 {
        Ok(None)
    } else {
        Err(STATUS_INTERNAL_FAILURE)
    }
}

fn header_set(
    caller: &mut Caller<'_, ProxyState>,
    map_type: i32,
    key: &[u8],
    val: Option<&[u8]>,
) -> i32 {
    let (caps, hh) = host_caps_and_user(caller);
    let Some(host) = hh.get() else { return STATUS_INTERNAL_FAILURE; };
    let Ok(ckey) = CString::new(key) else { return STATUS_BAD_ARGUMENT; };
    let cval = match val {
        Some(v) => match CString::new(v) {
            Ok(c) => Some(c),
            Err(_) => return STATUS_BAD_ARGUMENT,
        },
        None => None,
    };
    unsafe {
        let rc = match (map_type, cval.as_ref()) {
            (0, None) => {
                if caps & MW_CAP_REQ_HDR == 0 { return STATUS_BAD_ARGUMENT; }
                let Some(cb) = host.req_header_remove else { return STATUS_INTERNAL_FAILURE; };
                cb(host.user, ckey.as_ptr())
            }
            (1, None) => {
                if caps & MW_CAP_RESP_HDR == 0 { return STATUS_BAD_ARGUMENT; }
                let Some(cb) = host.resp_header_remove else { return STATUS_INTERNAL_FAILURE; };
                cb(host.user, ckey.as_ptr())
            }
            (0, Some(v)) => {
                if caps & MW_CAP_REQ_HDR == 0 { return STATUS_BAD_ARGUMENT; }
                // replace == set; add is distinguished by val marker below
                match host.req_header_set {
                    Some(cb) => cb(host.user, ckey.as_ptr(), v.as_ptr()),
                    None => return STATUS_INTERNAL_FAILURE,
                }
            }
            (1, Some(v)) => {
                if caps & MW_CAP_RESP_HDR == 0 { return STATUS_BAD_ARGUMENT; }
                match host.resp_header_set {
                    Some(cb) => cb(host.user, ckey.as_ptr(), v.as_ptr()),
                    None => return STATUS_INTERNAL_FAILURE,
                }
            }
            _ => return STATUS_BAD_ARGUMENT,
        };
        if rc == 0 { STATUS_OK } else { STATUS_BAD_ARGUMENT }
    }
}

fn header_add(caller: &mut Caller<'_, ProxyState>, map_type: i32, key: &[u8], val: &[u8]) -> i32 {
    let (caps, hh) = host_caps_and_user(caller);
    let Some(host) = hh.get() else { return STATUS_INTERNAL_FAILURE; };
    let (Ok(ckey), Ok(cval)) = (CString::new(key), CString::new(val)) else {
        return STATUS_BAD_ARGUMENT;
    };
    unsafe {
        let rc = match map_type {
            0 => {
                if caps & MW_CAP_REQ_HDR == 0 { return STATUS_BAD_ARGUMENT; }
                match host.req_header_add {
                    Some(cb) => cb(host.user, ckey.as_ptr(), cval.as_ptr()),
                    None => return STATUS_INTERNAL_FAILURE,
                }
            }
            1 => {
                if caps & MW_CAP_RESP_HDR == 0 { return STATUS_BAD_ARGUMENT; }
                match host.resp_header_add {
                    Some(cb) => cb(host.user, ckey.as_ptr(), cval.as_ptr()),
                    None => return STATUS_INTERNAL_FAILURE,
                }
            }
            _ => return STATUS_BAD_ARGUMENT,
        };
        if rc == 0 { STATUS_OK } else { STATUS_BAD_ARGUMENT }
    }
}

fn parse_serialized_map(bytes: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    if bytes.len() < 4 {
        return out;
    }
    let count = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let Some(lens_end) = 4usize.checked_add(count.saturating_mul(8)) else {
        return out;
    };
    if lens_end > bytes.len() || count > 1024 {
        return out;
    }
    let mut p = lens_end;
    for i in 0..count {
        let off = 4 + i * 8;
        let nl = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]) as usize;
        let vl = u32::from_le_bytes([bytes[off + 4], bytes[off + 5], bytes[off + 6], bytes[off + 7]]) as usize;
        if p.checked_add(nl).map_or(true, |e| e + 1 > bytes.len()) {
            break;
        }
        let name = bytes[p..p + nl].to_vec();
        p += nl + 1;
        if p.checked_add(vl).map_or(true, |e| e + 1 > bytes.len()) {
            break;
        }
        let val = bytes[p..p + vl].to_vec();
        p += vl + 1;
        out.push((name, val));
    }
    out
}

fn map_status_to_flow(ret: i32, responded: bool) -> Result<u32, String> {
    if responded {
        return Ok(MW_FLOW_DENY);
    }
    match ret {
        0 | 2 => Ok(MW_FLOW_CONTINUE),
        5 => Ok(MW_FLOW_DENY),
        other => Err(format!(
            "Proxy-Wasm filter returned unsupported pause/stop status {other}"
        )),
    }
}

fn body_status_to_flow(ret: i32, responded: bool) -> Result<u32, String> {
    if responded {
        return Ok(MW_FLOW_DENY);
    }
    match ret {
        0 => Ok(MW_FLOW_CONTINUE),
        other => Err(format!(
            "Proxy-Wasm body filter returned unsupported stop status {other}"
        )),
    }
}

fn add_imports(linker: &mut Linker<ProxyState>) -> Result<(), String> {
    imp!(linker, "proxy_log", |mut caller: Caller<'_, ProxyState>,
                                    level: i32,
                                    data: i32,
                                    size: i32|
     -> i32 {
        let (caps, hh) = host_caps_and_user(&caller);
        if caps & MW_CAP_LOG == 0 {
            return STATUS_BAD_ARGUMENT;
        }
        let Some(msg) = read_mem(&mut caller, data, size) else {
            return STATUS_BAD_ARGUMENT;
        };
        let Some(host) = hh.get() else { return STATUS_INTERNAL_FAILURE; };
        let Some(cb) = host.log else { return STATUS_INTERNAL_FAILURE; };
        let text = String::from_utf8_lossy(&msg);
        let Ok(cmsg) = CString::new(text.as_ref()) else {
            return STATUS_BAD_ARGUMENT;
        };
        let lvl = match level {
            4 | 5 => 0u32,
            3 => 1,
            2 => 2,
            0 | 1 => 3,
            _ => 2,
        };
        unsafe { cb(host.user, lvl, cmsg.as_ptr()) };
        STATUS_OK
    });

    imp!(linker, "proxy_get_log_level", |mut caller: Caller<'_, ProxyState>, out: i32| -> i32 {
        if write_u32(&mut caller, out, 2) { STATUS_OK } else { STATUS_BAD_ARGUMENT }
    });

    imp!(linker, "proxy_get_current_time_nanoseconds", |mut caller: Caller<'_, ProxyState>, out: i32| -> i32 {
        let (caps, _) = host_caps_and_user(&caller);
        if caps & MW_CAP_TIME == 0 {
            return STATUS_BAD_ARGUMENT;
        }
        let ns = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
        if write_u64(&mut caller, out, ns) { STATUS_OK } else { STATUS_BAD_ARGUMENT }
    });

    imp!(linker, "proxy_set_tick_period_milliseconds", |_period: i32| -> i32 { STATUS_OK });

    imp!(linker, "proxy_get_buffer_bytes", |mut caller: Caller<'_, ProxyState>,
                                             btype: i32,
                                             start: i32,
                                             max_size: i32,
                                             data_slot: i32,
                                             size_slot: i32|
     -> i32 {
        let (caps, hh) = host_caps_and_user(&caller);
        let (cap, flag) = match btype {
            0 => (MW_CAP_REQ_BODY, true),
            1 => (MW_CAP_RESP_BODY, false),
            _ => return STATUS_BAD_ARGUMENT,
        };
        if caps & cap == 0 {
            return STATUS_NOT_FOUND;
        }
        if start < 0 || max_size < 0 {
            return STATUS_BAD_ARGUMENT;
        }
        let Some(host) = hh.get() else { return STATUS_INTERNAL_FAILURE; };
        let Some(cb) = host.chunk_get else { return STATUS_INTERNAL_FAILURE; };
        let mut ptr: *const u8 = std::ptr::null();
        let mut len = 0usize;
        if unsafe { cb(host.user, &mut ptr, &mut len) } != 0 {
            return STATUS_INTERNAL_FAILURE;
        }
        if ptr.is_null() || len == 0 {
            return STATUS_NOT_FOUND;
        }
        let data = unsafe { std::slice::from_raw_parts(ptr, len) };
        let data = if flag { data } else { data };
        let start = start as usize;
        if start > data.len() {
            return STATUS_NOT_FOUND;
        }
        let mut rest = &data[start..];
        if max_size > 0 && rest.len() > max_size as usize {
            rest = &rest[..max_size as usize];
        }
        if write_guest_result(&mut caller, data_slot, size_slot, rest) {
            STATUS_OK
        } else {
            STATUS_INTERNAL_FAILURE
        }
    });

    imp!(linker, "proxy_set_buffer_bytes", |mut caller: Caller<'_, ProxyState>,
                                             btype: i32,
                                             _start: i32,
                                             _size: i32,
                                             data: i32,
                                             data_len: i32|
     -> i32 {
        let (caps, hh) = host_caps_and_user(&caller);
        let cap = match btype {
            0 => MW_CAP_REQ_BODY,
            1 => MW_CAP_RESP_BODY,
            _ => return STATUS_BAD_ARGUMENT,
        };
        if caps & cap == 0 {
            return STATUS_BAD_ARGUMENT;
        }
        let Some(bytes) = read_mem(&mut caller, data, data_len) else {
            return STATUS_BAD_ARGUMENT;
        };
        let Some(host) = hh.get() else { return STATUS_INTERNAL_FAILURE; };
        let Some(cb) = host.chunk_set else { return STATUS_INTERNAL_FAILURE; };
        if unsafe { cb(host.user, bytes.as_ptr(), bytes.len()) } == 0 {
            STATUS_OK
        } else {
            STATUS_BAD_ARGUMENT
        }
    });

    imp!(linker, "proxy_get_header_map_pairs", |_map_type: i32, _data: i32, _size: i32| -> i32 {
        STATUS_INTERNAL_FAILURE
    });
    imp!(linker, "proxy_set_header_map_pairs", |_map_type: i32, _data: i32, _size: i32| -> i32 {
        STATUS_INTERNAL_FAILURE
    });

    imp!(linker, "proxy_get_header_map_value", |mut caller: Caller<'_, ProxyState>,
                                                  map_type: i32,
                                                  key: i32,
                                                  key_len: i32,
                                                  data_slot: i32,
                                                  size_slot: i32|
     -> i32 {
        let Some(key_bytes) = read_mem(&mut caller, key, key_len) else {
            return STATUS_BAD_ARGUMENT;
        };
        match header_get(&mut caller, map_type, &key_bytes) {
            Ok(Some(val)) => {
                if write_guest_result(&mut caller, data_slot, size_slot, &val) {
                    STATUS_OK
                } else {
                    STATUS_INTERNAL_FAILURE
                }
            }
            Ok(None) => {
                let _ = write_u32(&mut caller, data_slot, 0);
                let _ = write_u32(&mut caller, size_slot, 0);
                STATUS_NOT_FOUND
            }
            Err(s) => s,
        }
    });

    imp!(linker, "proxy_remove_header_map_value", |mut caller: Caller<'_, ProxyState>,
                                                      map_type: i32,
                                                      key: i32,
                                                      key_len: i32|
     -> i32 {
        let Some(k) = read_mem(&mut caller, key, key_len) else { return STATUS_BAD_ARGUMENT; };
        header_set(&mut caller, map_type, &k, None)
    });

    imp!(linker, "proxy_replace_header_map_value", |mut caller: Caller<'_, ProxyState>,
                                                       map_type: i32,
                                                       key: i32,
                                                       key_len: i32,
                                                       val: i32,
                                                       val_len: i32|
     -> i32 {
        let (Some(k), Some(v)) = (read_mem(&mut caller, key, key_len), read_mem(&mut caller, val, val_len)) else {
            return STATUS_BAD_ARGUMENT;
        };
        header_set(&mut caller, map_type, &k, Some(&v))
    });

    imp!(linker, "proxy_add_header_map_value", |mut caller: Caller<'_, ProxyState>,
                                                   map_type: i32,
                                                   key: i32,
                                                   key_len: i32,
                                                   val: i32,
                                                   val_len: i32|
     -> i32 {
        let (Some(k), Some(v)) = (read_mem(&mut caller, key, key_len), read_mem(&mut caller, val, val_len)) else {
            return STATUS_BAD_ARGUMENT;
        };
        header_add(&mut caller, map_type, &k, &v)
    });

    imp!(linker, "proxy_send_local_response", |mut caller: Caller<'_, ProxyState>,
                                                  status: i32,
                                                  details: i32,
                                                  details_len: i32,
                                                  body: i32,
                                                  body_len: i32,
                                                  headers: i32,
                                                  headers_len: i32,
                                                  _grpc_status: i32|
     -> i32 {
        let (caps, hh) = host_caps_and_user(&caller);
        if caps & MW_CAP_RESPOND == 0 {
            return STATUS_BAD_ARGUMENT;
        }
        let _ = read_mem(&mut caller, details, details_len);
        let body_bytes = read_mem(&mut caller, body, body_len).unwrap_or_default();
        let header_bytes = read_mem(&mut caller, headers, headers_len).unwrap_or_default();
        let headers_parsed = parse_serialized_map(&header_bytes);
        let mut ctype: Vec<u8> = b"text/plain; charset=utf-8".to_vec();
        for (n, v) in &headers_parsed {
            if n.eq_ignore_ascii_case(b"content-type") {
                ctype = v.clone();
                break;
            }
        }
        let Ok(cctype) = CString::new(ctype) else { return STATUS_BAD_ARGUMENT; };
        let Some(host) = hh.get() else { return STATUS_INTERNAL_FAILURE; };
        let Some(cb) = host.req_respond else { return STATUS_INTERNAL_FAILURE; };
        let rc = unsafe {
            cb(
                host.user,
                status,
                cctype.as_ptr(),
                if body_bytes.is_empty() { std::ptr::null() } else { body_bytes.as_ptr() },
                body_bytes.len(),
            )
        };
        if rc != 0 {
            return STATUS_INTERNAL_FAILURE;
        }
        for (n, v) in &headers_parsed {
            if n.eq_ignore_ascii_case(b"content-type") {
                continue;
            }
            let (Ok(cn), Ok(cv)) = (CString::new(n.clone()), CString::new(v.clone())) else {
                continue;
            };
            if let Some(add) = host.req_response_header {
                unsafe { add(host.user, cn.as_ptr(), cv.as_ptr()); }
            }
        }
        caller.data_mut().responded = true;
        STATUS_OK
    });

    imp!(linker, "proxy_continue_stream", |_stream: i32| -> i32 { STATUS_OK });
    imp!(linker, "proxy_close_stream", |_stream: i32| -> i32 { STATUS_OK });
    imp!(linker, "proxy_done", || -> i32 { STATUS_OK });
    imp!(linker, "proxy_set_effective_context", |_ctx: i32| -> i32 { STATUS_OK });

    imp!(linker, "proxy_define_metric", |mut caller: Caller<'_, ProxyState>,
                                           metric_type: i32,
                                           name: i32,
                                           name_len: i32,
                                           out_id: i32|
     -> i32 {
        let Some(name_bytes) = read_mem(&mut caller, name, name_len) else {
            return STATUS_BAD_ARGUMENT;
        };
        let name = String::from_utf8_lossy(&name_bytes).into_owned();
        let id = {
            let d = caller.data_mut();
            d.metrics.push((name, metric_type as u32));
            (d.metrics.len() - 1) as u32
        };
        if write_u32(&mut caller, out_id, id) {
            STATUS_OK
        } else {
            STATUS_BAD_ARGUMENT
        }
    });

    imp!(linker, "proxy_get_metric", |mut caller: Caller<'_, ProxyState>, _id: i32, out: i32| -> i32 {
        if write_u64(&mut caller, out, 0) { STATUS_OK } else { STATUS_BAD_ARGUMENT }
    });

    imp!(linker, "proxy_record_metric", |caller: Caller<'_, ProxyState>, id: i32, value: i64| -> i32 {
        let (caps, hh) = host_caps_and_user(&caller);
        if caps & MW_CAP_METRICS == 0 { return STATUS_BAD_ARGUMENT; }
        let (name, mtype) = {
            let d = caller.data();
            match d.metrics.get(id.max(0) as usize) {
                Some((n, t)) => (n.clone(), *t),
                None => return STATUS_NOT_FOUND,
            }
        };
        let Ok(cname) = CString::new(name) else { return STATUS_BAD_ARGUMENT; };
        let Some(host) = hh.get() else { return STATUS_INTERNAL_FAILURE; };
        let rc = unsafe {
            match mtype {
                1 => host.metric_set.map(|cb| cb(host.user, cname.as_ptr(), value as f64)),
                2 => host.metric_observe.map(|cb| cb(host.user, cname.as_ptr(), value as f64)),
                _ => host.metric_add.map(|cb| cb(host.user, cname.as_ptr(), value as f64)),
            }
        };
        match rc {
            Some(0) => STATUS_OK,
            Some(_) => STATUS_BAD_ARGUMENT,
            None => STATUS_INTERNAL_FAILURE,
        }
    });

    imp!(linker, "proxy_increment_metric", |caller: Caller<'_, ProxyState>, id: i32, offset: i64| -> i32 {
        let (caps, hh) = host_caps_and_user(&caller);
        if caps & MW_CAP_METRICS == 0 { return STATUS_BAD_ARGUMENT; }
        let (name, mtype) = {
            let d = caller.data();
            match d.metrics.get(id.max(0) as usize) {
                Some((n, t)) => (n.clone(), *t),
                None => return STATUS_NOT_FOUND,
            }
        };
        let Ok(cname) = CString::new(name) else { return STATUS_BAD_ARGUMENT; };
        let Some(host) = hh.get() else { return STATUS_INTERNAL_FAILURE; };
        let rc = unsafe {
            match mtype {
                1 => host.metric_set.map(|cb| cb(host.user, cname.as_ptr(), offset as f64)),
                2 => host.metric_observe.map(|cb| cb(host.user, cname.as_ptr(), offset as f64)),
                _ => host.metric_add.map(|cb| cb(host.user, cname.as_ptr(), offset as f64)),
            }
        };
        match rc {
            Some(0) => STATUS_OK,
            Some(_) => STATUS_BAD_ARGUMENT,
            None => STATUS_INTERNAL_FAILURE,
        }
    });

    // Fail-closed stubs for Envoy-only hostcalls.
    imp!(linker, "proxy_get_property", |_path: i32, _plen: i32, _data: i32, _size: i32| -> i32 { STATUS_INTERNAL_FAILURE });
    imp!(linker, "proxy_set_property", |_path: i32, _plen: i32, _val: i32, _vlen: i32| -> i32 { STATUS_INTERNAL_FAILURE });
    imp!(linker, "proxy_get_shared_data", |_k: i32, _kl: i32, _d: i32, _s: i32, _cas: i32| -> i32 { STATUS_NOT_FOUND });
    imp!(linker, "proxy_set_shared_data", |_k: i32, _kl: i32, _v: i32, _vl: i32, _cas: i32| -> i32 { STATUS_INTERNAL_FAILURE });
    imp!(linker, "proxy_register_shared_queue", |_n: i32, _nl: i32, _id: i32| -> i32 { STATUS_INTERNAL_FAILURE });
    imp!(linker, "proxy_resolve_shared_queue", |_vm: i32, _vml: i32, _n: i32, _nl: i32, _id: i32| -> i32 { STATUS_NOT_FOUND });
    imp!(linker, "proxy_dequeue_shared_queue", |_id: i32, _d: i32, _s: i32| -> i32 { STATUS_NOT_FOUND });
    imp!(linker, "proxy_enqueue_shared_queue", |_id: i32, _v: i32, _vl: i32| -> i32 { STATUS_INTERNAL_FAILURE });
    imp!(linker, "proxy_http_call", |_a: i32, _al: i32, _h: i32, _hl: i32, _b: i32, _bl: i32, _t: i32, _tl: i32, _to: i32, _tok: i32| -> i32 { STATUS_INTERNAL_FAILURE });
    imp!(linker, "proxy_grpc_call", |_a: i32, _al: i32, _s: i32, _sl: i32, _m: i32, _ml: i32, _h: i32, _hl: i32, _b: i32, _bl: i32, _to: i32, _id: i32| -> i32 { STATUS_INTERNAL_FAILURE });
    imp!(linker, "proxy_grpc_stream", |_a: i32, _al: i32, _s: i32, _sl: i32, _m: i32, _ml: i32, _h: i32, _hl: i32, _id: i32| -> i32 { STATUS_INTERNAL_FAILURE });
    imp!(linker, "proxy_grpc_send", |_id: i32, _m: i32, _ml: i32, _end: i32| -> i32 { STATUS_INTERNAL_FAILURE });
    imp!(linker, "proxy_grpc_cancel", |_id: i32| -> i32 { STATUS_INTERNAL_FAILURE });
    imp!(linker, "proxy_grpc_close", |_id: i32| -> i32 { STATUS_INTERNAL_FAILURE });
    imp!(linker, "proxy_get_status", |_c: i32, _m: i32, _ml: i32| -> i32 { STATUS_INTERNAL_FAILURE });
    imp!(linker, "proxy_call_foreign_function", |_n: i32, _nl: i32, _a: i32, _al: i32, _r: i32, _rl: i32| -> i32 { STATUS_INTERNAL_FAILURE });

    let _ = STATUS_OK;
    let _ = Extern::Func as fn(_) -> Extern;
    Ok(())
}

fn make_proxy_store(
    engine: &Engine,
    caps: u32,
    max_pages: u32,
) -> Store<ProxyState> {
    let bytes = (max_pages as usize).saturating_mul(65536);
    let limits = StoreLimitsBuilder::new()
        .memory_size(bytes)
        .table_elements(65_536)
        .build();
    let state = ProxyState {
        host: HostHandle(0),
        caps,
        limits,
        metrics: Vec::new(),
        responded: false,
        ctx_active: false,
    };
    let mut store = Store::new(engine, state);
    store.limiter(|s| &mut s.limits);
    store
}

pub fn load_proxy(
    rt: &crate::MwRuntime,
    path: &str,
    bytes: &[u8],
    max_pages: u32,
    timeout_ms: u32,
) -> Result<ProxyModule, String> {
    if bytes.len() < 8 || &bytes[0..4] != b"\0asm" {
        return Err(format!("Proxy-Wasm module '{path}' is not a core WebAssembly module"));
    }
    let module = Module::new(&rt.inner.engine, bytes)
        .map_err(|e| format!("Proxy-Wasm module compile failed for '{path}': {e}"))?;
    let mut hooks = 0u32;
    for exp in module.exports() {
        match exp.name() {
            "proxy_on_request_headers" => hooks |= MW_HOOK_REQ_HEADERS,
            "proxy_on_request_body" => hooks |= MW_HOOK_REQ_BODY,
            "proxy_on_response_headers" => hooks |= MW_HOOK_RESP_HEADERS,
            "proxy_on_response_body" => hooks |= MW_HOOK_RESP_BODY,
            "proxy_on_log" => hooks |= MW_HOOK_RESP_END,
            _ => {}
        }
    }
    if hooks & (MW_HOOK_REQ_HEADERS | MW_HOOK_REQ_BODY | MW_HOOK_RESP_HEADERS | MW_HOOK_RESP_BODY) == 0 {
        return Err(format!(
            "Proxy-Wasm module '{path}' exports no HTTP filter hooks"
        ));
    }
    Ok(ProxyModule {
        module,
        timeout_ms: timeout_ms.max(1),
        max_pages: max_pages.clamp(1, 1024),
        hooks,
    })
}

fn opt_call_i32_i32_void(
    store: &mut Store<ProxyState>,
    inst: &Instance,
    name: &str,
    a: i32,
    b: i32,
) -> Result<(), String> {
    let Some(func) = inst.get_func(&mut *store, name) else {
        return Ok(());
    };
    let Ok(typed) = func.typed::<(i32, i32), ()>(&*store) else {
        return Ok(());
    };
    typed
        .call(&mut *store, (a, b))
        .map_err(|e| format!("{name} trap: {e}"))
}

fn opt_call_i32_void(
    store: &mut Store<ProxyState>,
    inst: &Instance,
    name: &str,
    a: i32,
) -> Result<(), String> {
    let Some(func) = inst.get_func(&mut *store, name) else {
        return Ok(());
    };
    let Ok(typed) = func.typed::<(i32,), ()>(&*store) else {
        return Ok(());
    };
    typed
        .call(&mut *store, (a,))
        .map_err(|e| format!("{name} trap: {e}"))
}

fn opt_call_i32_i32_i32(
    store: &mut Store<ProxyState>,
    inst: &Instance,
    name: &str,
    a: i32,
    b: i32,
) -> Result<(), String> {
    let Some(func) = inst.get_func(&mut *store, name) else {
        return Ok(());
    };
    let Ok(typed) = func.typed::<(i32, i32), i32>(&*store) else {
        return Ok(());
    };
    typed
        .call(&mut *store, (a, b))
        .map_err(|e| format!("{name} trap: {e}"))?;
    Ok(())
}

fn opt_call_configure(store: &mut Store<ProxyState>, inst: &Instance) -> Result<(), String> {
    let Some(func) = inst.get_func(&mut *store, "proxy_on_configure") else {
        return Ok(());
    };
    let Ok(typed) = func.typed::<(i32,), i32>(&*store) else {
        return Ok(());
    };
    let _ = typed
        .call(&mut *store, (0,))
        .map_err(|e| format!("proxy_on_configure trap: {e}"))?;
    Ok(())
}

fn call_headers_hook(
    store: &mut Store<ProxyState>,
    inst: &Instance,
    name: &str,
    num_headers: i32,
) -> Result<Option<i32>, String> {
    let Some(func) = inst.get_func(&mut *store, name) else {
        return Ok(None);
    };
    let typed = func
        .typed::<(i32, i32), i32>(&*store)
        .map_err(|e| format!("{name} signature mismatch: {e}"))?;
    let ret = typed
        .call(&mut *store, (2, num_headers))
        .map_err(|e| format!("{name} trap: {e}"))?;
    Ok(Some(ret))
}

fn call_body_hook(
    store: &mut Store<ProxyState>,
    inst: &Instance,
    name: &str,
    len: i32,
    end: bool,
) -> Result<Option<i32>, String> {
    let Some(func) = inst.get_func(&mut *store, name) else {
        return Ok(None);
    };
    let typed = func
        .typed::<(i32, i32, i32), i32>(&*store)
        .map_err(|e| format!("{name} signature mismatch: {e}"))?;
    let ret = typed
        .call(&mut *store, (2, len, if end { 1 } else { 0 }))
        .map_err(|e| format!("{name} trap: {e}"))?;
    Ok(Some(ret))
}

impl ProxyPool {
    pub fn new(
        rt: &Arc<RuntimeInner>,
        module: &ProxyModule,
        caps: u32,
        max_instances: usize,
        fuel: u64,
    ) -> Result<Self, String> {
        let pool = Self {
            rt: rt.clone(),
            module: module.module.clone(),
            timeout_ms: module.timeout_ms,
            max_pages: module.max_pages,
            fuel,
            caps,
            max_instances,
            hooks: module.hooks,
            state: Mutex::new(ProxyPoolState {
                slots: Vec::new(),
                created: 0,
            }),
        };
        let slot = pool.new_slot()?;
        {
            let mut st = pool.state.lock().unwrap();
            st.slots.push(slot);
            st.created = 1;
        }
        Ok(pool)
    }

    fn new_slot(&self) -> Result<ProxySlot, String> {
        let mut store = make_proxy_store(&self.rt.engine, self.caps, self.max_pages);
        store
            .set_fuel(1_000_000_000)
            .map_err(|e| format!("Proxy-Wasm fuel setup failed: {e}"))?;
        let mut linker: Linker<ProxyState> = Linker::new(&self.rt.engine);
        add_imports(&mut linker)?;
        let inst = linker
            .instantiate(&mut store, &self.module)
            .map_err(|e| format!("Proxy-Wasm instantiation failed: {e}"))?;
        opt_call_i32_i32_void(&mut store, &inst, "proxy_on_context_create", 1, 0)?;
        opt_call_configure(&mut store, &inst)?;
        opt_call_i32_i32_i32(&mut store, &inst, "proxy_on_vm_start", 1, 0)?;
        Ok(ProxySlot { store, instance: inst })
    }

    fn acquire(&self) -> Result<ProxySlot, String> {
        let mut st = self.state.lock().unwrap();
        if let Some(slot) = st.slots.pop() {
            return Ok(slot);
        }
        if st.created >= self.max_instances {
            return Err("Proxy-Wasm instance pool exhausted".into());
        }
        st.created += 1;
        drop(st);
        match self.new_slot() {
            Ok(slot) => Ok(slot),
            Err(e) => {
                let mut st = self.state.lock().unwrap();
                st.created = st.created.saturating_sub(1);
                Err(e)
            }
        }
    }

    fn release(&self, slot: ProxySlot) {
        self.state.lock().unwrap().slots.push(slot);
    }

    fn discard(&self) {
        let mut st = self.state.lock().unwrap();
        st.created = st.created.saturating_sub(1);
    }

    fn prepare(&self, slot: &mut ProxySlot, host: HostHandle) -> Result<(), String> {
        let d = slot.store.data_mut();
        d.host = host;
        d.caps = self.caps;
        slot.store
            .set_fuel(self.fuel)
            .map_err(|e| format!("Proxy-Wasm fuel setup failed: {e}"))?;
        Ok(())
    }

    pub fn hooks(&self) -> u32 {
        self.hooks
    }

    fn finish_unit(
        &self,
        slot: ProxySlot,
        r: Result<(i32, u32), String>,
    ) -> Result<(i32, u32), String> {
        match r {
            Ok(v) => {
                self.release(slot);
                Ok(v)
            }
            Err(e) => {
                self.discard();
                Err(e)
            }
        }
    }

    fn finish_chunk(
        &self,
        slot: ProxySlot,
        r: Result<(i32, u32, Option<Vec<u8>>), String>,
    ) -> Result<(i32, u32, Option<Vec<u8>>), String> {
        match r {
            Ok(v) => {
                self.release(slot);
                Ok(v)
            }
            Err(e) => {
                self.discard();
                Err(e)
            }
        }
    }

    pub fn call_request_headers(&self, host: HostHandle) -> Result<(i32, u32), String> {
        let mut slot = self.acquire()?;
        self.prepare(&mut slot, host)?;
        let r = (|| -> Result<(i32, u32), String> {
            let store = &mut slot.store;
            let instance = slot.instance;
            if !store.data().ctx_active {
                opt_call_i32_i32_void(store, &instance, "proxy_on_context_create", 2, 1)?;
                store.data_mut().ctx_active = true;
                store.data_mut().responded = false;
            }
            let num = match host.get() {
                Some(h) => h
                    .req_header_count
                    .map(|cb| unsafe { cb(h.user) })
                    .unwrap_or(0)
                    .max(0),
                None => 0,
            };
            let ret = call_headers_hook(store, &instance, "proxy_on_request_headers", num)?;
            match ret {
                None => Ok((1i32, MW_FLOW_CONTINUE)),
                Some(r) => {
                    let responded = store.data().responded;
                    let flow = map_status_to_flow(r, responded)?;
                    Ok((0i32, flow))
                }
            }
        })();
        self.finish_unit(slot, r)
    }

    pub fn call_request_body(
        &self,
        host: HostHandle,
        data: &[u8],
        end: bool,
    ) -> Result<(i32, u32, Option<Vec<u8>>), String> {
        let mut slot = self.acquire()?;
        self.prepare(&mut slot, host)?;
        let len = data.len() as i32;
        let r = (|| -> Result<(i32, u32, Option<Vec<u8>>), String> {
            let store = &mut slot.store;
            let instance = slot.instance;
            if !store.data().ctx_active {
                opt_call_i32_i32_void(store, &instance, "proxy_on_context_create", 2, 1)?;
                store.data_mut().ctx_active = true;
                store.data_mut().responded = false;
            }
            let ret = call_body_hook(store, &instance, "proxy_on_request_body", len, end)?;
            match ret {
                None => Ok((1i32, MW_FLOW_CONTINUE, None)),
                Some(r) => {
                    let responded = store.data().responded;
                    let flow = body_status_to_flow(r, responded)?;
                    Ok((0i32, flow, None))
                }
            }
        })();
        self.finish_chunk(slot, r)
    }

    pub fn call_response_headers(&self, host: HostHandle) -> Result<(i32, u32), String> {
        let mut slot = self.acquire()?;
        self.prepare(&mut slot, host)?;
        let r = (|| -> Result<(i32, u32), String> {
            let store = &mut slot.store;
            let instance = slot.instance;
            if !store.data().ctx_active {
                opt_call_i32_i32_void(store, &instance, "proxy_on_context_create", 2, 1)?;
                store.data_mut().ctx_active = true;
            }
            store.data_mut().responded = false;
            let ret = call_headers_hook(store, &instance, "proxy_on_response_headers", 0)?;
            match ret {
                None => Ok((1i32, MW_FLOW_CONTINUE)),
                Some(r) => {
                    let responded = store.data().responded;
                    let flow = map_status_to_flow(r, responded)?;
                    Ok((0i32, flow))
                }
            }
        })();
        self.finish_unit(slot, r)
    }

    pub fn call_response_body(
        &self,
        host: HostHandle,
        data: &[u8],
        end: bool,
    ) -> Result<(i32, u32, Option<Vec<u8>>), String> {
        let mut slot = self.acquire()?;
        self.prepare(&mut slot, host)?;
        let len = data.len() as i32;
        let r = (|| -> Result<(i32, u32, Option<Vec<u8>>), String> {
            let store = &mut slot.store;
            let instance = slot.instance;
            if !store.data().ctx_active {
                opt_call_i32_i32_void(store, &instance, "proxy_on_context_create", 2, 1)?;
                store.data_mut().ctx_active = true;
                store.data_mut().responded = false;
            }
            let ret = call_body_hook(store, &instance, "proxy_on_response_body", len, end)?;
            match ret {
                None => Ok((1i32, MW_FLOW_CONTINUE, None)),
                Some(r) => {
                    let responded = store.data().responded;
                    let flow = body_status_to_flow(r, responded)?;
                    Ok((0i32, flow, None))
                }
            }
        })();
        self.finish_chunk(slot, r)
    }

    pub fn call_response_end(&self, _host: HostHandle) -> Result<(i32, u32), String> {
        let mut slot = self.acquire()?;
        let r = (|| -> Result<(i32, u32), String> {
            let store = &mut slot.store;
            let instance = slot.instance;
            if store.data().ctx_active {
                opt_call_i32_void(store, &instance, "proxy_on_log", 2)?;
                opt_call_i32_void(store, &instance, "proxy_on_delete", 2)?;
                store.data_mut().ctx_active = false;
                store.data_mut().responded = false;
            }
            Ok((0, MW_FLOW_CONTINUE))
        })();
        self.finish_unit(slot, r)
    }
}

// Suppress dead-code warnings for fields used by the C ABI contract.
#[allow(dead_code)]
fn _keep_symbols() {
    let _ = MW_CAP_KV;
    let _ = MW_CAP_RESP_HDR;
    let _ = MW_HOOK_RESP_HEADERS;
    let _ = MW_HOOK_RESP_END;
    let _ = MW_FLOW_MODIFIED;
    let _ = STATUS_BAD_ARGUMENT;
    let _ = std::mem::size_of::<TypedFunc<(), ()>>();
    let _ = std::mem::size_of::<MwHost>();
}
