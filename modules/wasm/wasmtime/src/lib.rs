//! Optional wasmtime/WASI 0.3 Component Model and Proxy-Wasm host helper for
//! Arremon's `wasm` native module. The C module dlopens this cdylib only when a
//! component/Proxy-Wasm filter is configured, so core and default module
//! builds never depend on wasmtime.

#![allow(clippy::missing_safety_doc)]

mod component_host;
mod proxy_host;

use std::ffi::{c_char, c_void, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

pub use component_host::*;
pub use proxy_host::*;

pub const MW_ABI_VERSION: u32 = 1;

pub const MW_FLOW_CONTINUE: u32 = 0;
pub const MW_FLOW_MODIFIED: u32 = 1;
pub const MW_FLOW_DENY: u32 = 2;
pub const MW_FLOW_ERROR: u32 = 3;

pub const MW_CAP_LOG: u32 = 1 << 0;
pub const MW_CAP_REQ_HDR: u32 = 1 << 1;
pub const MW_CAP_REQ_BODY: u32 = 1 << 2;
pub const MW_CAP_RESP_HDR: u32 = 1 << 3;
pub const MW_CAP_RESP_BODY: u32 = 1 << 4;
pub const MW_CAP_KV: u32 = 1 << 5;
pub const MW_CAP_TIME: u32 = 1 << 6;
pub const MW_CAP_RESPOND: u32 = 1 << 7;
pub const MW_CAP_METRICS: u32 = 1 << 8;
pub const MW_CAP_ASYNC: u32 = 1 << 9;

pub const MW_HOOK_REQ_HEADERS: u32 = 1 << 0;
pub const MW_HOOK_REQ_BODY: u32 = 1 << 1;
pub const MW_HOOK_RESP_HEADERS: u32 = 1 << 2;
pub const MW_HOOK_RESP_BODY: u32 = 1 << 3;
pub const MW_HOOK_RESP_END: u32 = 1 << 4;

pub const MW_BACKEND_COMPONENT: u32 = 1;
pub const MW_BACKEND_PROXY_WASM: u32 = 2;

/// Mirrors `MwHost` in `modules/wasm/wasmtime_api.h`. All callbacks are
/// invoked synchronously during a guest call on the same thread; lifetime of
/// `user` and returned pointers is guaranteed by the C module for that call.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MwHost {
    pub size: u32,
    pub version: u32,
    pub user: *mut c_void,

    pub log: Option<unsafe extern "C" fn(*mut c_void, u32, *const c_char)>,

    pub req_header_count: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
    pub req_header_at: Option<
        unsafe extern "C" fn(
            *mut c_void,
            u32,
            *mut *const c_char,
            *mut usize,
            *mut *const c_char,
            *mut usize,
        ) -> i32,
    >,
    pub req_header_get: Option<
        unsafe extern "C" fn(
            *mut c_void,
            *const c_char,
            *mut c_char,
            usize,
            *mut usize,
        ) -> i32,
    >,
    pub req_header_set:
        Option<unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> i32>,
    pub req_header_add:
        Option<unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> i32>,
    pub req_header_remove:
        Option<unsafe extern "C" fn(*mut c_void, *const c_char) -> i32>,
    pub req_set_path: Option<unsafe extern "C" fn(*mut c_void, *const c_char) -> i32>,
    pub req_meta:
        Option<unsafe extern "C" fn(*mut c_void, *const c_char) -> *const c_char>,
    pub req_is_tls: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
    pub req_body:
        Option<unsafe extern "C" fn(*mut c_void, *mut *const u8, *mut usize) -> i32>,
    pub req_respond: Option<
        unsafe extern "C" fn(*mut c_void, i32, *const c_char, *const u8, usize) -> i32,
    >,
    pub req_response_header:
        Option<unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> i32>,

    pub resp_status: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
    pub resp_set_status: Option<unsafe extern "C" fn(*mut c_void, i32)>,
    pub resp_header_get: Option<
        unsafe extern "C" fn(
            *mut c_void,
            *const c_char,
            *mut c_char,
            usize,
            *mut usize,
        ) -> i32,
    >,
    pub resp_header_set:
        Option<unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> i32>,
    pub resp_header_add:
        Option<unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> i32>,
    pub resp_header_remove:
        Option<unsafe extern "C" fn(*mut c_void, *const c_char) -> i32>,
    pub resp_body:
        Option<unsafe extern "C" fn(*mut c_void, *mut *const u8, *mut usize) -> i32>,
    pub resp_body_set:
        Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> i32>,

    pub mono_ms: Option<unsafe extern "C" fn(*mut c_void) -> u64>,

    pub kv_get: Option<
        unsafe extern "C" fn(
            *mut c_void,
            *const c_char,
            *const c_char,
            *mut u8,
            usize,
            *mut usize,
        ) -> i32,
    >,
    pub kv_set: Option<
        unsafe extern "C" fn(
            *mut c_void,
            *const c_char,
            *const c_char,
            *const u8,
            usize,
            u32,
        ) -> i32,
    >,
    pub kv_delete:
        Option<unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> i32>,
    pub kv_incr: Option<
        unsafe extern "C" fn(
            *mut c_void,
            *const c_char,
            *const c_char,
            i64,
            *mut i64,
        ) -> i32,
    >,

    pub metric_add: Option<unsafe extern "C" fn(*mut c_void, *const c_char, f64) -> i32>,
    pub metric_set: Option<unsafe extern "C" fn(*mut c_void, *const c_char, f64) -> i32>,
    pub metric_observe: Option<unsafe extern "C" fn(*mut c_void, *const c_char, f64) -> i32>,

    pub chunk_get:
        Option<unsafe extern "C" fn(*mut c_void, *mut *const u8, *mut usize) -> i32>,
    pub chunk_set: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> i32>,
}

/// Host callback table reference stored as an integer so wasmtime's Store
/// state stays `Send`. Valid only for the duration of the synchronous call.
#[derive(Clone, Copy)]
pub struct HostHandle(pub usize);

impl HostHandle {
    pub fn new(host: *mut MwHost) -> Self {
        Self(host as usize)
    }
    pub fn get(&self) -> Option<&MwHost> {
        if self.0 == 0 {
            None
        } else {
            Some(unsafe { &*(self.0 as *const MwHost) })
        }
    }
    pub fn user(&self) -> *mut c_void {
        self.get().map(|h| h.user).unwrap_or(std::ptr::null_mut())
    }
}

pub struct RuntimeInner {
    pub engine: wasmtime::Engine,
    pub tokio: tokio::runtime::Runtime,
}

impl RuntimeInner {
    pub fn block_on<F: std::future::Future>(&self, fut: F) -> F::Output {
        self.tokio.block_on(fut)
    }
}

pub struct MwRuntime {
    pub inner: Arc<RuntimeInner>,
}

pub struct MwModule {
    pub runtime: Arc<RuntimeInner>,
    pub kind: ModuleKind,
}

pub enum ModuleKind {
    Component(component_host::ComponentModule),
    Proxy(proxy_host::ProxyModule),
}

pub enum InstanceKind {
    Component(component_host::ComponentPool),
    Proxy(proxy_host::ProxyPool),
}

pub struct MwInstance {
    pub kind: InstanceKind,
}

fn write_err(err: *mut c_char, errlen: usize, msg: &str) {
    if err.is_null() || errlen == 0 {
        return;
    }
    let bytes = msg.as_bytes();
    let n = bytes.len().min(errlen - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, err, n);
        *err.add(n) = 0;
    }
}

fn ffi_guard<T>(err: *mut c_char, errlen: usize, default: T, f: impl FnOnce() -> Result<T, String>) -> T {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            write_err(err, errlen, &e);
            default
        }
        Err(_) => {
            write_err(err, errlen, "wasmtime helper internal panic");
            default
        }
    }
}

pub fn cstr_to_string(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    Some(unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
}

pub fn cstr_bytes(p: *const c_char) -> Option<Vec<u8>> {
    if p.is_null() {
        return None;
    }
    Some(unsafe { CStr::from_ptr(p) }.to_bytes().to_vec())
}

pub fn read_guest_bytes(p: *const u8, len: usize) -> Vec<u8> {
    if p.is_null() || len == 0 {
        Vec::new()
    } else if len > 64 * 1024 * 1024 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(p, len).to_vec() }
    }
}

pub fn host_flow_to_u32(flow: i32) -> i32 {
    flow
}

#[no_mangle]
pub extern "C" fn mw_abi_version() -> u32 {
    MW_ABI_VERSION
}

#[no_mangle]
pub extern "C" fn mw_runtime_new(err: *mut c_char, errlen: usize) -> *mut MwRuntime {
    ffi_guard(err, errlen, std::ptr::null_mut(), || {
        let rt = RuntimeInner::new()?;
        Ok(Box::into_raw(Box::new(MwRuntime {
            inner: Arc::new(rt),
        })))
    })
}

#[no_mangle]
pub unsafe extern "C" fn mw_runtime_free(rt: *mut MwRuntime) {
    if !rt.is_null() {
        drop(Box::from_raw(rt));
    }
}

#[no_mangle]
pub unsafe extern "C" fn mw_module_load(
    rt: *mut MwRuntime,
    path: *const c_char,
    bytes: *const u8,
    len: usize,
    backend: u32,
    max_pages: u32,
    timeout_ms: u32,
    cache_dir: *const c_char,
    err: *mut c_char,
    errlen: usize,
) -> *mut MwModule {
    if rt.is_null() {
        write_err(err, errlen, "null wasmtime runtime");
        return std::ptr::null_mut();
    }
    let rt_ref = &*rt;
    ffi_guard(err, errlen, std::ptr::null_mut(), || {
        let path = cstr_to_string(path).unwrap_or_default();
        let cache_dir = cstr_to_string(cache_dir).unwrap_or_default();
        if bytes.is_null() || len == 0 {
            return Err("empty wasm module bytes".into());
        }
        let bytes = read_guest_bytes(bytes, len);
        let kind = match backend {
            MW_BACKEND_COMPONENT => ModuleKind::Component(component_host::load_component(
                rt_ref,
                &path,
                &bytes,
                max_pages,
                timeout_ms,
                &cache_dir,
            )?),
            MW_BACKEND_PROXY_WASM => ModuleKind::Proxy(proxy_host::load_proxy(
                rt_ref,
                &path,
                &bytes,
                max_pages,
                timeout_ms,
            )?),
            _ => return Err("unknown wasm backend".into()),
        };
        Ok(Box::into_raw(Box::new(MwModule {
            runtime: rt_ref.inner.clone(),
            kind,
        })))
    })
}

#[no_mangle]
pub unsafe extern "C" fn mw_module_free(m: *mut MwModule) {
    if !m.is_null() {
        drop(Box::from_raw(m));
    }
}

#[no_mangle]
pub unsafe extern "C" fn mw_module_hooks(m: *const MwModule) -> u32 {
    if m.is_null() {
        return 0;
    }
    match &(*m).kind {
        ModuleKind::Component(c) => c.hooks,
        ModuleKind::Proxy(p) => p.hooks,
    }
}

#[no_mangle]
pub unsafe extern "C" fn mw_instance_new(
    m: *mut MwModule,
    caps: u32,
    max_instances: u32,
    fuel: u32,
    err: *mut c_char,
    errlen: usize,
) -> *mut MwInstance {
    if m.is_null() {
        write_err(err, errlen, "null wasm module");
        return std::ptr::null_mut();
    }
    let m_ref = &*m;
    ffi_guard(err, errlen, std::ptr::null_mut(), || {
        let max_instances = max_instances.clamp(1, 64) as usize;
        let fuel = fuel.max(1) as u64;
        let kind = match &m_ref.kind {
            ModuleKind::Component(c) => InstanceKind::Component(component_host::ComponentPool::new(
                &m_ref.runtime,
                c,
                caps,
                max_instances,
                fuel,
            )?),
            ModuleKind::Proxy(p) => InstanceKind::Proxy(proxy_host::ProxyPool::new(
                &m_ref.runtime,
                p,
                caps,
                max_instances,
                fuel,
            )?),
        };
        Ok(Box::into_raw(Box::new(MwInstance { kind })))
    })
}

#[no_mangle]
pub unsafe extern "C" fn mw_instance_free(inst: *mut MwInstance) {
    if !inst.is_null() {
        drop(Box::from_raw(inst));
    }
}

fn ensure_instance(inst: *mut MwInstance) -> Result<&'static MwInstance, String> {
    if inst.is_null() {
        Err("null wasm instance".into())
    } else {
        unsafe { Ok(&*inst) }
    }
}

#[no_mangle]
pub unsafe extern "C" fn mw_call_request_headers(
    inst: *mut MwInstance,
    host: *mut MwHost,
    flow: *mut i32,
    err: *mut c_char,
    errlen: usize,
) -> i32 {
    ffi_guard(err, errlen, -1, || {
        let inst = ensure_instance(inst)?;
        let h = HostHandle::new(host);
        let (rc, f) = match &inst.kind {
            InstanceKind::Component(c) => c.call_request_headers(h)?,
            InstanceKind::Proxy(p) => p.call_request_headers(h)?,
        };
        if flow.is_null() { return Err("null flow pointer".into()); }
        *flow = f as i32;
        Ok(rc)
    })
}

#[no_mangle]
pub unsafe extern "C" fn mw_call_request_body(
    inst: *mut MwInstance,
    host: *mut MwHost,
    data: *const u8,
    len: usize,
    end: i32,
    flow: *mut i32,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
    err: *mut c_char,
    errlen: usize,
) -> i32 {
    ffi_guard(err, errlen, -1, || {
        let inst = ensure_instance(inst)?;
        let h = HostHandle::new(host);
        let input = read_guest_bytes(data, len);
        let (rc, f, replacement) = match &inst.kind {
            InstanceKind::Component(c) => c.call_request_body(h, &input, end != 0)?,
            InstanceKind::Proxy(p) => p.call_request_body(h, &input, end != 0)?,
        };
        if flow.is_null() || out_len.is_null() { return Err("null output pointer".into()); }
        *flow = f as i32;
        *out_len = 0;
        if let Some(rep) = replacement {
            if rep.len() > input.len() {
                return Err("streaming guest replacement exceeded input length".into());
            }
            if rep.len() > out_cap {
                return Err("streaming guest replacement buffer too small".into());
            }
            if !rep.is_empty() {
                if out.is_null() { return Err("null replacement buffer".into()); }
                std::ptr::copy_nonoverlapping(rep.as_ptr(), out, rep.len());
            }
            *out_len = rep.len();
        }
        Ok(rc)
    })
}

#[no_mangle]
pub unsafe extern "C" fn mw_call_response_headers(
    inst: *mut MwInstance,
    host: *mut MwHost,
    flow: *mut i32,
    err: *mut c_char,
    errlen: usize,
) -> i32 {
    ffi_guard(err, errlen, -1, || {
        let inst = ensure_instance(inst)?;
        let h = HostHandle::new(host);
        let (rc, f) = match &inst.kind {
            InstanceKind::Component(c) => c.call_response_headers(h)?,
            InstanceKind::Proxy(p) => p.call_response_headers(h)?,
        };
        if flow.is_null() { return Err("null flow pointer".into()); }
        *flow = f as i32;
        Ok(rc)
    })
}

#[no_mangle]
pub unsafe extern "C" fn mw_call_response_body(
    inst: *mut MwInstance,
    host: *mut MwHost,
    data: *const u8,
    len: usize,
    end: i32,
    flow: *mut i32,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
    err: *mut c_char,
    errlen: usize,
) -> i32 {
    ffi_guard(err, errlen, -1, || {
        let inst = ensure_instance(inst)?;
        let h = HostHandle::new(host);
        let input = read_guest_bytes(data, len);
        let (rc, f, replacement) = match &inst.kind {
            InstanceKind::Component(c) => c.call_response_body(h, &input, end != 0)?,
            InstanceKind::Proxy(p) => p.call_response_body(h, &input, end != 0)?,
        };
        if flow.is_null() || out_len.is_null() { return Err("null output pointer".into()); }
        *flow = f as i32;
        *out_len = 0;
        if let Some(rep) = replacement {
            if rep.len() > input.len() {
                return Err("streaming guest replacement exceeded input length".into());
            }
            if rep.len() > out_cap {
                return Err("streaming guest replacement buffer too small".into());
            }
            if !rep.is_empty() {
                if out.is_null() { return Err("null replacement buffer".into()); }
                std::ptr::copy_nonoverlapping(rep.as_ptr(), out, rep.len());
            }
            *out_len = rep.len();
        }
        Ok(rc)
    })
}

#[no_mangle]
pub unsafe extern "C" fn mw_call_response_end(
    inst: *mut MwInstance,
    host: *mut MwHost,
    status: i32,
    bytes: u64,
    latency_us: u64,
    flow: *mut i32,
    err: *mut c_char,
    errlen: usize,
) -> i32 {
    ffi_guard(err, errlen, -1, || {
        let inst = ensure_instance(inst)?;
        let h = HostHandle::new(host);
        let (rc, f) = match &inst.kind {
            InstanceKind::Component(c) => c.call_response_end(h, status, bytes, latency_us)?,
            InstanceKind::Proxy(p) => p.call_response_end(h)?,
        };
        if flow.is_null() { return Err("null flow pointer".into()); }
        *flow = f as i32;
        Ok(rc)
    })
}

impl RuntimeInner {
    fn new() -> Result<Self, String> {
        let mut config = wasmtime::Config::new();
        config.wasm_component_model_async(true);
        config.consume_fuel(true);
        config.max_wasm_stack(512 * 1024);
        let engine = wasmtime::Engine::new(&config).map_err(|e| format!("wasmtime engine init: {e}"))?;
        let tokio = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_time()
            .build()
            .map_err(|e| format!("tokio runtime init: {e}"))?;
        Ok(Self { engine, tokio })
    }
}
