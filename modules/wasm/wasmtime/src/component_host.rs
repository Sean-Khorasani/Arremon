//! WASI 0.3 / Component Model host implementation for `arremon:filter@1.0.0`.
//! Components are compiled/cached as `.cwasm`, instantiated into a bounded
//! per-site pool, and invoked through async component exports. Request hooks
//! run on the host worker pool via the C module's paused-request snapshot, so
//! async guest futures (including `wait-ms`) never block the event loop.

use std::ffi::{c_char, CString};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sha2::{Digest, Sha256};
use wasmtime::component::{bindgen, Accessor, Component, HasData, Linker, ResourceTable};
use wasmtime::{Engine, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

use crate::{
    HostHandle, MwHost, RuntimeInner, MW_CAP_ASYNC, MW_CAP_KV, MW_CAP_LOG, MW_CAP_METRICS,
    MW_CAP_REQ_BODY, MW_CAP_REQ_HDR, MW_CAP_RESPOND, MW_CAP_RESP_BODY, MW_CAP_RESP_HDR,
    MW_CAP_TIME, MW_HOOK_REQ_BODY, MW_HOOK_REQ_HEADERS, MW_HOOK_RESP_BODY,
    MW_HOOK_RESP_END, MW_HOOK_RESP_HEADERS,
};

bindgen!({
    path: "../../../sdk/wit",
    world: "arremon-filter",
    imports: { default: async },
    exports: { default: async },
});

pub struct HostState {
    wasi: WasiCtx,
    table: ResourceTable,
    limits: StoreLimits,
    host: HostHandle,
    caps: u32,
}

impl WasiView for HostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

pub struct HostData;

impl HasData for HostData {
    type Data<'a> = &'a mut HostState;
}

impl arremon::filter::host::HostWithStore<HostState> for HostData {
    async fn wait_ms(accessor: &Accessor<HostState, Self>, ms: u32) {
        let allowed = accessor.with(|mut view| view.get().caps & MW_CAP_ASYNC != 0);
        if allowed && ms > 0 {
            let ms = ms.min(60_000);
            tokio::time::sleep(Duration::from_millis(ms as u64)).await;
        }
    }
}

impl HostState {
    fn host(&self) -> Option<&MwHost> {
        self.host.get()
    }

    fn cstring(s: &str) -> Option<CString> {
        CString::new(s.as_bytes()).ok()
    }

    fn meta(&self, key: &str) -> String {
        let Some(h) = self.host() else { return String::new(); };
        let Some(cb) = h.req_meta else { return String::new(); };
        let Some(ckey) = Self::cstring(key) else { return String::new(); };
        let p = unsafe { cb(h.user, ckey.as_ptr()) };
        if p.is_null() {
            String::new()
        } else {
            unsafe { std::ffi::CStr::from_ptr(p) }
                .to_string_lossy()
                .into_owned()
        }
    }

    fn header_get_common(
        &self,
        which_resp: bool,
        name: &str,
    ) -> Option<String> {
        let h = self.host()?;
        let cb_req = h.req_header_get?;
        let cb_resp = h.resp_header_get?;
        let cname = Self::cstring(name)?;
        let mut buf = vec![0u8; 65536];
        let mut len = 0usize;
        let rc = unsafe {
            if which_resp {
                cb_resp(
                    h.user,
                    cname.as_ptr(),
                    buf.as_mut_ptr() as *mut c_char,
                    buf.len(),
                    &mut len,
                )
            } else {
                cb_req(
                    h.user,
                    cname.as_ptr(),
                    buf.as_mut_ptr() as *mut c_char,
                    buf.len(),
                    &mut len,
                )
            }
        };
        if rc == 1 && len <= buf.len() {
            buf.truncate(len);
            Some(String::from_utf8_lossy(&buf).into_owned())
        } else {
            None
        }
    }

    fn body_common(&self, resp: bool) -> Vec<u8> {
        let Some(h) = self.host() else { return Vec::new(); };
        let mut data: *const u8 = std::ptr::null();
        let mut len = 0usize;
        let rc = unsafe {
            if resp {
                match h.resp_body {
                    Some(cb) => cb(h.user, &mut data, &mut len),
                    None => -1,
                }
            } else {
                match h.req_body {
                    Some(cb) => cb(h.user, &mut data, &mut len),
                    None => -1,
                }
            }
        };
        if rc == 0 && !data.is_null() && len > 0 {
            let len = len.min(1024 * 1024);
            unsafe { std::slice::from_raw_parts(data, len).to_vec() }
        } else {
            Vec::new()
        }
    }
}

impl arremon::filter::host::Host for HostState {
    async fn log(&mut self, level: arremon::filter::host::LogLevel, msg: String) {
        if self.caps & MW_CAP_LOG == 0 {
            return;
        }
        let Some(h) = self.host() else { return; };
        let Some(cb) = h.log else { return; };
        let Some(cmsg) = Self::cstring(&msg) else { return; };
        let lvl = match level {
            arremon::filter::host::LogLevel::Error => 0,
            arremon::filter::host::LogLevel::Warn => 1,
            arremon::filter::host::LogLevel::Info => 2,
            arremon::filter::host::LogLevel::Debug => 3,
        };
        unsafe { cb(h.user, lvl, cmsg.as_ptr()) };
    }

    async fn metric_add(&mut self, name: String, value: f64) -> bool {
        if self.caps & MW_CAP_METRICS == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.metric_add else { return false; };
        let Some(cname) = Self::cstring(&name) else { return false; };
        unsafe { cb(h.user, cname.as_ptr(), value) == 0 }
    }

    async fn metric_set(&mut self, name: String, value: f64) -> bool {
        if self.caps & MW_CAP_METRICS == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.metric_set else { return false; };
        let Some(cname) = Self::cstring(&name) else { return false; };
        unsafe { cb(h.user, cname.as_ptr(), value) == 0 }
    }

    async fn metric_observe(&mut self, name: String, value: f64) -> bool {
        if self.caps & MW_CAP_METRICS == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.metric_observe else { return false; };
        let Some(cname) = Self::cstring(&name) else { return false; };
        unsafe { cb(h.user, cname.as_ptr(), value) == 0 }
    }

    async fn kv_get(&mut self, namespace: String, key: String) -> Option<Vec<u8>> {
        if self.caps & MW_CAP_KV == 0 {
            return None;
        }
        let h = self.host()?;
        let cb = h.kv_get?;
        let cns = Self::cstring(&namespace)?;
        let ckey = Self::cstring(&key)?;
        let mut buf = vec![0u8; 4096];
        let mut len = 0usize;
        let rc = unsafe {
            cb(
                h.user,
                cns.as_ptr(),
                ckey.as_ptr(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut len,
            )
        };
        if rc == 0 && len <= buf.len() {
            buf.truncate(len);
            Some(buf)
        } else {
            None
        }
    }

    async fn kv_set(
        &mut self,
        namespace: String,
        key: String,
        value: Vec<u8>,
        ttl_ms: u32,
    ) -> bool {
        if self.caps & MW_CAP_KV == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.kv_set else { return false; };
        let Some(cns) = Self::cstring(&namespace) else { return false; };
        let Some(ckey) = Self::cstring(&key) else { return false; };
        unsafe {
            cb(
                h.user,
                cns.as_ptr(),
                ckey.as_ptr(),
                value.as_ptr(),
                value.len(),
                ttl_ms,
            ) == 0
        }
    }

    async fn kv_delete(&mut self, namespace: String, key: String) -> bool {
        if self.caps & MW_CAP_KV == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.kv_delete else { return false; };
        let Some(cns) = Self::cstring(&namespace) else { return false; };
        let Some(ckey) = Self::cstring(&key) else { return false; };
        unsafe { cb(h.user, cns.as_ptr(), ckey.as_ptr()) == 0 }
    }

    async fn kv_incr(&mut self, namespace: String, key: String, delta: i64) -> Option<i64> {
        if self.caps & MW_CAP_KV == 0 {
            return None;
        }
        let h = self.host()?;
        let cb = h.kv_incr?;
        let cns = Self::cstring(&namespace)?;
        let ckey = Self::cstring(&key)?;
        let mut val = 0i64;
        let rc = unsafe { cb(h.user, cns.as_ptr(), ckey.as_ptr(), delta, &mut val) };
        if rc == 0 { Some(val) } else { None }
    }

    async fn mono_ms(&mut self) -> u64 {
        if self.caps & MW_CAP_TIME == 0 {
            return 0;
        }
        let Some(h) = self.host() else { return 0; };
        let Some(cb) = h.mono_ms else { return 0; };
        unsafe { cb(h.user) }
    }

    async fn req_method(&mut self) -> String {
        if self.caps & MW_CAP_REQ_HDR == 0 { String::new() } else { self.meta("method") }
    }
    async fn req_target(&mut self) -> String {
        if self.caps & MW_CAP_REQ_HDR == 0 { String::new() } else { self.meta("target") }
    }
    async fn req_path(&mut self) -> String {
        if self.caps & MW_CAP_REQ_HDR == 0 { String::new() } else { self.meta("path") }
    }
    async fn req_query(&mut self) -> String {
        if self.caps & MW_CAP_REQ_HDR == 0 { String::new() } else { self.meta("query") }
    }
    async fn req_host(&mut self) -> String {
        if self.caps & MW_CAP_REQ_HDR == 0 { String::new() } else { self.meta("host") }
    }
    async fn req_client_ip(&mut self) -> String {
        if self.caps & MW_CAP_REQ_HDR == 0 { String::new() } else { self.meta("client_ip") }
    }
    async fn req_protocol(&mut self) -> String {
        if self.caps & MW_CAP_REQ_HDR == 0 { String::new() } else { self.meta("protocol") }
    }
    async fn req_sni(&mut self) -> String {
        if self.caps & MW_CAP_REQ_HDR == 0 { String::new() } else { self.meta("sni") }
    }
    async fn req_is_tls(&mut self) -> bool {
        if self.caps & MW_CAP_REQ_HDR == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.req_is_tls else { return false; };
        unsafe { cb(h.user) != 0 }
    }
    async fn req_header(&mut self, name: String) -> Option<String> {
        if self.caps & MW_CAP_REQ_HDR == 0 { None } else { self.header_get_common(false, &name) }
    }
    async fn req_header_count(&mut self) -> u32 {
        if self.caps & MW_CAP_REQ_HDR == 0 {
            return 0;
        }
        let Some(h) = self.host() else { return 0; };
        let Some(cb) = h.req_header_count else { return 0; };
        let n = unsafe { cb(h.user) };
        if n < 0 { 0 } else { n as u32 }
    }
    async fn req_header_at(&mut self, index: u32) -> Option<(String, String)> {
        if self.caps & MW_CAP_REQ_HDR == 0 {
            return None;
        }
        let h = self.host()?;
        let cb = h.req_header_at?;
        let mut name: *const c_char = std::ptr::null();
        let mut nlen = 0usize;
        let mut val: *const c_char = std::ptr::null();
        let mut vlen = 0usize;
        let rc = unsafe { cb(h.user, index, &mut name, &mut nlen, &mut val, &mut vlen) };
        if rc != 0 || name.is_null() || val.is_null() {
            return None;
        }
        let n = unsafe { std::slice::from_raw_parts(name as *const u8, nlen) };
        let v = unsafe { std::slice::from_raw_parts(val as *const u8, vlen) };
        Some((
            String::from_utf8_lossy(n).into_owned(),
            String::from_utf8_lossy(v).into_owned(),
        ))
    }
    async fn req_header_set(&mut self, name: String, value: String) -> bool {
        if self.caps & MW_CAP_REQ_HDR == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.req_header_set else { return false; };
        let (Some(cn), Some(cv)) = (Self::cstring(&name), Self::cstring(&value)) else {
            return false;
        };
        unsafe { cb(h.user, cn.as_ptr(), cv.as_ptr()) == 0 }
    }
    async fn req_header_add(&mut self, name: String, value: String) -> bool {
        if self.caps & MW_CAP_REQ_HDR == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.req_header_add else { return false; };
        let (Some(cn), Some(cv)) = (Self::cstring(&name), Self::cstring(&value)) else {
            return false;
        };
        unsafe { cb(h.user, cn.as_ptr(), cv.as_ptr()) == 0 }
    }
    async fn req_header_remove(&mut self, name: String) -> bool {
        if self.caps & MW_CAP_REQ_HDR == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.req_header_remove else { return false; };
        let Some(cn) = Self::cstring(&name) else { return false; };
        unsafe { cb(h.user, cn.as_ptr()) == 0 }
    }
    async fn req_set_path(&mut self, path: String) -> bool {
        if self.caps & MW_CAP_REQ_HDR == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.req_set_path else { return false; };
        let Some(cp) = Self::cstring(&path) else { return false; };
        unsafe { cb(h.user, cp.as_ptr()) == 0 }
    }
    async fn req_body(&mut self) -> Vec<u8> {
        if self.caps & MW_CAP_REQ_BODY == 0 {
            return Vec::new();
        }
        self.body_common(false)
    }
    async fn req_respond(&mut self, status: u16, content_type: String, body: Vec<u8>) -> bool {
        if self.caps & MW_CAP_RESPOND == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.req_respond else { return false; };
        let Some(ct) = Self::cstring(&content_type) else { return false; };
        unsafe { cb(h.user, status as i32, ct.as_ptr(), body.as_ptr(), body.len()) == 0 }
    }
    async fn req_response_header(&mut self, name: String, value: String) -> bool {
        if self.caps & MW_CAP_RESPOND == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.req_response_header else { return false; };
        let (Some(cn), Some(cv)) = (Self::cstring(&name), Self::cstring(&value)) else {
            return false;
        };
        unsafe { cb(h.user, cn.as_ptr(), cv.as_ptr()) == 0 }
    }
    async fn resp_status(&mut self) -> u16 {
        if self.caps & MW_CAP_RESP_HDR == 0 {
            return 0;
        }
        let Some(h) = self.host() else { return 0; };
        let Some(cb) = h.resp_status else { return 0; };
        unsafe { cb(h.user).clamp(0, 65535) as u16 }
    }
    async fn resp_set_status(&mut self, status: u16) -> bool {
        if self.caps & MW_CAP_RESP_HDR == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.resp_set_status else { return false; };
        unsafe {
            cb(h.user, status as i32);
        }
        true
    }
    async fn resp_header(&mut self, name: String) -> Option<String> {
        if self.caps & MW_CAP_RESP_HDR == 0 { None } else { self.header_get_common(true, &name) }
    }
    async fn resp_header_set(&mut self, name: String, value: String) -> bool {
        if self.caps & MW_CAP_RESP_HDR == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.resp_header_set else { return false; };
        let (Some(cn), Some(cv)) = (Self::cstring(&name), Self::cstring(&value)) else {
            return false;
        };
        unsafe { cb(h.user, cn.as_ptr(), cv.as_ptr()) == 0 }
    }
    async fn resp_header_add(&mut self, name: String, value: String) -> bool {
        if self.caps & MW_CAP_RESP_HDR == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.resp_header_add else { return false; };
        let (Some(cn), Some(cv)) = (Self::cstring(&name), Self::cstring(&value)) else {
            return false;
        };
        unsafe { cb(h.user, cn.as_ptr(), cv.as_ptr()) == 0 }
    }
    async fn resp_header_remove(&mut self, name: String) -> bool {
        if self.caps & MW_CAP_RESP_HDR == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.resp_header_remove else { return false; };
        let Some(cn) = Self::cstring(&name) else { return false; };
        unsafe { cb(h.user, cn.as_ptr()) == 0 }
    }
    async fn resp_body(&mut self) -> Vec<u8> {
        if self.caps & MW_CAP_RESP_BODY == 0 {
            return Vec::new();
        }
        self.body_common(true)
    }
    async fn resp_body_set(&mut self, body: Vec<u8>) -> bool {
        if self.caps & MW_CAP_RESP_BODY == 0 {
            return false;
        }
        let Some(h) = self.host() else { return false; };
        let Some(cb) = h.resp_body_set else { return false; };
        if body.len() > 1024 * 1024 {
            return false;
        }
        unsafe { cb(h.user, body.as_ptr(), body.len()) == 0 }
    }
}

pub struct ComponentModule {
    pub pre: ArremonFilterPre<HostState>,
    pub timeout_ms: u32,
    pub max_pages: u32,
    pub hooks: u32,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let digest = h.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn load_component_bytes_with_cache(
    engine: &Engine,
    path: &str,
    bytes: &[u8],
    cache_dir: &str,
) -> Result<Component, String> {
    let is_cwasm = path.ends_with(".cwasm") || !bytes.starts_with(b"\0asm");
    if is_cwasm {
        // Wasmtime validates the serialized artifact header (engine config,
        // compiler version and checksum) before mapping/compiling it.
        return unsafe { Component::deserialize(engine, bytes) }
            .map_err(|e| format!("invalid precompiled component '{path}': {e}"));
    }
    if cache_dir.is_empty() {
        return Component::new(engine, bytes)
            .map_err(|e| format!("component compile failed for '{path}': {e}"));
    }
    let dir = Path::new(cache_dir);
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("cannot create wasm cache dir '{cache_dir}': {e}"))?;
    let key = sha256_hex(bytes);
    let cache_path = dir.join(format!("{key}.cwasm"));
    if let Ok(cached) = std::fs::read(&cache_path) {
        if let Ok(component) = unsafe { Component::deserialize(engine, &cached) } {
            return Ok(component);
        }
    }
    let component = Component::new(engine, bytes)
        .map_err(|e| format!("component compile failed for '{path}': {e}"))?;
    let serialized = component
        .serialize()
        .map_err(|e| format!("component serialize failed for '{path}': {e}"))?;
    let n = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = dir.join(format!(".{key}.tmp.{}.{}", std::process::id(), n));
    if let Err(e) = std::fs::write(&tmp_path, &serialized) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("cannot write wasm cache '{}': {e}", cache_path.display()));
    }
    if let Err(e) = std::fs::rename(&tmp_path, &cache_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("cannot install wasm cache '{}': {e}", cache_path.display()));
    }
    Ok(component)
}

pub fn load_component(
    rt: &crate::MwRuntime,
    path: &str,
    bytes: &[u8],
    max_pages: u32,
    timeout_ms: u32,
    cache_dir: &str,
) -> Result<ComponentModule, String> {
    if bytes.len() < 8 {
        return Err("wasm file too small".into());
    }
    let component = load_component_bytes_with_cache(&rt.inner.engine, path, bytes, cache_dir)?;
    let mut linker: Linker<HostState> = Linker::new(&rt.inner.engine);
    wasmtime_wasi::p2::add_to_linker_async(&mut linker)
        .map_err(|e| format!("WASI p2 link failed: {e}"))?;
    wasmtime_wasi::p3::add_to_linker(&mut linker)
        .map_err(|e| format!("WASI p3 link failed: {e}"))?;
    arremon::filter::host::add_to_linker::<HostState, HostData>(&mut linker, |s| s)
        .map_err(|e| format!("arremon host link failed: {e}"))?;
    let instance_pre = linker
        .instantiate_pre(&component)
        .map_err(|e| format!("component import validation failed for '{path}': {e}"))?;
    let pre = ArremonFilterPre::new(instance_pre)
        .map_err(|e| format!("component does not implement arremon:filter@1.0.0: {e}"))?;
    Ok(ComponentModule {
        pre,
        timeout_ms: timeout_ms.max(1),
        max_pages: max_pages.clamp(1, 1024),
        hooks: MW_HOOK_REQ_HEADERS | MW_HOOK_REQ_BODY | MW_HOOK_RESP_HEADERS
            | MW_HOOK_RESP_BODY | MW_HOOK_RESP_END,
    })
}

struct ComponentSlot {
    store: Store<HostState>,
    guest: ArremonFilter,
}

struct PoolState {
    slots: Vec<ComponentSlot>,
    created: usize,
}

pub struct ComponentPool {
    rt: Arc<RuntimeInner>,
    pre: ArremonFilterPre<HostState>,
    timeout_ms: u32,
    max_pages: u32,
    fuel: u64,
    caps: u32,
    max_instances: usize,
    state: Mutex<PoolState>,
}

fn make_store(
    engine: &Engine,
    caps: u32,
    max_pages: u32,
) -> Result<Store<HostState>, String> {
    let bytes = (max_pages as usize).saturating_mul(65536);
    let limits = StoreLimitsBuilder::new()
        .memory_size(bytes)
        .table_elements(16_384)
        .build();
    let state = HostState {
        wasi: WasiCtxBuilder::new().build(),
        table: ResourceTable::new(),
        limits,
        host: HostHandle(0),
        caps,
    };
    let mut store = Store::new(engine, state);
    store.limiter(|s| &mut s.limits);
    Ok(store)
}

impl ComponentPool {
    pub fn new(
        rt: &Arc<RuntimeInner>,
        module: &ComponentModule,
        caps: u32,
        max_instances: usize,
        fuel: u64,
    ) -> Result<Self, String> {
        let pool = Self {
            rt: rt.clone(),
            pre: module.pre.clone(),
            timeout_ms: module.timeout_ms,
            max_pages: module.max_pages,
            fuel,
            caps,
            max_instances,
            state: Mutex::new(PoolState {
                slots: Vec::new(),
                created: 0,
            }),
        };
        // Validate instantiation once at config compile and seed the pool.
        let slot = pool.new_slot()?;
        let mut st = pool.state.lock().unwrap();
        st.slots.push(slot);
        st.created = 1;
        drop(st);
        Ok(pool)
    }

    fn new_slot(&self) -> Result<ComponentSlot, String> {
        let mut store = make_store(&self.rt.engine, self.caps, self.max_pages)?;
        store
            .set_fuel(1_000_000_000)
            .map_err(|e| format!("guest fuel setup failed: {e}"))?;
        let guest = self
            .rt
            .block_on(async { self.pre.instantiate_async(&mut store).await })
            .map_err(|e| format!("component instantiation failed: {e}"))?;
        Ok(ComponentSlot { store, guest })
    }

    fn acquire(&self) -> Result<ComponentSlot, String> {
        let mut st = self.state.lock().unwrap();
        if let Some(slot) = st.slots.pop() {
            return Ok(slot);
        }
        if st.created >= self.max_instances {
            return Err("component instance pool exhausted".into());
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

    fn release(&self, slot: ComponentSlot) {
        self.state.lock().unwrap().slots.push(slot);
    }

    fn discard(&self) {
        let mut st = self.state.lock().unwrap();
        st.created = st.created.saturating_sub(1);
    }

    fn prepare(&self, slot: &mut ComponentSlot, host: HostHandle) -> Result<(), String> {
        let data = slot.store.data_mut();
        data.host = host;
        data.caps = self.caps;
        slot.store
            .set_fuel(self.fuel)
            .map_err(|e| format!("guest fuel setup failed: {e}"))?;
        Ok(())
    }

    pub fn call_request_headers(&self, host: HostHandle) -> Result<(i32, u32), String> {
        let mut slot = self.acquire()?;
        self.prepare(&mut slot, host)?;
        let timeout = Duration::from_millis(self.timeout_ms as u64);
        let res = self.rt.block_on(async move {
            let fut = async {
                let guest = slot.guest.arremon_filter_api().clone();
                let r = slot
                    .store
                    .run_concurrent(async |acc| {
                        guest.call_on_request_headers(acc).await
                    })
                    .await;
                let out = match r {
                    Ok(Ok(Ok(flow))) => Ok((0i32, map_flow(flow), None)),
                    Ok(Ok(Err(e))) => Err(format!("guest error: {e}")),
                    Ok(Err(e)) => Err(format!("wasmtime error: {e}")),
                    Err(e) => Err(format!("wasmtime trap: {e}")),
                };
                (slot, out)
            };
            match tokio::time::timeout(timeout, fut).await {
                Ok(v) => Ok(v),
                Err(_) => Err("guest hook timed out".to_string()),
            }
        });
        self.finish_unit(res)
    }

    pub fn call_request_body(
        &self,
        host: HostHandle,
        data: &[u8],
        end: bool,
    ) -> Result<(i32, u32, Option<Vec<u8>>), String> {
        let mut slot = self.acquire()?;
        self.prepare(&mut slot, host)?;
        let input = data.to_vec();
        let timeout = Duration::from_millis(self.timeout_ms as u64);
        let res = self.rt.block_on(async move {
            let fut = async {
                let guest = slot.guest.arremon_filter_api().clone();
                let r = slot
                    .store
                    .run_concurrent(async |acc| {
                        guest
                            .call_on_request_body_chunk(acc, input, end)
                            .await
                    })
                    .await;
                let out = match r {
                    Ok(Ok(Ok(dec))) => chunk_result(dec),
                    Ok(Ok(Err(e))) => Err(format!("guest error: {e}")),
                    Ok(Err(e)) => Err(format!("wasmtime error: {e}")),
                    Err(e) => Err(format!("wasmtime trap: {e}")),
                };
                (slot, out)
            };
            match tokio::time::timeout(timeout, fut).await {
                Ok(v) => Ok(v),
                Err(_) => Err("guest hook timed out".to_string()),
            }
        });
        self.finish_chunk(res)
    }

    pub fn call_response_headers(&self, host: HostHandle) -> Result<(i32, u32), String> {
        let mut slot = self.acquire()?;
        self.prepare(&mut slot, host)?;
        let timeout = Duration::from_millis(self.timeout_ms as u64);
        let res = self.rt.block_on(async move {
            let fut = async {
                let guest = slot.guest.arremon_filter_api().clone();
                let r = slot
                    .store
                    .run_concurrent(async |acc| {
                        guest.call_on_response_headers(acc).await
                    })
                    .await;
                let out = match r {
                    Ok(Ok(Ok(flow))) => Ok((0i32, map_flow(flow), None)),
                    Ok(Ok(Err(e))) => Err(format!("guest error: {e}")),
                    Ok(Err(e)) => Err(format!("wasmtime error: {e}")),
                    Err(e) => Err(format!("wasmtime trap: {e}")),
                };
                (slot, out)
            };
            match tokio::time::timeout(timeout, fut).await {
                Ok(v) => Ok(v),
                Err(_) => Err("guest hook timed out".to_string()),
            }
        });
        self.finish_unit(res)
    }

    pub fn call_response_body(
        &self,
        host: HostHandle,
        data: &[u8],
        end: bool,
    ) -> Result<(i32, u32, Option<Vec<u8>>), String> {
        let mut slot = self.acquire()?;
        self.prepare(&mut slot, host)?;
        let input = data.to_vec();
        let timeout = Duration::from_millis(self.timeout_ms as u64);
        let res = self.rt.block_on(async move {
            let fut = async {
                let guest = slot.guest.arremon_filter_api().clone();
                let r = slot
                    .store
                    .run_concurrent(async |acc| {
                        guest
                            .call_on_response_body_chunk(acc, input, end)
                            .await
                    })
                    .await;
                let out = match r {
                    Ok(Ok(Ok(dec))) => chunk_result(dec),
                    Ok(Ok(Err(e))) => Err(format!("guest error: {e}")),
                    Ok(Err(e)) => Err(format!("wasmtime error: {e}")),
                    Err(e) => Err(format!("wasmtime trap: {e}")),
                };
                (slot, out)
            };
            match tokio::time::timeout(timeout, fut).await {
                Ok(v) => Ok(v),
                Err(_) => Err("guest hook timed out".to_string()),
            }
        });
        self.finish_chunk(res)
    }

    pub fn call_response_end(
        &self,
        host: HostHandle,
        status: i32,
        bytes: u64,
        latency_us: u64,
    ) -> Result<(i32, u32), String> {
        let mut slot = self.acquire()?;
        self.prepare(&mut slot, host)?;
        let timeout = Duration::from_millis(self.timeout_ms as u64);
        let res = self.rt.block_on(async move {
            let fut = async {
                let guest = slot.guest.arremon_filter_api().clone();
                let status = status.clamp(0, u16::MAX as i32) as u16;
                let r = slot
                    .store
                    .run_concurrent(async |acc| {
                        guest
                            .call_on_response_end(acc, status, bytes, latency_us)
                            .await
                    })
                    .await;
                let out = match r {
                    Ok(Ok(Ok(flow))) => Ok((0i32, map_flow(flow), None)),
                    Ok(Ok(Err(e))) => Err(format!("guest error: {e}")),
                    Ok(Err(e)) => Err(format!("wasmtime error: {e}")),
                    Err(e) => Err(format!("wasmtime trap: {e}")),
                };
                (slot, out)
            };
            match tokio::time::timeout(timeout, fut).await {
                Ok(v) => Ok(v),
                Err(_) => Err("guest hook timed out".to_string()),
            }
        });
        self.finish_unit(res)
    }

    fn finish_unit(
        &self,
        res: Result<
            (
                ComponentSlot,
                Result<(i32, u32, Option<Vec<u8>>), String>,
            ),
            String,
        >,
    ) -> Result<(i32, u32), String> {
        match res {
            Ok((slot, Ok((rc, flow, _)))) => {
                self.release(slot);
                Ok((rc, flow))
            }
            Ok((_slot, Err(e))) => {
                self.discard();
                Err(e)
            }
            Err(e) => {
                self.discard();
                Err(e)
            }
        }
    }

    fn finish_chunk(
        &self,
        res: Result<
            (
                ComponentSlot,
                Result<(i32, u32, Option<Vec<u8>>), String>,
            ),
            String,
        >,
    ) -> Result<(i32, u32, Option<Vec<u8>>), String> {
        match res {
            Ok((slot, Ok(v))) => {
                self.release(slot);
                Ok(v)
            }
            Ok((_slot, Err(e))) => {
                self.discard();
                Err(e)
            }
            Err(e) => {
                self.discard();
                Err(e)
            }
        }
    }
}

fn map_flow(flow: exports::arremon::filter::api::Flow) -> u32 {
    match flow {
        exports::arremon::filter::api::Flow::ContinueFlow => crate::MW_FLOW_CONTINUE,
        exports::arremon::filter::api::Flow::Modified => crate::MW_FLOW_MODIFIED,
        exports::arremon::filter::api::Flow::Deny => crate::MW_FLOW_DENY,
        exports::arremon::filter::api::Flow::Error => crate::MW_FLOW_ERROR,
    }
}

fn chunk_result(
    dec: exports::arremon::filter::api::ChunkDecision,
) -> Result<(i32, u32, Option<Vec<u8>>), String> {
    let flow = map_flow(dec.flow);
    Ok((0, flow, dec.data))
}
