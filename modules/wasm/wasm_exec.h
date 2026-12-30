#ifndef ARREMON_MOD_WASM_EXEC_H
#define ARREMON_MOD_WASM_EXEC_H

#include <stddef.h>
#include <stdint.h>

/* Compact, dependency-free WebAssembly 1.0 MVP-subset interpreter used by
 * the optional `wasm` module. Supported value types: i32 and i64. Supported
 * instructions cover structured control flow, calls, integer arithmetic,
 * locals/globals, linear memory and sign-extension ops. Floating point,
 * tables/call_indirect, bulk memory, SIMD, threads and WASI are rejected at
 * load time. The interpreter has no ambient host access; guest code can only
 * reach Arremon through explicitly declared imports checked by the module. */

typedef struct WasmModule WasmModule;
typedef struct WasmInstance WasmInstance;

#define WASM_ERR_MAX 256
#define WASM_MAX_PAGES 64u

typedef struct {
    char module[64];
    char name[96];
    uint32_t nargs;
    uint32_t nresults;
} WasmImportInfo;

typedef int (*WasmImportFn)(void *user, WasmInstance *inst,
                            const char *module, const char *name,
                            const int64_t *args, uint32_t nargs,
                            int64_t *ret, int *has_ret);

/* Parse and validate a .wasm module. max_pages caps linear memory. Returns
 * NULL on malformed/unsupported input and fills err. */
WasmModule *wasm_module_load(const uint8_t *bytes, size_t len,
                             uint32_t max_pages, char *err, size_t errlen);
void wasm_module_free(WasmModule *m);
int wasm_module_has_export(const WasmModule *m, const char *name);
int wasm_module_export_sig(const WasmModule *m, const char *name,
                           uint32_t *nargs, uint32_t *nresults);
unsigned wasm_module_import_count(const WasmModule *m);
const WasmImportInfo *wasm_module_import(const WasmModule *m, unsigned i);
unsigned wasm_module_export_count(const WasmModule *m);
const char *wasm_module_export_name(const WasmModule *m, unsigned i);

/* Create an instance with bounded linear memory and per-call fuel. */
WasmInstance *wasm_instance_new(const WasmModule *m, char *err, size_t errlen);
void wasm_instance_free(WasmInstance *inst);
void wasm_instance_set_fuel(WasmInstance *inst, uint64_t fuel_limit);

/* Call an exported function (0 or 1 result). Returns 0 on success and -1 on
 * trap/argument mismatch; err receives the trap reason. Fuel is reset for
 * each top-level call. */
int wasm_call_export(WasmInstance *inst, const char *name,
                     const int64_t *args, uint32_t nargs,
                     int64_t *ret, int *has_ret,
                     WasmImportFn import_fn, void *import_user,
                     char *err, size_t errlen);

/* Bounds-checked access to guest linear memory (hostcall helpers). */
int wasm_mem_read(WasmInstance *inst, uint32_t off, void *buf, size_t len);
int wasm_mem_write(WasmInstance *inst, uint32_t off, const void *buf,
                   size_t len);
uint32_t wasm_mem_size(const WasmInstance *inst);

#endif
