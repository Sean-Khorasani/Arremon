/* Compact, dependency-free WebAssembly 1.0 MVP-subset interpreter.
 *
 * Supported: i32/i64 value types; structured control flow (block/loop/if/
 * else/br/br_if/br_table/return/call); locals/globals (including mutable);
 * integer arithmetic, comparisons, conversions and sign-extension; linear
 * memory loads/stores/size/grow; active data segments; function imports.
 *
 * Unsupported and rejected at load: floats, tables/call_indirect, bulk
 * memory, reference types, SIMD, threads, multiple memories, start functions
 * and non-function imports. All guest-visible memory and stack accesses are
 * bounds-checked; every instruction consumes fuel. */
#include "wasm_exec.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_TYPES     64u
#define MAX_FUNCS     512u
#define MAX_PARAMS    16u
#define MAX_LOCALS    512u
#define MAX_GLOBALS   64u
#define MAX_EXPORTS   128u
#define MAX_DATA      64u
#define MAX_LABELS    64u
#define MAX_CALL_DEPTH 32u
#define MAX_STACK     4096u
#define MAX_BR_TABLE  4096u
#define MAX_NAME      95u
#define PAGE_SIZE     65536u
#define DEFAULT_FUEL  1000000ull

typedef struct {
    uint8_t params[MAX_PARAMS];
    uint32_t nparams;
    uint8_t result;
    uint32_t nresults;
} WType;

typedef struct {
    uint32_t type_idx;
    int imported;
    char imp_mod[64];
    char imp_name[96];
    const uint8_t *code;
    uint32_t code_len;
    uint32_t local_count;
    uint32_t *jump_end;
    uint32_t *jump_else;
} WFunc;

typedef struct {
    uint8_t type;
    int mut;
    int64_t val;
} WGlobal;

typedef struct {
    char *name;
    int kind; /* 0 function, 2 memory */
    uint32_t index;
} WExport;

typedef struct {
    uint32_t offset;
    const uint8_t *data;
    uint32_t len;
} WData;

struct WasmModule {
    uint8_t *bin;
    size_t bin_len;
    WType types[MAX_TYPES];
    uint32_t ntypes;
    WFunc funcs[MAX_FUNCS];
    uint32_t nfuncs;
    uint32_t nimports;
    WasmImportInfo imp_info[MAX_FUNCS];
    uint32_t mem_min;
    uint32_t mem_max;
    uint32_t max_pages;
    int has_mem;
    WGlobal globals[MAX_GLOBALS];
    uint32_t nglobals;
    WExport exports[MAX_EXPORTS];
    uint32_t nexports;
    WData data[MAX_DATA];
    uint32_t ndata;
};

struct WasmInstance {
    const WasmModule *mod;
    uint8_t *mem;
    size_t mem_cap; /* allocated bytes (max_pages * PAGE_SIZE) */
    uint32_t pages;
    uint32_t mem_limit;
    uint64_t *globals;
    uint64_t fuel_limit;
    uint64_t fuel;
    int trapped;
    char trap[128];
    int64_t stack[MAX_STACK];
    uint32_t sp;
    WasmImportFn import_fn;
    void *import_user;
};

typedef struct {
    const uint8_t *p;
    const uint8_t *end;
    int err;
} Reader;

/* ------------------------------------------------------------------ LEB */

static uint32_t rd_u32(Reader *r) {
    uint32_t v = 0;
    int shift = 0, i;
    for (i = 0; i < 5; i++) {
        uint8_t b;
        if (r->p >= r->end) { r->err = 1; return 0; }
        b = *r->p++;
        if (i == 4 && (b & 0x80)) { r->err = 1; return 0; }
        v |= (uint32_t)(b & 0x7fu) << shift;
        if (!(b & 0x80)) return v;
        shift += 7;
    }
    r->err = 1;
    return 0;
}

static int64_t rd_i64(Reader *r) {
    uint64_t v = 0;
    int shift = 0, i;
    for (i = 0; i < 10; i++) {
        uint8_t b;
        if (r->p >= r->end) { r->err = 1; return 0; }
        b = *r->p++;
        if (i == 9 && (b & 0x80)) { r->err = 1; return 0; }
        if (shift < 64) v |= (uint64_t)(b & 0x7fu) << shift;
        shift += 7;
        if (!(b & 0x80)) {
            if (shift < 64 && (b & 0x40)) v |= ~(uint64_t)0 << shift;
            return (int64_t)v;
        }
    }
    r->err = 1;
    return 0;
}

static int32_t rd_i32(Reader *r) {
    return (int32_t)rd_i64(r);
}

static int rd_name(Reader *r, char *out, size_t cap) {
    uint32_t n = rd_u32(r);
    if (r->err || (size_t)n > (size_t)(r->end - r->p) || n > cap - 1)
        return -1;
    if (n) memcpy(out, r->p, n);
    out[n] = 0;
    r->p += n;
    return 0;
}

static int rd_ptr_u32(const uint8_t **pp, const uint8_t *end, uint32_t *out) {
    Reader r = { *pp, end, 0 };
    uint32_t v = rd_u32(&r);
    if (r.err) return -1;
    *pp = r.p;
    *out = v;
    return 0;
}

static int rd_ptr_i32(const uint8_t **pp, const uint8_t *end, int32_t *out) {
    Reader r = { *pp, end, 0 };
    int32_t v = rd_i32(&r);
    if (r.err) return -1;
    *pp = r.p;
    *out = v;
    return 0;
}

static int rd_ptr_i64(const uint8_t **pp, const uint8_t *end, int64_t *out) {
    Reader r = { *pp, end, 0 };
    int64_t v = rd_i64(&r);
    if (r.err) return -1;
    *pp = r.p;
    *out = v;
    return 0;
}

/* ------------------------------------------------------------- decoding */

static int is_valtype(uint8_t t) { return t == 0x7f || t == 0x7e; }

/* Decode one instruction at ip, validating immediates and supported opcodes.
 * Advances *next past the whole instruction. */
static int decode_instr(const uint8_t *end, const uint8_t *ip,
                        uint8_t *op_out, const uint8_t **next_out) {
    Reader r = { ip, end, 0 };
    uint8_t op;
    uint32_t i, n;
    if (ip >= end) return -1;
    op = *r.p++;
    switch (op) {
    case 0x00: case 0x01: case 0x05: case 0x0b: case 0x0f:
    case 0x1a: case 0x1b:
        break;
    case 0x02: case 0x03: case 0x04:
        if (r.p >= r.end) return -1;
        if (!is_valtype(*r.p) && *r.p != 0x40) return -1;
        r.p++;
        break;
    case 0x0c: case 0x0d: case 0x10:
    case 0x20: case 0x21: case 0x22: case 0x23: case 0x24:
        (void)rd_u32(&r);
        if (r.err) return -1;
        break;
    case 0x0e:
        n = rd_u32(&r);
        if (r.err || n > MAX_BR_TABLE) return -1;
        for (i = 0; i < n + 1u; i++) (void)rd_u32(&r);
        if (r.err) return -1;
        break;
    case 0x28: case 0x29: case 0x2c: case 0x2d: case 0x2e: case 0x2f:
    case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35:
    case 0x36: case 0x37: case 0x3a: case 0x3b: case 0x3c: case 0x3d:
    case 0x3e:
        (void)rd_u32(&r);
        (void)rd_u32(&r);
        if (r.err) return -1;
        break;
    case 0x3f: case 0x40:
        if (r.p >= r.end || *r.p != 0) return -1;
        r.p++;
        break;
    case 0x41:
        (void)rd_i32(&r);
        if (r.err) return -1;
        break;
    case 0x42:
        (void)rd_i64(&r);
        if (r.err) return -1;
        break;
    default:
        if (op >= 0x45 && op <= 0x5a) break; /* i32/i64 eqz + comparisons */
        if (op >= 0x67 && op <= 0x8a) break; /* i32/i64 bit/arith ops */
        if (op == 0xa7 || op == 0xac || op == 0xad) break;
        if (op >= 0xc0 && op <= 0xc4) break; /* sign extension */
        return -1;
    }
    if (op_out) *op_out = op;
    if (next_out) *next_out = r.p;
    return 0;
}

/* Build jump_end/jump_else maps and validate control nesting. */
static int build_jump_map(WFunc *fn) {
    uint32_t *jend, *jelse, *cpc;
    uint8_t *celse;
    uint32_t code_len = fn->code_len, csp = 0, i;
    const uint8_t *end = fn->code + code_len, *ip = fn->code;
    int saw_root_end = 0;
    jend = malloc(sizeof(uint32_t) * (code_len ? code_len : 1));
    jelse = malloc(sizeof(uint32_t) * (code_len ? code_len : 1));
    cpc = malloc(sizeof(uint32_t) * MAX_LABELS);
    celse = calloc(MAX_LABELS, 1);
    if (!jend || !jelse || !cpc || !celse) {
        free(jend); free(jelse); free(cpc); free(celse);
        return -1;
    }
    for (i = 0; i < code_len; i++) {
        jend[i] = UINT32_MAX;
        jelse[i] = UINT32_MAX;
    }
    while (ip < end) {
        const uint8_t *next;
        uint8_t op;
        uint32_t pc = (uint32_t)(ip - fn->code);
        if (saw_root_end) goto bad;
        if (decode_instr(end, ip, &op, &next) != 0) goto bad;
        if (op == 0x02 || op == 0x03 || op == 0x04) {
            if (csp >= MAX_LABELS) goto bad;
            cpc[csp] = pc;
            celse[csp] = 0;
            csp++;
        } else if (op == 0x05) {
            if (csp == 0 || celse[csp - 1]) goto bad;
            {
                uint8_t bop = fn->code[cpc[csp - 1]];
                if (bop != 0x04) goto bad;
            }
            jelse[cpc[csp - 1]] = pc;
            celse[csp - 1] = 1;
        } else if (op == 0x0b) {
            if (csp == 0) {
                if (next != end) goto bad;
                saw_root_end = 1;
            } else {
                csp--;
                jend[cpc[csp]] = pc;
            }
        } else if (op == 0x10) {
            const uint8_t *q = next;
            /* Validate call index only after parsing all functions (done in
             * caller); structure is enough here. */
            (void)q;
        }
        ip = next;
    }
    if (!saw_root_end || csp != 0) goto bad;
    fn->jump_end = jend;
    fn->jump_else = jelse;
    free(cpc);
    free(celse);
    return 0;
bad:
    free(jend); free(jelse); free(cpc); free(celse);
    return -1;
}

/* -------------------------------------------------------------- parsing */

static void module_free(WasmModule *m) {
    uint32_t i;
    if (!m) return;
    for (i = 0; i < m->nfuncs; i++) {
        free(m->funcs[i].jump_end);
        free(m->funcs[i].jump_else);
    }
    for (i = 0; i < m->nexports; i++) free(m->exports[i].name);
    free(m->bin);
    free(m);
}

void wasm_module_free(WasmModule *m) { module_free(m); }

static int parse_type_section(WasmModule *m, Reader *r) {
    uint32_t n = rd_u32(r), i, k;
    if (r->err || n > MAX_TYPES || m->ntypes + n > MAX_TYPES) return -1;
    for (i = 0; i < n; i++) {
        WType *t = &m->types[m->ntypes];
        uint32_t np, nr;
        uint8_t form = 0, vt;
        if (r->p >= r->end) return -1;
        form = *r->p++;
        if (form != 0x60) return -1;
        np = rd_u32(r);
        if (r->err || np > MAX_PARAMS) return -1;
        for (k = 0; k < np; k++) {
            if (r->p >= r->end) return -1;
            vt = *r->p++;
            if (!is_valtype(vt)) return -1;
            t->params[k] = vt;
        }
        nr = rd_u32(r);
        if (r->err || nr > 1) return -1;
        t->nparams = np;
        t->nresults = nr;
        t->result = 0;
        if (nr) {
            if (r->p >= r->end) return -1;
            t->result = *r->p++;
            if (!is_valtype(t->result)) return -1;
        }
        m->ntypes++;
    }
    return 0;
}

static int parse_import_section(WasmModule *m, Reader *r) {
    uint32_t n = rd_u32(r), i;
    if (r->err || n > MAX_FUNCS || m->nfuncs + n > MAX_FUNCS) return -1;
    for (i = 0; i < n; i++) {
        char mod[64], name[96];
        WFunc *f;
        uint8_t kind;
        if (rd_name(r, mod, sizeof(mod)) || rd_name(r, name, sizeof(name)))
            return -1;
        if (r->p >= r->end) return -1;
        kind = *r->p++;
        if (kind != 0x00) return -1; /* only function imports */
        f = &m->funcs[m->nfuncs];
        memset(f, 0, sizeof(*f));
        f->type_idx = rd_u32(r);
        if (r->err || f->type_idx >= m->ntypes) return -1;
        f->imported = 1;
        snprintf(f->imp_mod, sizeof(f->imp_mod), "%s", mod);
        snprintf(f->imp_name, sizeof(f->imp_name), "%s", name);
        snprintf(m->imp_info[m->nfuncs].module,
                 sizeof(m->imp_info[m->nfuncs].module), "%s", mod);
        snprintf(m->imp_info[m->nfuncs].name,
                 sizeof(m->imp_info[m->nfuncs].name), "%s", name);
        m->imp_info[m->nfuncs].nargs = m->types[f->type_idx].nparams;
        m->imp_info[m->nfuncs].nresults = m->types[f->type_idx].nresults;
        m->nfuncs++;
        m->nimports++;
    }
    return 0;
}

static int parse_func_section(WasmModule *m, Reader *r) {
    uint32_t n = rd_u32(r), i;
    if (r->err || n > MAX_FUNCS || m->nfuncs + n > MAX_FUNCS) return -1;
    for (i = 0; i < n; i++) {
        WFunc *f = &m->funcs[m->nfuncs];
        memset(f, 0, sizeof(*f));
        f->type_idx = rd_u32(r);
        if (r->err || f->type_idx >= m->ntypes) return -1;
        m->nfuncs++;
    }
    return 0;
}

static int parse_memory_section(WasmModule *m, Reader *r) {
    uint32_t n = rd_u32(r), flags, min, max = 0;
    if (r->err || n > 1) return -1;
    if (!n) return 0;
    flags = rd_u32(r);
    if (r->err || (flags & ~1u)) return -1;
    min = rd_u32(r);
    if (flags & 1u) max = rd_u32(r);
    if (r->err || min > WASM_MAX_PAGES || min > m->max_pages) return -1;
    if ((flags & 1u) && (max < min || max > WASM_MAX_PAGES)) return -1;
    m->mem_min = min;
    m->mem_max = max;
    m->has_mem = 1;
    return 0;
}

static int parse_global_section(WasmModule *m, Reader *r) {
    uint32_t n = rd_u32(r), i;
    if (r->err || n > MAX_GLOBALS || m->nglobals + n > MAX_GLOBALS)
        return -1;
    for (i = 0; i < n; i++) {
        WGlobal *g = &m->globals[m->nglobals];
        uint8_t type, mut, op;
        int64_t val = 0;
        if (r->p >= r->end) return -1;
        type = *r->p++;
        if (!is_valtype(type) || r->p >= r->end) return -1;
        mut = *r->p++;
        if (mut > 1 || r->p >= r->end) return -1;
        op = *r->p++;
        if (op == 0x41) {
            val = rd_i32(r);
            if (!r->err && type == 0x7f) val = (int64_t)(uint32_t)(int32_t)val;
        } else if (op == 0x42) {
            val = rd_i64(r);
        } else {
            return -1;
        }
        if (r->err || r->p >= r->end || *r->p++ != 0x0b) return -1;
        g->type = type;
        g->mut = mut;
        g->val = val;
        m->nglobals++;
    }
    return 0;
}

static int parse_export_section(WasmModule *m, Reader *r) {
    uint32_t n = rd_u32(r), i;
    if (r->err || n > MAX_EXPORTS || m->nexports + n > MAX_EXPORTS)
        return -1;
    for (i = 0; i < n; i++) {
        char name[128];
        uint8_t kind;
        uint32_t idx;
        WExport *e;
        if (rd_name(r, name, sizeof(name))) return -1;
        if (r->p >= r->end) return -1;
        kind = *r->p++;
        idx = rd_u32(r);
        if (r->err) return -1;
        if (kind != 0 && kind != 2) continue; /* ignore other exports */
        e = &m->exports[m->nexports];
        e->name = strdup(name);
        if (!e->name) return -1;
        e->kind = kind;
        e->index = idx;
        m->nexports++;
    }
    return 0;
}

static int parse_code_section(WasmModule *m, Reader *r) {
    uint32_t n = rd_u32(r), i;
    uint32_t defined = m->nfuncs - m->nimports;
    if (r->err || n != defined) return -1;
    for (i = 0; i < n; i++) {
        WFunc *f = &m->funcs[m->nimports + i];
        const WType *ty = &m->types[f->type_idx];
        uint32_t body_size = rd_u32(r);
        const uint8_t *body, *bend;
        Reader br;
        uint32_t nl, k, total = 0;
        if (r->err || body_size > (size_t)(r->end - r->p)) return -1;
        body = r->p;
        bend = body + body_size;
        r->p = bend;
        br.p = body;
        br.end = bend;
        br.err = 0;
        nl = rd_u32(&br);
        if (br.err || nl > 256) return -1;
        for (k = 0; k < nl; k++) {
            uint32_t cnt = rd_u32(&br);
            if (br.err || br.p >= br.end) return -1;
            if (!is_valtype(*br.p++)) return -1;
            if (cnt > MAX_LOCALS || total > MAX_LOCALS - cnt) return -1;
            total += cnt;
        }
        if (total + ty->nparams > MAX_LOCALS) return -1;
        f->local_count = total;
        f->code = br.p;
        f->code_len = (uint32_t)(bend - br.p);
        if (!f->code_len || build_jump_map(f) != 0) return -1;
    }
    return 0;
}

static int parse_data_section(WasmModule *m, Reader *r) {
    uint32_t n = rd_u32(r), i;
    if (r->err || n > MAX_DATA || m->ndata + n > MAX_DATA) return -1;
    for (i = 0; i < n; i++) {
        WData *d = &m->data[m->ndata];
        uint32_t memidx = rd_u32(r), len;
        uint8_t op;
        int32_t offset;
        if (r->err || memidx != 0) return -1;
        if (r->p >= r->end) return -1;
        op = *r->p++;
        if (op != 0x41) return -1;
        offset = rd_i32(r);
        if (r->err || r->p >= r->end || *r->p++ != 0x0b) return -1;
        len = rd_u32(r);
        if (r->err || (size_t)len > (size_t)(r->end - r->p)) return -1;
        if (offset < 0) return -1;
        d->offset = (uint32_t)offset;
        d->len = len;
        d->data = r->p;
        r->p += len;
        m->ndata++;
    }
    return 0;
}

WasmModule *wasm_module_load(const uint8_t *bytes, size_t len,
                             uint32_t max_pages, char *err, size_t errlen) {
    WasmModule *m;
    Reader r;
    uint32_t last_id = 0, i;
    int last_noncustom = 0;
    if (!bytes || len < 8) {
        if (err && errlen) snprintf(err, errlen, "wasm: truncated header");
        return NULL;
    }
    if (max_pages == 0) max_pages = 16;
    if (max_pages > WASM_MAX_PAGES) max_pages = WASM_MAX_PAGES;
    m = calloc(1, sizeof(*m));
    if (!m) return NULL;
    m->max_pages = max_pages;
    m->bin = malloc(len);
    if (!m->bin) { free(m); return NULL; }
    memcpy(m->bin, bytes, len);
    m->bin_len = len;
    if (memcmp(m->bin, "\0asm\x01\0\0\0", 8) != 0) {
        if (err && errlen) snprintf(err, errlen, "wasm: bad magic/version");
        module_free(m);
        return NULL;
    }
    r.p = m->bin + 8;
    r.end = m->bin + len;
    r.err = 0;
    while (r.p < r.end) {
        uint8_t id;
        uint32_t size;
        Reader sr;
        if (r.p >= r.end) goto bad;
        id = *r.p++;
        size = rd_u32(&r);
        if (r.err || (size_t)size > (size_t)(r.end - r.p)) goto bad;
        sr.p = r.p;
        sr.end = r.p + size;
        sr.err = 0;
        r.p += size;
        if (id == 0) continue; /* custom section */
        if (last_noncustom && (id <= last_id || id > 11)) goto bad;
        if (!last_noncustom && id > 11) goto bad;
        if (id == 4 || id == 8 || id == 9) goto bad; /* table/start/elem */
        last_id = id;
        last_noncustom = 1;
        switch (id) {
        case 1: if (parse_type_section(m, &sr)) goto bad; break;
        case 2: if (parse_import_section(m, &sr)) goto bad; break;
        case 3: if (parse_func_section(m, &sr)) goto bad; break;
        case 5: if (parse_memory_section(m, &sr)) goto bad; break;
        case 6: if (parse_global_section(m, &sr)) goto bad; break;
        case 7: if (parse_export_section(m, &sr)) goto bad; break;
        case 10: if (parse_code_section(m, &sr)) goto bad; break;
        case 11: if (parse_data_section(m, &sr)) goto bad; break;
        default: goto bad;
        }
        if (sr.err) goto bad;
    }
    for (i = m->nimports; i < m->nfuncs; i++)
        if (!m->funcs[i].code) goto bad;
    for (i = 0; i < m->nexports; i++) {
        WExport *e = &m->exports[i];
        if (e->kind == 0 && e->index >= m->nfuncs) goto bad;
        if (e->kind == 2 && (e->index != 0 || !m->has_mem)) goto bad;
    }
    for (i = 0; i < m->ndata; i++) {
        uint64_t seg_end = (uint64_t)m->data[i].offset + m->data[i].len;
        if (!m->has_mem ||
            seg_end > (uint64_t)m->mem_min * PAGE_SIZE)
            goto bad;
    }
    return m;
bad:
    if (err && errlen)
        snprintf(err, errlen, "wasm: unsupported or malformed module");
    module_free(m);
    return NULL;
}

int wasm_module_has_export(const WasmModule *m, const char *name) {
    uint32_t i;
    if (!m || !name) return 0;
    for (i = 0; i < m->nexports; i++)
        if (m->exports[i].kind == 0 && !strcmp(m->exports[i].name, name))
            return 1;
    return 0;
}

int wasm_module_export_sig(const WasmModule *m, const char *name,
                           uint32_t *nargs, uint32_t *nresults) {
    uint32_t i;
    if (!m || !name) return -1;
    for (i = 0; i < m->nexports; i++) {
        if (m->exports[i].kind == 0 &&
            !strcmp(m->exports[i].name, name)) {
            uint32_t idx = m->exports[i].index;
            const WFunc *f;
            const WType *ty;
            if (idx >= m->nfuncs) return -1;
            f = &m->funcs[idx];
            ty = &m->types[f->type_idx];
            if (nargs) *nargs = ty->nparams;
            if (nresults) *nresults = ty->nresults;
            return 0;
        }
    }
    return -1;
}

unsigned wasm_module_import_count(const WasmModule *m) {
    return m ? m->nimports : 0;
}
const WasmImportInfo *wasm_module_import(const WasmModule *m, unsigned i) {
    if (!m || i >= m->nimports) return NULL;
    return &m->imp_info[i];
}
unsigned wasm_module_export_count(const WasmModule *m) {
    return m ? m->nexports : 0;
}
const char *wasm_module_export_name(const WasmModule *m, unsigned i) {
    if (!m || i >= m->nexports) return NULL;
    return m->exports[i].name;
}

/* ------------------------------------------------------------ instance */

WasmInstance *wasm_instance_new(const WasmModule *m, char *err, size_t errlen) {
    WasmInstance *inst;
    uint32_t i;
    uint64_t cap;
    if (!m) return NULL;
    cap = m->has_mem ? m->mem_min : 0;
    if (cap > m->max_pages || cap > WASM_MAX_PAGES) {
        if (err && errlen) snprintf(err, errlen, "wasm: memory minimum exceeds cap");
        return NULL;
    }
    inst = calloc(1, sizeof(*inst));
    if (!inst) return NULL;
    inst->mod = m;
    inst->mem_limit = m->has_mem ? m->max_pages : 0;
    if (m->has_mem && m->mem_max && m->mem_max < inst->mem_limit)
        inst->mem_limit = m->mem_max;
    if (inst->mem_limit < inst->mod->mem_min) {
        if (err && errlen) snprintf(err, errlen, "wasm: memory cap below minimum");
        free(inst);
        return NULL;
    }
    inst->pages = cap;
    inst->mem_cap = (size_t)inst->mem_limit * PAGE_SIZE;
    if (inst->mem_cap < PAGE_SIZE) inst->mem_cap = PAGE_SIZE;
    inst->mem = calloc(1, inst->mem_cap);
    if (!inst->mem) {
        free(inst);
        return NULL;
    }
    if (m->nglobals) {
        inst->globals = calloc(m->nglobals, sizeof(uint64_t));
        if (!inst->globals) {
            free(inst->mem);
            free(inst);
            return NULL;
        }
        for (i = 0; i < m->nglobals; i++)
            inst->globals[i] = (uint64_t)m->globals[i].val;
    }
    for (i = 0; i < m->ndata; i++) {
        if (m->data[i].len)
            memcpy(inst->mem + m->data[i].offset, m->data[i].data,
                   m->data[i].len);
    }
    inst->fuel_limit = DEFAULT_FUEL;
    inst->fuel = inst->fuel_limit;
    return inst;
}

void wasm_instance_free(WasmInstance *inst) {
    if (!inst) return;
    free(inst->globals);
    free(inst->mem);
    free(inst);
}

void wasm_instance_set_fuel(WasmInstance *inst, uint64_t fuel_limit) {
    if (!inst) return;
    inst->fuel_limit = fuel_limit ? fuel_limit : DEFAULT_FUEL;
    inst->fuel = inst->fuel_limit;
}

int wasm_mem_read(WasmInstance *inst, uint32_t off, void *buf, size_t len) {
    uint64_t avail;
    if (!inst || (!buf && len)) return -1;
    avail = (uint64_t)inst->pages * PAGE_SIZE;
    if ((uint64_t)off + len < off || (uint64_t)off + len > avail) return -1;
    if (len) memcpy(buf, inst->mem + off, len);
    return 0;
}

int wasm_mem_write(WasmInstance *inst, uint32_t off, const void *buf,
                   size_t len) {
    uint64_t avail;
    if (!inst || (!buf && len)) return -1;
    avail = (uint64_t)inst->pages * PAGE_SIZE;
    if ((uint64_t)off + len < off || (uint64_t)off + len > avail) return -1;
    if (len) memcpy(inst->mem + off, buf, len);
    return 0;
}

uint32_t wasm_mem_size(const WasmInstance *inst) {
    return inst ? inst->pages * PAGE_SIZE : 0;
}

static void wasm_trap(WasmInstance *inst, const char *msg) {
    if (!inst->trapped) {
        inst->trapped = 1;
        snprintf(inst->trap, sizeof(inst->trap), "%s", msg ? msg : "trap");
    }
}

static int push(WasmInstance *inst, int64_t v) {
    if (inst->sp >= MAX_STACK) {
        wasm_trap(inst, "operand stack overflow");
        return -1;
    }
    inst->stack[inst->sp++] = v;
    return 0;
}

static int push32(WasmInstance *inst, uint32_t v) {
    return push(inst, (int64_t)(uint64_t)v);
}

static int pop(WasmInstance *inst, int64_t *out) {
    if (inst->sp == 0) {
        wasm_trap(inst, "operand stack underflow");
        return -1;
    }
    *out = inst->stack[--inst->sp];
    return 0;
}

/* --------------------------------------------------------- memory ops */

static int mem_ea(WasmInstance *inst, uint32_t base, uint32_t off,
                  uint32_t width, uint32_t *ea_out) {
    uint64_t ea = (uint64_t)base + off;
    uint64_t avail = (uint64_t)inst->pages * PAGE_SIZE;
    if (ea + width < ea || ea + width > avail) {
        wasm_trap(inst, "memory access out of bounds");
        return -1;
    }
    *ea_out = (uint32_t)ea;
    return 0;
}

static uint16_t get_le16(const uint8_t *p) {
    return (uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8);
}
static uint32_t get_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t get_le64(const uint8_t *p) {
    return (uint64_t)get_le32(p) | ((uint64_t)get_le32(p + 4) << 32);
}
static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}
static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void put_le64(uint8_t *p, uint64_t v) {
    put_le32(p, (uint32_t)v);
    put_le32(p + 4, (uint32_t)(v >> 32));
}

static int load_mem(WasmInstance *inst, uint32_t addr, uint32_t off,
                    unsigned width, uint64_t *out) {
    uint32_t ea;
    const uint8_t *p;
    if (mem_ea(inst, addr, off, width, &ea)) return -1;
    p = inst->mem + ea;
    switch (width) {
    case 1: *out = p[0]; break;
    case 2: *out = get_le16(p); break;
    case 4: *out = get_le32(p); break;
    default: *out = get_le64(p); break;
    }
    return 0;
}

static int store_mem(WasmInstance *inst, uint32_t addr, uint32_t off,
                     unsigned width, uint64_t val) {
    uint32_t ea;
    uint8_t *p;
    if (mem_ea(inst, addr, off, width, &ea)) return -1;
    p = inst->mem + ea;
    switch (width) {
    case 1: p[0] = (uint8_t)val; break;
    case 2: put_le16(p, (uint16_t)val); break;
    case 4: put_le32(p, (uint32_t)val); break;
    default: put_le64(p, val); break;
    }
    return 0;
}

/* ----------------------------------------------------------- execution */

typedef struct {
    int kind; /* 0 block, 1 loop, 2 if, 3 function root */
    int has_else;
    uint32_t body_pc;
    uint32_t else_pc;
    uint32_t end_pc;
    uint32_t entry_sp;
    int arity;
} WLabel;

static int branch_to(WasmInstance *inst, const WFunc *fn, WLabel *labels,
                     uint32_t *pnlabels, uint32_t depth,
                     const uint8_t **pip, int64_t *ret, int *returned) {
    uint32_t ti;
    WLabel *t;
    int64_t carry = 0;
    if (depth >= *pnlabels) {
        wasm_trap(inst, "invalid branch depth");
        return -1;
    }
    ti = *pnlabels - 1 - depth;
    t = &labels[ti];
    if (t->arity) {
        if (inst->sp <= t->entry_sp) {
            wasm_trap(inst, "branch misses result value");
            return -1;
        }
        carry = inst->stack[inst->sp - 1];
    }
    if (t->kind == 1) { /* loop: restart body */
        inst->sp = t->entry_sp;
        *pnlabels = ti + 1;
        *pip = fn->code + t->body_pc;
        *returned = 0;
    } else if (t->kind == 3) { /* function root */
        inst->sp = t->entry_sp;
        *ret = carry;
        *returned = 1;
    } else { /* block / if: exit past end */
        inst->sp = t->entry_sp;
        if (t->arity && push(inst, carry)) return -1;
        *pnlabels = ti;
        *pip = fn->code + t->end_pc + 1;
        *returned = 0;
    }
    return 0;
}

static int invoke(WasmInstance *inst, uint32_t fidx, const int64_t *args,
                  uint32_t nargs, int64_t *out, int *out_has, int depth) {
    const WasmModule *mod = inst->mod;
    const WFunc *fn;
    const WType *ty;
    WLabel labels[MAX_LABELS];
    int64_t locals[MAX_LOCALS];
    uint32_t nlabels = 1, i;
    const uint8_t *code, *ip, *end;
    uint32_t base_sp;
    int result_arity;
    if (inst->trapped) return -1;
    if ((uint32_t)depth > MAX_CALL_DEPTH) {
        wasm_trap(inst, "call depth limit");
        return -1;
    }
    if (fidx >= mod->nfuncs) {
        wasm_trap(inst, "bad function index");
        return -1;
    }
    fn = &mod->funcs[fidx];
    ty = &mod->types[fn->type_idx];
    if (nargs != ty->nparams) {
        wasm_trap(inst, "argument count mismatch");
        return -1;
    }
    if (fn->imported) {
        int64_t rv = 0;
        int hr = 0;
        if (!inst->import_fn) {
            wasm_trap(inst, "import called without host callback");
            return -1;
        }
        if (inst->import_fn(inst->import_user, inst, fn->imp_mod,
                            fn->imp_name, args, nargs, &rv, &hr) != 0) {
            if (!inst->trapped) wasm_trap(inst, "hostcall failed");
            return -1;
        }
        if (ty->nresults) {
            if (!hr) {
                wasm_trap(inst, "hostcall missing result");
                return -1;
            }
            *out = rv;
        } else {
            *out = 0;
        }
        *out_has = ty->nresults != 0;
        return 0;
    }
    if (ty->nparams + fn->local_count > MAX_LOCALS) {
        wasm_trap(inst, "locals limit");
        return -1;
    }
    memset(locals, 0, sizeof(locals));
    for (i = 0; i < nargs; i++) locals[i] = args[i];
    base_sp = inst->sp;
    result_arity = (int)ty->nresults;
    labels[0].kind = 3;
    labels[0].body_pc = 0;
    labels[0].else_pc = UINT32_MAX;
    labels[0].end_pc = fn->code_len - 1;
    labels[0].entry_sp = base_sp;
    labels[0].arity = result_arity;
    labels[0].has_else = 0;
    code = fn->code;
    end = code + fn->code_len;
    ip = code;

    for (;;) {
        uint8_t op;
        uint32_t op_pc;
        if (inst->trapped) return -1;
        if (inst->fuel == 0) {
            wasm_trap(inst, "fuel exhausted");
            return -1;
        }
        inst->fuel--;
        if (ip >= end) {
            wasm_trap(inst, "code fell off end");
            return -1;
        }
        op_pc = (uint32_t)(ip - code);
        op = *ip++;
        switch (op) {
        case 0x00: wasm_trap(inst, "unreachable"); return -1;
        case 0x01: break;
        case 0x02: case 0x03: case 0x04: {
            uint8_t bt;
            int arity;
            uint32_t end_pc;
            if (ip >= end) { wasm_trap(inst, "truncated block"); return -1; }
            bt = *ip++;
            arity = (bt == 0x40) ? 0 : 1;
            end_pc = fn->jump_end[op_pc];
            if (end_pc == UINT32_MAX) {
                wasm_trap(inst, "missing block end");
                return -1;
            }
            if (nlabels >= MAX_LABELS) {
                wasm_trap(inst, "block nesting limit");
                return -1;
            }
            if (op == 0x04) {
                int64_t cond;
                uint32_t else_pc = fn->jump_else[op_pc];
                if (pop(inst, &cond)) return -1;
                if (cond != 0) {
                    labels[nlabels].kind = 2;
                    labels[nlabels].has_else = (else_pc != UINT32_MAX);
                    labels[nlabels].body_pc = (uint32_t)(ip - code);
                    labels[nlabels].else_pc = else_pc;
                    labels[nlabels].end_pc = end_pc;
                    labels[nlabels].entry_sp = inst->sp;
                    labels[nlabels].arity = arity;
                    nlabels++;
                } else if (else_pc != UINT32_MAX) {
                    labels[nlabels].kind = 2;
                    labels[nlabels].has_else = 1;
                    labels[nlabels].body_pc = else_pc + 1;
                    labels[nlabels].else_pc = else_pc;
                    labels[nlabels].end_pc = end_pc;
                    labels[nlabels].entry_sp = inst->sp;
                    labels[nlabels].arity = arity;
                    nlabels++;
                    ip = code + else_pc + 1;
                } else {
                    if (arity != 0) {
                        wasm_trap(inst, "if without else produces value");
                        return -1;
                    }
                    ip = code + end_pc + 1;
                }
            } else {
                labels[nlabels].kind = (op == 0x03) ? 1 : 0;
                labels[nlabels].has_else = 0;
                labels[nlabels].body_pc = (uint32_t)(ip - code);
                labels[nlabels].else_pc = UINT32_MAX;
                labels[nlabels].end_pc = end_pc;
                labels[nlabels].entry_sp = inst->sp;
                labels[nlabels].arity = arity;
                nlabels++;
            }
            break;
        }
        case 0x05: { /* else reached after executing the true branch */
            WLabel *lb;
            if (nlabels == 0 || labels[nlabels - 1].kind != 2 ||
                !labels[nlabels - 1].has_else) {
                wasm_trap(inst, "unexpected else");
                return -1;
            }
            lb = &labels[nlabels - 1];
            if (inst->sp != lb->entry_sp + (uint32_t)lb->arity) {
                wasm_trap(inst, "stack mismatch at else");
                return -1;
            }
            if (lb->arity) {
                int64_t v = inst->stack[lb->entry_sp];
                inst->sp = lb->entry_sp + 1;
                inst->stack[lb->entry_sp] = v;
            } else {
                inst->sp = lb->entry_sp;
            }
            ip = code + lb->end_pc + 1;
            nlabels--;
            break;
        }
        case 0x0b: { /* end */
            WLabel *lb;
            if (nlabels == 0) { wasm_trap(inst, "unexpected end"); return -1; }
            lb = &labels[nlabels - 1];
            if (inst->sp != lb->entry_sp + (uint32_t)lb->arity) {
                wasm_trap(inst, "stack mismatch at end");
                return -1;
            }
            if (lb->kind == 3) {
                int64_t rv = lb->arity ? inst->stack[lb->entry_sp] : 0;
                inst->sp = base_sp;
                *out = rv;
                *out_has = result_arity != 0;
                return 0;
            }
            inst->sp = lb->entry_sp + (uint32_t)lb->arity;
            nlabels--;
            break;
        }
        case 0x0c: case 0x0d: {
            uint32_t d;
            int returned = 0;
            int64_t rv = 0;
            if (rd_ptr_u32(&ip, end, &d)) { wasm_trap(inst, "bad br"); return -1; }
            if (op == 0x0d) {
                int64_t cond;
                if (pop(inst, &cond)) return -1;
                if (!cond) break;
            }
            if (branch_to(inst, fn, labels, &nlabels, d, &ip, &rv,
                          &returned)) return -1;
            if (returned) {
                *out = rv;
                *out_has = result_arity != 0;
                return 0;
            }
            break;
        }
        case 0x0e: {
            uint32_t n, j, chosen = UINT32_MAX, dflt = 0, target;
            int64_t idx;
            int returned = 0;
            int64_t rv = 0;
            if (pop(inst, &idx)) return -1;
            if (rd_ptr_u32(&ip, end, &n) || n > MAX_BR_TABLE) {
                wasm_trap(inst, "bad br_table"); return -1;
            }
            for (j = 0; j < n; j++) {
                uint32_t t;
                if (rd_ptr_u32(&ip, end, &t)) {
                    wasm_trap(inst, "bad br_table"); return -1;
                }
                if ((uint32_t)idx == j) chosen = t;
            }
            if (rd_ptr_u32(&ip, end, &dflt)) {
                wasm_trap(inst, "bad br_table"); return -1;
            }
            target = ((uint32_t)idx < n) ? chosen : dflt;
            if (branch_to(inst, fn, labels, &nlabels, target, &ip, &rv,
                          &returned)) return -1;
            if (returned) {
                *out = rv;
                *out_has = result_arity != 0;
                return 0;
            }
            break;
        }
        case 0x0f: { /* return */
            int64_t rv = 0;
            if (result_arity) {
                if (inst->sp <= base_sp) {
                    wasm_trap(inst, "missing return value");
                    return -1;
                }
                rv = inst->stack[inst->sp - 1];
            }
            inst->sp = base_sp;
            *out = rv;
            *out_has = result_arity != 0;
            return 0;
        }
        case 0x10: { /* call */
            uint32_t ci;
            const WFunc *cf;
            const WType *ct;
            int64_t cargs[MAX_PARAMS];
            int64_t crv = 0;
            int chr = 0;
            if (rd_ptr_u32(&ip, end, &ci) || ci >= mod->nfuncs) {
                wasm_trap(inst, "bad call target");
                return -1;
            }
            cf = &mod->funcs[ci];
            ct = &mod->types[cf->type_idx];
            if (ct->nparams > MAX_PARAMS || inst->sp < ct->nparams) {
                wasm_trap(inst, "call stack underflow");
                return -1;
            }
            for (i = 0; i < ct->nparams; i++)
                cargs[i] = inst->stack[inst->sp - ct->nparams + i];
            inst->sp -= ct->nparams;
            if (invoke(inst, ci, cargs, ct->nparams, &crv, &chr,
                       depth + 1) != 0)
                return -1;
            if (ct->nresults && push(inst, crv)) return -1;
            break;
        }
        case 0x1a: {
            int64_t v;
            if (pop(inst, &v)) return -1;
            break;
        }
        case 0x1b: {
            int64_t cond, b, a;
            if (pop(inst, &cond) || pop(inst, &b) || pop(inst, &a)) return -1;
            if (push(inst, cond ? a : b)) return -1;
            break;
        }
        case 0x20: case 0x21: case 0x22: {
            uint32_t li, nloc = ty->nparams + fn->local_count;
            int64_t v;
            if (rd_ptr_u32(&ip, end, &li) || li >= nloc || li >= MAX_LOCALS) {
                wasm_trap(inst, "bad local index");
                return -1;
            }
            if (op == 0x20) {
                if (push(inst, locals[li])) return -1;
            } else if (op == 0x21) {
                if (pop(inst, &v)) return -1;
                locals[li] = v;
            } else {
                if (inst->sp == 0) {
                    wasm_trap(inst, "operand stack underflow");
                    return -1;
                }
                locals[li] = inst->stack[inst->sp - 1];
            }
            break;
        }
        case 0x23: case 0x24: {
            uint32_t gi;
            int64_t v;
            if (rd_ptr_u32(&ip, end, &gi) || gi >= mod->nglobals) {
                wasm_trap(inst, "bad global index");
                return -1;
            }
            if (op == 0x23) {
                if (push(inst, (int64_t)inst->globals[gi])) return -1;
            } else {
                if (pop(inst, &v)) return -1;
                if (!mod->globals[gi].mut) {
                    wasm_trap(inst, "immutable global write");
                    return -1;
                }
                if (mod->globals[gi].type == 0x7f)
                    inst->globals[gi] = (uint32_t)v;
                else
                    inst->globals[gi] = (uint64_t)v;
            }
            break;
        }
        case 0x28: case 0x29: case 0x2c: case 0x2d: case 0x2e: case 0x2f:
        case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35: {
            uint32_t align, off, addr;
            int64_t av;
            uint64_t raw = 0;
            (void)align;
            if (rd_ptr_u32(&ip, end, &align) || rd_ptr_u32(&ip, end, &off)) {
                wasm_trap(inst, "bad memarg"); return -1;
            }
            if (pop(inst, &av)) return -1;
            addr = (uint32_t)av;
            switch (op) {
            case 0x28:
                if (load_mem(inst, addr, off, 4, &raw) ||
                    push32(inst, (uint32_t)raw)) return -1;
                break;
            case 0x29:
                if (load_mem(inst, addr, off, 8, &raw) ||
                    push(inst, (int64_t)raw)) return -1;
                break;
            case 0x2c:
                if (load_mem(inst, addr, off, 1, &raw) ||
                    push32(inst, (uint32_t)(int32_t)(int8_t)raw)) return -1;
                break;
            case 0x2d:
                if (load_mem(inst, addr, off, 1, &raw) ||
                    push32(inst, (uint32_t)raw)) return -1;
                break;
            case 0x2e:
                if (load_mem(inst, addr, off, 2, &raw) ||
                    push32(inst, (uint32_t)(int32_t)(int16_t)raw)) return -1;
                break;
            case 0x2f:
                if (load_mem(inst, addr, off, 2, &raw) ||
                    push32(inst, (uint32_t)raw)) return -1;
                break;
            case 0x30:
                if (load_mem(inst, addr, off, 1, &raw) ||
                    push(inst, (int64_t)(int8_t)raw)) return -1;
                break;
            case 0x31:
                if (load_mem(inst, addr, off, 1, &raw) ||
                    push(inst, (int64_t)raw)) return -1;
                break;
            case 0x32:
                if (load_mem(inst, addr, off, 2, &raw) ||
                    push(inst, (int64_t)(int16_t)raw)) return -1;
                break;
            case 0x33:
                if (load_mem(inst, addr, off, 2, &raw) ||
                    push(inst, (int64_t)raw)) return -1;
                break;
            case 0x34:
                if (load_mem(inst, addr, off, 4, &raw) ||
                    push(inst, (int64_t)(int32_t)raw)) return -1;
                break;
            case 0x35:
                if (load_mem(inst, addr, off, 4, &raw) ||
                    push(inst, (int64_t)raw)) return -1;
                break;
            }
            break;
        }
        case 0x36: case 0x37: case 0x3a: case 0x3b:
        case 0x3c: case 0x3d: case 0x3e: {
            uint32_t align, off;
            int64_t av, vv;
            (void)align;
            if (rd_ptr_u32(&ip, end, &align) || rd_ptr_u32(&ip, end, &off)) {
                wasm_trap(inst, "bad memarg"); return -1;
            }
            if (pop(inst, &vv) || pop(inst, &av)) return -1;
            switch (op) {
            case 0x36: if (store_mem(inst, (uint32_t)av, off, 4, (uint32_t)vv)) return -1; break;
            case 0x37: if (store_mem(inst, (uint32_t)av, off, 8, (uint64_t)vv)) return -1; break;
            case 0x3a: if (store_mem(inst, (uint32_t)av, off, 1, (uint8_t)vv)) return -1; break;
            case 0x3b: if (store_mem(inst, (uint32_t)av, off, 2, (uint16_t)vv)) return -1; break;
            case 0x3c: if (store_mem(inst, (uint32_t)av, off, 1, (uint8_t)vv)) return -1; break;
            case 0x3d: if (store_mem(inst, (uint32_t)av, off, 2, (uint16_t)vv)) return -1; break;
            case 0x3e: if (store_mem(inst, (uint32_t)av, off, 4, (uint32_t)vv)) return -1; break;
            }
            break;
        }
        case 0x3f: {
            uint8_t zero;
            if (ip >= end) { wasm_trap(inst, "truncated memory.size"); return -1; }
            zero = *ip++;
            (void)zero;
            if (!mod->has_mem) { wasm_trap(inst, "no memory"); return -1; }
            if (push32(inst, inst->pages)) return -1;
            break;
        }
        case 0x40: {
            uint8_t zero;
            int64_t dv;
            uint32_t d, old;
            if (ip >= end) { wasm_trap(inst, "truncated memory.grow"); return -1; }
            zero = *ip++;
            (void)zero;
            if (!mod->has_mem) { wasm_trap(inst, "no memory"); return -1; }
            if (pop(inst, &dv)) return -1;
            d = (uint32_t)dv;
            if (d > inst->mem_limit - inst->pages) {
                if (push32(inst, UINT32_MAX)) return -1;
            } else {
                old = inst->pages;
                if (d) memset(inst->mem + (size_t)old * PAGE_SIZE, 0,
                              (size_t)d * PAGE_SIZE);
                inst->pages += d;
                if (push32(inst, old)) return -1;
            }
            break;
        }
        case 0x41: {
            int32_t v;
            if (rd_ptr_i32(&ip, end, &v)) { wasm_trap(inst, "bad i32.const"); return -1; }
            if (push32(inst, (uint32_t)v)) return -1;
            break;
        }
        case 0x42: {
            int64_t v;
            if (rd_ptr_i64(&ip, end, &v)) { wasm_trap(inst, "bad i64.const"); return -1; }
            if (push(inst, v)) return -1;
            break;
        }
        case 0x45: {
            int64_t a;
            if (pop(inst, &a)) return -1;
            if (push32(inst, (uint32_t)a == 0)) return -1;
            break;
        }
        case 0x46: case 0x47: case 0x48: case 0x49: case 0x4a:
        case 0x4b: case 0x4c: case 0x4d: case 0x4e: case 0x4f: {
            int64_t a, b;
            uint32_t x, y, r = 0;
            if (pop(inst, &b) || pop(inst, &a)) return -1;
            x = (uint32_t)a; y = (uint32_t)b;
            switch (op) {
            case 0x46: r = x == y; break;
            case 0x47: r = x != y; break;
            case 0x48: r = (int32_t)x < (int32_t)y; break;
            case 0x49: r = x < y; break;
            case 0x4a: r = (int32_t)x > (int32_t)y; break;
            case 0x4b: r = x > y; break;
            case 0x4c: r = (int32_t)x <= (int32_t)y; break;
            case 0x4d: r = x <= y; break;
            case 0x4e: r = (int32_t)x >= (int32_t)y; break;
            case 0x4f: r = x >= y; break;
            }
            if (push32(inst, r)) return -1;
            break;
        }
        case 0x50: {
            int64_t a;
            if (pop(inst, &a)) return -1;
            if (push32(inst, (uint64_t)a == 0)) return -1;
            break;
        }
        case 0x51: case 0x52: case 0x53: case 0x54: case 0x55:
        case 0x56: case 0x57: case 0x58: case 0x59: case 0x5a: {
            int64_t a, b;
            uint64_t x, y;
            uint32_t r = 0;
            if (pop(inst, &b) || pop(inst, &a)) return -1;
            x = (uint64_t)a; y = (uint64_t)b;
            switch (op) {
            case 0x51: r = x == y; break;
            case 0x52: r = x != y; break;
            case 0x53: r = (int64_t)x < (int64_t)y; break;
            case 0x54: r = x < y; break;
            case 0x55: r = (int64_t)x > (int64_t)y; break;
            case 0x56: r = x > y; break;
            case 0x57: r = (int64_t)x <= (int64_t)y; break;
            case 0x58: r = x <= y; break;
            case 0x59: r = (int64_t)x >= (int64_t)y; break;
            case 0x5a: r = x >= y; break;
            }
            if (push32(inst, r)) return -1;
            break;
        }
        case 0x67: case 0x68: case 0x69: {
            int64_t a;
            uint32_t x, n = 0;
            if (pop(inst, &a)) return -1;
            x = (uint32_t)a;
            if (op == 0x67) {
                if (!x) n = 32;
                else { while (!(x & 0x80000000u)) { x <<= 1; n++; } }
            } else if (op == 0x68) {
                if (!x) n = 32;
                else { while (!(x & 1u)) { x >>= 1; n++; } }
            } else {
                while (x) { n += x & 1u; x >>= 1; }
            }
            if (push32(inst, n)) return -1;
            break;
        }
        case 0x6a: case 0x6b: case 0x6c: case 0x6d: case 0x6e:
        case 0x6f: case 0x70: case 0x71: case 0x72: case 0x73:
        case 0x74: case 0x75: case 0x76: case 0x77: case 0x78: {
            int64_t a, b;
            uint32_t x, y, r = 0;
            if (pop(inst, &b) || pop(inst, &a)) return -1;
            x = (uint32_t)a; y = (uint32_t)b;
            switch (op) {
            case 0x6a: r = x + y; break;
            case 0x6b: r = x - y; break;
            case 0x6c: r = x * y; break;
            case 0x6d:
                if (!y || ((int32_t)x == INT32_MIN && (int32_t)y == -1)) {
                    wasm_trap(inst, "i32.div_s trap"); return -1;
                }
                r = (uint32_t)((int32_t)x / (int32_t)y); break;
            case 0x6e:
                if (!y) { wasm_trap(inst, "i32.div_u trap"); return -1; }
                r = x / y; break;
            case 0x6f:
                if (!y) { wasm_trap(inst, "i32.rem_s trap"); return -1; }
                r = ((int32_t)y == -1) ? 0 : (uint32_t)((int32_t)x % (int32_t)y);
                break;
            case 0x70:
                if (!y) { wasm_trap(inst, "i32.rem_u trap"); return -1; }
                r = x % y; break;
            case 0x71: r = x & y; break;
            case 0x72: r = x | y; break;
            case 0x73: r = x ^ y; break;
            case 0x74: r = x << (y & 31); break;
            case 0x75: r = (uint32_t)((int32_t)x >> (y & 31)); break;
            case 0x76: r = x >> (y & 31); break;
            case 0x77: {
                uint32_t s = y & 31;
                r = s ? ((x << s) | (x >> (32 - s))) : x;
                break;
            }
            case 0x78: {
                uint32_t s = y & 31;
                r = s ? ((x >> s) | (x << (32 - s))) : x;
                break;
            }
            }
            if (push32(inst, r)) return -1;
            break;
        }
        case 0x79: case 0x7a: case 0x7b: {
            int64_t a;
            uint64_t x, n = 0;
            if (pop(inst, &a)) return -1;
            x = (uint64_t)a;
            if (op == 0x79) {
                if (!x) n = 64;
                else { while (!(x & (1ull << 63))) { x <<= 1; n++; } }
            } else if (op == 0x7a) {
                if (!x) n = 64;
                else { while (!(x & 1ull)) { x >>= 1; n++; } }
            } else {
                while (x) { n += x & 1ull; x >>= 1; }
            }
            if (push(inst, (int64_t)n)) return -1;
            break;
        }
        case 0x7c: case 0x7d: case 0x7e: case 0x7f: case 0x80:
        case 0x81: case 0x82: case 0x83: case 0x84: case 0x85:
        case 0x86: case 0x87: case 0x88: case 0x89: case 0x8a: {
            int64_t a, b;
            uint64_t x, y, r = 0;
            if (pop(inst, &b) || pop(inst, &a)) return -1;
            x = (uint64_t)a; y = (uint64_t)b;
            switch (op) {
            case 0x7c: r = x + y; break;
            case 0x7d: r = x - y; break;
            case 0x7e: r = x * y; break;
            case 0x7f:
                if (!y || ((int64_t)x == INT64_MIN && (int64_t)y == -1)) {
                    wasm_trap(inst, "i64.div_s trap"); return -1;
                }
                r = (uint64_t)((int64_t)x / (int64_t)y); break;
            case 0x80:
                if (!y) { wasm_trap(inst, "i64.div_u trap"); return -1; }
                r = x / y; break;
            case 0x81:
                if (!y) { wasm_trap(inst, "i64.rem_s trap"); return -1; }
                r = ((int64_t)y == -1) ? 0 : (uint64_t)((int64_t)x % (int64_t)y);
                break;
            case 0x82:
                if (!y) { wasm_trap(inst, "i64.rem_u trap"); return -1; }
                r = x % y; break;
            case 0x83: r = x & y; break;
            case 0x84: r = x | y; break;
            case 0x85: r = x ^ y; break;
            case 0x86: r = x << (y & 63); break;
            case 0x87: r = (uint64_t)((int64_t)x >> (y & 63)); break;
            case 0x88: r = x >> (y & 63); break;
            case 0x89: {
                uint64_t s = y & 63;
                r = s ? ((x << s) | (x >> (64 - s))) : x;
                break;
            }
            case 0x8a: {
                uint64_t s = y & 63;
                r = s ? ((x >> s) | (x << (64 - s))) : x;
                break;
            }
            }
            if (push(inst, (int64_t)r)) return -1;
            break;
        }
        case 0xa7: {
            int64_t v;
            if (pop(inst, &v)) return -1;
            if (push32(inst, (uint32_t)(uint64_t)v)) return -1;
            break;
        }
        case 0xac: {
            int64_t v;
            if (pop(inst, &v)) return -1;
            if (push(inst, (int64_t)(int32_t)(uint32_t)v)) return -1;
            break;
        }
        case 0xad: {
            int64_t v;
            if (pop(inst, &v)) return -1;
            if (push(inst, (int64_t)(uint64_t)(uint32_t)v)) return -1;
            break;
        }
        case 0xc0: {
            int64_t v;
            if (pop(inst, &v)) return -1;
            if (push32(inst, (uint32_t)(int32_t)(int8_t)(uint8_t)v)) return -1;
            break;
        }
        case 0xc1: {
            int64_t v;
            if (pop(inst, &v)) return -1;
            if (push32(inst, (uint32_t)(int32_t)(int16_t)(uint16_t)v)) return -1;
            break;
        }
        case 0xc2: {
            int64_t v;
            if (pop(inst, &v)) return -1;
            if (push(inst, (int64_t)(int8_t)(uint8_t)v)) return -1;
            break;
        }
        case 0xc3: {
            int64_t v;
            if (pop(inst, &v)) return -1;
            if (push(inst, (int64_t)(int16_t)(uint16_t)v)) return -1;
            break;
        }
        case 0xc4: {
            int64_t v;
            if (pop(inst, &v)) return -1;
            if (push(inst, (int64_t)(int32_t)(uint32_t)v)) return -1;
            break;
        }
        default:
            wasm_trap(inst, "unsupported instruction");
            return -1;
        }
    }
}

int wasm_call_export(WasmInstance *inst, const char *name,
                     const int64_t *args, uint32_t nargs,
                     int64_t *ret, int *has_ret,
                     WasmImportFn import_fn, void *import_user,
                     char *err, size_t errlen) {
    uint32_t i, fidx = UINT32_MAX;
    const WFunc *fn;
    const WType *ty;
    int64_t rv = 0;
    int hr = 0;
    int rc;
    if (!inst || !name) return -1;
    if (ret) *ret = 0;
    if (has_ret) *has_ret = 0;
    for (i = 0; i < inst->mod->nexports; i++) {
        if (inst->mod->exports[i].kind == 0 &&
            !strcmp(inst->mod->exports[i].name, name)) {
            fidx = inst->mod->exports[i].index;
            break;
        }
    }
    if (fidx == UINT32_MAX || fidx >= inst->mod->nfuncs) {
        if (err && errlen) snprintf(err, errlen, "wasm: export not found");
        return -1;
    }
    fn = &inst->mod->funcs[fidx];
    ty = &inst->mod->types[fn->type_idx];
    if (nargs != ty->nparams) {
        if (err && errlen)
            snprintf(err, errlen, "wasm: export argument mismatch");
        return -1;
    }
    inst->sp = 0;
    inst->trapped = 0;
    inst->trap[0] = 0;
    inst->fuel = inst->fuel_limit;
    inst->import_fn = import_fn;
    inst->import_user = import_user;
    rc = invoke(inst, fidx, args, nargs, &rv, &hr, 0);
    if (rc != 0 || inst->trapped) {
        if (err && errlen)
            snprintf(err, errlen, "wasm: %s",
                     inst->trap[0] ? inst->trap : "trap");
        return -1;
    }
    if (ret) *ret = rv;
    if (has_ret) *has_ret = hr;
    return 0;
}
