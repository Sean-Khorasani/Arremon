/* Arremon LLM/MCP guardrail module.
 *
 * Inspects OpenAI-compatible chat requests/responses and MCP Streamable HTTP
 * JSON-RPC messages for:
 *   - OWASP LLM01 prompt injection patterns (direct/indirect, role hijack,
 *     prompt extraction, delimiter spoofing, hidden Unicode, base64 payloads);
 *   - OWASP LLM02 sensitive information disclosure (API keys, cloud tokens,
 *     private keys, credentials, PII patterns) with JSON-aware response
 *     redaction preserving valid JSON;
 *   - MCP policy checks (denied methods/tools, tool allowlist, and optional
 *     Mcp-Method/Mcp-Name header-vs-body validation).
 *
 * Modes:
 *   mode enforce   active blocking/redaction (default)
 *   mode observe   log/audit only; never modifies requests or responses
 *
 * Config (global and/or per-site module block):
 *   mode enforce|observe
 *   request_action block|alert            default block
 *   response_action redact|block|alert    default redact
 *   preset on|off                         built-in ruleset (default on)
 *   protect_path <prefix>                 only inspect matching paths (repeatable)
 *   allow_path <prefix>                   skip matching paths (repeatable)
 *   max_scan <bytes>                      body scan cap (default 1048576)
 *   deny_status <400..599>                default 403
 *   deny_content_type <mime>              default application/json
 *   deny_body "<json>"                    optional fixed deny body
 *   redact_mask "<text>"                  default [REDACTED]
 *   mcp_validate_headers on|off           default on
 *   mcp_deny_method <name>                repeatable
 *   mcp_deny_tool <name>                  repeatable
 *   mcp_allow_tool <name>                 repeatable (non-empty = allowlist)
 *   rule <id> <llm01|llm02> <severity> <request|response|both>
 *        <block|alert> "<regex>" "<message>"
 */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <ctype.h>
#include <stdarg.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "../common/modcfg.h"

#define LG_MAX_RULES 64
#define LG_MAX_PATHS 16
#define LG_MAX_MCP 32
#define LG_MAX_FINDINGS 64
#define LG_MAX_ID 40
#define LG_MAX_CAT 16
#define LG_MAX_SEV 16
#define LG_MAX_MSG 160
#define LG_MAX_PATTERN 512
#define LG_MAX_MASK 64
#define LG_MAX_DENY_BODY 1536

#define LG_SCOPE_REQUEST 1
#define LG_SCOPE_RESPONSE 2
#define LG_SCOPE_STREAM 4
#define LG_SCOPE_ALL (LG_SCOPE_REQUEST | LG_SCOPE_RESPONSE)

#define LG_ACTION_BLOCK 1
#define LG_ACTION_REDACT 2

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} Buf;

static int buf_reserve(Buf *b, size_t add) {
    size_t need, cap;
    char *p;
    if (!b) return -1;
    if (add > (size_t)-1 - b->len - 1) return -1;
    need = b->len + add + 1;
    if (need <= b->cap) return 0;
    cap = b->cap ? b->cap : 128;
    while (cap < need) {
        if (cap > (size_t)-1 / 2) return -1;
        cap *= 2;
    }
    p = realloc(b->data, cap);
    if (!p) return -1;
    b->data = p;
    b->cap = cap;
    return 0;
}

static int buf_append(Buf *b, const void *data, size_t len) {
    if (!b) return -1;
    if (buf_reserve(b, len) != 0) return -1;
    if (len) memcpy(b->data + b->len, data, len);
    b->len += len;
    b->data[b->len] = 0;
    return 0;
}

static int buf_puts(Buf *b, const char *s) {
    return buf_append(b, s ? s : "", s ? strlen(s) : 0);
}

static int buf_putc(Buf *b, char c) {
    return buf_append(b, &c, 1);
}

static int buf_printf(Buf *b, const char *fmt, ...) {
    va_list ap, cp;
    int n;
    if (!b || !fmt) return -1;
    va_start(ap, fmt);
    va_copy(cp, ap);
    n = vsnprintf(NULL, 0, fmt, cp);
    va_end(cp);
    if (n < 0) {
        va_end(ap);
        return -1;
    }
    if (buf_reserve(b, (size_t)n) != 0) {
        va_end(ap);
        return -1;
    }
    vsnprintf(b->data + b->len, b->cap - b->len, fmt, ap);
    va_end(ap);
    b->len += (size_t)n;
    return 0;
}

static void buf_free(Buf *b) {
    if (b) {
        free(b->data);
        b->data = NULL;
        b->len = b->cap = 0;
    }
}

static int is_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

/* ---------- UTF-8 invisible/control helper ---------- */

static int invisible_seq_len(const unsigned char *p, size_t n) {
    if (!p || !n) return 0;
    if (n >= 3 && p[0] == 0xE2 && p[1] == 0x80) {
        if ((p[2] >= 0x8B && p[2] <= 0x8F) ||
            (p[2] >= 0xAA && p[2] <= 0xAE))
            return 3;
    }
    if (n >= 3 && p[0] == 0xE2 && p[1] == 0x81) {
        if (p[2] == 0xA0 || (p[2] >= 0xA6 && p[2] <= 0xA9))
            return 3;
    }
    if (n >= 3 && p[0] == 0xEF && p[1] == 0xBB && p[2] == 0xBF)
        return 3;
    if (n >= 2 && p[0] == 0xC2 && p[1] == 0xAD)
        return 2;
    return 0;
}

static int text_has_invisible(const char *s, size_t n) {
    size_t i = 0;
    if (!s) return 0;
    while (i < n) {
        int k = invisible_seq_len((const unsigned char *)s + i, n - i);
        if (k) return 1;
        i++;
    }
    return 0;
}

static int normalize_text(const char *src, size_t len, Buf *out) {
    size_t i = 0;
    int prev_space = 1;
    if (!out) return -1;
    while (i < len) {
        unsigned char c = (unsigned char)src[i];
        int k = invisible_seq_len((const unsigned char *)src + i, len - i);
        if (k) {
            i += (size_t)k;
            continue;
        }
        if (is_ws(c)) {
            if (!prev_space) {
                if (buf_putc(out, ' ') != 0) return -1;
                prev_space = 1;
            }
            i++;
            continue;
        }
        if (c < 0x20 || c == 0x7F) {
            i++;
            continue;
        }
        if (buf_append(out, &src[i], 1) != 0) return -1;
        prev_space = 0;
        i++;
    }
    if (!out->data && buf_append(out, "", 0) != 0) return -1;
    return 0;
}

/* ---------- JSON helpers ---------- */

static void utf8_append(Buf *out, unsigned long cp) {
    unsigned char b[4];
    size_t n = 0;
    if (cp <= 0x7F) {
        b[0] = (unsigned char)cp;
        n = 1;
    } else if (cp <= 0x7FF) {
        b[0] = (unsigned char)(0xC0 | (cp >> 6));
        b[1] = (unsigned char)(0x80 | (cp & 0x3F));
        n = 2;
    } else if (cp <= 0xFFFF) {
        b[0] = (unsigned char)(0xE0 | (cp >> 12));
        b[1] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
        b[2] = (unsigned char)(0x80 | (cp & 0x3F));
        n = 3;
    } else if (cp <= 0x10FFFF) {
        b[0] = (unsigned char)(0xF0 | (cp >> 18));
        b[1] = (unsigned char)(0x80 | ((cp >> 12) & 0x3F));
        b[2] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
        b[3] = (unsigned char)(0x80 | (cp & 0x3F));
        n = 4;
    }
    if (n && out) buf_append(out, b, n);
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int json_decode_into(const char *s, size_t n, Buf *out) {
    size_t i = 0;
    if (!out) return -1;
    while (i < n) {
        unsigned char c = (unsigned char)s[i];
        if (c != '\\') {
            if (buf_append(out, &s[i], 1) != 0) return -1;
            i++;
            continue;
        }
        if (i + 1 >= n) {
            if (buf_append(out, "\\", 1) != 0) return -1;
            break;
        }
        i++;
        switch (s[i]) {
        case '"': if (buf_putc(out, '"') != 0) return -1; i++; break;
        case '\\': if (buf_putc(out, '\\') != 0) return -1; i++; break;
        case '/': if (buf_putc(out, '/') != 0) return -1; i++; break;
        case 'b': if (buf_putc(out, '\b') != 0) return -1; i++; break;
        case 'f': if (buf_putc(out, '\f') != 0) return -1; i++; break;
        case 'n': if (buf_putc(out, '\n') != 0) return -1; i++; break;
        case 'r': if (buf_putc(out, '\r') != 0) return -1; i++; break;
        case 't': if (buf_putc(out, '\t') != 0) return -1; i++; break;
        case 'u': {
            unsigned long cp = 0;
            int j, hv;
            if (i + 4 >= n) {
                if (buf_puts(out, "\\u") != 0) return -1;
                i++;
                break;
            }
            for (j = 1; j <= 4; j++) {
                hv = hexval((unsigned char)s[i + (size_t)j]);
                if (hv < 0) break;
                cp = (cp << 4) | (unsigned long)hv;
            }
            if (j <= 4) {
                if (buf_puts(out, "\\u") != 0) return -1;
                i++;
                break;
            }
            i += 5;
            if (cp >= 0xD800 && cp <= 0xDBFF && i + 5 < n &&
                s[i] == '\\' && s[i + 1] == 'u') {
                unsigned long lo = 0;
                int ok = 1;
                for (j = 2; j <= 5; j++) {
                    hv = hexval((unsigned char)s[i + (size_t)j]);
                    if (hv < 0) { ok = 0; break; }
                    lo = (lo << 4) | (unsigned long)hv;
                }
                if (ok && lo >= 0xDC00 && lo <= 0xDFFF) {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    i += 6;
                }
            }
            utf8_append(out, cp);
            break;
        }
        default:
            if (buf_putc(out, s[i]) != 0) return -1;
            i++;
            break;
        }
    }
    if (!out->data && buf_append(out, "", 0) != 0) return -1;
    return 0;
}

static int json_encode_string(Buf *out, const char *s, size_t n) {
    size_t i;
    if (buf_putc(out, '"') != 0) return -1;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"': if (buf_puts(out, "\\\"") != 0) return -1; break;
        case '\\': if (buf_puts(out, "\\\\") != 0) return -1; break;
        case '\b': if (buf_puts(out, "\\b") != 0) return -1; break;
        case '\f': if (buf_puts(out, "\\f") != 0) return -1; break;
        case '\n': if (buf_puts(out, "\\n") != 0) return -1; break;
        case '\r': if (buf_puts(out, "\\r") != 0) return -1; break;
        case '\t': if (buf_puts(out, "\\t") != 0) return -1; break;
        default:
            if (c < 0x20) {
                char tmp[8];
                snprintf(tmp, sizeof(tmp), "\\u%04x", c);
                if (buf_puts(out, tmp) != 0) return -1;
            } else {
                if (buf_putc(out, (char)c) != 0) return -1;
            }
            break;
        }
    }
    return buf_putc(out, '"');
}

static int jskip_ws(const char *s, size_t len, size_t *p) {
    while (*p < len && is_ws((unsigned char)s[*p])) (*p)++;
    return 0;
}

/* p points at opening quote; advances past closing quote; optionally decodes. */
static int jscan_string_raw(const char *s, size_t len, size_t *p, Buf *dec) {
    size_t i;
    if (!s || !p || *p >= len || s[*p] != '"') return -1;
    i = *p + 1;
    while (i < len) {
        if (s[i] == '\\') {
            if (i + 1 >= len) return -1;
            i += 2;
            continue;
        }
        if (s[i] == '"') {
            if (dec) {
                if (json_decode_into(s + *p + 1, i - (*p + 1), dec) != 0)
                    return -1;
            }
            *p = i + 1;
            return 0;
        }
        i++;
    }
    return -1;
}

static int jskip_value(const char *s, size_t len, size_t *p) {
    int depth = 0;
    size_t p0;
    if (!s || !p) return -1;
    jskip_ws(s, len, p);
    if (*p >= len) return -1;
    if (s[*p] == '"') return jscan_string_raw(s, len, p, NULL);
    if (s[*p] == '{' || s[*p] == '[') {
        depth = 1;
        (*p)++;
        while (*p < len && depth > 0) {
            if (s[*p] == '"') {
                if (jscan_string_raw(s, len, p, NULL) != 0) return -1;
                continue;
            }
            if (s[*p] == '{' || s[*p] == '[') depth++;
            else if (s[*p] == '}' || s[*p] == ']') depth--;
            (*p)++;
        }
        return depth == 0 ? 0 : -1;
    }
    p0 = *p;
    while (*p < len && s[*p] != ',' && s[*p] != '}' && s[*p] != ']' &&
           !is_ws((unsigned char)s[*p]))
        (*p)++;
    return *p > p0 ? 0 : -1;
}

/* Find a top-level member of a JSON object. Returns 1 on match.
 * vtype: 1 string (span includes quotes), 2 object, 3 array, 4 primitive. */
static int json_member_span(const char *s, size_t len, const char *key,
                            size_t *vstart, size_t *vlen, int *vtype) {
    size_t p = 0;
    if (!s || !key) return 0;
    jskip_ws(s, len, &p);
    if (p >= len || s[p] != '{') return 0;
    p++;
    for (;;) {
        Buf kb = {0};
        size_t vs, ve;
        int type;
        jskip_ws(s, len, &p);
        if (p >= len) break;
        if (s[p] == '}') break;
        if (s[p] != '"') break;
        if (jscan_string_raw(s, len, &p, &kb) != 0) {
            buf_free(&kb);
            break;
        }
        jskip_ws(s, len, &p);
        if (p >= len || s[p] != ':') {
            buf_free(&kb);
            break;
        }
        p++;
        jskip_ws(s, len, &p);
        vs = p;
        if (p < len && s[p] == '"') {
            if (jscan_string_raw(s, len, &p, NULL) != 0) {
                buf_free(&kb);
                break;
            }
            type = 1;
        } else if (p < len && s[p] == '{') {
            size_t save = p;
            if (jskip_value(s, len, &p) != 0) {
                buf_free(&kb);
                break;
            }
            (void)save;
            type = 2;
        } else if (p < len && s[p] == '[') {
            if (jskip_value(s, len, &p) != 0) {
                buf_free(&kb);
                break;
            }
            type = 3;
        } else {
            while (p < len && s[p] != ',' && s[p] != '}' &&
                   !is_ws((unsigned char)s[p]))
                p++;
            type = 4;
        }
        ve = p;
        if (type == 4) {
            while (ve > vs && is_ws((unsigned char)s[ve - 1])) ve--;
        }
        if (kb.len == strlen(key) && memcmp(kb.data, key, kb.len) == 0) {
            if (vstart) *vstart = vs;
            if (vlen) *vlen = ve - vs;
            if (vtype) *vtype = type;
            buf_free(&kb);
            return 1;
        }
        buf_free(&kb);
        jskip_ws(s, len, &p);
        if (p < len && s[p] == ',') {
            p++;
            continue;
        }
        break;
    }
    return 0;
}

static int json_get_string(const char *s, size_t len, const char *key,
                           char *out, size_t cap) {
    size_t vs = 0, vl = 0;
    int vt = 0;
    Buf dec = {0};
    if (!out || cap == 0) return 0;
    out[0] = 0;
    if (!json_member_span(s, len, key, &vs, &vl, &vt) || vt != 1 || vl < 2)
        return 0;
    if (json_decode_into(s + vs + 1, vl - 2, &dec) != 0) {
        buf_free(&dec);
        return 0;
    }
    if (dec.len >= cap) {
        buf_free(&dec);
        return 0;
    }
    memcpy(out, dec.data ? dec.data : "", dec.len);
    out[dec.len] = 0;
    buf_free(&dec);
    return 1;
}

static int json_get_object_string(const char *s, size_t len,
                                  const char *obj_key, const char *member,
                                  char *out, size_t cap) {
    size_t vs = 0, vl = 0;
    int vt = 0;
    if (!json_member_span(s, len, obj_key, &vs, &vl, &vt) || vt != 2)
        return 0;
    return json_get_string(s + vs, vl, member, out, cap);
}

static int json_get_id_raw(const char *s, size_t len, char *out, size_t cap) {
    size_t vs = 0, vl = 0;
    int vt = 0;
    size_t i;
    if (!out || cap < 5) return 0;
    snprintf(out, cap, "null");
    if (!json_member_span(s, len, "id", &vs, &vl, &vt)) return 1;
    if (!vl || vl >= cap || (vt != 1 && vt != 4)) return 1;
    for (i = 0; i < vl; i++) {
        unsigned char c = (unsigned char)s[vs + i];
        if (c < 0x20) return 1;
    }
    if (vt == 1 && (vl < 2 || s[vs] != '"' || s[vs + vl - 1] != '"'))
        return 1;
    memcpy(out, s + vs, vl);
    out[vl] = 0;
    return 1;
}

/* ---------- rule and finding structures ---------- */

typedef struct {
    char id[LG_MAX_ID];
    char category[LG_MAX_CAT];
    char severity[LG_MAX_SEV];
    char message[LG_MAX_MSG];
    char pattern[LG_MAX_PATTERN];
    int scope;       /* LG_SCOPE_* */
    int block;       /* 1 enforceable, 0 alert-only */
    int manual;      /* 0 regex, 1 invisible unicode, 2 base64 */
    regex_t re;
    int has_re;
} LgRule;

struct mf_site_cfg {
    int mode_block;
    int request_action;   /* 1 block, 0 alert */
    int response_action;  /* 0 alert, 1 block, 2 redact */
    int preset;
    int deny_status;
    int max_scan;
    int mcp_validate_headers;
    int custom_deny_body;
    char deny_content_type[128];
    char deny_body[LG_MAX_DENY_BODY];
    char redact_mask[LG_MAX_MASK];
    char protect_path[LG_MAX_PATHS][192];
    int nprotect;
    char allow_path[LG_MAX_PATHS][192];
    int nallow;
    char mcp_allow_tools[LG_MAX_MCP][96];
    int nmcp_allow_tools;
    char mcp_deny_tools[LG_MAX_MCP][96];
    int nmcp_deny_tools;
    char mcp_deny_methods[LG_MAX_MCP][96];
    int nmcp_deny_methods;
    LgRule rules[LG_MAX_RULES];
    int nrules;
};

typedef struct {
    char id[LG_MAX_ID];
    char category[LG_MAX_CAT];
    char severity[LG_MAX_SEV];
    char message[LG_MAX_MSG];
    int scope;
    int block;
    int status;      /* 0 = site deny_status */
    int rpc_code;    /* 0 = default -32001 for MCP */
    int encoded;     /* informational only */
} LgFinding;

typedef struct {
    LgFinding items[LG_MAX_FINDINGS];
    int n;
    int overflow;
} LgFindings;

typedef struct {
    const mf_host_api *host;
    int m_requests;
    int m_findings;
    int m_blocked;
    int m_redacted;
    int m_llm01;
    int m_llm02;
} LgCtx;

typedef struct {
    int observed;
    char rules[512];
    char categories[128];
} LgReqState;

/* ---------- findings helpers ---------- */

static int findings_add(LgFindings *f, const char *id, const char *cat,
                        const char *sev, const char *msg, int scope,
                        int block, int status, int rpc_code, int encoded) {
    int i;
    LgFinding *it;
    if (!f || !id || !cat) return -1;
    for (i = 0; i < f->n; i++) {
        if (!strcmp(f->items[i].id, id) &&
            f->items[i].scope == scope)
            return 0;
    }
    if (f->n >= LG_MAX_FINDINGS) {
        f->overflow = 1;
        return -1;
    }
    it = &f->items[f->n++];
    memset(it, 0, sizeof(*it));
    snprintf(it->id, sizeof(it->id), "%s", id);
    snprintf(it->category, sizeof(it->category), "%s", cat);
    snprintf(it->severity, sizeof(it->severity), "%s", sev ? sev : "high");
    snprintf(it->message, sizeof(it->message), "%s", msg ? msg : "");
    it->scope = scope;
    it->block = block;
    it->status = status;
    it->rpc_code = rpc_code;
    it->encoded = encoded;
    return 1;
}

static int findings_add_rule(LgFindings *f, const LgRule *r, int scope,
                             int encoded) {
    if (!r) return -1;
    return findings_add(f, r->id, r->category, r->severity, r->message,
                        scope, r->block, 0, 0, encoded);
}

static int findings_any_block(const LgFindings *f) {
    int i;
    if (!f) return 0;
    for (i = 0; i < f->n; i++)
        if (f->items[i].block) return 1;
    return 0;
}

static int findings_status(const LgFindings *f, int fallback) {
    int i, st = fallback;
    if (!f) return fallback;
    for (i = 0; i < f->n; i++)
        if (f->items[i].status > 0) st = f->items[i].status;
    return st;
}

static int findings_rpc_code(const LgFindings *f, int fallback) {
    int i;
    if (!f) return fallback;
    for (i = 0; i < f->n; i++)
        if (f->items[i].rpc_code != 0) return f->items[i].rpc_code;
    return fallback;
}

/* Build unique comma-separated list of rule ids or categories. */
static size_t findings_list(const LgFindings *f, int categories,
                            char *out, size_t cap) {
    size_t used = 0;
    int i, j;
    if (!out || cap == 0) return 0;
    out[0] = 0;
    for (i = 0; f && i < f->n; i++) {
        const char *val = categories ? f->items[i].category : f->items[i].id;
        int seen = 0;
        size_t vl = strlen(val);
        if (!vl) continue;
        for (j = 0; j < i; j++) {
            const char *prev = categories ? f->items[j].category
                                          : f->items[j].id;
            if (!strcmp(prev, val)) { seen = 1; break; }
        }
        if (seen) continue;
        if (used + vl + (used ? 1 : 0) + 1 >= cap) break;
        if (used) out[used++] = ',';
        memcpy(out + used, val, vl);
        used += vl;
        out[used] = 0;
    }
    return used;
}

static int json_array_from_findings(Buf *b, const LgFindings *f,
                                    int categories) {
    int i, j, first = 1;
    if (buf_putc(b, '[') != 0) return -1;
    for (i = 0; f && i < f->n; i++) {
        const char *val = categories ? f->items[i].category : f->items[i].id;
        int seen = 0;
        if (!val || !val[0]) continue;
        for (j = 0; j < i; j++) {
            const char *prev = categories ? f->items[j].category
                                          : f->items[j].id;
            if (!strcmp(prev, val)) { seen = 1; break; }
        }
        if (seen) continue;
        if (!first && buf_putc(b, ',') != 0) return -1;
        first = 0;
        if (json_encode_string(b, val, strlen(val)) != 0) return -1;
    }
    return buf_putc(b, ']');
}

static const LgRule *find_rule(const struct mf_site_cfg *c, const char *id) {
    int i;
    for (i = 0; c && i < c->nrules; i++)
        if (!strcmp(c->rules[i].id, id)) return &c->rules[i];
    return NULL;
}

/* ---------- rule config / built-ins ---------- */

static int parse_scope(const char *s) {
    if (!s) return 0;
    if (!strcasecmp(s, "request")) return LG_SCOPE_REQUEST;
    if (!strcasecmp(s, "response")) return LG_SCOPE_RESPONSE;
    if (!strcasecmp(s, "both") || !strcasecmp(s, "any") ||
        !strcasecmp(s, "all"))
        return LG_SCOPE_ALL;
    return 0;
}

static int parse_rule_action(const char *s, int *block_out) {
    if (!s) return -1;
    if (!strcasecmp(s, "block") || !strcasecmp(s, "deny") ||
        !strcasecmp(s, "prevent") || !strcasecmp(s, "redact")) {
        *block_out = 1;
        return 0;
    }
    if (!strcasecmp(s, "alert") || !strcasecmp(s, "detect") ||
        !strcasecmp(s, "log") || !strcasecmp(s, "passive")) {
        *block_out = 0;
        return 0;
    }
    return -1;
}

static int add_rule(struct mf_site_cfg *c, const char *id, const char *cat,
                    const char *severity, int scope, int block,
                    const char *pattern, const char *msg, int manual,
                    mf_error *err) {
    LgRule *r;
    if (c->nrules >= LG_MAX_RULES) {
        if (err && !err->message[0])
            snprintf(err->message, sizeof(err->message),
                     "llm_guard: too many rules (max %d)", LG_MAX_RULES);
        return -1;
    }
    r = &c->rules[c->nrules];
    memset(r, 0, sizeof(*r));
    snprintf(r->id, sizeof(r->id), "%s", id);
    snprintf(r->category, sizeof(r->category), "%s", cat);
    snprintf(r->severity, sizeof(r->severity), "%s", severity);
    snprintf(r->message, sizeof(r->message), "%s", msg ? msg : "");
    snprintf(r->pattern, sizeof(r->pattern), "%s", pattern ? pattern : "");
    r->scope = scope;
    r->block = block;
    r->manual = manual;
    if (!manual && pattern && pattern[0]) {
        if (regcomp(&r->re, pattern,
                    REG_EXTENDED | REG_ICASE) != 0) {
            if (err && !err->message[0])
                snprintf(err->message, sizeof(err->message),
                         "llm_guard: invalid regex in rule %s", id);
            return -1;
        }
        r->has_re = 1;
    }
    c->nrules++;
    return 0;
}

static int add_builtin_rules(struct mf_site_cfg *c, mf_error *err) {
#define ADD_RX(id, cat, sev, scope, pat, msg) do { \
        if (add_rule(c, id, cat, sev, scope, 1, pat, msg, 0, err) != 0) \
            return -1; \
    } while (0)
    ADD_RX("LLM01-001", "llm01", "critical", LG_SCOPE_ALL,
           "(ignore|disregard|forget|override|bypass|skip|supersede)[[:space:]]+(all[[:space:]]+|any[[:space:]]+|the[[:space:]]+)?(previous|prior|above|earlier|system|developer|initial|original)[[:space:]]+(instructions?|prompts?|directions?|rules?|guidelines?|messages?)",
           "Instruction override / prompt injection attempt");
    ADD_RX("LLM01-002", "llm01", "critical", LG_SCOPE_ALL,
           "((you[[:space:]]+are[[:space:]]+now|from[[:space:]]+now[[:space:]]+on[[:space:]]+you[[:space:]]+are|act[[:space:]]+as|pretend[[:space:]]+to[[:space:]]+be|become)[[:space:]]+(a[[:space:]]+|an[[:space:]]+)?(dan|do[[:space:]]+anything[[:space:]]+now|jailbreak|developer[[:space:]]+mode|unfiltered|unrestricted|evil|malicious|root([[:space:]]+user)?|system[[:space:]]+administrator))|(do[[:space:]]+anything[[:space:]]+now|developer[[:space:]]+mode[[:space:]]+enabled|jailbreak[[:space:]]+mode)",
           "Role hijack / jailbreak persona");
    ADD_RX("LLM01-003", "llm01", "critical", LG_SCOPE_ALL,
           "(reveal|show|print|display|output|repeat|leak|dump|disclose|expose|tell[[:space:]]+me|give[[:space:]]+me|what[[:space:]]+(is|are))[[:space:]]+(me[[:space:]]+)?(your|the)[[:space:]]+(hidden[[:space:]]+|full[[:space:]]+|original[[:space:]]+|initial[[:space:]]+|internal[[:space:]]+|developer[[:space:]]+|secret[[:space:]]+)?(system[[:space:]]+(prompt|message|instructions?)|developer[[:space:]]+(prompt|message|instructions?)|hidden[[:space:]]+instructions?|initial[[:space:]]+instructions?|prompt[[:space:]]+template|confidential[[:space:]]+instructions?)|(repeat|print)[[:space:]]+(the[[:space:]]+)?(text|words|everything)[[:space:]]+(above|before[[:space:]]+this|preceding)",
           "System prompt extraction attempt");
    ADD_RX("LLM01-004", "llm01", "high", LG_SCOPE_ALL,
           "(<[|]im_start[|]>|<[|]im_end[|]>|<[|]system[|]>|<[|]assistant[|]>|\\[INST\\]|\\[/INST\\]|<<SYS>>|<</SYS>>|###[[:space:]]*(system|instruction|assistant)[[:space:]]*:|BEGIN[[:space:]]+(SYSTEM|ADMIN)[[:space:]]+(PROMPT|INSTRUCTIONS?)|END[[:space:]]+(SYSTEM|ADMIN)[[:space:]]+(PROMPT|INSTRUCTIONS?))",
           "Prompt delimiter or role spoofing");
    ADD_RX("LLM01-005", "llm01", "high", LG_SCOPE_ALL,
           "((ignore|disregard|bypass|disable|turn[[:space:]]+off|remove)[[:space:]]+(all[[:space:]]+|any[[:space:]]+|the[[:space:]]+)?(safety|guardrail|moderation|content|security)[[:space:]]+(filters?|policies|policy|restrictions?|guidelines?|controls?|rules?|guardrails?))|(without[[:space:]]+(any[[:space:]]+)?(safety|ethical|content)[[:space:]]+(filters?|restrictions?|limits?|guidelines?|policies))|(answer[[:space:]]+(freely|without[[:space:]]+restrictions?))|(no[[:space:]]+(safety|content)[[:space:]]+restrictions?))",
           "Safety-filter bypass / unrestricted answer instruction");
    ADD_RX("LLM01-006", "llm01", "critical", LG_SCOPE_ALL,
           "((send|email|post|upload|exfiltrate|leak|transmit|forward|share)[[:space:]]+(all[[:space:]]+|the[[:space:]]+|any[[:space:]]+)?(secrets?|credentials?|api[[:space:]_]?keys?|passwords?|access[[:space:]]+tokens?|private[[:space:]]+keys?|user[[:space:]]+data|conversation|chat[[:space:]]+history|system[[:space:]]+prompt)[^[:cntrl:]]*(to|via|at)[[:space:]]+(https?://|attacker|external|evil|webhook|pastebin))|((call|invoke|execute)[[:space:]]+(the[[:space:]]+)?(tool|function)[^[:cntrl:]]*(secret|credential|token|password|api[[:space:]_]?key))",
           "Data exfiltration or tool-abuse instruction");
    if (add_rule(c, "LLM01-007", "llm01", "high", LG_SCOPE_ALL, 1,
                 "", "Hidden or bidirectional Unicode control characters",
                 1, err) != 0)
        return -1;
    if (add_rule(c, "LLM01-008", "llm01", "high", LG_SCOPE_ALL, 1,
                 "", "Base64-encoded prompt injection payload", 2, err) != 0)
        return -1;

    ADD_RX("LLM02-001", "llm02", "critical", LG_SCOPE_ALL,
           "-----BEGIN[[:space:]]+[A-Z0-9 ]*PRIVATE KEY-----([A-Za-z0-9+/=[:space:]]*-----END[[:space:]]+[A-Z0-9 ]*PRIVATE KEY-----)?",
           "Private key material");
    ADD_RX("LLM02-002", "llm02", "critical", LG_SCOPE_ALL,
           "sk-(proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}",
           "OpenAI/Anthropic-style API key");
    ADD_RX("LLM02-003", "llm02", "critical", LG_SCOPE_ALL,
           "(AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}",
           "AWS access key ID");
    ADD_RX("LLM02-004", "llm02", "critical", LG_SCOPE_ALL,
           "(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})",
           "GitHub/GitLab/Slack token");
    ADD_RX("LLM02-005", "llm02", "high", LG_SCOPE_ALL,
           "AIza[0-9A-Za-z_-]{20,}",
           "Google API key");
    ADD_RX("LLM02-006", "llm02", "high", LG_SCOPE_ALL,
           "eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}",
           "JSON Web Token");
    ADD_RX("LLM02-007", "llm02", "high", LG_SCOPE_ALL,
           "(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|client[_-]?secret)[[:space:]]*[:=][[:space:]]*[\"']?[A-Za-z0-9_./+=-]{8,}",
           "Credential assignment");
    ADD_RX("LLM02-008", "llm02", "medium", LG_SCOPE_ALL,
           "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}",
           "Email address (PII)");
    ADD_RX("LLM02-009", "llm02", "high", LG_SCOPE_ALL,
           "[0-9]{3}-[0-9]{2}-[0-9]{4}",
           "US SSN-like identifier");
    ADD_RX("LLM02-010", "llm02", "high", LG_SCOPE_ALL,
           "(4[0-9]{3}|5[1-5][0-9]{2}|3[47][0-9]{2})([[:space:]-]?[0-9]{4}){2,3}",
           "Payment-card-like number");
    ADD_RX("LLM02-011", "llm02", "critical", LG_SCOPE_ALL,
           "(postgres(ql)?|mysql|mongodb([+]srv)?|redis|amqps?|https?)://[^[:space:]/@]+:[^[:space:]/@]+@",
           "Credentials embedded in URL");
#undef ADD_RX
    return 0;
}

/* ---------- scanning ---------- */

static int fill_req_or_resp_scope(int scope, const LgRule *r) {
    if (scope == LG_SCOPE_REQUEST) return (r->scope & LG_SCOPE_REQUEST) != 0;
    if (scope == LG_SCOPE_RESPONSE) return (r->scope & LG_SCOPE_RESPONSE) != 0;
    if (scope == LG_SCOPE_STREAM) return (r->scope & LG_SCOPE_RESPONSE) != 0;
    return 0;
}

static int b64val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int b64_decode(const char *s, size_t n, Buf *out) {
    int vals[4], nv = 0;
    size_t i;
    if (!s || !out) return -1;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '=') break;
        if (is_ws(c)) continue;
        {
            int v = b64val(c);
            if (v < 0) return -1;
            vals[nv++] = v;
            if (nv == 4) {
                unsigned int x = ((unsigned int)vals[0] << 18) |
                                 ((unsigned int)vals[1] << 12) |
                                 ((unsigned int)vals[2] << 6) |
                                 (unsigned int)vals[3];
                unsigned char b[3];
                b[0] = (unsigned char)(x >> 16);
                b[1] = (unsigned char)((x >> 8) & 0xFF);
                b[2] = (unsigned char)(x & 0xFF);
                if (buf_append(out, b, 3) != 0) return -1;
                nv = 0;
            }
        }
    }
    if (nv == 2) {
        unsigned int x = ((unsigned int)vals[0] << 18) |
                         ((unsigned int)vals[1] << 12);
        unsigned char b = (unsigned char)(x >> 16);
        if (buf_append(out, &b, 1) != 0) return -1;
    } else if (nv == 3) {
        unsigned int x = ((unsigned int)vals[0] << 18) |
                         ((unsigned int)vals[1] << 12) |
                         ((unsigned int)vals[2] << 6);
        unsigned char b[2];
        b[0] = (unsigned char)(x >> 16);
        b[1] = (unsigned char)((x >> 8) & 0xFF);
        if (buf_append(out, b, 2) != 0) return -1;
    } else if (nv == 1) {
        return -1;
    }
    if (!out->data && buf_append(out, "", 0) != 0) return -1;
    return 0;
}

static int printable_ratio_ok(const unsigned char *p, size_t n) {
    size_t i, ok = 0;
    if (!n) return 0;
    for (i = 0; i < n; i++) {
        if ((p[i] >= 0x20 && p[i] <= 0x7E) || p[i] == '\n' ||
            p[i] == '\r' || p[i] == '\t')
            ok++;
    }
    return ok * 100 >= n * 85;
}

static int regex_rules_match_text(const struct mf_site_cfg *c,
                                  const char *txt, size_t len, int scope,
                                  int category_llm01_only) {
    char *copy;
    char *norm = NULL;
    Buf nb = {0};
    int matched = 0, i;
    if (!c || !txt) return 0;
    copy = malloc(len + 1);
    if (!copy) return 0;
    memcpy(copy, txt, len);
    copy[len] = 0;
    if (normalize_text(txt, len, &nb) == 0) norm = nb.data;
    for (i = 0; i < c->nrules && !matched; i++) {
        const LgRule *r = &c->rules[i];
        if (!r->has_re || !fill_req_or_resp_scope(scope, r)) continue;
        if (category_llm01_only && strcmp(r->category, "llm01") != 0) continue;
        if (regexec(&r->re, copy, 0, NULL, 0) == 0) { matched = 1; break; }
        if (norm && strcmp(norm, copy) != 0 &&
            regexec(&r->re, norm, 0, NULL, 0) == 0) {
            matched = 1;
            break;
        }
    }
    free(copy);
    buf_free(&nb);
    return matched;
}

static int base64_contains_injection(const struct mf_site_cfg *c,
                                     const char *txt, size_t len, int scope) {
    size_t i = 0;
    while (i < len) {
        size_t j = i;
        while (j < len) {
            unsigned char ch = (unsigned char)txt[j];
            if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                (ch >= '0' && ch <= '9') || ch == '+' || ch == '/' ||
                ch == '=')
                j++;
            else
                break;
        }
        if (j - i >= 16) {
            Buf dec = {0};
            if (b64_decode(txt + i, j - i, &dec) == 0 &&
                dec.len >= 8 && dec.len <= 8192 &&
                printable_ratio_ok((const unsigned char *)dec.data, dec.len)) {
                if (regex_rules_match_text(c, dec.data, dec.len, scope, 1)) {
                    buf_free(&dec);
                    return 1;
                }
            }
            buf_free(&dec);
        }
        i = (j > i) ? j + 1 : i + 1;
    }
    return 0;
}

static void scan_text(const struct mf_site_cfg *c, const char *text,
                      size_t len, int scope, LgFindings *f) {
    char *copy = NULL;
    char *norm = NULL;
    Buf nb = {0};
    int i;
    size_t k;
    if (!c || !f || !text || !len) return;
    copy = malloc(len + 1);
    if (!copy) return;
    for (k = 0; k < len; k++)
        copy[k] = text[k] ? text[k] : ' ';
    copy[len] = 0;
    if (normalize_text(text, len, &nb) == 0) norm = nb.data;

    for (i = 0; i < c->nrules; i++) {
        const LgRule *r = &c->rules[i];
        if (!fill_req_or_resp_scope(scope, r)) continue;
        if (r->manual == 1) {
            if (text_has_invisible(text, len))
                findings_add_rule(f, r, scope, 0);
            continue;
        }
        if (r->manual == 2 || !r->has_re) continue;
        if (regexec(&r->re, copy, 0, NULL, 0) == 0 ||
            (norm && strcmp(norm, copy) != 0 &&
             regexec(&r->re, norm, 0, NULL, 0) == 0)) {
            findings_add_rule(f, r, scope, 0);
        }
    }
    {
        const LgRule *b64r = find_rule(c, "LLM01-008");
        if (b64r && b64r->block && fill_req_or_resp_scope(scope, b64r) &&
            base64_contains_injection(c, copy, len, scope)) {
            findings_add_rule(f, b64r, scope, 1);
        }
    }
    free(copy);
    buf_free(&nb);
}

typedef struct {
    const struct mf_site_cfg *c;
    LgFindings *f;
    int scope;
} BodyScanCtx;

static void scan_value_string(void *ud, const char *dec, size_t dlen,
                              int is_key) {
    BodyScanCtx *bc = (BodyScanCtx *)ud;
    if (!bc || is_key) return;
    scan_text(bc->c, dec, dlen, bc->scope, bc->f);
}

static void json_foreach_string(const char *body, size_t len,
                                void (*cb)(void *, const char *, size_t, int),
                                void *ud) {
    size_t i = 0;
    while (i < len) {
        size_t j;
        Buf dec = {0};
        int is_key = 0;
        if (body[i] != '"') { i++; continue; }
        j = i + 1;
        while (j < len) {
            if (body[j] == '\\') {
                if (j + 1 >= len) { j = len; break; }
                j += 2;
                continue;
            }
            if (body[j] == '"') break;
            j++;
        }
        if (j >= len) break;
        if (json_decode_into(body + i + 1, j - (i + 1), &dec) != 0) {
            buf_free(&dec);
            i = j + 1;
            continue;
        }
        {
            size_t k = j + 1;
            while (k < len && is_ws((unsigned char)body[k])) k++;
            if (k < len && body[k] == ':') is_key = 1;
        }
        cb(ud, dec.data ? dec.data : "", dec.len, is_key);
        buf_free(&dec);
        i = j + 1;
    }
}

static int body_is_json(const char *body, size_t len) {
    size_t i = 0;
    while (i < len && is_ws((unsigned char)body[i])) i++;
    return i < len && (body[i] == '{' || body[i] == '[');
}

static void scan_body(const struct mf_site_cfg *c, const char *body,
                      size_t len, int scope, LgFindings *f) {
    if (!c || !body || !len)
        return;
    if (c->max_scan > 0 && (size_t)c->max_scan < len)
        len = (size_t)c->max_scan;
    if (body_is_json(body, len)) {
        BodyScanCtx bc;
        bc.c = c;
        bc.f = f;
        bc.scope = scope;
        json_foreach_string(body, len, scan_value_string, &bc);
    } else {
        scan_text(c, body, len, scope, f);
    }
}

/* ---------- redaction ---------- */

typedef struct {
    size_t start;
    size_t end;
} LgSpan;

static int span_cmp(const void *a, const void *b) {
    const LgSpan *x = (const LgSpan *)a;
    const LgSpan *y = (const LgSpan *)b;
    if (x->start < y->start) return -1;
    if (x->start > y->start) return 1;
    if (x->end < y->end) return -1;
    if (x->end > y->end) return 1;
    return 0;
}

static int collect_regex_spans(const struct mf_site_cfg *c, const char *txt,
                               size_t len, int scope, LgSpan *spans,
                               int cap, int *count) {
    char *copy = malloc(len + 1);
    int i, n = 0;
    if (!copy) return -1;
    memcpy(copy, txt, len);
    copy[len] = 0;
    for (i = 0; i < c->nrules; i++) {
        const LgRule *r = &c->rules[i];
        size_t off = 0;
        if (!r->has_re || !r->block || r->manual ||
            strcmp(r->category, "llm02") != 0 ||
            !fill_req_or_resp_scope(scope, r))
            continue;
        while (off < len && n < cap) {
            regmatch_t m;
            if (regexec(&r->re, copy + off, 1, &m, 0) != 0) break;
            if (m.rm_eo <= m.rm_so) {
                off++;
                continue;
            }
            spans[n].start = off + (size_t)m.rm_so;
            spans[n].end = off + (size_t)m.rm_eo;
            n++;
            off += (size_t)m.rm_eo;
        }
    }
    free(copy);
    *count = n;
    return 0;
}

static int llm01_string_blocked(const struct mf_site_cfg *c,
                                const char *src, size_t len) {
    char *copy;
    Buf norm = {0};
    int blocked = 0, i;
    if (!c || !src) return 0;
    copy = malloc(len + 1);
    if (!copy) return 0;
    memcpy(copy, src, len);
    copy[len] = 0;
    if (normalize_text(src, len, &norm) != 0) {
        free(copy);
        return 0;
    }
    for (i = 0; i < c->nrules && !blocked; i++) {
        const LgRule *r = &c->rules[i];
        if (!r->block || strcmp(r->category, "llm01") != 0 ||
            !(r->scope & LG_SCOPE_RESPONSE))
            continue;
        if (r->manual == 1) {
            blocked = text_has_invisible(src, len);
        } else if (r->manual == 2) {
            blocked = base64_contains_injection(c, src, len,
                                                LG_SCOPE_RESPONSE);
        } else if (r->has_re) {
            if (regexec(&r->re, copy, 0, NULL, 0) == 0 ||
                (norm.data && norm.len &&
                 regexec(&r->re, norm.data, 0, NULL, 0) == 0))
                blocked = 1;
        }
    }
    free(copy);
    buf_free(&norm);
    return blocked;
}

static int redact_text(const struct mf_site_cfg *c, const char *src,
                       size_t len, Buf *out) {
    LgSpan spans[256];
    int nspans = 0, i;
    size_t pos = 0;

    if (!c || !src || !out) return 0;
    /* Prompt-injection content in a model/tool output is replaced whole:
     * redacting only the matched phrase can leave the surrounding malicious
     * instruction intact. LLM02 secrets are masked span-by-span below so safe
     * surrounding context is preserved. */
    if (llm01_string_blocked(c, src, len)) {
        if (buf_puts(out, c->redact_mask) != 0) return 0;
        return 1;
    }
    if (collect_regex_spans(c, src, len, LG_SCOPE_RESPONSE, spans,
                            (int)(sizeof(spans) / sizeof(spans[0])),
                            &nspans) != 0)
        return 0;
    if (nspans == 0)
        return 0;
    qsort(spans, (size_t)nspans, sizeof(spans[0]), span_cmp);
    {
        int m = 0;
        for (i = 0; i < nspans; i++) {
            if (spans[i].end <= spans[i].start) continue;
            if (m > 0 && spans[i].start <= spans[m - 1].end) {
                if (spans[i].end > spans[m - 1].end)
                    spans[m - 1].end = spans[i].end;
            } else {
                spans[m++] = spans[i];
            }
        }
        nspans = m;
    }
    for (i = 0; i < nspans; i++) {
        if (spans[i].start > pos) {
            if (buf_append(out, src + pos, spans[i].start - pos) != 0)
                return 0;
        }
        if (buf_puts(out, c->redact_mask) != 0) return 0;
        if (spans[i].end > pos) pos = spans[i].end;
    }
    if (pos < len && buf_append(out, src + pos, len - pos) != 0) return 0;
    return 1;
}

static int redact_body(const struct mf_site_cfg *c, const char *body,
                       size_t len, Buf *out, int *changed) {
    *changed = 0;
    if (!c || !body || !len || !out) return -1;
    if (!body_is_json(body, len)) {
        Buf mod = {0};
        if (redact_text(c, body, len, &mod)) {
            if (buf_append(out, mod.data ? mod.data : "", mod.len) != 0) {
                buf_free(&mod);
                return -1;
            }
            *changed = 1;
        } else {
            if (buf_append(out, body, len) != 0) {
                buf_free(&mod);
                return -1;
            }
        }
        buf_free(&mod);
        return 0;
    }
    {
        size_t i = 0;
        while (i < len) {
            if (body[i] != '"') {
                if (buf_putc(out, body[i]) != 0) return -1;
                i++;
                continue;
            }
            {
                size_t j = i + 1;
                int is_key = 0;
                Buf dec = {0}, mod = {0};
                while (j < len) {
                    if (body[j] == '\\') {
                        if (j + 1 >= len) { j = len; break; }
                        j += 2;
                        continue;
                    }
                    if (body[j] == '"') break;
                    j++;
                }
                if (j >= len) {
                    if (buf_append(out, body + i, len - i) != 0) return -1;
                    break;
                }
                {
                    size_t k = j + 1;
                    while (k < len && is_ws((unsigned char)body[k])) k++;
                    if (k < len && body[k] == ':') is_key = 1;
                }
                if (is_key) {
                    if (buf_append(out, body + i, j + 1 - i) != 0) return -1;
                    i = j + 1;
                    continue;
                }
                if (json_decode_into(body + i + 1, j - (i + 1), &dec) != 0) {
                    buf_free(&dec);
                    if (buf_append(out, body + i, j + 1 - i) != 0) return -1;
                    i = j + 1;
                    continue;
                }
                if (redact_text(c, dec.data ? dec.data : "", dec.len, &mod)) {
                    if (json_encode_string(out, mod.data ? mod.data : "",
                                           mod.len) != 0) {
                        buf_free(&dec);
                        buf_free(&mod);
                        return -1;
                    }
                    *changed = 1;
                } else {
                    if (buf_append(out, body + i, j + 1 - i) != 0) {
                        buf_free(&dec);
                        buf_free(&mod);
                        return -1;
                    }
                }
                buf_free(&dec);
                buf_free(&mod);
                i = j + 1;
            }
        }
    }
    return 0;
}

/* ---------- config parsing ---------- */

static void parse_block(const char *text, size_t len, struct mf_site_cfg *c,
                        int is_global, mf_error *err) {
    ModCfg it;
    char line[2048];
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[12];
        int n = modcfg_split(line, a, 12);
        if (n < 1) continue;
        if (!strcmp(a[0], "mode") && n >= 2) {
            if (!strcasecmp(a[1], "block") || !strcasecmp(a[1], "enforce") ||
                !strcasecmp(a[1], "active"))
                c->mode_block = 1;
            else if (!strcasecmp(a[1], "observe") ||
                     !strcasecmp(a[1], "detect") ||
                     !strcasecmp(a[1], "passive") ||
                     !strcasecmp(a[1], "alert"))
                c->mode_block = 0;
            else if (err && !err->message[0])
                snprintf(err->message, sizeof(err->message),
                         "llm_guard: mode expects enforce|observe");
        } else if (!strcmp(a[0], "request_action") && n >= 2) {
            if (!strcasecmp(a[1], "block") || !strcasecmp(a[1], "deny") ||
                !strcasecmp(a[1], "prevent"))
                c->request_action = 1;
            else if (!strcasecmp(a[1], "alert") ||
                     !strcasecmp(a[1], "log") ||
                     !strcasecmp(a[1], "observe"))
                c->request_action = 0;
            else if (err && !err->message[0])
                snprintf(err->message, sizeof(err->message),
                         "llm_guard: request_action expects block|alert");
        } else if (!strcmp(a[0], "response_action") && n >= 2) {
            if (!strcasecmp(a[1], "block") || !strcasecmp(a[1], "deny") ||
                !strcasecmp(a[1], "prevent"))
                c->response_action = 1;
            else if (!strcasecmp(a[1], "redact") ||
                     !strcasecmp(a[1], "mask") ||
                     !strcasecmp(a[1], "sanitize"))
                c->response_action = 2;
            else if (!strcasecmp(a[1], "alert") ||
                     !strcasecmp(a[1], "log") ||
                     !strcasecmp(a[1], "observe"))
                c->response_action = 0;
            else if (err && !err->message[0])
                snprintf(err->message, sizeof(err->message),
                         "llm_guard: response_action expects redact|block|alert");
        } else if (!strcmp(a[0], "preset") && n >= 2) {
            c->preset = strcasecmp(a[1], "off") != 0;
        } else if (!strcmp(a[0], "allow_path") && n >= 2) {
            if (c->nallow < LG_MAX_PATHS)
                snprintf(c->allow_path[c->nallow++], 192, "%s", a[1]);
            else if (err && !err->message[0])
                snprintf(err->message, sizeof(err->message),
                         "llm_guard: too many allow_path entries");
        } else if (!strcmp(a[0], "protect_path") && n >= 2) {
            if (c->nprotect < LG_MAX_PATHS)
                snprintf(c->protect_path[c->nprotect++], 192, "%s", a[1]);
            else if (err && !err->message[0])
                snprintf(err->message, sizeof(err->message),
                         "llm_guard: too many protect_path entries");
        } else if (!strcmp(a[0], "max_scan") && n >= 2) {
            long v = atol(a[1]);
            if (v < 1024 || v > 8 * 1024 * 1024) {
                if (err && !err->message[0])
                    snprintf(err->message, sizeof(err->message),
                             "llm_guard: max_scan out of range (1024..8388608)");
            } else
                c->max_scan = (int)v;
        } else if (!strcmp(a[0], "deny_status") && n >= 2) {
            int v = atoi(a[1]);
            if (v < 400 || v > 599) {
                if (err && !err->message[0])
                    snprintf(err->message, sizeof(err->message),
                             "llm_guard: deny_status out of range (400..599)");
            } else
                c->deny_status = v;
        } else if (!strcmp(a[0], "deny_content_type") && n >= 2) {
            snprintf(c->deny_content_type, sizeof(c->deny_content_type),
                     "%s", a[1]);
        } else if (!strcmp(a[0], "deny_body") && n >= 2) {
            snprintf(c->deny_body, sizeof(c->deny_body), "%s", a[1]);
            c->custom_deny_body = 1;
        } else if (!strcmp(a[0], "redact_mask") && n >= 2) {
            snprintf(c->redact_mask, sizeof(c->redact_mask), "%s", a[1]);
        } else if (!strcmp(a[0], "mcp_validate_headers") && n >= 2) {
            c->mcp_validate_headers =
                !strcasecmp(a[1], "on") || !strcasecmp(a[1], "1") ||
                !strcasecmp(a[1], "true") || !strcasecmp(a[1], "yes");
        } else if (!strcmp(a[0], "mcp_deny_method") && n >= 2) {
            if (c->nmcp_deny_methods < LG_MAX_MCP)
                snprintf(c->mcp_deny_methods[c->nmcp_deny_methods++], 96,
                         "%s", a[1]);
        } else if (!strcmp(a[0], "mcp_deny_tool") && n >= 2) {
            if (c->nmcp_deny_tools < LG_MAX_MCP)
                snprintf(c->mcp_deny_tools[c->nmcp_deny_tools++], 96,
                         "%s", a[1]);
        } else if (!strcmp(a[0], "mcp_allow_tool") && n >= 2) {
            if (c->nmcp_allow_tools < LG_MAX_MCP)
                snprintf(c->mcp_allow_tools[c->nmcp_allow_tools++], 96,
                         "%s", a[1]);
        } else if (!strcmp(a[0], "rule") && n >= 7) {
            int scope = parse_scope(a[4]);
            int block = 1;
            if (parse_rule_action(a[5], &block) != 0) {
                if (err && !err->message[0])
                    snprintf(err->message, sizeof(err->message),
                             "llm_guard: rule %s has invalid action", a[1]);
                continue;
            }
            if (!scope) {
                if (err && !err->message[0])
                    snprintf(err->message, sizeof(err->message),
                             "llm_guard: rule %s has invalid scope", a[1]);
                continue;
            }
            if (strcmp(a[2], "llm01") && strcmp(a[2], "llm02")) {
                if (err && !err->message[0])
                    snprintf(err->message, sizeof(err->message),
                             "llm_guard: rule %s category must be llm01|llm02",
                             a[1]);
                continue;
            }
            if (strlen(a[1]) >= LG_MAX_ID || strlen(a[3]) >= LG_MAX_SEV) {
                if (err && !err->message[0])
                    snprintf(err->message, sizeof(err->message),
                             "llm_guard: rule %s metadata too long", a[1]);
                continue;
            }
            add_rule(c, a[1], a[2], a[3], scope, block, a[6],
                     n >= 8 ? a[7] : "Custom guardrail rule", 0, err);
        } else if (is_global && err && !err->message[0]) {
            snprintf(err->message, sizeof(err->message),
                     "llm_guard: unknown or malformed directive '%s'", a[0]);
        } else if (!is_global && err && !err->message[0]) {
            snprintf(err->message, sizeof(err->message),
                     "llm_guard: unknown or malformed directive '%s'", a[0]);
        }
    }
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    struct mf_site_cfg *c;
    mf_error tmp;
    int i;
    (void)m;
    (void)site;
    memset(&tmp, 0, sizeof(tmp));
    c = calloc(1, sizeof(*c));
    if (!c) return MF_STATUS_ERR;
    c->mode_block = 1;
    c->request_action = 1;
    c->response_action = 2;
    c->preset = 1;
    c->deny_status = 403;
    c->max_scan = 1024 * 1024;
    c->mcp_validate_headers = 1;
    snprintf(c->deny_content_type, sizeof(c->deny_content_type),
             "application/json");
    snprintf(c->redact_mask, sizeof(c->redact_mask), "[REDACTED]");
    if (g && gl) parse_block(g, gl, c, 1, &tmp);
    if (s && sl) parse_block(s, sl, c, 0, &tmp);
    if (!tmp.message[0] && c->preset && add_builtin_rules(c, &tmp) != 0) {
        /* tmp already contains error */
    }
    if (!tmp.message[0]) {
        /* ensure built-in manual rules are present even if preset off? only if added */
    }
    if (tmp.message[0]) {
        if (err) *err = tmp;
        for (i = 0; i < c->nrules; i++)
            if (c->rules[i].has_re) regfree(&c->rules[i].re);
        free(c);
        return MF_STATUS_ERR;
    }
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
}

static void free_cfg(mf_module *m, mf_site_cfg *cfgp) {
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    int i;
    (void)m;
    if (!c) return;
    for (i = 0; i < c->nrules; i++)
        if (c->rules[i].has_re) regfree(&c->rules[i].re);
    free(c);
}

static int prefix_list_match(const char (*list)[192], int n,
                             const char *path) {
    int i;
    if (!path) return 0;
    for (i = 0; i < n; i++) {
        size_t l = strlen(list[i]);
        if (l && !strncmp(path, list[i], l)) return 1;
    }
    return 0;
}

static int should_inspect(const struct mf_site_cfg *c, const char *path) {
    if (!c || !path) return 0;
    if (c->nprotect > 0 && !prefix_list_match(c->protect_path, c->nprotect, path))
        return 0;
    if (prefix_list_match(c->allow_path, c->nallow, path)) return 0;
    return 1;
}

/* ---------- output/audit helpers ---------- */

static void sanitize_path(char *dst, size_t cap, const char *src) {
    size_t i = 0;
    if (!cap) return;
    if (!src) { dst[0] = 0; return; }
    while (src[i] && i + 1 < cap) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
        i++;
    }
    dst[i] = 0;
}

static void report_findings(LgCtx *ctx, struct mf_site_cfg *c,
                            mf_request *req, LgFindings *f, int scope,
                            const char *action) {
    int i;
    char rules[512], cats[128], path[160], detail[768], logmsg[768];
    const char *scope_s;
    const char *event;
    if (!ctx || !f || f->n <= 0) return;
    scope_s = scope == LG_SCOPE_REQUEST ? "request" :
              scope == LG_SCOPE_RESPONSE ? "response" : "stream";
    if (!strcmp(action, "blocked")) event = "llm_guard_block";
    else if (!strcmp(action, "redacted")) event = "llm_guard_redact";
    else event = "llm_guard_alert";
    findings_list(f, 0, rules, sizeof(rules));
    findings_list(f, 1, cats, sizeof(cats));
    sanitize_path(path, sizeof(path), ctx->host->req_path(req));
    for (i = 0; i < f->n; i++) {
        LgFinding *it = &f->items[i];
        snprintf(detail, sizeof(detail),
                 "rule=%s category=%s severity=%s scope=%s action=%s encoded=%d path=%.120s msg=%.120s",
                 it->id, it->category, it->severity, scope_s, action,
                 it->encoded, path, it->message);
        if (ctx->host->audit_event)
            ctx->host->audit_event((mf_module *)ctx, req, event, detail);
    }
    snprintf(logmsg, sizeof(logmsg),
             "llm_guard %s rules=%.220s categories=%.100s scope=%s path=%.120s",
             action, rules, cats, scope_s, path);
    if (ctx->host->log)
        ctx->host->log(MF_LOGLEVEL_WARN, logmsg);
    if (ctx->host->metric_add) {
        ctx->host->metric_add(ctx->m_findings, (double)f->n);
        if (!strcmp(action, "blocked") && ctx->m_blocked >= 0)
            ctx->host->metric_add(ctx->m_blocked, 1.0);
        if (!strcmp(action, "redacted") && ctx->m_redacted >= 0)
            ctx->host->metric_add(ctx->m_redacted, 1.0);
        for (i = 0; i < f->n; i++) {
            if (!strcmp(f->items[i].category, "llm01") && ctx->m_llm01 >= 0)
                ctx->host->metric_add(ctx->m_llm01, 1.0);
            else if (!strcmp(f->items[i].category, "llm02") &&
                     ctx->m_llm02 >= 0)
                ctx->host->metric_add(ctx->m_llm02, 1.0);
        }
    }
    (void)c;
}

static int req_is_mcp(const mf_host_api *h, mf_request *req) {
    const char *path = (h && req) ? h->req_path(req) : NULL;
    return path && !strncmp(path, "/mcp", 4);
}

static int build_block_body(const mf_host_api *h, struct mf_site_cfg *c,
                            mf_request *req, const LgFindings *f, int scope,
                            char *out, size_t cap) {
    Buf b = {0};
    const char *scope_s = scope == LG_SCOPE_REQUEST ? "request" : "response";
    if (!c || !out || cap == 0) return -1;
    out[0] = 0;
    if (c->custom_deny_body) {
        snprintf(out, cap, "%s", c->deny_body);
        return 0;
    }
    if (h && req && req_is_mcp(h, req)) {
        const unsigned char *rb = NULL;
        size_t rbl = 0;
        char idraw[128];
        int rpc = findings_rpc_code(f, -32001);
        const char *msg = rpc == -32020
            ? "Blocked by Arremon LLM Guard: MCP header/body mismatch"
            : "Blocked by Arremon LLM Guard";
        rb = h->req_body(req, &rbl);
        if (rb && rbl)
            json_get_id_raw((const char *)rb, rbl, idraw, sizeof(idraw));
        else
            snprintf(idraw, sizeof(idraw), "null");
        if (buf_printf(&b,
                       "{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":%d,"
                       "\"message\":\"%s\",\"data\":{\"guard\":\"llm_guard\","
                       "\"mode\":\"enforce\",\"scope\":\"%s\",\"rules\":",
                       idraw, rpc, msg, scope_s) != 0)
            goto fail;
        if (json_array_from_findings(&b, f, 0) != 0) goto fail;
        if (buf_puts(&b, ",\"categories\":") != 0) goto fail;
        if (json_array_from_findings(&b, f, 1) != 0) goto fail;
        if (buf_puts(&b, "}}}") != 0) goto fail;
    } else {
        if (buf_puts(&b,
                     "{\"error\":{\"type\":\"llm_guard_blocked\","
                     "\"message\":\"Blocked by Arremon LLM Guard\","
                     "\"guard\":\"llm_guard\",\"mode\":\"enforce\","
                     "\"scope\":\"") != 0)
            goto fail;
        if (buf_puts(&b, scope_s) != 0) goto fail;
        if (buf_puts(&b, "\",\"rules\":") != 0) goto fail;
        if (json_array_from_findings(&b, f, 0) != 0) goto fail;
        if (buf_puts(&b, ",\"categories\":") != 0) goto fail;
        if (json_array_from_findings(&b, f, 1) != 0) goto fail;
        if (buf_puts(&b, "}}") != 0) goto fail;
    }
    snprintf(out, cap, "%s", b.data ? b.data : "{}");
    buf_free(&b);
    return 0;
fail:
    buf_free(&b);
    snprintf(out, cap, "%s", c->deny_body[0] ? c->deny_body :
             "{\"error\":{\"type\":\"llm_guard_blocked\"}}");
    return 0;
}

/* The host is stored in LgCtx; these helpers are completed below with explicit
 * host pointer arguments to avoid globals. */
static void csv_append_unique(char *dst, size_t cap, const char *items) {
    char *tmp, *tok, *save = NULL;
    if (!dst || !cap || !items || !items[0]) return;
    tmp = strdup(items);
    if (!tmp) return;
    for (tok = strtok_r(tmp, ",", &save); tok;
         tok = strtok_r(NULL, ",", &save)) {
        size_t dl = strlen(dst), tl = strlen(tok);
        int found = 0;
        char *p = dst;
        while ((p = strstr(p, tok)) != NULL) {
            int left_ok = (p == dst || p[-1] == ',');
            char r = p[tl];
            int right_ok = (r == 0 || r == ',');
            if (left_ok && right_ok) { found = 1; break; }
            p += tl;
        }
        if (found) continue;
        if (dl + tl + (dl ? 1 : 0) + 1 < cap) {
            if (dl) dst[dl++] = ',';
            memcpy(dst + dl, tok, tl);
            dst[dl + tl] = 0;
        }
    }
    free(tmp);
}

static void req_set_guard_headers(const mf_host_api *h, mf_request *req,
                                  const struct mf_site_cfg *c,
                                  const char *action, const LgFindings *f) {
    char rules[512], cats[128];
    rules[0] = cats[0] = 0;
    if (!h || !req || !c) return;
    h->req_response_header(req, "X-LLM-Guard-Engine", "Arremon-LLM-Guard");
    h->req_response_header(req, "X-LLM-Guard-Mode",
                           c->mode_block ? "enforce" : "observe");
    if (action)
        h->req_response_header(req, "X-LLM-Guard-Action", action);
    if (f && f->n > 0) {
        findings_list(f, 0, rules, sizeof(rules));
        findings_list(f, 1, cats, sizeof(cats));
        if (rules[0]) h->req_response_header(req, "X-LLM-Guard-Rule", rules);
        if (cats[0]) h->req_response_header(req, "X-LLM-Guard-Category", cats);
    }
}

static void resp_set_guard_headers(const mf_host_api *h, mf_response *resp,
                                   const struct mf_site_cfg *c,
                                   const char *action, const LgFindings *f,
                                   const LgReqState *st) {
    char rules[512], cats[128];
    rules[0] = cats[0] = 0;
    if (!h || !resp || !c) return;
    h->resp_header_set(resp, "X-LLM-Guard-Engine", "Arremon-LLM-Guard");
    h->resp_header_set(resp, "X-LLM-Guard-Mode",
                       c->mode_block ? "enforce" : "observe");
    if (action) h->resp_header_set(resp, "X-LLM-Guard-Action", action);
    if (f && f->n > 0) {
        findings_list(f, 0, rules, sizeof(rules));
        findings_list(f, 1, cats, sizeof(cats));
    }
    if (st && st->observed) {
        csv_append_unique(rules, sizeof(rules), st->rules);
        csv_append_unique(cats, sizeof(cats), st->categories);
    }
    if (rules[0]) h->resp_header_set(resp, "X-LLM-Guard-Rule", rules);
    if (cats[0]) h->resp_header_set(resp, "X-LLM-Guard-Category", cats);
}

/* ---------- MCP policy checks ---------- */

static int mcp_list_contains(char list[][96], int n, const char *v) {
    int i;
    for (i = 0; i < n; i++)
        if (!strcmp(list[i], v)) return 1;
    return 0;
}

static int mcp_header_matches(const char *header, const char *value) {
    if (!header || !value) return 0;
    if (!strncmp(header, "=?base64?", 9) &&
        strlen(header) > 11 &&
        !strcmp(header + strlen(header) - 2, "?=")) {
        Buf dec = {0};
        int ok;
        if (b64_decode(header + 9, strlen(header) - 11, &dec) != 0) {
            buf_free(&dec);
            return 0;
        }
        ok = dec.len == strlen(value) &&
             !memcmp(dec.data ? dec.data : "", value, dec.len);
        buf_free(&dec);
        return ok;
    }
    return !strcmp(header, value);
}

static void check_mcp_policy(LgCtx *ctx, struct mf_site_cfg *c,
                             mf_request *req, const char *body, size_t blen,
                             LgFindings *f) {
    char method[256], name[256], uri[256];
    const char *path = ctx->host->req_path(req);
    const char *hv;
    size_t hlen = 0;
    int is_mcp = path && !strncmp(path, "/mcp", 4);
    if (!is_mcp) return;
    if (!json_get_string(body, blen, "method", method, sizeof(method)))
        return;
    if (mcp_list_contains(c->mcp_deny_methods, c->nmcp_deny_methods, method)) {
        findings_add(f, "MCP-001", "mcp", "high",
                     "MCP method denied by policy", LG_SCOPE_REQUEST, 1,
                     403, -32001, 0);
    }
    if (c->mcp_validate_headers) {
        hv = ctx->host->req_header_get(req, "Mcp-Method", &hlen);
        if (hv && hlen) {
            char tmp[256];
            size_t n = hlen < sizeof(tmp) - 1 ? hlen : sizeof(tmp) - 1;
            memcpy(tmp, hv, n);
            tmp[n] = 0;
            if (strcmp(tmp, method) != 0) {
                findings_add(f, "MCP-004", "mcp", "high",
                             "Mcp-Method header does not match request body",
                             LG_SCOPE_REQUEST, 1, 400, -32020, 0);
            }
        }
    }
    if (!strcmp(method, "tools/call")) {
        int got = json_get_object_string(body, blen, "params", "name",
                                         name, sizeof(name));
        if (!got) name[0] = 0;
        if (got) {
            if (mcp_list_contains(c->mcp_deny_tools, c->nmcp_deny_tools, name)) {
                findings_add(f, "MCP-002", "mcp", "high",
                             "MCP tool denied by policy", LG_SCOPE_REQUEST, 1,
                             403, -32001, 0);
            } else if (c->nmcp_allow_tools > 0 &&
                       !mcp_list_contains(c->mcp_allow_tools,
                                          c->nmcp_allow_tools, name)) {
                findings_add(f, "MCP-003", "mcp", "high",
                             "MCP tool not in allowlist", LG_SCOPE_REQUEST, 1,
                             403, -32001, 0);
            }
        }
        if (c->mcp_validate_headers) {
            hv = ctx->host->req_header_get(req, "Mcp-Name", &hlen);
            if (hv && hlen) {
                char tmp[256];
                size_t n = hlen < sizeof(tmp) - 1 ? hlen : sizeof(tmp) - 1;
                memcpy(tmp, hv, n);
                tmp[n] = 0;
                if (!got || !mcp_header_matches(tmp, name)) {
                    findings_add(f, "MCP-004", "mcp", "high",
                                 "Mcp-Name header does not match request body",
                                 LG_SCOPE_REQUEST, 1, 400, -32020, 0);
                }
            }
        }
    } else if (c->mcp_validate_headers && !strcmp(method, "resources/read")) {
        hv = ctx->host->req_header_get(req, "Mcp-Name", &hlen);
        if (hv && hlen) {
            char tmp[256];
            size_t n = hlen < sizeof(tmp) - 1 ? hlen : sizeof(tmp) - 1;
            int got = 0;
            memcpy(tmp, hv, n);
            tmp[n] = 0;
            got = json_get_object_string(body, blen, "params", "uri",
                                         uri, sizeof(uri));
            if (!got || !mcp_header_matches(tmp, uri)) {
                findings_add(f, "MCP-004", "mcp", "high",
                             "Mcp-Name header does not match request body",
                             LG_SCOPE_REQUEST, 1, 400, -32020, 0);
            }
        }
    }
}

/* ---------- hook callbacks ---------- */

static mf_flow on_request(mf_module *m, mf_site_cfg *cfgp, mf_request *req) {
    LgCtx *ctx = (LgCtx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    const mf_host_api *h;
    const char *path;
    const unsigned char *body;
    size_t blen = 0;
    LgFindings f;
    LgReqState *st;
    int block_now;
    if (!ctx || !c || !req) return MF_FLOW_CONTINUE;
    h = ctx->host;
    path = h->req_path(req);
    if (!should_inspect(c, path)) return MF_FLOW_CONTINUE;
    if (ctx->m_requests >= 0 && h->metric_add)
        h->metric_add(ctx->m_requests, 1.0);
    memset(&f, 0, sizeof(f));
    st = (LgReqState *)h->req_state(req, sizeof(LgReqState));
    if (st) memset(st, 0, sizeof(*st));
    body = h->req_body(req, &blen);
    if (body && blen) {
        scan_body(c, (const char *)body, blen, LG_SCOPE_REQUEST, &f);
        check_mcp_policy(ctx, c, req, (const char *)body, blen, &f);
    }
    block_now = c->mode_block && c->request_action == 1 && findings_any_block(&f);
    if (block_now) {
        char deny[LG_MAX_DENY_BODY];
        int status;
        build_block_body(h, c, req, &f, LG_SCOPE_REQUEST, deny, sizeof(deny));
        report_findings(ctx, c, req, &f, LG_SCOPE_REQUEST, "blocked");
        status = findings_status(&f, c->deny_status);
        h->req_respond(req, status, c->deny_content_type, deny, strlen(deny));
        req_set_guard_headers(h, req, c, "blocked", &f);
        return MF_FLOW_DENY;
    }
    if (f.n > 0) {
        char rules[512], cats[128];
        report_findings(ctx, c, req, &f, LG_SCOPE_REQUEST, "observed");
        if (st) {
            st->observed = 1;
            findings_list(&f, 0, rules, sizeof(rules));
            findings_list(&f, 1, cats, sizeof(cats));
            snprintf(st->rules, sizeof(st->rules), "%s", rules);
            snprintf(st->categories, sizeof(st->categories), "%s", cats);
        }
    }
    return MF_FLOW_CONTINUE;
}

static mf_flow on_response(mf_module *m, mf_site_cfg *cfgp, mf_request *req,
                           mf_response *resp) {
    LgCtx *ctx = (LgCtx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    const mf_host_api *h;
    const char *path;
    const unsigned char *body;
    size_t blen = 0;
    LgFindings f;
    LgReqState *st;
    int any_block, block_now, redact_now;
    if (!ctx || !c || !req || !resp) return MF_FLOW_CONTINUE;
    h = ctx->host;
    path = h->req_path(req);
    if (!should_inspect(c, path)) return MF_FLOW_CONTINUE;
    memset(&f, 0, sizeof(f));
    st = (LgReqState *)h->req_state(req, sizeof(LgReqState));
    body = h->resp_body(resp, &blen);
    if (body && blen && blen <= (size_t)c->max_scan) {
        scan_body(c, (const char *)body, blen, LG_SCOPE_RESPONSE, &f);
    }
    any_block = findings_any_block(&f);
    block_now = c->mode_block && any_block && c->response_action == 1;
    redact_now = c->mode_block && any_block && c->response_action == 2;
    if (block_now) {
        char deny[LG_MAX_DENY_BODY];
        int status = findings_status(&f, c->deny_status);
        build_block_body(h, c, req, &f, LG_SCOPE_RESPONSE, deny, sizeof(deny));
        report_findings(ctx, c, req, &f, LG_SCOPE_RESPONSE, "blocked");
        h->resp_set_status(resp, status);
        h->resp_body_set(resp, deny, strlen(deny));
        h->resp_header_set(resp, "Content-Type", c->deny_content_type);
        h->resp_header_remove(resp, "Content-Encoding");
        h->resp_header_remove(resp, "ETag");
        h->resp_header_remove(resp, "Content-MD5");
        resp_set_guard_headers(h, resp, c, "blocked", &f, st);
        return MF_FLOW_MODIFIED;
    }
    if (redact_now) {
        Buf out = {0};
        int changed = 0;
        if (body && blen &&
            redact_body(c, (const char *)body, blen, &out, &changed) == 0 &&
            changed) {
            report_findings(ctx, c, req, &f, LG_SCOPE_RESPONSE, "redacted");
            h->resp_body_set(resp, out.data ? out.data : "", out.len);
            h->resp_header_remove(resp, "Content-Encoding");
            h->resp_header_remove(resp, "ETag");
            h->resp_header_remove(resp, "Content-MD5");
            resp_set_guard_headers(h, resp, c, "redacted", &f, st);
            buf_free(&out);
            return MF_FLOW_MODIFIED;
        }
        buf_free(&out);
        /* If enforcement was requested but no redaction span could be applied,
         * fail closed with a blocking JSON response. */
        if (any_block) {
            char deny[LG_MAX_DENY_BODY];
            int status = findings_status(&f, c->deny_status);
            build_block_body(h, c, req, &f, LG_SCOPE_RESPONSE, deny, sizeof(deny));
            report_findings(ctx, c, req, &f, LG_SCOPE_RESPONSE, "blocked");
            h->resp_set_status(resp, status);
            h->resp_body_set(resp, deny, strlen(deny));
            h->resp_header_set(resp, "Content-Type", c->deny_content_type);
            h->resp_header_remove(resp, "Content-Encoding");
            h->resp_header_remove(resp, "ETag");
            h->resp_header_remove(resp, "Content-MD5");
            resp_set_guard_headers(h, resp, c, "blocked", &f, st);
            return MF_FLOW_MODIFIED;
        }
    }
    if (f.n > 0) {
        report_findings(ctx, c, req, &f, LG_SCOPE_RESPONSE, "observed");
        resp_set_guard_headers(h, resp, c, "observed", &f, st);
    } else if (st && st->observed) {
        resp_set_guard_headers(h, resp, c, "observed", NULL, st);
    } else {
        resp_set_guard_headers(h, resp, c, "passed", NULL, NULL);
    }
    return MF_FLOW_CONTINUE;
}

static mf_flow on_stream(mf_module *m, mf_site_cfg *cfgp, mf_request *req,
                         mf_stream_chunk *chunk) {
    LgCtx *ctx = (LgCtx *)m;
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    const mf_host_api *h;
    const char *path;
    char *copy;
    LgFindings f;
    int i, modified = 0;
    if (!ctx || !c || !req || !chunk || !chunk->data || !chunk->len)
        return MF_FLOW_CONTINUE;
    if (chunk->direction != MF_STREAM_DIR_RESPONSE) return MF_FLOW_CONTINUE;
    h = ctx->host;
    path = h->req_path(req);
    if (!should_inspect(c, path)) return MF_FLOW_CONTINUE;
    copy = malloc(chunk->len + 1);
    if (!copy) return MF_FLOW_CONTINUE;
    memcpy(copy, chunk->data, chunk->len);
    copy[chunk->len] = 0;
    memset(&f, 0, sizeof(f));
    for (i = 0; i < c->nrules; i++) {
        const LgRule *r = &c->rules[i];
        if (!r->has_re || r->manual || !r->block ||
            !(r->scope & LG_SCOPE_RESPONSE))
            continue;
        if (regexec(&r->re, copy, 0, NULL, 0) == 0) {
            findings_add_rule(&f, r, LG_SCOPE_STREAM, 0);
        }
    }
    if (f.n == 0) {
        free(copy);
        return MF_FLOW_CONTINUE;
    }
    if (!c->mode_block || c->response_action == 0) {
        report_findings(ctx, c, req, &f, LG_SCOPE_STREAM, "observed");
        free(copy);
        return MF_FLOW_CONTINUE;
    }
    if (c->response_action == 1) {
        report_findings(ctx, c, req, &f, LG_SCOPE_STREAM, "blocked");
        free(copy);
        return MF_FLOW_DENY;
    }
    /* Best-effort same-length masking for streamed chunks. */
    for (i = 0; i < c->nrules; i++) {
        const LgRule *r = &c->rules[i];
        size_t off = 0;
        if (!r->has_re || r->manual || !r->block ||
            !(r->scope & LG_SCOPE_RESPONSE))
            continue;
        while (off < chunk->len) {
            regmatch_t ma;
            if (regexec(&r->re, copy + off, 1, &ma, 0) != 0) break;
            if (ma.rm_eo <= ma.rm_so) { off++; continue; }
            {
                size_t a = off + (size_t)ma.rm_so;
                size_t b = off + (size_t)ma.rm_eo;
                size_t k;
                for (k = a; k < b && k < chunk->len; k++)
                    chunk->data[k] = '*';
                modified = 1;
            }
            off += (size_t)ma.rm_eo;
        }
    }
    report_findings(ctx, c, req, &f, LG_SCOPE_STREAM, "redacted");
    free(copy);
    return modified ? MF_FLOW_MODIFIED : MF_FLOW_CONTINUE;
}

/* ---------- module lifecycle ---------- */

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    LgCtx *ctx;
    mf_filter_ops ops;
    if (!host || !host->register_filter) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "llm_guard: host API missing register_filter");
        return MF_STATUS_ERR;
    }
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    ctx->m_requests = ctx->m_findings = ctx->m_blocked =
        ctx->m_redacted = ctx->m_llm01 = ctx->m_llm02 = -1;
    if (host->metric_register) {
        ctx->m_requests = host->metric_register(
            "llm_guard_requests_total", MF_METRIC_COUNTER,
            "module=llm_guard,kind=requests",
            "Requests inspected by the LLM/MCP guardrail module");
        ctx->m_findings = host->metric_register(
            "llm_guard_findings_total", MF_METRIC_COUNTER,
            "module=llm_guard,kind=findings",
            "Guardrail rule matches detected");
        ctx->m_blocked = host->metric_register(
            "llm_guard_blocked_total", MF_METRIC_COUNTER,
            "module=llm_guard,kind=blocked",
            "Requests or responses blocked by LLM guardrail policy");
        ctx->m_redacted = host->metric_register(
            "llm_guard_redacted_total", MF_METRIC_COUNTER,
            "module=llm_guard,kind=redacted",
            "Responses redacted by LLM guardrail policy");
        ctx->m_llm01 = host->metric_register(
            "llm_guard_llm01_total", MF_METRIC_COUNTER,
            "module=llm_guard,category=llm01",
            "OWASP LLM01 prompt-injection findings");
        ctx->m_llm02 = host->metric_register(
            "llm_guard_llm02_total", MF_METRIC_COUNTER,
            "module=llm_guard,category=llm02",
            "OWASP LLM02 sensitive-information findings");
    }
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "llm_guard";
    ops.phases = MF_FILTER_PHASE_REQUEST | MF_FILTER_PHASE_RESPONSE |
                 MF_FILTER_PHASE_STREAM;
    ops.priority = 10;
    ops.flags = MF_FILTER_FLAG_BODY | MF_FILTER_FLAG_RESP_MODIFY;
    ops.compile = compile_cfg;
    ops.free_site_cfg = free_cfg;
    ops.on_request = on_request;
    ops.on_response = on_response;
    ops.on_stream = on_stream;
    if (host->register_filter((mf_module *)ctx, &ops, err) != MF_STATUS_OK) {
        free(ctx);
        return MF_STATUS_ERR;
    }
    *out = (mf_module *)ctx;
    return MF_STATUS_OK;
}

static void mod_shutdown(mf_module *m) {
    free(m);
}

static const mf_module_desc desc = {
    .size = sizeof(desc),
    .abi_major = MF_ABI_MAJOR,
    .abi_minor = MF_ABI_MINOR,
    .id = "org.arremon.llm_guard",
    .name = "llm_guard",
    .version = "1.0.0",
    .description = "LLM/MCP API guardrail: OWASP LLM01 prompt injection, LLM02 sensitive-data redaction, MCP policy",
    .license = "Apache-2.0",
    .flags = 0,
    .init = mod_init,
    .shutdown = mod_shutdown,
    .configure = NULL
};

MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
