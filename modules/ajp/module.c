/* AJP/1.3 upstream protocol module (P6 ecosystem, ABI v1.12).
 *
 * Config: module ajp { }  (global-only, no directives)
 * Route:  upstream ajp /app 127.0.0.1:8009  (or unix socket)
 *
 * Implements the AJP13 Forward Request packet (headers/attributes + request
 * body packets) and stream-parses SEND_HEADERS / SEND_BODY_CHUNK /
 * END_RESPONSE response packets into a complete HTTP/1.1 response.
 */
#define _GNU_SOURCE
#include <minnow/module.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "../common/modcfg.h"
#include "../common/mf_cgi.h"

typedef struct {
    MfCgiBuf raw;
    MfCgiBuf hdrs;
    MfCgiBuf body;
    int have_headers;
    int done;
    int is_head;
    int keep_alive;
} AjpResp;

static void ajp_put16(MfCgiBuf *b, unsigned v) {
    unsigned char h[2];
    h[0] = (unsigned char)((v >> 8) & 0xff);
    h[1] = (unsigned char)(v & 0xff);
    (void)mf_cgi_buf_append(b, h, 2);
}

static int ajp_put_string(MfCgiBuf *b, const char *s, size_t len) {
    if (len > 65534) return -1;
    if (mf_cgi_buf_reserve(b, len + 3)) return -1;
    ajp_put16(b, (unsigned)len);
    if (len) (void)mf_cgi_buf_append(b, s, len);
    return mf_cgi_buf_append(b, "", 1);
}

static int ajp_method_code(const char *method) {
    static const struct { const char *name; int code; } tbl[] = {
        {"OPTIONS", 1}, {"GET", 2}, {"HEAD", 3}, {"POST", 4}, {"PUT", 5},
        {"DELETE", 6}, {"TRACE", 7}, {"PROPFIND", 8}, {"PROPPATCH", 9},
        {"MKCOL", 10}, {"COPY", 11}, {"MOVE", 12}, {"LOCK", 13},
        {"UNLOCK", 14}, {"ACL", 15}, {"REPORT", 16},
        {"VERSION-CONTROL", 17}, {"CHECKIN", 18}, {"CHECKOUT", 19},
        {"UNCHECKOUT", 20}, {"SEARCH", 21}, {"MKWORKSPACE", 22},
        {"UPDATE", 23}, {"LABEL", 24}, {"MERGE", 25},
        {"BASELINE-CONTROL", 26}, {"MKACTIVITY", 27}
    };
    size_t i;
    if (!method) return -1;
    for (i = 0; i < sizeof(tbl) / sizeof(tbl[0]); i++)
        if (!strcmp(method, tbl[i].name)) return tbl[i].code;
    return -1;
}

static int ajp_req_header_code(const char *name, size_t n) {
    static const struct { const char *name; int code; } tbl[] = {
        {"accept", 0xA001}, {"accept-charset", 0xA002},
        {"accept-encoding", 0xA003}, {"accept-language", 0xA004},
        {"authorization", 0xA005}, {"connection", 0xA006},
        {"content-type", 0xA007}, {"content-length", 0xA008},
        {"cookie", 0xA009}, {"cookie2", 0xA00A}, {"host", 0xA00B},
        {"pragma", 0xA00C}, {"referer", 0xA00D}, {"user-agent", 0xA00E}
    };
    size_t i;
    for (i = 0; i < sizeof(tbl) / sizeof(tbl[0]); i++)
        if (strlen(tbl[i].name) == n &&
            !strncasecmp(name, tbl[i].name, n))
            return tbl[i].code;
    return 0;
}

static int ajp_add_req_header(MfCgiBuf *b, const char *name, size_t nlen,
                              const char *val, size_t vlen, unsigned *count) {
    int code = ajp_req_header_code(name, nlen);
    if (code) {
        ajp_put16(b, (unsigned)code);
    } else {
        if (nlen > 0x9fff || nlen > 65534) return -1;
        ajp_put16(b, (unsigned)nlen);
        if (mf_cgi_buf_append(b, name, nlen) || mf_cgi_buf_append(b, "", 1))
            return -1;
    }
    if (ajp_put_string(b, val, vlen)) return -1;
    (*count)++;
    return 0;
}

static int ajp_build(mf_module *m, const mf_upstream_request *req,
                     unsigned char **out, size_t *out_len) {
    MfCgiBuf hdrbuf = {0}, payload = {0}, full = {0};
    unsigned nheaders = 0;
    const char *raw;
    size_t rlen, pos = 0, i;
    int method;
    char host[256];
    char num[32];
    int rc = -1;
    const char *orig_cl = NULL;
    size_t orig_cl_len = 0;
    int had_cl;
    (void)m;
    if (!req || !out || !out_len) return -1;
    *out = NULL;
    *out_len = 0;
    method = ajp_method_code(req->method ? req->method : "GET");
    if (method < 0) return -1;
    raw = req->raw_headers ? req->raw_headers : "";
    rlen = req->raw_headers_len;
    had_cl = mf_cgi_request_header_get(raw, rlen, "content-length",
                                       &orig_cl, &orig_cl_len);
    (void)orig_cl;
    (void)orig_cl_len;
    /* forward request headers (skipping hop-by-hop and content-length) */
    pos = 0;
    while (pos < rlen && raw[pos] != '\n') pos++;
    if (pos < rlen) pos++;
    while (pos < rlen) {
        size_t start = pos, end;
        const char *colon, *name, *val;
        size_t nlen, vlen;
        while (pos < rlen && raw[pos] != '\n') pos++;
        end = pos;
        if (end > start && raw[end - 1] == '\r') end--;
        if (pos < rlen) pos++;
        if (end == start) break;
        colon = memchr(raw + start, ':', end - start);
        if (!colon) continue;
        name = raw + start;
        nlen = (size_t)(colon - name);
        val = colon + 1;
        vlen = (size_t)((raw + end) - val);
        mf_cgi_trim(&name, &nlen);
        mf_cgi_trim(&val, &vlen);
        if (!nlen) continue;
        if (mf_cgi_is_hop(name, nlen) ||
            mf_cgi_ci_eq(name, nlen, "content-length") ||
            mf_cgi_ci_eq(name, nlen, "expect"))
            continue;
        if (ajp_add_req_header(&hdrbuf, name, nlen, val, vlen, &nheaders))
            goto done;
    }
    if (req->body_len || had_cl ||
        (req->method && !strcmp(req->method, "POST"))) {
        snprintf(num, sizeof(num), "%zu", req->body_len);
        if (ajp_add_req_header(&hdrbuf, "content-length", 14, num,
                               strlen(num), &nheaders))
            goto done;
    }
    {
        const char *hostsrc = req->host ? req->host : "";
        size_t hn = strlen(hostsrc), k;
        for (k = 0; k < hn && k + 1 < sizeof(host); k++) {
            if (hostsrc[k] == ':') break;
            host[k] = hostsrc[k];
        }
        host[k] = 0;
    }
    {
        unsigned char mb[2];
        mb[0] = 0x02;
        mb[1] = (unsigned char)method;
        if (mf_cgi_buf_append(&payload, mb, 2)) goto done;
    }
    if (ajp_put_string(&payload, "HTTP/1.1", 8)) goto done;
    {
        const char *uri = req->target ? req->target : "/";
        if (ajp_put_string(&payload, uri, strlen(uri))) goto done;
    }
    {
        const char *ra = req->client_ip ? req->client_ip : "";
        if (ajp_put_string(&payload, ra, strlen(ra))) goto done;
        if (ajp_put_string(&payload, "", 0)) goto done;
        if (ajp_put_string(&payload, host, strlen(host))) goto done;
    }
    ajp_put16(&payload, (unsigned)req->server_port);
    if (mf_cgi_buf_append(&payload, "\x00", 1)) goto done; /* is_ssl */
    ajp_put16(&payload, nheaders);
    if (hdrbuf.len && mf_cgi_buf_append(&payload, hdrbuf.p, hdrbuf.len))
        goto done;
    if (mf_cgi_buf_append(&payload, "\x05", 1) ||
        ajp_put_string(&payload, req->query ? req->query : "",
                       req->query ? strlen(req->query) : 0))
        goto done;
    if (mf_cgi_buf_append(&payload, "\xff", 1)) goto done;
    if (payload.len > 8186) goto done;
    if (mf_cgi_buf_append(&full, "\x12\x34", 2)) goto done;
    ajp_put16(&full, (unsigned)payload.len);
    if (mf_cgi_buf_append(&full, payload.p, payload.len)) goto done;
    /* request body packets: 0x1234 + u16 length + raw bytes, no prefix */
    for (i = 0; i < req->body_len; ) {
        size_t chunk = req->body_len - i;
        if (chunk > 8000) chunk = 8000;
        if (mf_cgi_buf_append(&full, "\x12\x34", 2)) goto done;
        ajp_put16(&full, (unsigned)chunk);
        if (mf_cgi_buf_append(&full, req->body + i, chunk)) goto done;
        i += chunk;
    }
    *out = full.p;
    *out_len = full.len;
    full.p = NULL;
    rc = 0;
done:
    mf_cgi_buf_free(&hdrbuf);
    mf_cgi_buf_free(&payload);
    mf_cgi_buf_free(&full);
    return rc;
}

static int ajp_read_str(const unsigned char *p, size_t len, size_t *pos,
                        const char **out, size_t *out_len) {
    unsigned sl;
    if (*pos + 2 > len) return -1;
    sl = ((unsigned)p[*pos] << 8) | p[*pos + 1];
    *pos += 2;
    if (sl == 0xFFFF) {
        *out = "";
        *out_len = 0;
        return 0;
    }
    if (*pos + sl + 1 > len) return -1;
    *out = (const char *)(p + *pos);
    *out_len = sl;
    *pos += sl + 1; /* skip terminating NUL */
    return 0;
}

static const char *ajp_resp_header_name(int code) {
    switch (code) {
    case 0xA001: return "Content-Type";
    case 0xA002: return "Content-Language";
    case 0xA003: return "Content-Length";
    case 0xA004: return "Date";
    case 0xA005: return "Last-Modified";
    case 0xA006: return "Location";
    case 0xA007: return "Set-Cookie";
    case 0xA008: return "Set-Cookie2";
    case 0xA009: return "Servlet-Engine";
    case 0xA00A: return "Status";
    case 0xA00B: return "WWW-Authenticate";
    default: return NULL;
    }
}

static int ajp_handle_headers(AjpResp *r, const unsigned char *p, size_t len) {
    size_t pos = 1, nm_len = 0;
    unsigned status, nh, k;
    const char *msg;
    char line[256];
    if (pos + 2 > len) return -1;
    status = ((unsigned)p[pos] << 8) | p[pos + 1];
    pos += 2;
    if (ajp_read_str(p, len, &pos, &msg, &nm_len)) return -1;
    if (pos + 2 > len) return -1;
    nh = ((unsigned)p[pos] << 8) | p[pos + 1];
    pos += 2;
    mf_cgi_buf_free(&r->hdrs);
    {
        int n = snprintf(line, sizeof(line), "Status: %u %.*s\r\n", status,
                         (int)(nm_len > 120 ? 120 : nm_len), msg);
        if (n <= 0 || (size_t)n >= sizeof(line) ||
            mf_cgi_buf_append(&r->hdrs, line, (size_t)n))
            return -1;
    }
    for (k = 0; k < nh; k++) {
        unsigned code;
        const char *name;
        const char *val;
        size_t nlen = 0, vlen = 0;
        char nbuf[128];
        if (pos + 2 > len) return -1;
        code = ((unsigned)p[pos] << 8) | p[pos + 1];
        pos += 2;
        if ((code & 0xFF00) == 0xA000) {
            name = ajp_resp_header_name((int)code);
            if (!name) return -1;
            nlen = strlen(name);
        } else {
            if (code == 0xFFFF || pos + code + 1 > len || code >= sizeof(nbuf))
                return -1;
            memcpy(nbuf, p + pos, code);
            nbuf[code] = 0;
            name = nbuf;
            nlen = code;
            pos += code + 1;
        }
        if (ajp_read_str(p, len, &pos, &val, &vlen)) return -1;
        if (mf_cgi_buf_append(&r->hdrs, name, nlen) ||
            mf_cgi_buf_puts(&r->hdrs, ": ") ||
            mf_cgi_buf_append(&r->hdrs, val, vlen) ||
            mf_cgi_buf_puts(&r->hdrs, "\r\n"))
            return -1;
    }
    r->have_headers = 1;
    return 0;
}

static int ajp_finalize(AjpResp *r, unsigned char **out, size_t *out_len) {
    MfCgiBuf raw = {0};
    int rc;
    if (!r->have_headers) return -1;
    if (mf_cgi_buf_append(&raw, r->hdrs.p ? r->hdrs.p : (const unsigned char *)"", r->hdrs.len) ||
        mf_cgi_buf_puts(&raw, "\r\n") ||
        (r->body.len && mf_cgi_buf_append(&raw, r->body.p, r->body.len))) {
        mf_cgi_buf_free(&raw);
        return -1;
    }
    rc = mf_cgi_build_http_response(raw.p, raw.len, r->keep_alive, r->is_head,
                                    out, out_len);
    mf_cgi_buf_free(&raw);
    return rc;
}

static void *ajp_response_open(mf_module *m, const mf_upstream_request *req) {
    AjpResp *r = calloc(1, sizeof(*r));
    (void)m;
    if (!r) return NULL;
    r->is_head = req && req->method && !strcmp(req->method, "HEAD");
    r->keep_alive = req ? req->client_keep_alive : 0;
    return r;
}

static int ajp_process(AjpResp *r, unsigned char **out, size_t *out_len,
                       int *done) {
    while (r->raw.len >= 4 && !r->done) {
        size_t plen, total;
        unsigned char *p;
        if (r->raw.p[0] != 0x41 || r->raw.p[1] != 0x42) return -1;
        plen = ((size_t)r->raw.p[2] << 8) | r->raw.p[3];
        total = 4 + plen;
        if (r->raw.len < total) break;
        if (plen == 0) return -1;
        p = r->raw.p + 4;
        if (p[0] == 4) {
            if (ajp_handle_headers(r, p, plen)) return -1;
        } else if (p[0] == 3) {
            size_t clen;
            if (plen < 3) return -1;
            clen = ((size_t)p[1] << 8) | p[2];
            if (3 + clen > plen) return -1;
            if (mf_cgi_buf_append(&r->body, p + 3, clen)) return -1;
        } else if (p[0] == 5) {
            if (ajp_finalize(r, out, out_len)) return -1;
            r->done = 1;
            *done = 1;
            r->raw.len = 0;
            return 0;
        } else if (p[0] == 6 || p[0] == 9) {
            /* GET_BODY_CHUNK / CPONG: no-op for buffered request bodies */
        } else {
            return -1;
        }
        if (r->raw.len > total)
            memmove(r->raw.p, r->raw.p + total, r->raw.len - total);
        r->raw.len -= total;
    }
    return 0;
}

static int ajp_response_feed(mf_module *m, void *state,
                             const unsigned char *in, size_t in_len,
                             unsigned char **out, size_t *out_len, int *done) {
    AjpResp *r = (AjpResp *)state;
    (void)m;
    if (!r || !out || !out_len || !done) return -1;
    *out = NULL;
    *out_len = 0;
    *done = 0;
    if (in_len > MF_CGI_MAX_RESPONSE ||
        r->raw.len > MF_CGI_MAX_RESPONSE - in_len)
        return -1;
    if (in_len && mf_cgi_buf_append(&r->raw, in, in_len)) return -1;
    if (ajp_process(r, out, out_len, done)) return -1;
    return 0;
}

static int ajp_response_eof(mf_module *m, void *state,
                            unsigned char **out, size_t *out_len, int *done) {
    AjpResp *r = (AjpResp *)state;
    (void)m;
    if (!r || !out || !out_len || !done) return -1;
    *out = NULL;
    *out_len = 0;
    *done = 0;
    if (!r->done) return -1;
    return 0;
}

static void ajp_response_close(mf_module *m, void *state) {
    AjpResp *r = (AjpResp *)state;
    (void)m;
    if (!r) return;
    mf_cgi_buf_free(&r->raw);
    mf_cgi_buf_free(&r->hdrs);
    mf_cgi_buf_free(&r->body);
    free(r);
}

static mf_status mod_configure(mf_module *m, uint32_t scope_index,
                               const char *text, size_t len, mf_error *err) {
    ModCfg it;
    char line[512];
    (void)m;
    if (scope_index != UINT32_MAX) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "ajp: module block must be global");
        return MF_STATUS_ERR;
    }
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "ajp: unknown directive in module block");
        return MF_STATUS_ERR;
    }
    return MF_STATUS_OK;
}

typedef struct { const mf_host_api *host; } AjpCtx;

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    AjpCtx *ctx;
    mf_upstream_protocol_ops ops;
    if (!host || !host->register_upstream_protocol) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "ajp: host API too old (needs ABI v1.12)");
        return MF_STATUS_ERR;
    }
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "ajp";
    ops.build_request = ajp_build;
    ops.response_open = ajp_response_open;
    ops.response_feed = ajp_response_feed;
    ops.response_eof = ajp_response_eof;
    ops.response_close = ajp_response_close;
    if (host->register_upstream_protocol((mf_module *)ctx, &ops, err) !=
        MF_STATUS_OK) {
        free(ctx);
        return MF_STATUS_ERR;
    }
    *out = (mf_module *)ctx;
    return MF_STATUS_OK;
}

static void mod_shutdown(mf_module *m) { free(m); }

static const mf_module_desc desc = {
    .size = sizeof(desc),
    .abi_major = MF_ABI_MAJOR,
    .abi_minor = MF_ABI_MINOR,
    .id = "org.minnow.ajp",
    .name = "ajp",
    .version = "1.0.0",
    .description = "AJP/1.3 upstream protocol provider",
    .license = "MIT",
    .flags = 0,
    .init = mod_init,
    .shutdown = mod_shutdown,
    .configure = mod_configure
};

MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj,
                                                   uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
